// Phone slice of the agent HTTP surface. Desktop register_llm_routes stays
// on node_llm.cpp. This file mounts the same contract on PeerListener.

#include "pm/node/phone_agent.hpp"

#include "fs/atomic_write.hpp"
#include "pm/node/json_file_storage.hpp"
#include "pm/node/peer_consent.hpp"
#include "pm/node/profile_paths.hpp"

#include "core/settings_portable.hpp"
#include "llm/path_tool_catalog.hpp"
#include "llm/path_tool_executor.hpp"
#include "llm/tools/inquire/InquireTools.hpp"
#include "pm/node/phone_share_presets.hpp"
#include "security/consent_surface.hpp"
#include "core/settings_runtime.hpp"
#include "lan/mesh_consent.hpp"
#include "lan/pair_store.hpp"
#include "llm/agent.hpp"
#include "llm/agent_launch.hpp"
#include "llm/agent_memory.hpp"
#include "llm/agent_memory_recall.hpp"
#include "llm/agent_runner.hpp"
#include "llm/agent_store_io.hpp"
#include "llm/chat_session_store.hpp"
#include "llm/llm_image_tool_defaults.hpp"
#include "llm/server_options_cli.hpp"
#include "logging/logger.h"
#include "pm/server/features.hpp"
#include "process/cli_cancel.hpp"
#include "service/pm_service_budget.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pm::node {
namespace {

std::mutex g_mu;
std::string g_profile;

std::filesystem::path share_file(const std::string& profile)
{
    return ProfilePaths::for_profile(profile).chat_share_file;
}

bool read_paused(const std::string& profile)
{
    if (profile.empty())
        return false;
    std::ifstream in(share_file(profile));
    if (!in)
        return false;
    nlohmann::json doc = nlohmann::json::parse(in, nullptr, false);
    return doc.is_object() && doc.value("paused", false);
}

bool write_paused(const std::string& profile, bool paused, std::string& err)
{
    if (!media::fs::atomic_write_json(share_file(profile), nlohmann::json{{"paused", paused}}, err)) {
        if (err.empty())
            err = "could not save chat share";
        return false;
    }
    return true;
}

bool peer_chat_on(const pm::lan::Peer& peer)
{
    return peer.trust == pm::lan::Trust::Paired
           && (peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use");
}

bool peer_tools_on(const pm::lan::Peer& peer)
{
    return peer.trust == pm::lan::Trust::Paired
           && (peer.allow_peer.tools == "on" || peer.allow_peer.tools == "use");
}

std::int64_t chat_until(const pm::lan::Grant& grant)
{
    const auto found = grant.capability_extra.find(std::string(pm::lan::k_cap_chat_turn));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].empty() || !found->second["rules"][0].is_object())
        return 0;
    const auto& rule = found->second["rules"][0];
    if (!rule.contains("conditions") || !rule["conditions"].is_object())
        return 0;
    return rule["conditions"].value("until", std::int64_t{0});
}

int chat_idle_sec(const pm::lan::Grant& grant)
{
    const auto found = grant.capability_extra.find(std::string(pm::lan::k_cap_chat_turn));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].empty() || !found->second["rules"][0].is_object())
        return 0;
    const auto& rule = found->second["rules"][0];
    if (!rule.contains("conditions") || !rule["conditions"].is_object())
        return 0;
    return rule["conditions"].value("idle_sec", 0);
}

bool lifetime_ok(const pm::lan::Peer& peer, std::string& err)
{
    const auto until = chat_until(peer.allow_peer);
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    if (until > 0 && now >= until) {
        err = "Chat share expired.";
        return false;
    }
    const int idle = chat_idle_sec(peer.allow_peer);
    if (idle > 0 && !peer.last_seen.empty()) {
        // last_seen is updated on pair traffic. A gap longer than idle_sec ends chat.
        std::tm tm{};
        if (peer.last_seen.size() >= 19) {
            tm.tm_year = std::atoi(peer.last_seen.substr(0, 4).c_str()) - 1900;
            tm.tm_mon = std::atoi(peer.last_seen.substr(5, 2).c_str()) - 1;
            tm.tm_mday = std::atoi(peer.last_seen.substr(8, 2).c_str());
            tm.tm_hour = std::atoi(peer.last_seen.substr(11, 2).c_str());
            tm.tm_min = std::atoi(peer.last_seen.substr(14, 2).c_str());
            tm.tm_sec = std::atoi(peer.last_seen.substr(17, 2).c_str());
#if defined(_WIN32)
            const auto seen = _mkgmtime(&tm);
#else
            const auto seen = timegm(&tm);
#endif
            if (seen > 0 && now - static_cast<std::int64_t>(seen) > idle) {
                err = "Chat share expired.";
                return false;
            }
        }
    }
    return true;
}

class InflightGate {
public:
    explicit InflightGate(int max_n, int max_waiting)
        : max_n_(max_n < 1 ? 1 : max_n)
        , max_waiting_(max_waiting < 0 ? 0 : max_waiting)
    {
    }

    PhoneAgentStats stats() const
    {
        std::lock_guard<std::mutex> lock(mu_);
        PhoneAgentStats s;
        s.concurrency = max_n_;
        s.inflight = inflight_;
        s.waiting = waiting_;
        s.max_waiting = max_waiting_;
        return s;
    }

    class Slot {
    public:
        explicit Slot(InflightGate& g, int wait_ms) : g_(&g)
        {
            const auto t0 = std::chrono::steady_clock::now();
            const int budget = wait_ms > 0 ? wait_ms : 180000;
            const auto deadline = t0 + std::chrono::milliseconds(budget);
            std::unique_lock<std::mutex> lock(g_->mu_);
            if (g_->inflight_ >= g_->max_n_) {
                if (g_->max_waiting_ > 0 && g_->waiting_ >= g_->max_waiting_) {
                    g_ = nullptr;
                    return;
                }
                ++g_->waiting_;
                const bool got = g_->cv_.wait_until(lock, deadline, [&] {
                    return g_->inflight_ < g_->max_n_;
                });
                --g_->waiting_;
                if (!got) {
                    expired_ = true;
                    g_ = nullptr;
                    return;
                }
            }
            ++g_->inflight_;
            media::cli::push_turn_deadline(std::chrono::steady_clock::now()
                                           + std::chrono::milliseconds(budget));
            deadline_armed_ = true;
        }
        ~Slot()
        {
            if (deadline_armed_)
                media::cli::pop_turn_deadline();
            if (!g_)
                return;
            {
                std::lock_guard<std::mutex> lock(g_->mu_);
                --g_->inflight_;
            }
            g_->cv_.notify_one();
        }
        Slot(const Slot&) = delete;
        Slot& operator=(const Slot&) = delete;
        bool ok() const { return g_ != nullptr; }
        explicit operator bool() const { return ok(); }
        bool expired() const { return expired_; }

    private:
        InflightGate* g_ = nullptr;
        bool expired_ = false;
        bool deadline_armed_ = false;
    };

private:
    int max_n_ = 1;
    int max_waiting_ = 0;
    int inflight_ = 0;
    int waiting_ = 0;
    mutable std::mutex mu_;
    std::condition_variable cv_;
};

// One turn at a time. Four waiters. The other workers stay free for consent,
// health, and folder reads. Desktop serve uses a larger gate on the same idea.
InflightGate g_gate(1, 4);

constexpr std::int64_t k_chat_keep_ms = 5 * 60 * 1000;

std::int64_t chat_now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct ChatHub {
    std::mutex mu;
    std::condition_variable cv;
    std::vector<nlohmann::json> events;
    std::uint64_t base = 0;
    std::uint64_t next_id = 1;
};

ChatHub g_chat_hub;

void prune_chat_hub_locked(std::int64_t now)
{
    while (!g_chat_hub.events.empty()) {
        const std::int64_t ts = g_chat_hub.events.front().value("ts", std::int64_t{0});
        if (now - ts < k_chat_keep_ms)
            break;
        g_chat_hub.events.erase(g_chat_hub.events.begin());
        ++g_chat_hub.base;
    }
}

bool tool_name_allowed(const SharePreset& preset, const std::string& name)
{
    if (!preset.path_tools)
        return false;
    for (const auto& disabled : preset.disabled_path_tools) {
        if (disabled == name)
            return false;
    }
    if (preset.allowed_path_tools.empty())
        return true;
    for (const auto& allowed : preset.allowed_path_tools) {
        if (allowed == name)
            return true;
    }
    return false;
}

void send_json(httplib::Response& res, int status, const nlohmann::json& body)
{
    res.status = status;
    res.set_content(body.dump(), "application/json; charset=utf-8");
}

nlohmann::json models_list_json()
{
    nlohmann::json data = nlohmann::json::array();
    std::vector<media::runtime_settings::ChatProviderPreset> presets;
    std::string err;
    (void)media::runtime_settings::load_chat_provider_presets(presets, err);
    const long created = media::llm::agent::cliopt::openai_created_unix();
    if (presets.empty()) {
        data.push_back({{"id", "default"}, {"object", "model"}, {"created", created}, {"owned_by", "tanit"}});
    } else {
        for (const auto& p : presets) {
            const std::string id = !p.name.empty() ? p.name : (!p.id.empty() ? p.id : "preset");
            data.push_back({
                {"id", id},
                {"object", "model"},
                {"created", created},
                {"owned_by", "tanit"},
                {"tanit_preset_id", p.id},
                {"tanit_is_default", p.is_default},
            });
        }
    }
    return {{"object", "list"}, {"data", std::move(data)}};
}

bool peer_chat_live(const pm::lan::Peer& peer)
{
    if (!peer_chat_on(peer))
        return false;
    std::string err;
    return lifetime_ok(peer, err);
}

bool refresh_peer(const std::string& id, pm::lan::Peer& peer, std::string& err)
{
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (profile.empty() || id.empty()) {
        err = "no profile";
        return false;
    }
    return pm::lan::PairStore(pm::lan::devices_file(profile)).find(id, peer, err);
}

bool chat_share_ok(const pm::lan::Peer& peer, std::string_view arrived, std::string& err)
{
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (read_paused(profile)) {
        err = "Chat share is paused.";
        return false;
    }
    if (!lifetime_ok(peer, err))
        return false;
    const auto decided =
        pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_chat_turn, "turn", {}, arrived);
    if (decided == pm::lan::Decision::Allow)
        return true;
    err = decided == pm::lan::Decision::Ask ? "Chat needs permission on this device."
                                            : "Chat is off for this device.";
    return false;
}

bool chat_allowed(const pm::lan::Peer& peer, std::string_view arrived, httplib::Response& res)
{
    std::string err;
    if (chat_share_ok(peer, arrived, err))
        return true;
    const auto decided =
        pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_chat_turn, "turn", {}, arrived);
    send_json(res, 403, decided == pm::lan::Decision::Ask
                            ? pm::lan::mesh_ask_refusal(peer, pm::lan::k_cap_chat_turn, err)
                            : pm::lan::mesh_grant_refusal(peer, err));
    return false;
}

bool tools_allowed(const pm::lan::Peer& peer, std::string_view arrived)
{
    return pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_tools_call, "call", {}, arrived)
           == pm::lan::Decision::Allow;
}

std::string arrived_on(const httplib::Request& req)
{
    const bool loopback = req.remote_addr == "127.0.0.1" || req.remote_addr == "::1";
    if (loopback) {
        const std::string value = req.get_header_value("X-Tanit-Arrived");
        if (!value.empty() && value.size() <= 64 && value.find(' ') == std::string::npos
            && value.find(':') == std::string::npos)
            return value;
    }
    return req.local_addr;
}

void pin_profile()
{
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (profile.empty())
        return;
    media::portable_settings::set_profile_dir_override(profile);
    media::llm::agent::set_session_store_dir(std::filesystem::path(profile) / "sessions");
}

void disable_all_path_tools(media::llm::agent::Turn& turn)
{
    const auto catalog = media::llm::path::tool_catalog_openai();
    if (!catalog.is_array())
        return;
    for (const auto& item : catalog) {
        if (!item.is_object() || !item.contains("function") || !item["function"].is_object())
            continue;
        const auto name = item["function"].value("name", "");
        if (!name.empty())
            turn.disabled_path_tools.push_back(name);
    }
}

void apply_share_preset(media::llm::agent::Turn& turn, const SharePreset& preset)
{
    turn.tool_policy_override_set = true;
    turn.mcp_tools_enabled = preset.mcp;
    turn.disabled_mcp_servers = preset.disabled_mcp_servers;
    if (!preset.mcp)
        turn.mcp_tools_enabled = false;
    if (!preset.mcp_servers.empty()) {
        std::string profile;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            profile = g_profile;
        }
        std::ifstream in(std::filesystem::path(profile) / "mcp.json");
        if (in) {
            const auto doc = nlohmann::json::parse(in, nullptr, false);
            if (doc.is_object() && doc.contains("mcpServers") && doc["mcpServers"].is_object()) {
                for (auto it = doc["mcpServers"].begin(); it != doc["mcpServers"].end(); ++it) {
                    if (std::find(preset.mcp_servers.begin(), preset.mcp_servers.end(), it.key())
                        == preset.mcp_servers.end())
                        turn.disabled_mcp_servers.push_back(it.key());
                }
            }
        }
    }
    if (!preset.path_tools) {
        disable_all_path_tools(turn);
        return;
    }
    turn.allowed_path_tools = preset.allowed_path_tools;
    turn.disabled_path_tools = preset.disabled_path_tools;
}

std::vector<pm::security::Party> consent_parties_for_peer(const pm::lan::Peer& peer)
{
    std::vector<pm::security::Party> parties{pm::security::Party::owner()};
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (!profile.empty() && !peer.id.empty()) {
        pm::node::JsonFilePeerRepository repo(pm::node::ProfilePaths::for_profile(profile));
        if (auto rec = repo.find(peer.id); rec && rec->has_value()) {
            if (pm::node::tools_consent_allows_requester((*rec)->allow_peer))
                parties.push_back(pm::security::Party::requester(peer.id));
        }
    }
    return parties;
}

media::llm::agent::cliopt::TurnOutcome run_phone_completion(
    const nlohmann::json& body, const media::llm::agent::cliopt::ParsedChatRequest& parsed,
    const std::string& session_id, bool no_tools, const SharePreset& preset,
    const media::llm::agent::cliopt::StreamEmitFn& stream_emit,
    std::vector<pm::security::Party> consent_parties = {pm::security::Party::owner()})
{
    using media::llm::agent::cliopt::TurnOutcome;
    TurnOutcome out;
    out.session_id = session_id;
    pin_profile();

    media::llm::agent::launch::AgentLaunchSpec spec;
    spec.streaming = "on";
    spec.no_tools = no_tools;
    const std::string req_model = body.value("model", "");
    if (!req_model.empty() && req_model != "default") {
        media::runtime_settings::ChatProviderPreset chat_preset;
        std::string preset_err;
        if (media::runtime_settings::find_chat_provider_preset(req_model, chat_preset, preset_err))
            spec.preset = req_model;
        else
            spec.model = req_model;
    } else {
        media::runtime_settings::ChatProviderPreset chat_preset;
        std::string preset_err;
        if (media::runtime_settings::resolve_chat_provider_preset({}, chat_preset, preset_err))
            spec.preset = !chat_preset.id.empty() ? chat_preset.id : chat_preset.name;
    }

    media::llm::agent::launch::AgentLaunchResolved resolved;
    std::string launch_err;
    if (!media::llm::agent::launch::resolve_agent_launch(spec, resolved, launch_err)) {
        out.error = launch_err.empty() ? "could not start this phone's chat" : launch_err;
        return out;
    }
    // Guest provider keys never replace this phone's signed-in Tanit account.
    if (resolved.provider.api_key.empty() && resolved.provider.router != "llama"
        && resolved.provider.router != "loopback" && resolved.provider.router != "mock") {
        out.error = "this phone is not signed in";
        return out;
    }

    media::llm::ChatSettingsOverrideGuard tool_settings_guard(resolved.chat_settings);
    media::llm::agent::Turn turn;
    turn.user_prompt = parsed.user_prompt;
    turn.seed_chat_messages = parsed.seed_chat_messages;
    turn.chat_history_policy = media::llm::agent::Turn::ChatHistoryPolicy::ClientOnly;
    turn.folder_hint = media::portable_settings::settings_pixelwiz_profile_dir().string();
    turn.connection_context =
        "Connection mode: phone-local/cloud. Tools act on this Android device, its app "
        "data, or an explicitly named cloud service. Desktop apps, windows, screen, and "
        "browser control are unavailable.";
    media::llm::agent::launch::apply_launch_policy_to_turn(spec, resolved, turn);
    if (no_tools) {
        turn.mcp_tools_enabled = false;
        turn.tool_policy_override_set = true;
        resolved.provider.max_iterations = 0;
    } else {
        apply_share_preset(turn, preset);
        if (!preset.path_tools && !preset.mcp)
            resolved.provider.max_iterations = 0;
    }
    media::llm::agent::apply_agent_memory_settings_to_turn(turn);
    nlohmann::json mem_state, recent_evs;
    media::llm::agent::session_load(session_id, mem_state, recent_evs, 20);
    turn.task_id = session_id;
    turn.memory_state = std::move(mem_state);
    turn.recent_events = std::move(recent_evs);
    if (!parsed.system_prompt.empty()) {
        turn.system_prompt_override = parsed.system_prompt;
        turn.system_prompt_override_set = true;
    }

    const int budget_ms = resolved.provider.timeout_ms > 0 ? resolved.provider.timeout_ms : 180000;
    const auto turn_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(budget_ms);
    auto turn_cancel = std::make_shared<std::atomic<bool>>(false);
    turn.cancel_signal = turn_cancel;
    turn.cancel_check = [turn_deadline, turn_cancel]() {
        if (turn_cancel->load())
            return true;
        if (media::cli::turn_deadline_reached() || std::chrono::steady_clock::now() >= turn_deadline)
            return true;
        return !media::cli::turn_client_connected();
    };

    const std::string sse_id = media::llm::agent::cliopt::openai_completion_id();
    const long sse_created = media::llm::agent::cliopt::openai_created_unix();
    out.stream_id = sse_id;
    out.stream_created = sse_created;
    out.model = !resolved.provider.model.empty() ? resolved.provider.model : "default";
    bool role_sent = false;
    bool stream_had_delta = false;
    std::string streamed;
    std::string last_assistant;

    auto write_delta = [&](const std::string& piece) -> bool {
        if (!stream_emit)
            return true;
        nlohmann::json delta = nlohmann::json::object();
        if (!role_sent) {
            delta["role"] = "assistant";
            role_sent = true;
        }
        if (!piece.empty())
            delta["content"] = piece;
        nlohmann::json chunk{
            {"id", sse_id},
            {"object", "chat.completion.chunk"},
            {"created", sse_created},
            {"model", out.model},
            {"choices", nlohmann::json::array({{{"index", 0}, {"delta", std::move(delta)}, {"finish_reason", nullptr}}})},
        };
        return stream_emit(media::llm::agent::cliopt::sse_data_line(chunk));
    };
    auto write_tanit = [&](const std::string& type, const nlohmann::json& payload) -> bool {
        if (!stream_emit)
            return true;
        nlohmann::json ev{{"object", "tanit.event"}, {"type", type}, {"model", out.model}};
        for (auto it = payload.begin(); it != payload.end(); ++it)
            ev[it.key()] = it.value();
        return stream_emit("event: tanit." + type + "\ndata: " + ev.dump() + "\n\n");
    };

    std::uint64_t consent_ticket = 0;
    std::uint64_t ask_ticket = 0;
    std::unique_ptr<pm::security::StreamConsentScope> consent_scope;
    if (stream_emit) {
        auto emit = [&](const std::string& type, const std::string& payload_json) {
            const auto payload = nlohmann::json::parse(payload_json, nullptr, false);
            if (!payload.is_object())
                return false;
            return write_tanit(type, payload);
        };
        consent_ticket = pm::security::bind_stream_consent_emit(emit, std::move(consent_parties));
        ask_ticket = pm::llm::inquire::bind_stream_ask_emit(emit);
        consent_scope = std::make_unique<pm::security::StreamConsentScope>();
    }
    struct StreamRestore {
        std::uint64_t consent_ticket = 0;
        std::uint64_t ask_ticket = 0;
        std::unique_ptr<pm::security::StreamConsentScope> consent_scope;
        ~StreamRestore()
        {
            consent_scope.reset();
            if (ask_ticket)
                pm::llm::inquire::cancel_stream_ask();
            if (consent_ticket)
                pm::security::cancel_stream_consent_turn(consent_ticket);
            if (consent_ticket)
                pm::security::restore_stream_consent_emit(consent_ticket);
            if (ask_ticket)
                pm::llm::inquire::restore_stream_ask_emit(ask_ticket);
        }
    } stream_restore{consent_ticket, ask_ticket, std::move(consent_scope)};

    media::llm::agent::AgentRunnerOptions runner;
    runner.kind = media::llm::agent::AgentRunnerKind::Native;
    auto result = media::llm::agent::run_agent_turn(
        turn, resolved.provider, runner, [&](const media::llm::agent::Event& ev) {
            if (ev.kind == media::llm::agent::Event::TextDelta) {
                if (!ev.text.empty()) {
                    streamed += ev.text;
                    last_assistant += ev.text;
                    stream_had_delta = true;
                    if (!write_delta(ev.text))
                        return false;
                }
            } else if (ev.kind == media::llm::agent::Event::AssistantText) {
                // Deltas already streamed this assistant message. The snapshot
                // is only needed when this message produced no deltas.
                if (!stream_had_delta && !ev.text.empty()) {
                    streamed += ev.text;
                    last_assistant = ev.text;
                    if (!write_delta(ev.text))
                        return false;
                } else if (!ev.text.empty()) {
                    last_assistant = ev.text;
                }
                stream_had_delta = false;
            } else if (ev.kind == media::llm::agent::Event::Thinking) {
                if (!write_tanit("thinking", {{"text", ev.text}}))
                    return false;
            } else if (ev.kind == media::llm::agent::Event::ToolCall
                       || ev.kind == media::llm::agent::Event::ToolResult) {
                if (ev.kind == media::llm::agent::Event::ToolCall) {
                    stream_had_delta = false;
                    last_assistant.clear();
                }
                nlohmann::json p{{"name", ev.tool_name}, {"text", ev.text}};
                if (!write_tanit(ev.kind == media::llm::agent::Event::ToolCall ? "tool_call" : "tool_result", p))
                    return false;
            }
            return true;
        });


    if (!result.ok) {
        out.error = result.error.empty() ? "agent turn failed" : result.error;
        return out;
    }
    out.ok = true;
    out.final_text = !result.final_text.empty() ? result.final_text : streamed;
    out.streamed_chars = streamed.size();
    out.finish_reason = !result.llm_finish_reason.empty() ? result.llm_finish_reason : "stop";
    if (result.llm_usage_aggregate.is_object())
        out.usage = result.llm_usage_aggregate;
    if (stream_emit && !out.final_text.empty() && last_assistant != out.final_text)
        (void)write_delta(out.final_text);
    return out;
}

bool live_share_for_peer(pm::lan::Peer& peer, std::string_view arrived, SharePreset& share, bool& no_tools,
                         std::string& err)
{
    if (!refresh_peer(peer.id, peer, err)) {
        if (err.empty())
            err = "Chat is off for this device.";
        return false;
    }
    if (!chat_share_ok(peer, arrived, err))
        return false;
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    const bool tools_on = tools_allowed(peer, arrived);
    share = share_preset_for_peer(profile, peer.id, pm::lan::peer_is_guest(peer), true, tools_on);
    if (!tools_on) {
        share.path_tools = false;
        share.mcp = false;
    }
    no_tools = !share.path_tools && !share.mcp;
    return true;
}

void queue_full(httplib::Response& res, bool expired)
{
    res.status = 503;
    res.set_header("Retry-After", "1");
    send_json(res, 503,
              media::llm::agent::cliopt::openai_error(
                  expired ? "timed out waiting for a free turn" : "server busy: turn concurrency queue is full",
                  "server_error", expired ? "queue_timeout" : "queue_full"));
}

} // namespace

void phone_agent_bind(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    g_profile = profile_dir;
}

bool phone_agent_paused(const std::string& profile_dir)
{
    return read_paused(profile_dir);
}

bool phone_agent_set_paused(const std::string& profile_dir, bool paused, std::string& err)
{
    if (profile_dir.empty()) {
        err = "no profile";
        return false;
    }
    return write_paused(profile_dir, paused, err);
}

bool phone_agent_llm_on()
{
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (profile.empty() || read_paused(profile))
        return false;
    std::vector<pm::lan::Peer> rows;
    std::string err;
    if (!pm::lan::PairStore(pm::lan::devices_file(profile)).load(rows, err))
        return false;
    for (const auto& row : rows) {
        if (peer_chat_live(row))
            return true;
    }
    return false;
}

bool phone_agent_tools_on()
{
    std::string profile;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        profile = g_profile;
    }
    if (profile.empty() || read_paused(profile))
        return false;
    std::vector<pm::lan::Peer> rows;
    std::string err;
    if (!pm::lan::PairStore(pm::lan::devices_file(profile)).load(rows, err))
        return false;
    for (const auto& row : rows) {
        if (peer_chat_live(row) && peer_tools_on(row))
            return true;
    }
    return false;
}

std::string phone_agent_share_json(const std::string& profile_dir)
{
    int peers = 0;
    std::vector<pm::lan::Peer> rows;
    std::string err;
    if (pm::lan::PairStore(pm::lan::devices_file(profile_dir)).load(rows, err)) {
        for (const auto& row : rows) {
            if (peer_chat_live(row))
                ++peers;
        }
    }
    const bool paused = read_paused(profile_dir);
    return nlohmann::json{
        {"ok", true},
        {"paused", paused},
        {"live", !paused && peers > 0},
        {"peers", peers},
    }.dump();
}

PhoneAgentStats phone_agent_stats()
{
    return g_gate.stats();
}

void register_phone_agent_routes(httplib::Server& server, PhoneAdmitFn admit,
                                 std::function<void(bool warn, const std::string& line)> log)
{
    auto note = [log](bool warn, const std::string& line) {
        if (log)
            log(warn, line);
    };

    server.Get("/v1/models", [admit](const httplib::Request& req, httplib::Response& res) {
        if (!phone_agent_llm_on()) {
            send_json(res, 404, {{"ok", false}, {"code", "ENOTFOUND"}, {"error", "That route is not on this device."}});
            return;
        }
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        send_json(res, 200, models_list_json());
    });

    const auto credit = [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        std::string token;
        std::string base_url;
        media::runtime_settings::merge_provider_credentials("tanit", false, token, base_url);
        if (token.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", "not signed in"}});
            return;
        }
        pm::service::LlmBudgetInfo info;
        std::string err;
        if (!pm::service::get_llm_budget_info(token, base_url, info, err)) {
            send_json(res, 200, {{"ok", false}, {"error", err.empty() ? "budget lookup failed" : err}});
            return;
        }
        nlohmann::json data{{"spend", info.spend}};
        if (info.max_budget >= 0.0)
            data["max_budget"] = info.max_budget;
        else
            data["max_budget"] = nullptr;
        send_json(res, 200, {{"ok", true}, {"data", std::move(data)}});
    };
    server.Get("/v1/credit", credit);
    server.Get("/v1/chat/credit", credit);

    server.Get("/v1/chat/sessions", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        std::string err;
        nlohmann::json sessions = nlohmann::json::array();
        for (auto& row : media::llm::chat_sessions::list_meta(err))
            sessions.push_back(std::move(row));
        if (!err.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true}, {"data", {{"sessions", std::move(sessions)}}}});
    });

    server.Get("/v1/chat/sessions/search", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        const std::string query = req.get_param_value("q");
        int limit = 40;
        if (req.has_param("limit")) {
            try { limit = std::stoi(req.get_param_value("limit")); } catch (...) { limit = 40; }
        }
        std::string err;
        const auto hits = media::llm::chat_sessions::search_sessions(query, limit, err);
        if (!err.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true},
                             {"data", {{"hits", media::llm::chat_sessions::encode_search_hits(hits)}}}});
    });

    server.Get("/v1/chat/artifacts/search", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        const std::string query = req.get_param_value("q");
        int limit = 40;
        if (req.has_param("limit")) {
            try { limit = std::stoi(req.get_param_value("limit")); } catch (...) { limit = 40; }
        }
        std::string err;
        const auto hits = media::llm::chat_sessions::search_artifacts(query, limit, err);
        if (!err.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true},
                             {"data", {{"hits", media::llm::chat_sessions::encode_artifact_hits(hits)}}}});
    });

    server.Post("/v1/chat/sessions", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        nlohmann::json session;
        try {
            session = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& e) {
            send_json(res, 400, {{"ok", false}, {"error", e.what()}});
            return;
        }
        std::string err;
        const bool ok = session.is_object() && !session.value("id", std::string{}).empty()
                        && media::llm::chat_sessions::save(session, err);
        send_json(res, 200, ok ? nlohmann::json{{"ok", true}}
                               : nlohmann::json{{"ok", false}, {"error", err.empty() ? "saveChatSession" : err}});
    });

    server.Get("/v1/chat/session", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        const std::string id = req.get_param_value("id");
        std::string err;
        nlohmann::json session;
        const bool ok = !id.empty() && media::llm::chat_sessions::load(id, session, err);
        if (!ok) {
            send_json(res, 200, {{"ok", false}, {"error", err.empty() ? "loadChatSession" : err}});
            return;
        }
        send_json(res, 200, {{"ok", true}, {"data", {{"session", std::move(session)}}}});
    });

    server.Delete("/v1/chat/session", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        pin_profile();
        const std::string id = req.get_param_value("id");
        if (id.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", "missing id"}});
            return;
        }
        std::string err;
        const auto removed = media::llm::chat_sessions::remove(id, err);
        if (!err.empty()) {
            send_json(res, 200, {{"ok", false}, {"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true}, {"removed", removed.removed}});
    });

    server.Get("/v1/chat/events", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        res.set_header("Cache-Control", "no-cache");
        res.set_header("Connection", "keep-alive");
        const auto after = req.has_param("after")
                               ? std::strtoull(req.get_param_value("after").c_str(), nullptr, 10)
                               : 0ULL;
        res.set_chunked_content_provider(
            "text/event-stream; charset=utf-8",
            [after](size_t, httplib::DataSink& sink) -> bool {
                std::uint64_t pos = 0;
                std::vector<nlohmann::json> backlog;
                {
                    std::lock_guard<std::mutex> lock(g_chat_hub.mu);
                    prune_chat_hub_locked(chat_now_ms());
                    for (const auto& ev : g_chat_hub.events) {
                        if (ev.value("id", std::uint64_t{0}) <= after)
                            continue;
                        backlog.push_back(ev);
                    }
                    pos = g_chat_hub.base + g_chat_hub.events.size();
                }
                for (const auto& ev : backlog) {
                    const std::string line = "data: " + ev.dump() + "\n\n";
                    if (!sink.write(line.data(), line.size()))
                        return false;
                }
                for (;;) {
                    std::vector<nlohmann::json> batch;
                    {
                        std::unique_lock<std::mutex> lock(g_chat_hub.mu);
                        g_chat_hub.cv.wait_for(lock, std::chrono::seconds(15), [&] {
                            return (g_chat_hub.base + g_chat_hub.events.size()) > pos;
                        });
                        prune_chat_hub_locked(chat_now_ms());
                        if (pos < g_chat_hub.base)
                            pos = g_chat_hub.base;
                        const std::uint64_t end = g_chat_hub.base + g_chat_hub.events.size();
                        while (pos < end) {
                            batch.push_back(g_chat_hub.events[static_cast<std::size_t>(pos - g_chat_hub.base)]);
                            ++pos;
                        }
                    }
                    for (const auto& ev : batch) {
                        const std::string line = "data: " + ev.dump() + "\n\n";
                        if (!sink.write(line.data(), line.size()))
                            return false;
                    }
                    if (batch.empty()) {
                        static const char ping[] = ": keepalive\n\n";
                        if (!sink.write(ping, sizeof(ping) - 1u))
                            return false;
                    }
                }
            });
    });

    server.Post("/v1/chat/consent", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object()) {
                send_json(res, 200, {{"ok", false}, {"error", "invalid JSON body"}});
                return;
            }
        }
        const auto from = pm::security::Party::requester(peer.id);
        if (body.value("cancel", false)) {
            pm::security::cancel_stream_consent_for(from);
            send_json(res, 200, {{"ok", true}});
            return;
        }
        const auto ans = pm::security::resolve_stream_consent_checked(req.body, from);
        if (!ans.ok) {
            const int code = ans.error == pm::security::QuestionError::Forbidden ? 403 : 409;
            send_json(res, code,
                      {{"ok", false},
                       {"error", code == 403 ? "not authorized to answer this consent request"
                                             : "no matching consent request"}});
            return;
        }
        send_json(res, 200, {{"ok", true}});
    });

    server.Post("/v1/chat/ask", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        if (!chat_allowed(peer, arrived_on(req), res))
            return;
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object()) {
                send_json(res, 200, {{"ok", false}, {"error", "invalid JSON body"}});
                return;
            }
        }
        if (body.value("cancel", false)) {
            pm::llm::inquire::cancel_stream_ask();
            send_json(res, 200, {{"ok", true}});
            return;
        }
        if (!pm::llm::inquire::resolve_stream_ask(req.body)) {
            send_json(res, 409, {{"ok", false}, {"error", "no matching ask request"}});
            return;
        }
        send_json(res, 200, {{"ok", true}});
    });

    server.Post("/v1/llm/path-tools/call", [admit](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        const std::string arrived = arrived_on(req);
        if (!chat_allowed(peer, arrived, res))
            return;
        if (!tools_allowed(peer, arrived)) {
            send_json(res, 403, pm::lan::mesh_grant_refusal(peer, "Tools are off for this device."));
            return;
        }
        std::string profile;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            profile = g_profile;
        }
        SharePreset share = share_preset_for_peer(profile, peer.id, pm::lan::peer_is_guest(peer), true, true);
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& e) {
            send_json(res, 400,
                      media::llm::agent::cliopt::openai_error(std::string("invalid JSON: ") + e.what(),
                                                              "invalid_request_error", "invalid_json"));
            return;
        }
        if (!body.contains("name") || !body["name"].is_string()) {
            send_json(res, 400, media::llm::agent::cliopt::openai_error("'name' (string) is required",
                                                                        "invalid_request_error", "missing_name"));
            return;
        }
        const std::string name = body["name"].get<std::string>();
        if (!tool_name_allowed(share, name)) {
            send_json(res, 403, media::llm::agent::cliopt::openai_error(
                                    "tool is not allowed for this share preset: " + name, "invalid_request_error",
                                    "tool_not_allowed"));
            return;
        }
        const nlohmann::json args = body.contains("arguments") && body["arguments"].is_object()
                                        ? body["arguments"]
                                        : nlohmann::json::object();
        InflightGate::Slot slot(g_gate, 180000);
        if (!slot) {
            queue_full(res, slot.expired());
            return;
        }
        std::string live_err;
        bool no_tools = false;
        if (!live_share_for_peer(peer, arrived, share, no_tools, live_err)) {
            send_json(res, 403, pm::lan::mesh_grant_refusal(peer, live_err));
            return;
        }
        if (no_tools || !tools_allowed(peer, arrived) || !tool_name_allowed(share, name)) {
            send_json(res, 403, media::llm::agent::cliopt::openai_error(
                                    "tool is not allowed for this share preset: " + name, "invalid_request_error",
                                    "tool_not_allowed"));
            return;
        }
        pin_profile();
        media::llm::path::set_agent_tool_blocklist(share.disabled_path_tools);
        const media::llm::path::ExecuteResult out = media::llm::path::execute(name, args);
        media::llm::path::clear_agent_tool_blocklist();
        send_json(res, 200, out.envelope);
    });

    server.Post("/v1/chat/completions", [admit, note](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!admit(req, res, peer))
            return;
        const std::string arrived = arrived_on(req);
        if (!chat_allowed(peer, arrived, res))
            return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& e) {
            send_json(res, 400,
                      media::llm::agent::cliopt::openai_error(std::string("invalid JSON: ") + e.what(),
                                                              "invalid_request_error", "invalid_json"));
            return;
        }

        media::llm::agent::cliopt::ParsedChatRequest parsed;
        std::string parse_err;
        if (!media::llm::agent::cliopt::parse_chat_request(body, parsed, parse_err)) {
            send_json(res, 400,
                      media::llm::agent::cliopt::openai_error(parse_err, "invalid_request_error", "invalid_messages"));
            return;
        }

        std::string profile;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            profile = g_profile;
        }
        const bool chat_on = true;
        const bool tools_on = tools_allowed(peer, arrived);
        SharePreset share =
            share_preset_for_peer(profile, peer.id, pm::lan::peer_is_guest(peer), chat_on, tools_on);
        if (!tools_on) {
            share.path_tools = false;
            share.mcp = false;
        }
        bool no_tools = !share.path_tools && !share.mcp;
        const std::string session = media::llm::agent::session_get_or_create(
            media::llm::agent::cliopt::resolve_body_session(
                body, req.has_header("X-Tanit-Session") ? req.get_header_value("X-Tanit-Session") : std::string{}));
        const bool stream = body.value("stream", false);
        note(false, std::string("[phone-chat] turn peer=") + peer.id + " preset=" + share.id
                        + (no_tools ? " tools=off" : " tools=on"));

        if (stream) {
            auto slot = std::make_shared<InflightGate::Slot>(g_gate, 180000);
            if (!*slot) {
                queue_full(res, slot->expired());
                return;
            }
            res.status = 200;
            res.set_header("Cache-Control", "no-cache");
            res.set_header("Connection", "keep-alive");
            res.set_header("X-Tanit-Session", session);
            const std::string peer_id = peer.id;
            res.set_chunked_content_provider(
                "text/event-stream; charset=utf-8",
                [body, parsed, session, slot, peer_id, arrived](size_t, httplib::DataSink& sink) -> bool {
                    bool client_connected = true;
                    media::cli::ScopedTurnClientProbe probe([&]() {
                        if (!client_connected)
                            return false;
                        return !sink.is_writable || sink.is_writable();
                    });
                    auto emit = [&sink, &client_connected](std::string_view wire) -> bool {
                        const bool ok = sink.write(wire.data(), wire.size());
                        if (!ok)
                            client_connected = false;
                        return ok;
                    };
                    auto finish_stream = [&](bool ok) {
                        static const char done[] = "data: [DONE]\n\n";
                        if (!sink.write(done, sizeof(done) - 1u))
                            return false;
                        sink.done();
                        return ok;
                    };
                    pm::lan::Peer live;
                    live.id = peer_id;
                    SharePreset live_share;
                    bool live_no_tools = true;
                    std::string live_err;
                    media::llm::agent::cliopt::TurnOutcome outcome;
                    if (!live_share_for_peer(live, arrived, live_share, live_no_tools, live_err)) {
                        outcome.error = live_err.empty() ? "Chat is off for this device." : live_err;
                    } else {
                        outcome = run_phone_completion(body, parsed, session, live_no_tools, live_share, emit,
                                                       consent_parties_for_peer(live));
                    }
                    if (!outcome.ok) {
                        const std::string line =
                            media::llm::agent::cliopt::sse_data_line(media::llm::agent::cliopt::openai_error(outcome.error));
                        if (!sink.write(line.data(), line.size()))
                            return false;
                    } else {
                        nlohmann::json stop{
                            {"id", outcome.stream_id.empty() ? media::llm::agent::cliopt::openai_completion_id()
                                                             : outcome.stream_id},
                            {"object", "chat.completion.chunk"},
                            {"created", outcome.stream_created != 0 ? outcome.stream_created
                                                                    : media::llm::agent::cliopt::openai_created_unix()},
                            {"model", outcome.model},
                            {"choices", nlohmann::json::array({{{"index", 0},
                                                                {"delta", nlohmann::json::object()},
                                                                {"finish_reason", outcome.finish_reason.empty()
                                                                                      ? "stop"
                                                                                      : outcome.finish_reason}}})},
                            {"usage", media::llm::agent::cliopt::usage_fields(outcome.usage)},
                        };
                        const std::string stop_line = media::llm::agent::cliopt::sse_data_line(stop);
                        if (!sink.write(stop_line.data(), stop_line.size()))
                            return false;
                    }
                    return finish_stream(true);
                });
            return;
        }

        InflightGate::Slot slot(g_gate, 180000);
        if (!slot) {
            queue_full(res, slot.expired());
            return;
        }
        std::string live_err;
        if (!live_share_for_peer(peer, arrived, share, no_tools, live_err)) {
            send_json(res, 403, pm::lan::mesh_grant_refusal(peer, live_err));
            return;
        }
        auto outcome = run_phone_completion(body, parsed, session, no_tools, share, {});
        res.set_header("X-Tanit-Session", session);
        if (!outcome.ok) {
            send_json(res, 500, media::llm::agent::cliopt::openai_error(outcome.error));
            return;
        }
        send_json(res, 200, media::llm::agent::cliopt::completion_success_json(outcome));
    });
}

} // namespace pm::node
