#include "pm/node/desktop_run.hpp"

#include "pm/node/agent_forward.hpp"
#include "pm/node/lan_gate.hpp"
#include "pm/server/vfs.hpp"

#include "core/cli_cancel.hpp"
#include "fs/path_sanitizer.hpp"
#include "lan/tanit_lan.hpp"
#include "logging/logger.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

namespace pm::node {
namespace {

nlohmann::json payload_error(std::size_t limit)
{
    std::string message = "request body exceeds " + std::to_string(limit) + " bytes";
    if (limit == 500u * 1024u * 1024u)
        message = "request body exceeds 500 MiB";
    return nlohmann::json{{"error",
                           {{"message", std::move(message)},
                            {"type", "invalid_request_error"},
                            {"code", "agent_error"},
                            {"param", nullptr}}}};
}

bool process_alive(std::int64_t pid)
{
    if (pid <= 0)
        return false;
#if defined(_WIN32)
    HANDLE handle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                  static_cast<DWORD>(pid));
    if (!handle)
        return false;
    DWORD code = 0;
    const BOOL ok = ::GetExitCodeProcess(handle, &code);
    ::CloseHandle(handle);
    return ok && code == STILL_ACTIVE;
#else
    return ::kill(static_cast<pid_t>(pid), 0) == 0;
#endif
}

// A leftover node or agent still registered on this HTTP port. Binding again
// is allowed by SO_REUSEADDR, and the two hop secrets then answer 400 and 401.
std::string listener_already_serving(int port)
{
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    const std::string suffix = ":" + std::to_string(port);
#if defined(_WIN32)
    const auto self = static_cast<std::int64_t>(::GetCurrentProcessId());
#else
    const auto self = static_cast<std::int64_t>(::getpid());
#endif
    for (const auto& inst : media::cmd_ipc::list_instances()) {
        if (inst.pid == 0 || inst.pid == self || !process_alive(inst.pid))
            continue;
        if (inst.kind != media::cmd_ipc::ProcessKind::Node
            && inst.kind != media::cmd_ipc::ProcessKind::LlmAgent)
            continue;
        if (inst.label.size() < suffix.size()
            || inst.label.compare(inst.label.size() - suffix.size(), suffix.size(), suffix) != 0)
            continue;
        return std::string(media::cmd_ipc::kind_str(inst.kind)) + " pid "
            + std::to_string(inst.pid);
    }
#else
    (void)port;
#endif
    return {};
}

// One profile, one node. The label is `node <installation id> :<http port>`.
// A second port for the same id is the same listener, not a second device.
std::string node_profile_busy(const std::string& device_id)
{
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    if (device_id.empty())
        return {};
    const std::string prefix = "node " + device_id + " ";
#if defined(_WIN32)
    const auto self = static_cast<std::int64_t>(::GetCurrentProcessId());
#else
    const auto self = static_cast<std::int64_t>(::getpid());
#endif
    for (const auto& inst : media::cmd_ipc::list_instances()) {
        if (inst.pid == 0 || inst.pid == self || !process_alive(inst.pid))
            continue;
        if (inst.kind != media::cmd_ipc::ProcessKind::Node)
            continue;
        if (inst.label.compare(0, prefix.size(), prefix) != 0)
            continue;
        return "node pid " + std::to_string(inst.pid);
    }
#else
    (void)device_id;
#endif
    return {};
}

std::string advertisement_caps(const pm::server::ListenOptions& options, const DesktopHooks& hooks)
{
    std::string caps;
    auto add = [&](const char* name, bool on) {
        if (!on)
            return;
        if (!caps.empty())
            caps += ",";
        caps += name;
    };
    add("vfs", options.features.vfs);
    add("audio", options.features.audio);
    add("video", options.features.video);
    add("wake", options.features.wake);
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    if (hooks.process_kind == media::cmd_ipc::ProcessKind::LlmAgent)
        add("agent", true);
#else
    (void)hooks;
#endif
    if (caps.empty())
        caps = "vfs";
    return caps;
}

// The public TLS port is not the HTTP port plus one. An explicit `--lan-port`
// is the only candidate. With none, the last port this process bound is tried,
// then the port that process owns: 8093 for the node, 8091 for the agent.
int tls_fallback(const DesktopHooks& hooks, int http_port)
{
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    if (hooks.process_kind == media::cmd_ipc::ProcessKind::Node)
        return 8093;
    if (hooks.process_kind == media::cmd_ipc::ProcessKind::LlmAgent)
        return 8091;
#else
    (void)hooks;
#endif
    return http_port == 8092 ? 8093 : 8091;
}

} // namespace

int run_desktop(const pm::server::ListenOptions& options, DesktopHooks hooks)
{
    using media_cli::node_detail::g_lan;
    const std::string& prefix = hooks.fail_prefix;
    std::unique_ptr<media_cli::lan::Service> lan_service;
    if (options.lan) {
        lan_service = std::make_unique<media_cli::lan::Service>();
        std::string lan_err;
        if (!lan_service->prepare(options.lan_name, lan_err)) {
            std::cerr << prefix << ": " << lan_err << "\n";
            return 1;
        }
        g_lan = lan_service.get();
    }
    if (hooks.starting)
        hooks.starting();

    const int http_workers = options.http_workers;
    auto svr = std::make_shared<httplib::Server>();
    const std::size_t payload_max = options.payload_max;
    // Allow streamed `PUT /v1/vfs/write` up to the VFS write cap; other routes
    // keep the normal JSON payload ceiling.
    const auto payload_ceiling =
        (std::max)(static_cast<std::uint64_t>(payload_max), media_cli::k_vfs_write_max_bytes);
    svr->set_payload_max_length(static_cast<size_t>(payload_ceiling));
    svr->set_pre_routing_handler([payload_max](const httplib::Request& req, httplib::Response& res) {
        if (!req.has_header("Content-Length"))
            return httplib::Server::HandlerResponse::Unhandled;
        const auto len = req.get_header_value_u64("Content-Length");
        const bool vfs_write =
            req.method == "PUT" && req.path.rfind("/v1/vfs/write", 0) == 0;
        const auto max =
            vfs_write ? media_cli::k_vfs_write_max_bytes : static_cast<std::uint64_t>(payload_max);
        if (len <= max)
            return httplib::Server::HandlerResponse::Unhandled;
        res.status = 413;
        res.set_content(payload_error(payload_max).dump(), "application/json");
        return httplib::Server::HandlerResponse::Handled;
    });
    svr->new_task_queue = [http_workers] {
        return new httplib::ThreadPool(static_cast<size_t>(http_workers));
    };
    if (hooks.mount)
        hooks.mount(*svr);

    std::string ad_slot = "agent";
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    if (hooks.process_kind == media::cmd_ipc::ProcessKind::Node)
        ad_slot = "node";
#endif
    if (lan_service) {
        lan_service->set_advertisement(ad_slot, advertisement_caps(options, hooks), true);
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
        if (ad_slot == "node") {
            const std::string id = lan_service->info().id;
            if (!id.empty()) {
                hooks.label = "node " + id + " :" + std::to_string(options.port);
                if (const std::string busy = node_profile_busy(id); !busy.empty()) {
                    std::cerr << prefix << ": this profile is already served by " << busy << "\n";
                    g_lan = nullptr;
                    return 1;
                }
            }
        }
#endif
    }

    if (const std::string occupied = listener_already_serving(options.port); !occupied.empty()) {
        std::cerr << prefix << ": " << options.host << ":" << options.port
                  << " is already served by " << occupied << "\n";
        g_lan = nullptr;
        return 1;
    }

    const std::string http_host = options.lan ? std::string("127.0.0.1") : options.host;
    if (!svr->bind_to_port(http_host, options.port)) {
        std::cerr << prefix << ": could not bind " << http_host << ":" << options.port << "\n";
        g_lan = nullptr;
        return 1;
    }

    struct AgentHttp {
        bool armed = false;
        ~AgentHttp()
        {
            if (armed)
                clear_agent_http();
        }
    } agent_http;
    if (ad_slot == "agent") {
        publish_agent_http(options.port);
        agent_http.armed = true;
    }

#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    media::cmd_ipc::InstanceServer ipc_server;
    ipc_server.set_stop_hook([] { media::cli::request_cancel(); });
    // The IPC socket is local admin. HTTP loopback is not. `pair` opens a ticket
    // without the serve key; a hopped or credential-less HTTP call cannot.
    ipc_server.add_handler([&](const nlohmann::json& req) {
        const std::string action = req.value("action", std::string{});
        if (action == "grant.set" || action == "pair.revoke" || action == "pair.apply"
            || action == "pair.rename" || action == "pair.forget" || action == "pair.repair") {
            std::string reply;
            std::string err;
            if (!media_cli::lan::owner_pair_edit(req.dump(), reply, err)) {
                return nlohmann::json{{"type", "error"},
                                      {"ok", false},
                                      {"error", err.empty() ? "the edit was rejected" : err}};
            }
            nlohmann::json parsed = nlohmann::json::parse(reply, nullptr, false);
            if (!parsed.is_object())
                parsed = nlohmann::json::object();
            parsed["type"] = action;
            parsed["ok"] = true;
            return parsed;
        }
        if (action != "pair")
            return nlohmann::json();
        if (!lan_service)
            return nlohmann::json{{"type", "error"}, {"error", "LAN pairing is off"}};
        std::vector<std::string> scopes = options.pair_scopes;
        if (req.contains("scopes") && req["scopes"].is_string()) {
            std::vector<std::string> asked;
            std::string scope_err;
            if (media_cli::lan::parse_scopes(req["scopes"].get<std::string>(), asked, scope_err))
                scopes = std::move(asked);
        }
        if (scopes.empty() && pm::server::scope_enabled(options.features, "files"))
            scopes.emplace_back("files");
        std::vector<std::string> offered;
        for (const auto& scope : scopes) {
            if (pm::server::scope_enabled(options.features, scope))
                offered.push_back(scope);
        }
        if (offered.empty())
            return nlohmann::json{{"type", "error"}, {"error", "no pairing scope is enabled"}};
        media_cli::lan::PairingTicket ticket;
        std::string err;
        const auto preferred_host = req.value("pairHost", std::string{});
        const auto pair_kind = req.value("pairKind", std::string{});
        const bool guest = pair_kind == "guest" || pair_kind == "chat" || pair_kind == "web";
        const bool opened = guest ? lan_service->open_guest_pairing(300, ticket, err, preferred_host)
                                  : lan_service->open_pairing(offered, 300, ticket, err, preferred_host);
        if (!opened) {
            return nlohmann::json{{"type", "error"},
                                  {"error", err.empty() ? "could not open a ticket" : err}};
        }
        ticket.image_path = lan_service->reveal_qr(ticket, false);
        const media_cli::lan::PublicInfo pub = lan_service->info();
        const std::string fingerprint = ticket.fingerprint_colon.empty()
            ? ticket.fingerprint : ticket.fingerprint_colon;
        auto addresses = nlohmann::json::array();
        for (const auto& address : ticket.addresses)
            addresses.push_back({{"host", address.host}, {"adapter", address.adapter}});
        return nlohmann::json{{"type", "pair"},
                              {"addresses", std::move(addresses)},
                              {"ok", true},
                              {"uri", ticket.uri},
                              {"expires_at", ticket.expires_at},
                              {"scopes", ticket.scopes},
                              {"image", ticket.image_path},
                              {"host", ticket.host},
                              {"port", ticket.port},
                              {"fingerprint", fingerprint},
                              {"name", pub.name},
                              {"pairKind", guest ? "guest" : "native"}};
    });
    if (hooks.attach_ipc)
        hooks.attach_ipc(ipc_server);
    std::error_code cwd_ec;
    std::string cwd = media::path::path_to_utf8(std::filesystem::current_path(cwd_ec));
    if (cwd.empty())
        cwd = ".";
    std::string ipc_err;
    if (!ipc_server.start(hooks.process_kind, cwd, ipc_err, hooks.label)) {
        const std::string lead = hooks.ipc_skip_prefix.empty()
            ? prefix + ": activity registration skipped: "
            : hooks.ipc_skip_prefix;
        logger::info(lead + ipc_err);
    }
#endif

    std::thread server_thread([svr] { (void)svr->listen_after_bind(); });

    if (lan_service) {
        bool hold_public = true;
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
        if (ad_slot == "agent") {
            const std::string id = lan_service->info().id;
            if (!id.empty() && !node_profile_busy(id).empty()) {
                hold_public = false;
                std::cout << prefix << ": the network node is the public listener\n" << std::flush;
            }
        }
#endif
        std::vector<int> tls_candidates;
        if (hold_public && options.lan_port > 0) {
            tls_candidates.push_back(options.lan_port);
        } else if (hold_public) {
            const int last = lan_service->last_bound_port(ad_slot);
            const int fallback = tls_fallback(hooks, options.port);
            if (last > 0 && last != options.port)
                tls_candidates.push_back(last);
            if (fallback > 0 && fallback != options.port
                && std::find(tls_candidates.begin(), tls_candidates.end(), fallback) == tls_candidates.end())
                tls_candidates.push_back(fallback);
        }
        std::string lan_err;
        bool listening = false;
        if (hold_public && tls_candidates.empty())
            lan_err = "no TLS port is configured";
        for (const int tls_port : tls_candidates) {
            lan_err.clear();
            if (tls_port > 65535) {
                lan_err = "LAN TLS port must differ from the HTTP port";
                continue;
            }
            if (lan_service->listen(http_host, options.port, tls_port, lan_err)) {
                listening = true;
                break;
            }
        }
        if (hold_public && !listening) {
            std::cerr << prefix << ": "
                      << (lan_err.empty() ? "could not start LAN discovery" : lan_err) << "\n";
            if (hooks.stopping)
                hooks.stopping();
            svr->stop();
            if (server_thread.joinable())
                server_thread.join();
            g_lan = nullptr;
            return 1;
        }
        if (listening) {
        const media_cli::lan::PublicInfo info = lan_service->info();
        std::cout << "Tanit LAN\n"
                  << "  name: " << info.name << "\n"
                  << "  tls:  "
                  << (info.addresses.empty() ? std::string(info.name) : info.addresses.front())
                  << ":" << info.tls_port << "\n";
        if (info.addresses.size() > 1) {
            std::cout << "  also:";
            for (size_t i = 1; i < info.addresses.size(); ++i)
                std::cout << " " << info.addresses[i];
            std::cout << "\n";
        }
        std::cout << "  fingerprint: " << info.fingerprint_colon << "\n"
                  << "  mdns: " << (info.mdns ? "_tanit._tcp" : "unavailable — type the address")
                  << "\n"
                  << "  trust the fingerprint, not the advertised name\n"
                  << std::flush;
        if (options.pair_on_start) {
            media_cli::lan::PairingTicket ticket;
            std::string pair_err;
            if (!lan_service->open_pairing(options.pair_scopes, 300, ticket, pair_err)) {
                std::cerr << prefix << ": " << pair_err << "\n";
            } else {
                ticket.image_path = lan_service->reveal_qr(ticket);
                std::cout << "\nPair phone (one-time, expires " << ticket.expires_at << ")\n"
                          << "  scopes:";
                for (const auto& scope : ticket.scopes)
                    std::cout << " " << scope;
                std::cout << "\n  pairing window opened\n";
                if (!ticket.qr_error.empty())
                    std::cout << "  QR: " << ticket.qr_error << "\n";
                std::cout << std::flush;
            }
        }
        }
    }

    if (hooks.banner)
        hooks.banner(std::cout);

    while (!media::cli::cancel_requested())
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (lan_service)
        lan_service->stop();
    if (hooks.stopping)
        hooks.stopping();
    svr->stop();
    if (server_thread.joinable())
        server_thread.join();
    g_lan = nullptr;
    return 0;
}

} // namespace pm::node
