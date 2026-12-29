// Desktop node: GPT-Live session. Realtime stays on /v1/realtime.
#include "node_internal.hpp"

#include "constants.hpp"
#include "llm/gpt_live_session.hpp"
#include "llm/agent_runner_log.hpp"
#if defined(FEATURE_VIDEO) && FEATURE_VIDEO
#include "pm/video/capture.hpp"
#include "pm/video/screen.hpp"
#endif
#if defined(_WIN32) && defined(FEATURE_ASSISTANT) && FEATURE_ASSISTANT
#include "video/video_picker_input_spec.hpp"
#include "core/host_backends.hpp"
#include "inspect/inspect.hpp"
#include <objbase.h>

namespace {
struct LivePickBackend {
    LivePickBackend()
    {
        auto table = pm::host_backends::get();
        if (!table.pick_window) {
            table.pick_window = &media::win::inspect::pick_window;
            pm::host_backends::set(table);
        }
    }
} g_live_pick_backend;
} // namespace
#endif

namespace media_cli {
namespace node_detail {

struct LiveHub {
    std::mutex mu;
    std::condition_variable cv;
    std::vector<nlohmann::json> events;
    std::uint64_t base = 0;
    std::uint64_t epoch = 0;
    bool closed = false;
    bool running = false;
};

LiveHub g_live;

void live_emit(std::uint64_t epoch, const char* method, nlohmann::json args)
{
    {
        std::lock_guard lock(g_live.mu);
        if (epoch != g_live.epoch)
            return;
        if (g_live.events.size() >= 4000) {
            g_live.events.erase(g_live.events.begin(), g_live.events.begin() + 1000);
            g_live.base += 1000;
        }
        g_live.events.push_back({{"method", method}, {"args", std::move(args)}});
    }
    g_live.cv.notify_all();
}

void live_close(std::uint64_t epoch)
{
    {
        std::lock_guard lock(g_live.mu);
        if (epoch == g_live.epoch) {
            g_live.closed = true;
            g_live.running = false;
        }
    }
    g_live.cv.notify_all();
}

std::string live_base64(const std::vector<std::uint8_t>& bytes)
{
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    for (size_t i = 0; i < bytes.size(); i += 3) {
        const unsigned int b0 = bytes[i];
        const unsigned int b1 = i + 1 < bytes.size() ? bytes[i + 1] : 0;
        const unsigned int b2 = i + 2 < bytes.size() ? bytes[i + 2] : 0;
        const unsigned int n = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(table[(n >> 18) & 63]);
        out.push_back(table[(n >> 12) & 63]);
        out.push_back(i + 1 < bytes.size() ? table[(n >> 6) & 63] : '=');
        out.push_back(i + 2 < bytes.size() ? table[n & 63] : '=');
    }
    return out;
}

std::vector<std::uint8_t> live_decode_base64(std::string_view in)
{
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    int acc = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ')
            continue;
        const int v = val(c);
        if (v < 0)
            continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xff));
        }
    }
    return out;
}

nlohmann::json live_catalog()
{
    nlohmann::json cameras = nlohmann::json::array();
    nlohmann::json screens = nlohmann::json::array();
    nlohmann::json windows = nlohmann::json::array();
#if defined(FEATURE_VIDEO) && FEATURE_VIDEO
    for (const auto& device : pm::video::enumerate_capture_devices()) {
        cameras.push_back({
            {"id", device.name},
            {"label", device.name},
            {"kind", "camera"},
        });
    }
    for (const auto& monitor : pm::video::ScreenSource::enumerate_monitors()) {
        std::string label = "Monitor " + std::to_string(monitor.index);
        if (monitor.is_primary)
            label += " (primary)";
        screens.push_back({
            {"id", "screen:" + std::to_string(monitor.index)},
            {"label", label},
            {"kind", "screen"},
        });
    }
    int window_count = 0;
    for (const auto& window : pm::video::ScreenSource::enumerate_windows()) {
        if (window_count >= 24)
            break;
        const auto hwnd = reinterpret_cast<std::uintptr_t>(window.hwnd);
        windows.push_back({
            {"id", "screen:0:hwnd=" + std::to_string(hwnd)},
            {"label", window.title.empty() ? ("Window " + std::to_string(hwnd)) : window.title},
            {"kind", "window"},
        });
        ++window_count;
    }
#endif
    return {{"cameras", cameras}, {"screens", screens}, {"windows", windows}};
}

nlohmann::json live_status_body()
{
    const auto path = media::llm::gpt_live::status_path();
    std::ifstream in(path);
    if (!in)
        return nlohmann::json::object();
    try {
        nlohmann::json body;
        in >> body;
        return body.is_object() ? body : nlohmann::json::object();
    } catch (...) {
        return nlohmann::json::object();
    }
}

media::llm::gpt_live::Request live_request_from(const nlohmann::json& body,
                                               const AgentServerOptions& opt)
{
    media::runtime_settings::ChatProviderSettings chat{};
    std::string cerr;
    media::runtime_settings::load_chat_provider(chat, cerr);

    media::llm::gpt_live::Request req;
    const bool live_router_ok = chat.router == "openai" || chat.router == "tanit" || chat.router == "custom";
    const std::string router = !chat.live_router.empty()
        ? chat.live_router
        : (live_router_ok ? chat.router : std::string(pm::llm::k_default_live_router));
    media::runtime_settings::merge_provider_credentials(router, false, req.api_key, req.base_url);
    req.model = !chat.live_model.empty()
        ? chat.live_model
        : ((router == "tanit" || router == "pixlwiz")
            ? std::string(pm::llm::k_default_live_model_tanit)
            : std::string(pm::llm::k_default_live_model));
    req.voice = !chat.live_voice.empty() ? chat.live_voice : chat.realtime_voice;
    req.delegation = "client";
    req.speech_eagerness = chat.live_speech_eagerness.empty()
        ? std::string(pm::llm::k_default_live_speech_eagerness)
        : chat.live_speech_eagerness;
    req.idle_timeout_s = body.value("standby", false)
        ? (chat.live_idle_timeout_s > 0 ? chat.live_idle_timeout_s : 15)
        : chat.live_idle_timeout_s;
    req.video_input = body.value("video_input", std::string{});
    req.video_on = body.value("video_on", false) && !req.video_input.empty();
    req.audio_source = "mic";
    req.chat_session_id = body.value("chat_session_id", std::string{});
    req.call_id = body.value("call_id", std::string{});

    media::llm::agent::launch::AgentLaunchSpec brain_spec;
    brain_spec.router = opt.router;
    brain_spec.model = opt.model;
    brain_spec.api_key = opt.api_key;
    brain_spec.base_url = opt.base_url;
    if (!body.value("preset", opt.preset).empty())
        brain_spec.preset = body.value("preset", opt.preset);
    brain_spec.api_mode = "responses";
    std::string berr;
    if (media::llm::agent::launch::resolve_agent_launch(brain_spec, req.launch_resolved, berr)) {
        req.brain = req.launch_resolved.provider;
        req.launch_spec = std::move(brain_spec);
        req.launch_resolved_ok = true;
    }
    return req;
}

void register_live_routes(httplib::Server& svr, const AgentServerOptions& opt,
                          const AuthFn& require_v1_auth)
{
#if !defined(FEATURE_GPT_LIVE) || !FEATURE_GPT_LIVE
    auto unavailable = [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        res.status = 501;
        res.set_content(nlohmann::json{{"ok", false}, {"error", "GPT-Live is not built into this binary"}}.dump(),
                        "application/json");
    };
    svr.Get("/v1/live/sources", unavailable);
    svr.Get("/v1/live/status", unavailable);
    svr.Get("/v1/live/events", unavailable);
    svr.Post("/v1/live/start", unavailable);
    svr.Post("/v1/live/stop", unavailable);
    svr.Post("/v1/live/mute", unavailable);
    svr.Post("/v1/live/video", unavailable);
    svr.Post("/v1/live/preview", unavailable);
    svr.Post("/v1/live/pick", unavailable);
    svr.Post("/v1/live/frame", unavailable);
    (void)opt;
    return;
#else
    svr.Get("/v1/live/sources", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body = live_catalog();
        body["ok"] = true;
        res.status = 200;
        res.set_content(body.dump(), "application/json");
    });

    svr.Get("/v1/live/status", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body = live_status_body();
        body["ok"] = true;
        res.status = 200;
        res.set_content(body.dump(), "application/json");
    });

    svr.Post("/v1/live/preview", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const auto body = media::json::parse_object_or(req.body);
        const std::string spec = body.value("id", std::string{});
        std::string image;
#if defined(FEATURE_VIDEO) && FEATURE_VIDEO
        if (!spec.empty() && spec != "chrome:tab" && spec != "tab:current") {
            try {
                pm::video::VideoFrame frame;
                if (spec.rfind("screen", 0) == 0) {
                    std::string err;
                    frame = pm::video::capture_still_screen(spec, err);
                } else {
                    frame = pm::video::capture_still(spec, 320, 180, 2500);
                }
                if (frame.width > 0) {
                    const auto jpeg = pm::video::encode_jpeg(frame, 70);
                    if (!jpeg.empty())
                        image = "data:image/jpeg;base64," + live_base64(jpeg);
                }
            } catch (...) {
            }
        }
#endif
        res.status = 200;
        res.set_content(nlohmann::json{{"ok", true}, {"id", spec}, {"image", image}}.dump(),
                        "application/json");
    });

    svr.Post("/v1/live/pick", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body{{"ok", false}, {"cancelled", true}};
#if defined(_WIN32) && defined(FEATURE_ASSISTANT) && FEATURE_ASSISTANT
        const HRESULT coi = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        const bool need_uninit = (coi == S_OK || coi == S_FALSE);
        const auto pick = pm::video::pick_live_video_input();
        if (need_uninit)
            ::CoUninitialize();
        if (!pick.error.empty()) {
            body["error"] = pick.error;
        } else if (!pick.cancelled) {
            body = {
                {"ok", true},
                {"cancelled", false},
                {"id", pick.spec},
                {"label", pick.label},
                {"kind", pick.kind},
            };
        } else {
            body["ok"] = true;
        }
#else
        body["error"] = "window picker requires Windows assistant";
#endif
        res.status = 200;
        res.set_content(body.dump(), "application/json");
    });

    svr.Post("/v1/live/frame", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const auto body = media::json::parse_object_or(req.body);
        std::string image = body.value("image", std::string{});
        const auto comma = image.find(',');
        if (comma != std::string::npos)
            image = image.substr(comma + 1);
        if (image.size() > 3 * 1024 * 1024) {
            res.status = 400;
            res.set_content(nlohmann::json{{"ok", false}, {"error", "tab frame is too large"}}.dump(),
                            "application/json");
            return;
        }
        const auto bytes = live_decode_base64(image);
        std::string err;
        const int rc = media::llm::gpt_live::push_tab_frame(
            bytes.data(), bytes.size(), err,
            body.value("call_id", std::string{}),
            body.value("generation", 0ull),
            body.value("seq", 0ull));
        res.status = rc == 0 ? 200 : 400;
        res.set_content(nlohmann::json{
            {"ok", rc == 0},
            {"error", err},
            {"generation", media::llm::gpt_live::tab_share_generation()},
            {"call_id", media::llm::gpt_live::active_call_id()},
        }.dump(), "application/json");
    });

    svr.Post("/v1/live/start", [require_v1_auth, &opt](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        media::llm::gpt_live::Request request;
        try {
            const auto body = media::json::parse_object_or(req.body);
            request = live_request_from(body, opt);
        } catch (const std::exception& ex) {
            res.status = 400;
            res.set_content(nlohmann::json{{"ok", false}, {"error", ex.what()}}.dump(),
                            "application/json");
            return;
        }
        if (request.api_key.empty()) {
            res.status = 400;
            res.set_content(nlohmann::json{{"ok", false}, {"error", "no Live API key"}}.dump(),
                            "application/json");
            return;
        }
        std::uint64_t epoch = 0;
        {
            std::lock_guard lock(g_live.mu);
            if (g_live.running) {
                const auto status = live_status_body();
                res.status = 409;
                res.set_content(nlohmann::json{
                    {"ok", false},
                    {"error", "GPT-Live is already running"},
                    {"call_id", status.value("call_id", std::string{})},
                    {"session", status.value("session", std::string{})},
                }.dump(), "application/json");
                return;
            }
            ++g_live.epoch;
            g_live.events.clear();
            g_live.base = 0;
            g_live.closed = false;
            g_live.running = true;
            epoch = g_live.epoch;
        }
        g_live.cv.notify_all();
        if (request.call_id.empty())
            request.call_id = "node-" + std::to_string(epoch);
        std::string reserve_err;
        if (media::llm::gpt_live::begin_call(request.call_id, reserve_err) != 0) {
            live_close(epoch);
            res.status = 409;
            res.set_content(nlohmann::json{
                {"ok", false},
                {"error", reserve_err.empty() ? "GPT-Live is already running" : reserve_err},
                {"call_id", media::llm::gpt_live::active_call_id()},
            }.dump(), "application/json");
            return;
        }
        const std::string started_call = request.call_id;

        logger::debug(std::string("live start model=") + request.model
                      + " video=" + (request.video_on ? "on" : "off")
                      + " source=" + (request.video_input.empty() ? "(none)" : request.video_input));

        request.on_transcript = [epoch](media::llm::gpt_live::TranscriptEvent kind, const std::string& text) {
            using Event = media::llm::gpt_live::TranscriptEvent;
            if (kind == Event::UserDelta || kind == Event::UserDone) {
                live_emit(epoch, "liveUserTranscript", nlohmann::json::array({text, kind == Event::UserDone}));
                return;
            }
            if (kind == Event::AssistantDelta) {
                live_emit(epoch, "liveTranscriptDelta", nlohmann::json::array({text}));
                return;
            }
            live_emit(epoch, "liveResponseDone", nlohmann::json::array());
        };
        request.on_agent_started = [epoch](const std::string& call_id, const std::string& goal) {
            std::string name = goal;
            const auto cut = name.find('\n');
            if (cut != std::string::npos)
                name.resize(cut);
            if (name.size() > 64)
                name.resize(64);
            if (name.empty())
                name = "live task";
            live_emit(epoch, "agentStarted", nlohmann::json::array({
                {{"id", call_id}, {"name", name}, {"display_name", name}, {"instruction", goal}},
            }));
            live_emit(epoch, "appendText", nlohmann::json::array({
                {{"role", "tool"}, {"text", std::string("[agent] handover → ") + name}},
            }));
        };
        request.on_agent_event = [epoch](const media::llm::agent::Event& e) {
            using K = media::llm::agent::Event::Kind;
            if (e.kind == K::ToolCall) {
                live_emit(epoch, "appendText", nlohmann::json::array({
                    {{"role", "tool"},
                     {"text", std::string("[agent] ⚡ ") + e.tool_name},
                     {"toolRunning", true}},
                }));
                return;
            }
            if (e.kind == K::ToolResult) {
                live_emit(epoch, "appendText", nlohmann::json::array({
                    {{"role", "tool"},
                     {"text", std::string("[agent] ⚡ ") + e.tool_name
                          + media::llm::agent::format_agent_tool_result_status(e.payload)}},
                }));
                return;
            }
            if (e.kind == K::Thinking && !e.text.empty()) {
                live_emit(epoch, "appendText", nlohmann::json::array({
                    {{"role", "tool"}, {"text", std::string("[agent] 💭 ") + e.text}},
                }));
                return;
            }
            if (e.kind == K::AssistantText && !e.text.empty()) {
                live_emit(epoch, "appendText", nlohmann::json::array({
                    {{"role", "assistant"}, {"text", std::string("[agent] ") + e.text}},
                }));
            }
        };
        request.on_agent_done = [epoch](const std::string& call_id, bool ok, const std::string& error) {
            live_emit(epoch, "agentDone", nlohmann::json::array({call_id, ok, error}));
        };

        try {
            std::thread([epoch, started_call, request = std::move(request), consent_ui = opt.consent_ui,
                         consent_owner = opt.consent_owner]() mutable {
                try {
#if defined(PM_CLI_CONSENT_UI) && PM_CLI_CONSENT_UI
                    pm::security::ConsentSurfaceScope consent(
                        consent_ui.empty() ? std::string("auto-deny") : consent_ui, consent_owner);
#else
                    (void)consent_ui;
                    (void)consent_owner;
#endif
                    std::atomic<bool> watching{true};
                    std::thread watcher([epoch, started_call, &watching]() {
                        bool announced = false;
                        std::string last_video;
                        bool last_muted = false;
                        std::uint64_t last_generation = 0;
                        bool have_state = false;
                        while (watching.load()) {
                            const auto body = live_status_body();
                            const std::string seen = body.value("call_id", std::string{});
                            if (body.value("active", false) && seen == started_call
                                && body.value("state", std::string{}) == "connected") {
                                if (!announced) {
                                    announced = true;
                                    live_emit(epoch, "liveReady", nlohmann::json::array({
                                        {{"call_id", seen},
                                         {"session", body.value("session", std::string{})},
                                         {"tab_generation", body.value("tab_generation", 0ull)}},
                                    }));
                                }
                                const std::string video = body.value("video", std::string{"off"});
                                const bool muted = body.value("muted", false);
                                const std::uint64_t generation = body.value("tab_generation", 0ull);
                                if (!have_state || video != last_video || muted != last_muted
                                    || generation != last_generation) {
                                    have_state = true;
                                    last_video = video;
                                    last_muted = muted;
                                    last_generation = generation;
                                    live_emit(epoch, "liveState", nlohmann::json::array({
                                        {{"video", video == "on"}, {"muted", muted},
                                         {"call_id", seen},
                                         {"tab_generation", generation}},
                                    }));
                                }
                            }
                            std::this_thread::sleep_for(std::chrono::milliseconds(150));
                        }
                    });
                    std::string err;
                    int rc = 1;
                    try {
                        rc = media::llm::gpt_live::run(request, err);
                    } catch (const std::exception& ex) {
                        err = ex.what();
                    } catch (...) {
                        err = "GPT-Live worker failed";
                    }
                    watching.store(false);
                    if (watcher.joinable())
                        watcher.join();
                    if (rc != 0 && !err.empty())
                        live_emit(epoch, "liveError", nlohmann::json::array({err}));
                    live_emit(epoch, "liveDone", nlohmann::json::array());
                    live_close(epoch);
                } catch (...) {
                    live_emit(epoch, "liveError", nlohmann::json::array({"GPT-Live worker failed"}));
                    live_emit(epoch, "liveDone", nlohmann::json::array());
                    live_close(epoch);
                }
            }).detach();
        } catch (...) {
            media::llm::gpt_live::abandon_call(started_call);
            live_close(epoch);
            res.status = 500;
            res.set_content(nlohmann::json{{"ok", false}, {"error", "could not start GPT-Live"}}.dump(),
                            "application/json");
            return;
        }

        res.status = 200;
        res.set_content(nlohmann::json{{"ok", true}, {"call_id", started_call}}.dump(), "application/json");
    });

    auto live_call_matches = [](const nlohmann::json& body, httplib::Response& res) -> bool {
        const std::string want = media::llm::gpt_live::active_call_id();
        const std::string got = body.value("call_id", std::string{});
        if (want.empty() || got.empty() || got != want) {
            res.status = 409;
            res.set_content(nlohmann::json{
                {"ok", false},
                {"error", "GPT-Live call id does not match"},
                {"call_id", want},
            }.dump(), "application/json");
            return false;
        }
        return true;
    };

    svr.Post("/v1/live/stop", [require_v1_auth, live_call_matches](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const auto body = media::json::parse_object_or(req.body);
        if (!live_call_matches(body, res))
            return;
        std::string err;
        const int rc = media::llm::gpt_live::request_stop(err);
        res.status = rc == 0 ? 200 : 500;
        res.set_content(nlohmann::json{{"ok", rc == 0}, {"error", err}}.dump(), "application/json");
    });

    svr.Post("/v1/live/mute", [require_v1_auth, live_call_matches](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const auto body = media::json::parse_object_or(req.body);
        if (!live_call_matches(body, res))
            return;
        std::string err;
        const int rc = media::llm::gpt_live::request_mute(body.value("muted", false) ? "on" : "off", err);
        res.status = rc == 0 ? 200 : 500;
        res.set_content(nlohmann::json{{"ok", rc == 0}, {"error", err}}.dump(), "application/json");
    });

    svr.Post("/v1/live/video", [require_v1_auth, live_call_matches](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const auto body = media::json::parse_object_or(req.body);
        if (!live_call_matches(body, res))
            return;
        std::string err;
        const int rc = media::llm::gpt_live::request_video(body.value("video", std::string{}),
                                                           body.value("input", std::string{}), err);
        res.status = rc == 0 ? 200 : 500;
        res.set_content(nlohmann::json{
            {"ok", rc == 0},
            {"error", err},
            {"generation", media::llm::gpt_live::tab_share_generation()},
            {"call_id", media::llm::gpt_live::active_call_id()},
        }.dump(), "application/json");
    });

    svr.Get("/v1/live/events", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const std::uint64_t epoch = [&] {
            std::lock_guard lock(g_live.mu);
            return g_live.epoch;
        }();
        res.set_chunked_content_provider(
            "text/event-stream; charset=utf-8",
            [epoch](size_t, httplib::DataSink& sink) -> bool {
                std::uint64_t pos = 0;
                for (;;) {
                    std::vector<nlohmann::json> batch;
                    bool done = false;
                    bool superseded = false;
                    {
                        std::unique_lock lock(g_live.mu);
                        g_live.cv.wait_for(lock, std::chrono::seconds(15), [&] {
                            return g_live.epoch != epoch || g_live.closed
                                || (g_live.base + g_live.events.size()) > pos;
                        });
                        if (g_live.epoch != epoch)
                            superseded = true;
                        else {
                            if (pos < g_live.base)
                                pos = g_live.base;
                            const std::uint64_t end = g_live.base + g_live.events.size();
                            while (pos < end) {
                                batch.push_back(g_live.events[static_cast<size_t>(pos - g_live.base)]);
                                ++pos;
                            }
                            done = g_live.closed && pos >= end;
                        }
                    }
                    if (superseded)
                        return false;
                    for (const auto& ev : batch) {
                        const std::string line = "data: " + ev.dump() + "\n\n";
                        if (!sink.write(line.data(), line.size()))
                            return false;
                    }
                    if (done) {
                        sink.done();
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
#endif
}

} // namespace node_detail
} // namespace media_cli
