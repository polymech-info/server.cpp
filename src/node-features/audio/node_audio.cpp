// Desktop node: microphone, loopback, and playback routes.
// Capture types live in pm/audio. Authorization is the node gate.
#include "pm/node/lan_routes.hpp"
#ifndef PM_SERVER_AUDIO_CLI
#include "pm/node/lan_gate.hpp"
#include "pm/node/sessions.hpp"
#endif

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
#include "pm/audio/devices.hpp"
#include "pm/audio/log.hpp"
#include "pm/audio/opus_stream.hpp"
#include "pm/audio/sink_host.hpp"
#include "pm/audio/source_host.hpp"
#include "audio_host.hpp"
#include "logging/logger.h"

#include <cstdint>
#include <mutex>
#endif

namespace media_cli {
namespace node_detail {

#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
std::shared_ptr<pm::audio::SourceHost> g_llm_audio_host;
std::shared_ptr<pm::audio::SinkHost> g_llm_audio_sink;
#endif

void set_audio_capture_format(std::uint32_t sample_rate, std::uint32_t bits)
{
#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
    pm::audio::SourceHost::set_capture_format(sample_rate, bits);
#else
    (void)sample_rate;
    (void)bits;
#endif
}

void stop_llm_audio_host()
{
#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
    if (g_llm_audio_host)
        g_llm_audio_host->stop();
    if (g_llm_audio_sink)
        g_llm_audio_sink->stop();
#endif
}

#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
std::shared_ptr<pm::audio::SourceHost> audio_source_host()
{
    return g_llm_audio_host;
}

namespace {

void install_node_audio_log()
{
    static std::once_flag once;
    std::call_once(once, [] {
        pm::audio::log::set_enabled([](pm::audio::log::Level level) {
            switch (level) {
            case pm::audio::log::Level::trace: return logger::trace_enabled();
            case pm::audio::log::Level::debug: return logger::debug_enabled();
            default: return true;
            }
        });
        pm::audio::log::set_sink([](pm::audio::log::Level level, const std::string& message) {
            switch (level) {
            case pm::audio::log::Level::trace: logger::trace(message); break;
            case pm::audio::log::Level::debug: logger::debug(message); break;
            case pm::audio::log::Level::info: logger::info(message); break;
            case pm::audio::log::Level::warn: logger::warn(message); break;
            }
        });
    });
}

void audio_info(const std::string& line)
{
    pm::audio::log::info(std::string("[audio] ") + line);
}

void audio_warn(const std::string& line)
{
    pm::audio::log::warn(std::string("[audio] ") + line);
}

void audio_debug(const std::string& line)
{
    if (pm::audio::log::debug_enabled())
        pm::audio::log::debug(std::string("[audio] ") + line);
}

void audio_trace(const std::string& line)
{
    if (pm::audio::log::trace_enabled())
        pm::audio::log::trace(std::string("[audio] ") + line);
}

std::string jstr(const nlohmann::json& body, const char* key)
{
    if (!body.contains(key) || body[key].is_null())
        return {};
    if (body[key].is_string())
        return body[key].get<std::string>();
    return body[key].dump();
}

bool exact_u64(const std::string& text, std::uint64_t& out)
{
    if (text.empty() || text[0] == '-' || text[0] == '+')
        return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != '\0')
        return false;
    out = static_cast<std::uint64_t>(value);
    return true;
}

std::uint64_t jnum(const nlohmann::json& body, const char* key)
{
    try {
        if (!body.contains(key) || !body[key].is_number())
            return 0;
        if (body[key].is_number_unsigned())
            return body[key].get<std::uint64_t>();
        if (body[key].is_number_integer()) {
            const auto n = body[key].get<std::int64_t>();
            return n > 0 ? static_cast<std::uint64_t>(n) : 0;
        }
        return static_cast<std::uint64_t>(body[key].get<double>());
    } catch (...) {
        return 0;
    }
}

struct StreamLog {
    std::uint64_t session = 0;
    std::string codec;
    int rate = 0;
    int channels = 0;
    int bitrate = 0;
    std::uint64_t bytes = 0;
    std::uint64_t window = 0;
    int packets = 0;
    std::uint64_t last_dropped = 0;
    bool stalled = false;
    std::chrono::steady_clock::time_point reported = std::chrono::steady_clock::now();
    std::string reason = "closed";
    bool done = false;

    ~StreamLog()
    {
        if (done)
            return;
        done = true;
        audio_info("stream close session=" + std::to_string(session) + " codec=" + codec +
                   " bytes=" + std::to_string(bytes) + " packets=" + std::to_string(packets) +
                   " reason=" + reason);
    }

    void wrote(size_t n)
    {
        bytes += n;
        window += n;
        packets += 1;
    }

    void flow(const std::shared_ptr<pm::audio::SourceHost>& host)
    {
        const auto now = std::chrono::steady_clock::now();
        if (now - reported < std::chrono::seconds(5))
            return;
        const auto status = host->status();
        const auto dropped = jnum(status.body, "dropped");
        const bool dry = status.body.value("stalled", false);
        if (dropped > last_dropped) {
            audio_info("stream loss session=" + std::to_string(session) + " codec=" + codec +
                       " dropped=" + std::to_string(dropped) +
                       " added=" + std::to_string(dropped - last_dropped));
            last_dropped = dropped;
        }
        if (dry && !stalled)
            audio_info("capture stalled session=" + std::to_string(session) +
                       " dropped=" + std::to_string(dropped));
        if (!dry && stalled)
            audio_info("capture moving session=" + std::to_string(session));
        stalled = dry;
        const auto secs = std::chrono::duration<double>(now - reported).count();
        const auto kbps = secs > 0.0 ? static_cast<int>((static_cast<double>(window) * 8.0) / secs / 1000.0) : 0;
        audio_debug("stream flow session=" + std::to_string(session) + " codec=" + codec +
                    " rate=" + std::to_string(rate) + " ch=" + std::to_string(channels) +
                    " bitrate=" + std::to_string(bitrate) + " kbps=" + std::to_string(kbps) +
                    " bytes=" + std::to_string(window) + " dropped=" + std::to_string(dropped));
        window = 0;
        reported = now;
    }
};

} // namespace
#endif

void register_audio_routes(httplib::Server& svr, const AuthFn& require_v1_auth)
{
#if defined(FEATURE_AUDIO_SOURCES) && FEATURE_AUDIO_SOURCES
    pm::audio::prepare_devices();
    install_node_audio_log();
    g_llm_audio_host = std::make_shared<pm::audio::SourceHost>();
    {
        const auto host = g_llm_audio_host;
        auto write_audio = [](httplib::Response& res, const pm::audio::SourceReply& reply) {
            res.status = reply.status;
            res.set_content(reply.body.dump(2) + "\n", "application/json; charset=utf-8");
        };
        auto read_body = [](const httplib::Request& req, httplib::Response& res, nlohmann::json& body) -> bool {
            try {
                body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body);
            } catch (const std::exception& ex) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false},
                                               {"error", std::string("invalid JSON: ") + ex.what()}}
                                    .dump(2) + "\n",
                                "application/json; charset=utf-8");
                return false;
            }
            if (!body.is_object()) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "JSON body must be an object"}}.dump(2) + "\n",
                                "application/json; charset=utf-8");
                return false;
            }
            return true;
        };
        svr.Get("/v1/audio/status", [host, require_v1_auth, write_audio](const httplib::Request& req,
                                                                         httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            write_audio(res, host->status());
        });
        svr.Get("/v1/audio/sources", [host, require_v1_auth, write_audio](const httplib::Request& req,
                                                                          httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            write_audio(res, host->sources());
        });
        svr.Post("/v1/audio/start", [host, require_v1_auth, write_audio, read_body](const httplib::Request& req,
                                                                                    httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return;
            const auto reply = host->start(body);
            if (reply.status >= 400) {
                audio_warn("capture start http=" + std::to_string(reply.status) +
                           " error=" + jstr(reply.body, "error"));
            } else {
                audio_info("capture start session=" + std::to_string(jnum(reply.body, "session")) +
                           " rate=" + std::to_string(jnum(reply.body, "sampleRate")) +
                           " ch=" + std::to_string(jnum(reply.body, "channels")) +
                           " bits=" + std::to_string(jnum(reply.body, "bits")) +
                           " input=" + jstr(reply.body, "input") + " kind=" + jstr(reply.body, "kind"));
            }
            write_audio(res, reply);
        });
        svr.Post("/v1/audio/stop", [host, require_v1_auth, write_audio, read_body](const httplib::Request& req,
                                                                                   httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return;
            if (!body.contains("session") || body["session"].is_null() ||
                (!body["session"].is_number_unsigned() && !body["session"].is_number_integer())) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "session must be a positive number"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            if (body["session"].is_number_integer() && body["session"].get<std::int64_t>() <= 0) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "session must be a positive number"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            const std::uint64_t session = body["session"].get<std::uint64_t>();
            if (session == 0) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "session must be a positive number"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            const bool stopped = host->stop_session(session);
            auto reply = host->status();
            audio_info("capture stop session=" + std::to_string(session) +
                       " stopped=" + (stopped ? "1" : "0") +
                       " running=" + std::to_string(jnum(reply.body, "session")));
            reply.body["accepted"] = true;
            reply.body["stopped"] = stopped;
            if (!stopped)
                reply.body["stale"] = true;
            write_audio(res, reply);
        });
        svr.Post("/v1/audio/source", [host, require_v1_auth, write_audio, read_body](const httplib::Request& req,
                                                                                     httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return;
            write_audio(res, host->select(body));
        });
        svr.Get("/v1/audio/stream", [host, require_v1_auth](const httplib::Request& req, httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            const auto idle = host->status();
            if (!idle.body.value("running", false)) {
                res.status = 409;
                res.set_content(nlohmann::json{{"ok", false},
                                               {"error", "audio capture is idle"},
                                               {"phase", "idle"}}
                                    .dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            std::uint64_t bound = idle.body.value("session", static_cast<std::uint64_t>(0));
            if (req.has_param("session")) {
                if (!exact_u64(req.get_param_value("session"), bound)) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "session must be a number"}}.dump(2) +
                                        "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
            }
            if (bound == 0 || bound != idle.body.value("session", static_cast<std::uint64_t>(0))) {
                res.status = 409;
                res.set_content(nlohmann::json{{"ok", false},
                                               {"error", "audio capture session changed"},
                                               {"phase", "idle"}}
                                    .dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            std::string codec = "pcm";
            if (req.has_param("codec"))
                codec = req.get_param_value("codec");
            else if (req.get_header_value("Accept").find("audio/opus") != std::string::npos)
                codec = "opus";
            if (codec != "pcm" && codec != "opus") {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "codec must be pcm or opus"}}.dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            const int rate = idle.body.value("sampleRate", 48000);
            const int channels = idle.body.value("channels", 2);
            if (codec == "opus" && (channels < 1 || channels > 2)) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "opus needs one or two channels"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            int bitrate = 0;
            if (codec == "opus" && req.has_param("bitrate")) {
                std::uint64_t parsed = 0;
                if (!exact_u64(req.get_param_value("bitrate"), parsed) || parsed < 6000 || parsed > 510000) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "bitrate is out of range"}}.dump(2) + "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
                bitrate = static_cast<int>(parsed);
            }
            auto encoder = std::make_shared<pm::audio::opus_stream::Encoder>();
            if (codec == "opus" && !encoder->open(rate, channels, bitrate)) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "opus rate is not supported"}}.dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            res.set_header("Cache-Control", "no-cache");
            res.set_header("X-Audio-Codec", codec);
            res.set_header("X-Audio-Sample-Rate", std::to_string(rate));
            res.set_header("X-Audio-Channels", std::to_string(channels));
            res.set_header("X-Audio-Bits", std::to_string(idle.body.value("bits", 16)));
            res.set_header("X-Audio-Session", std::to_string(bound));
            const auto cursor = std::make_shared<std::uint64_t>(host->subscribe(bound));
            if (*cursor == 0) {
                res.status = 409;
                res.set_content(nlohmann::json{{"ok", false},
                                               {"error", "audio capture session changed"},
                                               {"phase", "idle"}}
                                    .dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            struct CursorGuard {
                std::shared_ptr<pm::audio::SourceHost> host;
                std::uint64_t session = 0;
                std::shared_ptr<std::uint64_t> cursor;
                ~CursorGuard()
                {
                    if (host && cursor && *cursor != 0)
                        host->unsubscribe(session, *cursor);
                }
            };
            auto guard = std::make_shared<CursorGuard>();
            guard->host = host;
            guard->session = bound;
            guard->cursor = cursor;
#ifndef PM_SERVER_AUDIO_CLI
            std::shared_ptr<pm::node::LiveSession> session;
            std::string pair_token;
            if (g_lan) {
                lan::DeviceAuth dev;
                for (const auto& secret : request_secrets(req)) {
                    if (!g_lan->authorize(secret, dev, "audio") || !dev.has("audio"))
                        continue;
                    const std::uint64_t admitted = pm::node::sessions_epoch(dev.id);
                    session = std::make_shared<pm::node::LiveSession>(dev.id, "audio", dev.revision, admitted);
                    if (session->cancelled()
                        || !g_lan->grant_current(dev.id, dev.credential, dev.revision)) {
                        session.reset();
                        continue;
                    }
                    pair_token = secret;
                    break;
                }
            }
#else
            std::shared_ptr<void> session;
            std::string pair_token;
#endif
            auto checked = std::make_shared<std::chrono::steady_clock::time_point>(
                std::chrono::steady_clock::now());
            auto slog = std::make_shared<StreamLog>();
            slog->session = bound;
            slog->codec = codec;
            slog->rate = rate;
            slog->channels = channels;
            slog->bitrate = bitrate;
            audio_info("stream open session=" + std::to_string(bound) + " cursor=" + std::to_string(*cursor) +
                       " codec=" + codec + " rate=" + std::to_string(rate) + " ch=" + std::to_string(channels) +
                       " bitrate=" + std::to_string(bitrate));
            auto pending = std::make_shared<std::vector<std::int16_t>>();
            // About 100 ms of Opus packets per write. A 20 ms write is a tiny
            // Tailscale or 3G packet and spends the link on headers.
            auto outbound = std::make_shared<std::vector<std::uint8_t>>();
            auto outboundPackets = std::make_shared<int>(0);
            auto wroteAt = std::make_shared<std::chrono::steady_clock::time_point>(
                std::chrono::steady_clock::now());
            // One encoder per subscriber. A group room would open one GET each.
            res.set_chunked_content_provider(
                codec == "opus" ? "audio/opus" : "application/octet-stream",
                [host, session, pair_token, checked, bound, guard, codec, channels, encoder, pending, outbound,
                 outboundPackets, wroteAt, slog](
                    size_t /*offset*/, httplib::DataSink& sink) -> bool {
#ifndef PM_SERVER_AUDIO_CLI
                    if (session && session->cancelled()) {
                        sink.done();
                        return false;
                    }
                    const auto now = std::chrono::steady_clock::now();
                    if (session && g_lan && now - *checked > std::chrono::seconds(2)) {
                        *checked = now;
                        lan::DeviceAuth dev;
                        if (!g_lan->authorize(pair_token, dev, "audio") || !dev.has("audio")) {
                            slog->reason = "auth";
                            sink.done();
                            return false;
                        }
                    }
#endif
#ifdef PM_SERVER_AUDIO_CLI
                    (void)session;
                    (void)pair_token;
                    (void)checked;
#endif
                    const int width = std::max(1, std::min(channels, 2));
                    std::int16_t buf[960];
                    const int frames = host->pull_cursor(bound, guard->cursor ? *guard->cursor : 0, buf, 480, 200);
                    auto flush_opus = [&](bool force) -> bool {
                        if (codec != "opus" || outbound->empty())
                            return true;
                        const auto age = std::chrono::steady_clock::now() - *wroteAt;
                        if (!force && *outboundPackets < 5 && age < std::chrono::milliseconds(120))
                            return true;
                        const auto n = outbound->size();
                        if (!sink.write(reinterpret_cast<const char*>(outbound->data()), n)) {
                            slog->reason = "write";
                            return false;
                        }
                        slog->wrote(n);
                        slog->flow(host);
                        outbound->clear();
                        *outboundPackets = 0;
                        *wroteAt = std::chrono::steady_clock::now();
                        return true;
                    };
                    if (frames < 0) {
                        slog->reason = "capture ended";
                        flush_opus(true);
                        sink.done();
                        return false;
                    }
                    if (frames == 0) {
                        slog->flow(host);
                        return flush_opus(false);
                    }
                    const size_t samples = static_cast<size_t>(frames) * static_cast<size_t>(width);
                    if (codec != "opus") {
                        const size_t bytes = samples * sizeof(std::int16_t);
                        if (!sink.write(reinterpret_cast<const char*>(buf), bytes)) {
                            slog->reason = "write";
                            return false;
                        }
                        slog->wrote(bytes);
                        slog->flow(host);
                        return true;
                    }
                    pending->insert(pending->end(), buf, buf + samples);
                    const size_t need = static_cast<size_t>(encoder->frame_samples()) * static_cast<size_t>(width);
                    while (need > 0 && pending->size() >= need) {
                        const auto packet = encoder->encode(pending->data(), need);
                        pending->erase(pending->begin(), pending->begin() + static_cast<std::ptrdiff_t>(need));
                        if (packet.empty()) {
                            slog->reason = "encode";
                            audio_warn("stream encode failed session=" + std::to_string(bound) +
                                       " codec=" + codec);
                            sink.done();
                            return false;
                        }
                        pm::audio::opus_stream::append_packet(*outbound, packet.data(), packet.size());
                        *outboundPackets += 1;
                    }
                    return flush_opus(false);
                });
        });
    }
    g_llm_audio_sink = std::make_shared<pm::audio::SinkHost>();
    {
        const auto sink = g_llm_audio_sink;
        auto write_sink = [](httplib::Response& res, const pm::audio::SinkReply& reply) {
            res.status = reply.status;
            res.set_content(reply.body.dump(2) + "\n", "application/json; charset=utf-8");
        };
        auto read_body = [](const httplib::Request& req, httplib::Response& res, nlohmann::json& body) -> bool {
            try {
                body = req.body.empty() ? nlohmann::json::object() : nlohmann::json::parse(req.body);
            } catch (const std::exception& ex) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false},
                                               {"error", std::string("invalid JSON: ") + ex.what()}}
                                    .dump(2) + "\n",
                                "application/json; charset=utf-8");
                return false;
            }
            if (!body.is_object()) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "JSON body must be an object"}}.dump(2) + "\n",
                                "application/json; charset=utf-8");
                return false;
            }
            return true;
        };
        svr.Get("/v1/audio/outputs", [sink, require_v1_auth, write_sink](const httplib::Request& req,
                                                                         httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            write_sink(res, sink->outputs());
        });
        svr.Post("/v1/audio/output", [sink, require_v1_auth, write_sink, read_body](const httplib::Request& req,
                                                                                    httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return;
            write_sink(res, sink->select(body));
        });
        svr.Post("/v1/audio/play/start", [sink, require_v1_auth, write_sink, read_body](const httplib::Request& req,
                                                                                        httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return;
            const auto reply = sink->start(body);
            if (reply.status >= 400) {
                audio_warn("play start http=" + std::to_string(reply.status) +
                           " error=" + jstr(reply.body, "error"));
            } else {
                audio_info("play start device=\"" + jstr(reply.body, "device") + "\" rate=" +
                           std::to_string(jnum(reply.body, "sampleRate")) +
                           " ch=" + std::to_string(jnum(reply.body, "channels")));
            }
            write_sink(res, reply);
        });
        auto session_of = [](const nlohmann::json& body) -> std::uint64_t {
            if (!body.contains("session") || !body["session"].is_number())
                return 0;
            return jnum(body, "session");
        };
        auto read_session = [read_body, session_of](const httplib::Request& req, httplib::Response& res,
                                                    std::uint64_t& session) -> bool {
            session = 0;
            if (req.body.empty())
                return true;
            nlohmann::json body;
            if (!read_body(req, res, body))
                return false;
            session = session_of(body);
            return true;
        };
        svr.Post("/v1/audio/play/stop", [sink, require_v1_auth, write_sink, read_session](const httplib::Request& req,
                                                                                          httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            std::uint64_t session = 0;
            if (!read_session(req, res, session))
                return;
            const auto reply = sink->stop(session);
            if (reply.body.value("stale", false))
                audio_info("play stop stale session=" + std::to_string(session));
            else
                audio_info("play stop session=" + std::to_string(jnum(reply.body, "sessionId")) +
                           " dropped=" + std::to_string(jnum(reply.body, "dropped")) +
                           " underrun_frames=" + std::to_string(jnum(reply.body, "underrunFrames")) +
                           " queued_ms=" + std::to_string(jnum(reply.body, "queuedMs")));
            write_sink(res, reply);
        });
        svr.Post("/v1/audio/play/finish", [sink, require_v1_auth, write_sink, read_session](const httplib::Request& req,
                                                                                            httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            std::uint64_t session = 0;
            if (!read_session(req, res, session))
                return;
            const auto reply = sink->finish(session);
            if (reply.body.value("stale", false))
                audio_info("play finish stale session=" + std::to_string(session));
            else
                audio_info("play finish session=" + std::to_string(jnum(reply.body, "sessionId")) +
                           " queued_ms=" + std::to_string(jnum(reply.body, "queuedMs")) +
                           " underrun_events=" + std::to_string(jnum(reply.body, "underrunEvents")));
            write_sink(res, reply);
        });
        struct PlaySeen {
            std::atomic<std::uint64_t> dropped{0};
            std::atomic<std::uint64_t> underrun{0};
        };
        auto play_loss = std::make_shared<PlaySeen>();
        svr.Post("/v1/audio/play", [sink, require_v1_auth, write_sink, play_loss](const httplib::Request& req,
                                                                       httplib::Response& res) {
            if (!require_v1_auth(req, res))
                return;
            if (req.body.size() > 256u * 1024u) {
                res.status = 413;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "audio chunk is too large"}}.dump(2) + "\n",
                                "application/json; charset=utf-8");
                return;
            }
            bool bad_header = false;
            auto header_u32 = [&](const char* key, std::uint32_t fallback) {
                if (!req.has_header(key))
                    return fallback;
                std::uint64_t parsed = 0;
                if (!exact_u64(req.get_header_value(key), parsed) || parsed == 0 || parsed > 96000) {
                    bad_header = true;
                    return fallback;
                }
                return static_cast<std::uint32_t>(parsed);
            };
            const std::uint32_t rate = header_u32("X-Audio-Sample-Rate", 48000);
            const std::uint32_t channels = header_u32("X-Audio-Channels", 2);
            if (bad_header || channels < 1 || channels > 2) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "audio format is not supported"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            const bool opus = req.get_header_value("Content-Type").find("audio/opus") != std::string::npos;
            std::vector<std::int16_t> pcm;
            std::uint32_t width = 0;
            if (opus) {
                if (channels < 1 || channels > 2) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "opus needs one or two channels"}}.dump(2) +
                                        "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
                pm::audio::opus_stream::Decoder decoder;
                if (!decoder.open(static_cast<int>(rate), static_cast<int>(channels))) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "opus rate is not supported"}}.dump(2) +
                                        "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
                pm::audio::opus_stream::PacketReader reader;
                reader.write(reinterpret_cast<const std::uint8_t*>(req.body.data()), req.body.size());
                for (;;) {
                    const auto next = reader.next();
                    if (next.fault) {
                        res.status = 400;
                        res.set_content(nlohmann::json{{"ok", false}, {"error", "opus packet is not a frame"}}.dump(2) +
                                            "\n",
                                        "application/json; charset=utf-8");
                        return;
                    }
                    if (!next.ready)
                        break;
                    const auto frame = decoder.decode(next.packet.data(), next.packet.size());
                    if (frame.empty()) {
                        res.status = 400;
                        res.set_content(nlohmann::json{{"ok", false}, {"error", "opus packet is not a frame"}}.dump(2) +
                                            "\n",
                                        "application/json; charset=utf-8");
                        return;
                    }
                    pcm.insert(pcm.end(), frame.begin(), frame.end());
                    const size_t cap = static_cast<size_t>(rate) * static_cast<size_t>(channels) * 30;
                    if (cap > 0 && pcm.size() > cap) {
                        res.status = 400;
                        res.set_content(nlohmann::json{{"ok", false}, {"error", "opus chunk is too long"}}.dump(2) +
                                            "\n",
                                        "application/json; charset=utf-8");
                        return;
                    }
                }
                if (!reader.idle() || pcm.empty()) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "audio chunk is empty"}}.dump(2) + "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
                width = channels;
            } else {
                width = channels;
                const size_t frame_bytes = static_cast<size_t>(width) * sizeof(std::int16_t);
                if (frame_bytes == 0 || req.body.size() < frame_bytes || req.body.size() % frame_bytes != 0) {
                    res.status = 400;
                    res.set_content(nlohmann::json{{"ok", false}, {"error", "audio chunk is not whole frames"}}.dump(2) +
                                        "\n",
                                    "application/json; charset=utf-8");
                    return;
                }
                const size_t samples = req.body.size() / sizeof(std::int16_t);
                pcm.resize(samples);
                std::memcpy(pcm.data(), req.body.data(), pcm.size() * sizeof(std::int16_t));
            }
            const int frames = static_cast<int>(pcm.size() / width);
            auto header_u64 = [&](const char* key, std::uint64_t& out) -> bool {
                out = 0;
                if (!req.has_header(key))
                    return true;
                return exact_u64(req.get_header_value(key), out);
            };
            std::uint64_t session = 0;
            std::uint64_t seq = 0;
            if (!header_u64("X-Audio-Session", session) || !header_u64("X-Audio-Seq", seq)) {
                res.status = 400;
                res.set_content(nlohmann::json{{"ok", false}, {"error", "audio session is not a number"}}.dump(2) +
                                    "\n",
                                "application/json; charset=utf-8");
                return;
            }
            const bool paced = req.get_header_value("X-Audio-Flow") == "file";
            audio_trace(std::string("play chunk codec=") + (opus ? "opus" : "pcm") +
                        " bytes=" + std::to_string(req.body.size()) + " rate=" + std::to_string(rate) +
                        " ch=" + std::to_string(width) + " frames=" + std::to_string(frames));
            const auto reply = sink->push(pcm.data(), frames, rate, width, session, seq, paced);
            const auto dropped = jnum(reply.body, "dropped");
            const auto underrun = jnum(reply.body, "underrunFrames");
            const auto seen_drop = play_loss->dropped.load(std::memory_order_relaxed);
            const auto seen_under = play_loss->underrun.load(std::memory_order_relaxed);
            if (dropped > seen_drop || underrun > seen_under) {
                audio_info("play loss dropped=" + std::to_string(dropped) +
                           " added_drop=" + std::to_string(dropped > seen_drop ? dropped - seen_drop : 0) +
                           " underrun_frames=" + std::to_string(underrun) +
                           " queued_ms=" + std::to_string(jnum(reply.body, "queuedMs")) +
                           " codec=" + (opus ? "opus" : "pcm") + " rate=" + std::to_string(rate));
            }
            play_loss->dropped.store(dropped, std::memory_order_relaxed);
            play_loss->underrun.store(underrun, std::memory_order_relaxed);
            if (reply.status >= 400) {
                audio_warn("play reject http=" + std::to_string(reply.status) +
                           " error=" + jstr(reply.body, "error") + " codec=" + (opus ? "opus" : "pcm"));
            }
            write_sink(res, reply);
        });
    }
#else
    auto audio_unavailable = [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        res.status = 501;
        res.set_content(route_error("audio sources are not built into this binary", "server_error",
                                     "audio_unavailable")
                            .dump(),
                        "application/json");
    };
    for (const char* path : {"/v1/audio/status", "/v1/audio/sources", "/v1/audio/stream", "/v1/audio/outputs"})
        svr.Get(path, audio_unavailable);
    for (const char* path : {"/v1/audio/start", "/v1/audio/stop", "/v1/audio/source", "/v1/audio/output",
                             "/v1/audio/play", "/v1/audio/play/start", "/v1/audio/play/stop", "/v1/audio/play/finish"})
        svr.Post(path, audio_unavailable);
#endif
}
} // namespace node_detail
} // namespace media_cli
