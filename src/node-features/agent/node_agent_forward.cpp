// Forwards an allowlisted agent route to 127.0.0.1. The dial target is that
// address and the path below. A URL in the body, a client hop header, and any
// other path stay here.

#include "pm/node/agent_forward.hpp"

#include "pm/node/desktop_gate.hpp"
#include "pm/node/lan_gate.hpp"

#include "core/settings_store.hpp"
#include "fs/atomic_write.hpp"
#include "json/json_utils.hpp"
#include "logging/logger.h"

#include <chrono>
#include <cctype>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace pm::node {
namespace {

namespace fs = std::filesystem;

std::mutex g_mu;
bool g_noted = false;
std::string g_serve_key;
pm::server::ServerFeatures g_features;
std::mutex g_bound_mu;

bool header_is(std::string_view name, std::string_view want)
{
    if (name.size() != want.size())
        return false;
    for (size_t i = 0; i < name.size(); ++i) {
        const auto a = static_cast<unsigned char>(name[i]);
        const auto b = static_cast<unsigned char>(want[i]);
        if (std::tolower(a) != std::tolower(b))
            return false;
    }
    return true;
}

bool dropped_header(std::string_view name)
{
    return header_is(name, "X-Tanit-Lan-Hop") || header_is(name, "Host")
        || header_is(name, "Content-Length") || header_is(name, "Transfer-Encoding")
        || header_is(name, "Connection") || header_is(name, "Keep-Alive")
        || header_is(name, "Upgrade") || header_is(name, "Proxy-Connection")
        || header_is(name, "Proxy-Authorization") || header_is(name, "TE")
        || header_is(name, "Trailer");
}

bool agent_route(std::string_view path)
{
    static constexpr std::string_view k_paths[] = {
        "/v1/models",
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/chat/consent",
        "/v1/chat/events",
        "/v1/chat/ask",
        "/v1/chat/commands",
        "/v1/chat/skills",
        "/v1/chat/sessions",
        "/v1/chat/sessions/search",
        "/v1/chat/artifacts/search",
        "/v1/chat/session",
        "/v1/chat/recent-paths",
        "/v1/chat/xblox-artifacts",
        "/v1/speak",
        "/v1/speak/stop",
        "/v1/speak/pause",
        "/v1/speak/resume",
        "/v1/credit",
        "/v1/realtime/stop",
        "/v1/realtime/ptt",
        "/v1/realtime/speaker",
        "/v1/realtime/events",
        "/v1/realtime/start",
        "/v1/live/start",
        "/v1/live/stop",
        "/v1/live/mute",
        "/v1/live/video",
        "/v1/live/events",
        "/v1/live/status",
        "/v1/live/sources",
        "/v1/live/preview",
        "/v1/live/pick",
        "/v1/live/frame",
        "/v1/llm/each",
        "/v1/llm/decide",
        "/v1/llm/path-tools/call",
        "/v1/chat/commands/run",
        "/v1/ui/open",
        "/v1/realtime/cancel-agent",
    };
    for (const auto path_ok : k_paths)
        if (path == path_ok)
            return true;
    return false;
}

nlohmann::json error_body(const char* message, const char* type, const char* code)
{
    return nlohmann::json{{"error", {{"message", message}, {"type", type}, {"code", code}}}};
}

void write_error(httplib::Response& res, int status, const char* message, const char* type,
                 const char* code)
{
    res.status = status;
    res.set_content(error_body(message, type, code).dump(), "application/json");
}

fs::path bound_path()
{
    const fs::path dir = media::settings::get_config_dir() / "lan";
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec)
        return {};
    return dir / "bound.json";
}

nlohmann::json read_bound()
{
    const fs::path path = bound_path();
    if (path.empty())
        return nlohmann::json::object();
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return nlohmann::json::object();
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto doc = media::json::try_parse(text);
    if (doc.is_discarded() || !doc.is_object())
        return nlohmann::json::object();
    return doc;
}

bool write_bound(const nlohmann::json& doc)
{
    const fs::path path = bound_path();
    if (path.empty())
        return false;
    std::string err;
    return media::fs::atomic_write_json(path, doc, err);
}

int read_agent_http()
{
    std::lock_guard lock(g_bound_mu);
    const auto doc = read_bound();
    if (!doc.contains("agent_http") || !doc["agent_http"].is_number_integer())
        return 0;
    const int port = doc["agent_http"].get<int>();
    return port > 0 && port <= 65535 ? port : 0;
}

bool health_is_agent(int port)
{
    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(0, 300000);
    cli.set_read_timeout(0, 300000);
    cli.set_follow_location(false);
    const auto res = cli.Get("/health");
    if (!res || res->status != 200)
        return false;
    const auto doc = media::json::try_parse(res->body);
    return !doc.is_discarded() && doc.is_object()
        && doc.value("service", std::string{}) == "tanit-llm-agent";
}

std::string forward_target(const httplib::Request& req)
{
    if (!agent_route(req.path))
        return {};
    const std::string& target = req.target.empty() ? req.path : req.target;
    if (target.find("://") != std::string::npos)
        return {};
    if (target.size() >= 2 && target[0] == '/' && target[1] == '/')
        return {};
    if (target == req.path)
        return target;
    if (target.size() > req.path.size() && target.compare(0, req.path.size(), req.path) == 0
        && target[req.path.size()] == '?')
        return target;
    return {};
}

httplib::Headers forward_headers(const httplib::Request& req)
{
    httplib::Headers out;
    for (const auto& header : req.headers) {
        if (dropped_header(header.first))
            continue;
        out.emplace(header.first, header.second);
    }
    return out;
}

struct StreamPipe {
    std::mutex mu;
    std::condition_variable cv;
    std::string pending;
    int status = 0;
    std::string content_type = "application/octet-stream";
    bool headers_ready = false;
    bool done = false;
    bool failed = false;
    bool cancel = false;
    std::thread worker;
};

void finish_pipe(StreamPipe& pipe, bool failed)
{
    std::lock_guard lock(pipe.mu);
    pipe.failed = failed;
    pipe.headers_ready = true;
    pipe.done = true;
    pipe.cv.notify_all();
}

void pump(const std::shared_ptr<StreamPipe>& pipe, int port, std::string method, std::string target,
          httplib::Headers headers, std::string body)
{
    try {
        httplib::Client cli("127.0.0.1", port);
        cli.set_connection_timeout(1, 0);
        cli.set_read_timeout(300, 0);
        cli.set_write_timeout(30, 0);
        cli.set_follow_location(false);
        cli.set_decompress(false);
        cli.set_compress(false);
        httplib::Request out;
        out.method = std::move(method);
        out.path = std::move(target);
        out.headers = std::move(headers);
        out.body = std::move(body);
        out.response_handler = [pipe](const httplib::Response& upstream) {
            std::lock_guard lock(pipe->mu);
            if (pipe->cancel)
                return false;
            pipe->status = upstream.status;
            const std::string type = upstream.get_header_value("Content-Type");
            if (!type.empty())
                pipe->content_type = type;
            pipe->headers_ready = true;
            pipe->cv.notify_all();
            return true;
        };
        out.content_receiver = [pipe](const char* buf, size_t n, uint64_t, uint64_t) {
            std::lock_guard lock(pipe->mu);
            if (pipe->cancel)
                return false;
            if (n > 0)
                pipe->pending.append(buf, n);
            pipe->cv.notify_all();
            return true;
        };
        httplib::Response ignored;
        auto error = httplib::Error::Success;
        (void)cli.send(out, ignored, error);
        std::lock_guard lock(pipe->mu);
        if (!pipe->headers_ready)
            pipe->failed = true;
        pipe->headers_ready = true;
        pipe->done = true;
        pipe->cv.notify_all();
    } catch (...) {
        finish_pipe(*pipe, true);
    }
}

void join_worker(const std::shared_ptr<StreamPipe>& pipe)
{
    {
        std::lock_guard lock(pipe->mu);
        pipe->cancel = true;
        pipe->cv.notify_all();
    }
    if (pipe->worker.joinable())
        pipe->worker.join();
}

bool caller_known(const httplib::Request& req, const std::string& serve_key)
{
    for (const auto& secret : media_cli::node_detail::request_secrets(req)) {
        if (!serve_key.empty() && media_cli::lan::constant_time_equal(secret, serve_key))
            return true;
        if (!media_cli::node_detail::g_lan)
            continue;
        media_cli::lan::DeviceAuth dev;
        if (media_cli::node_detail::g_lan->authorize(secret, dev))
            return true;
    }
    return false;
}

} // namespace

void publish_agent_http(int port)
{
    if (port <= 0 || port > 65535)
        return;
    std::lock_guard lock(g_bound_mu);
    auto doc = read_bound();
    doc["agent_http"] = port;
    if (!write_bound(doc))
        logger::warn("agent: could not record the loopback port");
}

void clear_agent_http()
{
    std::lock_guard lock(g_bound_mu);
    auto doc = read_bound();
    if (!doc.contains("agent_http"))
        return;
    doc.erase("agent_http");
    (void)write_bound(doc);
}

bool agent_loopback_up()
{
    const int port = read_agent_http();
    if (port <= 0)
        return false;
    return health_is_agent(port);
}

void forward_agent_request(const pm::server::ListenOptions& options, const httplib::Request& req,
                           httplib::Response& res, bool gate)
{
    const bool from_lan = media_cli::node_detail::lan_hop_present(req);
    if (from_lan && !media_cli::node_detail::lan_hop_ok(req)) {
        write_error(res, 400, "invalid LAN hop", "server_error", "agent_error");
        return;
    }
    if (gate || from_lan) {
        pm::server::ListenOptions forward_options = options;
        if (from_lan && !gate) {
            forward_options.features.llm = true;
            forward_options.features.tools = true;
        }
        if (!media_cli::node_detail::desktop_authorize(forward_options, req, res))
            return;
    }
    if (req.method != "GET" && req.method != "POST" && req.method != "DELETE") {
        write_error(res, 405, "method not allowed", "invalid_request_error", "method_not_allowed");
        return;
    }
    const std::string target = forward_target(req);
    if (target.empty()) {
        write_error(res, 404, "not found", "not_found", "agent_error");
        return;
    }
    const int port = read_agent_http();
    if (port <= 0 || !health_is_agent(port)) {
        write_error(res, 404, "agent is not running", "not_found", "agent_down");
        return;
    }

    auto pipe = std::make_shared<StreamPipe>();
    pipe->worker = std::thread(pump, pipe, port, req.method, target, forward_headers(req), req.body);
    int status = 0;
    std::string content_type;
    {
        std::unique_lock lock(pipe->mu);
        if (!pipe->cv.wait_for(lock, std::chrono::seconds(60), [&] { return pipe->headers_ready; })) {
            lock.unlock();
            join_worker(pipe);
            write_error(res, 504, "agent did not answer", "server_error", "agent_timeout");
            return;
        }
        if (pipe->failed || pipe->status == 0) {
            lock.unlock();
            join_worker(pipe);
            write_error(res, 502, "agent is not reachable", "server_error", "agent_unreachable");
            return;
        }
        status = pipe->status;
        content_type = pipe->content_type;
    }
    res.status = status;
    res.set_chunked_content_provider(
        content_type,
        [pipe](size_t, httplib::DataSink& sink) {
            std::string chunk;
            {
                std::unique_lock lock(pipe->mu);
                pipe->cv.wait(lock, [&] { return !pipe->pending.empty() || pipe->done || pipe->cancel; });
                if (pipe->cancel) {
                    sink.done();
                    return false;
                }
                if (pipe->pending.empty()) {
                    sink.done();
                    return true;
                }
                chunk.swap(pipe->pending);
            }
            if (!sink.write(chunk.data(), chunk.size())) {
                std::lock_guard lock(pipe->mu);
                pipe->cancel = true;
                pipe->cv.notify_all();
                return false;
            }
            return true;
        },
        [pipe](bool) { join_worker(pipe); });
}

void mount_agent_forward(httplib::Server& server, const pm::server::ListenOptions& options)
{
    {
        std::lock_guard lock(g_mu);
        g_noted = true;
        g_serve_key = options.serve_api_key;
        g_features = options.features;
    }
    auto handle = [options](const httplib::Request& req, httplib::Response& res) {
        // A node with no serve key is still the public port. The agent checks
        // the bearer the phone already has.
        forward_agent_request(options, req, res, !options.serve_api_key.empty());
    };
    static constexpr std::string_view k_paths[] = {
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/chat/consent",
        "/v1/chat/events",
        "/v1/chat/ask",
        "/v1/chat/commands",
        "/v1/chat/skills",
        "/v1/chat/sessions",
        "/v1/chat/sessions/search",
        "/v1/chat/artifacts/search",
        "/v1/chat/session",
        "/v1/chat/recent-paths",
        "/v1/chat/xblox-artifacts",
        "/v1/speak",
        "/v1/speak/stop",
        "/v1/speak/pause",
        "/v1/speak/resume",
        "/v1/credit",
        "/v1/realtime/stop",
        "/v1/realtime/ptt",
        "/v1/realtime/speaker",
        "/v1/realtime/events",
        "/v1/realtime/start",
        "/v1/live/start",
        "/v1/live/stop",
        "/v1/live/mute",
        "/v1/live/video",
        "/v1/live/events",
        "/v1/live/status",
        "/v1/live/sources",
        "/v1/live/preview",
        "/v1/live/pick",
        "/v1/live/frame",
        "/v1/llm/each",
        "/v1/llm/decide",
        "/v1/llm/path-tools/call",
        "/v1/chat/commands/run",
        "/v1/ui/open",
        "/v1/realtime/cancel-agent",
    };
    for (const auto path : k_paths) {
        const std::string route(path);
        server.Get(route, handle);
        server.Post(route, handle);
        server.Delete(route, handle);
        server.Put(route, handle);
        server.Patch(route, handle);
    }
}

std::optional<nlohmann::json> authenticated_service_map(const httplib::Request& req)
{
    std::string serve_key;
    pm::server::ServerFeatures features;
    {
        std::lock_guard lock(g_mu);
        if (!g_noted)
            return std::nullopt;
        serve_key = g_serve_key;
        features = g_features;
    }
    if (!caller_known(req, serve_key))
        return std::nullopt;
    return nlohmann::json{
        {"pairing", {{"available", features.lan}}},
        {"vfs", {{"available", features.vfs}}},
        {"audio", {{"available", features.audio}}},
        {"video", {{"available", features.video}}},
        {"agent", {{"available", agent_loopback_up()}}},
    };
}

} // namespace pm::node
