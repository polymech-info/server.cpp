// Guest browser files for the phone listener. The chat shell is extracted
// from APK assets into the profile. This file only maps a URL onto a file.

#include "pm/node/phone_guest.hpp"

#include <httplib.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>

namespace pm::node {
namespace {

std::mutex g_mu;
std::string g_profile;

std::filesystem::path guest_dir()
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (g_profile.empty())
        return {};
    return std::filesystem::path(g_profile) / "lan" / "guest-chat";
}

bool safe_rel(std::string_view rel)
{
    if (rel.empty() || rel.front() == '/' || rel.find('\\') != std::string_view::npos)
        return false;
    if (rel.find("..") != std::string_view::npos)
        return false;
    for (unsigned char c : rel) {
        if (c < 0x20)
            return false;
    }
    return true;
}

std::string content_type(const std::filesystem::path& path)
{
    auto ext = path.extension().string();
    for (char& c : ext)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (ext == ".html")
        return "text/html; charset=utf-8";
    if (ext == ".js")
        return "text/javascript; charset=utf-8";
    if (ext == ".css")
        return "text/css; charset=utf-8";
    if (ext == ".json" || ext == ".map")
        return "application/json; charset=utf-8";
    if (ext == ".svg")
        return "image/svg+xml";
    if (ext == ".png")
        return "image/png";
    if (ext == ".jpg" || ext == ".jpeg")
        return "image/jpeg";
    if (ext == ".webp")
        return "image/webp";
    if (ext == ".ico")
        return "image/x-icon";
    if (ext == ".woff2")
        return "font/woff2";
    if (ext == ".wasm")
        return "application/wasm";
    return "application/octet-stream";
}

bool read_file(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

void send_file(httplib::Response& res, const std::filesystem::path& path)
{
    std::string body;
    if (!read_file(path, body)) {
        res.status = 404;
        res.set_content("The chat page is not on this phone.", "text/plain; charset=utf-8");
        return;
    }
    res.status = 200;
    res.set_header("Cache-Control", "no-store");
    res.set_content(std::move(body), content_type(path));
}

std::string request_rel(const httplib::Request& req)
{
    std::string path = req.path;
    if (path.empty() || path == "/")
        return "index.html";
    if (path == "/pair" || path == "/pair/")
        return "pair.html";
    if (!path.empty() && path.front() == '/')
        path.erase(path.begin());
    return path;
}

void serve(const httplib::Request& req, httplib::Response& res)
{
    const auto root = guest_dir();
    if (root.empty()) {
        res.status = 404;
        res.set_content("The chat page is not on this phone.", "text/plain; charset=utf-8");
        return;
    }
    const std::string rel = request_rel(req);
    if (!safe_rel(rel)) {
        res.status = 404;
        res.set_content("That path is not on this device.", "text/plain; charset=utf-8");
        return;
    }
    const auto file = root / rel;
    std::error_code ec;
    if (std::filesystem::is_regular_file(file, ec)) {
        send_file(res, file);
        return;
    }
    if (rel.find('.') == std::string::npos) {
        send_file(res, root / "index.html");
        return;
    }
    res.status = 404;
    res.set_content("That path is not on this device.", "text/plain; charset=utf-8");
}

} // namespace

void phone_guest_bind(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    g_profile = profile_dir;
}

void register_phone_guest_routes(httplib::Server& server)
{
    server.Get("/", serve);
    server.Get("/pair", serve);
    server.Get("/pair/", serve);
    // Leave /v1, /health, and /ready to the listener. Everything else is a
    // chat-shell file or the SPA fallback to index.html.
    server.Get(R"(/(?!v1(?:/|$)|health$|ready$).*)", serve);
}

bool phone_guest_chat_route(const httplib::Request& req)
{
    const std::string& path = req.path;
    if (req.method == "GET"
        && (path == "/v1/models" || path == "/v1/credit" || path == "/v1/chat/credit"
            || path == "/v1/chat/sessions" || path == "/v1/chat/session" || path == "/v1/chat/events"))
        return true;
    if (req.method == "POST"
        && (path == "/v1/chat/completions" || path == "/v1/chat/ask" || path == "/v1/chat/consent"
            || path == "/v1/chat/sessions" || path == "/v1/llm/path-tools/call"))
        return true;
    if (req.method == "DELETE" && path == "/v1/chat/session")
        return true;
    return false;
}

} // namespace pm::node
