#include "pm/node/lan_gate.hpp"

#include "pm/server/options.hpp"

#include "string/string_utils.hpp"

#include <nlohmann/json.hpp>

#include <cctype>

namespace media_cli {
namespace node_detail {

lan::Service* g_lan = nullptr;

bool is_loopback_addr(std::string_view addr)
{
    return pm::server::loopback_host(addr);
}

bool lan_hop_present(const httplib::Request& req)
{
    return req.has_header(lan::k_hop_header);
}

bool lan_hop_ok(const httplib::Request& req)
{
    if (!g_lan || !lan_hop_present(req))
        return false;
    // The proxy connects from this machine. A wildcard HTTP bind does not
    // receive 127.0.0.1 when another process owns that address, so the proxy
    // dials one of our own LAN addresses. A hop from any other address is not
    // the proxy, even when the secret matches.
    if (!is_loopback_addr(req.remote_addr) && !g_lan->proxy_peer(req.remote_addr))
        return false;
    return g_lan->hop_matches(req.get_header_value(lan::k_hop_header));
}

bool machine_local_request(const httplib::Request& req)
{
    if (lan_hop_present(req))
        return false;
    return is_loopback_addr(req.remote_addr);
}

std::string arrived_on(const httplib::Request& req)
{
    if (is_loopback_addr(req.remote_addr)) {
        const std::string value = req.get_header_value("X-Tanit-Arrived");
        if (!value.empty() && value.size() <= 64 && value.find(' ') == std::string::npos
            && value.find(':') == std::string::npos)
            return value;
    }
    return req.local_addr;
}

namespace {

bool resource_token(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    for (unsigned char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                        || c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

std::string named_field(std::string_view body, const char* key, const char* prefix)
{
    const nlohmann::json parsed = nlohmann::json::parse(body, nullptr, false);
    if (parsed.is_object() && parsed.contains(key) && parsed[key].is_string()) {
        const std::string name = parsed[key].get<std::string>();
        if (resource_token(name))
            return std::string(prefix) + name;
    }
    return prefix;
}

} // namespace

std::string route_access_resource(RouteResource kind, std::string_view path, std::string_view mount,
                                  std::string_view body)
{
    if (kind == RouteResource::Files) {
        if (!resource_token(mount))
            return {};
        return "mount:" + std::string(mount);
    }
    if (kind == RouteResource::Tools) {
        if (path == "/v1/llm/path-tools/call")
            return named_field(body, "name", "tool:");
        if (path == "/v1/chat/commands/run")
            return named_field(body, "id", "command:");
        return "tool:" + std::string(path);
    }
    const char* prefix = "chat:";
    if (kind == RouteResource::Audio)
        prefix = "audio:";
    else if (kind == RouteResource::Video)
        prefix = "video:";
    else if (kind == RouteResource::Wake)
        prefix = "wake:";
    else if (kind == RouteResource::Search)
        prefix = "search:";
    return std::string(prefix) + std::string(path);
}

std::vector<std::string> request_secrets(const httplib::Request& req)
{
    std::vector<std::string> out;
    auto add = [&](std::string s) {
        s = media::strutil::trim(std::move(s));
        if (!s.empty())
            out.push_back(std::move(s));
    };
    const std::string auth = media::strutil::trim(req.get_header_value("Authorization"));
    if (auth.size() >= 7) {
        bool bearer = true;
        const char pfx[] = "bearer ";
        for (int i = 0; i < 7; ++i) {
            const auto c = static_cast<unsigned char>(auth[static_cast<size_t>(i)]);
            if (std::tolower(c) != static_cast<unsigned char>(pfx[i])) {
                bearer = false;
                break;
            }
        }
        if (bearer)
            add(auth.substr(7));
    }
    for (const char* h : {"x-api-key", "api-key"})
        add(req.get_header_value(h));
    return out;
}

} // namespace node_detail
} // namespace media_cli
