#include "pm/node/desktop_gate.hpp"

#include "pm/node/lan_gate.hpp"
#include "pm/node/methods.hpp"
#include "pm/node/phone_guest.hpp"
#include "pm/node/runtime.hpp"
#include "pm/server/features.hpp"
#include "lan/pair_store.hpp"

#include "logging/logger.h"

namespace media_cli {
namespace node_detail {
namespace {

void deny(httplib::Response& res, int status, const std::string& message, const char* type,
          const char* code)
{
    res.status = status;
    res.set_content(route_error(message, type, code).dump(), "application/json");
}

const char* grant_name(pm::server::RouteGrant grant)
{
    switch (grant) {
    case pm::server::RouteGrant::Open:
        return "open";
    case pm::server::RouteGrant::AnyPaired:
        return "any";
    case pm::server::RouteGrant::Files:
        return "files";
    case pm::server::RouteGrant::Audio:
        return "audio";
    case pm::server::RouteGrant::Video:
        return "video";
    case pm::server::RouteGrant::InputControl:
        return "input.control";
    case pm::server::RouteGrant::Wake:
        return "wake";
    case pm::server::RouteGrant::Commands:
        return "host.commands";
    case pm::server::RouteGrant::Chat:
        return "chat";
    case pm::server::RouteGrant::Tools:
        return "tools";
    case pm::server::RouteGrant::FilesOrTools:
        return "files|tools";
    case pm::server::RouteGrant::ChatAndTools:
        return "chat+tools";
    case pm::server::RouteGrant::Search:
        return "search";
    case pm::server::RouteGrant::SearchContentOrFiles:
        return "search|files";
    case pm::server::RouteGrant::LocalAdmin:
        return "local";
    case pm::server::RouteGrant::Closed:
        return "closed";
    }
    return "unknown";
}

void note_denied(const httplib::Request& req, pm::server::RouteGrant grant, const std::string& peer)
{
    std::string line = std::string("lan route denied path=") + req.path + " grant=" + grant_name(grant);
    if (req.has_param("mount"))
        line += " mount=" + req.get_param_value("mount");
    if (!peer.empty())
        line += " peer=" + peer;
    logger::warn(line);
}

bool serve_key_matches(const pm::server::ListenOptions& options,
                       const std::vector<std::string>& secrets)
{
    if (options.serve_api_key.empty())
        return false;
    for (const auto& secret : secrets) {
        if (lan::constant_time_equal(secret, options.serve_api_key))
            return true;
    }
    return false;
}

} // namespace

bool desktop_authorize(const pm::server::ListenOptions& options, const httplib::Request& req,
                       httplib::Response& res)
{
    if (!pm::server::route_enabled(options.features, req.path)) {
        deny(res, 404, "not found", "server_error", "agent_error");
        return false;
    }
    if (lan_hop_present(req) && !lan_hop_ok(req)) {
        deny(res, 400, "invalid LAN hop", "server_error", "agent_error");
        return false;
    }
    const auto grant = pm::server::route_grant(req.path);
    const auto secrets = request_secrets(req);
    if (grant == pm::server::RouteGrant::LocalAdmin) {
        if (!machine_local_request(req)) {
            deny(res, 403, "LAN device admin is local-only", "server_error", "agent_error");
            return false;
        }
        if (serve_key_matches(options, secrets))
            return true;
        deny(res, 401, "missing or invalid Authorization Bearer token", "invalid_request_error",
             "unauthorized");
        return false;
    }

    if (serve_key_matches(options, secrets)) {
        if (!machine_local_request(req)) {
            deny(res, 403, "the serve key is local-only", "invalid_request_error",
                 "insufficient_scope");
            return false;
        }
        if (pm::server::route_grant_allows(grant, options.serve_capabilities))
            return true;
        deny(res, 403, "the serve key was not granted that route", "invalid_request_error",
             "insufficient_scope");
        return false;
    }
    if (g_lan) {
        const std::string mount = req.has_param("mount") ? req.get_param_value("mount") : std::string{};
        const std::string arrived = arrived_on(req);
        for (const auto& secret : secrets) {
            bool known = false;
            std::string peer_id;
            auto holds = [&](const char* scope, RouteResource kind) {
                lan::DeviceAuth dev;
                const std::string named = route_access_resource(kind, req.path, mount, req.body);
                if (!g_lan->authorize(secret, dev, scope, arrived, named))
                    return false;
                known = true;
                if (peer_id.empty())
                    peer_id = dev.id;
                return dev.has(scope);
            };
            bool ok = false;
            switch (grant) {
            case pm::server::RouteGrant::Files:
                ok = holds("files", RouteResource::Files);
                break;
            case pm::server::RouteGrant::Audio:
                ok = holds("audio", RouteResource::Audio);
                break;
            case pm::server::RouteGrant::Video:
                ok = holds("video", RouteResource::Video);
                break;
            case pm::server::RouteGrant::InputControl: {
                lan::DeviceAuth dev;
                if (!g_lan->authorize(secret, dev))
                    break;
                known = true;
                if (peer_id.empty())
                    peer_id = dev.id;
                if (auto* node = pm::node::active_node()) {
                    if (auto found = node->peers().find(dev.id); found && found->has_value()) {
                        pm::node::Admitted admitted;
                        admitted.peer = **found;
                        admitted.arrival.carrier = pm::node::CarrierKind::LanTls;
                        admitted.arrival.local_ipv4 = arrived;
                        static constexpr pm::node::Method<std::monostate, bool> k_input_gate{
                            "input.control",
                            pm::node::Audience::Peer,
                            pm::node::Shape::Unary,
                            [](const std::monostate&) -> pm::node::GrantRequest {
                                return {"input.control", "use", {}};
                            },
                            [](pm::node::Node&, const pm::node::Call&, const std::monostate&) -> pm::node::Result<bool> {
                                return true;
                            },
                        };
                        pm::node::InvokeOptions iopts;
                        iopts.http_method = req.method;
                        iopts.http_path = req.path;
                        auto gated = pm::node::invoke(*node, k_input_gate, admitted, std::monostate{}, iopts);
                        ok = static_cast<bool>(gated) && *gated;
                    }
                }
                break;
            }
            case pm::server::RouteGrant::Wake:
                ok = holds("wake", RouteResource::Wake);
                break;
            case pm::server::RouteGrant::Commands: {
                lan::DeviceAuth dev;
                if (!g_lan->authorize(secret, dev))
                    break;
                known = true;
                if (peer_id.empty())
                    peer_id = dev.id;
                if (auto* node = pm::node::active_node()) {
                    if (auto found = node->peers().find(dev.id); found && found->has_value()) {
                        const auto& pol = (*found)->allow_peer;
                        const auto cmd_dec = pm::node::describe_grant(pol, "host.commands", "list", arrived);
                        const auto wake_dec = pm::node::describe_grant(pol, "host.wake", "start", arrived);
                        ok = cmd_dec.verdict == pm::node::Verdict::Allow
                             || cmd_dec.verdict == pm::node::Verdict::Ask
                             || wake_dec.verdict == pm::node::Verdict::Allow
                             || wake_dec.verdict == pm::node::Verdict::Ask;
                    }
                }
                if (!ok)
                    ok = holds("wake", RouteResource::Wake);
                break;
            }
            case pm::server::RouteGrant::Chat:
                ok = holds("chat", RouteResource::Chat);
                break;
            case pm::server::RouteGrant::Tools:
                ok = holds("tools", RouteResource::Tools);
                break;
            case pm::server::RouteGrant::FilesOrTools:
                ok = holds("files", RouteResource::Files) || holds("tools", RouteResource::Tools);
                break;
            case pm::server::RouteGrant::ChatAndTools:
                ok = holds("chat", RouteResource::Chat) && holds("tools", RouteResource::Tools);
                break;
            case pm::server::RouteGrant::Search:
                ok = holds("search", RouteResource::Search)
                     || holds("search.content", RouteResource::Search);
                break;
            case pm::server::RouteGrant::SearchContentOrFiles:
                ok = holds("search.content", RouteResource::Search)
                     || holds("files", RouteResource::Files);
                break;
            default: {
                lan::DeviceAuth dev;
                if (!g_lan->authorize(secret, dev))
                    break;
                known = true;
                if (peer_id.empty())
                    peer_id = dev.id;
                ok = pm::server::route_grant_allows(grant, dev.scopes);
                break;
            }
            }
            if (!known)
                continue;
            if (!ok) {
                note_denied(req, grant, peer_id);
                deny(res, 403, "this peer is not allowed to call that route",
                     "invalid_request_error", "insufficient_scope");
                return false;
            }
            if (pm::lan::guest_peer_id(peer_id) && !pm::node::phone_guest_chat_route(req)) {
                note_denied(req, grant, peer_id);
                deny(res, 403, "this guest can only use chat", "invalid_request_error",
                     "insufficient_scope");
                return false;
            }
            return true;
        }
    }
    deny(res, 401, "missing or invalid Authorization Bearer token", "invalid_request_error",
         "unauthorized");
    return false;
}

bool desktop_authorize_vfs(const pm::server::ListenOptions& options, const httplib::Request& req,
                           httplib::Response& res, LlmVfsAccess& access)
{
    access = {};
    if (lan_hop_present(req) && !lan_hop_ok(req)) {
        res.status = 400;
        res.set_content(route_error("invalid LAN hop").dump(), "application/json");
        return false;
    }
    const auto secrets = request_secrets(req);
    if (serve_key_matches(options, secrets)) {
        if (!pm::server::route_grant_allows(pm::server::RouteGrant::Files,
                                            options.serve_capabilities)) {
            deny(res, 403, "the serve key was not granted that route", "invalid_request_error",
                 "insufficient_scope");
            return false;
        }
        if (!machine_local_request(req)) {
            deny(res, 403, "the serve key does not open folders from the network",
                 "invalid_request_error", "insufficient_scope");
            return false;
        }
        access.full = true;
        access.all_mounts = true;
        access.search = true;
        access.search_content = true;
        return true;
    }
    if (g_lan) {
        const std::string mount = req.has_param("mount") ? req.get_param_value("mount") : std::string{};
        const std::string arrived = arrived_on(req);
        const std::string resource =
            route_access_resource(RouteResource::Files, req.path, mount, req.body);
        for (const auto& secret : secrets) {
            lan::DeviceAuth dev;
            if (!g_lan->authorize(secret, dev, "files", arrived, resource))
                continue;
            if (!dev.has("files")) {
                note_denied(req, pm::server::RouteGrant::Files, dev.id);
                res.status = 403;
                res.set_content(route_error("this peer is not allowed to call that route",
                                            "invalid_request_error", "insufficient_scope")
                                    .dump(),
                                "application/json");
                return false;
            }
            access.device_id = dev.id;
            access.files = true;
            access.search = dev.has("search") || dev.has("search.content");
            access.search_content = dev.has("search.content");
            logger::info(std::string("[peer] vfs ") + dev.id);
            access.write = dev.write;
            access.mount_allowed = dev.mount_allowed;
            access.operation_allowed = dev.operation_allowed;
            access.all_mounts = dev.all_mounts;
            access.grant_revision = dev.revision;
            access.still_granted = [id = dev.id, revision = dev.revision, credential = dev.credential]() {
                return g_lan && g_lan->grant_current(id, credential, revision);
            };
            return true;
        }
    }
    res.status = 401;
    res.set_content(route_error("missing or invalid Authorization Bearer token",
                                "invalid_request_error", "unauthorized")
                        .dump(),
                    "application/json");
    return false;
}

} // namespace node_detail
} // namespace media_cli
