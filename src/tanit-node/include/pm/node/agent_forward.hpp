#pragma once

// The node dials the agent on loopback. The phone never does.

#include "pm/server/options.hpp"

#include <httplib.h>

#include <nlohmann/json.hpp>

#include <optional>

namespace pm::node {

/// Record the agent HTTP port beside the TLS bound port. The node reads it per request.
void publish_agent_http(int port);
void clear_agent_http();

/// True when `GET http://127.0.0.1:<port>/health` names `tanit-llm-agent`.
bool agent_loopback_up();

/// Chat, tools, consent, and streaming. `/v1/models` stays on the node handler.
void mount_agent_forward(httplib::Server& server, const pm::server::ListenOptions& options);

/// Forwards one allowlisted request. 404 when the agent is down.
/// [gate] checks this node's serve key or pair token first. A node started
/// without a serve key leaves that check to the agent.
void forward_agent_request(const pm::server::ListenOptions& options, const httplib::Request& req,
                           httplib::Response& res, bool gate = true);

/// Manifest for a serve key or a paired token. Empty for everyone else.
std::optional<nlohmann::json> authenticated_service_map(const httplib::Request& req);

} // namespace pm::node
