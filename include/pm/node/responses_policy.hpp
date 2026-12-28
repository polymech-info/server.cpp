#pragma once

#include "pm/node/grants.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::chat {

enum class ResponsesToolKind {
    Function,
    TanitBuiltin,
    Mcp,
};

struct RequestedResponseTool {
    ResponsesToolKind kind = ResponsesToolKind::Function;
    /// For Function: function name.
    std::string name;
    /// For TanitBuiltin: pack name after `tanit:` (e.g. "tools", "files", "image", "search").
    std::string tanit_pack;
    /// For Mcp: server_label and optional caller-supplied server_url.
    std::string server_label;
    std::string server_url;
    /// Optional explicit allowlist of tool names for TanitBuiltin or Mcp.
    std::vector<std::string> allowed_tools;
    /// True when the request included `allowed_tools`, even if the array is empty.
    bool allowed_tools_set = false;
};

struct PeerToolAuthority {
    /// True for loopback owner / serve-key callers; false for paired LAN/guest peers.
    bool is_owner_loopback = false;
    /// Set when a paired peer's GrantPolicy should be enforced.
    bool has_peer_policy = false;
    GrantPolicy peer_policy;
    std::string peer_id;
    std::string arrived_local_ipv4;
    std::int64_t now_unix = 0;

    /// Daemon-wide CLI ceilings (--no-tools, --disable-tools, --enable-tools).
    bool daemon_no_tools = false;
    bool daemon_allowlist_set = false;
    std::vector<std::string> daemon_allowed_tools;
    std::vector<std::string> daemon_disabled_tools;

    /// Candidate Tanit builtin tool names already expanded from requested tanit:* packs.
    std::vector<std::string> expanded_tanit_candidates;
};

struct DeniedToolEntry {
    std::string name;
    std::string reason;
};

struct ToolIntersectionPlan {
    /// Client-executed function tool names (run in caller, never on host).
    std::vector<std::string> client_functions;
    /// Host-executed Tanit builtin tools permitted without extra prompt.
    std::vector<std::string> tanit_allowed;
    /// Host-executed Tanit builtin tools whose grant verdict is Ask.
    std::vector<std::string> tanit_ask;
    /// Permitted MCP server requests (label + optional loopback URL for owners).
    std::vector<RequestedResponseTool> mcp_servers;
    /// Rejected tools or MCP servers with reasons (for telemetry / strict checks).
    std::vector<DeniedToolEntry> denied;
};

/// Pure decision function: intersects requested Open Responses tools against daemon
/// ceilings and (for non-owner peers) v4 GrantPolicy (`tools.call`).
/// Opens no files, touches no JSON, and holds no locks.
[[nodiscard]] ToolIntersectionPlan plan_responses_tools(
    const std::vector<RequestedResponseTool>& requested,
    const PeerToolAuthority& authority);

} // namespace pm::node::chat
