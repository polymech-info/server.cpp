#include "pm/node/responses_policy.hpp"

#include "string/string_utils.hpp"

#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace pm::node::chat {
namespace {

bool contains_ci(const std::unordered_set<std::string>& set, std::string_view needle)
{
    return set.find(media::strutil::lower_ascii(std::string(needle))) != set.end();
}

void push_unique_ci(std::vector<std::string>& list,
                    std::unordered_set<std::string>& seen,
                    std::string value)
{
    if (value.empty())
        return;
    const std::string key = media::strutil::lower_ascii(value);
    if (!seen.insert(key).second)
        return;
    list.push_back(std::move(value));
}

std::unordered_set<std::string> lowered_set(const std::vector<std::string>& list)
{
    std::unordered_set<std::string> out;
    out.reserve(list.size());
    for (const auto& item : list)
        out.insert(media::strutil::lower_ascii(item));
    return out;
}

ArrivalContext arrival_of(const PeerToolAuthority& authority)
{
    ArrivalContext arrival;
    arrival.local_ipv4 = authority.arrived_local_ipv4;
    arrival.peer_id = authority.peer_id;
    return arrival;
}

} // namespace

ToolIntersectionPlan plan_responses_tools(
    const std::vector<RequestedResponseTool>& requested,
    const PeerToolAuthority& authority)
{
    ToolIntersectionPlan plan;
    bool saw_tanit_request = false;
    std::vector<std::string> requested_tanit_names;
    std::unordered_set<std::string> requested_tanit_seen;
    std::unordered_set<std::string> client_seen;
    const auto expanded = lowered_set(authority.expanded_tanit_candidates);
    const auto arrival = arrival_of(authority);

    for (const auto& tool : requested) {
        if (tool.kind == ResponsesToolKind::Function) {
            if (!tool.name.empty())
                push_unique_ci(plan.client_functions, client_seen, tool.name);
            continue;
        }

        if (tool.kind == ResponsesToolKind::TanitBuiltin) {
            saw_tanit_request = true;
            if (tool.allowed_tools_set) {
                for (const auto& name : tool.allowed_tools) {
                    if (!contains_ci(expanded, name)) {
                        plan.denied.push_back({name, "tool_not_in_pack"});
                        continue;
                    }
                    push_unique_ci(requested_tanit_names, requested_tanit_seen, name);
                }
            } else {
                for (const auto& name : authority.expanded_tanit_candidates)
                    push_unique_ci(requested_tanit_names, requested_tanit_seen, name);
            }
            continue;
        }

        if (tool.kind == ResponsesToolKind::Mcp) {
            const std::string label = !tool.server_label.empty() ? tool.server_label : tool.name;
            if (!authority.is_owner_loopback && !tool.server_url.empty()) {
                plan.denied.push_back({label.empty() ? "mcp" : label, "remote_mcp_url_forbidden"});
                continue;
            }
            if (authority.daemon_no_tools) {
                plan.denied.push_back({label.empty() ? "mcp" : label, "daemon_tools_disabled"});
                continue;
            }
            if (!authority.is_owner_loopback) {
                if (label.empty()) {
                    plan.denied.push_back({"mcp", "missing_server_label"});
                    continue;
                }
                if (authority.has_peer_policy) {
                    const std::string resource = "mcp:" + label;
                    const GrantDecision dec = evaluate_grant(
                        authority.peer_policy,
                        {"tools.call", "call", resource},
                        arrival,
                        authority.now_unix);
                    if (dec.verdict != Verdict::Allow && dec.verdict != Verdict::Ask) {
                        plan.denied.push_back({label, "peer_grant_denied"});
                        continue;
                    }
                } else {
                    plan.denied.push_back({label, "peer_grant_missing"});
                    continue;
                }
            }
            plan.mcp_servers.push_back(tool);
        }
    }

    if (!saw_tanit_request)
        return plan;

    if (authority.daemon_no_tools) {
        for (const auto& name : requested_tanit_names)
            plan.denied.push_back({name, "daemon_tools_disabled"});
        return plan;
    }

    const auto disabled = lowered_set(authority.daemon_disabled_tools);
    const auto allowed = lowered_set(authority.daemon_allowed_tools);
    std::unordered_set<std::string> tanit_allowed_seen;
    std::unordered_set<std::string> tanit_ask_seen;

    for (const auto& name : requested_tanit_names) {
        if (contains_ci(disabled, name)) {
            plan.denied.push_back({name, "daemon_tool_disabled"});
            continue;
        }
        if (authority.daemon_allowlist_set && !contains_ci(allowed, name)) {
            plan.denied.push_back({name, "daemon_tool_not_allowed"});
            continue;
        }
        if (authority.is_owner_loopback) {
            push_unique_ci(plan.tanit_allowed, tanit_allowed_seen, name);
            continue;
        }
        if (!authority.has_peer_policy) {
            plan.denied.push_back({name, "peer_grant_missing"});
            continue;
        }
        const std::string resource = "tool:" + name;
        const GrantDecision dec = evaluate_grant(
            authority.peer_policy,
            {"tools.call", "call", resource},
            arrival,
            authority.now_unix);
        if (dec.verdict == Verdict::Allow) {
            push_unique_ci(plan.tanit_allowed, tanit_allowed_seen, name);
        } else if (dec.verdict == Verdict::Ask) {
            push_unique_ci(plan.tanit_ask, tanit_ask_seen, name);
        } else {
            plan.denied.push_back({name, "peer_grant_denied"});
        }
    }

    return plan;
}

} // namespace pm::node::chat
