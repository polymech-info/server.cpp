#include "pm/node/tool_registry.hpp"

#include "string/string_utils.hpp"

#include <unordered_map>

namespace pm::node::chat {
namespace {

const char* executor_name(ToolExecutor executor)
{
    switch (executor) {
    case ToolExecutor::Client:
        return "client";
    case ToolExecutor::Tanit:
        return "tanit";
    case ToolExecutor::Mcp:
        return "mcp";
    }
    return "unknown";
}

bool register_one(ToolRegistry& registry,
                  std::unordered_map<std::string, ToolExecutor>& owners,
                  std::string_view name,
                  ToolExecutor executor,
                  std::string& error)
{
    const std::string canon = canonical_registered_tool_name(name);
    if (canon.empty())
        return true;
    const auto found = owners.find(canon);
    if (found != owners.end()) {
        if (found->second == executor)
            return true;
        error = std::string("tool name '") + canon + "' is registered as both "
                + executor_name(found->second) + " and " + executor_name(executor);
        return false;
    }
    owners.emplace(canon, executor);
    registry.tools.push_back(RegisteredTool{.name = canon, .executor = executor});
    return true;
}

} // namespace

std::string canonical_registered_tool_name(std::string_view name)
{
    return media::strutil::lower_ascii(media::strutil::trim(std::string(name)));
}

ToolRegistryBuild build_tool_registry(const ToolIntersectionPlan& plan)
{
    ToolRegistryBuild out;
    std::unordered_map<std::string, ToolExecutor> owners;
    for (const auto& name : plan.client_functions) {
        if (!register_one(out.registry, owners, name, ToolExecutor::Client, out.error)) {
            out.ok = false;
            return out;
        }
    }
    for (const auto& name : plan.tanit_allowed) {
        if (!register_one(out.registry, owners, name, ToolExecutor::Tanit, out.error)) {
            out.ok = false;
            return out;
        }
    }
    for (const auto& name : plan.tanit_ask) {
        if (!register_one(out.registry, owners, name, ToolExecutor::Tanit, out.error)) {
            out.ok = false;
            return out;
        }
    }
    for (const auto& mcp : plan.mcp_servers) {
        const std::string label = !mcp.server_label.empty() ? mcp.server_label : mcp.name;
        if (!register_one(out.registry, owners, label, ToolExecutor::Mcp, out.error)) {
            out.ok = false;
            return out;
        }
    }
    return out;
}

std::optional<ToolExecutor> find_tool_executor(const ToolRegistry& registry, std::string_view name)
{
    const std::string canon = canonical_registered_tool_name(name);
    if (canon.empty())
        return std::nullopt;
    for (const auto& tool : registry.tools) {
        if (tool.name == canon)
            return tool.executor;
    }
    return std::nullopt;
}

} // namespace pm::node::chat
