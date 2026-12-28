#pragma once

#include "pm/node/responses_policy.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::chat {

enum class ToolExecutor {
    Client,
    Tanit,
    Mcp,
};

struct RegisteredTool {
    std::string  name;
    ToolExecutor executor = ToolExecutor::Client;
};

/// Per-request ownership of every offered tool name. Dispatch reads this;
/// the catalog shown to the model is not the authority.
struct ToolRegistry {
    std::vector<RegisteredTool> tools;
};

struct ToolRegistryBuild {
    ToolRegistry registry;
    bool         ok = true;
    std::string  error;
};

/// Canonical ASCII tool name used for registry membership.
[[nodiscard]] std::string canonical_registered_tool_name(std::string_view name);

/// Registers client functions, authorized Tanit tools, and MCP server labels.
/// The same name may not belong to two executors.
[[nodiscard]] ToolRegistryBuild build_tool_registry(const ToolIntersectionPlan& plan);

[[nodiscard]] std::optional<ToolExecutor> find_tool_executor(const ToolRegistry& registry,
                                                             std::string_view name);

} // namespace pm::node::chat
