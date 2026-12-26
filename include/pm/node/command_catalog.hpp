#pragma once

// Curated node-level command catalog and pure argument validator.
// Independent of FEATURE_LLM: works on lightweight `node serve` builds.
// Pure domain header: zero JSON, HTTP, filesystem, or platform includes.

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::commands {

enum class CommandKind {
    Launch,
    Cli,
};

enum class ArgType {
    String,
    Bool,
    Int,
    Enum,
    VfsMount,
};

struct CommandArgSpec {
    std::string name;
    std::string label;
    ArgType type = ArgType::String;
    bool required = false;
    std::vector<std::string> choices;
    int min_val = 0;
    int max_val = 0;
    std::size_t max_len = 256;
    /// Optional CLI flag prefix (e.g. "--mount"). Empty passes as positional.
    std::string flag;
};

struct CommandSpec {
    std::string id;
    std::string title;
    std::string group;
    std::string description;
    CommandKind kind = CommandKind::Cli;
    /// Binary filename inside the peer's bound installation directory (no path separators).
    std::string binary;
    std::vector<std::string> fixed_argv;
    std::vector<CommandArgSpec> args;
    /// Optional Win32 mutex name used to detect whether a `Launch` target is already running.
    std::string mutex_name;
    int timeout_ms = 15000;
    /// When true, `host.wake` (`start`) also authorizes this command (e.g. `tanit.start`).
    bool wake_accessible = false;
};

struct ArgValidationResult {
    bool ok = false;
    std::vector<std::string> argv;
    std::string error;
};

[[nodiscard]] const std::vector<CommandSpec>& default_node_commands() noexcept;

[[nodiscard]] const CommandSpec* find_command(std::string_view id) noexcept;

[[nodiscard]] bool is_safe_binary_name(std::string_view binary) noexcept;

[[nodiscard]] bool is_safe_mount_name(std::string_view mount) noexcept;

[[nodiscard]] ArgValidationResult validate_and_build_argv(
    const CommandSpec& spec,
    const std::map<std::string, std::string>& supplied_args);

[[nodiscard]] std::string_view command_kind_name(CommandKind kind) noexcept;

[[nodiscard]] std::string_view arg_type_name(ArgType type) noexcept;

} // namespace pm::node::commands
