#include "pm/node/command_catalog.hpp"

#include <charconv>

namespace pm::node::commands {
namespace {

bool has_control_chars(std::string_view text) noexcept
{
    for (unsigned char c : text) {
        if (c < 0x20 || c == 0x7f)
            return true;
    }
    return false;
}

bool parse_int_strict(std::string_view text, int& out) noexcept
{
    if (text.empty())
        return false;
    int value = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || ptr != text.data() + text.size())
        return false;
    out = value;
    return true;
}

} // namespace

const std::vector<CommandSpec>& default_node_commands() noexcept
{
    static const std::vector<CommandSpec> catalog = {
        {
            .id = "tanit.start",
            .title = "Start Tanit",
            .group = "app",
            .description = "Start the Tanit tray and configured background services.",
            .kind = CommandKind::Launch,
            .binary = "tanit-cli.exe",
            .fixed_argv = {"tray"},
            .args = {},
            .mutex_name = "Local\\PolyMech_pm-image_tray_mutex",
            .timeout_ms = 15000,
            .wake_accessible = true,
        },
        {
            .id = "tanit.ui.open",
            .title = "Open Tanit App",
            .group = "app",
            .description = "Launch the Tanit desktop application window.",
            .kind = CommandKind::Launch,
            .binary = "tanit.exe",
            .fixed_argv = {},
            .args = {},
            .mutex_name = {},
            .timeout_ms = 8000,
            .wake_accessible = false,
        },
        {
            .id = "tanit.doctor",
            .title = "Node Diagnostics",
            .group = "system",
            .description = "Inspect local LAN, TLS, and peer reachability.",
            .kind = CommandKind::Cli,
            .binary = "tanit-cli.exe",
            .fixed_argv = {"--no-gui", "node", "doctor"},
            .args = {},
            .mutex_name = {},
            .timeout_ms = 15000,
            .wake_accessible = false,
        },
        {
            .id = "tanit.vfs.mounts",
            .title = "List Shared Folders",
            .group = "library",
            .description = "List published VFS mounts on this desktop node.",
            .kind = CommandKind::Cli,
            .binary = "tanit-cli.exe",
            .fixed_argv = {"--no-gui", "vfs", "mounts"},
            .args = {},
            .mutex_name = {},
            .timeout_ms = 10000,
            .wake_accessible = false,
        },
        {
            .id = "tanit.search.status",
            .title = "Library Index Status",
            .group = "library",
            .description = "Show the current library search index status.",
            .kind = CommandKind::Cli,
            .binary = "tanit-cli.exe",
            .fixed_argv = {"--no-gui", "search", "status"},
            .args = {},
            .mutex_name = {},
            .timeout_ms = 10000,
            .wake_accessible = false,
        },
    };
    return catalog;
}

const CommandSpec* find_command(std::string_view id) noexcept
{
    for (const auto& spec : default_node_commands()) {
        if (spec.id == id)
            return &spec;
    }
    return nullptr;
}

bool is_safe_binary_name(std::string_view binary) noexcept
{
    if (binary.empty() || binary.size() > 128)
        return false;
    if (binary == "." || binary == ".." || binary.find("..") != std::string_view::npos)
        return false;
    for (unsigned char c : binary) {
        if (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':')
            return false;
    }
    return true;
}

bool is_safe_mount_name(std::string_view mount) noexcept
{
    if (mount.empty() || mount.size() > 128)
        return false;
    if (mount == "." || mount == ".." || mount.find("..") != std::string_view::npos)
        return false;
    for (unsigned char c : mount) {
        if (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':')
            return false;
    }
    return true;
}

ArgValidationResult validate_and_build_argv(
    const CommandSpec& spec,
    const std::map<std::string, std::string>& supplied_args)
{
    if (!is_safe_binary_name(spec.binary))
        return {false, {}, "command binary name is invalid"};

    // Reject any caller-supplied argument that is not declared in spec.args.
    for (const auto& [key, _] : supplied_args) {
        bool declared = false;
        for (const auto& arg : spec.args) {
            if (arg.name == key) {
                declared = true;
                break;
            }
        }
        if (!declared)
            return {false, {}, "unknown argument: " + key};
    }

    std::vector<std::string> argv = spec.fixed_argv;
    for (const auto& arg : spec.args) {
        const auto it = supplied_args.find(arg.name);
        if (it == supplied_args.end() || it->second.empty()) {
            if (arg.required)
                return {false, {}, "missing required argument: " + arg.name};
            continue;
        }
        const std::string& raw = it->second;
        if (raw.size() > arg.max_len || has_control_chars(raw))
            return {false, {}, "invalid value for argument: " + arg.name};

        switch (arg.type) {
        case ArgType::Bool: {
            if (raw != "true" && raw != "false")
                return {false, {}, "boolean argument must be true or false: " + arg.name};
            if (raw == "true" && !arg.flag.empty())
                argv.push_back(arg.flag);
            break;
        }
        case ArgType::Int: {
            int val = 0;
            if (!parse_int_strict(raw, val))
                return {false, {}, "integer argument is invalid: " + arg.name};
            if (arg.max_val > arg.min_val && (val < arg.min_val || val > arg.max_val))
                return {false, {}, "integer argument out of range: " + arg.name};
            if (!arg.flag.empty())
                argv.push_back(arg.flag);
            argv.push_back(std::to_string(val));
            break;
        }
        case ArgType::Enum: {
            bool matched = false;
            for (const auto& choice : arg.choices) {
                if (choice == raw) {
                    matched = true;
                    break;
                }
            }
            if (!matched)
                return {false, {}, "invalid choice for argument: " + arg.name};
            if (!arg.flag.empty())
                argv.push_back(arg.flag);
            argv.push_back(raw);
            break;
        }
        case ArgType::VfsMount: {
            if (!is_safe_mount_name(raw))
                return {false, {}, "invalid mount name: " + arg.name};
            if (!arg.flag.empty())
                argv.push_back(arg.flag);
            argv.push_back(raw);
            break;
        }
        case ArgType::String: {
            if (!arg.flag.empty())
                argv.push_back(arg.flag);
            argv.push_back(raw);
            break;
        }
        }
    }
    return {true, std::move(argv), {}};
}

std::string_view command_kind_name(CommandKind kind) noexcept
{
    switch (kind) {
    case CommandKind::Launch:
        return "launch";
    case CommandKind::Cli:
        return "cli";
    }
    return "cli";
}

std::string_view arg_type_name(ArgType type) noexcept
{
    switch (type) {
    case ArgType::String:
        return "string";
    case ArgType::Bool:
        return "bool";
    case ArgType::Int:
        return "int";
    case ArgType::Enum:
        return "enum";
    case ArgType::VfsMount:
        return "vfs_mount";
    }
    return "string";
}

} // namespace pm::node::commands
