#pragma once

// Guest share presets. The owner holding the phone keeps full local Chat.
// A remote peer, especially a browser guest, is assigned one of these
// presets. The catalog lives in lan/share-presets.json and is editable.
// The assignment lives in lan/share-grants.json.

#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

struct SharePreset {
    std::string id;
    std::string name;
    bool chat = true;
    bool path_tools = false;
    bool mcp = false;
    std::vector<std::string> allowed_path_tools;
    std::vector<std::string> disabled_path_tools;
    std::vector<std::string> mcp_servers;
    std::vector<std::string> disabled_mcp_servers;
};

/// Built-in catalog: basic, mcp, tools, full. Written when the file is missing.
[[nodiscard]] std::vector<SharePreset> share_preset_builtins();

/// Loads the catalog, writing the builtins when the file is absent.
/// Duplicate ids keep the first row. If every builtin id is present and
/// each of those rows allows both path tools and MCP, the builtin flags
/// are restored so Basic, MCP, Phone tools, and Full stay distinct.
bool share_presets_load(const std::string& profile_dir, std::vector<SharePreset>& out, std::string& err);

/// Replaces the catalog. An empty list restores the builtins. Duplicate
/// ids keep the first row.
bool share_presets_save(const std::string& profile_dir, const std::vector<SharePreset>& presets,
                        std::string& err);

/// JSON `{presets:[...]}` for the settings UI.
[[nodiscard]] std::string share_presets_json(const std::string& profile_dir);

/// Assigned preset id, or empty when this peer has none.
[[nodiscard]] std::string share_preset_assigned(const std::string& profile_dir, std::string_view peer_id);

/// Stores the assignment. An empty id clears it.
bool share_preset_assign(const std::string& profile_dir, std::string_view peer_id, std::string_view preset_id,
                         std::string& err);

/// Resolves the preset a served turn should run. Guests with Chat on and no
/// assignment get `basic`. A tools grant without an assignment gets `full`.
[[nodiscard]] SharePreset share_preset_for_peer(const std::string& profile_dir, std::string_view peer_id,
                                                bool guest, bool chat_on, bool tools_on);

} // namespace pm::node
