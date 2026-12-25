#include "pm/node/phone_share_presets.hpp"

#include "pm/node/preset_sharing.hpp"
#include "pm/node/profile_paths.hpp"

#include <nlohmann/json.hpp>

namespace pm::node {
namespace {

SharePreset from_entry(const chat::PresetCatalogEntry& entry)
{
    return SharePreset{
        entry.id,
        entry.name,
        entry.chat,
        entry.path_tools,
        entry.mcp,
        entry.allowed_path_tools,
        entry.disabled_path_tools,
        entry.mcp_servers,
        entry.disabled_mcp_servers,
    };
}

chat::PresetCatalogEntry to_entry(const SharePreset& preset)
{
    return chat::PresetCatalogEntry{
        preset.id,
        preset.name,
        preset.chat,
        preset.path_tools,
        preset.mcp,
        preset.allowed_path_tools,
        preset.disabled_path_tools,
        preset.mcp_servers,
        preset.disabled_mcp_servers,
    };
}

nlohmann::json preset_json(const SharePreset& preset)
{
    return {
        {"id", preset.id},
        {"name", preset.name},
        {"chat", preset.chat},
        {"path_tools", preset.path_tools},
        {"mcp", preset.mcp},
        {"allowed_path_tools", preset.allowed_path_tools},
        {"disabled_path_tools", preset.disabled_path_tools},
        {"mcp_servers", preset.mcp_servers},
        {"disabled_mcp_servers", preset.disabled_mcp_servers},
    };
}

} // namespace

std::vector<SharePreset> share_preset_builtins()
{
    std::vector<SharePreset> out;
    for (const auto& entry : chat::builtin_share_presets())
        out.push_back(from_entry(entry));
    return out;
}

bool share_presets_load(const std::string& profile_dir, std::vector<SharePreset>& out, std::string& err)
{
    out.clear();
    if (profile_dir.empty()) {
        err = "no profile";
        return false;
    }
    chat::PresetStore store(ProfilePaths::for_profile(profile_dir));
    std::vector<chat::PresetCatalogEntry> entries;
    if (!store.load_catalog(entries, err))
        return false;
    out.reserve(entries.size());
    for (const auto& entry : entries)
        out.push_back(from_entry(entry));
    return true;
}

bool share_presets_save(const std::string& profile_dir, const std::vector<SharePreset>& presets, std::string& err)
{
    if (profile_dir.empty()) {
        err = "no profile";
        return false;
    }
    chat::PresetStore store(ProfilePaths::for_profile(profile_dir));
    std::vector<chat::PresetCatalogEntry> entries;
    entries.reserve(presets.size());
    for (const auto& preset : presets)
        entries.push_back(to_entry(preset));
    return store.save_catalog(entries, err);
}

std::string share_presets_json(const std::string& profile_dir)
{
    std::vector<SharePreset> presets;
    std::string err;
    if (!share_presets_load(profile_dir, presets, err))
        return nlohmann::json{{"ok", false}, {"error", err.empty() ? "could not read share presets" : err}}.dump();
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& preset : presets)
        rows.push_back(preset_json(preset));
    return nlohmann::json{{"ok", true}, {"presets", std::move(rows)}}.dump();
}

std::string share_preset_assigned(const std::string& profile_dir, std::string_view peer_id)
{
    if (profile_dir.empty() || peer_id.empty())
        return {};
    chat::PresetStore store(ProfilePaths::for_profile(profile_dir));
    return store.load_assignment(peer_id);
}

bool share_preset_assign(const std::string& profile_dir, std::string_view peer_id, std::string_view preset_id,
                         std::string& err)
{
    if (profile_dir.empty() || peer_id.empty()) {
        err = "no profile";
        return false;
    }
    chat::PresetStore store(ProfilePaths::for_profile(profile_dir));
    return store.save_assignment(peer_id, preset_id, err);
}

SharePreset share_preset_for_peer(const std::string& profile_dir, std::string_view peer_id, bool guest,
                                  bool chat_on, bool tools_on)
{
    if (profile_dir.empty()) {
        SharePreset off;
        off.id = "off";
        off.name = "Off";
        off.chat = false;
        return off;
    }
    chat::PresetStore store(ProfilePaths::for_profile(profile_dir));
    return from_entry(store.resolve_preset(peer_id, guest, chat_on, tools_on));
}

} // namespace pm::node
