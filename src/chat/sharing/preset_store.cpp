#include "pm/node/preset_sharing.hpp"

#include "fs/atomic_write.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <system_error>
#include <utility>

namespace pm::node::chat {
namespace {

std::string text_or(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

bool flag_or(const nlohmann::json& obj, const char* key, bool fallback)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_boolean())
        return fallback;
    return obj[key].get<bool>();
}

std::vector<std::string> string_list(const nlohmann::json& obj, const char* key)
{
    std::vector<std::string> out;
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_array())
        return out;
    for (const auto& item : obj[key]) {
        if (item.is_string() && !item.get<std::string>().empty())
            out.push_back(item.get<std::string>());
    }
    return out;
}

PresetCatalogEntry parse_entry(const nlohmann::json& row)
{
    PresetCatalogEntry entry;
    if (!row.is_object())
        return entry;
    entry.id = text_or(row, "id");
    entry.name = text_or(row, "name");
    if (entry.name.empty())
        entry.name = entry.id;
    entry.chat = flag_or(row, "chat", true);
    entry.path_tools = flag_or(row, "path_tools", false);
    entry.mcp = flag_or(row, "mcp", false);
    entry.allowed_path_tools = string_list(row, "allowed_path_tools");
    entry.disabled_path_tools = string_list(row, "disabled_path_tools");
    entry.mcp_servers = string_list(row, "mcp_servers");
    entry.disabled_mcp_servers = string_list(row, "disabled_mcp_servers");
    return entry;
}

nlohmann::json encode_entry(const PresetCatalogEntry& entry)
{
    return {
        {"id", entry.id},
        {"name", entry.name},
        {"chat", entry.chat},
        {"path_tools", entry.path_tools},
        {"mcp", entry.mcp},
        {"allowed_path_tools", entry.allowed_path_tools},
        {"disabled_path_tools", entry.disabled_path_tools},
        {"mcp_servers", entry.mcp_servers},
        {"disabled_mcp_servers", entry.disabled_mcp_servers},
    };
}

void deduplicate(std::vector<PresetCatalogEntry>& rows)
{
    std::vector<PresetCatalogEntry> unique;
    for (auto& row : rows) {
        if (row.id.empty())
            continue;
        bool seen = false;
        for (const auto& existing : unique) {
            if (existing.id == row.id) {
                seen = true;
                break;
            }
        }
        if (!seen)
            unique.push_back(std::move(row));
    }
    rows = std::move(unique);
}

nlohmann::json read_json_readonly(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return nlohmann::json::object();
    const auto parsed = nlohmann::json::parse(in, nullptr, false);
    return parsed.is_object() ? parsed : nlohmann::json::object();
}

const PresetCatalogEntry* find_by_id(const std::vector<PresetCatalogEntry>& rows, std::string_view id)
{
    if (id.empty())
        return nullptr;
    for (const auto& row : rows) {
        if (row.id == id)
            return &row;
    }
    return nullptr;
}

} // namespace

std::vector<PresetCatalogEntry> builtin_share_presets()
{
    return {
        PresetCatalogEntry{"basic", "Basic", true, false, false, {}, {}, {}, {}},
        PresetCatalogEntry{"mcp", "MCP", true, false, true, {}, {}, {}, {}},
        PresetCatalogEntry{"tools", "Phone tools", true, true, false, {}, {}, {}, {}},
        PresetCatalogEntry{"full", "Full", true, true, true, {}, {}, {}, {}},
    };
}

PresetStore::PresetStore(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

bool PresetStore::load_catalog(std::vector<PresetCatalogEntry>& out, std::string& err) const
{
    out.clear();
    err.clear();
    std::lock_guard<std::mutex> lock(mu_);
    std::error_code ec;
    if (!std::filesystem::exists(paths_.share_presets_file, ec)) {
        out = builtin_share_presets();
        return true;
    }
    const auto doc = read_json_readonly(paths_.share_presets_file);
    if (doc.contains("presets") && doc["presets"].is_array()) {
        for (const auto& row : doc["presets"]) {
            auto entry = parse_entry(row);
            if (!entry.id.empty())
                out.push_back(std::move(entry));
        }
    }
    deduplicate(out);
    if (out.empty())
        out = builtin_share_presets();
    return true;
}

bool PresetStore::save_catalog(const std::vector<PresetCatalogEntry>& presets, std::string& err)
{
    auto rows = presets.empty() ? builtin_share_presets() : presets;
    deduplicate(rows);
    if (rows.empty()) {
        err = "a share preset needs an id";
        return false;
    }
    nlohmann::json encoded = nlohmann::json::array();
    for (const auto& row : rows)
        encoded.push_back(encode_entry(row));
    std::lock_guard<std::mutex> lock(mu_);
    if (!media::fs::atomic_write_json(paths_.share_presets_file, {{"presets", std::move(encoded)}}, err)) {
        if (err.empty())
            err = "could not save share presets";
        return false;
    }
    return true;
}

std::string PresetStore::load_assignment(std::string_view peer_id) const
{
    if (peer_id.empty())
        return {};
    std::lock_guard<std::mutex> lock(mu_);
    const auto doc = read_json_readonly(paths_.share_grants_file);
    if (!doc.contains("peers") || !doc["peers"].is_object())
        return {};
    const auto found = doc["peers"].find(std::string(peer_id));
    if (found == doc["peers"].end() || !found->is_string())
        return {};
    return found->get<std::string>();
}

bool PresetStore::save_assignment(std::string_view peer_id, std::string_view preset_id, std::string& err)
{
    if (peer_id.empty()) {
        err = "peer id is required";
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    auto doc = read_json_readonly(paths_.share_grants_file);
    if (!doc.contains("peers") || !doc["peers"].is_object())
        doc["peers"] = nlohmann::json::object();
    if (preset_id.empty())
        doc["peers"].erase(std::string(peer_id));
    else
        doc["peers"][std::string(peer_id)] = std::string(preset_id);
    if (!media::fs::atomic_write_json(paths_.share_grants_file, doc, err)) {
        if (err.empty())
            err = "could not save share preset assignment";
        return false;
    }
    return true;
}

PresetCatalogEntry PresetStore::resolve_preset(std::string_view peer_id, bool guest,
                                               bool chat_on, bool tools_on) const
{
    PresetCatalogEntry off;
    off.id = "off";
    off.name = "Off";
    off.chat = false;
    if (!chat_on)
        return off;

    std::vector<PresetCatalogEntry> catalog;
    std::string err;
    if (!load_catalog(catalog, err) || catalog.empty())
        catalog = builtin_share_presets();

    const std::string assigned = load_assignment(peer_id);
    if (const auto* found = find_by_id(catalog, assigned))
        return *found;
    if (tools_on) {
        if (const auto* found = find_by_id(catalog, "full"))
            return *found;
    }
    if (guest) {
        if (const auto* found = find_by_id(catalog, "basic"))
            return *found;
    }
    if (const auto* found = find_by_id(catalog, tools_on ? "full" : "basic"))
        return *found;
    return catalog.front();
}

} // namespace pm::node::chat
