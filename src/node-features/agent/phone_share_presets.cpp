#include "pm/node/phone_share_presets.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <mutex>

namespace pm::node {
namespace {

std::mutex g_mu;

std::filesystem::path presets_file(const std::string& profile)
{
    return std::filesystem::path(profile) / "lan" / "share-presets.json";
}

std::filesystem::path grants_file(const std::string& profile)
{
    return std::filesystem::path(profile) / "lan" / "share-grants.json";
}

std::vector<std::string> string_list(const nlohmann::json& row, const char* key)
{
    std::vector<std::string> out;
    if (!row.contains(key) || !row[key].is_array())
        return out;
    for (const auto& item : row[key]) {
        if (item.is_string() && !item.get<std::string>().empty())
            out.push_back(item.get<std::string>());
    }
    return out;
}

SharePreset parse_preset(const nlohmann::json& row)
{
    SharePreset preset;
    if (!row.is_object())
        return preset;
    preset.id = row.value("id", "");
    preset.name = row.value("name", preset.id);
    preset.chat = row.value("chat", true);
    preset.path_tools = row.value("path_tools", false);
    preset.mcp = row.value("mcp", false);
    preset.allowed_path_tools = string_list(row, "allowed_path_tools");
    preset.disabled_path_tools = string_list(row, "disabled_path_tools");
    preset.mcp_servers = string_list(row, "mcp_servers");
    preset.disabled_mcp_servers = string_list(row, "disabled_mcp_servers");
    return preset;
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

bool write_json(const std::filesystem::path& path, const nlohmann::json& doc, std::string& err)
{
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            err = "could not save share presets";
            return false;
        }
        out << doc.dump(2);
        out.flush();
        if (!out) {
            err = "could not save share presets";
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        std::filesystem::rename(tmp, path, ec);
    }
    if (ec) {
        err = "could not save share presets";
        return false;
    }
    return true;
}

nlohmann::json read_json(const std::filesystem::path& path)
{
    std::ifstream in(path);
    if (!in)
        return nlohmann::json::object();
    auto doc = nlohmann::json::parse(in, nullptr, false);
    return doc.is_object() ? doc : nlohmann::json::object();
}

const SharePreset* find_preset(const std::vector<SharePreset>& presets, std::string_view id)
{
    for (const auto& preset : presets) {
        if (preset.id == id)
            return &preset;
    }
    return nullptr;
}

void unique_presets(std::vector<SharePreset>& presets)
{
    std::vector<SharePreset> unique;
    unique.reserve(presets.size());
    for (auto& preset : presets) {
        if (preset.id.empty() || find_preset(unique, preset.id))
            continue;
        unique.push_back(std::move(preset));
    }
    presets = std::move(unique);
}

bool smashed_builtins(const std::vector<SharePreset>& presets)
{
    for (const auto& builtin : share_preset_builtins()) {
        const auto* found = find_preset(presets, builtin.id);
        if (!found || !found->path_tools || !found->mcp)
            return false;
    }
    return true;
}

bool restore_builtin_flags(std::vector<SharePreset>& presets)
{
    if (!smashed_builtins(presets))
        return false;
    for (const auto& builtin : share_preset_builtins()) {
        for (auto& preset : presets) {
            if (preset.id != builtin.id)
                continue;
            preset.chat = builtin.chat;
            preset.path_tools = builtin.path_tools;
            preset.mcp = builtin.mcp;
        }
    }
    return true;
}

nlohmann::json catalog_json(const std::vector<SharePreset>& presets)
{
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& preset : presets)
        rows.push_back(preset_json(preset));
    return {{"presets", std::move(rows)}};
}

} // namespace

std::vector<SharePreset> share_preset_builtins()
{
    return {
        SharePreset{"basic", "Basic", true, false, false, {}, {}, {}, {}},
        SharePreset{"mcp", "MCP", true, false, true, {}, {}, {}, {}},
        SharePreset{"tools", "Phone tools", true, true, false, {}, {}, {}, {}},
        SharePreset{"full", "Full", true, true, true, {}, {}, {}, {}},
    };
}

bool share_presets_load(const std::string& profile_dir, std::vector<SharePreset>& out, std::string& err)
{
    out.clear();
    if (profile_dir.empty()) {
        err = "no profile";
        return false;
    }
    std::lock_guard<std::mutex> lock(g_mu);
    const auto path = presets_file(profile_dir);
    if (!std::filesystem::exists(path)) {
        out = share_preset_builtins();
        nlohmann::json rows = nlohmann::json::array();
        for (const auto& preset : out)
            rows.push_back(preset_json(preset));
        return write_json(path, {{"presets", std::move(rows)}}, err);
    }
    const auto doc = read_json(path);
    if (doc.contains("presets") && doc["presets"].is_array()) {
        for (const auto& row : doc["presets"]) {
            auto preset = parse_preset(row);
            if (!preset.id.empty())
                out.push_back(std::move(preset));
        }
    }
    unique_presets(out);
    if (out.empty())
        out = share_preset_builtins();
    if (restore_builtin_flags(out))
        return write_json(path, catalog_json(out), err);
    return true;
}

bool share_presets_save(const std::string& profile_dir, const std::vector<SharePreset>& presets, std::string& err)
{
    if (profile_dir.empty()) {
        err = "no profile";
        return false;
    }
    auto rows_in = presets.empty() ? share_preset_builtins() : presets;
    unique_presets(rows_in);
    if (rows_in.empty()) {
        err = "a share preset needs an id";
        return false;
    }
    std::lock_guard<std::mutex> lock(g_mu);
    return write_json(presets_file(profile_dir), catalog_json(rows_in), err);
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
    std::lock_guard<std::mutex> lock(g_mu);
    const auto doc = read_json(grants_file(profile_dir));
    if (!doc.contains("peers") || !doc["peers"].is_object())
        return {};
    const auto found = doc["peers"].find(std::string(peer_id));
    if (found == doc["peers"].end() || !found->is_string())
        return {};
    return found->get<std::string>();
}

bool share_preset_assign(const std::string& profile_dir, std::string_view peer_id, std::string_view preset_id,
                         std::string& err)
{
    if (profile_dir.empty() || peer_id.empty()) {
        err = "no profile";
        return false;
    }
    std::lock_guard<std::mutex> lock(g_mu);
    auto doc = read_json(grants_file(profile_dir));
    if (!doc.contains("peers") || !doc["peers"].is_object())
        doc["peers"] = nlohmann::json::object();
    if (preset_id.empty())
        doc["peers"].erase(std::string(peer_id));
    else
        doc["peers"][std::string(peer_id)] = std::string(preset_id);
    return write_json(grants_file(profile_dir), doc, err);
}

SharePreset share_preset_for_peer(const std::string& profile_dir, std::string_view peer_id, bool guest,
                                  bool chat_on, bool tools_on)
{
    SharePreset off;
    off.id = "off";
    off.name = "Off";
    off.chat = false;
    if (!chat_on)
        return off;

    std::vector<SharePreset> presets;
    std::string err;
    if (!share_presets_load(profile_dir, presets, err))
        presets = share_preset_builtins();

    const auto assigned = share_preset_assigned(profile_dir, peer_id);
    if (const auto* found = find_preset(presets, assigned))
        return *found;
    if (tools_on) {
        if (const auto* found = find_preset(presets, "full"))
            return *found;
    }
    if (guest) {
        if (const auto* found = find_preset(presets, "basic"))
            return *found;
    }
    if (const auto* found = find_preset(presets, tools_on ? "full" : "basic"))
        return *found;
    return presets.front();
}

} // namespace pm::node
