#pragma once

#include "pm/node/guest_policy.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/profile_paths.hpp"

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::chat {

struct PresetCatalogEntry {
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

[[nodiscard]] std::vector<PresetCatalogEntry> builtin_share_presets();

/// Profile-scoped owner of `lan/share-presets.json` and `lan/share-grants.json`.
/// Holds no process globals. All `load_*` and `resolve_*` methods are strictly read-only.
class PresetStore {
public:
    explicit PresetStore(ProfilePaths paths);

    /// Strictly read-only. Returns in-memory builtins when the catalog file is missing.
    bool load_catalog(std::vector<PresetCatalogEntry>& out, std::string& err) const;

    /// Explicit write for creating or updating the catalog file.
    bool save_catalog(const std::vector<PresetCatalogEntry>& presets, std::string& err);

    /// Strictly read-only. Returns empty string when no assignment exists.
    [[nodiscard]] std::string load_assignment(std::string_view peer_id) const;

    /// Explicit write for updating one peer's assigned preset id (empty clears).
    bool save_assignment(std::string_view peer_id, std::string_view preset_id, std::string& err);

    /// Strictly read-only. Resolves the active preset for @p peer_id from stored
    /// assignment plus the authoritative `allow_peer` flags.
    [[nodiscard]] PresetCatalogEntry resolve_preset(std::string_view peer_id, bool guest,
                                                    bool chat_on, bool tools_on) const;

private:
    ProfilePaths paths_;
    mutable std::mutex mu_;
};

struct ChangePresetRequest {
    std::string peer_id;
    std::optional<int> expected_revision;
    std::string preset_id; // "" or "off" turns Chat and tools off and clears assignment
    /// Optional networks to apply when enabling Chat for a guest with empty networks.
    std::optional<std::vector<std::string>> guest_networks;
    /// Explicit clock for guest lifetime calculation (0 disables lifetime stamping).
    std::int64_t now_unix = 0;
};

struct ChangePresetResult {
    bool ok = false;
    std::string error;
    PeerRecord peer;
    std::string assigned_preset;
    std::vector<std::string> affected_capabilities;
    /// True when `devices.json` was committed before a failure writing `share-grants.json`.
    bool committed_grant = false;
    bool assignment_pending = false;
};

/// Single unified preset-change coordinator for both desktop and phone.
/// Always commits `devices.json` first (authoritative), then `share-grants.json`.
class ChatSharing {
public:
    ChatSharing(PeerAccessStore& peers, PresetStore& presets, GuestPolicy guest_policy = default_guest_policy());

    [[nodiscard]] ChangePresetResult change_preset(const ChangePresetRequest& request,
                                                   const SessionNotifier& notifier = {});

private:
    PeerAccessStore& peers_;
    PresetStore& presets_;
    GuestPolicy guest_policy_;
};

} // namespace pm::node::chat
