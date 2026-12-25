#pragma once

// Private to node-transports/phone. What the phone units share with each other.
//
// Exported `phone_lan_*` entry points keep their JNI shape. Behind them the
// units pass values and `Result`, and convert once at the boundary.

#include "lan/pair_store.hpp"
#include "pm/node/owner_methods.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/peer_listener.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/result.hpp"
#include "pm/node/runtime.hpp"
#include "pm/server/vfs.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::phone_detail {

// ---- phone_profile.cpp

/// A profile directory this host may open, with its file layout.
struct PhoneProfile {
    std::string dir;
    ProfilePaths paths;

    [[nodiscard]] pm::lan::PairStore pairs() const { return pm::lan::PairStore(paths.devices_file); }
    [[nodiscard]] PeerAccessStore access() const { return PeerAccessStore(paths); }
};

/// Fails with `no profile` for an empty path or a content URI.
Result<PhoneProfile> open_profile(const std::string& profile_dir);
/// Opens a `Node` bound to @p profile's `devices.json` storage (M7).
Result<Node> open_profile_node(const PhoneProfile& profile);
bool profile_ok(const std::string& profile_dir);
std::filesystem::path pair_file(const std::string& profile_dir);

/// One folder edit at a time: published folders, mount names, and the grants that name them.
extern std::mutex folder_mu;

/// Info and warning lines. Never a token, a pair link, or file bytes.
void note(bool warn, const std::string& line);

std::int64_t json_until(const nlohmann::json& conditions);
std::string json_string(const nlohmann::json& obj, const char* key);

/// What `parse_string_list` says when the text is not what it expects.
struct ListWords {
    const char* not_a_list;
    /// Null skips an item that is not a string.
    const char* stray_item = nullptr;
};

/// A JSON array of strings. Empty text is an empty list.
Result<std::vector<std::string>> parse_string_list(const std::string& text, ListWords words);

/// Milliseconds on the monotonic clock. Only differences mean anything.
[[nodiscard]] inline std::int64_t steady_now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// ---- phone_identity.cpp

std::vector<LocalNetwork> local_networks();
/// @p bytes from the OS random source, as lower-case hex. Empty when the source fails.
std::optional<std::string> random_hex(std::size_t bytes);

/// The stored `phone-<hex>` id. Empty when this profile has none yet. No write.
Result<std::string> read_existing_authority(const std::string& profile);
/// The stored id, or a new one written create-only. Named write.
Result<std::string> load_or_create_authority(const std::string& profile);

// ---- phone_folders.cpp

/// @p roots without the ones that may no longer be published.
std::vector<media_cli::VfsRoot> live_roots(const std::string& profile, std::vector<media_cli::VfsRoot> roots);
/// Published roots. Read only. Repair is `refresh_published_folders`.
std::vector<media_cli::VfsRoot> cached_roots(const std::string& profile);
/// Named write: freeze mount names and follow renames.
Result<void> refresh_published_folders(const std::string& profile);

// ---- phone_peers.cpp

/// The store's own error when the row is missing or the file cannot be read.
Result<pm::lan::Peer> find_peer(const PhoneProfile& profile, std::string_view id);
/// `this device is not paired` for a missing, verifying, or revoked row.
Result<pm::lan::Peer> find_paired_peer(const PhoneProfile& profile, std::string_view id);

/// A guest holds chat only. Fails for a guest row, passes for any other.
Result<void> refuse_guest_files(const pm::lan::Peer& peer);

/// One folder a restricted vfs grant names, with `read` or `write`.
struct MountLevel {
    std::string mount;
    std::string level;
};

/// Every folder the vfs rules list, in rule order. A folder can appear twice.
std::vector<MountLevel> listed_mounts(const pm::lan::Grant& grant);

/// The row the settings page shows for one peer.
nlohmann::json peer_json(const pm::lan::Peer& peer, const std::string& profile_dir);

// ---- phone_dial.cpp

/// Drops what earlier dial attempts to @p id showed.
void forget_dial_marks(const std::string& id);

} // namespace pm::node::phone_detail
