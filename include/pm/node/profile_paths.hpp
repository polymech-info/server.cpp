#pragma once

#include <filesystem>

namespace pm::node {

/// Canonical profile file and directory layout for one Tanit node instance.
/// Constructed at the host boundary and passed into stores and listeners.
struct ProfilePaths {
    std::filesystem::path profile_dir;
    std::filesystem::path lan_dir;

    std::filesystem::path devices_file;
    std::filesystem::path peers_file;
    std::filesystem::path identity_file;
    std::filesystem::path bound_file;
    std::filesystem::path share_presets_file;
    std::filesystem::path share_grants_file;
    std::filesystem::path chat_share_file;
    std::filesystem::path mounts_cache_file;
    std::filesystem::path listener_key_file;
    std::filesystem::path listener_crt_file;
    /// Stays at `<profile>/phone-node-id` until a reader migrates it under `lan/`.
    std::filesystem::path node_id_file;
    /// Static guest shell assets. Defaults to `<profile>/lan/guest-chat`, but
    /// desktop hosts can point directly at their staged `dist-guest` directory
    /// without copying files during route registration.
    std::filesystem::path guest_assets_dir;

    struct Options {
        std::filesystem::path guest_assets_override{};
    };

    [[nodiscard]] static ProfilePaths for_profile(const std::filesystem::path& profile_dir)
    {
        return for_profile(profile_dir, Options{});
    }
    [[nodiscard]] static ProfilePaths for_profile(const std::filesystem::path& profile_dir,
                                                  const Options& options);
};

} // namespace pm::node
