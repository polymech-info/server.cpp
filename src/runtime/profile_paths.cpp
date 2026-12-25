#include "pm/node/profile_paths.hpp"

namespace pm::node {

ProfilePaths ProfilePaths::for_profile(const std::filesystem::path& profile_dir,
                                       const Options& options)
{
    ProfilePaths paths;
    paths.profile_dir = profile_dir;
    paths.lan_dir = profile_dir / "lan";
    paths.devices_file = paths.lan_dir / "devices.json";
    paths.peers_file = paths.lan_dir / "peers.json";
    paths.identity_file = paths.lan_dir / "identity.json";
    paths.bound_file = paths.lan_dir / "bound.json";
    paths.share_presets_file = paths.lan_dir / "share-presets.json";
    paths.share_grants_file = paths.lan_dir / "share-grants.json";
    paths.chat_share_file = paths.lan_dir / "chat-share.json";
    paths.mounts_cache_file = paths.lan_dir / "phone-mounts-cache.json";
    paths.listener_key_file = paths.lan_dir / "listener.key";
    paths.listener_crt_file = paths.lan_dir / "listener.crt";
    paths.node_id_file = profile_dir / "phone-node-id";
    paths.guest_assets_dir = options.guest_assets_override.empty()
        ? (paths.lan_dir / "guest-chat")
        : options.guest_assets_override;
    return paths;
}

} // namespace pm::node
