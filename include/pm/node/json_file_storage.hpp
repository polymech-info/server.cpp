#pragma once

#include "pm/node/profile_paths.hpp"
#include "pm/node/repositories.hpp"

#include <cstddef>

namespace pm::node {

/// File-backed `PeerRepository` over `<profile>/lan/devices.json` (v4).
/// Owns `ProfilePaths`, cross-process `PairFileLock`, `media::fs::atomic_write`, and `.bak` backup.
class JsonFilePeerRepository final : public PeerRepository {
public:
    explicit JsonFilePeerRepository(ProfilePaths paths, std::size_t max_peers = 64);

    [[nodiscard]] const ProfilePaths& paths() const noexcept { return paths_; }

    [[nodiscard]] Result<PeerDocument> snapshot() const override;
    [[nodiscard]] Result<std::optional<PeerRecord>> find(const PeerId& id) const override;
    [[nodiscard]] Result<std::optional<PeerRecord>> find_by_token_hash(const TokenHash& hash) const override;
    [[nodiscard]] Result<void> transact(std::function<Result<bool>(PeerDocument&)> fn) override;

private:
    [[nodiscard]] Result<PeerDocument> load_locked() const;
    [[nodiscard]] Result<void> write_locked(const PeerDocument& doc, bool backup) const;

    ProfilePaths paths_;
    std::size_t max_peers_;
};

/// File-backed `IdentityRepository` over `<profile>/lan/identity.json`.
class JsonFileIdentityRepository final : public IdentityRepository {
public:
    explicit JsonFileIdentityRepository(ProfilePaths paths);

    [[nodiscard]] Result<std::optional<LocalIdentity>> load() const override;
    [[nodiscard]] Result<LocalIdentity> create_if_absent(std::function<Result<LocalIdentity>()> factory) override;

private:
    ProfilePaths paths_;
};

/// File-backed `DialCache` over `<profile>/lan/peers.json`.
class JsonFileDialCache final : public DialCache {
public:
    explicit JsonFileDialCache(ProfilePaths paths);

    [[nodiscard]] Result<std::vector<DialRecord>> list() const override;
    [[nodiscard]] Result<void> put(const DialRecord& record) override;
    [[nodiscard]] Result<void> erase(const PeerId& id) override;

private:
    ProfilePaths paths_;
};

/// File-backed `ShareMetaStore` over `<profile>/lan/share-grants.json` and `chat-share.json`.
class JsonFileShareMetaStore final : public ShareMetaStore {
public:
    explicit JsonFileShareMetaStore(ProfilePaths paths);

    [[nodiscard]] Result<ShareMeta> load() const override;
    [[nodiscard]] Result<void> save(const ShareMeta& meta) override;

private:
    ProfilePaths paths_;
};

/// Opens the default file-backed `NodeStorage` for a profile directory.
struct JsonFileStorage {
    [[nodiscard]] static NodeStorage open(ProfilePaths paths, std::size_t max_peers = 64);
};

} // namespace pm::node
