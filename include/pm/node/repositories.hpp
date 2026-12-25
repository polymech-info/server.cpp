#pragma once

#include "pm/node/folders.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/result.hpp"

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace pm::node {

/// Local node identity and TLS certificate material.
struct LocalIdentity {
    std::string id;
    std::string fingerprint;
    std::string created;
    std::string cert_pem;
    std::string key_pem;
};

/// Non-authoritative chat sharing metadata (preset assignments and pause state).
struct ShareMeta {
    bool paused = false;
    std::map<PeerId, std::string> preset_assignments;
};

/// Authoritative repository for paired devices and their grants (R4, R5, R10).
class PeerRepository {
public:
    virtual ~PeerRepository() = default;

    /// Read-only snapshot of the peer document. Performs no writes (R5).
    [[nodiscard]] virtual Result<PeerDocument> snapshot() const = 0;

    /// Read-only lookup by peer id (R5).
    [[nodiscard]] virtual Result<std::optional<PeerRecord>> find(const PeerId& id) const = 0;

    /// Read-only lookup by SHA-256 hex token hash (R5).
    [[nodiscard]] virtual Result<std::optional<PeerRecord>> find_by_token_hash(const TokenHash& hash) const = 0;

    /// Atomic read-modify-write transaction (R4).
    /// Returning `true` persists the modified document; returning `false` aborts with zero writes (R3).
    [[nodiscard]] virtual Result<void> transact(std::function<Result<bool>(PeerDocument&)> fn) = 0;
};

/// Authoritative repository for the local node identity and TLS keypair (R5).
class IdentityRepository {
public:
    virtual ~IdentityRepository() = default;

    [[nodiscard]] virtual Result<std::optional<LocalIdentity>> load() const = 0;
    [[nodiscard]] virtual Result<LocalIdentity> create_if_absent(std::function<Result<LocalIdentity>()> factory) = 0;
};

/// Non-authoritative outbound dial cache (`peers.json`). May be deleted without losing trust (R10).
class DialCache {
public:
    virtual ~DialCache() = default;

    [[nodiscard]] virtual Result<std::vector<DialRecord>> list() const = 0;
    [[nodiscard]] virtual Result<void> put(const DialRecord& record) = 0;
    [[nodiscard]] virtual Result<void> erase(const PeerId& id) = 0;
};

/// Non-authoritative chat sharing metadata store (R10).
class ShareMetaStore {
public:
    virtual ~ShareMetaStore() = default;

    [[nodiscard]] virtual Result<ShareMeta> load() const = 0;
    [[nodiscard]] virtual Result<void> save(const ShareMeta& meta) = 0;
};

/// Owned bundle of storage backends for one Node instance.
struct NodeStorage {
    std::unique_ptr<PeerRepository> peers;
    std::unique_ptr<FolderRepository> folders;
    std::unique_ptr<IdentityRepository> identity;
    std::unique_ptr<DialCache> dial_cache;
    std::unique_ptr<ShareMetaStore> share_meta;
};

} // namespace pm::node
