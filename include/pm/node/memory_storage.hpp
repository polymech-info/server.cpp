#pragma once

#include "pm/node/repositories.hpp"

#include <mutex>

namespace pm::node {

/// In-memory `PeerRepository` for package tests and in-process fixtures (R11).
class MemoryPeerRepository final : public PeerRepository {
public:
    explicit MemoryPeerRepository(PeerDocument initial = {});

    [[nodiscard]] Result<PeerDocument> snapshot() const override;
    [[nodiscard]] Result<std::optional<PeerRecord>> find(const PeerId& id) const override;
    [[nodiscard]] Result<std::optional<PeerRecord>> find_by_token_hash(const TokenHash& hash) const override;
    [[nodiscard]] Result<void> transact(std::function<Result<bool>(PeerDocument&)> fn) override;

private:
    mutable std::mutex mu_;
    PeerDocument doc_;
};

/// In-memory `IdentityRepository`.
class MemoryIdentityRepository final : public IdentityRepository {
public:
    [[nodiscard]] Result<std::optional<LocalIdentity>> load() const override;
    [[nodiscard]] Result<LocalIdentity> create_if_absent(std::function<Result<LocalIdentity>()> factory) override;

private:
    mutable std::mutex mu_;
    std::optional<LocalIdentity> identity_;
};

/// In-memory `DialCache`.
class MemoryDialCache final : public DialCache {
public:
    [[nodiscard]] Result<std::vector<DialRecord>> list() const override;
    [[nodiscard]] Result<void> put(const DialRecord& record) override;
    [[nodiscard]] Result<void> erase(const PeerId& id) override;

private:
    mutable std::mutex mu_;
    std::vector<DialRecord> rows_;
};

/// In-memory `FolderRepository`.
class MemoryFolderRepository final : public FolderRepository {
public:
    [[nodiscard]] Result<FolderCatalog> load() const override;
    [[nodiscard]] Result<void> transact(std::function<Result<bool>(FolderCatalog&)> fn) override;

private:
    mutable std::mutex mu_;
    FolderCatalog catalog_;
};

/// In-memory `ShareMetaStore`.
class MemoryShareMetaStore final : public ShareMetaStore {
public:
    [[nodiscard]] Result<ShareMeta> load() const override;
    [[nodiscard]] Result<void> save(const ShareMeta& meta) override;

private:
    mutable std::mutex mu_;
    ShareMeta meta_;
};

/// Creates a self-contained in-memory `NodeStorage` bundle with zero filesystem I/O.
[[nodiscard]] NodeStorage make_memory_storage(PeerDocument initial = {});

} // namespace pm::node
