#include "pm/node/memory_storage.hpp"

#include <algorithm>
#include <utility>

namespace pm::node {

MemoryPeerRepository::MemoryPeerRepository(PeerDocument initial)
    : doc_(std::move(initial))
{
}

Result<PeerDocument> MemoryPeerRepository::snapshot() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return doc_;
}

Result<std::optional<PeerRecord>> MemoryPeerRepository::find(const PeerId& id) const
{
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& peer : doc_.peers) {
        if (peer.id == id)
            return std::optional<PeerRecord>(peer);
    }
    return std::optional<PeerRecord>(std::nullopt);
}

Result<std::optional<PeerRecord>> MemoryPeerRepository::find_by_token_hash(const TokenHash& hash) const
{
    if (hash.empty())
        return std::optional<PeerRecord>(std::nullopt);
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& peer : doc_.peers) {
        if (!peer.token_sha256.empty() && peer.token_sha256 == hash)
            return std::optional<PeerRecord>(peer);
    }
    return std::optional<PeerRecord>(std::nullopt);
}

Result<void> MemoryPeerRepository::transact(std::function<Result<bool>(PeerDocument&)> fn)
{
    std::lock_guard<std::mutex> lock(mu_);
    PeerDocument draft = doc_;
    auto decision = fn(draft);
    if (!decision)
        return decision.error();
    if (*decision)
        doc_ = std::move(draft);
    return {};
}

Result<std::optional<LocalIdentity>> MemoryIdentityRepository::load() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return identity_;
}

Result<LocalIdentity> MemoryIdentityRepository::create_if_absent(std::function<Result<LocalIdentity>()> factory)
{
    std::lock_guard<std::mutex> lock(mu_);
    if (identity_.has_value())
        return *identity_;
    auto created = factory();
    if (!created)
        return created.error();
    identity_ = *created;
    return *identity_;
}

Result<std::vector<DialRecord>> MemoryDialCache::list() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return rows_;
}

Result<void> MemoryDialCache::put(const DialRecord& record)
{
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& row : rows_) {
        if (row.id == record.id) {
            row = record;
            return {};
        }
    }
    rows_.push_back(record);
    return {};
}

Result<void> MemoryDialCache::erase(const PeerId& id)
{
    std::lock_guard<std::mutex> lock(mu_);
    std::erase_if(rows_, [&](const DialRecord& row) { return row.id == id; });
    return {};
}

Result<FolderCatalog> MemoryFolderRepository::load() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return catalog_;
}

Result<void> MemoryFolderRepository::transact(std::function<Result<bool>(FolderCatalog&)> fn)
{
    std::lock_guard<std::mutex> lock(mu_);
    FolderCatalog draft = catalog_;
    auto decision = fn(draft);
    if (!decision)
        return decision.error();
    if (*decision)
        catalog_ = std::move(draft);
    return {};
}

Result<ShareMeta> MemoryShareMetaStore::load() const
{
    std::lock_guard<std::mutex> lock(mu_);
    return meta_;
}

Result<void> MemoryShareMetaStore::save(const ShareMeta& meta)
{
    std::lock_guard<std::mutex> lock(mu_);
    meta_ = meta;
    return {};
}

NodeStorage make_memory_storage(PeerDocument initial)
{
    return NodeStorage{
        .peers = std::make_unique<MemoryPeerRepository>(std::move(initial)),
        .folders = std::make_unique<MemoryFolderRepository>(),
        .identity = std::make_unique<MemoryIdentityRepository>(),
        .dial_cache = std::make_unique<MemoryDialCache>(),
        .share_meta = std::make_unique<MemoryShareMetaStore>(),
    };
}

} // namespace pm::node
