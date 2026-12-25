#include "pm/node/json_file_storage.hpp"

#include "pm/node/identity_store.hpp"
#include "pm/node/memory_storage.hpp"
#include "pm/node/pair_file_lock.hpp"
#include "pm/node/peer_codec_v4.hpp"
#include "pm/node/preset_sharing.hpp"

#include "fs/atomic_write.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <windows.h>
#endif

namespace pm::node {

JsonFilePeerRepository::JsonFilePeerRepository(ProfilePaths paths, std::size_t max_peers)
    : paths_(std::move(paths))
    , max_peers_(max_peers)
{
}

Result<PeerDocument> JsonFilePeerRepository::load_locked() const
{
    std::error_code ec;
    if (!std::filesystem::exists(paths_.devices_file, ec))
        return PeerDocument{};
    std::ifstream in(paths_.devices_file, std::ios::binary);
    if (!in)
        return fail("could not read pair file");
    const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
    if (parsed.is_discarded())
        return fail("pair file is not valid JSON");
    PeerDocument doc;
    std::string err;
    if (!decode_peer_document_v4(parsed, doc, err))
        return fail(err.empty() ? "could not decode pair file" : std::move(err));
    return doc;
}

Result<void> JsonFilePeerRepository::write_locked(const PeerDocument& doc, bool backup) const
{
    if (max_peers_ > 0 && doc.peers.size() > max_peers_)
        return fail("peer limit exceeded");
    const std::string body = encode_peer_document_v4(doc).dump(2);
    std::error_code ec;
    if (backup && std::filesystem::exists(paths_.devices_file, ec)) {
        std::filesystem::path bak = paths_.devices_file;
        bak += ".bak";
#if defined(_WIN32)
        if (!CopyFileW(paths_.devices_file.c_str(), bak.c_str(), FALSE))
            return fail("could not back up the pair file");
#else
        std::filesystem::copy_file(paths_.devices_file, bak,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
            return fail("could not back up the pair file");
#endif
    }
    std::string err;
    if (!media::fs::atomic_write(paths_.devices_file, body, err))
        return fail(err.empty() ? "could not write the pair file" : std::move(err));
    return {};
}

Result<PeerDocument> JsonFilePeerRepository::snapshot() const
{
    std::error_code ec;
    if (!std::filesystem::exists(paths_.devices_file, ec))
        return PeerDocument{};
    std::string err;
    PairFileLock gate(paths_.devices_file, PairFileLock::Mode::Shared, err);
    if (!gate)
        return fail(err.empty() ? "could not lock pair file" : std::move(err));
    return load_locked();
}

Result<std::optional<PeerRecord>> JsonFilePeerRepository::find(const PeerId& id) const
{
    auto doc = snapshot();
    if (!doc)
        return doc.error();
    for (auto& peer : doc->peers) {
        if (peer.id == id)
            return std::optional<PeerRecord>(std::move(peer));
    }
    return std::optional<PeerRecord>(std::nullopt);
}

Result<std::optional<PeerRecord>> JsonFilePeerRepository::find_by_token_hash(const TokenHash& hash) const
{
    if (hash.empty())
        return std::optional<PeerRecord>(std::nullopt);
    auto doc = snapshot();
    if (!doc)
        return doc.error();
    for (auto& peer : doc->peers) {
        if (!peer.token_sha256.empty() && peer.token_sha256 == hash)
            return std::optional<PeerRecord>(std::move(peer));
    }
    return std::optional<PeerRecord>(std::nullopt);
}

Result<void> JsonFilePeerRepository::transact(std::function<Result<bool>(PeerDocument&)> fn)
{
    std::string err;
    PairFileLock gate(paths_.devices_file, PairFileLock::Mode::Exclusive, err);
    if (!gate)
        return fail(err.empty() ? "could not lock pair file" : std::move(err));
    auto loaded = load_locked();
    if (!loaded)
        return loaded.error();
    PeerDocument draft = std::move(*loaded);
    auto decision = fn(draft);
    if (!decision)
        return decision.error();
    if (!*decision)
        return {};
    return write_locked(draft, true);
}

// ---- JsonFileIdentityRepository

JsonFileIdentityRepository::JsonFileIdentityRepository(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

Result<std::optional<LocalIdentity>> JsonFileIdentityRepository::load() const
{
    std::error_code ec;
    if (!std::filesystem::exists(paths_.identity_file, ec))
        return std::optional<LocalIdentity>(std::nullopt);
    InstallationIdentity ident;
    std::string err;
    if (!read_identity_file(paths_.identity_file, ident, err))
        return fail(err.empty() ? "could not read identity file" : std::move(err));
    return std::optional<LocalIdentity>(LocalIdentity{
        .id = std::move(ident.id),
        .fingerprint = std::move(ident.fingerprint),
        .created = std::move(ident.created),
    });
}

Result<LocalIdentity> JsonFileIdentityRepository::create_if_absent(std::function<Result<LocalIdentity>()> factory)
{
    auto existing = load();
    if (!existing)
        return existing.error();
    if (existing->has_value())
        return **existing;
    auto created = factory();
    if (!created)
        return created.error();
    InstallationIdentity ident{
        .id = created->id,
        .fingerprint = created->fingerprint,
        .created = created->created,
    };
    std::string err;
    if (!write_identity_file(paths_.identity_file, ident, err))
        return fail(err.empty() ? "could not write identity file" : std::move(err));
    return *created;
}

// ---- JsonFileDialCache

JsonFileDialCache::JsonFileDialCache(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

Result<std::vector<DialRecord>> JsonFileDialCache::list() const
{
    std::error_code ec;
    if (!std::filesystem::exists(paths_.peers_file, ec))
        return std::vector<DialRecord>{};
    std::ifstream in(paths_.peers_file, std::ios::binary);
    if (!in)
        return fail("could not read dial cache");
    const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
    if (!parsed.is_object() || !parsed.contains("peers") || !parsed["peers"].is_array())
        return std::vector<DialRecord>{};
    std::vector<DialRecord> out;
    for (const auto& row : parsed["peers"]) {
        if (!row.is_object())
            continue;
        DialRecord rec;
        rec.id = row.value("id", std::string{});
        if (rec.id.empty())
            continue;
        rec.name = row.value("name", std::string{});
        rec.tls_fp = row.value("tls_fp", std::string{});
        rec.dial_token = row.value("token", std::string{});
        rec.last_seen = row.value("last_seen", std::string{});
        if (row.contains("urls") && row["urls"].is_array()) {
            for (const auto& u : row["urls"]) {
                if (u.is_string() && !u.get<std::string>().empty())
                    rec.urls.push_back(u.get<std::string>());
            }
        }
        out.push_back(std::move(rec));
    }
    return out;
}

namespace {

Result<void> write_dial_cache_file(const std::filesystem::path& peers_file,
                                   const std::vector<DialRecord>& rows)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& row : rows) {
        arr.push_back({
            {"id", row.id},
            {"name", row.name},
            {"tls_fp", row.tls_fp},
            {"urls", row.urls},
            {"token", row.dial_token},
            {"last_seen", row.last_seen},
        });
    }
    const nlohmann::json doc{{"version", 1}, {"peers", std::move(arr)}};
    std::string err;
    if (!media::fs::atomic_write(peers_file, doc.dump(2), err))
        return fail(err.empty() ? "could not write dial cache" : std::move(err));
    return {};
}

} // namespace

Result<void> JsonFileDialCache::put(const DialRecord& record)
{
    auto current = list();
    if (!current)
        return current.error();
    bool replaced = false;
    for (auto& row : *current) {
        if (row.id == record.id) {
            row = record;
            replaced = true;
            break;
        }
    }
    if (!replaced)
        current->push_back(record);
    return write_dial_cache_file(paths_.peers_file, *current);
}

Result<void> JsonFileDialCache::erase(const PeerId& id)
{
    auto current = list();
    if (!current)
        return current.error();
    const auto before = current->size();
    std::erase_if(*current, [&](const DialRecord& row) { return row.id == id; });
    if (current->size() == before)
        return {};
    return write_dial_cache_file(paths_.peers_file, *current);
}

// ---- JsonFileShareMetaStore

JsonFileShareMetaStore::JsonFileShareMetaStore(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

Result<ShareMeta> JsonFileShareMetaStore::load() const
{
    ShareMeta meta;
    std::error_code ec;
    if (std::filesystem::exists(paths_.share_grants_file, ec)) {
        std::ifstream in(paths_.share_grants_file, std::ios::binary);
        if (in) {
            const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
            if (parsed.is_object() && parsed.contains("assignments") && parsed["assignments"].is_object()) {
                for (auto it = parsed["assignments"].begin(); it != parsed["assignments"].end(); ++it) {
                    if (it.value().is_string())
                        meta.preset_assignments[it.key()] = it.value().get<std::string>();
                }
            }
        }
    }
    if (std::filesystem::exists(paths_.chat_share_file, ec)) {
        std::ifstream in(paths_.chat_share_file, std::ios::binary);
        if (in) {
            const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
            if (parsed.is_object() && parsed.contains("paused") && parsed["paused"].is_boolean())
                meta.paused = parsed["paused"].get<bool>();
        }
    }
    return meta;
}

Result<void> JsonFileShareMetaStore::save(const ShareMeta& meta)
{
    nlohmann::json assignments = nlohmann::json::object();
    for (const auto& [peer_id, preset_id] : meta.preset_assignments)
        assignments[peer_id] = preset_id;
    const nlohmann::json grants_doc{{"version", 1}, {"assignments", std::move(assignments)}};
    std::string err;
    if (!media::fs::atomic_write(paths_.share_grants_file, grants_doc.dump(2), err))
        return fail(err.empty() ? "could not write share grants" : std::move(err));

    nlohmann::json share_doc = nlohmann::json::object();
    std::error_code ec;
    if (std::filesystem::exists(paths_.chat_share_file, ec)) {
        std::ifstream in(paths_.chat_share_file, std::ios::binary);
        if (in) {
            const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
            if (parsed.is_object())
                share_doc = parsed;
        }
    }
    share_doc["paused"] = meta.paused;
    if (!media::fs::atomic_write(paths_.chat_share_file, share_doc.dump(2), err))
        return fail(err.empty() ? "could not write chat share state" : std::move(err));
    return {};
}

NodeStorage JsonFileStorage::open(ProfilePaths paths, std::size_t max_peers)
{
    return NodeStorage{
        .peers = std::make_unique<JsonFilePeerRepository>(paths, max_peers),
        .folders = std::make_unique<MemoryFolderRepository>(),
        .identity = std::make_unique<JsonFileIdentityRepository>(paths),
        .dial_cache = std::make_unique<JsonFileDialCache>(paths),
        .share_meta = std::make_unique<JsonFileShareMetaStore>(std::move(paths)),
    };
}

} // namespace pm::node
