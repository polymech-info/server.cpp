#include "lan/pair_store.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/pair_file_lock.hpp"
#include "pair_store_internal.hpp"

#include "pm/node/sessions.hpp"

#include "commands/batch_queue.hpp"
#include "fs/atomic_write.hpp"
#include "string/string_utils.hpp"

#include <nlohmann/json.hpp>
#include <picosha2.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <system_error>
#include <unordered_map>
#if defined(_WIN32)
#    include <io.h>
#else
#    include <fcntl.h>
#    include <sys/file.h>
#    include <unistd.h>
#endif

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <windows.h>
#    include <bcrypt.h>
#    if defined(_MSC_VER)
#        pragma comment(lib, "bcrypt.lib")
#    endif
#endif

namespace pm::lan {
using namespace detail;

namespace {

std::mutex& cache_mutex()
{
    static std::mutex mu;
    return mu;
}

struct DocCache {
    bool present = false;
    /// SHA-256 of the file bytes. A same-mtime replacement still misses.
    std::string hash;
    std::string identity;
    std::vector<Peer> rows;
};

std::unordered_map<std::string, DocCache>& doc_cache()
{
    static std::unordered_map<std::string, DocCache> table;
    return table;
}

std::string cache_key(const std::filesystem::path& file)
{
    return file.lexically_normal().generic_string();
}

void publish_cache(const std::filesystem::path& file, std::string_view identity, const std::vector<Peer>& rows,
                   std::string hash);

bool random_bytes(std::uint8_t* out, std::size_t n)
{
#if defined(_WIN32)
    return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out, static_cast<ULONG>(n),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
    std::ifstream in("/dev/urandom", std::ios::binary);
    if (!in)
        return false;
    in.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
    return in.gcount() == static_cast<std::streamsize>(n);
#endif
}

std::string sha256_hex(std::string_view text)
{
    return picosha2::hash256_hex_string(std::string(text));
}

} // namespace

std::string token_fingerprint(std::string_view token)
{
    if (token.empty())
        return {};
    const std::string hex = picosha2::hash256_hex_string(std::string(token));
    return hex.size() >= 8 ? hex.substr(0, 8) : hex;
}

namespace {

bool same_bytes(std::string_view a, std::string_view b) noexcept
{
    unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
    const std::size_t n = a.size() < b.size() ? a.size() : b.size();
    for (std::size_t i = 0; i < n; ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

Trust parse_trust(const std::string& text) noexcept
{
    if (text == "paired")
        return Trust::Paired;
    if (text == "verifying")
        return Trust::Verifying;
    // An unknown word must not read as paired.
    return Trust::Revoked;
}

std::string text_of(const nlohmann::json& row, const char* key)
{
    return row.contains(key) && row[key].is_string() ? row[key].get<std::string>() : std::string{};
}

bool same_pin(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        unsigned char x = static_cast<unsigned char>(a[i]);
        unsigned char y = static_cast<unsigned char>(b[i]);
        if (x >= 'A' && x <= 'F')
            x = static_cast<unsigned char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'F')
            y = static_cast<unsigned char>(y - 'A' + 'a');
        if (x != y)
            return false;
    }
    return true;
}

bool pin_hex(std::string_view text)
{
    if (text.size() != 64)
        return false;
    for (unsigned char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex)
            return false;
    }
    return true;
}

/// `https://hostname[:port][/]`, `https://ipv4[:port][/]`, or `https://[ipv6][:port][/]`.
/// No userinfo, query, fragment, or other path.
bool https_url(std::string_view url)
{
    if (url.size() < 9 || url.size() > 200 || url.rfind("https://", 0) != 0)
        return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '@' || c == '?' || c == '#')
            return false;
    }
    std::string_view rest = url.substr(8);
    if (rest.empty())
        return false;
    if (rest.front() == '[') {
        const auto end = rest.find(']');
        if (end == std::string_view::npos || end < 2)
            return false;
        const std::string_view host = rest.substr(1, end - 1);
        if (host.find(':') == std::string_view::npos)
            return false;
        rest.remove_prefix(end + 1);
    } else {
        const auto slash = rest.find('/');
        const auto colon = rest.find(':');
        const auto host_end = (std::min)(slash, colon);
        if (host_end == 0)
            return false;
        const std::string_view host = rest.substr(0, host_end == std::string_view::npos ? rest.size() : host_end);
        if (host.empty())
            return false;
        for (unsigned char c : host) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
                            || c == '-' || c == '_';
            if (!ok)
                return false;
        }
        rest.remove_prefix(host.size());
    }
    if (!rest.empty() && rest.front() == ':') {
        rest.remove_prefix(1);
        if (rest.empty() || rest.front() == '/')
            return false;
        int port = 0;
        std::size_t i = 0;
        while (i < rest.size() && rest[i] >= '0' && rest[i] <= '9') {
            port = port * 10 + (rest[i] - '0');
            if (port > 65535)
                return false;
            ++i;
        }
        if (i == 0 || port < 1)
            return false;
        rest.remove_prefix(i);
    }
    return rest.empty() || rest == "/";
}

/// Empty, or a wrapped token. `w1:` is the desktop secret store. `aks:v1:` is
/// the phone keystore. A `tn1_` token is plaintext and is never stored.
bool wrapped_dial_token(std::string_view token)
{
    if (token.empty())
        return true;
    if (token.size() > 4096 || token.rfind("tn1_", 0) == 0)
        return false;
    return token.rfind("w1:", 0) == 0 || token.rfind("aks:v1:", 0) == 0;
}

bool read_urls(const nlohmann::json& row, std::vector<std::string>& urls, std::string& err)
{
    urls.clear();
    if (!row.contains("urls"))
        return true;
    if (!row["urls"].is_array()) {
        err = "the pair file is not valid";
        return false;
    }
    for (const auto& item : row["urls"]) {
        if (!item.is_string() || !https_url(item.get<std::string>())) {
            err = "the pair file is not valid";
            return false;
        }
        urls.push_back(item.get<std::string>());
    }
    if (urls.size() > 8) {
        err = "the pair file is not valid";
        return false;
    }
    return true;
}

bool read_text(const std::filesystem::path& file, std::string& bytes, std::string& err)
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        err = "could not open the pair file";
        return false;
    }
    char buf[4096];
    while (in) {
        in.read(buf, sizeof(buf));
        bytes.append(buf, static_cast<std::size_t>(in.gcount()));
    }
    if (in.bad()) {
        err = "could not open the pair file";
        return false;
    }
    return true;
}

bool read_doc(std::string_view text, std::string& identity, std::vector<Peer>& out, std::string& err)
{
    out.clear();
    identity.clear();
    const nlohmann::json doc = nlohmann::json::parse(text, nullptr, false);
    if (!doc.is_object() || !doc.contains("devices") || !doc["devices"].is_array()) {
        err = "the pair file is not valid";
        return false;
    }
    // The desktop ticket file used `v`. This store uses `version`.
    if (doc.contains("v") && !doc.contains("version")) {
        err = "pair file uses ticket scopes";
        return false;
    }
    int version = 0;
    if (doc.contains("version") && doc["version"].is_number_integer())
        version = doc["version"].get<int>();
    if (version != 4) {
        err = "the pair file is version " + std::to_string(version)
              + "; only version 4 is supported. Delete it and pair the devices again";
        return false;
    }
    if (doc.contains("identity") && doc["identity"].is_string())
        identity = doc["identity"].get<std::string>();
    for (const auto& row : doc["devices"]) {
        if (!row.is_object() || (row.contains("scopes") && !row.contains("allow_peer"))) {
            err = row.is_object() && row.contains("scopes") ? "pair file uses ticket scopes"
                                                            : "the pair file is not valid";
            return false;
        }
        if (row.contains("outbound")) {
            err = "the pair file uses outbound; only allow_peer is supported. Delete it and pair the devices again";
            return false;
        }
        Peer peer;
        peer.id = text_of(row, "id");
        if (!peer_id_valid(peer.id)) {
            err = "the pair file has a device id that is not valid";
            return false;
        }
        peer.name = text_of(row, "name");
        peer.peer_fp = text_of(row, "peer_fp");
        peer.tls_fp = text_of(row, "tls_fp");
        if (!read_urls(row, peer.urls, err))
            return false;
        peer.dial_token = text_of(row, "dial_token");
        if (!wrapped_dial_token(peer.dial_token)) {
            err = "the pair file is not valid";
            return false;
        }
        peer.token_sha256 = text_of(row, "token_sha256");
        if (!peer.token_sha256.empty() && peer.token_sha256.size() != 64) {
            err = "the pair file is not valid";
            return false;
        }
        peer.trust = parse_trust(text_of(row, "trust"));
        if (!allow_peer_from_json(row.contains("allow_peer") ? row["allow_peer"] : nlohmann::json::object(),
                                  peer.allow_peer, err))
            return false;
        if (row.contains("allow_peer_revision")) {
            if (!row["allow_peer_revision"].is_number_integer()) {
                err = "the pair file is not valid";
                return false;
            }
            peer.allow_peer.revision = (std::max)(1, row["allow_peer_revision"].get<int>());
        }
        peer.created = text_of(row, "created");
        peer.last_seen = text_of(row, "last_seen");
        peer.guest = row.contains("guest") && row["guest"].is_boolean() && row["guest"].get<bool>();
        if (row.contains("token_until") && row["token_until"].is_number_integer())
            peer.token_until = row["token_until"].get<std::int64_t>();
        for (const auto& have : out) {
            if (have.id == peer.id
                || (!peer.token_sha256.empty() && have.token_sha256 == peer.token_sha256)) {
                err = "the pair file is not valid";
                return false;
            }
        }
        out.push_back(std::move(peer));
    }
    return true;
}

} // namespace

namespace detail {

bool write_doc(const std::filesystem::path& file, std::string_view identity,
               const std::vector<Peer>& rows, std::string& err, bool backup)
{
    nlohmann::json devices = nlohmann::json::array();
    for (const auto& peer : rows) {
        devices.push_back({
            {"id", peer.id},
            {"name", peer.name},
            {"peer_fp", peer.peer_fp},
            {"tls_fp", peer.tls_fp},
            {"urls", peer.urls},
            {"dial_token", peer.dial_token},
            {"token_sha256", peer.token_sha256},
            {"trust", trust_name(peer.trust)},
            {"allow_peer", allow_peer_json(peer.allow_peer)},
            {"allow_peer_revision", peer.allow_peer.revision},
            {"created", peer.created},
            {"last_seen", peer.last_seen},
            {"guest", peer.guest},
            {"token_until", peer.token_until},
        });
    }
    std::error_code ec;
    std::filesystem::path bak = file;
    bak += ".bak";
    const std::string body =
        nlohmann::json{{"version", 4}, {"identity", std::string(identity)}, {"devices", std::move(devices)}}
            .dump(2);
    if (backup && std::filesystem::exists(file, ec)) {
#if defined(_WIN32)
        if (!CopyFileW(file.c_str(), bak.c_str(), FALSE)) {
            err = "could not back up the pair file";
            return false;
        }
#else
        std::filesystem::copy_file(file, bak, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            err = "could not back up the pair file";
            return false;
        }
#endif
    }
    if (!media::fs::atomic_write(file, body, err)) {
        if (err.empty())
            err = "could not write the pair file";
        return false;
    }
    publish_cache(file, identity, rows, sha256_hex(body));
    return true;
}

} // namespace detail

namespace {

void publish_cache(const std::filesystem::path& file, std::string_view identity, const std::vector<Peer>& rows,
                   std::string hash)
{
    std::lock_guard<std::mutex> cache(cache_mutex());
    DocCache slot;
    slot.present = true;
    slot.hash = std::move(hash);
    slot.identity = std::string(identity);
    slot.rows = rows;
    doc_cache()[cache_key(file)] = std::move(slot);
}

} // namespace

namespace detail {

/// Caller holds `store_mutex`. A missing file yields no peers. A file that
/// cannot be read or parsed yields an error and does not look like an empty store.
bool read_cached(const std::filesystem::path& file, std::string& identity, std::vector<Peer>& out,
                 std::string& err)
{
    out.clear();
    identity.clear();
    std::error_code ec;
    const bool exists = std::filesystem::is_regular_file(file, ec);
    std::lock_guard<std::mutex> cache(cache_mutex());
    auto& slot = doc_cache()[cache_key(file)];
    if (!exists) {
        slot = {};
        return true;
    }
    if (ec) {
        err = "could not open the pair file";
        return false;
    }
    std::string bytes;
    if (!read_text(file, bytes, err))
        return false;
    const std::string hash = sha256_hex(bytes);
    if (slot.present && slot.hash == hash) {
        identity = slot.identity;
        out = slot.rows;
        return true;
    }
    if (!read_doc(bytes, identity, out, err)) {
        slot = {};
        return false;
    }
    slot.present = true;
    slot.hash = hash;
    slot.identity = identity;
    slot.rows = out;
    return true;
}

Peer* row_of(std::vector<Peer>& rows, std::string_view id)
{
    for (auto& row : rows)
        if (row.id == id)
            return &row;
    return nullptr;
}

bool expected_holds(int current, int expected, std::string& err)
{
    if (expected < 0 || current == expected)
        return true;
    err = "the pair file changed";
    return false;
}

} // namespace detail

namespace {

bool read_locked(const std::filesystem::path& file, std::string& identity, std::vector<Peer>& out,
                 std::string& err)
{
    StoreGate gate(file, err, false);
    if (!gate)
        return false;
    return read_cached(file, identity, out, err);
}

} // namespace

bool pair_listen_url(std::string_view url) noexcept
{
    return https_url(url) && url.find('@') == std::string_view::npos;
}

bool pair_return_token(std::string_view token) noexcept
{
    if (token.size() < 20 || token.size() > 120 || token.rfind("tn1_", 0) != 0)
        return false;
    for (unsigned char c : token) {
        if (c <= 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

const char* trust_name(Trust trust) noexcept
{
    switch (trust) {
    case Trust::Verifying: return "verifying";
    case Trust::Paired:    return "paired";
    case Trust::Revoked:   return "revoked";
    }
    return "revoked";
}

std::string derive_peer_id(std::string_view key)
{
    return sha256_hex(key).substr(0, 16);
}

bool peer_id_valid(std::string_view id) noexcept
{
    if (id.empty() || id.size() > 64)
        return false;
    for (unsigned char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok)
            return false;
    }
    return true;
}

bool guest_peer_id(std::string_view id) noexcept
{
    if (!pm::node::chat::default_guest_policy().is_guest_id(id))
        return false;
    return peer_id_valid(id);
}

bool peer_is_guest(const Peer& peer) noexcept
{
    return peer.guest || guest_peer_id(peer.id);
}

PairStore::PairStore(std::filesystem::path file, std::size_t max_peers)
    : file_(std::move(file)), max_peers_(max_peers == 0 ? 1 : max_peers)
{
}

bool PairStore::load(std::vector<Peer>& out, std::string& err) const
{
    std::string identity;
    return read_locked(file_, identity, out, err);
}

bool PairStore::load_identity(std::string& identity, std::vector<Peer>& out, std::string& err) const
{
    return read_locked(file_, identity, out, err);
}

bool PairStore::write(std::string_view identity, const std::vector<Peer>& rows, std::string& err) const
{
    if (rows.size() > max_peers_) {
        err = "too many paired devices";
        return false;
    }
    for (const auto& row : rows) {
        if (!peer_id_valid(row.id)) {
            err = "the pair file has a device id that is not valid";
            return false;
        }
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    return write_doc(file_, identity, rows, err);
}

bool PairStore::find(std::string_view id, Peer& out, std::string& err) const
{
    std::vector<Peer> rows;
    std::string identity;
    if (!read_locked(file_, identity, rows, err))
        return false;
    const Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    out = *row;
    return true;
}

bool PairStore::ensure_peer(std::string_view id, std::string_view name, std::string_view tls_fp,
                            Peer& out, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string now = media::utc_now_iso8601();
    if (Peer* row = row_of(rows, id)) {
        const std::string label = media::strutil::clip_text(name, 80);
        const std::string fp = media::strutil::clip_text(tls_fp, 128);
        if (!label.empty())
            row->name = label;
        // A known pin stays. Discovery must not replace the key a grant trusts.
        if (!fp.empty() && row->tls_fp.empty())
            row->tls_fp = fp;
        row->last_seen = now;
        out = *row;
        return write_doc(file_, identity, rows, err, false);
    }
    if (rows.size() >= max_peers_) {
        // A revoked row gives up its place. A paired one never does.
        const auto revoked = std::find_if(rows.begin(), rows.end(), [](const Peer& row) {
            return row.trust == Trust::Revoked;
        });
        if (revoked == rows.end()) {
            err = "this device is already paired with " + std::to_string(max_peers_) + " others";
            return false;
        }
        rows.erase(revoked);
    }
    Peer peer;
    peer.id = std::string(id);
    peer.name = media::strutil::clip_text(name, 80);
    peer.tls_fp = media::strutil::clip_text(tls_fp, 128);
    peer.trust = Trust::Verifying;
    peer.created = now;
    peer.last_seen = now;
    rows.push_back(peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = std::move(peer);
    return true;
}

bool PairStore::set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                         std::string_view tls_fp, std::string_view dial_token, Peer& out,
                         std::string& err) const
{
    return set_dial(id, name, urls, tls_fp, dial_token, {}, out, err);
}

bool PairStore::make_token(std::string& token, std::string& err) const
{
    token.clear();
    std::array<std::uint8_t, 32> raw{};
    if (!random_bytes(raw.data(), raw.size())) {
        err = "no random source for a pair token";
        return false;
    }
    token = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
    if (!pair_return_token(token)) {
        token.clear();
        err = "the return token is not valid";
        return false;
    }
    return true;
}

bool PairStore::set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                         std::string_view tls_fp, std::string_view dial_token, std::string_view inbound_token,
                         Peer& out, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    if (!inbound_token.empty() && !pair_return_token(inbound_token)) {
        err = "the return token is not valid";
        return false;
    }
    if (!pin_hex(tls_fp)) {
        err = "the peer certificate pin is not valid";
        return false;
    }
    if (urls.empty() || urls.size() > 8) {
        err = "a peer address is not usable";
        return false;
    }
    for (const auto& url : urls) {
        if (!https_url(url)) {
            err = "a peer address is not usable";
            return false;
        }
    }
    // An empty token keeps the one already stored. A new row still needs one.
    if (!dial_token.empty() && !wrapped_dial_token(dial_token)) {
        err = "the peer token is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string now = media::utc_now_iso8601();
    if (Peer* row = row_of(rows, id)) {
        bool renewed = false;
        if (row->trust == Trust::Revoked) {
            grant_clear(row->allow_peer);
            row->trust = Trust::Paired;
            row->token_sha256.clear();
            renewed = true;
        }
        const std::string label = media::strutil::clip_text(name, 80);
        if (!label.empty())
            row->name = label;
        if (!row->tls_fp.empty() && !same_pin(row->tls_fp, tls_fp)) {
            err = "the peer certificate pin does not match";
            return false;
        }
        if (row->tls_fp.empty())
            row->tls_fp = std::string(tls_fp);
        row->urls.assign(urls.begin(), urls.end());
        if (!dial_token.empty())
            row->dial_token = std::string(dial_token);
        if (!inbound_token.empty())
            row->token_sha256 = sha256_hex(inbound_token);
        if (row->trust == Trust::Verifying)
            row->trust = Trust::Paired;
        row->last_seen = now;
        out = *row;
        if (!write_doc(file_, identity, rows, err))
            return false;
        if (renewed) {
            gate.unlock();
            pm::node::sessions_cancel(id, "");
        }
        return true;
    }
    if (rows.size() >= max_peers_) {
        err = "this device is already paired with " + std::to_string(max_peers_) + " others";
        return false;
    }
    if (!wrapped_dial_token(dial_token)) {
        err = "the peer token is not valid";
        return false;
    }
    Peer peer;
    peer.id = std::string(id);
    peer.name = media::strutil::clip_text(name, 80);
    peer.tls_fp = std::string(tls_fp);
    peer.urls.assign(urls.begin(), urls.end());
    peer.dial_token = std::string(dial_token);
    if (!inbound_token.empty())
        peer.token_sha256 = sha256_hex(inbound_token);
    peer.trust = Trust::Paired;
    peer.created = now;
    peer.last_seen = now;
    rows.push_back(peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = std::move(peer);
    return true;
}

bool PairStore::add_dial_urls(std::string_view id, const std::vector<std::string>& urls, bool& changed,
                              std::string& err) const
{
    changed = false;
    err.clear();
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    for (const auto& url : urls) {
        if (!https_url(url)) {
            err = "a peer address is not usable";
            return false;
        }
    }
    if (urls.empty())
        return true;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || row->trust != Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    for (const auto& url : urls) {
        bool have = false;
        for (const auto& old : row->urls)
            have = have || old == url;
        if (have)
            continue;
        if (row->urls.size() >= 8)
            row->urls.erase(row->urls.begin());
        row->urls.push_back(url);
        changed = true;
    }
    if (!changed)
        return true;
    row->last_seen = media::utc_now_iso8601();
    return write_doc(file_, identity, rows, err);
}

bool PairStore::issue_token(std::string_view id, std::string& token, std::string& err) const
{
    token.clear();
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        row->trust = Trust::Paired;
        std::array<std::uint8_t, 32> raw{};
        if (!random_bytes(raw.data(), raw.size())) {
            err = "no random source for a pair token";
            return false;
        }
        std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
        row->token_sha256 = sha256_hex(fresh);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        token = std::move(fresh);
        wrote = true;
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return wrote;
}

bool PairStore::issue_token_if_empty(std::string_view id, std::string& token, std::string& err) const
{
    token.clear();
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        // A pairing that stored its return token while this announce was being
        // built keeps that hash. Replacing it would leave the computer holding
        // a token this device no longer accepts.
        if (!row->token_sha256.empty())
            return true;
        row->trust = Trust::Paired;
        std::array<std::uint8_t, 32> raw{};
        if (!random_bytes(raw.data(), raw.size())) {
            err = "no random source for a pair token";
            return false;
        }
        std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
        row->token_sha256 = sha256_hex(fresh);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        token = std::move(fresh);
        wrote = true;
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return true;
}

bool PairStore::clear_dial_token(std::string_view id, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || row->trust != Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    if (row->dial_token.empty())
        return true;
    row->dial_token.clear();
    row->last_seen = media::utc_now_iso8601();
    return write_doc(file_, identity, rows, err);
}

bool PairStore::confirm_pair(std::string_view id, std::string_view name, std::string_view tls_fp,
                             const std::vector<std::string>& urls, std::string_view sealed_dial,
                             std::string& token, Peer& out, std::string& err, bool guest) const
{
    token.clear();
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    if (guest && !guest_peer_id(id)) {
        err = "the guest id is not valid";
        return false;
    }
    if (guest && (!urls.empty() || !sealed_dial.empty() || !tls_fp.empty())) {
        err = "a guest pairing has no return address";
        return false;
    }
    const bool dial = !urls.empty() || !sealed_dial.empty();
    if (!tls_fp.empty() && !pin_hex(tls_fp)) {
        err = "the peer certificate pin is not valid";
        return false;
    }
    if (dial) {
        if (urls.size() != 1 || !https_url(urls.front()) || !pin_hex(tls_fp) || sealed_dial.empty()
            || !wrapped_dial_token(sealed_dial)) {
            err = "the return address is not valid";
            return false;
        }
    }
    std::array<std::uint8_t, 32> raw{};
    if (!random_bytes(raw.data(), raw.size())) {
        err = "no random source for a pair token";
        return false;
    }
    const std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
    const std::string hash = sha256_hex(fresh);
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        const std::string now = media::utc_now_iso8601();
        if (Peer* row = row_of(rows, id)) {
            // A guest re-pair keeps Chat, preset networks, and lifetime.
            // Native pairing still starts from every grant off.
            if (!guest || !peer_is_guest(*row))
                grant_clear(row->allow_peer);
            row->trust = Trust::Paired;
            row->token_sha256 = hash;
            const std::string label = media::strutil::clip_text(name, 80);
            if (!label.empty())
                row->name = label;
            row->last_seen = now;
            row->guest = guest;
            const auto guest_ttl = pm::node::chat::default_guest_policy().default_lifetime_sec;
            row->token_until = guest ? static_cast<std::int64_t>(std::time(nullptr)) + guest_ttl : 0;
            // A new pairing replaces the previous dial row. Missing fields do not
            // keep the credentials from the pairing this one replaces.
            if (pin_hex(tls_fp))
                row->tls_fp = std::string(tls_fp);
            else
                row->tls_fp.clear();
            if (dial) {
                row->urls.assign(urls.begin(), urls.end());
                row->dial_token = std::string(sealed_dial);
            } else {
                row->urls.clear();
                row->dial_token.clear();
            }
            if (!write_doc(file_, identity, rows, err))
                return false;
            token = fresh;
            out = *row;
            wrote = true;
        } else {
            if (rows.size() >= max_peers_) {
                const auto revoked = std::find_if(rows.begin(), rows.end(), [](const Peer& row) {
                    return row.trust == Trust::Revoked;
                });
                if (revoked == rows.end()) {
                    err = "this device is already paired with " + std::to_string(max_peers_) + " others";
                    return false;
                }
                rows.erase(revoked);
            }
            Peer peer;
            peer.id = std::string(id);
            peer.name = media::strutil::clip_text(name, 80);
            peer.trust = Trust::Paired;
            peer.token_sha256 = hash;
            peer.created = now;
            peer.last_seen = now;
            peer.guest = guest;
            const auto guest_ttl = pm::node::chat::default_guest_policy().default_lifetime_sec;
            peer.token_until = guest ? static_cast<std::int64_t>(std::time(nullptr)) + guest_ttl : 0;
            if (pin_hex(tls_fp))
                peer.tls_fp = std::string(tls_fp);
            if (dial) {
                peer.urls.assign(urls.begin(), urls.end());
                peer.dial_token = std::string(sealed_dial);
            }
            rows.push_back(peer);
            if (!write_doc(file_, identity, rows, err))
                return false;
            token = fresh;
            out = std::move(peer);
            wrote = true;
        }
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return wrote;
}

bool PairStore::revoke(std::string_view id, std::string& err, int expected) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (row->trust == Trust::Revoked)
        return true;
    row->trust = Trust::Revoked;
    grant_clear(row->allow_peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    gate.unlock();
    pm::node::sessions_cancel(id, "");
    return true;
}

bool PairStore::rename(std::string_view id, std::string_view name, Peer& out, std::string& err,
                       int expected) const
{
    const std::string label = media::strutil::clip_text(media::strutil::trim(std::string(name)), 80);
    if (label.empty()) {
        err = "the name is empty";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (row->name == label) {
        out = *row;
        return true;
    }
    row->name = label;
    ++row->allow_peer.revision;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

bool PairStore::forget(std::string_view id, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string key(id);
    std::vector<Peer> kept;
    kept.reserve(rows.size());
    bool found = false;
    for (const Peer& row : rows) {
        if (row.id == key) {
            found = true;
            continue;
        }
        kept.push_back(row);
    }
    if (found && !write_doc(file_, identity, kept, err))
        return false;
    if (found) {
        gate.unlock();
        pm::node::sessions_cancel(key, "");
    }
    return true;
}

bool PairStore::repair(std::string_view id, Peer& out, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (row->trust != Trust::Paired) {
        row->trust = Trust::Paired;
        row->token_sha256.clear();
        row->dial_token.clear();
        row->urls.clear();
        row->tls_fp.clear();
        grant_clear(row->allow_peer);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        gate.unlock();
        pm::node::sessions_cancel(id, "");
        return true;
    }
    out = *row;
    return true;
}

Access PairStore::authorize(std::string_view token) const
{
    Access access;
    if (token.size() < 8 || token.size() > 256 || token.substr(0, 4) != "tn1_")
        return access;
    std::vector<Peer> rows;
    std::string identity;
    std::string err;
    if (!read_locked(file_, identity, rows, err))
        return access;
    const std::string hash = sha256_hex(token);
    for (const auto& row : rows) {
        if (row.token_sha256.empty() || !same_bytes(row.token_sha256, hash))
            continue;
        access.peer = row;
        if (row.trust == Trust::Paired)
            access.verdict = Verdict::Paired;
        else if (row.trust == Trust::Revoked)
            access.verdict = Verdict::Revoked;
        else
            access.verdict = Verdict::Unknown;
        if (access.verdict == Verdict::Paired && peer_is_guest(row) && row.token_until > 0
            && static_cast<std::int64_t>(std::time(nullptr)) >= row.token_until)
            access.verdict = Verdict::Unknown;
        return access;
    }
    return access;
}

bool PairStore::any_peer_on(std::string_view local_ipv4) const
{
    std::vector<Peer> rows;
    std::string identity;
    std::string err;
    if (!read_locked(file_, identity, rows, err))
        return false;
    for (const auto& row : rows) {
        if (row.trust == Trust::Paired && network_granted(row.allow_peer, local_ipv4))
            return true;
    }
    return false;
}

} // namespace pm::lan
