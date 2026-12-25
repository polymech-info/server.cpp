#include "pm/node/peer_book.hpp"

#include "fs/atomic_write.hpp"
#include "lan/pair_store.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/result.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <system_error>

namespace pm::node {
namespace {

std::string default_clip(std::string_view text, std::size_t max)
{
    if (text.size() <= max)
        return std::string(text);
    return std::string(text.substr(0, max));
}

std::string default_utc_now_iso8601()
{
    using clock = std::chrono::system_clock;
    const auto t = clock::to_time_t(clock::now());
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

bool pin_ok(const std::string& pin)
{
    if (pin.size() != 64)
        return false;
    for (unsigned char c : pin) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex)
            return false;
    }
    return true;
}

bool url_ok(const std::string& url)
{
    if (url.size() > 200 || url.rfind("https://", 0) != 0)
        return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7f || c == '"' || c == '\\')
            return false;
    }
    return true;
}

nlohmann::json* row_of(nlohmann::json& rows, std::string_view id)
{
    for (auto& row : rows) {
        if (row.is_object() && row.value("id", std::string{}) == id)
            return &row;
    }
    return nullptr;
}

} // namespace

PeerBook& peer_book()
{
    static PeerBook book;
    return book;
}

void set_peer_book_hooks(PeerBookHooks hooks)
{
  peer_book().set_hooks(std::move(hooks));
}

bool peer_book_configured()
{
    return peer_book().configured();
}

void PeerBook::set_hooks(PeerBookHooks hooks)
{
    std::lock_guard lock(mu_);
    hooks_ = std::move(hooks);
}

bool PeerBook::configured() const
{
    std::lock_guard lock(mu_);
    return static_cast<bool>(hooks_.config_dir);
}

bool PeerBook::is_device_mount(std::string_view mount) noexcept
{
    if (mount.size() < 7 || mount.size() > 64 || !mount.starts_with("phone-"))
        return false;
    for (unsigned char c : mount) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

std::filesystem::path PeerBook::peers_file() const
{
    if (!hooks_.config_dir)
        return {};
    return ProfilePaths::for_profile(hooks_.config_dir()).peers_file;
}

std::filesystem::path PeerBook::devices_file() const
{
    if (!hooks_.config_dir)
        return {};
    return ProfilePaths::for_profile(hooks_.config_dir()).devices_file;
}

std::filesystem::path PeerBook::mounts_cache_file() const
{
    if (!hooks_.config_dir)
        return {};
    return ProfilePaths::for_profile(hooks_.config_dir()).mounts_cache_file;
}

std::string PeerBook::clip_label(std::string_view name) const
{
    if (hooks_.clip_name)
        return hooks_.clip_name(name, 80);
    return default_clip(name, 80);
}

std::string PeerBook::now_iso() const
{
    if (hooks_.utc_now)
        return hooks_.utc_now();
    return default_utc_now_iso8601();
}

bool PeerBook::seal_dial_token(const std::string& token, std::string& stored, std::string& err) const
{
    if (token.size() > 256 || token.rfind("tn1_", 0) != 0) {
        err = "the peer token is not valid";
        return false;
    }
    if (!hooks_.seal_token) {
        err = "token storage is not configured";
        return false;
    }
    return hooks_.seal_token(token, stored, err);
}

std::string PeerBook::open_dial_token(const std::string& stored) const
{
    if (!hooks_.open_token)
        return {};
    return hooks_.open_token(stored);
}

namespace {

nlohmann::json read_doc(const std::filesystem::path& file)
{
    std::ifstream in(file, std::ios::binary);
    if (!in)
        return nlohmann::json::object();
    nlohmann::json doc = nlohmann::json::parse(in, nullptr, false);
    return doc.is_object() ? doc : nlohmann::json::object();
}

int doc_version(const nlohmann::json& doc)
{
    if (doc.contains("version") && doc["version"].is_number_integer())
        return doc["version"].get<int>();
    return 0;
}

bool dial_book_current(const nlohmann::json& doc)
{
    return doc_version(doc) == 1;
}

std::string dial_book_version_error(const nlohmann::json& doc)
{
    return "the dial book is version " + std::to_string(doc_version(doc))
           + "; only version 1 is supported. Delete it and announce the phone again";
}

/// The dial book as it is on disk. `rows()` is always a list.
struct DialBook {
    nlohmann::json doc = {{"version", 1}, {"peers", nlohmann::json::array()}};

    [[nodiscard]] nlohmann::json& rows() { return doc["peers"]; }
};

/// No book when the file is absent. An error when it is another version.
Result<std::optional<DialBook>> open_dial_book(const std::filesystem::path& file)
{
    using Opened = std::optional<DialBook>;
    std::error_code ec;
    if (file.empty() || !std::filesystem::exists(file, ec))
        return Opened{};
    DialBook book;
    book.doc = read_doc(file);
    if (!dial_book_current(book.doc))
        return fail(dial_book_version_error(book.doc));
    if (!book.doc.contains("peers") || !book.doc["peers"].is_array())
        book.doc["peers"] = nlohmann::json::array();
    return Opened(std::move(book));
}

Result<void> write_dial_book(const std::filesystem::path& file, const DialBook& book)
{
    std::string err;
    if (media::fs::atomic_write_json(file, book.doc, err))
        return {};
    return fail(err.empty() ? "could not store the phone" : std::move(err));
}

/// At most `k_max_urls` addresses. Refuses the list when any one is unusable.
Result<nlohmann::json> dial_url_list(const std::vector<std::string>& urls, std::size_t limit)
{
    nlohmann::json clean = nlohmann::json::array();
    for (const auto& url : urls) {
        if (!url_ok(url))
            return fail("a phone address is not usable");
        if (clean.size() < limit)
            clean.push_back(url);
    }
    return Result<nlohmann::json>(std::move(clean));
}

/// Device rows of a version 4 pair file. Empty when the file is absent,
/// unreadable, or another version.
nlohmann::json pair_rows(const std::filesystem::path& file)
{
    if (file.empty())
        return nlohmann::json::array();
    std::ifstream in(file);
    const nlohmann::json doc = nlohmann::json::parse(in, nullptr, false);
    if (!doc.is_object() || doc_version(doc) != 4)
        return nlohmann::json::array();
    const char* list_key = doc.contains("devices") ? "devices" : "peers";
    if (!doc.contains(list_key) || !doc[list_key].is_array())
        return nlohmann::json::array();
    return doc[list_key];
}

/// Rows of a current dial book. Empty for an absent file or another version.
nlohmann::json book_rows(const std::filesystem::path& file)
{
    if (file.empty())
        return nlohmann::json::array();
    const nlohmann::json doc = read_doc(file);
    if (!dial_book_current(doc) || !doc.contains("peers") || !doc["peers"].is_array())
        return nlohmann::json::array();
    return doc["peers"];
}

const nlohmann::json* find_row(const nlohmann::json& rows, std::string_view id)
{
    for (const auto& row : rows) {
        if (row.is_object() && row.value("id", std::string{}) == id)
            return &row;
    }
    return nullptr;
}

/// The `https://` addresses of one row, in stored order, at most @p limit.
std::vector<std::string> usable_urls(const nlohmann::json& row, std::size_t limit)
{
    std::vector<std::string> out;
    if (!row.contains("urls") || !row["urls"].is_array())
        return out;
    for (const auto& url : row["urls"]) {
        if (out.size() >= limit)
            break;
        if (url.is_string() && url_ok(url.get<std::string>()))
            out.push_back(url.get<std::string>());
    }
    return out;
}

/// A pair row keeps its outbound token under `dial_token`; older rows used `token`.
std::string pair_row_token(const nlohmann::json& row)
{
    return row.value("dial_token", row.value("token", std::string{}));
}

/// Caller holds the book mutex. @p change returns true when it edited the row.
/// An absent book, an absent row, or no change writes nothing.
template <class Change>
void edit_book_row(const std::filesystem::path& file, std::string_view authority, Change&& change)
{
    if (file.empty())
        return;
    auto book = open_dial_book(file);
    if (!book || !*book)
        return;
    nlohmann::json* row = row_of((*book)->rows(), authority);
    if (!row || !change(*row))
        return;
    (void)write_dial_book(file, **book);
}

bool forget_token(nlohmann::json& row)
{
    if (!row.contains("token"))
        return false;
    row.erase("token");
    row.erase("inbound");
    return true;
}

/// Removes every row @p gone selects and returns the ids it removed.
template <class Gone>
std::vector<std::string> drop_rows(nlohmann::json& rows, Gone&& gone)
{
    std::vector<std::string> removed;
    nlohmann::json kept = nlohmann::json::array();
    for (auto& row : rows) {
        if (row.is_object() && gone(row)) {
            removed.push_back(row.value("id", std::string{}));
            continue;
        }
        kept.push_back(std::move(row));
    }
    rows = std::move(kept);
    return removed;
}

/// Places keeps the last mount list of each phone. A forgotten phone must not
/// come back from that cache.
void drop_cached_mounts(const std::filesystem::path& cache, const std::vector<std::string>& ids)
{
    if (cache.empty())
        return;
    std::ifstream in(cache, std::ios::binary);
    if (!in)
        return;
    nlohmann::json doc = nlohmann::json::parse(in, nullptr, false);
    in.close();
    if (!doc.is_object() || !doc.contains("peers") || !doc["peers"].is_object())
        return;
    bool changed = false;
    for (const auto& id : ids)
        changed = doc["peers"].erase(id) > 0 || changed;
    if (!changed)
        return;
    std::string err;
    (void)media::fs::atomic_write(cache, doc.dump(), err);
}

} // namespace

std::vector<Peer> PeerBook::peers() const
{
    std::vector<Peer> out;
    const auto listed = [&](std::string_view id) {
        return std::ranges::any_of(out, [&](const Peer& peer) { return peer.id == id; });
    };

    // The pair row wins. It needs an address, a pin and a token to be dialled.
    for (const auto& row : pair_rows(devices_file())) {
        if (!row.is_object() || row.value("trust", std::string{}) == "revoked")
            continue;
        Peer peer;
        peer.id = row.value("id", std::string{});
        if (!is_device_mount(peer.id) || listed(peer.id))
            continue;
        peer.urls = usable_urls(row, k_max_urls);
        peer.tls_fp = row.value("tls_fp", std::string{});
        peer.token = open_dial_token(pair_row_token(row));
        if (peer.urls.empty() || peer.tls_fp.empty() || peer.token.empty())
            continue;
        peer.name = row.value("name", std::string{});
        peer.last_seen = row.value("last_seen", std::string{});
        out.push_back(std::move(peer));
    }

    for (const auto& row : book_rows(peers_file())) {
        if (!row.is_object())
            continue;
        Peer peer;
        peer.id = row.value("id", std::string{});
        if (!is_device_mount(peer.id) || listed(peer.id))
            continue;
        peer.name = row.value("name", std::string{});
        peer.urls = usable_urls(row, k_max_urls);
        peer.tls_fp = row.value("tls_fp", std::string{});
        peer.token = open_dial_token(row.value("token", std::string{}));
        peer.pair = row.value("pair", std::string{});
        if (row.contains("inbound") && row["inbound"].is_object()) {
            peer.grant_revision = row["inbound"].value("revision", 0);
            peer.grant_vfs = row["inbound"].value("vfs", std::string{});
        }
        peer.last_seen = row.value("last_seen", std::string{});
        out.push_back(std::move(peer));
    }
    return out;
}

std::optional<Peer> PeerBook::find_peer(std::string_view authority) const
{
    for (auto peer : peers()) {
        if (peer.id == authority)
            return peer;
    }
    return std::nullopt;
}

bool PeerBook::store_peer(std::string_view authority, const std::string& name,
                          const std::vector<std::string>& urls, const std::string& token,
                          const std::string& tls_fp, const std::string& owner, bool& holds_token,
                          std::string& err)
{
    holds_token = false;
    if (!is_device_mount(authority))
        return settle(fail("the phone name is not valid"), err);
    if (!pin_ok(tls_fp))
        return settle(fail("the phone certificate pin is not valid"), err);
    auto clean = dial_url_list(urls, k_max_urls);
    if (!clean)
        return settle(clean.error(), err);
    std::string stored_token;
    if (!token.empty()) {
        if (token.size() > 256 || token.rfind("tn1_", 0) != 0) {
            err = "the phone token is not valid";
            return false;
        }
        if (!hooks_.seal_token) {
            err = "token storage is not configured";
            return false;
        }
        if (!hooks_.seal_token(token, stored_token, err))
            return false;
    }
    const std::filesystem::path file = peers_file();
    if (file.empty()) {
        err = "the peer book is not configured";
        return false;
    }
    std::lock_guard lock(mu_);
    auto opened = open_dial_book(file);
    if (!opened)
        return settle(opened.error(), err);
    // An absent file starts a new, empty book.
    DialBook book = *opened ? std::move(**opened) : DialBook{};
    nlohmann::json& rows = book.rows();
    nlohmann::json* row = row_of(rows, authority);
    if (!row) {
        if (rows.size() >= k_max_peers) {
            err = "this computer already knows " + std::to_string(k_max_peers) + " phones";
            return false;
        }
        nlohmann::json fresh = nlohmann::json::object();
        fresh["id"] = std::string(authority);
        rows.push_back(std::move(fresh));
        row = &rows.back();
    }
    const std::string label = clip_label(name);
    if (!label.empty())
        (*row)["name"] = label;
    if (row->value("pair", std::string{}) != owner) {
        row->erase("token");
        row->erase("inbound");
        (*row)["pair"] = owner;
    }
    (*row)["urls"] = std::move(*clean);
    (*row)["tls_fp"] = tls_fp;
    if (!stored_token.empty()) {
        (*row)["token"] = stored_token;
        row->erase("inbound");
    }
    (*row)["last_seen"] = now_iso();
    holds_token = !open_dial_token(row->value("token", std::string{})).empty();
    err.clear();
    return settle(write_dial_book(file, book), err);
}

DialReport PeerBook::dial_report(std::string_view authority) const
{
    DialReport report;
    if (!is_device_mount(authority))
        return report;
    const auto fill = [this](DialSide& side, const nlohmann::json& row, const std::string& stored) {
        side.row = true;
        side.name = row.value("name", std::string{});
        side.urls = static_cast<int>(usable_urls(row, static_cast<std::size_t>(-1)).size());
        side.pin = row.value("tls_fp", std::string{}).size() == 64;
        const std::string token = open_dial_token(stored);
        side.token = !token.empty();
        side.fp = pm::lan::token_fingerprint(token);
    };

    const std::filesystem::path devices = devices_file();
    const nlohmann::json paired = pair_rows(devices);
    if (const nlohmann::json* row = find_row(paired, authority)) {
        report.pair.revoked = row->value("trust", std::string{}) == "revoked";
        fill(report.pair, *row, pair_row_token(*row));
    }
    pm::lan::Peer stored;
    std::string err;
    if (!devices.empty() && pm::lan::PairStore(devices, 64).find(authority, stored, err)) {
        report.pair.vfs = pm::lan::vfs_grant_name(stored.allow_peer.vfs);
        report.pair.revision = stored.allow_peer.vfs_revision;
        if (report.pair.name.empty())
            report.pair.name = stored.name;
    }

    const nlohmann::json book = book_rows(peers_file());
    if (const nlohmann::json* row = find_row(book, authority)) {
        fill(report.book, *row, row->value("token", std::string{}));
        if (row->contains("inbound") && (*row)["inbound"].is_object()) {
            report.book.vfs = (*row)["inbound"].value("vfs", std::string{});
            report.book.revision = (*row)["inbound"].value("revision", 0);
        }
    }

    const bool pair_sends = report.pair.row && !report.pair.revoked && report.pair.token && report.pair.pin
                            && report.pair.urls > 0;
    const bool book_sends = report.book.token && report.book.pin && report.book.urls > 0;
    if (pair_sends)
        report.sent = "pair";
    else if (book_sends)
        report.sent = "book";
    return report;
}

void PeerBook::drop_token(std::string_view authority)
{
    std::lock_guard lock(mu_);
    edit_book_row(peers_file(), authority, forget_token);
}

void PeerBook::drop_token_if_matches(std::string_view authority, std::string_view expected)
{
    if (expected.empty())
        return;
    {
        std::lock_guard lock(mu_);
        edit_book_row(peers_file(), authority, [&](nlohmann::json& row) {
            return open_dial_token(row.value("token", std::string{})) == expected && forget_token(row);
        });
    }
    // Places prefers the pair row. A 401 only forgets the dial book, so the
    // same rejected token is sent again. Drop it here when it is the one that
    // was refused. The hash this computer accepts is left alone.
    const std::filesystem::path devices = devices_file();
    if (devices.empty())
        return;
    pm::lan::PairStore store(devices, 64);
    pm::lan::Peer peer;
    std::string err;
    if (!store.find(authority, peer, err))
        return;
    if (open_dial_token(peer.dial_token) != expected)
        return;
    (void)store.clear_dial_token(authority, err);
}

void PeerBook::note_grant(std::string_view authority, int revision, const std::string& vfs)
{
    if (revision <= 0)
        return;
    std::lock_guard lock(mu_);
    edit_book_row(peers_file(), authority, [&](nlohmann::json& row) {
        const bool have = row.contains("inbound") && row["inbound"].is_object();
        if (have && row["inbound"].value("revision", 0) == revision
            && row["inbound"].value("vfs", std::string{}) == vfs)
            return false;
        row["inbound"] = {{"revision", revision}, {"vfs", vfs}};
        return true;
    });
}

void PeerBook::forget_revoked_device(std::string_view id)
{
    if (id.empty())
        return;
    std::vector<std::string> gone;
    if (const std::filesystem::path file = peers_file(); !file.empty()) {
        std::lock_guard lock(mu_);
        if (auto book = open_dial_book(file); book && *book) {
            // The phone itself, and every phone this device announced.
            gone = drop_rows((*book)->rows(), [&](const nlohmann::json& row) {
                return row.value("id", std::string{}) == id || row.value("pair", std::string{}) == id;
            });
            if (!gone.empty())
                (void)write_dial_book(file, **book);
        }
    }
    std::erase_if(gone, [](const std::string& row_id) { return row_id.empty(); });
    gone.push_back(std::string(id));
    drop_cached_mounts(mounts_cache_file(), gone);
}

bool PeerBook::forget_peer(std::string_view authority, std::string& err)
{
    const std::filesystem::path file = peers_file();
    if (file.empty())
        return settle(fail("the peer book is not configured"), err);
    err.clear();
    std::lock_guard lock(mu_);
    auto book = open_dial_book(file);
    if (!book)
        return settle(book.error(), err);
    // No book: there is nothing to forget.
    if (!*book)
        return true;
    (void)drop_rows((*book)->rows(), [&](const nlohmann::json& row) {
        return row.value("id", std::string{}) == authority;
    });
    return settle(write_dial_book(file, **book), err);
}

} // namespace pm::node