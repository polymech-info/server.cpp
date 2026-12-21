#pragma once

// Desktop client for a paired phone's `/v1/vfs`.
// Browse form is `vfs://phone-<id>/<mount>/<path>` (the same shape the file
// panel and `cp` already parse). The first segment selects the phone; the
// next segment is the phone's shared-folder mount.
//
// The phone is looked up in `lan/peers.json` (pm::node::PeerBook). The bearer is
// the token that phone issued for this computer. Addresses are the ones the
// phone announced. Each is checked against the stored certificate pin before
// any request, including `/health`, is sent. The pin match is what selects
// the address. No address is rewritten here.
//
// 401 means the phone no longer knows this computer. 403 means the phone
// turned a permission off. Neither is retried. This is not a third-device
// relay and not encryption.cpp.

#include "lan/pair_store.hpp"
#include "logging/logger.h"
#include "pm/node/peer_book.hpp"
#if !defined(PM_VFS_PHONE_NO_DESKTOP_DEFAULTS)
#include "pm/node/peer_book_defaults.hpp"
#endif
#include <pm/commons/net/http_client.hpp>
#include <pm/vfs/uri.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pm::vfs::phone {

using Peer = pm::node::Peer;

/// Cap for a single phone file download (Activate / cp). Streaming to disk;
/// not held in RAM. Videos and large DCIM files need headroom.
inline constexpr std::uint64_t k_max_read = 2ull * 1024ull * 1024ull * 1024ull;
/// Streamed `PUT /v1/vfs/write` ceiling (matches media_cli::k_vfs_write_max_bytes).
inline constexpr std::uint64_t k_max_write = 8ull * 1024ull * 1024ull * 1024ull;
/// In-memory @ref write_bytes / Runtime::open_write still stay small.
inline constexpr std::size_t k_max_write_memory = 8u * 1024u * 1024u;

/// True when every path component is a plain name (no `.` / `..` / separators).
[[nodiscard]] inline bool path_components_ok(std::string_view path) noexcept
{
    if (path.empty())
        return true;
    if (path.find('\\') != std::string_view::npos || path.find('\0') != std::string_view::npos)
        return false;
    std::size_t i = 0;
    while (i < path.size()) {
        if (path[i] == '/')
            return false;
        const auto slash = path.find('/', i);
        const auto end = slash == std::string_view::npos ? path.size() : slash;
        const auto part = path.substr(i, end - i);
        if (part.empty() || part == "." || part == "..")
            return false;
        if (end == path.size())
            break;
        i = end + 1;
    }
    return true;
}

/// Defined below. `phone-` ids, or a paired computer the host lookup can dial.
[[nodiscard]] inline bool client_authority(std::string_view authority);

[[nodiscard]] inline bool split(
    std::string_view device,
    std::string_view browse_path,
    std::string& server_mount,
    std::string& rel)
{
    if (!client_authority(device))
        return false;
    std::string path(browse_path);
    while (!path.empty() && path.front() == '/')
        path.erase(path.begin());
    while (!path.empty() && path.back() == '/')
        path.pop_back();
    const auto slash = path.find('/');
    server_mount = slash == std::string::npos ? path : path.substr(0, slash);
    rel = slash == std::string::npos ? std::string{} : path.substr(slash + 1);
    if (server_mount.empty() || !path_components_ok(server_mount))
        return false;
    return path_components_ok(rel);
}

struct Mount {
    std::string name;
    std::string label;
    std::string host;
    std::string uri;
    /// What the phone lets this caller do on the mount, narrowed to what this
    /// client has a route for (`list`, `stat`, `read`, and when granted
    /// `write`, `mkdir`, `move`, `delete`). Missing / non-array `can` means
    /// the legacy read set; an explicit empty array means no permissions.
    std::vector<std::string> can;
};

/// The operations this client can issue against a phone. Keeps only those from
/// @p advertised. Missing / non-array `can` means the legacy read set. An
/// explicit empty array means no permissions.
[[nodiscard]] inline std::vector<std::string> client_can(const nlohmann::json& advertised)
{
    std::vector<std::string> out;
    if (!advertised.is_array())
        return {"list", "stat", "read"};
    for (const char* op : {"list", "stat", "read", "write", "mkdir", "move", "delete", "touch"}) {
        for (const auto& item : advertised) {
            if (item.is_string() && item.get<std::string>() == op) {
                out.emplace_back(op);
                break;
            }
        }
    }
    return out;
}

struct MountsResult {
    bool ok = false;
    /// The phone answered and said no. Not set for a phone that is offline.
    bool refused = false;
    std::string err;
    std::vector<Mount> mounts;
};

struct Entry {
    std::string name;
    bool is_dir = false;
    std::uint64_t size = 0;
    /// Milliseconds since Unix epoch (same as `/v1/vfs` `node.mtime`).
    std::int64_t mtime_ms = 0;
    std::string mime;
    /// False when the peer omitted size/mtime (basic listing / null JSON).
    bool size_known = false;
    bool mtime_known = false;
};

struct ListOptions {
    /// `basic` or `details` (default). Forwarded as `detail=` when non-empty.
    std::string detail = "details";
    /// 0 = omit (server default page cap).
    std::size_t limit = 0;
    std::string after;
    /// Leaf-name glob applied on the phone before paging (`glob=`).
    std::string glob;
};

struct ListResult {
    bool ok = false;
    std::string err;
    std::vector<Entry> entries;
    /// The caller's operations on this mount, as in `Mount::can`.
    std::vector<std::string> can;
    /// Opaque cursor for the next page (`after=<next>`). Empty when complete.
    std::string next;
    /// Phone directory snapshot id (stable across pages until TTL / mutate).
    std::string snapshot;
    /// Matching entry count before paging (`total` on `/v1/vfs/list`).
    std::size_t total = 0;
};

struct StatResult {
    bool ok = false;
    bool exists = false;
    bool is_dir = false;
    std::uint64_t size = 0;
    /// True when the phone sent a valid size (zero with this false is unknown).
    bool size_known = false;
    /// Milliseconds since Unix epoch. Same clock as a list entry.
    std::int64_t mtime_ms = 0;
    bool mtime_known = false;
    std::string err;
};

struct ReadResult {
    bool ok = false;
    std::uint64_t bytes = 0;
    std::string err;
};

struct ReadRangeResult {
    bool ok = false;
    std::string err;
    long http = 0;
    std::vector<char> body;
};

struct ReadOptions {
    /// Unknown when unset. Zero means an empty file, not "unknown".
    std::optional<std::uint64_t> expected_size;
    std::function<void(std::uint64_t done, std::uint64_t total)> on_progress;
    std::function<bool()> cancel;
};

struct OpResult {
    bool ok = false;
    std::string err;
    long http = 0;
};

namespace detail {

using ExtraPeerLookup = std::function<std::optional<Peer>(std::string_view)>;

inline ExtraPeerLookup& extra_peer_lookup()
{
    static ExtraPeerLookup fn;
    return fn;
}

inline bool authority_chars(std::string_view device) noexcept
{
    if (device.size() < 7 || device.size() > 64)
        return false;
    for (unsigned char c : device) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

/// `phone-…` always. Any other id only when the host lookup can dial it.
/// A CMS mount name that is not a paired computer stays a CMS mount.
inline bool client_authority(std::string_view device)
{
    if (pm::node::is_device_mount(device))
        return true;
    if (!extra_peer_lookup() || !authority_chars(device))
        return false;
    return extra_peer_lookup()(device).has_value();
}

inline void ensure_dial_book()
{
#if defined(PM_VFS_PHONE_NO_DESKTOP_DEFAULTS)
    // Host (e.g. tanit-drive) installed PeerBook hooks before dial.
#else
    pm::node::install_desktop_peer_book_defaults();
#endif
}

[[nodiscard]] inline bool pin_ok(const std::string& pin)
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

[[nodiscard]] inline std::optional<Peer> find_peer(std::string_view authority)
{
    ensure_dial_book();
    if (auto peer = pm::node::find_peer(authority))
        return peer;
    if (extra_peer_lookup())
        return extra_peer_lookup()(authority);
    return std::nullopt;
}

inline void drop_token_if_matches(std::string_view authority, std::string_view expected)
{
    ensure_dial_book();
    pm::node::drop_token_if_matches(authority, expected);
}

inline void note_grant(std::string_view authority, int revision, const std::string& vfs)
{
    ensure_dial_book();
    pm::node::note_grant(authority, revision, vfs);
}

[[nodiscard]] inline std::string join_origin_path(std::string_view base, std::string_view path)
{
    std::string out(base);
    if (path.empty())
        return out;
    while (!out.empty() && out.back() == '/')
        out.pop_back();
    std::string p(path);
    if (!p.empty() && p.front() != '/')
        p.insert(p.begin(), '/');
    out += p;
    return out;
}

[[nodiscard]] inline bool query_char_unreserved(unsigned char c) noexcept
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
           || c == '_' || c == '.' || c == '~';
}

[[nodiscard]] inline std::string percent_encode_query(std::string_view s)
{
    static constexpr char k_hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (query_char_unreserved(c))
            out.push_back(static_cast<char>(c));
        else {
            out.push_back('%');
            out.push_back(k_hex[(c >> 4) & 0x0F]);
            out.push_back(k_hex[c & 0x0F]);
        }
    }
    return out;
}

[[nodiscard]] inline std::string append_query_param(std::string path, const std::string& key,
                                                    const std::string& value)
{
    if (value.empty())
        return path;
    path += path.find('?') == std::string::npos ? '?' : '&';
    path += key;
    path += '=';
    path += percent_encode_query(value);
    return path;
}

struct NetBufferResult {
    bool got = false;
    long http = 0;
    std::string body;
    std::string err;
};

[[nodiscard]] inline NetBufferResult net_request(
    const Peer& peer, std::string_view base, const std::string& path, const std::string& token,
    long timeout_ms, long connect_timeout_ms, const std::string& method = "GET",
    std::string body = {}, const char* content_type = nullptr,
    const pm::commons::net::CancelCheck& cancel = {})
{
    pm::commons::net::Request req;
    req.method = method;
    req.url = join_origin_path(base, path);
    req.bearer = token;
    req.spki_sha256_hex = peer.tls_fp;
    req.timeout_ms = timeout_ms;
    req.connect_timeout_ms = connect_timeout_ms;
    req.cancel = cancel;
    if (!body.empty()) {
        req.body = std::move(body);
        if (content_type)
            req.headers.push_back({"Content-Type", content_type});
    }
    const auto resp = pm::commons::net::request(req);
    NetBufferResult out;
    out.got = resp.ok;
    out.http = resp.status;
    out.body = resp.body;
    out.err = resp.error;
    if (!resp.ok && out.err.empty() && !resp.code.empty())
        out.err = resp.code;
    return out;
}

inline constexpr auto k_lan_probe_cooldown = std::chrono::seconds(30);
inline constexpr auto k_route_discovery_budget = std::chrono::seconds(5);
inline constexpr auto k_negative_route_ttl = std::chrono::seconds(6);
inline constexpr long k_probe_timeout_sec = 2;

struct RouteState {
    std::string active_url;
    std::uint64_t generation = 0;
    std::chrono::steady_clock::time_point next_lan_probe{};
    /// After a failed discovery, callers fail immediately until this time.
    std::chrono::steady_clock::time_point retry_after{};
    bool resolving = false;
    bool last_refused = false;
    std::string last_err;
};

inline std::mutex& route_mutex()
{
    static std::mutex mu;
    return mu;
}

inline std::condition_variable& route_cv()
{
    static std::condition_variable cv;
    return cv;
}

inline std::map<std::string, RouteState>& routes()
{
    static std::map<std::string, RouteState> map;
    return map;
}

inline void forget_route(const std::string& device)
{
    std::lock_guard<std::mutex> lock(route_mutex());
    routes().erase(device);
    route_cv().notify_all();
}

/// Forget only when the cached URL is still @p url (stale failures must not
/// clear a newer working route).
inline void forget_route_if(const std::string& device, std::string_view url)
{
    if (url.empty())
        return;
    std::lock_guard<std::mutex> lock(route_mutex());
    const auto hit = routes().find(device);
    if (hit == routes().end() || hit->second.active_url != url)
        return;
    routes().erase(hit);
    route_cv().notify_all();
}

/// Preference hint only — not proof of reachability (RFC1918 string form).
inline bool url_looks_lan(std::string_view candidate)
{
    constexpr std::string_view kHttps = "https://";
    if (candidate.rfind(kHttps, 0) != 0)
        return false;
    const auto host = candidate.substr(kHttps.size());
    const auto cut = host.find_first_of(":/");
    const auto h = cut == std::string_view::npos ? host : host.substr(0, cut);
    if (h.find(':') != std::string_view::npos) // IPv6 — do not guess
        return false;
    if (h.rfind("192.168.", 0) == 0 || h.rfind("10.", 0) == 0)
        return true;
    if (h.rfind("172.", 0) != 0)
        return false;
    const auto rest = h.substr(4);
    const auto dot = rest.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot > 3)
        return false;
    int second = 0;
    for (std::size_t i = 0; i < dot; ++i) {
        if (rest[i] < '0' || rest[i] > '9')
            return false;
        second = second * 10 + (rest[i] - '0');
        if (second > 31)
            return false;
    }
    return second >= 16 && second <= 31;
}

inline bool announced(const Peer& peer, std::string_view url)
{
    return std::find(peer.urls.begin(), peer.urls.end(), url) != peer.urls.end();
}

enum class ProbeOutcome { Reachable, Refused, Unavailable };

inline ProbeOutcome probe_url(const Peer& peer, const std::string& candidate, long timeout_ms,
                              const pm::commons::net::CancelCheck& cancel)
{
    const auto net = net_request(peer, candidate, "/health", {}, timeout_ms, timeout_ms,
                                 "GET", {}, nullptr, cancel);
    logger::debug(std::string("[phone-vfs] probe ") + candidate + " http=" + std::to_string(net.http)
                  + (net.err.empty() ? std::string{} : " err=" + net.err));
    if (net.got && net.http == 200)
        return ProbeOutcome::Reachable;
    return net.got && net.http == 403 ? ProbeOutcome::Refused : ProbeOutcome::Unavailable;
}

/// Resolve a pinned origin for @p peer. Keeps a working Tailscale/CGNAT route
/// when LAN is announced but unreachable (no synchronous LAN preference probes
/// on the request path). Failed discovery is shared via a short negative cache.
inline bool route_for(const Peer& peer, std::string& url, std::string& err,
                      bool* refused_out = nullptr,
                      const pm::commons::net::CancelCheck& cancel = {})
{
    if (!pin_ok(peer.tls_fp)) {
        err = "This phone has no certificate pin.";
        return false;
    }
    if (peer.urls.empty()) {
        err = "The phone has not allowed this computer on any network.";
        if (refused_out)
            *refused_out = true;
        return false;
    }
    if (cancel && cancel()) {
        err = "cancelled";
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + k_route_discovery_budget;
    std::unique_lock lock(route_mutex());

    // Assign once per cache entry, not once per probe. Erasing and re-creating
    // an entry must invalidate both its active resolver and its sleeping callers.
    static std::uint64_t next_generation = 0; // protected by route_mutex()
    const std::string peer_id = peer.id;
    auto [initial, inserted] = routes().try_emplace(peer_id);
    if (inserted)
        initial->second.generation = ++next_generation;
    const auto started_gen = initial->second.generation;

    for (;;) {
        if (cancel && cancel()) {
            err = "cancelled";
            return false;
        }
        const auto hit = routes().find(peer_id);
        if (hit == routes().end() || hit->second.generation != started_gen) {
            err = "phone route invalidated during discovery";
            return false;
        }
        RouteState* st = &hit->second;
        if (!st->active_url.empty() && announced(peer, st->active_url)) {
            url = st->active_url;
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (st->active_url.empty() && now < st->retry_after) {
            err = st->last_err.empty() ? "The phone is not reachable. Open Tanit on the phone."
                                       : st->last_err;
            if (refused_out)
                *refused_out = st->last_refused;
            return false;
        }
        if (now >= deadline) {
            err = "route discovery timed out";
            return false;
        }
        if (!st->resolving) {
            st->active_url.clear(); // previous origin is no longer announced
            st->resolving = true;
            break;
        }
        // CancelCheck has no wakeup handle. Poll it only for cancellable waits.
        route_cv().wait_until(lock, cancel ? std::min(deadline, now + std::chrono::milliseconds(50))
                                           : deadline);
    }
    lock.unlock();

    struct ResolvingDone {
        const std::string& id;
        std::uint64_t generation;
        bool release = true;
        ~ResolvingDone()
        {
            if (!release)
                return;
            std::lock_guard<std::mutex> g(route_mutex());
            const auto hit = routes().find(id);
            if (hit == routes().end() || hit->second.generation != generation)
                return;
            hit->second.resolving = false;
            route_cv().notify_all();
        }
    } resolving_done{peer_id, started_gen};

    std::vector<std::string> ordered = peer.urls;
    std::stable_sort(ordered.begin(), ordered.end(), [](const std::string& a, const std::string& b) {
        return url_looks_lan(a) && !url_looks_lan(b);
    });
    bool refused = false;
    std::string found;
    for (const auto& candidate : ordered) {
        if (cancel && cancel()) {
            err = "cancelled";
            return false;
        }
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            err = "route discovery timed out";
            break;
        }
        if (candidate.rfind("https://", 0) != 0)
            continue;
        const auto timeout_ms = std::min(k_probe_timeout_sec * 1000L, static_cast<long>(remaining));
        const auto outcome = probe_url(peer, candidate, timeout_ms, cancel);
        if (cancel && cancel()) {
            err = "cancelled";
            return false;
        }
        if (outcome != ProbeOutcome::Reachable) {
            refused = refused || outcome == ProbeOutcome::Refused;
            continue;
        }
        found = candidate;
        break;
    }

    lock.lock();
    const auto hit = routes().find(peer_id);
    if (hit == routes().end() || hit->second.generation != started_gen) {
        // Pairing / route was invalidated while probing — do not resurrect.
        resolving_done.release = false;
        err = "phone route invalidated during discovery";
        return false;
    }
    RouteState& st = hit->second;
    st.resolving = false;
    resolving_done.release = false;
    if (!found.empty()) {
        st.active_url = std::move(found);
        st.next_lan_probe = {};
        st.retry_after = {};
        st.last_err.clear();
        st.last_refused = false;
        url = st.active_url;
        route_cv().notify_all();
        return true;
    }
    st.retry_after = std::chrono::steady_clock::now() + k_negative_route_ttl;
    st.last_refused = refused;
    if (refused)
        st.last_err = "The phone does not allow this computer on this network.";
    else if (err.empty())
        st.last_err = "The phone is not reachable. Open Tanit on the phone.";
    else
        st.last_err = err;
    err = st.last_err;
    route_cv().notify_all();
    if (refused_out)
        *refused_out = refused;
    return false;
}

inline std::string json_string(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

inline std::optional<std::int64_t> json_int64(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_number_integer())
        return std::nullopt;
    return obj[key].get<std::int64_t>();
}

inline std::optional<std::uint64_t> json_uint64(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key))
        return std::nullopt;
    const auto& v = obj[key];
    // nlohmann stores small positives as signed integers; reject negatives and floats.
    if (v.is_number_unsigned())
        return v.get<std::uint64_t>();
    if (v.is_number_integer()) {
        const auto n = v.get<std::int64_t>();
        if (n < 0)
            return std::nullopt;
        return static_cast<std::uint64_t>(n);
    }
    return std::nullopt;
}

inline bool entry_name_ok(std::string_view name) noexcept
{
    if (name.empty() || name == "." || name == "..")
        return false;
    if (name.find('/') != std::string_view::npos || name.find('\\') != std::string_view::npos
        || name.find('\0') != std::string_view::npos || name.find(':') != std::string_view::npos)
        return false;
    return true;
}

/// Text for a refusal, and the VFS grant the phone reported with it.
inline std::string refusal_text(const std::string& device, const std::string& body, long http)
{
    std::string code;
    std::string message;
    try {
        const nlohmann::json json = nlohmann::json::parse(body, nullptr, false);
        if (json.is_object()) {
            code = json_string(json, "code");
            message = json_string(json, "error");
            // Only `vfs_revision` advances the folder cache. Global `revision`
            // is the whole devices.json generation.
            if (const auto vfs_rev = json_int64(json, "vfs_revision")) {
                if (*vfs_rev > 0)
                    note_grant(device, static_cast<int>(*vfs_rev), json_string(json, "vfs"));
            }
        }
    } catch (const std::exception&) {
        // Malformed refusal body — keep the HTTP status message.
    }
    if (http == 401)
        return "This phone no longer accepts this computer. Add it again under Shared folders on the phone.";
    if (code == "EGRANT")
        return "Folder access for this computer is off on the phone.";
    if (code == "ENETWORK")
        return "The phone does not allow this computer on this network.";
    return message.empty() ? "phone vfs HTTP " + std::to_string(http) : message;
}

inline bool transport_failed(bool got, long http, std::string_view err) noexcept
{
    if (!got)
        return true;
    (void)http;
    (void)err;
    return false;
}

/// @p refused is set when the phone answered and said no: the pair is gone,
/// the permission is off, or this network is not granted. An unreachable
/// phone leaves it false.
inline bool get_path(std::string_view device, const std::string& path, long& http, std::string& body,
                     std::string& err, bool* refused = nullptr,
                     const pm::commons::net::CancelCheck& cancel = {},
                     long timeout_ms = 20'000L, long connect_timeout_ms = 8'000L)
{
    if (refused)
        *refused = false;
    if (cancel && cancel()) {
        err = "cancelled";
        return false;
    }
    const auto peer = find_peer(device);
    if (!peer) {
        err = "This phone is not sharing its folders with this computer.";
        return false;
    }
    if (peer->token.empty()) {
        err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return false;
    }
    const std::string token = peer->token;
    std::string base;
    if (!route_for(*peer, base, err, refused, cancel))
        return false;
    const auto net =
        net_request(*peer, base, path, token, timeout_ms, connect_timeout_ms, "GET", {}, nullptr,
                    cancel);
    const bool got = net.got;
    http = net.http;
    body = net.body;
    err = net.err;
    logger::debug(std::string("[phone-vfs] GET ") + base + path + " http=" + std::to_string(http)
                  + (err.empty() ? std::string{} : " err=" + err));
    if (got && (http < 200 || http >= 300)) {
        std::string code;
        const nlohmann::json parsed = nlohmann::json::parse(body, nullptr, false);
        if (parsed.is_object())
            code = json_string(parsed, "code");
        logger::info(std::string("[phone-vfs] ") + path + " http=" + std::to_string(http)
                     + " code=" + (code.empty() ? "-" : code)
                     + " fp=" + pm::lan::token_fingerprint(token));
    }
    if (transport_failed(got, http, err))
        forget_route_if(peer->id, base);
    else if (http == 401)
        drop_token_if_matches(peer->id, token);
    if (got && refused)
        *refused = http == 401 || http == 403;
    return got;
}

inline bool post_json(std::string_view device, const std::string& path, const std::string& json_body,
                      long& http, std::string& body, std::string& err)
{
    const auto peer = find_peer(device);
    if (!peer) {
        err = "This phone is not sharing its folders with this computer.";
        return false;
    }
    if (peer->token.empty()) {
        err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return false;
    }
    const std::string token = peer->token;
    std::string base;
    if (!route_for(*peer, base, err))
        return false;
    const auto net = net_request(*peer, base, path, token, 120'000L, 30'000L, "POST", json_body,
                                 "application/json");
    const bool got = net.got;
    http = net.http;
    body = net.body;
    err = net.err;
    logger::debug(std::string("[phone-vfs] POST ") + base + path + " http=" + std::to_string(http)
                  + (err.empty() ? std::string{} : " err=" + err));
    if (got && (http < 200 || http >= 300)) {
        std::string code;
        const nlohmann::json parsed = nlohmann::json::parse(body, nullptr, false);
        if (parsed.is_object())
            code = json_string(parsed, "code");
        logger::info(std::string("[phone-vfs] ") + path + " http=" + std::to_string(http)
                     + " code=" + (code.empty() ? "-" : code)
                     + " fp=" + pm::lan::token_fingerprint(token));
    }
    if (transport_failed(got, http, err))
        forget_route_if(peer->id, base);
    else if (http == 401)
        drop_token_if_matches(peer->id, token);
    return got;
}

inline bool put_bytes(std::string_view device, const std::string& path, const void* data, std::size_t size,
                      long& http, std::string& body, std::string& err,
                      std::string_view operation_id = {})
{
    const auto peer = find_peer(device);
    if (!peer) {
        err = "This phone is not sharing its folders with this computer.";
        return false;
    }
    if (peer->token.empty()) {
        err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return false;
    }
    const std::string token = peer->token;
    std::string base;
    if (!route_for(*peer, base, err))
        return false;
    pm::commons::net::Request req;
    req.method = "PUT";
    req.url = join_origin_path(base, path);
    req.bearer = token;
    req.spki_sha256_hex = peer->tls_fp;
    req.timeout_ms = 60'000L;
    req.connect_timeout_ms = 30'000L;
    if (!operation_id.empty())
        req.headers.push_back({"X-Tanit-Op", std::string(operation_id)});
    if (size != 0 && data != nullptr)
        req.body.assign(static_cast<const char*>(data), size);
    const auto resp = pm::commons::net::request(req);
    const bool got = resp.ok;
    http = resp.status;
    body = resp.body;
    err = resp.error;
    logger::debug(std::string("[phone-vfs] PUT ") + base + path + " http=" + std::to_string(http)
                  + (err.empty() ? std::string{} : " err=" + err));
    if (transport_failed(got, http, err))
        forget_route_if(peer->id, base);
    else if (http == 401)
        drop_token_if_matches(peer->id, token);
    return got;
}

inline bool put_file(std::string_view device, const std::string& path, const std::filesystem::path& src,
                     std::uint64_t known_size, const pm::commons::net::Progress& on_progress,
                     const pm::commons::net::CancelCheck& cancel, long& http, std::string& body,
                     std::string& err, std::string_view operation_id = {})
{
    const auto peer = find_peer(device);
    if (!peer) {
        err = "This phone is not sharing its folders with this computer.";
        return false;
    }
    if (peer->token.empty()) {
        err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return false;
    }
    const std::string token = peer->token;
    std::string base;
    if (!route_for(*peer, base, err, nullptr, cancel))
        return false;
    pm::commons::net::Request req;
    req.method = "PUT";
    req.url = join_origin_path(base, path);
    req.bearer = token;
    req.spki_sha256_hex = peer->tls_fp;
    req.timeout_ms = 0;
    req.connect_timeout_ms = 5'000L;
    req.cancel = cancel;
    if (!operation_id.empty())
        req.headers.push_back({"X-Tanit-Op", std::string(operation_id)});
    pm::commons::net::UploadOptions up;
    up.on_progress = on_progress;
    up.known_size = known_size;
    const auto resp = pm::commons::net::request_from_file(req, src, std::move(up));
    const bool got = resp.ok;
    http = resp.status;
    body = resp.body;
    err = resp.error;
    logger::debug(std::string("[phone-vfs] PUT-FILE ") + base + path + " http=" + std::to_string(http)
                  + (err.empty() ? std::string{} : " err=" + err));
    if (transport_failed(got, http, err))
        forget_route_if(peer->id, base);
    else if (http == 401)
        drop_token_if_matches(peer->id, token);
    return got;
}

} // namespace detail

/// What the phone currently allows this computer. `vfs` is off, read, or write.
struct GrantResult {
    bool ok = false;
    int revision = 0;
    std::string vfs;
    std::string err;
};

[[nodiscard]] inline GrantResult grant(std::string_view device)
{
    GrantResult out;
    long http = 0;
    std::string body;
    if (!detail::get_path(device, "/v1/lan/grant", http, body, out.err)) {
        logger::info(std::string("[phone-vfs] grant failed ") + std::string(device) + " err="
                     + (out.err.empty() ? "unreachable" : out.err));
        return out;
    }
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), body, http);
        logger::info(std::string("[phone-vfs] grant refused ") + std::string(device)
                     + " http=" + std::to_string(http) + " err=" + out.err);
        return out;
    }
    try {
        const nlohmann::json json = nlohmann::json::parse(body, nullptr, false);
        if (!json.is_object() || !json.contains("grant") || !json["grant"].is_object()) {
            out.err = "The phone sent no grant.";
            logger::info(std::string("[phone-vfs] grant failed ") + std::string(device)
                         + " err=" + out.err);
            return out;
        }
        const auto& g = json["grant"];
        // Only `vfs_revision` advances the folder cache. Global `revision` is
        // the whole devices.json generation and must not be used as a fallback.
        if (const auto vfs_rev = detail::json_int64(g, "vfs_revision")) {
            if (*vfs_rev > 0 && *vfs_rev <= static_cast<std::int64_t>(std::numeric_limits<int>::max()))
                out.revision = static_cast<int>(*vfs_rev);
        }
        out.vfs = detail::json_string(g, "vfs");
        if (out.vfs.empty())
            out.vfs = "off";
        detail::note_grant(device, out.revision, out.vfs);
        out.ok = true;
        logger::debug(std::string("[phone-vfs] grant ") + std::string(device) + " vfs=" + out.vfs
                      + " rev=" + std::to_string(out.revision));
    } catch (const std::exception& ex) {
        out.err = ex.what();
        logger::info(std::string("[phone-vfs] grant failed ") + std::string(device) + " err="
                     + out.err);
    }
    return out;
}

[[nodiscard]] inline MountsResult mounts(std::string_view device,
                                         const pm::commons::net::CancelCheck& cancel = {})
{
    MountsResult out;
    long http = 0;
    std::string body;
    // Reconnect dials use a hard cancel + shorter timeouts so a dead peer
    // cannot pin the background worker for the full 20s GET budget.
    const long timeout_ms = cancel ? 8'000L : 20'000L;
    const long connect_ms = cancel ? 3'000L : 8'000L;
    if (!detail::get_path(device, "/v1/vfs/mounts", http, body, out.err, &out.refused, cancel,
                          timeout_ms, connect_ms)) {
        logger::info(std::string("[phone-vfs] mounts failed ") + std::string(device) + " err="
                     + (out.err.empty() ? "unreachable" : out.err));
        return out;
    }
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), body, http);
        logger::info(std::string("[phone-vfs] mounts refused ") + std::string(device)
                     + " http=" + std::to_string(http) + " err=" + out.err);
        return out;
    }
    try {
        const auto json = nlohmann::json::parse(body, nullptr, false);
        if (!json.is_object() || !json.contains("mounts") || !json["mounts"].is_array()) {
            out.err = "The phone sent no mount list.";
            return out;
        }
        // Older peers omit `ok`; an explicit failure is never an authorized empty list.
        if (json.contains("ok") && json["ok"] != true) {
            out.err = "The phone sent a malformed mount list.";
            return out;
        }
        std::size_t rejected = 0;
        for (const auto& row : json["mounts"]) {
            if (!row.is_object()) {
                ++rejected;
                continue;
            }
            Mount mount;
            mount.name = detail::json_string(row, "name");
            mount.label = detail::json_string(row, "label");
            if (mount.label.empty())
                mount.label = mount.name;
            mount.host = detail::json_string(row, "host");
            mount.uri = detail::json_string(row, "uri");
            mount.can = client_can(row.contains("can") ? row["can"] : nlohmann::json());
            // Mount id is a single path component; phone answers for its own folders only.
            if (mount.name.empty() || !detail::entry_name_ok(mount.name) || mount.host != device) {
                ++rejected;
                continue;
            }
            out.mounts.push_back(std::move(mount));
        }
        if (rejected != 0) {
            out.err = "The phone sent a malformed mount list.";
            out.mounts.clear();
            return out;
        }
        out.ok = true;
        logger::debug(std::string("[phone-vfs] mounts ") + std::string(device) + " n="
                      + std::to_string(out.mounts.size()));
    } catch (const std::exception& ex) {
        out.err = ex.what();
    }
    return out;
}

[[nodiscard]] inline ListResult list(std::string_view device, std::string_view browse_path,
                                     ListOptions options = {})
{
    ListResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel)) {
        out.err = "Open a shared folder on the phone.";
        return out;
    }
    std::string path = "/v1/vfs/list";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    if (!options.detail.empty())
        path = detail::append_query_param(path, "detail", options.detail);
    if (options.limit > 0)
        path = detail::append_query_param(path, "limit", std::to_string(options.limit));
    if (!options.after.empty())
        path = detail::append_query_param(path, "after", options.after);
    if (!options.glob.empty())
        path = detail::append_query_param(path, "glob", options.glob);
    long http = 0;
    std::string body;
    if (!detail::get_path(device, path, http, body, out.err)) {
        logger::info(std::string("[phone-vfs] list failed ") + std::string(device) + "/"
                     + std::string(browse_path) + " err="
                     + (out.err.empty() ? "unreachable" : out.err));
        return out;
    }
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), body, http);
        logger::info(std::string("[phone-vfs] list refused ") + std::string(device) + "/"
                     + std::string(browse_path) + " http=" + std::to_string(http)
                     + " err=" + out.err);
        return out;
    }
    try {
        const auto json = nlohmann::json::parse(body, nullptr, false);
        if (!json.is_object()) {
            out.err = "The phone sent an invalid directory listing.";
            return out;
        }
        out.can = client_can(json.contains("can") ? json["can"] : nlohmann::json());
        if (json.contains("next") && json["next"].is_string())
            out.next = json["next"].get<std::string>();
        if (json.contains("snapshot") && json["snapshot"].is_string())
            out.snapshot = json["snapshot"].get<std::string>();
        if (const auto total = detail::json_uint64(json, "total"))
            out.total = static_cast<std::size_t>(*total);
        if (!json.contains("entries") || !json["entries"].is_array()) {
            out.err = "The phone sent no directory entries.";
            return out;
        }
        std::size_t rejected = 0;
        for (const auto& row : json["entries"]) {
            if (!row.is_object()) {
                ++rejected;
                continue;
            }
            Entry entry;
            entry.name = detail::json_string(row, "name");
            if (!detail::entry_name_ok(entry.name)) {
                ++rejected;
                continue;
            }
            entry.is_dir = detail::json_string(row, "type") == "dir";
            if (row.contains("size") && !row["size"].is_null()) {
                if (const auto size = detail::json_uint64(row, "size")) {
                    entry.size = *size;
                    entry.size_known = true;
                } else {
                    ++rejected;
                    continue;
                }
            }
            if (row.contains("mtime") && !row["mtime"].is_null()) {
                if (const auto mtime = detail::json_int64(row, "mtime")) {
                    entry.mtime_ms = *mtime;
                    entry.mtime_known = true;
                } else {
                    ++rejected;
                    continue;
                }
            }
            entry.mime = detail::json_string(row, "mime");
            out.entries.push_back(std::move(entry));
        }
        if (rejected != 0) {
            out.err = "The phone sent a malformed directory listing.";
            out.entries.clear();
            return out;
        }
        out.ok = true;
        logger::debug(std::string("[phone-vfs] list ") + std::string(device) + "/"
                      + std::string(browse_path) + " entries=" + std::to_string(out.entries.size())
                      + (out.next.empty() ? "" : " next=1"));
    } catch (const std::exception& ex) {
        out.err = ex.what();
    }
    return out;
}

[[nodiscard]] inline StatResult stat(std::string_view device, std::string_view browse_path)
{
    StatResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel)) {
        out.err = "Invalid phone vfs location.";
        return out;
    }
    std::string path = "/v1/vfs/stat";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    long http = 0;
    std::string body;
    if (!detail::get_path(device, path, http, body, out.err))
        return out;
    if (http == 404) {
        out.ok = true;
        return out;
    }
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), body, http);
        return out;
    }
    try {
        const auto json = nlohmann::json::parse(body, nullptr, false);
        if (!json.is_object() || !json.contains("node") || !json["node"].is_object()) {
            out.err = "The phone sent no file info.";
            return out;
        }
        const auto& node = json["node"];
        const std::string type = detail::json_string(node, "type");
        if (type != "dir" && type != "file") {
            out.err = "The phone sent an unsupported node type.";
            return out;
        }
        out.ok = true;
        out.exists = true;
        out.is_dir = type == "dir";
        if (const auto size = detail::json_uint64(node, "size")) {
            out.size = *size;
            out.size_known = true;
        }
        if (node.contains("mtime") && node["mtime"].is_number() && !node["mtime"].is_null()) {
            std::int64_t ms = 0;
            if (node["mtime"].is_number_unsigned()) {
                const auto u = node["mtime"].get<std::uint64_t>();
                if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                    out.ok = false;
                    out.err = "The phone sent an invalid mtime.";
                    return out;
                }
                ms = static_cast<std::int64_t>(u);
            } else if (node["mtime"].is_number_integer()) {
                ms = node["mtime"].get<std::int64_t>();
            }
            if (ms > 0) {
                out.mtime_ms = ms;
                out.mtime_known = true;
            }
        }
    } catch (const std::exception& ex) {
        out.ok = false;
        out.err = ex.what();
    }
    return out;
}

struct DiskBytes {
    std::uint64_t total = 0;
    std::uint64_t free = 0;
    std::uint64_t available = 0;
    std::uint64_t used = 0;
};

struct DiskResult {
    bool ok = false;
    std::string err;
    std::string mount;
    std::string path;
    std::string root;
    std::string label;
    std::string file_system;
    std::string kind;
    DiskBytes bytes;
};

/// Volume that contains a shared folder (`GET /v1/vfs/disk`). Same route the
/// phone already uses against the desktop — vice versa for phone mounts.
[[nodiscard]] inline DiskResult disk(std::string_view device, std::string_view mount_name,
                                     std::string_view rel = {})
{
    DiskResult out;
    if (mount_name.empty()) {
        out.err = "mount is required";
        return out;
    }
    std::string path = "/v1/vfs/disk";
    path = detail::append_query_param(path, "mount", std::string(mount_name));
    if (!rel.empty())
        path = detail::append_query_param(path, "path", std::string(rel));
    long http = 0;
    std::string body;
    if (!detail::get_path(device, path, http, body, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), body, http);
        return out;
    }
    try {
        const auto json = nlohmann::json::parse(body, nullptr, false);
        if (!json.is_object() || !json.value("ok", false)) {
            out.err = "The phone sent no disk info.";
            return out;
        }
        out.mount = detail::json_string(json, "mount");
        out.path = detail::json_string(json, "path");
        out.root = detail::json_string(json, "root");
        out.label = detail::json_string(json, "label");
        out.file_system = detail::json_string(json, "file_system");
        out.kind = detail::json_string(json, "kind");
        if (json.contains("bytes") && json["bytes"].is_object()) {
            const auto& b = json["bytes"];
            if (const auto v = detail::json_uint64(b, "total"))
                out.bytes.total = *v;
            if (const auto v = detail::json_uint64(b, "free"))
                out.bytes.free = *v;
            if (const auto v = detail::json_uint64(b, "available"))
                out.bytes.available = *v;
            else
                out.bytes.available = out.bytes.free;
            if (const auto v = detail::json_uint64(b, "used"))
                out.bytes.used = *v;
            else if (out.bytes.total >= out.bytes.free)
                out.bytes.used = out.bytes.total - out.bytes.free;
        }
        if (out.bytes.total == 0) {
            out.err = "The phone sent no capacity.";
            return out;
        }
        out.ok = true;
    } catch (const std::exception& ex) {
        out.err = ex.what();
    }
    return out;
}

/// Positioned phone read via HTTP Range. @p end is inclusive. Used by streaming
/// `open_read` windows — prefer @ref read_to_file for full sequential downloads.
[[nodiscard]] inline ReadRangeResult read_range(
    std::string_view device,
    std::string_view browse_path,
    std::uint64_t start,
    std::uint64_t end,
    std::function<bool()> cancel = {})
{
    ReadRangeResult out;
    if (end < start) {
        out.err = "invalid byte range";
        return out;
    }
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone read needs a file inside a shared folder.";
        return out;
    }
    const auto peer = detail::find_peer(device);
    if (!peer) {
        out.err = "This phone is not sharing its folders with this computer.";
        return out;
    }
    if (peer->token.empty()) {
        out.err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return out;
    }
    std::string base;
    if (!detail::route_for(*peer, base, out.err, nullptr, cancel))
        return out;
    if (end - start == std::numeric_limits<std::uint64_t>::max()) {
        out.err = "byte range overflow";
        return out;
    }
    const std::uint64_t want = end - start + 1;
    const std::string token = peer->token;
    std::string path = "/v1/vfs/read";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    pm::commons::net::Request req;
    req.method = "GET";
    req.url = detail::join_origin_path(base, path);
    req.bearer = token;
    req.spki_sha256_hex = peer->tls_fp;
    // Bound idle/total wait so Explorer/drive attr storms cannot hang forever
    // on a wedged peer (large desktop copies still use read_to_file).
    req.timeout_ms = 30'000L;
    req.connect_timeout_ms = 5'000L;
    req.max_bytes = want;
    req.cancel = std::move(cancel);

    std::optional<std::uint64_t> declared_total;
    std::optional<std::uint64_t> declared_end;
    pm::commons::net::StreamOptions opts;
    opts.range = "bytes=" + std::to_string(start) + "-" + std::to_string(end);
    opts.on_headers = [start, end, want, &declared_total, &declared_end](
                          long status,
                          const std::string& /*ctype*/,
                          std::uint64_t content_length,
                          const std::string& content_range) -> bool {
        if (status != 206 && !(status == 200 && start == 0))
            return false;
        if (status == 206) {
            // Content-Range: bytes START-END/TOTAL  or  bytes START-END/*
            if (content_range.rfind("bytes ", 0) != 0)
                return false;
            const auto dash = content_range.find('-');
            const auto slash = content_range.find('/');
            if (dash == std::string::npos || slash == std::string::npos || slash <= dash)
                return false;
            try {
                const auto got_start = std::stoull(content_range.substr(6, dash - 6));
                const auto got_end = std::stoull(content_range.substr(dash + 1, slash - dash - 1));
                if (got_start != start || got_end < got_start)
                    return false;
                if (got_end > end)
                    return false;
                declared_end = got_end;
                const auto total_s = content_range.substr(slash + 1);
                if (total_s != "*") {
                    const auto total = std::stoull(total_s);
                    declared_total = total;
                    if (got_end >= total)
                        return false;
                }
                const std::uint64_t span = got_end - got_start + 1;
                if (content_length > 0 && content_length != span)
                    return false;
            } catch (...) {
                return false;
            }
        } else if (content_length > 0 && content_length > want) {
            return false;
        }
        return true;
    };
    opts.on_body = [&out, want](const char* data, std::size_t n) {
        if (out.body.size() + n > want)
            return false;
        out.body.insert(out.body.end(), data, data + n);
        return true;
    };
    const auto resp = pm::commons::net::request_stream(req, std::move(opts));
    out.http = resp.status;
    if (!resp.ok || (resp.status != 206 && !(resp.status == 200 && start == 0))) {
        out.err = resp.error.empty() ? "phone range read failed" : resp.error;
        out.body.clear();
        if (!resp.ok && resp.status == 0 && resp.error.rfind("curl_easy_perform:", 0) == 0)
            detail::forget_route_if(peer->id, base);
        else if (resp.status == 401)
            detail::drop_token_if_matches(peer->id, token);
        return out;
    }
    if (declared_end) {
        const std::uint64_t expect = *declared_end - start + 1;
        if (out.body.size() != expect) {
            out.err = "phone range body length mismatch";
            out.body.clear();
            out.ok = false;
            return out;
        }
    } else if (resp.status == 200) {
        // Full-body 200 for a prefix window must not exceed the request.
        if (out.body.size() > want) {
            out.err = "phone range body too large";
            out.body.clear();
            return out;
        }
    } else if (out.body.size() != want) {
        // EOF-clamped 206 should have set declared_end; otherwise require exact want.
        out.err = "phone range body length mismatch";
        out.body.clear();
        return out;
    }
    (void)declared_total;
    out.ok = true;
    return out;
}

[[nodiscard]] inline ReadResult read_to_file(
    std::string_view device,
    std::string_view browse_path,
    const std::filesystem::path& dest,
    ReadOptions options = {})
{
    ReadResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone copy needs a file inside a shared folder.";
        return out;
    }
    const auto peer = detail::find_peer(device);
    if (!peer) {
        out.err = "This phone is not sharing its folders with this computer.";
        return out;
    }
    if (peer->token.empty()) {
        out.err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return out;
    }
    const std::string token = peer->token;
    std::string base;
    if (!detail::route_for(*peer, base, out.err, nullptr, options.cancel))
        return out;
    std::string path = "/v1/vfs/read";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    pm::commons::net::Request req;
    req.method = "GET";
    req.url = detail::join_origin_path(base, path);
    req.bearer = token;
    req.spki_sha256_hex = peer->tls_fp;
    req.timeout_ms = 0;
    req.connect_timeout_ms = 5'000L;
    req.max_bytes = k_max_read;
    req.cancel = std::move(options.cancel);
    // Never open @p dest until the transfer succeeds — request_to_file truncates.
    auto stage = dest;
    stage += "."
        + std::to_string(static_cast<unsigned long long>(
              std::chrono::steady_clock::now().time_since_epoch().count()))
        + ".tanit-download";
    pm::commons::net::FileOptions file_opts;
    if (options.expected_size)
        file_opts.expected_size = *options.expected_size;
    file_opts.on_progress = std::move(options.on_progress);
    logger::debug(std::string("[phone-vfs] GET-FILE ") + req.url);
    const auto resp = pm::commons::net::request_to_file(req, stage, std::move(file_opts));
    const long http = resp.status;
    const bool transport_ok = resp.ok;
    const bool http_ok = transport_ok && http >= 200 && http < 300;
    std::error_code remove_ec;
    if (!http_ok) {
        std::filesystem::remove(stage, remove_ec);
        // Only transport failures clear the route. Cancel, HTTP refusals, size
        // caps and local I/O leave a working address alone.
        if (!transport_ok && http == 0 && resp.error.rfind("curl_easy_perform:", 0) == 0)
            detail::forget_route_if(peer->id, base);
        if (http == 401)
            detail::drop_token_if_matches(peer->id, token);
        if (http == 401 || http == 403) {
            out.err = detail::refusal_text(std::string(device), {}, http);
        } else {
            out.err = resp.error.empty() ? "phone read failed" : resp.error;
        }
        logger::info(std::string("[phone-vfs] GET-FILE failed http=") + std::to_string(http)
                     + " err=" + out.err);
        return out;
    }
    std::error_code ec;
    const auto dest_status = std::filesystem::symlink_status(dest, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
        std::filesystem::remove(stage, remove_ec);
        out.err = "could not publish downloaded file";
        return out;
    }
    if (!std::filesystem::exists(dest_status)) {
        std::filesystem::rename(stage, dest, ec);
        if (ec) {
            std::filesystem::remove(stage, remove_ec);
            out.err = "could not publish downloaded file";
            return out;
        }
    } else {
        // Replace without truncating dest first: park the old file, then publish.
        auto parked = dest;
        parked += "."
            + std::to_string(static_cast<unsigned long long>(
                  std::chrono::steady_clock::now().time_since_epoch().count()))
            + ".tanit-prev";
        std::filesystem::rename(dest, parked, ec);
        if (ec) {
            std::filesystem::remove(stage, remove_ec);
            out.err = "could not publish downloaded file";
            return out;
        }
        std::filesystem::rename(stage, dest, ec);
        if (ec) {
            std::error_code restore_ec;
            std::filesystem::rename(parked, dest, restore_ec);
            std::filesystem::remove(stage, remove_ec);
            out.err = "could not publish downloaded file";
            return out;
        }
        std::filesystem::remove(parked, remove_ec);
    }
    out.ok = true;
    std::error_code size_ec;
    out.bytes = std::filesystem::file_size(dest, size_ec);
    if (size_ec)
        out.bytes = file_opts.expected_size;
    logger::debug(std::string("[phone-vfs] GET-FILE ok http=") + std::to_string(http)
                  + " bytes=" + std::to_string(out.bytes));
    return out;
}

[[nodiscard]] inline OpResult mkdir(std::string_view device, std::string_view browse_path)
{
    OpResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone mkdir needs a folder inside a shared folder.";
        return out;
    }
    const nlohmann::json body{{"mount", mount}, {"path", rel}};
    long http = 0;
    std::string response;
    if (!detail::post_json(device, "/v1/vfs/mkdir", body.dump(), http, response, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

/// In-memory create-only write. Conditional replace must use @ref write_file.
[[nodiscard]] inline OpResult write_bytes(std::string_view device, std::string_view browse_path,
                                          const void* data, std::size_t size,
                                          std::string_view operation_id = {})
{
    OpResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone write needs a file inside a shared folder.";
        return out;
    }
    if (size != 0 && data == nullptr) {
        out.err = "Invalid write buffer.";
        return out;
    }
    if (size > k_max_write_memory) {
        out.err = "Phone in-memory write is larger than 8 MiB; use write_file.";
        return out;
    }
    std::string path = "/v1/vfs/write";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    path = detail::append_query_param(path, "create", "1");
    long http = 0;
    std::string response;
    if (!detail::put_bytes(device, path, data, size, http, response, out.err, operation_id))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

/// Stream a local file to the phone (no full-file RAM buffer). Cap @ref k_max_write.
/// Requires create_only xor match_dest — the phone rejects unconditional writes.
[[nodiscard]] inline OpResult write_file(
    std::string_view device, std::string_view browse_path, const std::filesystem::path& local_path,
    pm::commons::net::Progress on_progress = {}, pm::commons::net::CancelCheck cancel = {},
    std::int64_t mtime_ms = 0, bool create_only = false,
    bool match_dest = false, std::uint64_t expect_size = 0, std::int64_t expect_mtime_ms = 0,
    std::string_view operation_id = {})
{
    OpResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone write needs a file inside a shared folder.";
        return out;
    }
    if (create_only == match_dest) {
        out.err = "write requires create_only or match_dest (not both)";
        return out;
    }
    std::error_code ec;
    const auto size = std::filesystem::file_size(local_path, ec);
    if (ec) {
        out.err = "Could not open the local file.";
        return out;
    }
    if (size > k_max_write) {
        out.err = "Phone write is larger than 8 GiB.";
        return out;
    }
    std::string path = "/v1/vfs/write";
    path = detail::append_query_param(path, "mount", mount);
    path = detail::append_query_param(path, "path", rel);
    if (mtime_ms > 0)
        path = detail::append_query_param(path, "mtime", std::to_string(mtime_ms));
    if (create_only)
        path = detail::append_query_param(path, "create", "1");
    if (match_dest) {
        path = detail::append_query_param(path, "if_size", std::to_string(expect_size));
        path = detail::append_query_param(path, "if_mtime", std::to_string(expect_mtime_ms));
    }
    long http = 0;
    std::string response;
    if (!detail::put_file(device, path, local_path, size, on_progress, cancel, http, response, out.err,
                          operation_id))
        return out;
    out.http = http;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

/// Create an empty file if missing, or bump mtime if it exists. Never truncates.
[[nodiscard]] inline OpResult touch(std::string_view device, std::string_view browse_path)
{
    OpResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone touch needs a file inside a shared folder.";
        return out;
    }
    const nlohmann::json body{{"mount", mount}, {"path", rel}};
    long http = 0;
    std::string response;
    if (!detail::post_json(device, "/v1/vfs/touch", body.dump(), http, response, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

/// Set an existing phone file or folder modification time. Unix milliseconds.
/// Does not create the path. A missing path is an error.
[[nodiscard]] inline OpResult set_mtime(
    std::string_view device, std::string_view browse_path, std::int64_t mtime_ms)
{
    OpResult out;
    if (mtime_ms <= 0) {
        out.err = "Could not keep the source timestamps.";
        return out;
    }
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone touch needs a file inside a shared folder.";
        return out;
    }
    const nlohmann::json body{{"mount", mount}, {"path", rel}, {"mtime", mtime_ms}};
    long http = 0;
    std::string response;
    if (!detail::post_json(device, "/v1/vfs/touch", body.dump(), http, response, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

[[nodiscard]] inline OpResult remove(std::string_view device, std::string_view browse_path, bool recursive = false)
{
    OpResult out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Refusing to delete a phone shared-folder root.";
        return out;
    }
    const nlohmann::json body{{"mount", mount}, {"path", rel}, {"recursive", recursive}};
    long http = 0;
    std::string response;
    if (!detail::post_json(device, "/v1/vfs/delete", body.dump(), http, response, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

/// Same-phone relocate (rename or move). Both paths are browse paths under the
/// device mount (`<shared>/<rel>`).
[[nodiscard]] inline OpResult move(std::string_view device, std::string_view from_browse,
                                   std::string_view to_browse)
{
    OpResult out;
    std::string from_mount;
    std::string from_rel;
    std::string to_mount;
    std::string to_rel;
    if (!split(device, from_browse, from_mount, from_rel) || from_rel.empty()
        || !split(device, to_browse, to_mount, to_rel) || to_rel.empty()) {
        out.err = "Phone move needs a file or folder inside a shared folder.";
        return out;
    }
    const nlohmann::json body{{"mount", from_mount},
                              {"path", from_rel},
                              {"toMount", to_mount},
                              {"toPath", to_rel}};
    long http = 0;
    std::string response;
    if (!detail::post_json(device, "/v1/vfs/move", body.dump(), http, response, out.err))
        return out;
    if (http < 200 || http >= 300) {
        out.err = detail::refusal_text(std::string(device), response, http);
        return out;
    }
    out.ok = true;
    return out;
}

// Dial-book surface (formerly src/vfs/phone_peers.hpp). Ensures desktop hooks
// before every PeerBook call so Tanit UI/CLI can keep `pm::vfs::phone::*`.

[[nodiscard]] inline bool pin_ok(const std::string& pin)
{
    return detail::pin_ok(pin);
}

[[nodiscard]] inline bool url_ok(const std::string& url)
{
    if (url.size() > 200 || url.rfind("https://", 0) != 0)
        return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7f || c == '"' || c == '\\')
            return false;
    }
    return true;
}

[[nodiscard]] inline bool is_device_mount(std::string_view mount) noexcept
{
    return pm::node::is_device_mount(mount);
}

/// Phone ids, plus a paired computer while [set_extra_peer_lookup] is installed.
[[nodiscard]] inline bool client_authority(std::string_view authority)
{
    return detail::client_authority(authority);
}

/// Hosts that dial a paired computer (the phone's pair file) install this for
/// the duration of a transfer. Desktop leaves it empty, so only `phone-` ids match.
inline void set_extra_peer_lookup(detail::ExtraPeerLookup lookup)
{
    detail::extra_peer_lookup() = std::move(lookup);
}

[[nodiscard]] inline bool seal_dial_token(const std::string& token, std::string& stored, std::string& err)
{
    detail::ensure_dial_book();
    return pm::node::seal_dial_token(token, stored, err);
}

[[nodiscard]] inline std::string open_dial_token(const std::string& stored)
{
    detail::ensure_dial_book();
    return pm::node::open_dial_token(stored);
}

[[nodiscard]] inline std::vector<Peer> peers()
{
    detail::ensure_dial_book();
    return pm::node::peers();
}

[[nodiscard]] inline std::optional<Peer> find_peer(std::string_view authority)
{
    return detail::find_peer(authority);
}

inline bool store_peer(std::string_view authority, const std::string& name,
                       const std::vector<std::string>& urls, const std::string& token,
                       const std::string& tls_fp, const std::string& owner, bool& holds_token,
                       std::string& err)
{
    detail::ensure_dial_book();
    return pm::node::store_peer(authority, name, urls, token, tls_fp, owner, holds_token, err);
}

inline void drop_token(std::string_view authority)
{
    detail::ensure_dial_book();
    pm::node::drop_token(authority);
}

inline void drop_token_if_matches(std::string_view authority, std::string_view expected)
{
    detail::drop_token_if_matches(authority, expected);
}

inline void note_grant(std::string_view authority, int revision, const std::string& vfs)
{
    detail::note_grant(authority, revision, vfs);
}

inline std::filesystem::path mounts_cache_file()
{
    detail::ensure_dial_book();
    return pm::node::mounts_cache_file();
}

inline void forget_revoked_device(std::string_view id)
{
    detail::ensure_dial_book();
    pm::node::forget_revoked_device(id);
}

/// Drop the pinned HTTPS origin for @p device so the next dial re-probes
/// announced URLs with the short /health timeout instead of hanging on a
/// stale active route (full GET timeout). Used when a letter marks the phone
/// offline after transport failure.
inline void forget_route(std::string_view device)
{
    detail::forget_route(std::string(device));
}

inline bool forget_peer(std::string_view authority, std::string& err)
{
    detail::ensure_dial_book();
    return pm::node::forget_peer(authority, err);
}

/// One local library query on a paired phone. The body must not name roots or peers.
inline bool post_library_search(std::string_view device, const std::string& json_body,
                                long& http, std::string& body, std::string& err)
{
    return detail::post_json(device, "/v1/search/library", json_body, http, body, err);
}

} // namespace pm::vfs::phone
