// Android host for the paired-peer listener. The listener, the pair file,
// and the grant check are shared. This file supplies what only the phone
// knows: the profile, the device name, and the interfaces that are up.

#include "pm/node/phone_vfs.hpp"
#include <pm/node/phone_vfs_client.hpp>
#include "android/constants_android.hpp"
#include "android/pm_android_secure_store.hpp"
#include "android/pm_android_servers.hpp"

#include "core/settings_portable.hpp"
#include "lan/pair_store.hpp"
#include "lan/tanit_lan_qr.hpp"
#include "logging/logger.h"
#include "pm/node/node.hpp"
#include "pm/node/listener_tls.hpp"
#include "pm/node/peer_listener.hpp"
#include "pm/server/shared_folder.hpp"
#include "pm/server/vfs.hpp"

#include "string/string_utils.hpp"

#include <android/log.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <ifaddrs.h>
#include <chrono>
#include <mutex>
#include <unordered_map>
#include <net/if.h>
#include <string_view>
#include <netinet/in.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace pm::node {
namespace {

std::mutex g_mu;
PeerListener g_listener;
std::string g_profile;
std::string g_authority;

void note(bool warn, const std::string& line)
{
    if (warn)
        logger::warn(line);
    else
        logger::info(line);
    __android_log_print(warn ? ANDROID_LOG_WARN : ANDROID_LOG_INFO, "phone-vfs", "%s", line.c_str());
}

bool profile_ok(const std::string& profile_dir)
{
    return !profile_dir.empty() && profile_dir.find("://") == std::string::npos;
}

std::filesystem::path pair_file(const std::string& profile_dir)
{
    return pm::lan::devices_file(profile_dir);
}

std::string network_kind(const std::string& name, const std::string& address)
{
    if (name == "lo" || media::strutil::starts_with_ascii_ci(address, "127."))
        return "local";
    if (media::strutil::starts_with_ascii_ci(name, "tun") || media::strutil::starts_with_ascii_ci(name, "tailscale") || media::strutil::starts_with_ascii_ci(name, "wg")
        || media::strutil::starts_with_ascii_ci(name, "ppp") || pm::lan::cidr_contains("100.64.0.0/10", address))
        return "vpn";
    if (media::strutil::starts_with_ascii_ci(name, "wlan") || media::strutil::starts_with_ascii_ci(name, "swlan") || media::strutil::starts_with_ascii_ci(name, "ap"))
        return "wifi";
    if (media::strutil::starts_with_ascii_ci(name, "rmnet") || media::strutil::starts_with_ascii_ci(name, "ccmni") || media::strutil::starts_with_ascii_ci(name, "pdp")
        || media::strutil::starts_with_ascii_ci(name, "radio"))
        return "mobile";
    if (media::strutil::starts_with_ascii_ci(name, "eth") || media::strutil::starts_with_ascii_ci(name, "usb") || media::strutil::starts_with_ascii_ci(name, "rndis"))
        return "ethernet";
    return "other";
}

int prefix_length(std::uint32_t mask_host_order)
{
    int bits = 0;
    while (bits < 32 && (mask_host_order & (0x80000000u >> bits)))
        ++bits;
    return bits;
}

/// Every IPv4 interface that is up. Link-local 169.254 is not a network a
/// peer can be granted.
std::vector<LocalNetwork> local_networks()
{
    std::vector<LocalNetwork> out;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0)
        return out;
    for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET || !it->ifa_netmask)
            continue;
        if (!(it->ifa_flags & IFF_UP))
            continue;
        char buf[INET_ADDRSTRLEN] = {};
        const auto* in = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
        if (!inet_ntop(AF_INET, &in->sin_addr, buf, sizeof(buf)))
            continue;
        const std::string address(buf);
        if (media::strutil::starts_with_ascii_ci(address, "169.254."))
            continue;
        const auto* mask = reinterpret_cast<sockaddr_in*>(it->ifa_netmask);
        LocalNetwork net;
        net.address = address;
        net.name = it->ifa_name ? it->ifa_name : "";
        net.cidr = pm::lan::cidr_of(address, prefix_length(ntohl(mask->sin_addr.s_addr)));
        net.kind = network_kind(net.name, address);
        if (net.cidr.empty())
            continue;
        bool seen = false;
        for (const auto& row : out)
            seen = seen || row.cidr == net.cidr;
        if (!seen)
            out.push_back(std::move(net));
    }
    freeifaddrs(list);
    return out;
}

bool authority_ok(const std::string& id)
{
    if (id.size() < 7 || id.size() > 64 || id.compare(0, 6, "phone-") != 0)
        return false;
    return media_cli::vfs_authority_valid(id);
}

std::mutex& authority_mu()
{
    static std::mutex gate;
    return gate;
}

bool read_os_random(std::uint8_t* out, std::size_t n)
{
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return false;
    std::size_t got = 0;
    while (got < n) {
        const ssize_t nread = read(fd, out + got, n - got);
        if (nread <= 0) {
            close(fd);
            return false;
        }
        got += static_cast<std::size_t>(nread);
    }
    close(fd);
    return true;
}

std::string load_or_create_authority(const std::string& profile, std::string& err)
{
    std::lock_guard<std::mutex> lock(authority_mu());
    const std::filesystem::path path = std::filesystem::path(profile) / "phone-node-id";
    std::error_code exists_ec;
    if (std::filesystem::is_regular_file(path, exists_ec)) {
        std::ifstream in(path);
        std::string id;
        if (in && std::getline(in, id)) {
            while (!id.empty() && (id.back() == '\r' || id.back() == ' '))
                id.pop_back();
            if (authority_ok(id))
                return id;
        }
        err = "this phone's name is not valid";
        return {};
    }
    std::uint8_t raw[16];
    if (!read_os_random(raw, sizeof raw)) {
        err = "no random source for this phone's name";
        return {};
    }
    static constexpr char digits[] = "0123456789abcdef";
    std::string id = "phone-";
    for (std::uint8_t byte : raw) {
        id.push_back(digits[byte >> 4]);
        id.push_back(digits[byte & 0x0f]);
    }
    const std::filesystem::path tmp = std::filesystem::path(profile) / ("phone-node-id.tmp-" + id.substr(6));
    const int fd = open(tmp.string().c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        err = "could not store this phone's vfs name";
        return {};
    }
    const std::string body = id + "\n";
    const ssize_t wrote = write(fd, body.data(), body.size());
    fsync(fd);
    close(fd);
    if (wrote != static_cast<ssize_t>(body.size())) {
        std::filesystem::remove(tmp, exists_ec);
        err = "could not store this phone's vfs name";
        return {};
    }
    std::error_code link_ec;
    std::filesystem::create_hard_link(tmp, path, link_ec);
    if (!link_ec) {
        std::filesystem::remove(tmp, exists_ec);
        return id;
    }
    std::ifstream in(path);
    std::string existing;
    if (in && std::getline(in, existing)) {
        while (!existing.empty() && (existing.back() == '\r' || existing.back() == ' '))
            existing.pop_back();
        std::filesystem::remove(tmp, exists_ec);
        if (authority_ok(existing))
            return existing;
    }
    in.close();
    std::filesystem::rename(tmp, path, link_ec);
    if (link_ec) {
        std::filesystem::remove(tmp, exists_ec);
        err = "could not store this phone's vfs name";
        return {};
    }
    return id;
}

std::vector<media_cli::VfsRoot> roots_for_profile(const std::string& profile)
{
    std::ifstream in(std::filesystem::path(profile) / "settings.json", std::ios::binary);
    if (!in)
        return {};
    const nlohmann::json root = nlohmann::json::parse(in, nullptr, false);
    if (!root.is_object() || !root.contains("bookmarks") || !root["bookmarks"].is_object())
        return {};
    const nlohmann::json& marks = root["bookmarks"];
    if (!marks.contains("items") || !marks["items"].is_array())
        return {};
    std::vector<media::settings::BookmarkItem> rows;
    for (const auto& el : marks["items"]) {
        if (!el.is_object() || !el.contains("kind") || !el["kind"].is_string())
            continue;
        if (!el.contains("path") || !el["path"].is_string())
            continue;
        media::settings::BookmarkItem item;
        item.kind = el["kind"].get<std::string>();
        item.path = el["path"].get<std::string>();
        if (item.kind.empty() || item.path.empty())
            continue;
        if (el.contains("node_kind") && el["node_kind"].is_string())
            item.node_kind = el["node_kind"].get<std::string>();
        if (el.contains("label") && el["label"].is_string())
            item.label = el["label"].get<std::string>();
        if (el.contains("share") && el["share"].is_boolean())
            item.share = el["share"].get<bool>();
        rows.push_back(std::move(item));
    }
    return pm::server::vfs_roots_from_bookmarks(rows);
}

nlohmann::json peer_json(const pm::lan::Peer& peer)
{
    const bool all_mounts = pm::lan::grant_resource_policy(peer.allow_peer, pm::lan::k_cap_vfs)
                            != pm::lan::ResourcePolicy::Restricted;
    nlohmann::json mounts = nlohmann::json::array();
    if (!all_mounts) {
        for (const auto& entry : pm::lan::grant_resources(peer.allow_peer, pm::lan::k_cap_vfs)) {
            if (entry.rfind("mount:", 0) == 0)
                mounts.push_back(entry.substr(6));
        }
    }
    return {
        {"id", peer.id},
        {"name", peer.name},
        {"trust", pm::lan::trust_name(peer.trust)},
        {"vfs", pm::lan::vfs_grant_name(peer.allow_peer.vfs)},
        {"audio", peer.allow_peer.audio.empty() ? "off" : peer.allow_peer.audio},
        {"video", peer.allow_peer.video.empty() ? "off" : peer.allow_peer.video},
        {"search", peer.allow_peer.search.empty() ? "off" : peer.allow_peer.search},
        {"mounts", std::move(mounts)},
        {"allMounts", all_mounts},
        {"revision", peer.allow_peer.revision},
        {"vfs_revision", peer.allow_peer.vfs_revision},
        {"networks", peer.allow_peer.networks},
        {"allow_peer", pm::lan::allow_peer_json(peer.allow_peer)},
        {"has_token", !peer.token_sha256.empty()},
    };
}

std::string dial_host(std::string_view url)
{
    const auto scheme = url.find("://");
    if (scheme == std::string_view::npos)
        return {};
    std::string_view rest = url.substr(scheme + 3);
    const auto slash = rest.find('/');
    if (slash != std::string_view::npos)
        rest = rest.substr(0, slash);
    if (!rest.empty() && rest.front() == '[') {
        const auto end = rest.find(']');
        if (end == std::string_view::npos || end < 2)
            return {};
        return std::string(rest.substr(1, end - 1));
    }
    const auto colon = rest.rfind(':');
    if (colon != std::string_view::npos)
        rest = rest.substr(0, colon);
    return std::string(rest);
}

bool same_octets(std::string_view a, std::string_view b, int groups)
{
    auto take = [](std::string_view host, int n, std::string& out) {
        out.clear();
        int seen = 0;
        std::size_t start = 0;
        for (std::size_t i = 0; i <= host.size() && seen < n; ++i) {
            if (i != host.size() && host[i] != '.')
                continue;
            if (i == start)
                return false;
            if (!out.empty())
                out.push_back('.');
            out.append(host.substr(start, i - start));
            ++seen;
            start = i + 1;
        }
        return seen == n;
    };
    std::string left;
    std::string right;
    return take(a, groups, left) && take(b, groups, right) && left == right;
}

/// On-link first, then a host that shares a /16, then the stored order.
/// A CGNAT or VPN address is another candidate. It is not preferred by prefix.
int dial_score(const std::string& url, const std::vector<LocalNetwork>& nets)
{
    const std::string host = dial_host(url);
    if (host.empty())
        return 3;
    for (const auto& net : nets) {
        if (same_octets(host, net.address, 3))
            return 0;
    }
    for (const auto& net : nets) {
        if (same_octets(host, net.address, 2))
            return 1;
    }
    return 2;
}

struct DialHealth {
    std::mutex mu;
    /// peer id → url → last successful dial, milliseconds.
    std::unordered_map<std::string, std::unordered_map<std::string, std::int64_t>> ok_ms;
};

DialHealth& dial_health()
{
    static DialHealth health;
    return health;
}

std::string dial_key(std::string url)
{
    while (!url.empty() && url.back() == '/')
        url.pop_back();
    return url;
}

std::vector<std::string> order_dial_urls(const std::string& id, const std::vector<std::string>& urls)
{
    const std::vector<LocalNetwork> nets = local_networks();
    std::unordered_map<std::string, std::int64_t> success;
    {
        std::lock_guard<std::mutex> lock(dial_health().mu);
        const auto found = dial_health().ok_ms.find(id);
        if (found != dial_health().ok_ms.end())
            success = found->second;
    }
    struct Item {
        std::string url;
        int score = 2;
        std::int64_t success = 0;
        std::size_t index = 0;
    };
    std::vector<Item> items;
    items.reserve(urls.size());
    for (std::size_t i = 0; i < urls.size(); ++i) {
        const auto hit = success.find(dial_key(urls[i]));
        items.push_back(Item{urls[i], dial_score(urls[i], nets),
                             hit == success.end() ? 0 : hit->second, i});
    }
    std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        if ((a.success != 0) != (b.success != 0))
            return a.success != 0;
        if (a.success != b.success)
            return a.success > b.success;
        if (a.score != b.score)
            return a.score < b.score;
        return a.index < b.index;
    });
    std::vector<std::string> ordered;
    ordered.reserve(items.size());
    for (const auto& item : items)
        ordered.push_back(item.url);
    return ordered;
}

} // namespace

void phone_vfs_stop()
{
    std::lock_guard<std::mutex> lock(g_mu);
    g_listener.stop();
}

PhoneVfsInfo sync_listener(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    PhoneVfsInfo info;
    if (!android_listener_features().vfs) {
        info.error = "vfs is off on this phone";
        return info;
    }
    if (!profile_ok(profile_dir))
        return info;
    if (g_listener.listening() && g_profile == profile_dir) {
        info.listening = true;
        info.port = g_listener.port();
        info.authority = g_authority;
        info.pin = g_listener.pin();
        return info;
    }
    g_listener.stop();

    std::string err;
    const std::string authority = load_or_create_authority(profile_dir, err);
    if (authority.empty()) {
        info.error = err.empty() ? "could not name this phone" : err;
        return info;
    }
    PeerListenerHost host;
    host.role = "phone";
    host.authority = authority;
    host.pair_file = pair_file(profile_dir);
    host.roots = [profile_dir] { return roots_for_profile(profile_dir); };
    host.log = note;
    host.seal_token = [](const std::string& token, std::string& stored, std::string& err) {
        if (token.size() > 256 || token.rfind("tn1_", 0) != 0) {
            err = "the peer token is not valid";
            return false;
        }
        return pm::android::secure_encrypt(token, stored, err);
    };
    host.networks = [] { return local_networks(); };
    if (!g_listener.start(std::move(host), err)) {
        info.authority = authority;
        info.error = err.empty() ? "could not start the shared-folder listener" : err;
        return info;
    }
    g_profile = profile_dir;
    g_authority = authority;
    info.listening = true;
    info.port = g_listener.port();
    info.authority = authority;
    info.pin = g_listener.pin();
    return info;
}

PhoneVfsInfo phone_vfs_sync(const std::string& profile_dir)
{
    return sync_listener(profile_dir);
}

PhoneVfsInfo phone_vfs_listen(const std::string& profile_dir)
{
    return sync_listener(profile_dir);
}

PhoneVfsInfo phone_vfs_status(std::string& uris_json)
{
    uris_json = "[]";
    std::lock_guard<std::mutex> lock(g_mu);
    PhoneVfsInfo info;
    info.listening = g_listener.listening();
    info.port = g_listener.port();
    info.authority = g_authority;
    info.pin = g_listener.pin();
    if (!info.listening)
        return info;
    nlohmann::json uris = nlohmann::json::array();
    for (const auto& root : roots_for_profile(g_profile))
        uris.push_back("vfs://" + g_authority + "/" + root.name);
    uris_json = uris.dump();
    return info;
}

std::string phone_lan_state(const std::string& profile_dir)
{
    if (!profile_ok(profile_dir))
        return "{\"peers\":[],\"networks\":[]}";
    std::string err;
    const std::string authority = load_or_create_authority(profile_dir, err);
    return peer_state_json(pm::lan::PairStore(pair_file(profile_dir)), authority, local_networks());
}

bool phone_lan_ensure_peer(const std::string& profile_dir, const std::string& key,
                           const std::string& name, const std::string& tls_fp, std::string& json,
                           std::string& err)
{
    if (!profile_ok(profile_dir) || key.empty()) {
        err = "no paired computer";
        return false;
    }
    // The installation id is 16 hex. A pin or a URL is not an id, and hashing
    // either of them makes a second row for the same computer.
    bool installation = key.size() == 16;
    for (unsigned char c : key) {
        if (!installation)
            break;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            installation = false;
    }
    if (!installation) {
        err = "the computer has no installation id";
        return false;
    }
    pm::lan::Peer peer;
    if (!pm::lan::PairStore(pair_file(profile_dir)).ensure_peer(key, name, tls_fp, peer, err))
        return false;
    json = peer_json(peer).dump();
    return true;
}

bool phone_lan_set_grant(const std::string& profile_dir, const std::string& id, const std::string& vfs,
                         const std::string& networks_json, std::string& json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::VfsGrant grant = pm::lan::VfsGrant::Off;
    if (!pm::lan::parse_vfs_grant(vfs, grant)) {
        err = "vfs is off, read, or write";
        return false;
    }
    std::vector<std::string> networks;
    const nlohmann::json parsed =
        nlohmann::json::parse(networks_json.empty() ? "[]" : networks_json, nullptr, false);
    if (!parsed.is_array()) {
        err = "networks must be a list";
        return false;
    }
    for (const auto& row : parsed) {
        if (row.is_string())
            networks.push_back(row.get<std::string>());
    }
    pm::lan::Peer peer;
    if (!pm::lan::PairStore(pair_file(profile_dir)).set_grant(id, grant, networks, peer, err))
        return false;
    note(false, "[phone-vfs] grant peer=" + peer.id + " vfs=" + pm::lan::vfs_grant_name(peer.allow_peer.vfs)
                    + " networks=" + std::to_string(peer.allow_peer.networks.size())
                    + " revision=" + std::to_string(peer.allow_peer.revision));
    json = peer_json(peer).dump();
    return true;
}

bool phone_lan_set_access(const std::string& profile_dir, const std::string& id, const std::string& vfs,
                          const std::string& networks_json, const std::string& audio,
                          const std::string& video, const std::string& search, std::string& json,
                          std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::VfsGrant grant = pm::lan::VfsGrant::Off;
    if (!pm::lan::parse_vfs_grant(vfs, grant)) {
        err = "vfs is off, read, or write";
        return false;
    }
    std::vector<std::string> networks;
    const nlohmann::json parsed =
        nlohmann::json::parse(networks_json.empty() ? "[]" : networks_json, nullptr, false);
    if (!parsed.is_array()) {
        err = "networks must be a list";
        return false;
    }
    for (const auto& row : parsed) {
        if (row.is_string())
            networks.push_back(row.get<std::string>());
    }
    pm::lan::Peer peer;
    if (!pm::lan::PairStore(pair_file(profile_dir))
             .set_access(id, grant, networks, audio, video, search, peer, err))
        return false;
    note(false, "[phone-vfs] access peer=" + peer.id + " audio=" + peer.allow_peer.audio
                    + " video=" + peer.allow_peer.video + " search=" + peer.allow_peer.search);
    json = peer_json(peer).dump();
    return true;
}

bool phone_lan_set_mounts(const std::string& profile_dir, const std::string& id,
                          const std::string& mounts_json, std::string& json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    const nlohmann::json parsed = nlohmann::json::parse(mounts_json.empty() ? "[]" : mounts_json, nullptr, false);
    if (!parsed.is_array()) {
        err = "folders must be a list";
        return false;
    }
    std::vector<std::string> mounts;
    for (const auto& row : parsed) {
        if (!row.is_string()) {
            err = "folder name is not valid";
            return false;
        }
        mounts.push_back(row.get<std::string>());
    }
    pm::lan::PairStore store(pair_file(profile_dir));
    pm::lan::Peer current;
    if (!store.find(id, current, err) || current.trust != pm::lan::Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    pm::lan::Peer peer;
    if (!store.set_grant(id, current.allow_peer.vfs, current.allow_peer.networks, peer, err,
                         current.allow_peer.revision, {}, &mounts))
        return false;
    note(false, "[phone-vfs] mounts peer=" + peer.id + " folders=" + std::to_string(mounts.size())
                    + " revision=" + std::to_string(peer.allow_peer.revision));
    json = peer_json(peer).dump();
    return true;
}

bool phone_lan_rename(const std::string& profile_dir, const std::string& id, const std::string& name,
                      std::string& json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::PairStore store(pair_file(profile_dir));
    pm::lan::Peer current;
    if (!store.find(id, current, err)) {
        err = "this device is not paired";
        return false;
    }
    pm::lan::Peer peer;
    if (!store.rename(id, name, peer, err, current.allow_peer.revision))
        return false;
    note(false, "[phone-vfs] rename peer=" + peer.id);
    json = peer_json(peer).dump();
    return true;
}

bool phone_lan_revoke(const std::string& profile_dir, const std::string& id, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    if (!pm::lan::PairStore(pair_file(profile_dir)).revoke(id, err))
        return false;
    note(false, "[phone-vfs] revoke peer=" + id);
    return true;
}

bool phone_lan_forget(const std::string& profile_dir, const std::string& id, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    if (!pm::lan::PairStore(pair_file(profile_dir)).forget(id, err))
        return false;
    note(false, "[phone-vfs] forget peer=" + id);
    return true;
}

bool phone_lan_peer_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                         std::string& err)
{
    json.clear();
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::Peer peer;
    if (!pm::lan::PairStore(pair_file(profile_dir)).find(id, peer, err))
        return false;
    if (peer.trust != pm::lan::Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    // `allow_peer` is what that device may do here. It does not gate how this
    // phone dials it: a computer remembered from its QR has nothing granted
    // here and is still the chat, folder, and audio dial.
    if (peer.urls.empty() || peer.dial_token.empty()) {
        err = "that device has not shared a folder address";
        return false;
    }
    std::string token;
    std::string dec_err;
    if (!pm::android::secure_decrypt(peer.dial_token, token, dec_err) || token.empty()) {
        err = "could not read the saved key";
        return false;
    }
    const std::vector<std::string> urls = order_dial_urls(id, peer.urls);
    if (urls.empty()) {
        err = "that device has not shared a folder address";
        return false;
    }
    if (urls.front() != peer.urls.front())
        note(false, "[phone-vfs] dial " + dial_host(urls.front()));
    json = nlohmann::json{
        {"url", urls.front()},
        {"urls", urls},
        {"pin", peer.tls_fp},
        {"token", token},
        {"name", peer.name},
    }.dump();
    return true;
}

void phone_lan_note_dial(const std::string& id, const std::string& url, bool ok)
{
    if (!ok || id.empty() || url.empty())
        return;
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    std::lock_guard<std::mutex> lock(dial_health().mu);
    dial_health().ok_ms[id][dial_key(url)] = now;
}

bool installation_id(std::string_view id)
{
    if (id.size() != 16)
        return false;
    for (unsigned char c : id) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

bool with_desktop_id(const std::string& id, std::string& json)
{
    nlohmann::json doc = nlohmann::json::parse(json, nullptr, false);
    if (!doc.is_object())
        return false;
    doc["id"] = id;
    json = doc.dump();
    return true;
}

bool legacy_desktop(const std::string& profile_dir, std::string& json, std::string& err)
{
    nlohmann::json doc;
    if (!pm::android::load_servers_doc(profile_dir, doc, err) || !doc.contains("servers")
        || !doc["servers"].is_array()) {
        err = "Desktop server is not configured";
        return false;
    }
    for (const auto& row : doc["servers"]) {
        const bool lan = row.value("id", std::string{}) == pm::android::k_android_lan_server_id
            || row.value("kind", std::string{}) == pm::android::k_android_lan_kind;
        if (!lan)
            continue;
        pm::android::ServerProfile server;
        std::string row_err;
        if (!pm::android::server_from_json(row, server, row_err))
            continue;
        const std::string base = pm::android::normalize_base_url(server.base_url);
        const std::string bearer = pm::android::server_authorization_bearer(server, {});
        if (base.empty() || bearer.empty())
            continue;
        json = nlohmann::json{
            {"id", "lan-computer"},
            {"url", base},
            {"pin", server.fingerprint},
            {"token", bearer},
            {"name", server.label},
        }.dump();
        return true;
    }
    err = "Desktop server is not configured";
    return false;
}

bool phone_lan_desktop_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                            std::string& err)
{
    json.clear();
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    if (!id.empty() && id != "lan-computer") {
        if (!phone_lan_peer_dial(profile_dir, id, json, err))
            return false;
        return with_desktop_id(id, json);
    }
    if (id == "lan-computer")
        return legacy_desktop(profile_dir, json, err);

    nlohmann::json servers;
    std::string servers_err;
    if (pm::android::load_servers_doc(profile_dir, servers, servers_err) && servers.contains("servers")
        && servers["servers"].is_array()) {
        for (const auto& row : servers["servers"]) {
            const bool lan = row.value("id", std::string{}) == pm::android::k_android_lan_server_id
                || row.value("kind", std::string{}) == pm::android::k_android_lan_kind;
            if (!lan)
                continue;
            const std::string pair_id = row.value("pair_id", std::string{});
            if (pair_id.empty())
                break;
            if (phone_lan_peer_dial(profile_dir, pair_id, json, err) && with_desktop_id(pair_id, json))
                return true;
            break;
        }
    }

    std::vector<pm::lan::Peer> peers;
    std::string load_err;
    if (pm::lan::PairStore(pair_file(profile_dir)).load(peers, load_err)) {
        for (const auto& peer : peers) {
            if (peer.trust != pm::lan::Trust::Paired || !installation_id(peer.id))
                continue;
            if (peer.urls.empty() || peer.dial_token.empty())
                continue;
            if (phone_lan_peer_dial(profile_dir, peer.id, json, err) && with_desktop_id(peer.id, json))
                return true;
        }
    }
    return legacy_desktop(profile_dir, json, err);
}

void phone_lan_install_desktop_lookup(const std::string& profile_dir)
{
    pm::vfs::phone::set_extra_peer_lookup([profile_dir](std::string_view authority)
                                              -> std::optional<pm::node::Peer> {
        std::string json;
        std::string err;
        if (!phone_lan_desktop_dial(profile_dir, std::string(authority), json, err))
            return std::nullopt;
        const nlohmann::json doc = nlohmann::json::parse(json, nullptr, false);
        if (!doc.is_object())
            return std::nullopt;
        pm::node::Peer peer;
        peer.id = std::string(authority);
        peer.token = doc.value("token", std::string{});
        peer.tls_fp = doc.value("pin", std::string{});
        peer.name = doc.value("name", std::string{});
        const std::string url = doc.value("url", std::string{});
        if (!url.empty())
            peer.urls.push_back(url);
        if (peer.token.empty() || peer.urls.empty())
            return std::nullopt;
        return peer;
    });
}

void phone_lan_clear_desktop_lookup()
{
    pm::vfs::phone::set_extra_peer_lookup({});
}

bool phone_lan_add_dial_urls(const std::string& profile_dir, const std::string& id,
                             const std::string& urls_json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    const nlohmann::json doc = nlohmann::json::parse(urls_json.empty() ? "[]" : urls_json, nullptr, false);
    if (!doc.is_array()) {
        err = "a peer address is not usable";
        return false;
    }
    std::vector<std::string> urls;
    for (const auto& item : doc) {
        if (!item.is_string()) {
            err = "a peer address is not usable";
            return false;
        }
        urls.push_back(item.get<std::string>());
    }
    bool changed = false;
    if (!pm::lan::PairStore(pair_file(profile_dir)).add_dial_urls(id, urls, changed, err))
        return false;
    if (changed)
        note(false, "[phone-vfs] dial routes peer=" + id + " n=" + std::to_string(urls.size()));
    return true;
}

bool phone_lan_repair(const std::string& profile_dir, const std::string& id, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::Peer peer;
    return pm::lan::PairStore(pair_file(profile_dir)).repair(id, peer, err);
}

bool phone_lan_announce(const std::string& profile_dir, const std::string& id, const std::string& name,
                        bool rotate, std::string& json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    std::string authority;
    int port = 0;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        authority = g_authority;
        port = g_listener.port();
    }
    if (authority.empty())
        authority = load_or_create_authority(profile_dir, err);
    if (authority.empty())
        return false;
    std::string pin;
    if (!phone_tls_ensure(pair_file(profile_dir), pin, err))
        return false;
    return peer_announce_json(pm::lan::PairStore(pair_file(profile_dir)), id, authority, name, port, pin,
                              local_networks(), rotate, json, err);
}

namespace {

/// Addresses a pairing code may name. Mobile data is not one of them: the
/// listener does not accept the ticket there. Loopback is not one either.
std::vector<LocalNetwork> ticket_networks()
{
    std::vector<LocalNetwork> out;
    for (const auto& net : local_networks()) {
        if (net.kind == "mobile" || net.kind == "local" || net.address.empty())
            continue;
        out.push_back(net);
    }
    return out;
}

bool ticket_host(const std::vector<LocalNetwork>& nets, const std::string& requested, std::string& host,
                 std::string& err)
{
    host.clear();
    if (!requested.empty()) {
        for (const auto& net : nets) {
            if (net.address == requested) {
                host = net.address;
                return true;
            }
        }
        err = "that network is not up";
        return false;
    }
    for (const auto& net : nets) {
        if (net.kind == "wifi") {
            host = net.address;
            return true;
        }
    }
    if (!nets.empty()) {
        host = nets.front().address;
        return true;
    }
    err = "this phone is not on a network";
    return false;
}

} // namespace

std::string phone_lan_open_ticket(const std::string& profile_dir, const std::string& name,
                                  const std::string& requested_host)
{
    const PhoneVfsInfo info = phone_vfs_listen(profile_dir);
    if (!info.listening) {
        return nlohmann::json{
            {"ok", false},
            {"error", info.error.empty() ? "this phone is not listening" : info.error},
        }.dump();
    }
    const std::vector<LocalNetwork> nets = ticket_networks();
    std::string host;
    std::string host_err;
    if (!ticket_host(nets, requested_host, host, host_err)) {
        return nlohmann::json{{"ok", false}, {"error", host_err}}.dump();
    }
    nlohmann::json choices = nlohmann::json::array();
    for (const auto& net : nets)
        choices.push_back({{"address", net.address}, {"kind", net.kind}});
    std::string uri;
    std::string err;
    if (!g_listener.open_pair_window(name, host, uri, err)) {
        return nlohmann::json{{"ok", false}, {"error", err.empty() ? "could not open a pairing window" : err}}
            .dump();
    }
    std::vector<std::uint8_t> modules;
    int qr_size = 0;
    std::string qr_err;
    if (!media_cli::lan::encode_qr(uri, modules, qr_size, qr_err)) {
        g_listener.close_pair_window();
        return nlohmann::json{{"ok", false}, {"error", qr_err.empty() ? "the pairing code does not fit" : qr_err}}
            .dump();
    }
    std::string bits;
    bits.reserve(modules.size());
    for (std::uint8_t module : modules)
        bits.push_back(module ? '1' : '0');
    return nlohmann::json{
        {"ok", true},
        {"port", info.port},
        {"fingerprint", info.pin},
        {"role", "phone"},
        {"host", host},
        {"networks", choices},
        {"link", uri},
        {"qr_size", qr_size},
        {"qr", bits},
    }.dump();
}

void phone_lan_close_ticket()
{
    g_listener.close_pair_window();
}

bool phone_lan_remember_peer(const std::string& profile_dir, const std::string& id,
                             const std::string& name, const std::string& tls_fp,
                             const std::string& url, const std::string& token, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    if (token.rfind("tn1_", 0) != 0) {
        err = "the peer token is not valid";
        return false;
    }
    std::string stored;
    if (!pm::android::secure_encrypt(token, stored, err))
        return false;
    pm::lan::Peer peer;
    return pm::lan::PairStore(pair_file(profile_dir))
        .set_dial(id, name, std::vector<std::string>{url}, tls_fp, stored, peer, err);
}

std::string phone_lan_pair_offer(const std::string& profile_dir)
{
    nlohmann::json doc{{"device_id", ""}, {"listen", ""}, {"tls_fp", ""}, {"return_token", ""}};
    if (!profile_ok(profile_dir))
        return doc.dump();
    std::string err;
    doc["device_id"] = load_or_create_authority(profile_dir, err);
    int port = 0;
    std::string pin;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (g_listener.listening()) {
            port = g_listener.port();
            pin = g_listener.pin();
        }
    }
    if (port <= 0 || pin.size() != 64)
        return doc.dump();
    std::string host;
    std::string host_err;
    if (!ticket_host(ticket_networks(), "", host, host_err) || host.empty() || host == "127.0.0.1")
        return doc.dump();
    const std::string listen = "https://" + host + ":" + std::to_string(port);
    if (!pm::lan::pair_listen_url(listen))
        return doc.dump();
    std::string token;
    if (!pm::lan::PairStore(pair_file(profile_dir)).make_token(token, err))
        return doc.dump();
    doc["listen"] = listen;
    doc["tls_fp"] = pin;
    doc["return_token"] = token;
    return doc.dump();
}

bool phone_lan_remember_mutual(const std::string& profile_dir, const std::string& id,
                               const std::string& name, const std::string& tls_fp,
                               const std::string& url, const std::string& token,
                               const std::string& inbound, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    if (token.rfind("tn1_", 0) != 0 || !pm::lan::pair_return_token(inbound)) {
        err = "the peer token is not valid";
        return false;
    }
    std::string stored;
    if (!pm::android::secure_encrypt(token, stored, err))
        return false;
    pm::lan::Peer peer;
    return pm::lan::PairStore(pair_file(profile_dir))
        .set_dial(id, name, std::vector<std::string>{url}, tls_fp, stored, inbound, peer, err);
}

} // namespace pm::node
