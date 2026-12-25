// Android host for the paired-peer listener. The listener, the pair file,
// and the grant check are shared. This file supplies what only the phone
// knows: the profile, the device name, and the interfaces that are up.

#include "pm/node/phone_vfs.hpp"
#include <pm/node/phone_vfs_client.hpp>
#include "android/constants_android.hpp"
#include "android/pm_android_secure_store.hpp"
#include "android/pm_android_servers.hpp"
#include "pm/node/phone_host.hpp"
#include "pm/node/phone_share_presets.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/profile_paths.hpp"

#include "core/settings_portable.hpp"
#include "core/settings_store.hpp"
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
#include <cstdlib>
#include <arpa/inet.h>
#include <functional>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <linux/fs.h>
#include <ifaddrs.h>
#include <map>
#include <chrono>
#include <ctime>
#include <condition_variable>
#include <mutex>
#include <set>
#include <unordered_map>
#include <net/if.h>
#include <string_view>
#include <netinet/in.h>
#include <string>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace pm::node {
namespace {

std::mutex g_mu;
std::mutex folder_mu;
std::uint64_t g_generation = 0;
std::uint64_t g_ticket_seq = 0;
std::uint64_t g_ticket = 0;
std::uint64_t g_guest_ticket = 0;
PeerListener g_listener;
std::string g_profile;
std::string g_authority;

std::string live_profile()
{
    std::lock_guard<std::mutex> lock(g_mu);
    return g_profile;
}

void clear_tickets_locked()
{
    g_ticket = 0;
    g_guest_ticket = 0;
}

std::int64_t json_until(const nlohmann::json& conditions)
{
    if (!conditions.is_object() || !conditions.contains("until"))
        return 0;
    const auto& until = conditions["until"];
    if (until.is_number_integer() || until.is_number_unsigned())
        return until.get<std::int64_t>();
    return 0;
}

std::string json_string(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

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
    return ProfilePaths::for_profile(profile_dir).devices_file;
}

std::string network_kind(const std::string& name, const std::string& address)
{
    if (name == "lo" || media::strutil::starts_with_ascii_ci(address, "127."))
        return "local";
    // 100.64.0.0/10 is also carrier CGNAT. The interface name is what makes a tunnel.
    if (media::strutil::starts_with_ascii_ci(name, "tun") || media::strutil::starts_with_ascii_ci(name, "tailscale")
        || media::strutil::starts_with_ascii_ci(name, "wg") || media::strutil::starts_with_ascii_ci(name, "ppp"))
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
    if (bits < 32 && (mask_host_order & (0xffffffffu >> bits)) != 0)
        return -1;
    return bits;
}

std::vector<LocalNetwork> read_interface_networks()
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
        const int bits = prefix_length(ntohl(mask->sin_addr.s_addr));
        if (bits < 0)
            continue;
        LocalNetwork net;
        net.address = address;
        net.name = it->ifa_name ? it->ifa_name : "";
        net.cidr = pm::lan::cidr_of(address, bits);
        net.kind = network_kind(net.name, address);
        if (net.cidr.empty())
            continue;
        bool seen = false;
        for (const auto& row : out)
            seen = seen || row.address == net.address;
        if (!seen)
            out.push_back(std::move(net));
    }
    freeifaddrs(list);
    return out;
}

struct NetCache {
    std::mutex mu;
    std::condition_variable cv;
    bool scanning = false;
    std::int64_t at_ms = 0;
    std::vector<LocalNetwork> rows;
};

/// Every IPv4 address that is up. Link-local 169.254 is not a network a
/// peer can be granted. The same scan is reused for two seconds.
std::vector<LocalNetwork> local_networks()
{
    static NetCache cache;
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    std::unique_lock<std::mutex> lock(cache.mu);
    if (cache.at_ms > 0 && now >= cache.at_ms && now - cache.at_ms < 2000)
        return cache.rows;
    if (cache.scanning) {
        cache.cv.wait(lock, [&] { return !cache.scanning; });
        return cache.rows;
    }
    cache.scanning = true;
    lock.unlock();
    auto rows = read_interface_networks();
    const auto finished = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now().time_since_epoch())
                              .count();
    lock.lock();
    cache.rows = std::move(rows);
    cache.at_ms = finished;
    cache.scanning = false;
    cache.cv.notify_all();
    return cache.rows;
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
    const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    std::size_t got = 0;
    while (got < n) {
        const ssize_t nread = read(fd, out + got, n - got);
        if (nread < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (nread == 0) {
            close(fd);
            return false;
        }
        got += static_cast<std::size_t>(nread);
    }
    close(fd);
    return true;
}

bool write_all(int fd, const char* data, std::size_t n)
{
    std::size_t got = 0;
    while (got < n) {
        const ssize_t wrote = write(fd, data + got, n - got);
        if (wrote < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (wrote == 0)
            return false;
        got += static_cast<std::size_t>(wrote);
    }
    return true;
}

bool fsync_retry(int fd)
{
    while (fsync(fd) < 0) {
        if (errno == EINTR)
            continue;
        return false;
    }
    return true;
}

/// Linux releases the descriptor before close reports EINTR. A second close
/// can close a different file.
bool close_once(int fd)
{
    if (close(fd) == 0 || errno == EINTR)
        return true;
    return false;
}

struct FileLock {
    int fd = -1;
    explicit FileLock(const std::filesystem::path& path)
    {
        fd = open(path.string().c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (fd < 0)
            return;
        while (flock(fd, LOCK_EX) < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            fd = -1;
            return;
        }
    }
    ~FileLock()
    {
        if (fd < 0)
            return;
        while (flock(fd, LOCK_UN) < 0 && errno == EINTR)
            ;
        close(fd);
    }
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    explicit operator bool() const { return fd >= 0; }
};

bool read_authority_file(const std::filesystem::path& path, std::string& id, bool& missing, std::string& err)
{
    missing = false;
    id.clear();
    std::error_code ec;
    const auto kind = std::filesystem::status(path, ec).type();
    if (ec) {
        if (ec == std::errc::no_such_file_or_directory) {
            missing = true;
            return true;
        }
        err = "this phone's name could not be read";
        return false;
    }
    if (kind == std::filesystem::file_type::not_found) {
        missing = true;
        return true;
    }
    if (kind != std::filesystem::file_type::regular) {
        err = "this phone's name is not valid";
        return false;
    }
    const int fd = open(path.string().c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        err = "this phone's name could not be read";
        return false;
    }
    std::string body;
    char buf[128];
    while (body.size() < 128) {
        const ssize_t nread = read(fd, buf, sizeof buf);
        if (nread < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            err = "this phone's name could not be read";
            return false;
        }
        if (nread == 0)
            break;
        body.append(buf, static_cast<std::size_t>(nread));
    }
    close(fd);
    const auto line = body.find('\n');
    id = line == std::string::npos ? body : body.substr(0, line);
    while (!id.empty() && (id.back() == '\r' || id.back() == ' '))
        id.pop_back();
    if (!authority_ok(id)) {
        err = "this phone's name is not valid";
        return false;
    }
    return true;
}

int publish_authority(const std::filesystem::path& staged, const std::filesystem::path& target)
{
    // Modern Android denies hard links in app-private storage. The syscall
    // predates Bionic's API 30 wrapper; the app still supports API 24.
    if (syscall(SYS_renameat2, AT_FDCWD, staged.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE) == 0)
        return 0;
    if (errno != ENOSYS && errno != EOPNOTSUPP && errno != EINVAL)
        return errno;
    // Older systems retain create-only publication; a plain rename could
    // overwrite an identity. The caller removes the staged name under lock.
    return link(staged.c_str(), target.c_str()) == 0 ? 0 : errno;
}

std::string read_existing_authority(const std::string& profile, std::string& err)
{
    std::lock_guard<std::mutex> lock(authority_mu());
    const std::filesystem::path path = ProfilePaths::for_profile(profile).node_id_file;
    std::string existing;
    bool missing = false;
    err.clear();
    if (!read_authority_file(path, existing, missing, err) || missing)
        return {};
    return existing;
}

std::string load_or_create_authority(const std::string& profile, std::string& err)
{
    std::lock_guard<std::mutex> lock(authority_mu());
    const auto paths = ProfilePaths::for_profile(profile);
    const std::filesystem::path& path = paths.node_id_file;
    FileLock held(path.parent_path() / "phone-node-id.lock");
    if (!held) {
        err = "could not store this phone's vfs name";
        return {};
    }
    std::string existing;
    bool missing = false;
    if (!read_authority_file(path, existing, missing, err))
        return {};
    if (!missing)
        return existing;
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
    const std::filesystem::path tmp = path.parent_path() / "phone-node-id.tmp";
    const int fd = open(tmp.string().c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        err = "could not store this phone's vfs name";
        return {};
    }
    const std::string body = id + "\n";
    const bool wrote = write_all(fd, body.data(), body.size()) && fsync_retry(fd);
    const bool closed = close_once(fd);
    std::error_code ec;
    if (!wrote || !closed) {
        std::filesystem::remove(tmp, ec);
        err = "could not store this phone's vfs name";
        return {};
    }
    const int publish_error = publish_authority(tmp, path);
    std::filesystem::remove(tmp, ec);
    if (publish_error != 0) {
        if (publish_error == EEXIST && read_authority_file(path, existing, missing, err) && !missing)
            return existing;
        err = "could not store this phone's vfs name";
        return {};
    }
    const int dirfd = open(path.parent_path().string().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd >= 0) {
        fsync_retry(dirfd);
        close_once(dirfd);
    }
    return id;
}

bool read_profile_settings(const std::string& profile, nlohmann::json& root, std::string& err)
{
    return media::portable_settings::read_settings_at(profile, root, err);
}

void items_from_settings(const nlohmann::json& root, std::vector<media::settings::BookmarkItem>& rows)
{
    rows.clear();
    if (!root.contains("bookmarks") || !root["bookmarks"].is_object())
        return;
    const auto& marks = root["bookmarks"];
    if (!marks.contains("items") || !marks["items"].is_array())
        return;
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
        if (el.contains("mount") && el["mount"].is_string())
            item.mount = el["mount"].get<std::string>();
        if (el.contains("searchable") && el["searchable"].is_boolean())
            item.searchable = el["searchable"].get<bool>();
        if (el.contains("share") && el["share"].is_boolean())
            item.share = el["share"].get<bool>();
        rows.push_back(std::move(item));
    }
}

bool folder_contains(const std::filesystem::path& parent, const std::filesystem::path& child)
{
    const auto rel = child.lexically_normal().lexically_relative(parent.lexically_normal());
    if (rel.empty())
        return false;
    if (rel == ".")
        return true;
    for (const auto& part : rel) {
        if (part == "..")
            return false;
    }
    return true;
}

enum class ShareFault { None, Reject, Profile };

bool shareable_dir(const std::string& profile, const std::string& path, std::string& err,
                   ShareFault* fault = nullptr)
{
    if (fault)
        *fault = ShareFault::Reject;
    if (path.empty() || path[0] != '/' || path.find('\0') != std::string::npos || path.find('\\') != std::string::npos
        || path.find("://") != std::string::npos || path.find("//") != std::string::npos
        || path.find("/../") != std::string::npos
        || (path.size() >= 3 && path.compare(path.size() - 3, 3, "/..") == 0)) {
        err = "choose a folder on this phone";
        return false;
    }
    std::error_code ec;
    const auto folder = std::filesystem::weakly_canonical(std::filesystem::path(path), ec);
    const bool directory = !ec && std::filesystem::is_directory(folder, ec);
    if (ec || !directory) {
        err = "choose a folder on this phone";
        return false;
    }
    const auto root = std::filesystem::weakly_canonical(std::filesystem::path(profile), ec);
    if (ec) {
        err = "no profile";
        return false;
    }
    std::filesystem::path guarded = root;
    if (root.has_parent_path()) {
        const auto parent = root.parent_path();
        if (parent.filename() == "files" && parent.has_parent_path())
            guarded = parent.parent_path();
        else
            guarded = parent;
    }
    // The Tanit profile itself, and folders inside it, may be published.
    // A parent of the profile, and the rest of the app data directory, may not.
    if (folder_contains(root, folder)) {
        if (fault)
            *fault = ShareFault::None;
        return true;
    }
    if (folder_contains(folder, root) || folder_contains(guarded, folder)
        || folder_contains(folder, guarded)) {
        if (fault)
            *fault = ShareFault::Profile;
        err = "the application profile cannot be shared";
        return false;
    }
    if (fault)
        *fault = ShareFault::None;
    return true;
}

std::vector<media_cli::VfsRoot> roots_from_doc(const std::string& profile, const nlohmann::json& doc)
{
    std::vector<media::settings::BookmarkItem> rows;
    items_from_settings(doc, rows);
    std::vector<media::settings::BookmarkItem> kept;
    kept.reserve(rows.size());
    for (auto& row : rows) {
        if (!row.share) {
            kept.push_back(std::move(row));
            continue;
        }
        std::string why;
        ShareFault fault = ShareFault::None;
        if (!shareable_dir(profile, row.path, why, &fault) && fault == ShareFault::Profile)
            continue;
        kept.push_back(std::move(row));
    }
    return pm::server::vfs_roots_from_bookmarks(kept);
}

bool mount_token_ok(const std::string& name)
{
    if (name.empty() || name.size() > 64)
        return false;
    const unsigned char first = static_cast<unsigned char>(name.front());
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        return false;
    for (unsigned char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            continue;
        return false;
    }
    return true;
}

std::string fresh_mount_id(const std::string& path, const std::set<std::string>& used);

void taken_mount_ids(const nlohmann::json& doc, std::set<std::string>& used)
{
    if (doc.contains("retired_mounts") && doc["retired_mounts"].is_array()) {
        for (const auto& el : doc["retired_mounts"]) {
            if (el.is_string())
                used.insert(el.get<std::string>());
        }
    }
    if (!doc.contains("bookmarks") || !doc["bookmarks"].is_object())
        return;
    const auto& marks = doc["bookmarks"];
    if (!marks.contains("items") || !marks["items"].is_array())
        return;
    for (const auto& el : marks["items"]) {
        if (el.is_object() && el.contains("mount") && el["mount"].is_string())
            used.insert(el["mount"].get<std::string>());
    }
}

void retire_mount(nlohmann::json& doc, const std::string& name)
{
    if (!mount_token_ok(name))
        return;
    if (!doc.contains("retired_mounts") || !doc["retired_mounts"].is_array())
        doc["retired_mounts"] = nlohmann::json::array();
    auto& retired = doc["retired_mounts"];
    for (const auto& el : retired) {
        if (el.is_string() && el.get<std::string>() == name)
            return;
    }
    retired.push_back(name);
}

bool mount_is_retired(const nlohmann::json& doc, const std::string& name)
{
    if (!doc.contains("retired_mounts") || !doc["retired_mounts"].is_array())
        return false;
    for (const auto& el : doc["retired_mounts"]) {
        if (el.is_string() && el.get<std::string>() == name)
            return true;
    }
    return false;
}

void unretire_mount(nlohmann::json& doc, const std::string& name)
{
    if (!doc.contains("retired_mounts") || !doc["retired_mounts"].is_array())
        return;
    auto& retired = doc["retired_mounts"];
    for (auto it = retired.begin(); it != retired.end();) {
        if (it->is_string() && it->get<std::string>() == name)
            it = retired.erase(it);
        else
            ++it;
    }
}

bool generated_mount_id(const std::string& name)
{
    if (name.size() != 33 || name.front() != 'f')
        return false;
    for (std::size_t i = 1; i < name.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

std::string path_leaf(const std::string& path)
{
    const auto slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string named_mount_id(const nlohmann::json& doc, const std::string& label, const std::string& path,
                           const std::set<std::string>& used, bool allow_retired)
{
    const std::string base = pm::server::vfs_mount_token(label.empty() ? path_leaf(path) : label);
    auto taken = [&](const std::string& name) {
        const bool retired = mount_is_retired(doc, name);
        // taken_mount_ids also lists retired names. Those stay free when a
        // generated hash is being renamed back to the folder label.
        if (used.count(name) && !(allow_retired && retired))
            return true;
        return !allow_retired && retired;
    };
    if (!taken(base))
        return base;
    for (int n = 2; n < 1000; ++n) {
        const std::string next = base + "-" + std::to_string(n);
        if (!taken(next) && mount_token_ok(next))
            return next;
    }
    return fresh_mount_id(path, used);
}

/// Writes a stable mount id onto shared rows that do not have one, replaces a
/// generated hash with the folder label, and turns off a folder that may not
/// be shared. @p renamed maps a replaced hash to the new name.
bool freeze_folder_rows(const std::string& profile, nlohmann::json& doc,
                        std::map<std::string, std::string>* renamed = nullptr)
{
    if (!doc.contains("bookmarks") || !doc["bookmarks"].is_object())
        return false;
    auto& marks = doc["bookmarks"];
    if (!marks.contains("items") || !marks["items"].is_array())
        return false;
    std::set<std::string> taken;
    taken_mount_ids(doc, taken);
    std::set<std::string> seen;
    bool changed = false;
    for (auto& el : marks["items"]) {
        if (!el.is_object() || !el.contains("path") || !el["path"].is_string())
            continue;
        if (!el.contains("share") || !el["share"].is_boolean() || !el["share"].get<bool>())
            continue;
        const std::string path = el["path"].get<std::string>();
        const std::string label = el.contains("label") && el["label"].is_string() ? el["label"].get<std::string>()
                                                                                 : std::string{};
        const bool named = el.contains("mount") && el["mount"].is_string()
            && mount_token_ok(el["mount"].get<std::string>());
        const std::string current = named ? el["mount"].get<std::string>() : std::string{};
        // A readable id stays. A generated hash is renamed to the folder label.
        const bool keep = named && !generated_mount_id(current) && !mount_is_retired(doc, current)
            && seen.insert(current).second;
        if (!keep) {
            // A duplicate still belongs to the first row. Keep that name reserved.
            if (named && seen.find(current) == seen.end())
                taken.erase(current);
            const std::string picked = named_mount_id(doc, label, path, taken, generated_mount_id(current));
            if (generated_mount_id(current) && picked != current) {
                retire_mount(doc, current);
                unretire_mount(doc, picked);
                if (!doc.contains("mount_renames") || !doc["mount_renames"].is_object())
                    doc["mount_renames"] = nlohmann::json::object();
                doc["mount_renames"][current] = picked;
                if (renamed)
                    (*renamed)[current] = picked;
            }
            el["mount"] = picked;
            taken.insert(picked);
            seen.insert(picked);
            changed = true;
        }
        std::string why;
        ShareFault fault = ShareFault::None;
        if (!shareable_dir(profile, path, why, &fault) && fault == ShareFault::Profile) {
            if (el.contains("mount") && el["mount"].is_string())
                retire_mount(doc, el["mount"].get<std::string>());
            el.erase("mount");
            el["share"] = false;
            changed = true;
        }
    }
    return changed;
}

std::map<std::string, std::string> mount_renames_from(const nlohmann::json& doc)
{
    std::map<std::string, std::string> out;
    if (!doc.contains("mount_renames") || !doc["mount_renames"].is_object())
        return out;
    for (auto it = doc["mount_renames"].begin(); it != doc["mount_renames"].end(); ++it) {
        if (!it.value().is_string())
            continue;
        const std::string to = it.value().get<std::string>();
        if (mount_token_ok(it.key()) && mount_token_ok(to))
            out[it.key()] = to;
    }
    return out;
}

/// Restricted grants still name the previous hash. Unrestricted grants keep
/// seeing every published folder and are left alone.
bool rewrite_restricted_grants(const std::string& profile, const std::map<std::string, std::string>& renamed)
{
    if (renamed.empty())
        return true;
    std::string err;
    pm::lan::PairStore store(pair_file(profile));
    std::vector<pm::lan::Peer> peers;
    if (!store.load(peers, err)) {
        note(true, std::string("[phone-vfs] ") + err);
        return false;
    }
    for (const auto& peer : peers) {
        if (peer.trust != pm::lan::Trust::Paired)
            continue;
        if (pm::lan::grant_resource_policy(peer.allow_peer, pm::lan::k_cap_vfs) != pm::lan::ResourcePolicy::Restricted)
            continue;
        std::vector<std::string> reads;
        std::vector<std::string> writes;
        const auto found = peer.allow_peer.capability_extra.find(std::string(pm::lan::k_cap_vfs));
        if (found != peer.allow_peer.capability_extra.end() && found->second.is_object()
            && found->second.contains("rules") && found->second["rules"].is_array()) {
            std::map<std::string, std::string> mode;
            for (const auto& rule : found->second["rules"]) {
                if (!rule.is_object() || !rule.contains("resources") || !rule["resources"].is_array())
                    continue;
                const std::string level = json_string(rule, "level");
                if (level != "read" && level != "write")
                    continue;
                for (const auto& item : rule["resources"]) {
                    if (!item.is_string())
                        continue;
                    std::string name = item.get<std::string>();
                    if (name.rfind("mount:", 0) == 0)
                        name.erase(0, 6);
                    if (name.empty())
                        continue;
                    if (level == "write" || !mode.count(name))
                        mode[name] = level;
                }
            }
            for (const auto& [name, level] : mode) {
                if (level == "write")
                    writes.push_back(name);
                else
                    reads.push_back(name);
            }
        }
        bool changed = false;
        auto apply = [&](std::vector<std::string>& names) {
            for (auto& name : names) {
                const auto it = renamed.find(name);
                if (it == renamed.end() || it->second == name)
                    continue;
                name = it->second;
                changed = true;
            }
        };
        apply(reads);
        apply(writes);
        if (!changed)
            continue;
        pm::lan::Peer saved;
        if (!store.set_vfs_folders(peer.id, reads, writes, saved, err, peer.allow_peer.revision)) {
            note(true, std::string("[phone-vfs] ") + err);
            return false;
        }
        note(false, "[phone-vfs] renamed mounts peer=" + peer.id
                        + " folders=" + std::to_string(reads.size() + writes.size()));
    }
    return true;
}

std::vector<media_cli::VfsRoot> live_roots(const std::string& profile, std::vector<media_cli::VfsRoot> roots)
{
    std::vector<media_cli::VfsRoot> out;
    out.reserve(roots.size());
    for (auto& root : roots) {
        std::string why;
        if (!shareable_dir(profile, root.path, why))
            continue;
        out.push_back(std::move(root));
    }
    return out;
}

struct RootSnap {
    std::mutex mu;
    std::string profile;
    std::filesystem::file_time_type stamp{};
    bool have_stamp = false;
    bool good = false;
    std::vector<media_cli::VfsRoot> roots;
};

RootSnap& root_snap()
{
    static RootSnap snap;
    return snap;
}

void invalidate_roots()
{
    std::lock_guard<std::mutex> lock(root_snap().mu);
    root_snap().good = false;
    root_snap().have_stamp = false;
}

std::vector<media_cli::VfsRoot> cached_roots(const std::string& profile)
{
    const auto file = std::filesystem::path(profile) / "settings.json";
    std::lock_guard<std::mutex> edit(folder_mu);
    std::error_code ec;
    const bool exists = std::filesystem::exists(file, ec) && !ec;
    std::filesystem::file_time_type stamp{};
    if (exists)
        stamp = std::filesystem::last_write_time(file, ec);
    const bool stamped = exists && !ec;
    {
        std::lock_guard<std::mutex> lock(root_snap().mu);
        auto& snap = root_snap();
        if (snap.good && snap.profile == profile && snap.have_stamp == stamped && (!stamped || snap.stamp == stamp))
            return snap.roots;
    }
    std::string err;
    nlohmann::json doc;
    nlohmann::json persisted;
    bool frozen = false;
    if (!media::settings::edit_settings_at(
            profile,
            [&](nlohmann::json& live, std::string&) {
                persisted = live;
                doc = live;
                if (!freeze_folder_rows(profile, doc))
                    return false;
                live = doc;
                frozen = true;
                return true;
            },
            err)) {
        if (!frozen) {
            std::lock_guard<std::mutex> lock(root_snap().mu);
            auto& snap = root_snap();
            snap.good = false;
            snap.roots.clear();
            note(true, std::string("[phone-vfs] ") + err);
            return {};
        }
        doc = persisted;
        note(true, std::string("[phone-vfs] ") + err);
    }
    const bool grants_ok = rewrite_restricted_grants(profile, mount_renames_from(doc));
    ec.clear();
    const bool exists_now = std::filesystem::exists(file, ec) && !ec;
    std::filesystem::file_time_type stamp_now{};
    if (exists_now)
        stamp_now = std::filesystem::last_write_time(file, ec);
    const bool stamped_now = exists_now && !ec;
    auto roots = roots_from_doc(profile, doc);
    std::lock_guard<std::mutex> lock(root_snap().mu);
    auto& snap = root_snap();
    snap.profile = profile;
    snap.roots = roots;
    snap.have_stamp = stamped_now;
    snap.stamp = stamp_now;
    snap.good = grants_ok;
    return snap.roots;
}

std::int64_t peer_chat_until(const pm::lan::Grant& grant)
{
    const auto found = grant.capability_extra.find(std::string(pm::lan::k_cap_chat_turn));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].empty() || !found->second["rules"][0].is_object())
        return 0;
    const auto& rule = found->second["rules"][0];
    if (!rule.contains("conditions") || !rule["conditions"].is_object())
        return 0;
    return json_until(rule["conditions"]);
}

nlohmann::json peer_json(const pm::lan::Peer& peer, const std::string& profile_dir)
{
    const bool all_mounts = pm::lan::grant_resource_policy(peer.allow_peer, pm::lan::k_cap_vfs)
                            != pm::lan::ResourcePolicy::Restricted;
    nlohmann::json mounts = nlohmann::json::array();
    nlohmann::json folders = nlohmann::json::array();
    if (!all_mounts) {
        const auto found = peer.allow_peer.capability_extra.find(std::string(pm::lan::k_cap_vfs));
        if (found != peer.allow_peer.capability_extra.end() && found->second.is_object()
            && found->second.contains("rules") && found->second["rules"].is_array()) {
            for (const auto& rule : found->second["rules"]) {
                if (!rule.is_object() || !rule.contains("resources") || !rule["resources"].is_array())
                    continue;
                const std::string level = json_string(rule, "level");
                if (level != "read" && level != "write")
                    continue;
                for (const auto& item : rule["resources"]) {
                    if (!item.is_string())
                        continue;
                    std::string name = item.get<std::string>();
                    if (name.rfind("mount:", 0) == 0)
                        name.erase(0, 6);
                    if (name.empty())
                        continue;
                    mounts.push_back(name);
                    folders.push_back({{"mount", name}, {"access", level}});
                }
            }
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
        {"chat", [&] {
             const std::string chat = peer.allow_peer.chat.empty() ? "off" : peer.allow_peer.chat;
             const auto until = peer_chat_until(peer.allow_peer);
             const auto now = static_cast<std::int64_t>(std::time(nullptr));
             if ((chat == "on" || chat == "use") && until > 0 && now >= until)
                 return std::string("off");
             return chat;
         }()},
        {"chat_until", peer_chat_until(peer.allow_peer)},
        {"tools", peer.allow_peer.tools.empty() ? "off" : peer.allow_peer.tools},
        {"share_preset",
         share_preset_for_peer(profile_dir, peer.id, pm::lan::peer_is_guest(peer),
                               (peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use")
                                   && !(peer_chat_until(peer.allow_peer) > 0
                                        && std::time(nullptr) >= peer_chat_until(peer.allow_peer)),
                               peer.allow_peer.tools == "on" || peer.allow_peer.tools == "use")
             .id},
        {"mounts", std::move(mounts)},
        {"folders", std::move(folders)},
        {"allMounts", all_mounts},
        {"revision", peer.allow_peer.revision},
        {"vfs_revision", peer.allow_peer.vfs_revision},
        {"networks", peer.allow_peer.networks},
        {"allow_peer", pm::lan::allow_peer_json(peer.allow_peer)},
        {"has_token", !peer.token_sha256.empty()},
        {"guest", pm::lan::peer_is_guest(peer)},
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

/// On-link addresses, using the interface CIDR, come before the stored order.
int dial_score(const std::string& url, const std::vector<LocalNetwork>& nets)
{
    const std::string host = dial_host(url);
    if (host.empty())
        return 3;
    for (const auto& net : nets) {
        if (pm::lan::cidr_contains(net.cidr, host))
            return 0;
    }
    return 2;
}

struct DialMark {
    std::int64_t ok_ms = 0;
    std::int64_t fail_ms = 0;
    std::int64_t retry_after_ms = 0;
    std::uint32_t consecutive_failures = 0;
    bool pin_rejected = false;
};

enum class DialFail { Timeout, Unreachable, Pin };

DialFail dial_failure(const std::string& kind)
{
    std::string lower = kind;
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    if (lower.find("fingerprint does not match") != std::string::npos
        || lower.find("certificate pinning failure") != std::string::npos)
        return DialFail::Pin;
    if (lower.find("unreachable") != std::string::npos || lower.find("no route") != std::string::npos
        || lower.find("enetunreach") != std::string::npos || lower.find("ehostunreach") != std::string::npos)
        return DialFail::Unreachable;
    return DialFail::Timeout;
}

struct DialHealth {
    std::mutex mu;
    /// peer id → url → last success and last failure.
    std::unordered_map<std::string, std::unordered_map<std::string, DialMark>> marks;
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
    std::unordered_map<std::string, DialMark> marks;
    {
        std::lock_guard<std::mutex> lock(dial_health().mu);
        const auto found = dial_health().marks.find(id);
        if (found != dial_health().marks.end())
            marks = found->second;
    }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    struct Item {
        std::string url;
        int score = 2;
        std::int64_t success = 0;
        bool cooled = false;
        std::size_t index = 0;
    };
    std::vector<Item> items;
    items.reserve(urls.size());
    for (std::size_t i = 0; i < urls.size(); ++i) {
        const auto hit = marks.find(dial_key(urls[i]));
        std::int64_t ok = 0;
        bool cooled = false;
        bool rejected = false;
        if (hit != marks.end()) {
            rejected = hit->second.pin_rejected;
            if (!rejected && hit->second.ok_ms > 0 && hit->second.ok_ms >= hit->second.fail_ms
                && now - hit->second.ok_ms < 5 * 60 * 1000)
                ok = hit->second.ok_ms;
            cooled = !rejected && hit->second.retry_after_ms > now;
        }
        if (rejected || cooled)
            continue;
        items.push_back(Item{urls[i], dial_score(urls[i], nets), ok, cooled, i});
    }
    std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        if (a.cooled != b.cooled)
            return !a.cooled;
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

bool refuse_guest_files(const pm::lan::Peer& peer, std::string& err)
{
    if (!pm::lan::peer_is_guest(peer))
        return false;
    err = "a guest can only use chat";
    return true;
}

bool parse_networks_json(const std::string& networks_json, std::vector<std::string>& networks,
                         std::string& err)
{
    networks.clear();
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
    return true;
}

bool parse_grant_text(const std::string& vfs, const std::string& networks_json, PeerGrantOptions& options,
                      std::string& err)
{
    if (!pm::lan::parse_vfs_grant(vfs, options.vfs)) {
        err = "vfs is off, read, or write";
        return false;
    }
    return parse_networks_json(networks_json, options.networks, err);
}

bool refuse_guest_access(const pm::lan::Peer& peer, const PeerGrantOptions& options, std::string& err)
{
    if (!pm::lan::peer_is_guest(peer))
        return false;
    if (options.vfs == pm::lan::VfsGrant::Off)
        return false;
    err = "a guest can only use chat";
    return true;
}

bool refuse_guest_access(const pm::lan::Peer& peer, const PeerAccessOptions& options, std::string& err)
{
    if (!pm::lan::peer_is_guest(peer))
        return false;
    const bool files = options.grant.vfs != pm::lan::VfsGrant::Off;
    const bool mic = options.audio == "on" || options.audio == "use";
    const bool cam = options.video == "on" || options.video == "use";
    const bool lib = options.search == "metadata" || options.search == "content" || options.search == "ask";
    if (!files && !mic && !cam && !lib)
        return false;
    err = "a guest can only use chat";
    return true;
}

PeerUpdateResult grant_fail(std::string err)
{
    PeerUpdateResult result;
    result.err = std::move(err);
    return result;
}

} // namespace

void phone_vfs_stop()
{
    std::lock_guard<std::mutex> lock(g_mu);
    g_listener.stop();
    g_profile.clear();
    g_authority.clear();
    clear_tickets_locked();
    ++g_generation;
}

PhoneVfsInfo sync_listener(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    PhoneVfsInfo info;
    if (!android_listener_features().vfs) {
        g_listener.stop();
        g_profile.clear();
        g_authority.clear();
        clear_tickets_locked();
        ++g_generation;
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
    g_profile.clear();
    g_authority.clear();
    clear_tickets_locked();
    ++g_generation;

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
    host.roots = [profile_dir] { return live_roots(profile_dir, cached_roots(profile_dir)); };
    host.log = note;
    host.seal_token = [](const std::string& token, std::string& stored, std::string& err) {
        if (token.size() > 256 || token.rfind("tn1_", 0) != 0) {
            err = "the peer token is not valid";
            return false;
        }
        return pm::android::secure_encrypt(token, stored, err);
    };
    host.networks = [] { return local_networks(); };
    phone_chat_bind_listener(host, profile_dir);
    host.enter = [profile_dir] {
        media::portable_settings::set_profile_dir_override(profile_dir);
    };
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
    PhoneVfsInfo info;
    std::string profile;
    std::string authority;
    std::uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        info.listening = g_listener.listening();
        info.port = g_listener.port();
        info.authority = g_authority;
        info.pin = g_listener.pin();
        profile = g_profile;
        authority = g_authority;
        generation = g_generation;
    }
    if (!info.listening)
        return info;
    nlohmann::json uris = nlohmann::json::array();
    for (const auto& root : live_roots(profile, cached_roots(profile)))
        uris.push_back("vfs://" + authority + "/" + root.name);
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (g_generation != generation || !g_listener.listening()) {
            info.listening = g_listener.listening();
            info.port = g_listener.port();
            info.authority = g_authority;
            info.pin = g_listener.pin();
            uris_json = "[]";
            return info;
        }
    }
    uris_json = uris.dump();
    return info;
}

std::string phone_lan_state(const std::string& profile_dir)
{
    if (!profile_ok(profile_dir))
        return "{\"peers\":[],\"networks\":[]}";
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (g_profile.empty())
            g_profile = profile_dir;
    }
    std::string err;
    const std::string authority = read_existing_authority(profile_dir, err);
    pm::lan::PairStore store(pair_file(profile_dir));
    nlohmann::json body = nlohmann::json::parse(
        peer_state_json(store, authority, local_networks()), nullptr, false);
    if (!body.is_object()) {
        body = nlohmann::json{{"peers", nlohmann::json::array()}, {"networks", nlohmann::json::array()}};
    }
    if (body.contains("peers") && body["peers"].is_array()) {
        std::vector<pm::lan::Peer> rows;
        std::string load_err;
        if (!store.load(rows, load_err))
            rows.clear();
        for (auto& row : body["peers"]) {
            if (!row.is_object())
                continue;
            const std::string id = row.value("id", "");
            const pm::lan::Peer* peer = nullptr;
            for (const auto& candidate : rows) {
                if (candidate.id == id) {
                    peer = &candidate;
                    break;
                }
            }
            const bool guest = peer ? pm::lan::peer_is_guest(*peer)
                                    : chat::default_guest_policy().is_guest_id(id);
            std::string chat = row.value("chat", "off");
            const std::string tools = row.value("tools", "off");
            std::int64_t until = 0;
            if (row.contains("allow_peer") && row["allow_peer"].is_object()) {
                const auto& allow = row["allow_peer"];
                if (allow.contains("chat.turn") && allow["chat.turn"].is_object()) {
                    const auto& cap = allow["chat.turn"];
                    if (cap.contains("rules") && cap["rules"].is_array() && !cap["rules"].empty()
                        && cap["rules"][0].is_object()) {
                        const auto& rule = cap["rules"][0];
                        if (rule.contains("conditions") && rule["conditions"].is_object())
                            until = json_until(rule["conditions"]);
                    }
                }
            }
            if ((chat == "on" || chat == "use") && until > 0
                && static_cast<std::int64_t>(std::time(nullptr)) >= until) {
                chat = "off";
                row["chat"] = chat;
            }
            const bool chat_on = chat == "on" || chat == "use";
            const bool tools_on = tools == "on" || tools == "use";
            row["guest"] = guest;
            row["chat_until"] = until;
            row["share_preset"] = chat_on
                ? share_preset_for_peer(profile_dir, id, guest, chat_on, tools_on).id
                : "off";
        }
    }
    if (authority.empty() && !err.empty()) {
        const std::string prior = body.contains("error") && body["error"].is_string()
            ? body["error"].get<std::string>()
            : std::string{};
        body["error"] = prior.empty() ? err : prior + "; " + err;
    }
    return body.dump();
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
    json = peer_json(peer, profile_dir).dump();
    return true;
}

PeerUpdateResult phone_lan_set_grant(const PhonePeerTarget& target, const PeerGrantOptions& options)
{
    if (!profile_ok(target.profile_dir))
        return grant_fail("no profile");
    pm::lan::Peer peer;
    {
        std::lock_guard<std::mutex> hold(folder_mu);
        std::string err;
        pm::lan::PairStore store(pair_file(target.profile_dir));
        if (!store.find(target.peer_id, peer, err))
            return grant_fail(std::move(err));
        if (refuse_guest_access(peer, options, err))
            return grant_fail(std::move(err));
        PeerAccessStore access_store(ProfilePaths::for_profile(target.profile_dir));
        GrantPatch patch;
        patch.expected_revision = peer.allow_peer.revision;
        patch.replace_default_levels["vfs"] = pm::lan::vfs_grant_name(options.vfs);
        patch.replace_networks = options.networks;
        const auto saved = access_store.save_peer_access({
            .peer_id = target.peer_id,
            .patch = std::move(patch),
        });
        if (!saved.ok)
            return grant_fail(saved.error.empty() ? "could not update grant" : saved.error);
        if (!store.find(target.peer_id, peer, err))
            return grant_fail(std::move(err));
        note(false, "[phone-vfs] grant peer=" + peer.id + " vfs=" + pm::lan::vfs_grant_name(peer.allow_peer.vfs)
                        + " networks=" + std::to_string(peer.allow_peer.networks.size())
                        + " revision=" + std::to_string(peer.allow_peer.revision));
    }
    PeerUpdateResult result;
    result.ok = true;
    result.json = peer_json(peer, target.profile_dir).dump();
    return result;
}

PeerUpdateResult phone_lan_set_access(const PhonePeerTarget& target, const PeerAccessOptions& options)
{
    if (!profile_ok(target.profile_dir))
        return grant_fail("no profile");
    pm::lan::Peer peer;
    {
        std::lock_guard<std::mutex> hold(folder_mu);
        std::string err;
        pm::lan::PairStore store(pair_file(target.profile_dir));
        if (!store.find(target.peer_id, peer, err))
            return grant_fail(std::move(err));
        if (refuse_guest_access(peer, options, err))
            return grant_fail(std::move(err));
        PeerAccessStore access_store(ProfilePaths::for_profile(target.profile_dir));
        GrantPatch patch;
        patch.expected_revision = peer.allow_peer.revision;
        patch.replace_default_levels["vfs"] = pm::lan::vfs_grant_name(options.grant.vfs);
        patch.replace_default_levels["audio.capture"] = options.audio.empty() ? "off" : options.audio;
        patch.replace_default_levels["video.capture"] = options.video.empty() ? "off" : options.video;
        patch.replace_default_levels["search"] = options.search.empty() ? "off" : options.search;
        patch.replace_networks = options.grant.networks;
        const auto saved = access_store.save_peer_access({
            .peer_id = target.peer_id,
            .patch = std::move(patch),
        });
        if (!saved.ok)
            return grant_fail(saved.error.empty() ? "could not update access" : saved.error);
        if (!store.find(target.peer_id, peer, err))
            return grant_fail(std::move(err));
        note(false, "[phone-vfs] access peer=" + peer.id + " audio=" + peer.allow_peer.audio
                        + " video=" + peer.allow_peer.video + " search=" + peer.allow_peer.search);
    }
    PeerUpdateResult result;
    result.ok = true;
    result.json = peer_json(peer, target.profile_dir).dump();
    return result;
}

PeerUpdateResult phone_lan_set_grant(const std::string& profile_dir, const std::string& id,
                                     const std::string& vfs, const std::string& networks_json)
{
    if (!profile_ok(profile_dir))
        return grant_fail("no profile");
    PeerGrantOptions options;
    std::string err;
    if (!parse_grant_text(vfs, networks_json, options, err))
        return grant_fail(std::move(err));
    PhonePeerTarget target;
    target.profile_dir = profile_dir;
    target.peer_id = id;
    return phone_lan_set_grant(target, options);
}

PeerUpdateResult phone_lan_set_access(const std::string& profile_dir, const std::string& id,
                                      const std::string& vfs, const std::string& networks_json,
                                      const std::string& audio, const std::string& video,
                                      const std::string& search)
{
    if (!profile_ok(profile_dir))
        return grant_fail("no profile");
    PeerAccessOptions options;
    std::string err;
    if (!parse_grant_text(vfs, networks_json, options.grant, err))
        return grant_fail(std::move(err));
    options.audio = audio;
    options.video = video;
    options.search = search;
    PhonePeerTarget target;
    target.profile_dir = profile_dir;
    target.peer_id = id;
    return phone_lan_set_access(target, options);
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
    pm::lan::Peer peer;
    {
        std::lock_guard<std::mutex> hold(folder_mu);
        pm::lan::PairStore store(pair_file(profile_dir));
        pm::lan::Peer current;
        if (!store.find(id, current, err) || current.trust != pm::lan::Trust::Paired) {
            err = "this device is not paired";
            return false;
        }
        if (refuse_guest_files(current, err))
            return false;
        if (!store.set_grant(id, current.allow_peer.vfs, current.allow_peer.networks, peer, err,
                             current.allow_peer.revision, {}, &mounts))
            return false;
        note(false, "[phone-vfs] mounts peer=" + peer.id + " folders=" + std::to_string(mounts.size())
                        + " revision=" + std::to_string(peer.allow_peer.revision));
    }
    json = peer_json(peer, profile_dir).dump();
    return true;
}

namespace {

std::string fresh_mount_id(const std::string&, const std::set<std::string>& used)
{
    const char* digits = "0123456789abcdef";
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::uint8_t raw[16];
        if (!read_os_random(raw, sizeof raw))
            break;
        std::string name = "f";
        for (std::uint8_t byte : raw) {
            name.push_back(digits[byte >> 4]);
            name.push_back(digits[byte & 0x0f]);
        }
        if (!used.count(name))
            return name;
    }
    return "f0";
}

std::vector<std::string> published_mount_names(const std::string& profile, std::string& err)
{
    nlohmann::json doc;
    if (!read_profile_settings(profile, doc, err))
        return {};
    std::vector<std::string> names;
    for (const auto& root : roots_from_doc(profile, doc))
        names.push_back(root.name);
    return names;
}

std::string mount_name_for_path(const std::string& profile, const std::string& path, std::string& err)
{
    nlohmann::json doc;
    if (!read_profile_settings(profile, doc, err))
        return {};
    for (const auto& root : roots_from_doc(profile, doc)) {
        if (root.path == path)
            return root.name;
    }
    return {};
}

bool bookmark_shared(const std::string& profile, const std::string& path, std::string& err)
{
    nlohmann::json doc;
    if (!read_profile_settings(profile, doc, err))
        return false;
    std::vector<media::settings::BookmarkItem> rows;
    items_from_settings(doc, rows);
    for (const auto& row : rows) {
        if (row.path == path && row.share && row.kind == "node" && row.node_kind == "folder")
            return true;
    }
    return false;
}

bool publish_folder(const std::string& profile, const std::string& path, const std::string& label, bool share,
                    std::string& err)
{
    if (share && !shareable_dir(profile, path, err))
        return false;
    bool changed = false;
    const bool ok = media::settings::edit_settings_at(
        profile,
        [&](nlohmann::json& doc, std::string&) {
    if (!doc.contains("bookmarks") || !doc["bookmarks"].is_object())
        doc["bookmarks"] = {{"version", 1}, {"items", nlohmann::json::array()}};
    if (!doc["bookmarks"].contains("items") || !doc["bookmarks"]["items"].is_array())
        doc["bookmarks"]["items"] = nlohmann::json::array();
    freeze_folder_rows(profile, doc);
    auto& items = doc["bookmarks"]["items"];
    std::vector<media::settings::BookmarkItem> rows;
    items_from_settings(doc, rows);
    std::set<std::string> used;
    taken_mount_ids(doc, used);
    for (const auto& root : pm::server::vfs_roots_from_bookmarks(rows))
        used.insert(root.name);
    bool found = false;
    for (auto& el : items) {
        if (!el.is_object() || !el.contains("path") || !el["path"].is_string() || el["path"].get<std::string>() != path)
            continue;
        el["kind"] = "node";
        el["node_kind"] = "folder";
        if (!label.empty())
            el["label"] = label;
        const bool was_shared = el.contains("share") && el["share"].is_boolean() && el["share"].get<bool>();
        if (was_shared && !share && el.contains("mount") && el["mount"].is_string()) {
            retire_mount(doc, el["mount"].get<std::string>());
            el.erase("mount");
        }
        el["share"] = share;
        // Sharing again is a new resource. A mount left on an unpublished row is retired.
        if (share && !was_shared && el.contains("mount") && el["mount"].is_string()) {
            const std::string previous = el["mount"].get<std::string>();
            if (mount_token_ok(previous)) {
                retire_mount(doc, previous);
                used.insert(previous);
                el.erase("mount");
            }
        }
        const std::string current = el.contains("mount") && el["mount"].is_string() ? el["mount"].get<std::string>()
                                                                                     : std::string{};
        const std::string row_label = !label.empty() ? label
            : (el.contains("label") && el["label"].is_string() ? el["label"].get<std::string>() : std::string{});
        if (share && (!mount_token_ok(current) || mount_is_retired(doc, current) || generated_mount_id(current))) {
            if (generated_mount_id(current)) {
                retire_mount(doc, current);
                used.insert(current);
            }
            const std::string id = named_mount_id(doc, row_label, path, used, false);
            if (generated_mount_id(current) && id != current) {
                if (!doc.contains("mount_renames") || !doc["mount_renames"].is_object())
                    doc["mount_renames"] = nlohmann::json::object();
                doc["mount_renames"][current] = id;
            }
            el["mount"] = id;
            used.insert(id);
        }
        found = true;
        break;
    }
    if (!found && share) {
        const std::string shown = label.empty() ? "Folder" : label;
        items.push_back({
            {"kind", "node"},
            {"node_kind", "folder"},
            {"path", path},
            {"label", shown},
            {"mount", named_mount_id(doc, shown, path, used, false)},
            {"searchable", false},
            {"share", true},
        });
    }
    if (!found && !share)
        return false;
    changed = true;
    return true;
        },
        err);
    if (!ok)
        return false;
    if (changed)
        invalidate_roots();
    nlohmann::json saved;
    if (!read_profile_settings(profile, saved, err))
        return false;
    if (!rewrite_restricted_grants(profile, mount_renames_from(saved))) {
        err = "could not update folder grants";
        return false;
    }
    return true;
}

void folder_modes(const pm::lan::Grant& grant, const std::vector<std::string>& published,
                  std::vector<std::string>& reads, std::vector<std::string>& writes)
{
    reads.clear();
    writes.clear();
    if (pm::lan::grant_resource_policy(grant, pm::lan::k_cap_vfs) != pm::lan::ResourcePolicy::Restricted) {
        if (grant.vfs == pm::lan::VfsGrant::Write)
            writes = published;
        else if (grant.vfs == pm::lan::VfsGrant::Read)
            reads = published;
        return;
    }
    std::map<std::string, std::string> mode;
    const auto found = grant.capability_extra.find(std::string(pm::lan::k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object() || !found->second.contains("rules")
        || !found->second["rules"].is_array())
        return;
    for (const auto& rule : found->second["rules"]) {
        if (!rule.is_object() || !rule.contains("resources") || !rule["resources"].is_array())
            continue;
        const std::string level = json_string(rule, "level");
        if (level != "read" && level != "write")
            continue;
        for (const auto& item : rule["resources"]) {
            if (!item.is_string())
                continue;
            std::string name = item.get<std::string>();
            if (name.rfind("mount:", 0) == 0)
                name.erase(0, 6);
            if (name.empty())
                continue;
            if (level == "write" || !mode.count(name))
                mode[name] = level;
        }
    }
    for (const auto& [name, level] : mode) {
        if (level == "write")
            writes.push_back(name);
        else
            reads.push_back(name);
    }
}

void drop_mount(std::vector<std::string>& names, const std::string& mount)
{
    names.erase(std::remove(names.begin(), names.end(), mount), names.end());
}

} // namespace

bool phone_folder_may_share(const std::string& profile_dir, const std::string& path, std::string& err)
{
    return shareable_dir(profile_dir, path, err);
}

bool phone_set_shared_folder(const std::string& profile_dir, const std::string& path,
                             const std::string& label, bool share, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    std::lock_guard<std::mutex> hold(folder_mu);
    if (share && !shareable_dir(profile_dir, path, err))
        return false;
    const bool already = share && bookmark_shared(profile_dir, path, err);
    if (!err.empty())
        return false;
    if (share && !already) {
        const std::vector<std::string> prior = published_mount_names(profile_dir, err);
        if (!err.empty())
            return false;
        if (!pm::lan::PairStore(pair_file(profile_dir)).close_unrestricted_folders(prior, err))
            return false;
    }
    return publish_folder(profile_dir, path, label, share, err);
}

bool phone_lan_grant_folder(const std::string& profile_dir, const std::string& id,
                            const std::string& path, const std::string& label, const std::string& access,
                            std::string& json, std::string& err)
{
    json.clear();
    err.clear();
    pm::lan::Peer reply;
    {
        std::lock_guard<std::mutex> hold(folder_mu);
        if (!profile_ok(profile_dir)) {
            err = "no profile";
            return false;
        }
        if ((access == "read" || access == "write") && !shareable_dir(profile_dir, path, err))
            return false;
        pm::lan::PairStore store(pair_file(profile_dir));
        std::vector<pm::lan::Peer> peers;
        if (!store.load(peers, err))
            return false;
        const pm::lan::Peer* target = nullptr;
        for (const auto& peer : peers) {
            if (peer.id == id) {
                target = &peer;
                break;
            }
        }
        if (!target || target->trust != pm::lan::Trust::Paired) {
            err = "this device is not paired";
            return false;
        }
        if (access != "off" && access != "read" && access != "write") {
            err = "folder access is off, read, or write";
            return false;
        }
        if (access != "off" && refuse_guest_files(*target, err))
            return false;
        const bool already = bookmark_shared(profile_dir, path, err);
        if (!err.empty())
            return false;
        const std::vector<std::string> prior = published_mount_names(profile_dir, err);
        if (!err.empty())
            return false;
        const bool opening = access != "off";
        // A new folder must not become visible to peers that still receive every
        // future folder. An edit of a folder that is already shared does not.
        if (opening && !already && !store.close_unrestricted_folders(prior, err))
            return false;
        if (opening && !already && !publish_folder(profile_dir, path, label, true, err))
            return false;
        std::string mount = mount_name_for_path(profile_dir, path, err);
        if (!err.empty())
            return false;
        if (mount.empty()) {
            nlohmann::json marks;
            if (!read_profile_settings(profile_dir, marks, err))
                return false;
            if (marks.contains("bookmarks") && marks["bookmarks"].is_object() && marks["bookmarks"].contains("items")
                && marks["bookmarks"]["items"].is_array()) {
                for (const auto& el : marks["bookmarks"]["items"]) {
                    if (!el.is_object() || json_string(el, "path") != path)
                        continue;
                    mount = json_string(el, "mount");
                    break;
                }
            }
        }
        pm::lan::Peer fresh;
        if (!store.find(id, fresh, err) || fresh.trust != pm::lan::Trust::Paired) {
            err = "this device is not paired";
            return false;
        }
        if (!opening && mount.empty()) {
            reply = fresh;
            err.clear();
        } else if (mount.empty()) {
            err = err.empty() ? "could not register the folder" : err;
            return false;
        } else {
            std::vector<std::string> reads;
            std::vector<std::string> writes;
            folder_modes(fresh.allow_peer, prior, reads, writes);
            drop_mount(reads, mount);
            drop_mount(writes, mount);
            if (access == "read")
                reads.push_back(mount);
            else if (access == "write")
                writes.push_back(mount);
            if (!store.set_vfs_folders(id, reads, writes, reply, err, fresh.allow_peer.revision))
                return false;
        }
    }
    json = peer_json(reply, profile_dir).dump();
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
    json = peer_json(peer, profile_dir).dump();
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
    {
        std::lock_guard<std::mutex> lock(dial_health().mu);
        dial_health().marks.erase(id);
    }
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
        err = "that device is not reachable";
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

void phone_lan_note_dial(const std::string& id, const std::string& url, bool ok, const std::string& kind)
{
    if (id.empty() || url.empty())
        return;
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    std::lock_guard<std::mutex> lock(dial_health().mu);
    auto& peers = dial_health().marks;
    auto& table = peers[id];
    const std::string key = dial_key(url);
    auto& mark = table[key];
    if (ok) {
        mark.ok_ms = now;
        mark.fail_ms = 0;
        mark.retry_after_ms = 0;
        mark.consecutive_failures = 0;
        mark.pin_rejected = false;
    } else {
        const DialFail fail = dial_failure(kind);
        mark.fail_ms = now;
        if (mark.consecutive_failures < 8)
            ++mark.consecutive_failures;
        if (fail == DialFail::Pin) {
            mark.pin_rejected = true;
            mark.retry_after_ms = 0;
        } else if (fail == DialFail::Unreachable) {
            mark.pin_rejected = false;
            mark.retry_after_ms = now + 1000;
        } else {
            mark.pin_rejected = false;
            const std::int64_t wait = std::min<std::int64_t>(15000ll * mark.consecutive_failures, 120000);
            mark.retry_after_ms = now + wait;
        }
    }
    while (table.size() > 32) {
        auto drop = table.begin();
        if (drop->first == key) {
            ++drop;
            if (drop == table.end())
                break;
        }
        table.erase(drop);
    }
    while (peers.size() > 64) {
        auto drop = peers.begin();
        if (drop->first == id) {
            ++drop;
            if (drop == peers.end())
                break;
        }
        peers.erase(drop);
    }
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
        if (!row.is_object())
            continue;
        const bool lan = json_string(row, "id") == pm::android::k_android_lan_server_id
            || json_string(row, "kind") == pm::android::k_android_lan_kind;
        if (!lan)
            continue;
        const std::string pair_id = json_string(row, "pair_id");
        if (!pair_id.empty()) {
            if (!phone_lan_peer_dial(profile_dir, pair_id, json, err))
                return false;
            return with_desktop_id(pair_id, json);
        }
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
            if (!row.is_object())
                continue;
            const bool lan = json_string(row, "id") == pm::android::k_android_lan_server_id
                || json_string(row, "kind") == pm::android::k_android_lan_kind;
            if (!lan)
                continue;
            const std::string pair_id = json_string(row, "pair_id");
            if (pair_id.empty()) {
                err = "choose a paired computer";
                return false;
            }
            if (!phone_lan_peer_dial(profile_dir, pair_id, json, err))
                return false;
            return with_desktop_id(pair_id, json);
        }
    }
    err = "choose a paired computer";
    return false;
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
        peer.token = json_string(doc, "token");
        peer.tls_fp = json_string(doc, "pin");
        peer.name = json_string(doc, "name");
        if (const auto urls = doc.find("urls"); urls != doc.end() && urls->is_array()) {
            for (const auto& item : *urls) {
                if (!item.is_string())
                    continue;
                auto url = item.get<std::string>();
                if (!url.empty())
                    peer.urls.push_back(std::move(url));
            }
        }
        if (peer.urls.empty()) {
            const std::string url = json_string(doc, "url");
            if (!url.empty())
                peer.urls.push_back(url);
        }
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
    if (!pm::lan::PairStore(pair_file(profile_dir)).repair(id, peer, err))
        return false;
    std::lock_guard<std::mutex> lock(dial_health().mu);
    dial_health().marks.erase(id);
    return true;
}

bool phone_lan_announce(const std::string& profile_dir, const std::string& id, const std::string& name,
                        bool rotate, std::string& json, std::string& err)
{
    if (!profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    // Announce must not start the socket. Pause and a closed share keep the
    // pair and the pin, and they publish no address.
    std::string uris;
    PhoneVfsInfo info = phone_vfs_status(uris);
    if (info.authority.empty())
        info.authority = load_or_create_authority(profile_dir, err);
    if (info.authority.empty())
        return false;
    if (info.pin.size() != 64) {
        if (!phone_tls_ensure(pair_file(profile_dir), info.pin, err))
            return false;
    }
    if (!info.listening)
        info.port = 0;
    return peer_announce_json(pm::lan::PairStore(pair_file(profile_dir)), id, info.authority, name, info.port,
                              info.pin, local_networks(), rotate, json, err);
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
    std::uint64_t ticket_id = 0;
    int port = 0;
    std::string pin;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (!g_listener.listening() || g_profile != profile_dir) {
            return nlohmann::json{{"ok", false}, {"error", "this phone is not listening"}}.dump();
        }
        ++g_generation;
        ticket_id = ++g_ticket_seq;
        g_ticket = 0;
        if (!g_listener.open_pair_window(name, host, uri, err)) {
            return nlohmann::json{{"ok", false}, {"error", err.empty() ? "could not open a pairing window" : err}}
                .dump();
        }
        g_ticket = ticket_id;
        port = g_listener.port();
        pin = g_listener.pin();
    }
    std::vector<std::uint8_t> modules;
    int qr_size = 0;
    std::string qr_err;
    if (!media_cli::lan::encode_qr(uri, modules, qr_size, qr_err)) {
        std::lock_guard<std::mutex> lock(g_mu);
        if (g_ticket == ticket_id) {
            g_ticket = 0;
            g_listener.close_pair_window();
        }
        return nlohmann::json{{"ok", false}, {"error", qr_err.empty() ? "the pairing code does not fit" : qr_err}}
            .dump();
    }
    {
        std::lock_guard<std::mutex> lock(g_mu);
        if (ticket_id == 0 || g_ticket != ticket_id || g_profile != profile_dir || !g_listener.listening()) {
            if (g_ticket == ticket_id) {
                g_ticket = 0;
                g_listener.close_pair_window();
            }
            return nlohmann::json{{"ok", false}, {"error", "this phone is not listening"}}.dump();
        }
        port = g_listener.port();
        pin = g_listener.pin();
    }
    std::string bits;
    bits.reserve(modules.size());
    for (std::uint8_t module : modules)
        bits.push_back(module ? '1' : '0');
    return nlohmann::json{
        {"ok", true},
        {"ticket", ticket_id},
        {"port", port},
        {"fingerprint", pin},
        {"role", "phone"},
        {"host", host},
        {"networks", choices},
        {"link", uri},
        {"qr_size", qr_size},
        {"qr", bits},
    }.dump();
}

void phone_lan_close_ticket(std::uint64_t ticket)
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (ticket == 0)
        return;
    if (ticket == g_ticket) {
        g_ticket = 0;
        g_listener.close_pair_window();
    } else if (ticket == g_guest_ticket) {
        g_guest_ticket = 0;
        g_listener.close_guest_window();
    }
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
        if (g_listener.listening() && g_profile == profile_dir) {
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

bool phone_host_profile_ok(const std::string& profile_dir)
{
    return profile_ok(profile_dir);
}

std::filesystem::path phone_host_pair_file(const std::string& profile_dir)
{
    return pair_file(profile_dir);
}

std::string phone_host_live_profile()
{
    return live_profile();
}

void phone_host_bind_profile_if_empty(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (g_profile.empty())
        g_profile = profile_dir;
}

nlohmann::json phone_host_peer_json(const pm::lan::Peer& peer, const std::string& profile_dir)
{
    return peer_json(peer, profile_dir);
}

std::vector<LocalNetwork> phone_host_local_networks()
{
    return local_networks();
}

std::vector<LocalNetwork> phone_host_ticket_networks()
{
    return ticket_networks();
}

void phone_host_note(bool warn, const std::string& line)
{
    note(warn, line);
}

std::mutex& phone_host_folder_mu()
{
    return folder_mu;
}

PhoneHostGuestWindow phone_host_open_guest_window(const std::string& profile_dir)
{
    PhoneHostGuestWindow out;
    std::lock_guard<std::mutex> lock(g_mu);
    if (!g_listener.listening() || g_profile != profile_dir) {
        out.error = "this phone is not listening";
        return out;
    }
    ++g_generation;
    out.ticket = ++g_ticket_seq;
    g_guest_ticket = 0;
    if (!g_listener.open_guest_window(out.secret, out.error)) {
        out.ticket = 0;
        if (out.error.empty())
            out.error = "could not open a guest ticket";
        return out;
    }
    g_guest_ticket = out.ticket;
    out.port = g_listener.port();
    out.pin = g_listener.pin();
    out.ok = true;
    return out;
}

bool phone_host_guest_window_live(const std::string& profile_dir, std::uint64_t ticket, int& port,
                                  std::string& pin)
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (ticket == 0 || g_guest_ticket != ticket || g_profile != profile_dir || !g_listener.listening()) {
        if (ticket != 0 && g_guest_ticket == ticket) {
            g_guest_ticket = 0;
            g_listener.close_guest_window();
        }
        return false;
    }
    port = g_listener.port();
    pin = g_listener.pin();
    return true;
}

void phone_host_close_guest_window(std::uint64_t ticket)
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (ticket != 0 && ticket == g_guest_ticket) {
        g_guest_ticket = 0;
        g_listener.close_guest_window();
    }
}

bool phone_host_touch_guest_window(const std::string& profile_dir)
{
    std::lock_guard<std::mutex> lock(g_mu);
    if (g_guest_ticket == 0 || g_profile != profile_dir || !g_listener.listening())
        return false;
    return g_listener.touch_guest_window();
}

} // namespace pm::node
