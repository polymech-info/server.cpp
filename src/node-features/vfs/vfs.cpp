#include "pm/server/vfs.hpp"

#include "fs/disk_info.hpp"
#include "fs/file_extensions.hpp"
#include "fs/path_sanitizer.hpp"
#include "logging/logger.h"
#include "pm/vfs/store.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include "string/string_utils.hpp"

namespace media_cli {
namespace {

/// Hard page cap when the caller omits `limit` — keeps huge folders from
/// monopolizing an HTTP worker. Clients page with `after=<next>`.
constexpr std::size_t k_list_default_limit = 5000;
constexpr std::size_t k_store_cache_max = 16;
// Phone/desktop media: a full `cp` holds one slot for the whole download, and
// FileViewer_Mpv Range GETs (via phone_stream_proxy) hold another per seek/
// buffer. Two slots made view-while-copy and multi-file pulls flaky (503 EBUSY).
// Prefer fast 503 over parking HTTP workers. Phone builds share this TU —
// keep admission short so list/control stay responsive under load.
/// Explorer thumbnails + video Range; keep list/control free but admit more media.
constexpr int k_transfer_max = 8;
constexpr int k_transfer_waiters = 8;
constexpr int k_transfer_wait_ms = 2000;

bool parse_mtime_ms(const std::string& text, std::int64_t& ms)
{
    if (text.empty())
        return false;
    errno = 0;
    char* end = nullptr;
    const long long value = std::strtoll(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != '\0' || value <= 0)
        return false;
    ms = static_cast<std::int64_t>(value);
    return true;
}

bool json_mtime_ms(const nlohmann::json& body, std::int64_t& ms, bool& present)
{
    present = body.contains("mtime") && !body["mtime"].is_null();
    if (!present)
        return true;
    if (body["mtime"].is_number_unsigned()) {
        const auto value = body["mtime"].get<std::uint64_t>();
        if (value == 0 || value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            return false;
        ms = static_cast<std::int64_t>(value);
        return true;
    }
    if (body["mtime"].is_number_integer()) {
        ms = body["mtime"].get<std::int64_t>();
        return ms > 0;
    }
    return false;
}

using SharedRoot = VfsRoot;

void send_json(httplib::Response& res, int status, const nlohmann::json& body)
{
    res.status = status;
    res.set_content(body.dump(), "application/json; charset=utf-8");
}

nlohmann::json fail_body(const std::string& code, const std::string& message)
{
    return {{"ok", false}, {"code", code}, {"error", message}};
}

const SharedRoot* find_root(const std::vector<SharedRoot>& roots, const std::string& name)
{
    for (const auto& root : roots)
        if (root.name == name)
            return &root;
    return nullptr;
}

std::string roots_fingerprint(const std::vector<SharedRoot>& roots)
{
    std::string fp;
    fp.reserve(roots.size() * 64);
    for (const auto& root : roots) {
        fp.append(root.name);
        fp.push_back('\0');
        fp.append(root.path);
        fp.push_back('\0');
        fp.push_back(root.searchable ? '1' : '0');
    }
    return fp;
}

pm::vfs::Store open_store(const std::vector<SharedRoot>& roots, pm::vfs::Error& err)
{
    std::vector<pm::vfs::Mount> mounts;
    mounts.reserve(roots.size());
    for (const auto& root : roots) {
        pm::vfs::Mount m;
        m.name = root.name;
        m.type = "fs";
        m.root = media::path::path_from_utf8(root.path);
        mounts.push_back(std::move(m));
    }
    return pm::vfs::Store::open_mounts(std::move(mounts), err);
}

/// Reuses immutable Store instances while the published mount set is unchanged.
struct StoreRegistry {
    std::mutex mu;
    std::unordered_map<std::string, std::shared_ptr<const pm::vfs::Store>> entries;

    std::shared_ptr<const pm::vfs::Store> get(const std::vector<SharedRoot>& roots, pm::vfs::Error& err)
    {
        const auto fp = roots_fingerprint(roots);
        {
            std::lock_guard<std::mutex> lock(mu);
            const auto it = entries.find(fp);
            if (it != entries.end())
                return it->second;
        }
        auto built = std::make_shared<pm::vfs::Store>(open_store(roots, err));
        if (err)
            return nullptr;
        std::lock_guard<std::mutex> lock(mu);
        auto [it, inserted] = entries.emplace(fp, built);
        if (!inserted)
            return it->second;
        while (entries.size() > k_store_cache_max) {
            // Drop an arbitrary older entry; fingerprints are small and rebuild is cheap.
            if (entries.begin()->first == fp) {
                auto victim = std::next(entries.begin());
                if (victim == entries.end())
                    break;
                entries.erase(victim);
            } else {
                entries.erase(entries.begin());
            }
        }
        return built;
    }
};

/// Caps concurrent stream/download/upload work so listing and control routes
/// keep free HTTP workers.
class TransferGate {
public:
    explicit TransferGate(int max_n, int max_waiting)
        : max_n_(max_n < 1 ? 1 : max_n)
        , max_waiting_(max_waiting < 0 ? 0 : max_waiting)
    {
    }

    class Slot {
    public:
        Slot(TransferGate& gate, int wait_ms) : g_(&gate)
        {
            std::unique_lock<std::mutex> lock(g_->mu_);
            if (g_->inflight_ >= g_->max_n_) {
                // max_waiting_ == 0 means "no queue" (immediate 503), not unlimited.
                if (g_->max_waiting_ <= 0 || g_->waiting_ >= g_->max_waiting_) {
                    g_ = nullptr;
                    return;
                }
                ++g_->waiting_;
                const auto deadline = std::chrono::steady_clock::now()
                    + std::chrono::milliseconds(wait_ms > 0 ? wait_ms : 1);
                const bool got = g_->cv_.wait_until(lock, deadline, [&] {
                    return g_->inflight_ < g_->max_n_;
                });
                --g_->waiting_;
                if (!got || g_->inflight_ >= g_->max_n_) {
                    g_ = nullptr;
                    return;
                }
            }
            ++g_->inflight_;
        }
        ~Slot()
        {
            if (!g_)
                return;
            {
                std::lock_guard<std::mutex> lock(g_->mu_);
                --g_->inflight_;
            }
            g_->cv_.notify_one();
        }
        Slot(const Slot&) = delete;
        Slot& operator=(const Slot&) = delete;
        bool ok() const { return g_ != nullptr; }
        explicit operator bool() const { return ok(); }

    private:
        TransferGate* g_ = nullptr;
    };

private:
    std::mutex mu_;
    std::condition_variable cv_;
    int max_n_ = 1;
    int max_waiting_ = 0;
    int inflight_ = 0;
    int waiting_ = 0;
};

pm::vfs::OperationContext op_ctx(const LlmVfsAccess& access)
{
    pm::vfs::OperationContext ctx;
    ctx.still_granted = access.still_granted;
    return ctx;
}

nlohmann::json node_json(const pm::vfs::Node& node)
{
    nlohmann::json j{
        {"name", node.name},
        {"path", node.path},
        {"type", node.type},
        {"parent", node.parent},
        {"metadata_valid", node.metadata_valid},
    };
    if (node.metadata_valid & pm::vfs::META_SIZE)
        j["size"] = node.size;
    if (node.metadata_valid & pm::vfs::META_MTIME)
        j["mtime"] = node.mtime;
    if (node.metadata_valid & pm::vfs::META_MIME)
        j["mime"] = node.mime;
    // Compat: older clients expect size/mtime/mime keys even when unknown.
    if (!(node.metadata_valid & pm::vfs::META_SIZE))
        j["size"] = nullptr;
    if (!(node.metadata_valid & pm::vfs::META_MTIME))
        j["mtime"] = nullptr;
    if (!(node.metadata_valid & pm::vfs::META_MIME))
        j["mime"] = node.mime.empty() ? nlohmann::json(nullptr) : nlohmann::json(node.mime);
    return j;
}

void send_store_error(httplib::Response& res, const pm::vfs::Error& err)
{
    const int status = err.status ? err.status : pm::vfs::vfs_errno_status(err.code);
    if (err.code == "EIO" || err.code == "EACCES" || err.code == "EBUSY")
        logger::warn(std::string("[vfs] ") + err.code + " " + err.message);
    send_json(res, status, fail_body(
        pm::vfs::canonical_vfs_errno(err.code),
        err.message.empty() ? pm::vfs::default_vfs_message(err.code) : err.message));
}

struct Located {
    std::string mount;
    std::string path;
};

bool query_location(const httplib::Request& req, Located& loc, std::string& err)
{
    loc.mount = req.get_param_value("mount");
    loc.path = req.get_param_value("path");
    if (loc.mount.empty()) {
        err = "mount is required";
        return false;
    }
    return true;
}

bool json_string_field(const nlohmann::json& body, const char* key, std::string& out, std::string& err,
                       bool required)
{
    out.clear();
    if (!body.is_object()) {
        err = "Expected JSON object";
        return false;
    }
    const auto it = body.find(key);
    if (it == body.end()) {
        if (required) {
            err = std::string(key) + " is required";
            return false;
        }
        return true;
    }
    if (!it->is_string()) {
        err = std::string(key) + " must be a string";
        return false;
    }
    out = it->get<std::string>();
    if (required && out.empty()) {
        err = std::string(key) + " is required";
        return false;
    }
    return true;
}

bool body_location(const nlohmann::json& body, Located& loc, std::string& err)
{
    return json_string_field(body, "mount", loc.mount, err, true)
        && json_string_field(body, "path", loc.path, err, false);
}

bool body_bool_field(const nlohmann::json& body, const char* key, bool& out, std::string& err)
{
    out = false;
    if (!body.is_object()) {
        err = "Expected JSON object";
        return false;
    }
    const auto it = body.find(key);
    if (it == body.end())
        return true;
    if (!it->is_boolean()) {
        err = std::string(key) + " must be a boolean";
        return false;
    }
    out = it->get<bool>();
    return true;
}

/// UNC / device-namespace paths are rejected before any filesystem call.
bool is_network_or_device_path(std::string_view raw)
{
    if (raw.size() >= 2
        && ((raw[0] == '\\' && raw[1] == '\\') || (raw[0] == '/' && raw[1] == '/')))
        return true;
    if (raw.size() >= 4 && raw[0] == '\\' && raw[1] == '?' && raw[2] == '?' && raw[3] == '\\')
        return true;
    return false;
}

bool absolute_request(std::string_view raw)
{
    if (is_network_or_device_path(raw))
        return false;
    if (raw.size() >= 3 &&
        ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) &&
        raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/'))
        return true;
#ifndef _WIN32
    if (!raw.empty() && raw[0] == '/')
        return true;
#endif
    return false;
}

std::string fold_key(const std::filesystem::path& path)
{
    std::string key = media::path::path_to_generic_utf8(path.lexically_normal());
#ifdef _WIN32
    key = media::strutil::lower_ascii(std::move(key));
#endif
    // Keep a drive-root trailing slash (`c:/`); strip longer trailing slashes.
    while (key.size() > 3 && key.back() == '/')
        key.pop_back();
    return key;
}

bool key_inside(const std::string& file_key, const std::string& root_key)
{
    if (root_key.empty() || file_key.empty())
        return false;
    if (file_key == root_key)
        return true;
    if (file_key.size() <= root_key.size())
        return false;
    if (file_key.compare(0, root_key.size(), root_key) != 0)
        return false;
    if (root_key.back() == '/')
        return true;
    return file_key[root_key.size()] == '/';
}

std::filesystem::path canonical_abs(const std::filesystem::path& input, std::error_code& ec)
{
    ec.clear();
    std::filesystem::path abs = std::filesystem::absolute(input, ec);
    if (ec)
        return {};
    const std::filesystem::path canon = std::filesystem::weakly_canonical(abs, ec);
    if (ec)
        return {};
    return canon.lexically_normal();
}

bool relative_components_ok(std::string_view rel) noexcept
{
    if (rel.empty())
        return false;
    std::size_t i = 0;
    while (i < rel.size()) {
        if (rel[i] == '/')
            return false;
        const auto slash = rel.find('/', i);
        const auto end = slash == std::string_view::npos ? rel.size() : slash;
        const auto part = rel.substr(i, end - i);
        if (part.empty() || part == "." || part == "..")
            return false;
        if (end == rel.size())
            break;
        i = end + 1;
    }
    return true;
}

std::string encode_segment(std::string_view seg)
{
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(seg.size());
    for (unsigned char c : seg) {
        const bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (plain) {
            out.push_back(static_cast<char>(c));
            continue;
        }
        out.push_back('%');
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0f]);
    }
    return out;
}

std::string vfs_uri(const std::string& authority, const std::string& mount, const std::string& rel)
{
    std::string uri = "vfs://" + authority + "/" + mount;
    if (rel.empty())
        return uri;
    uri.push_back('/');
    std::size_t start = 0;
    while (start <= rel.size()) {
        const auto slash = rel.find('/', start);
        const auto count = slash == std::string::npos ? std::string::npos : slash - start;
        uri += encode_segment(rel.substr(start, count));
        if (slash == std::string::npos)
            break;
        uri.push_back('/');
        start = slash + 1;
    }
    return uri;
}

struct SharedHit {
    std::string mount;
    std::string rel;
    std::string uri;
};

struct CanonRoot {
    const SharedRoot* root = nullptr;
    std::filesystem::path folder;
    std::string key;
};

std::vector<CanonRoot> prepare_roots(const std::vector<SharedRoot>& roots)
{
    std::vector<CanonRoot> out;
    out.reserve(roots.size());
    for (const auto& root : roots) {
        if (root.path.empty() || is_network_or_device_path(root.path))
            continue;
        std::error_code ec;
        const std::filesystem::path folder = canonical_abs(media::path::path_from_utf8(root.path), ec);
        if (ec || folder.empty())
            continue;
        const std::string key = fold_key(folder);
        if (key.empty())
            continue;
        out.push_back(CanonRoot{&root, folder, key});
    }
    return out;
}

std::optional<SharedHit> locate_in(
    const std::filesystem::path& file, const std::vector<CanonRoot>& prepared, const std::string& authority)
{
    if (file.empty() || prepared.empty())
        return std::nullopt;
    const std::string file_key = fold_key(file);
    const CanonRoot* best = nullptr;
    for (const auto& root : prepared) {
        if (!key_inside(file_key, root.key))
            continue;
        if (!best || root.key.size() > best->key.size())
            best = &root;
    }
    if (!best || !best->root)
        return std::nullopt;
    std::string rel = media::path::path_to_generic_utf8(file.lexically_relative(best->folder));
    if (rel == ".")
        rel.clear();
    if (!rel.empty() && !relative_components_ok(rel))
        return std::nullopt;
    SharedHit hit;
    hit.mount = best->root->name;
    hit.rel = std::move(rel);
    hit.uri = vfs_uri(authority, best->root->name, hit.rel);
    return hit;
}

std::optional<SharedHit> locate(
    const std::string& raw, const std::vector<SharedRoot>& roots, const std::string& authority)
{
    if (raw.empty() || raw.size() > 4096 || is_network_or_device_path(raw) || !absolute_request(raw))
        return std::nullopt;
    try {
        std::error_code ec;
        const std::filesystem::path file = canonical_abs(media::path::path_from_utf8(raw), ec);
        if (ec || file.empty())
            return std::nullopt;
        return locate_in(file, prepare_roots(roots), authority);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

// A relative path is shared only when the file exists in exactly one bookmark.
// This stats the candidate; it does not read the file.
std::optional<SharedHit> locate_relative(
    const std::string& raw, const std::vector<SharedRoot>& roots, const std::string& authority)
{
    if (raw.empty() || raw.size() > 4096 || is_network_or_device_path(raw) || absolute_request(raw))
        return std::nullopt;
    std::string rel = raw;
    for (char& c : rel) {
        if (c == '\\')
            c = '/';
    }
    while (!rel.empty() && (rel.front() == '/' || rel.front() == ' '))
        rel.erase(rel.begin());
    if (rel.rfind("./", 0) == 0)
        rel.erase(0, 2);
    if (rel.empty() || rel.find(':') != std::string::npos || !relative_components_ok(rel))
        return std::nullopt;

    std::optional<SharedHit> found;
    try {
        const auto prepared = prepare_roots(roots);
        for (const auto& root : prepared) {
            std::error_code ec;
            const std::filesystem::path candidate = root.folder / media::path::path_from_utf8(rel);
            if (!std::filesystem::is_regular_file(candidate, ec) || ec)
                continue;
            const auto canon = canonical_abs(candidate, ec);
            if (ec || canon.empty())
                continue;
            const auto hit = locate_in(canon, prepared, authority);
            if (!hit)
                continue;
            if (found)
                return std::nullopt;
            found = hit;
        }
    } catch (const std::exception&) {
        return std::nullopt;
    }
    return found;
}

nlohmann::json resolve_item(
    const std::string& path, const std::vector<SharedRoot>& roots, const std::string& authority)
{
    nlohmann::json row = {{"path", path}, {"shared", false}};
    auto hit = locate(path, roots, authority);
    if (!hit)
        hit = locate_relative(path, roots, authority);
    if (hit) {
        row["shared"] = true;
        row["uri"] = hit->uri;
        row["mount"] = hit->mount;
        row["rel"] = hit->rel;
    }
    return row;
}

void send_shared_bytes(
    httplib::Response& res,
    StoreRegistry& registry,
    TransferGate& transfers,
    const std::vector<SharedRoot>& roots,
    const std::string& authority,
    const std::string& mount,
    const std::string& rel,
    const LlmVfsAccess& access)
{
    if (!find_root(roots, mount)) {
        send_json(res, 404, fail_body("ENOENT", "unknown mount"));
        return;
    }
    auto slot = std::make_shared<TransferGate::Slot>(transfers, k_transfer_wait_ms);
    if (!*slot) {
        send_json(res, 503, fail_body("EBUSY", "too many transfers in progress"));
        return;
    }
    pm::vfs::Error open_err;
    const auto store = registry.get(roots, open_err);
    if (open_err || !store) {
        send_store_error(res, open_err);
        return;
    }
    // Jail + open as one Store step. Stream from the retained handle.
    const auto opened = store->open_read(pm::vfs::Caller{}, mount, rel, op_ctx(access));
    if (opened.error || !opened.file) {
        send_store_error(res, opened.error);
        return;
    }
    if (opened.file->size > static_cast<std::uint64_t>((std::numeric_limits<size_t>::max)())) {
        send_json(res, 413, fail_body("EFBIG", "file is too large to stream on this host"));
        return;
    }
    const std::string mime = opened.file->node.mime.empty() ? std::string{"application/octet-stream"}
                                                            : opened.file->node.mime;
    res.set_header("X-Vfs-Mount", mount);
    res.set_header("X-Vfs-Uri", vfs_uri(authority, mount, rel));
    res.set_header("Accept-Ranges", "bytes");
    auto session = opened.file;
    auto still = access.still_granted;
    // 1 MiB sink chunks — fewer phone→httplib turnarounds on large Range GETs.
    auto buffer = std::make_shared<std::vector<char>>(1024 * 1024);
    res.set_content_provider(
        static_cast<size_t>(session->size),
        mime,
        [session, still, buffer, slot](size_t offset, size_t length, httplib::DataSink& sink) {
            // Absolute file offset from httplib's Range handling — do not
            // re-parse Range here (double-slice → 416 / wrong bytes).
            if (still && !still())
                return false;
            if (!session || !session->file)
                return false;
            if (length == 0)
                return true;
            if (offset >= session->size
                || length > session->size - offset)
                return false;
            if (!session->seek(offset))
                return false;
            size_t left = length;
            while (left > 0) {
                if (still && !still())
                    return false;
                const size_t chunk = (std::min)(left, buffer->size());
                pm::vfs::Error read_err;
                const size_t got = session->read(buffer->data(), chunk, read_err);
                if (read_err || got == 0)
                    return false;
                if (!sink.write(buffer->data(), got))
                    return false;
                left -= got;
            }
            return left == 0;
        });
}

/// Mounts this caller may see. Unrestricted access requires `full` or `all_mounts`.
std::vector<SharedRoot> visible_roots(std::vector<SharedRoot> roots, const LlmVfsAccess& access)
{
    if (access.full || access.all_mounts) {
        if (!access.mount_allowed)
            return roots;
        roots.erase(std::remove_if(roots.begin(), roots.end(),
                                   [&access](const SharedRoot& root) {
                                       return !access.mount_allowed(root.name);
                                   }),
                    roots.end());
        return roots;
    }
    if (!access.mount_allowed)
        return {};
    roots.erase(std::remove_if(roots.begin(), roots.end(),
                               [&access](const SharedRoot& root) {
                                   return !access.mount_allowed(root.name);
                               }),
                roots.end());
    return roots;
}

/// What the caller may do on a mount. `write` also means mkdir, move, delete, touch.
nlohmann::json can_json(const LlmVfsAccess& access, std::string_view mount = {})
{
    const bool write = access.full || (access.operation_allowed
                                            ? access.operation_allowed("write", mount)
                                            : access.write);
    if (write)
        return nlohmann::json::array(
            {"list", "stat", "read", "disk", "write", "mkdir", "move", "delete", "touch"});
    return nlohmann::json::array({"list", "stat", "read", "disk"});
}

bool write_allowed(const LlmVfsAccess& access, httplib::Response& res, std::string_view mount = {})
{
    if (access.full)
        return true;
    if (!mount.empty() && access.operation_allowed) {
        if (access.operation_allowed("write", mount))
            return true;
    } else if (access.write) {
        return true;
    }
    nlohmann::json body = fail_body("EGRANT", "write is not granted");
    if (access.grant_revision > 0) {
        body["vfs_revision"] = access.grant_revision;
        body["vfs"] = "read";
    }
    send_json(res, 403, body);
    return false;
}

std::string fold_query(std::string text, bool sensitive)
{
    if (sensitive)
        return text;
    return media::strutil::lower_ascii(std::move(text));
}

bool query_hit(const std::string& hay_raw, const std::string& needle_raw, bool sensitive, bool whole,
               const std::regex* re)
{
    if (re) {
        try {
            return std::regex_search(hay_raw, *re);
        } catch (const std::regex_error&) {
            return false;
        }
    }
    const std::string hay = fold_query(hay_raw, sensitive);
    const std::string needle = fold_query(needle_raw, sensitive);
    if (needle.empty())
        return false;
    if (!whole)
        return hay.find(needle) != std::string::npos;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (hay.compare(i, needle.size(), needle) != 0)
            continue;
        const bool left = i == 0 || !std::isalnum(static_cast<unsigned char>(hay[i - 1]));
        const bool right = i + needle.size() == hay.size()
                           || !std::isalnum(static_cast<unsigned char>(hay[i + needle.size()]));
        if (left && right)
            return true;
    }
    return false;
}

bool skip_search_dir(const std::string& name)
{
    const std::string folded = media::strutil::lower_ascii(name);
    for (const char* excluded : pmui::k_search_default_exclude_dirs) {
        if (folded == excluded)
            return true;
    }
    return false;
}

/// "." and "./" are the folder the caller is already in.
std::string normalize_search_rel(std::string under, bool& ok)
{
    ok = true;
    for (char& c : under) {
        if (c == '\\')
            c = '/';
    }
    std::string out;
    std::size_t i = 0;
    while (i < under.size()) {
        while (i < under.size() && under[i] == '/')
            ++i;
        if (i >= under.size())
            break;
        const auto slash = under.find('/', i);
        const auto end = slash == std::string::npos ? under.size() : slash;
        const auto part = std::string_view(under).substr(i, end - i);
        i = end;
        if (part.empty() || part == ".")
            continue;
        if (part == "..") {
            ok = false;
            return {};
        }
        if (!out.empty())
            out.push_back('/');
        out.append(part);
    }
    return out;
}

std::string clip_snippet(std::string line)
{
    for (char& c : line) {
        if (c == '\t' || c == '\r')
            c = ' ';
    }
    constexpr std::size_t k_max = 160;
    if (line.size() > k_max)
        line.resize(k_max);
    return line;
}

/// Name or content walk through Store containment (same jail as list/read).
/// Remote regex is disabled — unbounded backtracking is unsafe on the mesh.
nlohmann::json search_shared_folder(const pm::vfs::Store& store, const SharedRoot& root,
                                    const std::string& rel, const std::string& query, bool grep,
                                    bool sensitive, bool whole, bool recursive,
                                    const pm::vfs::OperationContext& ctx, std::string& err, int& status)
{
    status = 200;
    if (query.empty() || query.size() > 200) {
        err = "query must be 1 to 200 characters";
        status = 400;
        return {};
    }
    bool rel_ok = true;
    const std::string under = normalize_search_rel(rel, rel_ok);
    if (!rel_ok) {
        err = "path leaves the shared folder";
        status = 400;
        return {};
    }

    constexpr int k_max_hits = 40;
    constexpr int k_max_entries = 100000;
    constexpr int k_max_depth = 32;
    constexpr int k_hits_per_file = 8;
    constexpr std::uint64_t k_max_file_bytes = 1ull << 20;
    constexpr std::uint64_t k_max_total_bytes = 32ull << 20;
    constexpr auto k_timeout = std::chrono::milliseconds(3000);
    const auto deadline = std::chrono::steady_clock::now() + k_timeout;

    nlohmann::json hits = nlohmann::json::array();
    bool truncated = false;
    int entries_seen = 0;
    std::uint64_t bytes_read = 0;
    const std::string query_folded = sensitive ? query : [&] {
        std::string s = query;
        for (char& c : s)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    }();

    auto timed_out = [&] {
        return std::chrono::steady_clock::now() >= deadline || ctx.should_stop();
    };

    auto add_hit = [&](const std::string& rel_path, bool is_dir, int line, const std::string& text) {
        if (static_cast<int>(hits.size()) >= k_max_hits) {
            truncated = true;
            return;
        }
        if (rel_path.empty() || rel_path == ".")
            return;
        const auto slash = rel_path.find_last_of('/');
        const std::string name = slash == std::string::npos ? rel_path : rel_path.substr(slash + 1);
        nlohmann::json row = {
            {"name", name},
            {"path", rel_path},
            {"type", is_dir ? "dir" : "file"},
        };
        if (line > 0)
            row["line"] = line;
        if (!text.empty())
            row["text"] = text;
        hits.push_back(std::move(row));
    };

    auto name_hit = [&](const std::string& name) {
        return query_hit(name, sensitive ? query : query_folded, sensitive, whole, nullptr);
    };

    auto grep_opened = [&](const std::string& rel_path, const std::shared_ptr<pm::vfs::OpenedRead>& file) {
        if (!file || file->size > k_max_file_bytes)
            return;
        if (bytes_read + file->size > k_max_total_bytes) {
            truncated = true;
            return;
        }
        if (!file->seek(0))
            return;
        std::string hold;
        hold.reserve(4096);
        std::vector<char> chunk(64 * 1024);
        int number = 0;
        int found = 0;
        std::uint64_t got_total = 0;
        while (found < k_hits_per_file && static_cast<int>(hits.size()) < k_max_hits && !timed_out()) {
            pm::vfs::Error read_err;
            const auto n = file->read(chunk.data(), chunk.size(), read_err);
            if (read_err || n == 0)
                break;
            got_total += n;
            bytes_read += n;
            if (bytes_read > k_max_total_bytes) {
                truncated = true;
                break;
            }
            hold.append(chunk.data(), n);
            std::size_t start = 0;
            while (found < k_hits_per_file && start < hold.size()) {
                const auto nl = hold.find('\n', start);
                if (nl == std::string::npos)
                    break;
                std::string line = hold.substr(start, nl - start);
                start = nl + 1;
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                ++number;
                if (line.size() > 4000)
                    line.resize(4000);
                if (line.find('\0') != std::string::npos)
                    return;
                if (!query_hit(line, sensitive ? query : query_folded, sensitive, whole, nullptr))
                    continue;
                add_hit(rel_path, false, number, clip_snippet(line));
                ++found;
            }
            hold.erase(0, start);
            if (hold.size() > 4000)
                hold.resize(4000);
            if (got_total >= file->size)
                break;
        }
    };

    struct Frame {
        std::string path;
        int depth = 0;
    };
    std::vector<Frame> stack;
    stack.push_back(Frame{under, 0});

    while (!stack.empty() && static_cast<int>(hits.size()) < k_max_hits && entries_seen < k_max_entries) {
        if (timed_out()) {
            truncated = true;
            break;
        }
        const Frame frame = std::move(stack.back());
        stack.pop_back();

        std::string after;
        for (int page = 0; page < 1000; ++page) {
            if (timed_out()) {
                truncated = true;
                break;
            }
            const auto listed = store.list(pm::vfs::Caller{}, root.name, frame.path, {}, 500, after,
                                           pm::vfs::ListDetail::Basic);
            if (listed.error) {
                if (frame.path.empty() && page == 0 && stack.empty() && hits.empty()) {
                    err = listed.error.message.empty() ? "the folder is missing" : listed.error.message;
                    status = listed.error.code == "ENOENT" ? 404 : 400;
                    return {};
                }
                break;
            }
            for (const auto& node : listed.entries) {
                if (timed_out() || static_cast<int>(hits.size()) >= k_max_hits
                    || entries_seen >= k_max_entries) {
                    truncated = true;
                    break;
                }
                ++entries_seen;
                const std::string name = node.name.empty() ? media::strutil::path_leaf(node.path) : node.name;
                if (name.empty() || name == "." || name == "..")
                    continue;
                const bool is_dir = node.type == "dir" || node.type == "directory";
                if (is_dir && skip_search_dir(name))
                    continue;
                std::string child = frame.path;
                if (!child.empty() && child.back() != '/')
                    child.push_back('/');
                child += name;
                if (!grep && name_hit(name))
                    add_hit(child, is_dir, 0, {});
                if (!is_dir && grep) {
                    const auto opened = store.open_read(pm::vfs::Caller{}, root.name, child, ctx);
                    if (!opened.error && opened.file)
                        grep_opened(child, opened.file);
                }
                if (is_dir && recursive && frame.depth + 1 < k_max_depth)
                    stack.push_back(Frame{child, frame.depth + 1});
                else if (is_dir && recursive && frame.depth + 1 >= k_max_depth)
                    truncated = true;
            }
            if (listed.next.empty())
                break;
            if (listed.next == after) {
                truncated = true;
                break;
            }
            after = listed.next;
        }
    }
    if (entries_seen >= k_max_entries)
        truncated = true;

    return {{"ok", true},
            {"mount", root.name},
            {"mode", grep ? "grep" : "name"},
            {"truncated", truncated},
            {"hits", std::move(hits)}};
}

nlohmann::json opt_num(const std::optional<int>& value)
{
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

nlohmann::json opt_u64(const std::optional<std::uint64_t>& value)
{
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

nlohmann::json disk_json(const std::string& mount, const std::string& rel, const media::fs::DiskInfo& info)
{
    const media::fs::DiskHealth& health = info.health;
    return {
        {"ok", true},
        {"mount", mount},
        {"path", rel},
        {"root", info.root},
        {"label", info.label},
        {"file_system", info.file_system},
        {"kind", info.kind},
        {"serial", info.serial},
        {"max_component", info.max_component},
        {"flags", info.flags},
        {"bytes",
         {{"total", info.bytes.total},
          {"free", info.bytes.free},
          {"available", info.bytes.available},
          {"used", info.bytes.used}}},
        {"geometry",
         {{"bytes_per_sector", info.geometry.bytes_per_sector},
          {"sectors_per_cluster", info.geometry.sectors_per_cluster},
          {"cluster_size", info.geometry.cluster_size}}},
        {"disk_number", info.disk_number >= 0 ? nlohmann::json(info.disk_number) : nlohmann::json(nullptr)},
        {"model", info.model},
        {"serial_number", info.serial_number},
        {"firmware", info.firmware},
        {"bus", info.bus},
        {"removable_media", info.removable_media},
        {"health",
         {{"smart", health.smart},
          {"state", health.state},
          {"temperature_c", opt_num(health.temperature_c)},
          {"life_remaining_percent", opt_num(health.life_remaining_percent)},
          {"host_reads", opt_u64(health.host_reads)},
          {"host_writes", opt_u64(health.host_writes)},
          {"power_cycles", opt_u64(health.power_cycles)},
          {"power_on_hours", opt_u64(health.power_on_hours)},
          {"rotation", health.rotation},
          {"rpm", opt_num(health.rpm)},
          {"current_transfer", health.current_transfer},
          {"max_transfer", health.max_transfer},
          {"standard", health.standard},
          {"features", health.features},
          {"note", health.note}}},
    };
}

} // namespace

bool vfs_authority_valid(std::string_view authority) noexcept
{
    if (authority.empty() || authority.size() > 64)
        return false;
    for (unsigned char c : authority) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

std::optional<SharedFileRef> shared_file_for_path(
    std::string_view absolute, const std::vector<VfsRoot>& roots, std::string_view authority)
{
    if (!vfs_authority_valid(authority))
        return std::nullopt;
    const auto hit = locate(std::string(absolute), roots, std::string(authority));
    if (!hit)
        return std::nullopt;
    return SharedFileRef{hit->mount, hit->rel, hit->uri};
}

/// In-process retry memory for one peer's operation id. Not exactly-once across
/// restarts. A 5xx is not remembered. An id reused for a different request conflicts.
struct OpLedger {
    static constexpr std::size_t k_max_rows = 1024;
    struct Row {
        bool done = false;
        std::string fingerprint;
        int status = 0;
        std::string body;
        std::chrono::steady_clock::time_point at{};
    };
    enum class Kind { Owner, Replay, Conflict, Busy };
    struct Claim {
        Kind kind = Kind::Busy;
        int status = 0;
        std::string body;
    };
    std::mutex mu;
    std::unordered_map<std::string, Row> rows;

    static bool id_ok(const std::string& id)
    {
        if (id.size() < 8 || id.size() > 64)
            return false;
        for (unsigned char c : id) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
                continue;
            return false;
        }
        return true;
    }

    static std::string key_for(std::string_view peer, const std::string& id)
    {
        std::string key;
        key.reserve(peer.size() + 1 + id.size());
        key.append(peer);
        key.push_back('\n');
        key.append(id);
        return key;
    }

    void trim_locked(std::chrono::steady_clock::time_point now)
    {
        if (rows.size() < k_max_rows)
            return;
        for (auto it = rows.begin(); it != rows.end();) {
            if (it->second.done && now - it->second.at > std::chrono::minutes(2))
                it = rows.erase(it);
            else
                ++it;
        }
        while (rows.size() >= k_max_rows) {
            auto oldest = rows.end();
            for (auto it = rows.begin(); it != rows.end(); ++it) {
                if (!it->second.done)
                    continue;
                if (oldest == rows.end() || it->second.at < oldest->second.at)
                    oldest = it;
            }
            if (oldest == rows.end())
                break;
            rows.erase(oldest);
        }
    }

    Claim claim(std::string_view peer, const std::string& id, const std::string& fingerprint)
    {
        std::lock_guard<std::mutex> lock(mu);
        const auto now = std::chrono::steady_clock::now();
        trim_locked(now);
        const auto key = key_for(peer, id);
        const auto it = rows.find(key);
        if (it != rows.end() && it->second.done) {
            if (it->second.fingerprint != fingerprint)
                return Claim{Kind::Conflict, 409, {}};
            if (it->second.status >= 500)
                rows.erase(it);
            else
                return Claim{Kind::Replay, it->second.status, it->second.body};
        } else if (it != rows.end()) {
            return Claim{Kind::Busy, 503, fail_body("EBUSY", "that change is still running").dump()};
        }
        if (rows.size() >= k_max_rows)
            return Claim{Kind::Busy, 503, fail_body("EBUSY", "too many operations in progress").dump()};
        Row row;
        row.fingerprint = fingerprint;
        row.at = now;
        rows.emplace(key, std::move(row));
        return Claim{Kind::Owner, 0, {}};
    }

    void finish(std::string_view peer, const std::string& id, int status, const std::string& body)
    {
        std::lock_guard<std::mutex> lock(mu);
        const auto key = key_for(peer, id);
        const bool keep = status >= 200 && status < 500;
        if (!keep) {
            rows.erase(key);
            return;
        }
        auto it = rows.find(key);
        if (it == rows.end())
            return;
        it->second.done = true;
        it->second.status = status;
        it->second.body = body;
        it->second.at = std::chrono::steady_clock::now();
    }
};

struct OpCommit {
    OpLedger* ledger = nullptr;
    std::string peer;
    std::string id;
    httplib::Response* res = nullptr;
    OpCommit() = default;
    OpCommit(const OpCommit&) = delete;
    OpCommit& operator=(const OpCommit&) = delete;
    OpCommit(OpCommit&& other) noexcept
        : ledger(other.ledger), peer(std::move(other.peer)), id(std::move(other.id)), res(other.res)
    {
        other.ledger = nullptr;
        other.res = nullptr;
    }
    OpCommit& operator=(OpCommit&&) = delete;
    ~OpCommit()
    {
        if (ledger == nullptr || id.empty() || res == nullptr)
            return;
        ledger->finish(peer, id, res->status, res->body);
    }
};

struct OpBegin {
    OpCommit commit;
    bool handled = false;
};

std::string op_peer(const LlmVfsAccess& access)
{
    if (!access.device_id.empty())
        return access.device_id;
    return access.full ? "local" : "anonymous";
}

OpBegin begin_op(OpLedger& ledger, const httplib::Request& req, httplib::Response& res,
                 const LlmVfsAccess& access, const std::string& fingerprint)
{
    OpBegin out;
    if (!req.has_header("X-Tanit-Op"))
        return out;
    const std::string id = req.get_header_value("X-Tanit-Op");
    if (!OpLedger::id_ok(id)) {
        send_json(res, 400, fail_body("EINVAL", "operation id is not valid"));
        out.handled = true;
        return out;
    }
    const auto claim = ledger.claim(op_peer(access), id, fingerprint);
    if (claim.kind == OpLedger::Kind::Owner) {
        out.commit.ledger = &ledger;
        out.commit.peer = op_peer(access);
        out.commit.id = id;
        out.commit.res = &res;
        return out;
    }
    if (claim.kind == OpLedger::Kind::Conflict) {
        send_json(res, 409, fail_body("EEXIST", "operation id was used for a different request"));
        out.handled = true;
        return out;
    }
    res.status = claim.status > 0 ? claim.status : 503;
    res.set_content(claim.body.empty() ? fail_body("EBUSY", "that change is still running").dump() : claim.body,
                    "application/json; charset=utf-8");
    out.handled = true;
    return out;
}

void register_llm_vfs_routes(httplib::Server& svr, LlmVfsHost host)
{
    if (!vfs_authority_valid(host.authority) || !host.authorize) {
        logger::warn("vfs routes are off: the node gave no usable authority");
        return;
    }
    const std::string authority = host.authority;
    const LlmVfsAuthorize authorize = host.authorize;
    const auto shared_roots = [provider = host.roots]() -> std::vector<SharedRoot> {
        return provider ? provider() : std::vector<SharedRoot>{};
    };
    const auto registry = std::make_shared<StoreRegistry>();
    const auto transfers = std::make_shared<TransferGate>(k_transfer_max, k_transfer_waiters);
    const auto ops = std::make_shared<OpLedger>();
    auto guard = [authorize](const httplib::Request& req, httplib::Response& res, LlmVfsAccess& access) {
        access = {};
        if (!authorize(req, res, access))
            return false;
        if (!access.full && !access.files) {
            res.status = 403;
            send_json(res, 403, fail_body("EACCES", "files scope is required"));
            return false;
        }
        return true;
    };

    svr.Get("/v1/vfs/mounts", [guard, shared_roots, authority](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        nlohmann::json mounts = nlohmann::json::array();
        for (const auto& root : visible_roots(shared_roots(), access)) {
            nlohmann::json can = can_json(access, root.name);
            if (root.searchable && (access.full || access.search || access.search_content))
                can.push_back("search");
            mounts.push_back({
                {"name", root.name},
                {"label", root.label.empty() ? root.name : root.label},
                {"uri", vfs_uri(authority, root.name, {})},
                {"host", authority},
                {"kind", "folder"},
                {"searchable", root.searchable},
                {"can", std::move(can)},
            });
        }
        send_json(res, 200, {{"ok", true}, {"mounts", std::move(mounts)}});
    });

    svr.Get("/v1/vfs/disk", [guard, shared_roots](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        Located loc;
        std::string err;
        if (!query_location(req, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        const SharedRoot* root = find_root(roots, loc.mount);
        if (!root) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        bool rel_ok = true;
        const std::string under = normalize_search_rel(loc.path, rel_ok);
        if (!rel_ok) {
            send_json(res, 400, fail_body("EINVAL", "path leaves the shared folder"));
            return;
        }
        std::error_code ec;
        std::filesystem::path start = canonical_abs(media::path::path_from_utf8(root->path), ec);
        if (ec || start.empty()) {
            send_json(res, 404, fail_body("ENOENT", "the shared folder is not available"));
            return;
        }
        const std::string root_key = fold_key(start);
        if (!under.empty())
            start /= media::path::path_from_utf8(under);
        start = canonical_abs(start, ec);
        if (ec || start.empty() || !key_inside(fold_key(start), root_key)) {
            send_json(res, 400, fail_body("EINVAL", "path leaves the shared folder"));
            return;
        }
        const media::fs::DiskInfo info = media::fs::disk_info(start);
        if (!info.ok) {
            send_json(res, 503, fail_body("EIO", info.error.empty() ? "the volume was not readable" : info.error));
            return;
        }
        send_json(res, 200, disk_json(loc.mount, under, info));
    });

    svr.Post("/v1/vfs/search", [guard, shared_roots, registry](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        Located loc;
        std::string err;
        if (!body_location(body, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        const SharedRoot* root = find_root(roots, loc.mount);
        if (!root) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        if (!root->searchable) {
            send_json(res, 403, fail_body("EGRANT", "this shared folder is not searchable"));
            return;
        }
        std::string mode = "name";
        if (body.contains("mode") && body["mode"].is_string())
            mode = body["mode"].get<std::string>();
        const bool grep = mode == "grep";
        if (!grep && mode != "name") {
            send_json(res, 400, fail_body("EINVAL", "mode is name or grep"));
            return;
        }
        if (grep) {
            if (!access.full && !access.search_content) {
                send_json(res, 403, fail_body("EGRANT", "content search is not granted"));
                return;
            }
        } else if (!access.full && !access.search && !access.search_content) {
            send_json(res, 403, fail_body("EGRANT", "search is not granted"));
            return;
        }
        std::string query;
        if (!json_string_field(body, "query", query, err, true)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        bool sensitive = false;
        bool whole = false;
        bool recursive = true;
        if (body.contains("case_sensitive") && body["case_sensitive"].is_boolean())
            sensitive = body["case_sensitive"].get<bool>();
        if (body.contains("whole_word") && body["whole_word"].is_boolean())
            whole = body["whole_word"].get<bool>();
        if (body.contains("regex") && body["regex"].is_boolean() && body["regex"].get<bool>()) {
            send_json(res, 400,
                      fail_body("EINVAL", "remote regex search is disabled; use a literal query"));
            return;
        }
        if (body.contains("recursive") && body["recursive"].is_boolean())
            recursive = body["recursive"].get<bool>();
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        int status = 200;
        nlohmann::json found =
            search_shared_folder(*store, *root, loc.path, query, grep, sensitive, whole, recursive,
                                 op_ctx(access), err, status);
        if (status != 200) {
            send_json(res, status, fail_body(status == 404 ? "ENOENT" : "EINVAL", err));
            return;
        }
        send_json(res, 200, found);
    });

    svr.Get("/v1/vfs/list", [guard, shared_roots, authority, registry](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        Located loc;
        std::string err;
        if (!query_location(req, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        std::size_t limit = k_list_default_limit;
        if (req.has_param("limit")) {
            try {
                const auto raw = std::stoll(req.get_param_value("limit"));
                if (raw < 0) {
                    send_json(res, 400, fail_body("EINVAL", "limit must be non-negative"));
                    return;
                }
                limit = raw == 0 ? k_list_default_limit
                                 : (std::min)(static_cast<std::size_t>(raw), k_list_default_limit);
            } catch (...) {
                send_json(res, 400, fail_body("EINVAL", "limit is not a number"));
                return;
            }
        }
        const std::string after = req.get_param_value("after");
        const std::string glob = req.get_param_value("glob");
        pm::vfs::ListDetail detail = pm::vfs::ListDetail::Details;
        if (req.has_param("detail")) {
            const auto d = req.get_param_value("detail");
            if (d == "basic")
                detail = pm::vfs::ListDetail::Basic;
            else if (d == "details" || d == "full")
                detail = pm::vfs::ListDetail::Details;
            else {
                send_json(res, 400, fail_body("EINVAL", "detail must be basic or details"));
                return;
            }
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        const auto listed =
            store->list(pm::vfs::Caller{}, loc.mount, loc.path, glob, limit, after, detail);
        if (listed.error) {
            send_store_error(res, listed.error);
            return;
        }
        nlohmann::json entries = nlohmann::json::array();
        for (const auto& node : listed.entries)
            entries.push_back(node_json(node));
        nlohmann::json body = {
            {"ok", true},
            {"mount", loc.mount},
            {"uri", vfs_uri(authority, loc.mount, loc.path)},
            {"can", can_json(access, loc.mount)},
            {"entries", std::move(entries)},
            {"total", listed.total},
        };
        if (!listed.snapshot.empty())
            body["snapshot"] = listed.snapshot;
        if (!listed.next.empty())
            body["next"] = listed.next;
        send_json(res, 200, body);
    });

    svr.Get("/v1/vfs/stat", [guard, shared_roots, registry](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        Located loc;
        std::string err;
        if (!query_location(req, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        const auto st = store->stat(pm::vfs::Caller{}, loc.mount, loc.path);
        if (st.error) {
            send_store_error(res, st.error);
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"node", node_json(st.node)}});
    });

    auto resolve_paths = [shared_roots, authority](
                             const LlmVfsAccess& access, const nlohmann::json& paths,
                             nlohmann::json& items, std::string& err) {
        if (!paths.is_array()) {
            err = "paths must be an array";
            return false;
        }
        if (paths.size() > 64) {
            err = "at most 64 paths";
            return false;
        }
        const auto roots = visible_roots(shared_roots(), access);
        for (const auto& row : paths) {
            if (!row.is_string()) {
                items.push_back({{"path", nullptr}, {"shared", false}, {"error", "path must be a string"}});
                continue;
            }
            items.push_back(resolve_item(row.get<std::string>(), roots, authority));
        }
        return true;
    };

    svr.Get("/v1/vfs/resolve", [guard, resolve_paths](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        const std::string path = req.get_param_value("path");
        if (path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            return;
        }
        nlohmann::json items = nlohmann::json::array();
        nlohmann::json batch = nlohmann::json::array();
        batch.push_back(path);
        std::string err;
        if (!resolve_paths(access, batch, items, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        send_json(res, 200, {{"ok", true}, {"item", items.empty() ? nlohmann::json::object() : items[0]}});
    });

    svr.Post("/v1/vfs/resolve", [guard, resolve_paths](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        nlohmann::json items = nlohmann::json::array();
        std::string err;
        const nlohmann::json paths = body.contains("paths") ? body["paths"] : nlohmann::json::array();
        if (!resolve_paths(access, paths, items, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        send_json(res, 200, {{"ok", true}, {"items", std::move(items)}});
    });

    svr.Get("/v1/vfs/read", [guard, shared_roots, authority, registry, transfers](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access))
            return;
        const std::string file = req.get_param_value("file");
        if (!file.empty()) {
            if (!absolute_request(file)) {
                send_json(res, 400, fail_body("EINVAL", "file must be an absolute path"));
                return;
            }
            const auto roots = visible_roots(shared_roots(), access);
            const auto hit = locate(file, roots, authority);
            if (!hit || hit->rel.empty()) {
                send_json(res, 404, fail_body("ENOENT", "not a shared file"));
                return;
            }
            send_shared_bytes(res, *registry, *transfers, roots, authority, hit->mount, hit->rel, access);
            return;
        }
        Located loc;
        std::string err;
        if (!query_location(req, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        send_shared_bytes(res, *registry, *transfers, visible_roots(shared_roots(), access), authority,
                          loc.mount, loc.path, access);
    });

    svr.Put("/v1/vfs/write",
            [guard, shared_roots, registry, transfers, ops](const httplib::Request& req, httplib::Response& res,
                                                      const httplib::ContentReader& content_reader) {
        auto drain = [&]() {
            if (!req.body.empty() || (!req.has_header("Content-Length")
                                      && !req.has_header("Transfer-Encoding")))
                return;
            // `false` aborts httplib's reader and rewrites res.status to 400;
            // it does not mean "discard this chunk". Consume without buffering.
            std::uint64_t left = k_vfs_write_max_bytes;
            bool exceeded = false;
            const auto discard = [&](const char*, std::size_t n) {
                if (n > left) {
                    exceeded = true;
                    return false;
                }
                left -= n;
                return true;
            };
            const bool complete = req.is_multipart_form_data()
                ? content_reader([](const auto&) { return true; }, discard)
                : content_reader(discard);
            if (!complete) {
                // Do not pair a transport/framing error with cached success JSON.
                const bool oversized = res.status == 413 || exceeded;
                send_json(res, oversized ? 413 : 400,
                          oversized ? fail_body("EFBIG", "write exceeds payload limit")
                                    : fail_body("EINVAL", "incomplete or invalid write body"));
                res.set_header("Connection", "close");
            }
        };
        LlmVfsAccess access;
        if (!guard(req, res, access) || !write_allowed(access, res)) {
            drain();
            return;
        }
        if (!req.has_header("Content-Length") && req.body.empty()) {
            send_json(res, 411, fail_body("EINVAL", "Content-Length required"));
            drain();
            return;
        }
        std::uint64_t size = 0;
        if (req.has_header("Content-Length")) {
            size = req.get_header_value_u64("Content-Length");
        } else {
            // Buffered body only when Content-Length was absent but bytes are
            // already in memory (tests). Streaming without length is rejected.
            size = req.body.size();
        }
        if (size > k_vfs_write_max_bytes) {
            send_json(res, 413, fail_body("EFBIG", "write is larger than 8 GiB"));
            drain();
            return;
        }
        Located loc;
        std::string err;
        if (!query_location(req, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            drain();
            return;
        }
        if (loc.path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            drain();
            return;
        }
        std::int64_t mtime_ms = 0;
        const bool create_only = req.has_param("create") && req.get_param_value("create") == "1";
        const bool has_if_size = req.has_param("if_size");
        const bool has_if_mtime = req.has_param("if_mtime");
        if (create_only && (has_if_size || has_if_mtime)) {
            send_json(res, 400,
                      fail_body("EINVAL", "create=1 cannot be combined with if_size/if_mtime"));
            drain();
            return;
        }
        if (has_if_size != has_if_mtime) {
            send_json(res, 400,
                      fail_body("EINVAL", "if_size and if_mtime must both be present"));
            drain();
            return;
        }
        if (!create_only && !(has_if_size && has_if_mtime)) {
            send_json(res, 400,
                      fail_body("EINVAL", "write requires create=1 or if_size and if_mtime"));
            drain();
            return;
        }
        pm::vfs::CommitGuard commit;
        if (create_only) {
            commit.condition = pm::vfs::CommitCondition::MustNotExist;
        } else if (has_if_size && has_if_mtime) {
            std::int64_t if_mtime = 0;
            if (!parse_mtime_ms(req.get_param_value("if_mtime"), if_mtime)) {
                send_json(res, 400, fail_body("EINVAL", "if_mtime must be a positive integer"));
                drain();
                return;
            }
            std::uint64_t if_size = 0;
            {
                const auto& text = req.get_param_value("if_size");
                errno = 0;
                char* end = nullptr;
                if (text.empty() || text.front() == '-' || text.front() == '+') {
                    send_json(res, 400, fail_body("EINVAL", "if_size must be an unsigned integer"));
                    drain();
                    return;
                }
                const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
                if (errno != 0 || end == text.c_str() || *end != '\0') {
                    send_json(res, 400, fail_body("EINVAL", "if_size must be an unsigned integer"));
                    drain();
                    return;
                }
                if_size = static_cast<std::uint64_t>(value);
            }
            commit.size = if_size;
            commit.mtime_ms = if_mtime;
            commit.condition = pm::vfs::CommitCondition::MustMatchVersion;
        }
        if (req.has_param("mtime") && !parse_mtime_ms(req.get_param_value("mtime"), mtime_ms)) {
            send_json(res, 400, fail_body("EINVAL", "mtime must be Unix milliseconds"));
            drain();
            return;
        }
        if (mtime_ms > 0)
            commit.apply_mtime_ms = mtime_ms;
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            drain();
            return;
        }
        if (!write_allowed(access, res, loc.mount)) {
            drain();
            return;
        }
        std::string fingerprint = "write\n" + loc.mount + "\n" + loc.path + "\n" + std::to_string(size);
        if (create_only)
            fingerprint += "\ncreate";
        else
            fingerprint += "\nreplace " + req.get_param_value("if_size") + " " + req.get_param_value("if_mtime");
        if (req.has_param("mtime"))
            fingerprint += "\nmtime " + req.get_param_value("mtime");
        const OpBegin op = begin_op(*ops, req, res, access, fingerprint);
        if (op.handled) {
            drain();
            return;
        }
        TransferGate::Slot slot(*transfers, k_transfer_wait_ms);
        if (!slot) {
            send_json(res, 503, fail_body("EBUSY", "too many transfers in progress"));
            drain();
            return;
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            drain();
            return;
        }
        bool reader_started = false;
        const auto written = store->write_stream(
            pm::vfs::Caller{}, loc.mount, loc.path, size,
            [&](const std::function<bool(const char*, std::size_t)>& accept) {
                if (size == 0)
                    return true;
                if (!req.body.empty()) {
                    // Rare buffered path: body already in memory.
                    if (req.body.size() != size)
                        return false;
                    return accept(req.body.data(), req.body.size());
                }
                reader_started = true;
                return content_reader([&](const char* data, size_t n) { return accept(data, n); });
            },
            op_ctx(access),
            commit);
        if (written.error) {
            send_store_error(res, written.error);
            if (!reader_started)
                drain();
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"node", node_json(written.node)}});
    });

    svr.Post("/v1/vfs/touch", [guard, shared_roots, registry, ops](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access) || !write_allowed(access, res))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        Located loc;
        std::string err;
        if (!body_location(body, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        if (loc.path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        if (!write_allowed(access, res, loc.mount))
            return;
        std::string touch_print = "touch\n" + loc.mount + "\n" + loc.path;
        if (body.contains("mtime"))
            touch_print += "\n" + body["mtime"].dump();
        const OpBegin op = begin_op(*ops, req, res, access, touch_print);
        if (op.handled)
            return;
        std::int64_t mtime_ms = 0;
        bool mtime_present = false;
        if (!json_mtime_ms(body, mtime_ms, mtime_present)) {
            send_json(res, 400, fail_body("EINVAL", "mtime must be Unix milliseconds"));
            return;
        }
        if (mtime_present) {
            const auto stamped = store->set_mtime(
                pm::vfs::Caller{}, loc.mount, loc.path, mtime_ms, op_ctx(access));
            if (stamped.error) {
                send_store_error(res, stamped.error);
                return;
            }
            send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"node", node_json(stamped.node)}});
            return;
        }
        const auto touched = store->touch(pm::vfs::Caller{}, loc.mount, loc.path, op_ctx(access));
        if (touched.error) {
            send_store_error(res, touched.error);
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"node", node_json(touched.node)}});
    });

    svr.Post("/v1/vfs/mkdir", [guard, shared_roots, registry, ops](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access) || !write_allowed(access, res))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        Located loc;
        std::string err;
        if (!body_location(body, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        if (loc.path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        if (!write_allowed(access, res, loc.mount))
            return;
        const OpBegin op = begin_op(*ops, req, res, access, "mkdir\n" + loc.mount + "\n" + loc.path);
        if (op.handled)
            return;
        const auto made = store->mkdir(pm::vfs::Caller{}, loc.mount, loc.path, op_ctx(access));
        if (made.error) {
            send_store_error(res, made.error);
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"node", node_json(made.node)}});
    });

    svr.Post("/v1/vfs/delete", [guard, shared_roots, registry, ops](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access) || !write_allowed(access, res))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        Located loc;
        std::string err;
        if (!body_location(body, loc, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, loc.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        if (!write_allowed(access, res, loc.mount))
            return;
        if (loc.path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            return;
        }
        bool recursive = false;
        if (!body_bool_field(body, "recursive", recursive, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        const OpBegin op = begin_op(
            *ops, req, res, access,
            std::string("delete\n") + loc.mount + "\n" + loc.path + (recursive ? "\nrecursive" : ""));
        if (op.handled)
            return;
        const auto removed =
            store->remove(pm::vfs::Caller{}, loc.mount, loc.path, recursive, op_ctx(access));
        if (removed) {
            send_store_error(res, removed);
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", loc.mount}, {"path", loc.path}});
    });

    svr.Post("/v1/vfs/move", [guard, shared_roots, registry, ops](const httplib::Request& req, httplib::Response& res) {
        LlmVfsAccess access;
        if (!guard(req, res, access) || !write_allowed(access, res))
            return;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
        } catch (const std::exception& ex) {
            send_json(res, 400, fail_body("EINVAL", ex.what()));
            return;
        }
        Located from;
        std::string err;
        if (!body_location(body, from, err)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        Located to;
        if (!json_string_field(body, "toMount", to.mount, err, true)
            || !json_string_field(body, "toPath", to.path, err, true)) {
            send_json(res, 400, fail_body("EINVAL", err));
            return;
        }
        if (from.path.empty()) {
            send_json(res, 400, fail_body("EINVAL", "path is required"));
            return;
        }
        const auto roots = visible_roots(shared_roots(), access);
        if (!find_root(roots, from.mount) || !find_root(roots, to.mount)) {
            send_json(res, 404, fail_body("ENOENT", "unknown mount"));
            return;
        }
        if (!write_allowed(access, res, from.mount) || !write_allowed(access, res, to.mount))
            return;
        const OpBegin op = begin_op(
            *ops, req, res, access,
            "move\n" + from.mount + "\n" + from.path + "\n" + to.mount + "\n" + to.path);
        if (op.handled)
            return;
        pm::vfs::Error open_err;
        const auto store = registry->get(roots, open_err);
        if (open_err || !store) {
            send_store_error(res, open_err);
            return;
        }
        const auto moved = store->relocate(pm::vfs::Caller{}, from.mount, from.path, to.mount, to.path,
                                           op_ctx(access));
        if (moved.error) {
            send_store_error(res, moved.error);
            return;
        }
        send_json(res, 200, {{"ok", true}, {"mount", to.mount}, {"node", node_json(moved.node)}});
    });
}

} // namespace media_cli
