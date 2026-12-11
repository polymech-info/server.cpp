#include "pm/node/vfs_backend.hpp"

#include <pm/node/phone_vfs_client.hpp>

#include <pm/vfs/store.hpp>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace {

[[nodiscard]] std::filesystem::path make_staging(pm::vfs::Error& err)
{
    try {
        const auto dir = std::filesystem::temp_directory_path();
        const auto staging = pm::vfs::make_cache_temp(dir);
        if (staging.empty()) {
            err = pm::vfs::Error::make("EIO", "could not create a staging path");
            return {};
        }
        return staging;
    } catch (const std::exception& ex) {
        err = pm::vfs::Error::make("EIO", ex.what());
        return {};
    } catch (...) {
        err = pm::vfs::Error::make("EIO", "could not create a staging path");
        return {};
    }
}

[[nodiscard]] std::string basename_of(std::string_view path)
{
    if (path.empty())
        return {};
    while (!path.empty() && (path.back() == '/' || path.back() == '\\'))
        path.remove_suffix(1);
    const auto slash = path.find_last_of("/\\");
    return slash == std::string_view::npos ? std::string(path) : std::string(path.substr(slash + 1));
}

[[nodiscard]] std::string join_child_path(std::string_view browse, std::string_view name)
{
    if (browse.empty())
        return std::string(name);
    std::string out(browse);
    out.push_back('/');
    out.append(name);
    return out;
}

[[nodiscard]] bool stopped(const pm::vfs::OperationContext& ctx)
{
    return ctx.should_stop();
}

[[nodiscard]] pm::vfs::Error phone_error(std::string_view fallback, const std::string& err)
{
    // Phone client currently flattens HTTP into text; keep common codes when present.
    if (err.find("EBUSY") != std::string::npos || err.find("too many transfers") != std::string::npos)
        return pm::vfs::Error::make("EBUSY", err);
    if (err.find("EFBIG") != std::string::npos || err.find("too large") != std::string::npos)
        return pm::vfs::Error::make("EFBIG", err);
    if (err.find("ENOENT") != std::string::npos || err.find("not found") != std::string::npos
        || err.find("Not found") != std::string::npos)
        return pm::vfs::Error::make("ENOENT", err);
    if (err.find("EEXIST") != std::string::npos || err.find("already exists") != std::string::npos
        || err.find("destination changed") != std::string::npos
        || err.find("409") != std::string::npos)
        return pm::vfs::Error::make("EEXIST", err);
    if (err.find("EACCES") != std::string::npos || err.find("403") != std::string::npos
        || err.find("401") != std::string::npos || err.find("refused") != std::string::npos)
        return pm::vfs::Error::make("EACCES", err);
    if (err.find("ECANCEL") != std::string::npos || err.find("cancel") != std::string::npos)
        return pm::vfs::Error::make("ECANCELED", err);
    return pm::vfs::Error::make("EIO", err.empty() ? std::string(fallback) : err);
}

[[nodiscard]] pm::vfs::OpResult from_phone_op(const pm::vfs::phone::OpResult& op)
{
    pm::vfs::OpResult out;
    if (!op.ok)
        out.error = phone_error("phone operation failed", op.err);
    return out;
}

/// Seekable phone reader: windowed HTTP Range fills, no full-file stage.
struct StreamingNodeRead final : pm::vfs::OpenedRead {
    std::string device;
    std::string browse_path;
    std::function<bool()> cancel;
    std::uint64_t pos = 0;
    std::vector<char> window;
    std::uint64_t window_base = 0;
    std::uint64_t sequential = 0;
    static constexpr std::uint64_t k_window_small = 256u * 1024u;
    static constexpr std::uint64_t k_window_large = 4u * 1024u * 1024u;
    /// Photos / thumbs: one Range for the whole object instead of 256 KiB chips.
    static constexpr std::uint64_t k_whole_file = 2u * 1024u * 1024u;

    [[nodiscard]] std::uint64_t next_window_cap(std::uint64_t prefer) const
    {
        if (size > 0 && size <= k_whole_file)
            return size;
        // Cover the caller's request at least; sequential copy grows to 4 MiB.
        const std::uint64_t base =
            sequential >= k_window_small ? k_window_large : k_window_small;
        return (std::max)(base, prefer);
    }

    bool do_seek(std::uint64_t offset)
    {
        if (offset > size)
            return false;
        if (offset != pos)
            sequential = 0;
        if (offset < window_base || offset >= window_base + window.size())
            window.clear();
        pos = offset;
        return true;
    }

    std::size_t do_read(void* buf, std::size_t n, pm::vfs::Error& err)
    {
        err = pm::vfs::Error::ok();
        if (!buf || n == 0)
            return 0;
        if (pos >= size)
            return 0;
        const std::uint64_t remain = size - pos;
        if (static_cast<std::uint64_t>(n) > remain)
            n = static_cast<std::size_t>(remain);

        std::size_t written = 0;
        auto* out = static_cast<char*>(buf);
        while (written < n) {
            if (pos < window_base || pos >= window_base + window.size()) {
                const std::uint64_t prefer =
                    static_cast<std::uint64_t>(n - written);
                const std::uint64_t want =
                    (std::min)(next_window_cap(prefer), size - pos);
                if (want == 0)
                    break;
                const auto got = pm::vfs::phone::read_range(
                    device, browse_path, pos, pos + want - 1, cancel);
                if (!got.ok) {
                    err = phone_error("phone range read failed", got.err);
                    // Propagate error even if some prior window bytes were copied.
                    return written;
                }
                if (got.body.size() > want) {
                    err = pm::vfs::Error::make("EIO", "phone range returned too many bytes");
                    return written;
                }
                window = std::move(got.body);
                window_base = pos;
                if (window.empty())
                    break;
            }
            const std::size_t win_off =
                static_cast<std::size_t>(pos - window_base);
            const std::size_t avail = window.size() - win_off;
            const std::size_t take = (std::min)(n - written, avail);
            std::memcpy(out + written, window.data() + win_off, take);
            written += take;
            pos += take;
            sequential += take;
        }
        return written;
    }
};

class NodeVfsBackend final : public pm::vfs::Backend {
public:
    [[nodiscard]] std::string_view name() const noexcept override { return "node"; }

    [[nodiscard]] bool accepts(const pm::vfs::Location& loc) const override
    {
        return loc.scheme == "vfs" && pm::vfs::phone::client_authority(loc.authority);
    }

    [[nodiscard]] pm::vfs::Capabilities capabilities(const pm::vfs::Location& loc) override
    {
        // Supported by this backend implementation. Effective mount grants come
        // from list()/can — a peer may still be read-only.
        pm::vfs::Capabilities caps;
        caps.list = true;
        caps.stat = true;
        caps.read = true;
        if (loc.path.empty()) {
            // Device root is browse-only (mount names).
            return caps;
        }
        caps.write = true;
        caps.mkdir = true;
        caps.touch = true;
        caps.remove = true;
        caps.relocate = true;
        return caps;
    }

    [[nodiscard]] pm::vfs::ListResult list(const pm::vfs::Location& loc,
                                           const pm::vfs::OperationContext& ctx) override
    {
        pm::vfs::ListResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        const std::string& device = loc.authority;
        const std::string& browse_path = loc.path;

        if (browse_path.empty()) {
            const auto mounts = pm::vfs::phone::mounts(device);
            if (!mounts.ok) {
                out.error = phone_error("Unable to list this phone.", mounts.err);
                return out;
            }
            out.can = {"list", "stat"};
            for (const auto& mount : mounts.mounts) {
                if (stopped(ctx)) {
                    out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
                    out.entries.clear();
                    return out;
                }
                pm::vfs::Node node;
                node.name = mount.name;
                node.type = "dir";
                node.metadata_valid = pm::vfs::META_TYPE;
                out.entries.push_back(std::move(node));
            }
            return out;
        }

        pm::vfs::phone::ListOptions opts;
        opts.detail = "details";
        std::string snapshot;
        std::size_t expected = 0;
        for (int page = 0; page < 10000; ++page) {
            if (stopped(ctx)) {
                out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
                out.entries.clear();
                return out;
            }
            const auto listed = pm::vfs::phone::list(device, browse_path, opts);
            if (!listed.ok) {
                out.error = phone_error("Unable to list this phone folder.", listed.err);
                out.entries.clear();
                return out;
            }
            if (snapshot.empty())
                snapshot = listed.snapshot;
            else if (!listed.snapshot.empty() && listed.snapshot != snapshot) {
                out.error = pm::vfs::Error::make("EIO", "the scan did not finish");
                out.entries.clear();
                return out;
            }
            if (page == 0)
                out.can = listed.can;
            if (listed.total > 0)
                expected = listed.total;
            for (const auto& entry : listed.entries) {
                pm::vfs::Node node;
                node.name = entry.name;
                node.path = join_child_path(browse_path, entry.name);
                node.type = entry.is_dir ? "dir" : "file";
                node.metadata_valid = pm::vfs::META_TYPE;
                if (entry.size_known) {
                    node.size = entry.size;
                    node.metadata_valid |= pm::vfs::META_SIZE;
                }
                if (entry.mtime_known) {
                    node.mtime = entry.mtime_ms;
                    node.metadata_valid |= pm::vfs::META_MTIME;
                }
                if (!entry.mime.empty()) {
                    node.mime = entry.mime;
                    node.metadata_valid |= pm::vfs::META_MIME;
                }
                out.entries.push_back(std::move(node));
            }
            if (listed.next.empty()) {
                if (expected > 0 && out.entries.size() != expected) {
                    out.error = pm::vfs::Error::make("EIO", "the scan did not finish");
                    out.entries.clear();
                    return out;
                }
                out.snapshot = snapshot;
                return out;
            }
            if (listed.next == opts.after) {
                out.error = pm::vfs::Error::make("EIO", "the scan did not finish");
                out.entries.clear();
                return out;
            }
            opts.after = listed.next;
        }
        out.error = pm::vfs::Error::make("EIO", "the scan did not finish");
        out.entries.clear();
        return out;
    }

    [[nodiscard]] pm::vfs::NodeResult stat(const pm::vfs::Location& loc,
                                           const pm::vfs::OperationContext& ctx) override
    {
        pm::vfs::NodeResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        if (loc.path.empty()) {
            // Virtual peer root: mount list only. Existence is "peer known".
            const auto mounts = pm::vfs::phone::mounts(loc.authority);
            if (!mounts.ok) {
                out.error = phone_error("Unable to reach this phone.", mounts.err);
                return out;
            }
            out.node.type = "dir";
            out.node.name = loc.authority;
            out.node.path = {};
            out.node.metadata_valid = pm::vfs::META_TYPE;
            return out;
        }

        const auto st = pm::vfs::phone::stat(loc.authority, loc.path);
        if (!st.ok) {
            out.error = phone_error("Unable to stat this phone path.", st.err);
            return out;
        }
        // Absent is a successful stat. Copy treats an error here as a failed
        // transfer, so a new destination file never gets written.
        if (!st.exists)
            return out;

        out.node.type = st.is_dir ? "dir" : "file";
        out.node.name = basename_of(loc.path);
        out.node.path = loc.path;
        out.node.size = st.size;
        out.node.metadata_valid = pm::vfs::META_TYPE | pm::vfs::META_SIZE;
        if (st.mtime_known && st.mtime_ms > 0) {
            out.node.mtime = st.mtime_ms;
            out.node.metadata_valid |= pm::vfs::META_MTIME;
        }
        return out;
    }

    [[nodiscard]] pm::vfs::MaterializeResult materialize(const pm::vfs::Location& loc,
                                                         const pm::vfs::OperationContext& ctx) override
    {
        // Full sequential GET into a cache file. Prefer open_read for streaming.
        pm::vfs::MaterializeResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        if (loc.path.empty()) {
            out.error = pm::vfs::Error::make("EISDIR", "cannot materialize a phone folder root");
            return out;
        }

        const auto st = pm::vfs::phone::stat(loc.authority, loc.path);
        if (!st.ok) {
            out.error = phone_error("Unable to stat this phone path.", st.err);
            return out;
        }
        if (!st.exists) {
            out.error = pm::vfs::Error::make("ENOENT", "phone path does not exist");
            return out;
        }
        if (st.is_dir) {
            out.error = pm::vfs::Error::make("EISDIR", "cannot materialize a phone directory");
            return out;
        }

        pm::vfs::Error stage_err;
        const auto staging = make_staging(stage_err);
        if (staging.empty() || stage_err) {
            out.error = stage_err ? stage_err
                                  : pm::vfs::Error::make("EIO", "could not create a staging path");
            return out;
        }

        pm::vfs::phone::ReadOptions read_opts;
        read_opts.expected_size = st.size;
        if (ctx.cancelled)
            read_opts.cancel = ctx.cancelled;
        if (ctx.on_progress)
            read_opts.on_progress = ctx.on_progress;
        const auto dl =
            pm::vfs::phone::read_to_file(loc.authority, loc.path, staging, std::move(read_opts));
        if (!dl.ok) {
            std::error_code ec;
            std::filesystem::remove(staging, ec);
            out.error = phone_error("Unable to download this phone file.", dl.err);
            return out;
        }

        std::error_code ec;
        const auto on_disk = std::filesystem::file_size(staging, ec);
        auto staged = std::make_shared<pm::vfs::MaterializedFile>();
        staged->path = staging;
        staged->ephemeral = true;
        staged->size = ec ? st.size : on_disk;
        staged->node.type = "file";
        staged->node.name = basename_of(loc.path);
        staged->node.path = loc.path;
        staged->node.size = staged->size;
        staged->node.metadata_valid = pm::vfs::META_TYPE | pm::vfs::META_SIZE;
        out.file = std::move(staged);
        return out;
    }

    [[nodiscard]] pm::vfs::OpenReadResult open_read(const pm::vfs::Location& loc,
                                                    const pm::vfs::OperationContext& ctx) override
    {
        // Streaming Range windows — first byte without staging the whole object.
        // Callers that need a filesystem path use materialize() / read_to_file.
        pm::vfs::OpenReadResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        if (loc.path.empty()) {
            out.error = pm::vfs::Error::make("EISDIR", "cannot open a phone folder root for read");
            return out;
        }

        std::uint64_t file_size = 0;
        std::int64_t mtime_ms = 0;
        bool mtime_known = false;
        if (ctx.known_size) {
            // Drive Session already listed/opened with size — skip a round-trip.
            file_size = *ctx.known_size;
            if (ctx.known_mtime_ms) {
                mtime_ms = *ctx.known_mtime_ms;
                mtime_known = true;
            }
        } else {
            const auto st = pm::vfs::phone::stat(loc.authority, loc.path);
            if (!st.ok) {
                out.error = phone_error("Unable to stat this phone path.", st.err);
                return out;
            }
            if (!st.exists) {
                out.error = pm::vfs::Error::make("ENOENT", "phone path does not exist");
                return out;
            }
            if (st.is_dir) {
                out.error = pm::vfs::Error::make("EISDIR", "cannot open a phone directory for read");
                return out;
            }
            file_size = st.size;
            if (st.mtime_known) {
                mtime_ms = st.mtime_ms;
                mtime_known = true;
            }
        }

        auto opened = std::make_shared<StreamingNodeRead>();
        opened->device = loc.authority;
        opened->browse_path = loc.path;
        if (ctx.cancelled)
            opened->cancel = ctx.cancelled;
        opened->size = file_size;
        opened->node.type = "file";
        opened->node.name = basename_of(loc.path);
        opened->node.path = loc.path;
        opened->node.size = file_size;
        opened->node.metadata_valid = pm::vfs::META_TYPE | pm::vfs::META_SIZE;
        if (mtime_known) {
            opened->node.mtime = mtime_ms;
            opened->node.metadata_valid |= pm::vfs::META_MTIME;
        }
        StreamingNodeRead* raw = opened.get();
        opened->on_seek = [raw](std::uint64_t offset) { return raw->do_seek(offset); };
        opened->on_read = [raw](void* buf, std::size_t n, pm::vfs::Error& err) {
            return raw->do_read(buf, n, err);
        };
        out.file = std::move(opened);
        return out;
    }

    [[nodiscard]] pm::vfs::OpResult open_write(const pm::vfs::Location& loc,
                                               const pm::vfs::WriteOptions& opts,
                                               std::string_view bytes,
                                               const pm::vfs::OperationContext& ctx) override
    {
        pm::vfs::OpResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        const bool match = opts.if_size.has_value() && opts.if_mtime_ms.has_value();
        if ((opts.if_size.has_value()) != (opts.if_mtime_ms.has_value())) {
            out.error = pm::vfs::Error::make("EINVAL", "if_size and if_mtime must both be set");
            return out;
        }
        if (opts.exclusive && match) {
            out.error = pm::vfs::Error::make("EINVAL", "exclusive create cannot use if_size/if_mtime");
            return out;
        }
        // Drive Flush→commit: stream the local stage (supports >8 MiB + conditional replace).
        if (!opts.stage_path.empty()) {
            if (opts.overwrite && !opts.exclusive && !match) {
                out.error = pm::vfs::Error::make(
                    "EACCES", "phone overwrite requires if_size+if_mtime");
                return out;
            }
            return from_phone_op(pm::vfs::phone::write_file(
                loc.authority, loc.path, std::filesystem::path(opts.stage_path), {}, {}, 0,
                opts.exclusive, match, match ? *opts.if_size : 0,
                match ? *opts.if_mtime_ms : 0, opts.operation_id));
        }
        if (bytes.size() > pm::vfs::phone::k_max_write_memory) {
            out.error = pm::vfs::Error::make("EFBIG", "Phone in-memory write is larger than 8 MiB.");
            return out;
        }
        if (!opts.overwrite && !opts.exclusive) {
            // Default: refuse clobber when the peer already has the path.
            const auto st = pm::vfs::phone::stat(loc.authority, loc.path);
            if (st.ok && st.exists) {
                out.error = pm::vfs::Error::make("EEXIST", "phone path already exists");
                return out;
            }
        }
        if (opts.overwrite && !opts.exclusive && !match) {
            out.error = pm::vfs::Error::make("EACCES", "phone overwrite requires if_size+if_mtime");
            return out;
        }
        // Small in-memory path — still honors create-only; conditional via write_file temp.
        if (opts.exclusive || match) {
            pm::vfs::Error stage_err;
            const auto staging = make_staging(stage_err);
            if (stage_err || staging.empty()) {
                out.error = stage_err ? stage_err
                                      : pm::vfs::Error::make("EIO", "could not stage write");
                return out;
            }
            {
                std::ofstream outf(staging, std::ios::binary | std::ios::trunc);
                if (!outf) {
                    std::error_code ec;
                    std::filesystem::remove(staging, ec);
                    out.error = pm::vfs::Error::make("EIO", "could not write stage");
                    return out;
                }
                if (!bytes.empty())
                    outf.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            }
            auto committed = from_phone_op(pm::vfs::phone::write_file(
                loc.authority, loc.path, staging, {}, {}, 0, opts.exclusive, match,
                match ? *opts.if_size : 0, match ? *opts.if_mtime_ms : 0, opts.operation_id));
            std::error_code ec;
            std::filesystem::remove(staging, ec);
            return committed;
        }
        return from_phone_op(pm::vfs::phone::write_bytes(loc.authority, loc.path, bytes.data(),
                                                         bytes.size(), opts.operation_id));
    }

    [[nodiscard]] pm::vfs::OpResult mkdir(const pm::vfs::Location& loc,
                                          const pm::vfs::OperationContext& ctx) override
    {
        if (stopped(ctx)) {
            pm::vfs::OpResult out;
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        return from_phone_op(pm::vfs::phone::mkdir(loc.authority, loc.path));
    }

    [[nodiscard]] pm::vfs::OpResult touch(const pm::vfs::Location& loc,
                                          const pm::vfs::OperationContext& ctx) override
    {
        if (stopped(ctx)) {
            pm::vfs::OpResult out;
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        return from_phone_op(pm::vfs::phone::touch(loc.authority, loc.path));
    }

    [[nodiscard]] pm::vfs::OpResult remove(const pm::vfs::Location& loc, bool recursive,
                                           const pm::vfs::OperationContext& ctx) override
    {
        if (stopped(ctx)) {
            pm::vfs::OpResult out;
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        return from_phone_op(pm::vfs::phone::remove(loc.authority, loc.path, recursive));
    }

    [[nodiscard]] pm::vfs::OpResult relocate(const pm::vfs::Location& from,
                                             const pm::vfs::Location& to,
                                             const pm::vfs::OperationContext& ctx) override
    {
        pm::vfs::OpResult out;
        if (stopped(ctx)) {
            out.error = pm::vfs::Error::make("ECANCELED", "cancelled");
            return out;
        }
        if (from.scheme != to.scheme || from.scheme != "vfs") {
            out.error = pm::vfs::Error::make("EXDEV", "cross-scheme relocate not supported");
            return out;
        }
        if (from.authority != to.authority) {
            out.error = pm::vfs::Error::make("EXDEV", "cross-device relocate not supported");
            return out;
        }
        if (!pm::vfs::phone::client_authority(from.authority)
            || !pm::vfs::phone::client_authority(to.authority)) {
            out.error = pm::vfs::Error::make("EXDEV", "relocate requires phone authorities");
            return out;
        }
        return from_phone_op(pm::vfs::phone::move(from.authority, from.path, to.path));
    }
};

} // namespace

void pm::node::register_vfs_backend(pm::vfs::Runtime& runtime)
{
    static std::mutex mu;
    std::lock_guard lock(mu);
    for (const auto& backend : runtime.backends().all()) {
        if (backend && backend->name() == "node")
            return;
    }
    runtime.backends().add(std::make_shared<NodeVfsBackend>());
}
