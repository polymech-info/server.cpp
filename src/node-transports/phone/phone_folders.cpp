// Shared folders: bookmarks, the mount name each one is published under,
// and the peer grants that name those mounts.
//
// A folder is published under a stable mount name. A name that was ever
// published is retired when its folder stops being shared, so a grant that
// still names it can never reach a different folder later.

#include "pm/node/phone_vfs.hpp"

#include "core/settings_portable.hpp"
#include "core/settings_store.hpp"
#include "pm/server/shared_folder.hpp"

#include "phone_internal.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

using media::settings::BookmarkItem;

// ---- settings document

Result<nlohmann::json> read_settings(const std::string& profile)
{
    nlohmann::json doc;
    std::string err;
    if (!media::portable_settings::read_settings_at(profile, doc, err))
        return fail(std::move(err));
    return Result<nlohmann::json>(std::move(doc));
}

/// `bookmarks.items`, or null when the document has no such list.
template <class Json>
Json* bookmark_items(Json& doc)
{
    if (!doc.contains("bookmarks") || !doc["bookmarks"].is_object())
        return nullptr;
    auto& marks = doc["bookmarks"];
    if (!marks.contains("items") || !marks["items"].is_array())
        return nullptr;
    return &marks["items"];
}

bool flag_set(const nlohmann::json& el, const char* key)
{
    return el.contains(key) && el[key].is_boolean() && el[key].get<bool>();
}

std::vector<BookmarkItem> bookmark_rows(const nlohmann::json& doc)
{
    std::vector<BookmarkItem> rows;
    const nlohmann::json* items = bookmark_items(doc);
    if (!items)
        return rows;
    for (const auto& el : *items) {
        BookmarkItem item;
        item.kind = json_string(el, "kind");
        item.path = json_string(el, "path");
        if (item.kind.empty() || item.path.empty())
            continue;
        item.node_kind = json_string(el, "node_kind");
        item.label = json_string(el, "label");
        item.mount = json_string(el, "mount");
        item.searchable = flag_set(el, "searchable");
        item.share = flag_set(el, "share");
        rows.push_back(std::move(item));
    }
    return rows;
}

/// When settings.json was last written. Two stamps are equal when neither
/// file exists, or both exist with the same time.
struct SettingsStamp {
    bool present = false;
    std::filesystem::file_time_type time{};

    [[nodiscard]] static SettingsStamp of(const std::filesystem::path& file)
    {
        SettingsStamp stamp;
        std::error_code ec;
        if (!std::filesystem::exists(file, ec) || ec)
            return stamp;
        stamp.time = std::filesystem::last_write_time(file, ec);
        stamp.present = !ec;
        return stamp;
    }

    [[nodiscard]] bool operator==(const SettingsStamp& other) const
    {
        return present == other.present && (!present || time == other.time);
    }
};

// ---- which folders may be published

enum class Shareable {
    Yes,
    /// Not an absolute path to a directory on this phone.
    NotAFolder,
    NoProfile,
    /// The app data directory, or a parent of the Tanit profile.
    AppProfile,
};

bool folder_contains(const std::filesystem::path& parent, const std::filesystem::path& child)
{
    const auto rel = child.lexically_normal().lexically_relative(parent.lexically_normal());
    if (rel.empty())
        return false;
    if (rel == ".")
        return true;
    // A path is not a range the algorithms accept on every toolchain.
    for (const auto& part : rel) {
        if (part == "..")
            return false;
    }
    return true;
}

bool plain_absolute_path(const std::string& path)
{
    if (path.empty() || path[0] != '/')
        return false;
    for (const char* bad : {"\\", "://", "//", "/../"}) {
        if (path.find(bad) != std::string::npos)
            return false;
    }
    if (path.find('\0') != std::string::npos)
        return false;
    return !(path.size() >= 3 && path.compare(path.size() - 3, 3, "/..") == 0);
}

/// The Tanit profile itself, and folders inside it, may be published.
/// A parent of the profile, and the rest of the app data directory, may not.
Shareable shareable(const std::string& profile, const std::string& path)
{
    if (!plain_absolute_path(path))
        return Shareable::NotAFolder;
    std::error_code ec;
    const auto folder = std::filesystem::weakly_canonical(std::filesystem::path(path), ec);
    if (ec || !std::filesystem::is_directory(folder, ec) || ec)
        return Shareable::NotAFolder;
    const auto root = std::filesystem::weakly_canonical(std::filesystem::path(profile), ec);
    if (ec)
        return Shareable::NoProfile;
    if (folder_contains(root, folder))
        return Shareable::Yes;

    // `<app data>/files/<profile>` guards the app data directory. Any other
    // layout guards the profile's parent.
    std::filesystem::path guarded = root;
    if (root.has_parent_path()) {
        const auto parent = root.parent_path();
        guarded = parent.filename() == "files" && parent.has_parent_path() ? parent.parent_path() : parent;
    }
    if (folder_contains(folder, root) || folder_contains(guarded, folder) || folder_contains(folder, guarded))
        return Shareable::AppProfile;
    return Shareable::Yes;
}

Result<void> require_shareable(const std::string& profile, const std::string& path)
{
    switch (shareable(profile, path)) {
    case Shareable::Yes:        return {};
    case Shareable::NotAFolder: return fail("choose a folder on this phone");
    case Shareable::NoProfile:  return fail("no profile");
    case Shareable::AppProfile: return fail("the application profile cannot be shared");
    }
    return fail("choose a folder on this phone");
}

/// Published roots of a settings document. A folder that vanished stays
/// listed; a folder that guards the app profile does not.
std::vector<media_cli::VfsRoot> roots_from_doc(const std::string& profile, const nlohmann::json& doc)
{
    std::vector<BookmarkItem> rows = bookmark_rows(doc);
    std::erase_if(rows, [&](const BookmarkItem& row) {
        return row.share && shareable(profile, row.path) == Shareable::AppProfile;
    });
    return pm::server::vfs_roots_from_bookmarks(rows);
}

// ---- mount names

bool mount_token_ok(const std::string& name)
{
    if (name.empty() || name.size() > 64)
        return false;
    const auto alnum = [](unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(static_cast<unsigned char>(name.front())))
        return false;
    return std::ranges::all_of(name, [&](unsigned char c) {
        return alnum(c) || c == '.' || c == '_' || c == '-';
    });
}

/// `f` plus 32 hex: a name this host made up because the label was taken.
bool generated_mount_id(const std::string& name)
{
    if (name.size() != 33 || name.front() != 'f')
        return false;
    return std::all_of(name.begin() + 1, name.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

std::string fresh_mount_id(const std::set<std::string>& used)
{
    for (int attempt = 0; attempt < 8; ++attempt) {
        const auto hex = random_hex(16);
        if (!hex)
            break;
        std::string name = "f" + *hex;
        if (!used.count(name))
            return name;
    }
    return "f0";
}

bool mount_is_retired(const nlohmann::json& doc, const std::string& name)
{
    if (!doc.contains("retired_mounts") || !doc["retired_mounts"].is_array())
        return false;
    const nlohmann::json& retired = doc["retired_mounts"];
    return std::any_of(retired.begin(), retired.end(), [&](const nlohmann::json& el) {
        return el.is_string() && el.get<std::string>() == name;
    });
}

void retire_mount(nlohmann::json& doc, const std::string& name)
{
    if (!mount_token_ok(name) || mount_is_retired(doc, name))
        return;
    if (!doc.contains("retired_mounts") || !doc["retired_mounts"].is_array())
        doc["retired_mounts"] = nlohmann::json::array();
    doc["retired_mounts"].push_back(name);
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

/// Every name a new folder must not take: retired ones and ones in use.
std::set<std::string> taken_mount_ids(const nlohmann::json& doc)
{
    std::set<std::string> used;
    if (doc.contains("retired_mounts") && doc["retired_mounts"].is_array()) {
        for (const auto& el : doc["retired_mounts"]) {
            if (el.is_string())
                used.insert(el.get<std::string>());
        }
    }
    if (const nlohmann::json* items = bookmark_items(doc)) {
        for (const auto& el : *items) {
            if (el.is_object() && el.contains("mount") && el["mount"].is_string())
                used.insert(el["mount"].get<std::string>());
        }
    }
    return used;
}

/// A grant that still names @p from is moved to @p to by `follow_mount_renames`.
void record_mount_rename(nlohmann::json& doc, const std::string& from, const std::string& to)
{
    if (!doc.contains("mount_renames") || !doc["mount_renames"].is_object())
        doc["mount_renames"] = nlohmann::json::object();
    doc["mount_renames"][from] = to;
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

std::string path_leaf(const std::string& path)
{
    const auto slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

enum class RetiredNames {
    /// A retired name stays unavailable. This is every new share.
    Reserved,
    /// A generated hash is being renamed back to its folder label, which was
    /// retired when the hash replaced it.
    Reusable,
};

/// The folder label as a mount name, then `label-2` … `label-999`, then a hash.
std::string named_mount_id(const nlohmann::json& doc, const std::string& label, const std::string& path,
                           const std::set<std::string>& used, RetiredNames retired_names)
{
    const bool reuse_retired = retired_names == RetiredNames::Reusable;
    const auto taken = [&](const std::string& name) {
        const bool retired = mount_is_retired(doc, name);
        // `used` also lists retired names. Those stay free when reuse is allowed.
        if (used.count(name) && !(reuse_retired && retired))
            return true;
        return !reuse_retired && retired;
    };
    const std::string base = pm::server::vfs_mount_token(label.empty() ? path_leaf(path) : label);
    if (!taken(base))
        return base;
    for (int n = 2; n < 1000; ++n) {
        const std::string next = base + "-" + std::to_string(n);
        if (!taken(next) && mount_token_ok(next))
            return next;
    }
    return fresh_mount_id(used);
}

/// Repairs the shared rows of a settings document: writes a stable mount name
/// where one is missing, replaces a generated hash with the folder label, and
/// turns off a folder that may not be shared. True when @p doc changed.
bool freeze_folder_rows(const std::string& profile, nlohmann::json& doc)
{
    nlohmann::json* items = bookmark_items(doc);
    if (!items)
        return false;
    std::set<std::string> taken = taken_mount_ids(doc);
    std::set<std::string> seen;
    bool changed = false;
    for (auto& el : *items) {
        if (!el.is_object() || !el.contains("path") || !el["path"].is_string() || !flag_set(el, "share"))
            continue;
        const std::string path = el["path"].get<std::string>();
        const std::string stored = json_string(el, "mount");
        const bool named = mount_token_ok(stored);
        const std::string current = named ? stored : std::string{};
        const bool generated = generated_mount_id(current);
        // A readable id stays. A generated hash is renamed to the folder label.
        const bool keep = named && !generated && !mount_is_retired(doc, current) && seen.insert(current).second;
        if (!keep) {
            // A duplicate still belongs to the first row. Keep that name reserved.
            if (named && seen.find(current) == seen.end())
                taken.erase(current);
            const std::string picked = named_mount_id(
                doc, json_string(el, "label"), path, taken,
                generated ? RetiredNames::Reusable : RetiredNames::Reserved);
            if (generated && picked != current) {
                retire_mount(doc, current);
                unretire_mount(doc, picked);
                record_mount_rename(doc, current, picked);
            }
            el["mount"] = picked;
            taken.insert(picked);
            seen.insert(picked);
            changed = true;
        }
        if (shareable(profile, path) == Shareable::AppProfile) {
            retire_mount(doc, json_string(el, "mount"));
            el.erase("mount");
            el["share"] = false;
            changed = true;
        }
    }
    return changed;
}

// ---- grants that name mounts

/// The folders one peer may read and may write.
struct FolderAccess {
    std::vector<std::string> reads;
    std::vector<std::string> writes;

    void drop(const std::string& mount)
    {
        std::erase(reads, mount);
        std::erase(writes, mount);
    }
};

/// The folders a restricted grant lists. A folder listed at both levels is writable.
FolderAccess restricted_folders(const pm::lan::Grant& grant)
{
    std::map<std::string, std::string> level_of;
    for (const MountLevel& row : listed_mounts(grant)) {
        if (row.level == "write" || !level_of.count(row.mount))
            level_of[row.mount] = row.level;
    }
    FolderAccess access;
    for (const auto& [mount, level] : level_of)
        (level == "write" ? access.writes : access.reads).push_back(mount);
    return access;
}

bool restricted(const pm::lan::Grant& grant)
{
    return pm::lan::grant_resource_policy(grant, pm::lan::k_cap_vfs) == pm::lan::ResourcePolicy::Restricted;
}

/// What @p grant reaches today. An unrestricted grant reaches every published folder.
FolderAccess folder_access(const pm::lan::Grant& grant, const std::vector<std::string>& published)
{
    if (restricted(grant))
        return restricted_folders(grant);
    FolderAccess access;
    if (grant.vfs == pm::lan::VfsGrant::Write)
        access.writes = published;
    else if (grant.vfs == pm::lan::VfsGrant::Read)
        access.reads = published;
    return access;
}

/// Replaces renamed mounts in @p names. True when any name changed.
bool follow_renames(std::vector<std::string>& names, const std::map<std::string, std::string>& renamed)
{
    bool changed = false;
    for (auto& name : names) {
        const auto to = renamed.find(name);
        if (to == renamed.end() || to->second == name)
            continue;
        name = to->second;
        changed = true;
    }
    return changed;
}

/// Restricted grants still name the previous hash after a rename. Unrestricted
/// grants keep seeing every published folder and are left alone.
/// False when a grant could not be moved; the roots are then not trusted.
bool follow_mount_renames(const std::string& profile, const std::map<std::string, std::string>& renamed)
{
    if (renamed.empty())
        return true;
    const pm::lan::PairStore store(pair_file(profile));
    std::vector<pm::lan::Peer> peers;
    std::string err;
    if (!store.load(peers, err)) {
        note(true, "[phone-vfs] " + err);
        return false;
    }
    for (const auto& peer : peers) {
        if (peer.trust != pm::lan::Trust::Paired || !restricted(peer.allow_peer))
            continue;
        FolderAccess access = restricted_folders(peer.allow_peer);
        const bool reads_moved = follow_renames(access.reads, renamed);
        const bool writes_moved = follow_renames(access.writes, renamed);
        if (!reads_moved && !writes_moved)
            continue;
        pm::lan::Peer saved;
        if (!store.set_vfs_folders(peer.id, access.reads, access.writes, saved, err, peer.allow_peer.revision)) {
            note(true, "[phone-vfs] " + err);
            return false;
        }
        note(false, "[phone-vfs] renamed mounts peer=" + peer.id
                        + " folders=" + std::to_string(access.reads.size() + access.writes.size()));
    }
    return true;
}

// ---- published roots, cached

/// The roots last read from settings.json, valid while its stamp is unchanged.
struct RootSnap {
    std::mutex mu;
    std::string profile;
    SettingsStamp stamp;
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
    RootSnap& snap = root_snap();
    std::lock_guard<std::mutex> lock(snap.mu);
    snap.good = false;
    snap.stamp = SettingsStamp{};
}

// ---- publishing one folder

enum class Publish { Share, Unshare };

struct FolderEdit {
    std::string path;
    /// Empty keeps the label the bookmark already has.
    std::string label;
    Publish publish = Publish::Share;
};

/// Applies @p edit to the bookmark row for its path, inside one settings edit.
/// False when there is nothing to write: unsharing a folder that has no row.
bool apply_folder_edit(const std::string& profile, nlohmann::json& doc, const FolderEdit& edit)
{
    const bool share = edit.publish == Publish::Share;
    if (!doc.contains("bookmarks") || !doc["bookmarks"].is_object())
        doc["bookmarks"] = {{"version", 1}, {"items", nlohmann::json::array()}};
    if (!doc["bookmarks"].contains("items") || !doc["bookmarks"]["items"].is_array())
        doc["bookmarks"]["items"] = nlohmann::json::array();
    freeze_folder_rows(profile, doc);

    std::set<std::string> used = taken_mount_ids(doc);
    for (const auto& root : pm::server::vfs_roots_from_bookmarks(bookmark_rows(doc)))
        used.insert(root.name);

    auto& items = doc["bookmarks"]["items"];
    const auto row = std::find_if(items.begin(), items.end(), [&](const nlohmann::json& el) {
        return el.is_object() && el.contains("path") && el["path"].is_string()
               && el["path"].get<std::string>() == edit.path;
    });
    if (row == items.end()) {
        if (!share)
            return false;
        const std::string shown = edit.label.empty() ? "Folder" : edit.label;
        items.push_back({
            {"kind", "node"},
            {"node_kind", "folder"},
            {"path", edit.path},
            {"label", shown},
            {"mount", named_mount_id(doc, shown, edit.path, used, RetiredNames::Reserved)},
            {"searchable", false},
            {"share", true},
        });
        return true;
    }

    nlohmann::json& el = *row;
    const bool was_shared = flag_set(el, "share");
    el["kind"] = "node";
    el["node_kind"] = "folder";
    if (!edit.label.empty())
        el["label"] = edit.label;
    el["share"] = share;

    const bool has_mount = el.contains("mount") && el["mount"].is_string();
    if (was_shared && !share && has_mount) {
        retire_mount(doc, el["mount"].get<std::string>());
        el.erase("mount");
    }
    // Sharing again is a new resource. A mount left on an unpublished row is retired.
    if (share && !was_shared && has_mount) {
        const std::string previous = el["mount"].get<std::string>();
        if (mount_token_ok(previous)) {
            retire_mount(doc, previous);
            used.insert(previous);
            el.erase("mount");
        }
    }
    if (!share)
        return true;

    const std::string current = json_string(el, "mount");
    const bool generated = generated_mount_id(current);
    if (mount_token_ok(current) && !mount_is_retired(doc, current) && !generated)
        return true;
    if (generated) {
        retire_mount(doc, current);
        used.insert(current);
    }
    const std::string picked =
        named_mount_id(doc, json_string(el, "label"), edit.path, used, RetiredNames::Reserved);
    if (generated && picked != current)
        record_mount_rename(doc, current, picked);
    el["mount"] = picked;
    return true;
}

/// Writes the bookmark, then moves grants that named a renamed mount.
Result<void> publish_folder(const std::string& profile, const FolderEdit& edit)
{
    if (edit.publish == Publish::Share) {
        if (const auto allowed = require_shareable(profile, edit.path); !allowed)
            return allowed;
    }
    bool changed = false;
    std::string err;
    const bool stored = media::settings::edit_settings_at(
        profile,
        [&](nlohmann::json& doc, std::string&) {
            changed = apply_folder_edit(profile, doc, edit);
            return changed;
        },
        err);
    if (!stored)
        return fail(std::move(err));
    if (changed)
        invalidate_roots();
    const auto saved = read_settings(profile);
    if (!saved)
        return saved.error();
    if (!follow_mount_renames(profile, mount_renames_from(*saved)))
        return fail("could not update folder grants");
    return {};
}

Result<std::vector<std::string>> published_mount_names(const std::string& profile)
{
    const auto doc = read_settings(profile);
    if (!doc)
        return doc.error();
    std::vector<std::string> names;
    for (const auto& root : roots_from_doc(profile, *doc))
        names.push_back(root.name);
    return names;
}

/// True when @p path is a folder bookmark that is shared now.
Result<bool> bookmark_shared(const std::string& profile, const std::string& path)
{
    const auto doc = read_settings(profile);
    if (!doc)
        return doc.error();
    return std::ranges::any_of(bookmark_rows(*doc), [&](const BookmarkItem& row) {
        return row.path == path && row.share && row.kind == "node" && row.node_kind == "folder";
    });
}

/// The name @p path is published under. Empty when it is not published; an
/// unpublished bookmark can still carry the name it had.
Result<std::string> mount_name_for_path(const std::string& profile, const std::string& path)
{
    const auto doc = read_settings(profile);
    if (!doc)
        return doc.error();
    for (const auto& root : roots_from_doc(profile, *doc)) {
        if (root.path == path)
            return root.name;
    }
    if (const nlohmann::json* items = bookmark_items(*doc)) {
        for (const auto& el : *items) {
            if (el.is_object() && json_string(el, "path") == path)
                return json_string(el, "mount");
        }
    }
    return std::string{};
}

/// A new folder must not become visible to peers that still receive every
/// future folder. Their grants are pinned to what is published now.
Result<void> pin_unrestricted_grants(const pm::lan::PairStore& store, const std::vector<std::string>& published)
{
    std::string err;
    if (!store.close_unrestricted_folders(published, err))
        return fail(std::move(err));
    return {};
}

// ---- one peer's access to one folder

enum class FolderLevel { Off, Read, Write };

std::optional<FolderLevel> parse_folder_level(const std::string& access)
{
    if (access == "off")
        return FolderLevel::Off;
    if (access == "read")
        return FolderLevel::Read;
    if (access == "write")
        return FolderLevel::Write;
    return std::nullopt;
}

struct FolderGrant {
    std::string peer_id;
    std::string path;
    std::string label;
    /// As sent. Validated after the peer is known, as the owner's UI expects.
    std::string access;
};

/// Caller holds `folder_mu`. Registers the folder when it opens access to one
/// that is not shared yet, then sets that peer's level for it.
Result<pm::lan::Peer> grant_folder(const PhoneProfile& profile, const FolderGrant& request)
{
    const std::optional<FolderLevel> level = parse_folder_level(request.access);
    const bool opening = level == FolderLevel::Read || level == FolderLevel::Write;
    if (opening) {
        if (const auto allowed = require_shareable(profile.dir, request.path); !allowed)
            return allowed.error();
    }
    const pm::lan::PairStore store = profile.pairs();
    std::vector<pm::lan::Peer> peers;
    std::string err;
    if (!store.load(peers, err))
        return fail(std::move(err));
    const auto target = std::ranges::find_if(peers, [&](const pm::lan::Peer& p) { return p.id == request.peer_id; });
    if (target == peers.end() || target->trust != pm::lan::Trust::Paired)
        return fail("this device is not paired");
    if (!level)
        return fail("folder access is off, read, or write");
    if (opening) {
        if (const auto refused = refuse_guest_files(*target); !refused)
            return refused.error();
    }

    const auto already = bookmark_shared(profile.dir, request.path);
    if (!already)
        return already.error();
    const auto published = published_mount_names(profile.dir);
    if (!published)
        return published.error();
    if (opening && !*already) {
        if (const auto pinned = pin_unrestricted_grants(store, *published); !pinned)
            return pinned.error();
        const auto shared = publish_folder(profile.dir, {.path = request.path, .label = request.label});
        if (!shared)
            return shared.error();
    }
    const auto mount = mount_name_for_path(profile.dir, request.path);
    if (!mount)
        return mount.error();

    auto fresh = find_paired_peer(profile, request.peer_id);
    if (!fresh)
        return fresh;
    if (mount->empty()) {
        // Turning off a folder that was never published changes nothing.
        if (!opening)
            return fresh;
        return fail("could not register the folder");
    }
    FolderAccess access = folder_access(fresh->allow_peer, *published);
    access.drop(*mount);
    if (level == FolderLevel::Read)
        access.reads.push_back(*mount);
    else if (level == FolderLevel::Write)
        access.writes.push_back(*mount);
    pm::lan::Peer saved;
    if (!store.set_vfs_folders(request.peer_id, access.reads, access.writes, saved, err,
                               fresh->allow_peer.revision))
        return fail(std::move(err));
    return saved;
}

} // namespace

namespace phone_detail {

std::vector<media_cli::VfsRoot> live_roots(const std::string& profile, std::vector<media_cli::VfsRoot> roots)
{
    std::erase_if(roots, [&](const media_cli::VfsRoot& root) {
        return shareable(profile, root.path) != Shareable::Yes;
    });
    return roots;
}

std::vector<media_cli::VfsRoot> cached_roots(const std::string& profile)
{
    const auto file = std::filesystem::path(profile) / "settings.json";
    RootSnap& snap = root_snap();
    std::lock_guard<std::mutex> edit(folder_mu);
    {
        std::lock_guard<std::mutex> lock(snap.mu);
        if (snap.good && snap.profile == profile && snap.stamp == SettingsStamp::of(file))
            return snap.roots;
    }

    // One edit repairs the rows. When the write fails after the repair was
    // computed, the roots are served from what is on disk.
    nlohmann::json doc;
    nlohmann::json persisted;
    bool frozen = false;
    std::string err;
    const bool stored = media::settings::edit_settings_at(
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
        err);
    if (!stored) {
        note(true, "[phone-vfs] " + err);
        if (!frozen) {
            std::lock_guard<std::mutex> lock(snap.mu);
            snap.good = false;
            snap.roots.clear();
            return {};
        }
        doc = persisted;
    }
    const bool grants_followed = follow_mount_renames(profile, mount_renames_from(doc));
    auto roots = roots_from_doc(profile, doc);

    std::lock_guard<std::mutex> lock(snap.mu);
    snap.profile = profile;
    snap.roots = std::move(roots);
    snap.stamp = SettingsStamp::of(file);
    snap.good = grants_followed;
    return snap.roots;
}

} // namespace phone_detail

bool phone_folder_may_share(const std::string& profile_dir, const std::string& path, std::string& err)
{
    return settle(require_shareable(profile_dir, path), err);
}

bool phone_set_shared_folder(const std::string& profile_dir, const std::string& path,
                             const std::string& label, bool share, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    const FolderEdit edit{.path = path, .label = label, .publish = share ? Publish::Share : Publish::Unshare};
    std::lock_guard<std::mutex> hold(folder_mu);
    if (!share)
        return settle(publish_folder(profile_dir, edit), err);

    if (const auto allowed = require_shareable(profile_dir, path); !allowed)
        return settle(allowed, err);
    const auto already = bookmark_shared(profile_dir, path);
    if (!already)
        return settle(already.error(), err);
    if (!*already) {
        const auto published = published_mount_names(profile_dir);
        if (!published)
            return settle(published.error(), err);
        if (const auto pinned = pin_unrestricted_grants(profile->pairs(), *published); !pinned)
            return settle(pinned, err);
    }
    return settle(publish_folder(profile_dir, edit), err);
}

bool phone_lan_grant_folder(const std::string& profile_dir, const std::string& id,
                            const std::string& path, const std::string& label, const std::string& access,
                            std::string& json, std::string& err)
{
    json.clear();
    err.clear();
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    const FolderGrant request{.peer_id = id, .path = path, .label = label, .access = access};
    Result<pm::lan::Peer> saved = [&] {
        std::lock_guard<std::mutex> hold(folder_mu);
        return grant_folder(*profile, request);
    }();
    if (!saved)
        return settle(saved.error(), err);
    json = peer_json(*saved, profile_dir).dump();
    return true;
}

} // namespace pm::node
