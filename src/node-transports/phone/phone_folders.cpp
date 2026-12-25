// Shared folders: the mount name each published folder is listed under,
// and the peer grants that name those mounts.
//
// A folder is published under a stable mount name. A name that was ever
// published is retired when its folder stops being shared, so a grant that
// still names it can never reach a different folder later.

#include "pm/node/phone_vfs.hpp"

#include "node/settings_folder_repository.hpp"
#include "pm/node/folders.hpp"
#include "pm/server/shared_folder.hpp"

#include "phone_internal.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

Result<FolderCatalog> load_catalog(const std::string& profile)
{
    return SettingsFolderRepository(profile).load();
}

Result<void> save_catalog(const std::string& profile, const FolderCatalog& catalog)
{
    SettingsFolderRepository repo(profile);
    return repo.transact([&](FolderCatalog& live) -> Result<bool> {
        live = catalog;
        return true;
    });
}

enum class Shareable {
    Yes,
    NotAFolder,
    NoProfile,
    AppProfile,
};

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

std::vector<media_cli::VfsRoot> roots_from_catalog(const std::string& profile, const FolderCatalog& catalog)
{
    FolderCatalog kept = catalog;
    std::erase_if(kept.folders, [&](const PublishedFolder& row) {
        return row.share && shareable(profile, row.path) == Shareable::AppProfile;
    });
    return pm::server::vfs_roots_from_folders(kept);
}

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

bool mount_is_retired(const FolderCatalog& catalog, const std::string& name)
{
    return std::find(catalog.retired_mounts.begin(), catalog.retired_mounts.end(), name)
        != catalog.retired_mounts.end();
}

void retire_mount(FolderCatalog& catalog, const std::string& name)
{
    if (!mount_token_ok(name) || mount_is_retired(catalog, name))
        return;
    catalog.retired_mounts.push_back(name);
}

void unretire_mount(FolderCatalog& catalog, const std::string& name)
{
    std::erase(catalog.retired_mounts, name);
}

std::set<std::string> taken_mount_ids(const FolderCatalog& catalog)
{
    std::set<std::string> used(catalog.retired_mounts.begin(), catalog.retired_mounts.end());
    for (const auto& row : catalog.folders) {
        if (!row.mount.empty())
            used.insert(row.mount);
    }
    return used;
}

void record_mount_rename(FolderCatalog& catalog, const std::string& from, const std::string& to)
{
    catalog.mount_renames[from] = to;
}

std::string path_leaf(const std::string& path)
{
    const auto slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

enum class RetiredNames { Reserved, Reusable };

std::string named_mount_id(const FolderCatalog& catalog, const std::string& label, const std::string& path,
                           const std::set<std::string>& used, RetiredNames retired_names)
{
    const bool reuse_retired = retired_names == RetiredNames::Reusable;
    const auto taken = [&](const std::string& name) {
        const bool retired = mount_is_retired(catalog, name);
        if (used.count(name) && !(reuse_retired && retired))
            return true;
        return !reuse_retired && retired;
    };
    const std::string base = mount_token(label.empty() ? path_leaf(path) : label);
    if (!taken(base))
        return base;
    for (int n = 2; n < 1000; ++n) {
        const std::string next = base + "-" + std::to_string(n);
        if (!taken(next) && mount_token_ok(next))
            return next;
    }
    return fresh_mount_id(used);
}

bool freeze_folder_rows(const std::string& profile, FolderCatalog& catalog)
{
    std::set<std::string> taken = taken_mount_ids(catalog);
    std::set<std::string> seen;
    bool changed = false;
    for (auto& row : catalog.folders) {
        if (!row.share || row.path.empty())
            continue;
        const bool named = mount_token_ok(row.mount);
        const std::string current = named ? row.mount : std::string{};
        const bool generated = generated_mount_id(current);
        const bool keep = named && !generated && !mount_is_retired(catalog, current) && seen.insert(current).second;
        if (!keep) {
            if (named && seen.find(current) == seen.end())
                taken.erase(current);
            const std::string picked = named_mount_id(
                catalog, row.label, row.path, taken,
                generated ? RetiredNames::Reusable : RetiredNames::Reserved);
            if (generated && picked != current) {
                retire_mount(catalog, current);
                unretire_mount(catalog, picked);
                record_mount_rename(catalog, current, picked);
            }
            row.mount = picked;
            taken.insert(picked);
            seen.insert(picked);
            changed = true;
        }
        if (shareable(profile, row.path) == Shareable::AppProfile) {
            retire_mount(catalog, row.mount);
            row.mount.clear();
            row.share = false;
            changed = true;
        }
    }
    return changed;
}

struct FolderAccess {
    std::vector<std::string> reads;
    std::vector<std::string> writes;

    void drop(const std::string& mount)
    {
        std::erase(reads, mount);
        std::erase(writes, mount);
    }
};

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

CapabilityEdit folder_access_edit(const FolderAccess& access)
{
    CapabilityEdit cap{.capability = "vfs"};
    if (access.reads.empty() && access.writes.empty()) {
        cap.level = "off";
        cap.resources = ResourceScope::Only({});
        return cap;
    }
    if (access.writes.empty()) {
        std::vector<ResourceRef> refs;
        for (const auto& m : access.reads)
            refs.push_back(ResourceRef::parse(m));
        cap.level = "read";
        cap.resources = ResourceScope::Only(std::move(refs));
        return cap;
    }
    if (access.reads.empty()) {
        std::vector<ResourceRef> refs;
        for (const auto& m : access.writes)
            refs.push_back(ResourceRef::parse(m));
        cap.level = "write";
        cap.resources = ResourceScope::Only(std::move(refs));
        return cap;
    }
    cap.resources = ResourceScope::Only({});
    for (const auto& m : access.reads)
        cap.resource_levels.push_back({.resource = ResourceRef::parse(m), .level = "read"});
    for (const auto& m : access.writes)
        cap.resource_levels.push_back({.resource = ResourceRef::parse(m), .level = "write"});
    return cap;
}

bool follow_mount_renames(const std::string& profile, const std::map<std::string, std::string>& renamed)
{
    if (renamed.empty())
        return true;
    const pm::lan::PairStore store(pair_file(profile));
    PeerAccessStore access_store(ProfilePaths::for_profile(profile));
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
        GrantEdit edit;
        edit.expected_revision = peer.allow_peer.revision;
        edit.capabilities.push_back(folder_access_edit(access));
        const auto saved = access_store.save_peer_access({
            .peer_id = peer.id,
            .edit = std::move(edit),
        });
        if (!saved.ok) {
            note(true, "[phone-vfs] " + saved.error);
            return false;
        }
        note(false, "[phone-vfs] renamed mounts peer=" + peer.id
                        + " folders=" + std::to_string(access.reads.size() + access.writes.size()));
    }
    return true;
}

struct RootSnap {
    std::mutex mu;
    std::string profile;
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
}

enum class Publish { Share, Unshare };

struct FolderEdit {
    std::string path;
    std::string label;
    Publish publish = Publish::Share;
};

bool apply_folder_edit(const std::string& profile, FolderCatalog& catalog, const FolderEdit& edit)
{
    const bool share = edit.publish == Publish::Share;
    (void)freeze_folder_rows(profile, catalog);
    auto row = std::find_if(catalog.folders.begin(), catalog.folders.end(),
                            [&](const PublishedFolder& item) { return item.path == edit.path; });
    if (row == catalog.folders.end()) {
        if (!share)
            return false;
        PublishedFolder added;
        added.path = edit.path;
        added.label = edit.label.empty() ? "Folder" : edit.label;
        added.share = true;
        catalog.folders.push_back(std::move(added));
        row = std::prev(catalog.folders.end());
    } else {
        const bool was_shared = row->share;
        if (!edit.label.empty())
            row->label = edit.label;
        row->share = share;
        if (was_shared && !share && !row->mount.empty()) {
            retire_mount(catalog, row->mount);
            row->mount.clear();
        }
        if (share && !was_shared && !row->mount.empty()) {
            if (mount_token_ok(row->mount))
                retire_mount(catalog, row->mount);
            row->mount.clear();
        }
    }
    if (!share)
        return true;

    std::set<std::string> used = taken_mount_ids(catalog);
    const std::string current = row->mount;
    const bool generated = generated_mount_id(current);
    if (mount_token_ok(current) && !mount_is_retired(catalog, current) && !generated)
        return true;
    if (generated) {
        retire_mount(catalog, current);
        used.insert(current);
    }
    const std::string picked = named_mount_id(catalog, row->label, edit.path, used, RetiredNames::Reserved);
    if (generated && picked != current)
        record_mount_rename(catalog, current, picked);
    row->mount = picked;
    return true;
}

Result<void> publish_folder(const std::string& profile, const FolderEdit& edit)
{
    if (edit.publish == Publish::Share) {
        if (const auto allowed = require_shareable(profile, edit.path); !allowed)
            return allowed;
    }
    auto catalog = load_catalog(profile);
    if (!catalog)
        return catalog.error();
    if (!apply_folder_edit(profile, *catalog, edit))
        return {};
    if (const auto saved = save_catalog(profile, *catalog); !saved)
        return saved;
    invalidate_roots();
    if (!follow_mount_renames(profile, catalog->mount_renames))
        return fail("could not update folder grants");
    return {};
}

Result<std::vector<std::string>> published_mount_names(const std::string& profile)
{
    const auto catalog = load_catalog(profile);
    if (!catalog)
        return catalog.error();
    std::vector<std::string> names;
    for (const auto& root : roots_from_catalog(profile, *catalog))
        names.push_back(root.name);
    return names;
}

Result<bool> folder_shared(const std::string& profile, const std::string& path)
{
    const auto catalog = load_catalog(profile);
    if (!catalog)
        return catalog.error();
    return std::ranges::any_of(catalog->folders, [&](const PublishedFolder& row) {
        return row.path == path && row.share;
    });
}

Result<std::string> mount_name_for_path(const std::string& profile, const std::string& path)
{
    const auto catalog = load_catalog(profile);
    if (!catalog)
        return catalog.error();
    for (const auto& root : roots_from_catalog(profile, *catalog)) {
        if (root.path == path)
            return root.name;
    }
    for (const auto& row : catalog->folders) {
        if (row.path == path)
            return row.mount;
    }
    return std::string{};
}

Result<void> pin_unrestricted_grants(const PhoneProfile& profile, const std::vector<std::string>& published)
{
    PeerAccessStore access_store = profile.access();
    PeerDocument doc;
    std::string err;
    if (!access_store.load_document(doc, err))
        return fail(std::move(err));
    std::vector<ResourceRef> refs;
    for (const auto& m : published)
        refs.push_back(ResourceRef::parse(m));
    for (const auto& peer : doc.peers) {
        if (peer.trust != PeerTrust::Paired)
            continue;
        const auto vfs_it = peer.allow_peer.capabilities.find("vfs");
        if (vfs_it == peer.allow_peer.capabilities.end())
            continue;
        bool has_unrestricted_active = false;
        for (const auto& rule : vfs_it->second.rules) {
            if (rule.level != "off" && !rule.resources.has_value()) {
                has_unrestricted_active = true;
                break;
            }
        }
        if (!has_unrestricted_active)
            continue;
        GrantEdit edit;
        edit.expected_revision = peer.allow_peer.revision;
        edit.capabilities.push_back(CapabilityEdit{
            .capability = "vfs",
            .resources = ResourceScope::Only(refs),
        });
        const auto saved = access_store.save_peer_access({
            .peer_id = peer.id,
            .edit = std::move(edit),
        });
        if (!saved.ok)
            return fail(saved.error.empty() ? "could not pin unrestricted folder grants" : saved.error);
    }
    return {};
}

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
    std::string access;
};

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

    const auto already = folder_shared(profile.dir, request.path);
    if (!already)
        return already.error();
    const auto published = published_mount_names(profile.dir);
    if (!published)
        return published.error();
    if (opening && !*already) {
        if (const auto pinned = pin_unrestricted_grants(profile, *published); !pinned)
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
        if (!opening)
            return fresh;
        return fail("could not register the folder");
    }
    const auto published_now = published_mount_names(profile.dir);
    if (!published_now)
        return published_now.error();
    FolderAccess access = folder_access(fresh->allow_peer, *published_now);
    access.drop(*mount);
    if (level == FolderLevel::Read)
        access.reads.push_back(*mount);
    else if (level == FolderLevel::Write)
        access.writes.push_back(*mount);
    GrantEdit edit;
    edit.expected_revision = fresh->allow_peer.revision;
    edit.capabilities.push_back(folder_access_edit(access));
    const auto saved = profile.access().save_peer_access({
        .peer_id = request.peer_id,
        .edit = std::move(edit),
    });
    if (!saved.ok)
        return fail(saved.error.empty() ? "could not update folder grant" : saved.error);
    return find_paired_peer(profile, request.peer_id);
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
    RootSnap& snap = root_snap();
    std::lock_guard<std::mutex> edit(folder_mu);
    {
        std::lock_guard<std::mutex> lock(snap.mu);
        if (snap.good && snap.profile == profile)
            return snap.roots;
    }
    const auto catalog = load_catalog(profile);
    if (!catalog) {
        note(true, "[phone-vfs] " + catalog.error().message);
        std::lock_guard<std::mutex> lock(snap.mu);
        snap.good = false;
        snap.roots.clear();
        return {};
    }
    auto roots = roots_from_catalog(profile, *catalog);
    std::lock_guard<std::mutex> lock(snap.mu);
    snap.profile = profile;
    snap.roots = std::move(roots);
    snap.good = true;
    return snap.roots;
}

Result<void> refresh_published_folders(const std::string& profile)
{
    auto catalog = load_catalog(profile);
    if (!catalog)
        return catalog.error();
    if (!freeze_folder_rows(profile, *catalog))
        return {};
    if (const auto saved = save_catalog(profile, *catalog); !saved)
        return saved;
    invalidate_roots();
    if (!follow_mount_renames(profile, catalog->mount_renames))
        return fail("could not update folder grants");
    return {};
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
    const auto already = folder_shared(profile_dir, path);
    if (!already)
        return settle(already.error(), err);
    if (!*already) {
        const auto published = published_mount_names(profile_dir);
        if (!published)
            return settle(published.error(), err);
        if (const auto pinned = pin_unrestricted_grants(*profile, *published); !pinned)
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
