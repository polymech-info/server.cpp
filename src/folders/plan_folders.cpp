#include "pm/node/folders.hpp"

#include <algorithm>
#include <cctype>
#include <set>

namespace pm::node {
namespace {

bool retired(const FolderCatalog& catalog, std::string_view mount)
{
    return std::find(catalog.retired_mounts.begin(), catalog.retired_mounts.end(), mount)
        != catalog.retired_mounts.end();
}

std::string leaf_of(std::string_view path)
{
    const auto slash = path.find_last_of("/\\");
    if (slash == std::string_view::npos)
        return std::string(path);
    return std::string(path.substr(slash + 1));
}

std::string pick_mount(const FolderCatalog& catalog, const PublishedFolder& row, std::set<std::string>& used)
{
    if (mount_token_ok(row.mount) && !retired(catalog, row.mount) && used.insert(row.mount).second)
        return row.mount;
    const std::string base = mount_token(row.label.empty() ? leaf_of(row.path) : row.label);
    std::string name = base;
    int n = 2;
    while (!used.insert(name).second || retired(catalog, name))
        name = base + "-" + std::to_string(n++);
    return name;
}

} // namespace

std::string mount_token(std::string_view raw)
{
    std::string out;
    for (unsigned char c : raw) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<unsigned char>(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            out.push_back(static_cast<char>(c));
        else if (c == ' ' || c == '/' || c == '\\')
            out.push_back('-');
    }
    while (!out.empty() && (out.front() == '-' || out.front() == '.'))
        out.erase(out.begin());
    while (!out.empty() && (out.back() == '-' || out.back() == '.'))
        out.pop_back();
    if (out.empty())
        out = "folder";
    return out;
}

bool mount_token_ok(std::string_view name) noexcept
{
    if (name.empty() || name.size() > 64)
        return false;
    const auto alnum = [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    };
    if (!alnum(static_cast<unsigned char>(name.front())))
        return false;
    for (unsigned char c : name) {
        if (!(alnum(c) || c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

FolderCatalog reconcile_catalog(FolderCatalog current,
                                const std::function<PathVerdict(std::string_view path)>& inspect)
{
    if (!inspect)
        return current;
    for (auto& row : current.folders) {
        if (!row.share)
            continue;
        if (inspect(row.path) == PathVerdict::AppProfile) {
            if (!row.mount.empty())
                current.retired_mounts.push_back(row.mount);
            row.mount.clear();
            row.share = false;
        }
    }
    return current;
}

Result<FolderPlan> plan_publish(const FolderCatalog& current, const PublishEdit& edit)
{
    if (edit.path.empty())
        return fail("choose a folder");
    FolderPlan plan;
    plan.next = current;
    auto row = std::find_if(plan.next.folders.begin(), plan.next.folders.end(),
                            [&](const PublishedFolder& item) { return item.path == edit.path; });
    if (row == plan.next.folders.end()) {
        if (!edit.share)
            return plan;
        PublishedFolder added;
        added.path = edit.path;
        added.label = edit.label.empty() ? "Folder" : edit.label;
        added.share = true;
        plan.next.folders.push_back(std::move(added));
        row = std::prev(plan.next.folders.end());
        plan.changed = true;
    } else {
        if (!edit.label.empty() && row->label != edit.label) {
            row->label = edit.label;
            plan.changed = true;
        }
        if (row->share != edit.share) {
            if (row->share && !edit.share && !row->mount.empty()) {
                plan.next.retired_mounts.push_back(row->mount);
                row->mount.clear();
            }
            row->share = edit.share;
            plan.changed = true;
        }
    }
    if (!edit.share)
        return plan;

    std::set<std::string> used;
    for (const auto& item : plan.next.folders) {
        if (&item != &*row && item.share && !item.mount.empty())
            used.insert(item.mount);
    }
    const std::string picked = pick_mount(plan.next, *row, used);
    if (row->mount != picked) {
        if (!row->mount.empty() && row->mount != picked)
            plan.next.mount_renames[row->mount] = picked;
        row->mount = picked;
        plan.changed = true;
    }
    return plan;
}

Result<FolderGrantPlan> plan_folder_grant(const GrantPolicy& current,
                                          std::string_view mount,
                                          std::string_view level,
                                          const std::vector<std::string>& published)
{
    if (mount.empty())
        return fail("the folder is not published");
    if (level != "off" && level != "read" && level != "write")
        return fail("folder access is off, read, or write");

    std::vector<ResourceRef> reads;
    std::vector<ResourceRef> writes;
    const auto add_unique = [](std::vector<ResourceRef>& dst, ResourceRef ref) {
        if (std::find(dst.begin(), dst.end(), ref) == dst.end())
            dst.push_back(std::move(ref));
    };
    const auto vfs = current.capabilities.find("vfs");
    if (vfs != current.capabilities.end()) {
        for (const auto& rule : vfs->second.rules) {
            if (!rule.resources) {
                for (const auto& name : published) {
                    if (name.empty() || name == mount)
                        continue;
                    const ResourceRef ref = ResourceRef::parse("mount:" + name);
                    if (rule.level == "write")
                        add_unique(writes, ref);
                    else if (rule.level == "read")
                        add_unique(reads, ref);
                }
                continue;
            }
            for (const auto& ref : *rule.resources) {
                if ((ref.kind != "mount" && !ref.kind.empty()) || ref.id == mount)
                    continue;
                const ResourceRef canon{.kind = "mount", .id = ref.id};
                if (rule.level == "write")
                    add_unique(writes, canon);
                else if (rule.level == "read")
                    add_unique(reads, canon);
            }
        }
    }
    if (level == "read")
        add_unique(reads, ResourceRef::parse(std::string("mount:") + std::string(mount)));
    else if (level == "write")
        add_unique(writes, ResourceRef::parse(std::string("mount:") + std::string(mount)));

    FolderGrantPlan plan;
    plan.edit.expected_revision = current.revision;
    if (!reads.empty()) {
        plan.edit.capabilities.push_back(CapabilityEdit{
            .capability = "vfs",
            .level = "read",
            .resources = ResourceScope::Only(reads),
        });
    }
    if (!writes.empty()) {
        plan.edit.capabilities.push_back(CapabilityEdit{
            .capability = "vfs",
            .level = "write",
            .resources = ResourceScope::Only(writes),
        });
    }
    if (reads.empty() && writes.empty()) {
        plan.edit.capabilities.push_back(CapabilityEdit{
            .capability = "vfs",
            .level = "off",
        });
    }
    return plan;
}

} // namespace pm::node
