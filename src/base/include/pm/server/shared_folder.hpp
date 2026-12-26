#pragma once

// Published folders as vfs roots. The host loads the catalog. This header
// does not open settings and does not name a host document.

#include "pm/node/folders.hpp"
#include "pm/server/vfs_root.hpp"

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace pm::server {

[[nodiscard]] inline std::string vfs_mount_token(const std::string& raw)
{
    return pm::node::mount_token(raw);
}

[[nodiscard]] inline std::string folder_leaf(std::string_view path)
{
    const auto slash = path.find_last_of("/\\");
    if (slash == std::string_view::npos)
        return std::string(path);
    return std::string(path.substr(slash + 1));
}

[[nodiscard]] inline bool folder_label_is_path(std::string_view label, std::string_view path)
{
    return label.empty() || label == path || label.find_first_of("/\\") != std::string_view::npos;
}

[[nodiscard]] inline std::string folder_display_label(const pm::node::PublishedFolder& row)
{
    if (folder_label_is_path(row.label, row.path))
        return folder_leaf(row.path);
    return row.label;
}

[[nodiscard]] inline std::vector<media_cli::VfsRoot> vfs_roots_from_folders(
    const pm::node::FolderCatalog& catalog)
{
    std::vector<const pm::node::PublishedFolder*> rows;
    for (const auto& row : catalog.folders) {
        if (!row.share || row.path.empty())
            continue;
        rows.push_back(&row);
    }

    std::vector<std::string> names(rows.size());
    std::set<std::string> used;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (pm::node::mount_token_ok(rows[i]->mount) && used.insert(rows[i]->mount).second)
            names[i] = rows[i]->mount;
    }
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (!names[i].empty())
            continue;
        const std::string base = pm::node::mount_token(folder_display_label(*rows[i]));
        std::string name = base;
        int n = 2;
        while (!used.insert(name).second)
            name = base + "-" + std::to_string(n++);
        names[i] = std::move(name);
    }

    std::vector<media_cli::VfsRoot> out;
    out.reserve(rows.size());
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (names[i].empty())
            continue;
        media_cli::VfsRoot root;
        root.path = rows[i]->path;
        root.label = folder_display_label(*rows[i]);
        root.searchable = rows[i]->searchable;
        root.name = std::move(names[i]);
        out.push_back(std::move(root));
    }
    return out;
}

/// Host edge. Defined by the host adapter. Route code takes the vector.
[[nodiscard]] std::vector<media_cli::VfsRoot> shared_folder_roots();

} // namespace pm::server
