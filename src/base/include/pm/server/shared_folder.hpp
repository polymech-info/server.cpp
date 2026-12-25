#pragma once

// Published folders as vfs roots. The host loads the catalog. This header
// does not open settings and does not name a host document.

#include "pm/node/folders.hpp"
#include "pm/server/vfs_root.hpp"

#include <string>
#include <vector>

namespace pm::server {

[[nodiscard]] inline std::string vfs_mount_token(const std::string& raw)
{
    return pm::node::mount_token(raw);
}

[[nodiscard]] inline std::vector<media_cli::VfsRoot> vfs_roots_from_folders(
    const pm::node::FolderCatalog& catalog)
{
    std::vector<media_cli::VfsRoot> out;
    for (const auto& row : catalog.folders) {
        if (!row.share || row.path.empty())
            continue;
        std::string name = row.mount;
        if (name.empty())
            name = pm::node::mount_token(row.label.empty() ? row.path : row.label);
        if (name.empty())
            continue;
        media_cli::VfsRoot root;
        root.path = row.path;
        root.label = row.label;
        root.searchable = row.searchable;
        root.name = std::move(name);
        out.push_back(std::move(root));
    }
    return out;
}

/// Host edge. Defined by the host adapter. Route code takes the vector.
[[nodiscard]] std::vector<media_cli::VfsRoot> shared_folder_roots();

} // namespace pm::server
