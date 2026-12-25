#pragma once

// Published folders (v4.md §4.3, stage 6). Values and planners only.
// The host maps its own settings document onto FolderCatalog.

#include "pm/node/grants.hpp"
#include "pm/node/result.hpp"

#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

struct PublishedFolder {
    std::string path;
    std::string label;
    std::string mount;
    bool share = false;
    bool searchable = false;
};

struct FolderCatalog {
    std::vector<PublishedFolder> folders;
    std::vector<std::string> retired_mounts;
    std::map<std::string, std::string> mount_renames;
};

enum class PathVerdict {
    Shareable,
    NotAFolder,
    NoProfile,
    AppProfile,
};

class FolderRepository {
public:
    virtual ~FolderRepository() = default;
    [[nodiscard]] virtual Result<FolderCatalog> load() const = 0;
    [[nodiscard]] virtual Result<void> transact(std::function<Result<bool>(FolderCatalog&)> fn) = 0;
};

struct FolderPlan {
    FolderCatalog next;
    bool changed = false;
};

/// Drops rows the host says cannot be shared. Does not invent mounts.
[[nodiscard]] FolderCatalog reconcile_catalog(FolderCatalog current,
                                              const std::function<PathVerdict(std::string_view path)>& inspect);

struct PublishEdit {
    std::string path;
    std::string label;
    bool share = true;
};

[[nodiscard]] Result<FolderPlan> plan_publish(const FolderCatalog& current, const PublishEdit& edit);

struct FolderGrantPlan {
    GrantEdit edit;
};

[[nodiscard]] Result<FolderGrantPlan> plan_folder_grant(const GrantPolicy& current,
                                                       std::string_view mount,
                                                       std::string_view level,
                                                       const std::vector<std::string>& published);

[[nodiscard]] std::string mount_token(std::string_view raw);
[[nodiscard]] bool mount_token_ok(std::string_view name) noexcept;

} // namespace pm::node
