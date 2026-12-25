#pragma once

#include "pm/node/peer_record.hpp"
#include "pm/node/profile_paths.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

/// Notifies live sessions after a grant commit. Defaults to `sessions_cancel`
/// for each affected capability only.
using SessionNotifier = std::function<void(std::string_view peer_id,
                                           const std::vector<std::string>& affected_capabilities)>;

struct SavePeerAccessRequest {
    std::string peer_id;
    GrantPatch patch;
};

struct SavePeerAccessResult {
    bool ok = false;
    std::string error;
    PeerRecord peer;
    std::vector<std::string> affected_capabilities;
    std::vector<std::string> cancel_capabilities;
    bool changed = false;
};

/// Profile-scoped owner of `lan/devices.json` mutations and reads.
/// Holds no process globals, so two instances on separate profiles run independently.
class PeerAccessStore {
public:
    explicit PeerAccessStore(ProfilePaths paths);

    [[nodiscard]] const ProfilePaths& paths() const noexcept { return paths_; }

    /// Strictly read-only. Missing file yields an empty v4 document with zero writes.
    bool load_document(PeerDocument& out, std::string& err) const;
    /// Strictly read-only.
    bool find_peer(std::string_view peer_id, PeerRecord& out, std::string& err) const;

    /// Explicit persistence for seeding or whole-document replacement.
    bool save_document(const PeerDocument& doc, std::string& err, bool backup = true);

    /// Single Save owner: checks expected revision, plans via `plan_grant_change`,
    /// commits atomically, releases its lock, then notifies affected sessions.
    [[nodiscard]] SavePeerAccessResult save_peer_access(const SavePeerAccessRequest& request,
                                                        const SessionNotifier& notifier = {});

private:
    bool load_document_locked(PeerDocument& out, std::string& err) const;
    bool write_document_locked(const PeerDocument& doc, std::string& err, bool backup) const;

    ProfilePaths paths_;
};

} // namespace pm::node
