#include "pm/node/peer_access_store.hpp"

#include "pm/node/json_file_storage.hpp"
#include "pm/node/sessions.hpp"

#include <utility>

namespace pm::node {

SavePeerAccessResult commit_grant_edit(PeerRepository& repo,
                                       const SavePeerAccessRequest& request,
                                       const SessionNotifier& notifier)
{
    SavePeerAccessResult result;
    if (request.peer_id.empty()) {
        result.error = "peer id is required";
        return result;
    }

    const auto tx = repo.transact([&](PeerDocument& doc) -> Result<bool> {
        PeerRecord* target = nullptr;
        for (auto& peer : doc.peers) {
            if (peer.id == request.peer_id) {
                target = &peer;
                break;
            }
        }
        if (!target)
            return fail("peer not found");
        if (target->trust == PeerTrust::Revoked)
            return fail("this device is not paired");

        auto plan = plan_grant_edit(target->allow_peer, request.edit);
        if (!plan)
            return plan.error();

        const bool plan_changed = plan->changed();
        const bool promoted = target->trust == PeerTrust::Verifying;
        if (promoted)
            target->trust = PeerTrust::Paired;
        if (plan_changed)
            target->allow_peer = std::move(plan->next);

        result.peer = *target;
        result.affected_capabilities = plan->affected_capabilities();
        result.cancel_capabilities = plan->cancel_capabilities();
        result.changes = std::move(plan->changes);
        result.changed = plan_changed || promoted;
        return result.changed;
    });

    if (!tx) {
        result.error = tx.error().message;
        return result;
    }

    result.ok = true;
    if (result.changed && !result.cancel_capabilities.empty()) {
        if (notifier)
            notifier(result.peer.id, result.cancel_capabilities);
        else
            sessions_apply(GrantChanged{.peer = result.peer.id, .changes = result.changes});
    }
    return result;
}

PeerAccessStore::PeerAccessStore(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

bool PeerAccessStore::load_document(PeerDocument& out, std::string& err) const
{
    JsonFilePeerRepository repo(paths_);
    auto snap = repo.snapshot();
    if (!snap) {
        err = snap.error().message;
        return false;
    }
    out = *std::move(snap);
    err.clear();
    return true;
}

bool PeerAccessStore::find_peer(std::string_view peer_id, PeerRecord& out, std::string& err) const
{
    JsonFilePeerRepository repo(paths_);
    auto found = repo.find(std::string(peer_id));
    if (!found) {
        err = found.error().message;
        return false;
    }
    if (!found->has_value()) {
        err = "peer not found";
        return false;
    }
    out = std::move(**found);
    err.clear();
    return true;
}

bool PeerAccessStore::save_document(const PeerDocument& doc, std::string& err, bool /*backup*/)
{
    JsonFilePeerRepository repo(paths_);
    const auto tx = repo.transact([&](PeerDocument& draft) -> Result<bool> {
        draft = doc;
        return true;
    });
    if (!tx) {
        err = tx.error().message;
        return false;
    }
    err.clear();
    return true;
}

SavePeerAccessResult PeerAccessStore::save_peer_access(const SavePeerAccessRequest& request,
                                                       const SessionNotifier& notifier)
{
    JsonFilePeerRepository repo(paths_);
    return commit_grant_edit(repo, request, notifier);
}

} // namespace pm::node
