#include "lan/mesh_consent.hpp"

#include "pm/node/json_file_storage.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/runtime.hpp"
#include "pm/node/sessions.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace pm::lan {
namespace {

struct LiveAllowance {
    std::string peer_id;
    std::string capability;
    std::string operation;
    std::string resource;
    int capability_revision = 0;
    pm::node::Lease lease;
};

struct AllowanceTable {
    std::mutex mu;
    std::vector<LiveAllowance> rows;
};

AllowanceTable& allowance_table()
{
    static AllowanceTable table;
    return table;
}

std::atomic<std::int64_t>& deadline_ms_slot()
{
    static std::atomic<std::int64_t> ms{30'000};
    return ms;
}

struct HostSurfaceRegistry {
    std::mutex mu;
    std::vector<PeerConsentSurface*> surfaces;
};

HostSurfaceRegistry& host_surfaces()
{
    static HostSurfaceRegistry reg;
    return reg;
}

void sync_host_surfaces(PeerConsentQuestions& q)
{
    std::vector<PeerConsentSurface*> snapshot;
    {
        auto& reg = host_surfaces();
        std::lock_guard lock(reg.mu);
        snapshot = reg.surfaces;
    }
    for (auto* s : snapshot)
        q.add_surface(s);
}

pm::node::ProfilePaths profile_paths_from_store(const PairStore& store)
{
    pm::node::ProfilePaths paths;
    paths.devices_file = store.file();
    paths.lan_dir = paths.devices_file.parent_path();
    paths.profile_dir = paths.lan_dir.parent_path();
    return paths;
}

pm::node::GrantPolicy load_policy_or_fallback(const PairStore* store, const Peer& peer)
{
    if (store) {
        pm::node::JsonFilePeerRepository repo(profile_paths_from_store(*store));
        if (auto rec = repo.find(peer.id); rec && rec->has_value())
            return (*rec)->allow_peer;
    }
    pm::node::GrantPolicy fallback;
    fallback.revision = peer.allow_peer.revision;
    return fallback;
}

std::string coalesce_key(std::string_view peer_id, std::string_view capability,
                         std::string_view operation, std::string_view resource)
{
    std::string key;
    key.reserve(peer_id.size() + capability.size() + operation.size() + resource.size() + 3);
    key.append(peer_id);
    key.push_back('|');
    key.append(capability);
    key.push_back('|');
    key.append(operation);
    key.push_back('|');
    key.append(resource);
    return key;
}

void prune_inactive_unlocked(std::vector<LiveAllowance>& rows)
{
    rows.erase(std::remove_if(rows.begin(), rows.end(),
                              [](const LiveAllowance& a) { return !a.lease.active(); }),
               rows.end());
}

bool add_while_connected_allowance(const pm::node::PlannedAllowance& planned, int capability_revision)
{
    pm::node::LeaseTerms terms;
    terms.peer = planned.peer;
    terms.capability = planned.capability;
    terms.parent = planned.parent;
    terms.until_unix = planned.until_unix;
    auto opened = pm::node::sessions_leases().open(terms);
    if (!opened)
        return false;

    auto& table = allowance_table();
    std::lock_guard lock(table.mu);
    prune_inactive_unlocked(table.rows);
    LiveAllowance entry;
    entry.peer_id = planned.peer;
    entry.capability = planned.capability;
    entry.operation = planned.operation;
    entry.resource = planned.resource;
    entry.capability_revision = capability_revision;
    entry.lease = *std::move(opened);
    table.rows.push_back(std::move(entry));
    return true;
}

} // namespace

PeerConsentQuestions& peer_consent_questions()
{
    if (pm::node::Node* node = pm::node::active_node()) {
        auto& q = node->consent();
        sync_host_surfaces(q);
        return q;
    }
    static PeerConsentQuestions instance;
    sync_host_surfaces(instance);
    return instance;
}

void register_peer_consent_surface(PeerConsentSurface* surface)
{
    if (!surface)
        return;
    {
        auto& reg = host_surfaces();
        std::lock_guard lock(reg.mu);
        if (std::find(reg.surfaces.begin(), reg.surfaces.end(), surface) == reg.surfaces.end())
            reg.surfaces.push_back(surface);
    }
    peer_consent_questions().add_surface(surface);
}

void unregister_peer_consent_surface(PeerConsentSurface* surface)
{
    if (!surface)
        return;
    {
        auto& reg = host_surfaces();
        std::lock_guard lock(reg.mu);
        reg.surfaces.erase(std::remove(reg.surfaces.begin(), reg.surfaces.end(), surface),
                           reg.surfaces.end());
    }
    peer_consent_questions().remove_surface(surface);
}

void set_peer_consent_deadline(std::chrono::milliseconds timeout)
{
    const auto ms = timeout.count() > 0 ? timeout.count() : std::int64_t{1};
    deadline_ms_slot().store(ms, std::memory_order_relaxed);
}

std::chrono::milliseconds peer_consent_deadline() noexcept
{
    return std::chrono::milliseconds(deadline_ms_slot().load(std::memory_order_relaxed));
}

void clear_mesh_consent_allowances()
{
    std::vector<LiveAllowance> drop;
    {
        auto& table = allowance_table();
        std::lock_guard lock(table.mu);
        drop.swap(table.rows);
    }
    // Destructors release the underlying leases outside the lock.
}

void clear_mesh_consent_allowances(std::string_view peer_id, std::string_view capability)
{
    std::vector<LiveAllowance> drop;
    {
        auto& table = allowance_table();
        std::lock_guard lock(table.mu);
        for (auto it = table.rows.begin(); it != table.rows.end();) {
            const bool match_peer = it->peer_id == peer_id;
            const bool match_cap = capability.empty() || it->capability == capability;
            if (!it->lease.active() || (match_peer && match_cap)) {
                drop.push_back(std::move(*it));
                it = table.rows.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void withdraw_peer_consent_questions(std::string_view peer_id)
{
    auto& q = peer_consent_questions();
    const auto open = q.pending();
    std::vector<pm::security::QuestionId> ids;
    for (const auto& item : open) {
        if (item.ask.peer == peer_id)
            ids.push_back(item.id);
    }
    q.withdraw_many(ids);
}

bool mesh_consent_allowance_allows(std::string_view peer_id, std::string_view capability,
                                   std::string_view operation, std::string_view resource,
                                   int capability_revision)
{
    auto& table = allowance_table();
    std::lock_guard lock(table.mu);
    prune_inactive_unlocked(table.rows);
    for (const auto& a : table.rows) {
        if (a.peer_id == peer_id && a.capability == capability && a.operation == operation
            && a.resource == resource && a.capability_revision == capability_revision
            && a.lease.active())
            return true;
    }
    return false;
}

Decision authorize_peer(const PairStore* store, Peer& peer, std::string_view capability,
                        std::string_view operation, std::string_view resource,
                        std::string_view local_ipv4, std::uint64_t* consent_id_out)
{
    if (consent_id_out)
        *consent_id_out = 0;

    const Decision first =
        resource.empty()
            ? grant_describe(peer.allow_peer, capability, operation, local_ipv4)
            : grant_authorize(peer.allow_peer, capability, operation, resource, local_ipv4);
    if (first != Decision::Ask)
        return first;

    const int cap_rev = grant_capability_revision(peer.allow_peer, capability);
    if (mesh_consent_allowance_allows(peer.id, capability, operation, resource, cap_rev))
        return Decision::Allow;

    const pm::node::GrantPolicy current_policy = load_policy_or_fallback(store, peer);
    const pm::node::GrantRequest wants{capability, operation, resource};

    pm::node::PeerConsentRequest ask;
    ask.peer = peer.id;
    ask.peer_name = peer.name.empty() ? peer.id : peer.name;
    ask.capability = std::string(capability);
    ask.operation = std::string(operation);
    ask.resource = std::string(resource);
    ask.arrival.local_ipv4 = std::string(local_ipv4);
    ask.capability_revision = cap_rev;
    ask.document_revision = peer.allow_peer.revision;
    ask.offered = pm::node::offered_scopes(current_policy, wants);

    const auto deadline = pm::security::QuestionClock::now() + peer_consent_deadline();
    pm::security::QuestionTerms terms;
    terms.key = coalesce_key(peer.id, capability, operation, resource);
    terms.may_answer = {pm::security::Party::owner()};
    terms.deadline = deadline;

    struct WaitState {
        std::mutex mu;
        std::condition_variable cv;
        bool finished = false;
        std::optional<pm::node::ConsentScope> answer;
    };
    auto wait = std::make_shared<WaitState>();

    auto& questions = peer_consent_questions();
    const auto qid = questions.ask(
        ask, std::move(terms), [wait](std::optional<pm::node::ConsentScope> ans) {
            {
                std::lock_guard lock(wait->mu);
                wait->answer = ans;
                wait->finished = true;
            }
            wait->cv.notify_all();
        });
    if (consent_id_out)
        *consent_id_out = qid;

    if (qid == 0)
        return Decision::Deny;

    {
        std::unique_lock lock(wait->mu);
        if (!wait->cv.wait_until(lock, deadline, [&] { return wait->finished; })) {
            lock.unlock();
            questions.expire(pm::security::QuestionClock::now());
            lock.lock();
            wait->cv.wait(lock, [&] { return wait->finished; });
        }
    }

    if (!wait->answer.has_value())
        return Decision::Deny;

    const pm::node::ConsentOutcome outcome =
        pm::node::plan_consent(current_policy, ask, *wait->answer);

    if (std::holds_alternative<pm::node::ConsentDenied>(outcome))
        return Decision::Deny;

    if (std::holds_alternative<pm::node::ConsentAllowedOnce>(outcome)) {
        // C2: ThisRequest stores nothing.
        return Decision::Allow;
    }

    if (const auto* planned = std::get_if<pm::node::PlannedAllowance>(&outcome)) {
        return add_while_connected_allowance(*planned, cap_rev) ? Decision::Allow : Decision::Deny;
    }

    if (const auto* edit = std::get_if<pm::node::GrantEdit>(&outcome)) {
        if (!store)
            return Decision::Deny;
        pm::node::JsonFilePeerRepository repo(profile_paths_from_store(*store));
        pm::node::SavePeerAccessRequest req;
        req.peer_id = peer.id;
        req.edit = *edit;
        req.edit.expected_revision = ask.document_revision;
        const auto saved = pm::node::commit_grant_edit(repo, req);
        if (!saved.ok)
            return Decision::Deny;
        std::vector<Peer> rows;
        std::string load_err;
        if (store->load(rows, load_err)) {
            for (const auto& row : rows) {
                if (row.id == peer.id) {
                    peer = row;
                    break;
                }
            }
        }
        const Decision after =
            resource.empty()
                ? grant_describe(peer.allow_peer, capability, operation, local_ipv4)
                : grant_authorize(peer.allow_peer, capability, operation, resource, local_ipv4);
        return after == Decision::Allow ? Decision::Allow : Decision::Deny;
    }

    return Decision::Deny;
}

nlohmann::json mesh_ask_refusal(const Peer& peer, std::string_view capability,
                                std::string_view message, std::uint64_t consent_id,
                                int retry_after_ms)
{
    nlohmann::json out{
        {"ok", false},
        {"code", "EASK"},
        {"error", std::string(message)},
        {"capability", std::string(capability)},
        {"revision", peer.allow_peer.revision},
        {"vfs_revision", peer.allow_peer.vfs_revision},
        {"vfs", vfs_grant_name(peer.allow_peer.vfs)},
    };
    if (consent_id != 0)
        out["consent_id"] = consent_id;
    if (retry_after_ms > 0)
        out["retry_after_ms"] = retry_after_ms;
    return out;
}

nlohmann::json mesh_grant_refusal(const Peer& peer, std::string_view message)
{
    return nlohmann::json{
        {"ok", false},
        {"code", "EGRANT"},
        {"error", std::string(message)},
        {"revision", peer.allow_peer.revision},
        {"vfs_revision", peer.allow_peer.vfs_revision},
        {"vfs", vfs_grant_name(peer.allow_peer.vfs)},
    };
}

} // namespace pm::lan
