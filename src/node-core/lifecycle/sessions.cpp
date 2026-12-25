#include "pm/node/sessions.hpp"

#include "lan/mesh_consent.hpp"
#include "pm/node/runtime.hpp"

#include <mutex>
#include <unordered_map>

namespace pm::node {
namespace {

std::string canonical_capability(std::string_view name)
{
    if (name == "files")
        return "vfs";
    if (name == "audio")
        return "audio.capture";
    if (name == "video")
        return "video.capture";
    if (name == "chat")
        return "chat.turn";
    if (name == "tools")
        return "tools.call";
    return std::string(name);
}

Leases& live_leases()
{
    if (Node* node = active_node())
        return node->leases();
    static Leases table;
    return table;
}

std::mutex& epoch_mu()
{
    static std::mutex gate;
    return gate;
}

std::unordered_map<std::string, std::uint64_t>& epochs()
{
    static std::unordered_map<std::string, std::uint64_t> table;
    return table;
}

} // namespace

std::uint64_t sessions_epoch(std::string_view peer_id)
{
    std::lock_guard<std::mutex> lock(epoch_mu());
    const auto found = epochs().find(std::string(peer_id));
    return found == epochs().end() ? 0 : found->second;
}

LiveSession::LiveSession(std::string peer_id, std::string capability, int revision)
    : LiveSession(peer_id, std::move(capability), revision, sessions_epoch(peer_id))
{
}

LiveSession::LiveSession(std::string peer_id, std::string capability, int revision, std::uint64_t epoch)
    : cancel_(std::make_shared<std::atomic<bool>>(false))
{
    admit(std::move(peer_id), std::move(capability), revision, epoch);
}

void LiveSession::admit(std::string peer_id, std::string capability, int /*revision*/, std::uint64_t epoch)
{
    peer_ = std::move(peer_id);
    epoch_ = epoch;
    const std::string cap = canonical_capability(capability);

    if (sessions_epoch(peer_) != epoch_) {
        cancel_->store(true);
        return;
    }

    auto flag = cancel_;
    auto opened = live_leases().open(
        LeaseTerms{.peer = peer_, .capability = cap},
        [flag = std::move(flag)](EndReason) { flag->store(true); });
    if (opened)
        lease_ = *std::move(opened);
    else
        cancel_->store(true);

    // Re-check epoch after opening so a concurrent revoke is never missed.
    if (sessions_epoch(peer_) != epoch_) {
        cancel_->store(true);
        lease_.release();
    }
}

LiveSession::~LiveSession()
{
    lease_.release();
}

bool LiveSession::cancelled() const noexcept
{
    if (!cancel_ || cancel_->load())
        return true;
    return sessions_epoch(peer_) != epoch_;
}

Leases& sessions_leases()
{
    return live_leases();
}

void sessions_apply(const GrantChanged& changed)
{
    live_leases().apply(changed);
    for (const auto& ch : changed.changes) {
        if (ch.kind == CapabilityChange::Kind::Narrowed || ch.kind == CapabilityChange::Kind::Mixed)
            pm::lan::clear_mesh_consent_allowances(changed.peer, ch.capability);
    }
}

void sessions_cancel(std::string_view peer_id, std::string_view capability)
{
    const std::string peer(peer_id);
    if (capability.empty()) {
        {
            std::lock_guard<std::mutex> lock(epoch_mu());
            ++epochs()[peer];
        }
        live_leases().apply(PeerRevoked{.peer = peer});
        pm::lan::clear_mesh_consent_allowances(peer_id, {});
        pm::lan::withdraw_peer_consent_questions(peer_id);
        return;
    }
    const std::string cap = canonical_capability(capability);
    live_leases().apply(GrantChanged{
        .peer = peer,
        .changes = {CapabilityChange{.capability = cap, .kind = CapabilityChange::Kind::Narrowed}},
    });
    pm::lan::clear_mesh_consent_allowances(peer_id, cap);
}

} // namespace pm::node
