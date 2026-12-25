#include "pm/node/leases.hpp"

#include <algorithm>
#include <unordered_set>
#include <utility>

namespace pm::node {

std::vector<Ended> leases_ended_by(std::span<const LeaseRecord> live, const LeaseEvent& event)
{
    std::vector<Ended> out;
    std::unordered_set<LeaseId> ended_ids;

    auto mark = [&](LeaseId id, EndReason reason) {
        if (ended_ids.insert(id).second)
            out.push_back(Ended{.id = id, .reason = reason});
    };

    if (const auto* gc = std::get_if<GrantChanged>(&event)) {
        for (const auto& rec : live) {
            if (rec.terms.peer != gc->peer || rec.terms.capability.empty())
                continue;
            for (const auto& ch : gc->changes) {
                if (ch.capability == rec.terms.capability
                    && (ch.kind == CapabilityChange::Kind::Narrowed || ch.kind == CapabilityChange::Kind::Mixed)) {
                    mark(rec.id, EndReason::Narrowed);
                    break;
                }
            }
        }
    } else if (const auto* pr = std::get_if<PeerRevoked>(&event)) {
        for (const auto& rec : live) {
            if (rec.terms.peer == pr->peer)
                mark(rec.id, EndReason::Revoked);
        }
    } else if (const auto* tp = std::get_if<TimePassed>(&event)) {
        for (const auto& rec : live) {
            if (rec.terms.until_unix.has_value() && tp->now_unix >= *rec.terms.until_unix)
                mark(rec.id, EndReason::Expired);
        }
    } else if (const auto* le = std::get_if<LeaseEnded>(&event)) {
        for (const auto& rec : live) {
            if (rec.id == le->id) {
                mark(rec.id, EndReason::Released);
                break;
            }
        }
    }

    // Cascade to transitive children (L2). Ending a child leaves its parent intact.
    bool progress = !ended_ids.empty();
    while (progress) {
        progress = false;
        for (const auto& rec : live) {
            if (ended_ids.contains(rec.id))
                continue;
            if (rec.terms.parent.has_value() && ended_ids.contains(*rec.terms.parent)) {
                mark(rec.id, EndReason::ParentEnded);
                progress = true;
            }
        }
    }

    return out;
}

struct Lease::SharedState {
    struct Entry {
        LeaseRecord record;
        std::function<void(EndReason)> on_end;
    };

    mutable std::mutex mu;
    LeaseId next_id = 1;
    std::unordered_map<LeaseId, Entry> entries;

    void apply(const LeaseEvent& event)
    {
        std::vector<std::pair<std::function<void(EndReason)>, EndReason>> callbacks;
        {
            std::lock_guard<std::mutex> lock(mu);
            std::vector<LeaseRecord> live;
            live.reserve(entries.size());
            for (const auto& [id, entry] : entries)
                live.push_back(entry.record);

            const auto ended = leases_ended_by(live, event);
            callbacks.reserve(ended.size());
            for (const auto& e : ended) {
                auto it = entries.find(e.id);
                if (it == entries.end())
                    continue;
                if (it->second.on_end)
                    callbacks.emplace_back(std::move(it->second.on_end), e.reason);
                entries.erase(it);
            }
        }
        for (auto& [cb, reason] : callbacks)
            cb(reason);
    }

    bool is_live(LeaseId id) const
    {
        std::lock_guard<std::mutex> lock(mu);
        return entries.contains(id);
    }
};

Lease::~Lease()
{
    release();
}

Lease::Lease(Lease&& other) noexcept
    : state_(std::move(other.state_))
    , id_(other.id_)
{
    other.state_.reset();
    other.id_ = 0;
}

Lease& Lease::operator=(Lease&& other) noexcept
{
    if (this != &other) {
        release();
        state_ = std::move(other.state_);
        id_ = other.id_;
        other.state_.reset();
        other.id_ = 0;
    }
    return *this;
}

bool Lease::active() const
{
    if (id_ == 0)
        return false;
    const auto locked = state_.lock();
    return locked && locked->is_live(id_);
}

void Lease::release()
{
    if (id_ == 0)
        return;
    const LeaseId id = id_;
    id_ = 0;
    const auto locked = state_.lock();
    state_.reset();
    if (locked)
        locked->apply(LeaseEnded{.id = id});
}

Leases::Leases()
    : state_(std::make_shared<Lease::SharedState>())
{
}

Leases::~Leases()
{
    shutdown();
}

Result<Lease> Leases::open(LeaseTerms terms, std::function<void(EndReason)> on_end)
{
    std::lock_guard<std::mutex> lock(state_->mu);
    if (terms.parent.has_value() && !state_->entries.contains(*terms.parent))
        return fail("parent lease is not active");
    const LeaseId id = state_->next_id++;
    state_->entries.emplace(id, Lease::SharedState::Entry{
        .record = LeaseRecord{.id = id, .terms = std::move(terms)},
        .on_end = std::move(on_end),
    });
    return Lease(state_, id);
}

void Leases::apply(const LeaseEvent& event)
{
    state_->apply(event);
}

void Leases::shutdown()
{
    std::vector<std::function<void(EndReason)>> callbacks;
    {
        std::lock_guard<std::mutex> lock(state_->mu);
        callbacks.reserve(state_->entries.size());
        for (auto& [id, entry] : state_->entries) {
            if (entry.on_end)
                callbacks.push_back(std::move(entry.on_end));
        }
        state_->entries.clear();
    }
    for (auto& cb : callbacks)
        cb(EndReason::Shutdown);
}

bool Leases::is_live(LeaseId id) const
{
    return state_->is_live(id);
}

std::vector<LeaseRecord> Leases::snapshot() const
{
    std::lock_guard<std::mutex> lock(state_->mu);
    std::vector<LeaseRecord> out;
    out.reserve(state_->entries.size());
    for (const auto& [id, entry] : state_->entries)
        out.push_back(entry.record);
    return out;
}

std::optional<std::int64_t> effective_lease_until(const PeerRecord& peer, std::int64_t rule_until) noexcept
{
    const std::int64_t guest_until = (peer.guest && peer.token_until > 0) ? peer.token_until : 0;
    if (guest_until > 0 && rule_until > 0)
        return (std::min)(guest_until, rule_until);
    if (guest_until > 0)
        return guest_until;
    if (rule_until > 0)
        return rule_until;
    return std::nullopt;
}

} // namespace pm::node
