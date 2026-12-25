#pragma once

#include "pm/node/grants.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/result.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

namespace pm::node {

using LeaseId = std::uint64_t;

enum class EndReason {
    Released,
    Expired,
    Narrowed,
    Revoked,
    ParentEnded,
    Shutdown,
};

struct LeaseTerms {
    PeerId peer;
    /// Empty for peer-wide leases (e.g. a data channel); canonical capability id otherwise.
    std::string capability;
    /// Absolute Unix timestamp (seconds). Absent means no time limit.
    std::optional<std::int64_t> until_unix;
    /// Optional parent lease. When the parent ends, all children end with `ParentEnded`.
    std::optional<LeaseId> parent;
};

struct LeaseRecord {
    LeaseId id = 0;
    LeaseTerms terms;
};

struct GrantChanged {
    PeerId peer;
    std::vector<CapabilityChange> changes;
};

struct PeerRevoked {
    PeerId peer;
};

struct TimePassed {
    std::int64_t now_unix = 0;
};

struct LeaseEnded {
    LeaseId id = 0;
};

using LeaseEvent = std::variant<GrantChanged, PeerRevoked, TimePassed, LeaseEnded>;

struct Ended {
    LeaseId id = 0;
    EndReason reason = EndReason::Released;
    bool operator==(const Ended&) const = default;
};

/// Pure function (R9, R17): returns every lease ended by @p event, including
/// transitive children (marked `ParentEnded`).
[[nodiscard]] std::vector<Ended> leases_ended_by(std::span<const LeaseRecord> live,
                                                 const LeaseEvent& event);

class Leases;

/// RAII handle to a live lease. Destroying it releases the lease (and ends its children).
/// Safe even if the owning `Leases` table is destroyed before the handle.
class Lease {
public:
    Lease() = default;
    ~Lease();

    Lease(Lease&& other) noexcept;
    Lease& operator=(Lease&& other) noexcept;
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;

    [[nodiscard]] LeaseId id() const noexcept { return id_; }
    [[nodiscard]] bool valid() const noexcept { return !state_.expired() && id_ != 0; }
    [[nodiscard]] bool active() const;
    void release();

private:
    friend class Leases;
    struct SharedState;
    Lease(std::weak_ptr<SharedState> state, LeaseId id) noexcept
        : state_(std::move(state))
        , id_(id)
    {
    }

    std::weak_ptr<SharedState> state_;
    LeaseId id_ = 0;
};

/// Allowance granted for the lifetime of a lease (e.g. "while connected").
struct Allowance {
    GrantRequest covers;
    Lease lease;

    [[nodiscard]] bool allows(const GrantRequest& req) const
    {
        return lease.active()
            && covers.capability == req.capability
            && (covers.operation.empty() || covers.operation == req.operation)
            && (covers.resource.empty() || covers.resource == req.resource);
    }
};

/// Thread-safe table of live leases (R9, R17). Runs `on_end` callbacks outside its lock.
class Leases {
public:
    Leases();
    ~Leases();

    Leases(const Leases&) = delete;
    Leases& operator=(const Leases&) = delete;

    [[nodiscard]] Result<Lease> open(LeaseTerms terms, std::function<void(EndReason)> on_end = {});
    void apply(const LeaseEvent& event);
    void shutdown();

    [[nodiscard]] bool is_live(LeaseId id) const;
    [[nodiscard]] std::vector<LeaseRecord> snapshot() const;

private:
    friend class Lease;
    std::shared_ptr<Lease::SharedState> state_;
};

/// Computes the effective expiry for a lease under a peer (takes the earlier of guest `token_until` and `rule_until`).
[[nodiscard]] std::optional<std::int64_t> effective_lease_until(const PeerRecord& peer,
                                                                std::int64_t rule_until = 0) noexcept;

} // namespace pm::node
