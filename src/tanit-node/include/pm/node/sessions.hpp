#pragma once

// Live calls accepted under one grant revision, backed by `pm::node::Leases`.
// A later revoke or a narrower grant cancels the matching ones via `leases_ended_by`.
// The caller drops the object when the call ends.

#include "pm/node/leases.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace pm::node {

class LiveSession {
public:
    /// Observes the peer's epoch at construction. A cancel that landed first
    /// makes the session cancelled immediately.
    LiveSession(std::string peer_id, std::string capability, int revision);
    /// @p epoch is the value of `sessions_epoch` from before this call was admitted.
    LiveSession(std::string peer_id, std::string capability, int revision, std::uint64_t epoch);
    ~LiveSession();

    LiveSession(const LiveSession&) = delete;
    LiveSession& operator=(const LiveSession&) = delete;

    [[nodiscard]] bool cancelled() const noexcept;

private:
    void admit(std::string peer_id, std::string capability, int revision, std::uint64_t epoch);

    std::uint64_t epoch_ = 0;
    std::string peer_;
    std::shared_ptr<std::atomic<bool>> cancel_;
    Lease lease_;
};

/// The generation `sessions_cancel` has published for this peer. Read it before
/// admitting a call, and pass that value to `LiveSession`.
[[nodiscard]] std::uint64_t sessions_epoch(std::string_view peer_id);

/// Applies a `GrantChanged` event from a grant commit directly to the live lease table (R9).
void sessions_apply(const GrantChanged& changed);

/// Shared live lease table (folded into `Node` in M5).
[[nodiscard]] Leases& sessions_leases();

/// `capability` empty cancels every live call for the peer and moves its epoch.
/// Otherwise only that capability (`vfs`, `audio.capture`, `video.capture`, `chat.turn`,
/// `tools.call`, `search`, `host.wake`, or legacy short names).
void sessions_cancel(std::string_view peer_id, std::string_view capability);

} // namespace pm::node
