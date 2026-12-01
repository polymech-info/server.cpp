#pragma once

// Live calls accepted under one grant revision. A later revoke or a narrower
// grant cancels the matching ones. The caller drops the object when the call ends.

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

    std::uint64_t id_ = 0;
    std::uint64_t epoch_ = 0;
    std::string peer_;
    std::shared_ptr<std::atomic<bool>> cancel_;
};

/// The generation `sessions_cancel` has published for this peer. Read it before
/// admitting a call, and pass that value to `LiveSession`.
[[nodiscard]] std::uint64_t sessions_epoch(std::string_view peer_id);

/// `capability` empty cancels every live call for the peer and moves its epoch.
/// Otherwise only that capability (`files`, `audio`, `video`, `chat`, `tools`,
/// or a canonical id such as `vfs`).
void sessions_cancel(std::string_view peer_id, std::string_view capability);

} // namespace pm::node
