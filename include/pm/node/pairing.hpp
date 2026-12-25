#pragma once

// Pairing window and confirm (v4.md §4.5). Pure window transitions.
// confirm_pairing writes one peer row through PeerRepository.

#include "pm/node/guest_policy.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/repositories.hpp"
#include "pm/node/result.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

enum class PairingPhase {
    Closed,
    Open,
    Held,
    Locked,
    Expired,
    Confirmed,
};

/// Ticket, expiry, and failure count for one pairing window.
class PairingWindow {
public:
    void open(std::string ticket, std::int64_t expires_unix);
    void close();

    /// Moves Open → Held when @p ticket matches and the window is live.
    [[nodiscard]] Result<void> hold(std::string_view ticket, std::int64_t now_unix);

    void release_hold();

    /// Records a bad secret. Eight failures lock the window for 30 seconds.
    void note_failure(std::int64_t now_unix);

    void mark_confirmed();
    void mark_expired();

    [[nodiscard]] PairingPhase phase() const noexcept { return phase_; }
    [[nodiscard]] const std::string& ticket() const noexcept { return ticket_; }
    [[nodiscard]] int failures() const noexcept { return failures_; }
    [[nodiscard]] bool locked(std::int64_t now_unix) const noexcept;
    [[nodiscard]] bool expired(std::int64_t now_unix) const noexcept;

private:
    PairingPhase phase_ = PairingPhase::Closed;
    std::string ticket_;
    std::int64_t expires_unix_ = 0;
    std::int64_t locked_until_unix_ = 0;
    int failures_ = 0;
};

struct PairOffer {
    std::string peer_id;
    std::string name;
    std::string tls_fp;
    std::vector<std::string> urls;
    std::string sealed_dial;
    bool guest = false;
};

struct PairConfirm {
    /// Issued once. Callers must not log it.
    std::string token;
    PeerRecord peer;
};

struct PairingCrypto {
    std::function<bool(std::uint8_t* out, std::size_t n)> random_bytes;
    std::function<std::string(std::string_view text)> sha256_hex;
};

/// Writes the row with every capability off in one commit and issues the token.
/// A guest re-pair keeps the grants already on that guest. Native pairing
/// starts from every grant off. Guest defaults are applied afterwards by the host.
[[nodiscard]] Result<PairConfirm> confirm_pairing(PairingWindow& window,
                                                 const PairOffer& offer,
                                                 PeerRepository& store,
                                                 const PairingCrypto& crypto,
                                                 std::int64_t now_unix,
                                                 std::size_t max_peers = 64);

[[nodiscard]] bool peer_id_ok(std::string_view id) noexcept;
[[nodiscard]] bool pin_ok(std::string_view pin) noexcept;

} // namespace pm::node
