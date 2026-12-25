#pragma once

// Mesh peer consent for `allow_peer` level=ask (v4.md §4.12).
//
// Built on `pm::security::Questions<pm::node::PeerConsentRequest, pm::node::ConsentScope>`,
// pure `pm::node::plan_consent` / `pm::node::offered_scopes`, `pm::node::Leases`,
// and `pm::node::commit_grant_edit`.
//
// Flow:
//   grant_authorize(...) → Ask
//   authorize_peer(...)  → checks active WhileConnected allowances, then asks
//                          `peer_consent_questions()` up to a fixed deadline.
//     Deny / timeout / no surface → Decision::Deny (HTTP 403 EASK with optional consent_id)
//     ThisRequest    → Decision::Allow (stores nothing; C2)
//     WhileConnected → lease-bound Allowance in `sessions_leases()`; Decision::Allow
//     Always         → GrantEdit via `commit_grant_edit` (expected_revision checked; C4)

#include "lan/pair_store.hpp"
#include "pm/node/peer_consent.hpp"
#include "security/questions.hpp"

#include <chrono>
#include <cstdint>
#include <string_view>

namespace pm::lan {

using PeerConsentQuestions =
    pm::security::Questions<pm::node::PeerConsentRequest, pm::node::ConsentScope>;
using PeerConsentSurface = pm::security::QuestionSurface<pm::node::PeerConsentRequest>;

/// Process-scoped peer-consent question queue (folded into `Node` in M5).
[[nodiscard]] PeerConsentQuestions& peer_consent_questions();

/// Registers a host-level peer-consent surface so it stays attached across
/// `bind_active_node` / `Node` restarts.
void register_peer_consent_surface(PeerConsentSurface* surface);
void unregister_peer_consent_surface(PeerConsentSurface* surface);

/// Configurable hold deadline for `authorize_peer` (default: 30s).
void set_peer_consent_deadline(std::chrono::milliseconds timeout);
[[nodiscard]] std::chrono::milliseconds peer_consent_deadline() noexcept;

/// Clears in-memory `WhileConnected` allowances (tests, identity reset).
void clear_mesh_consent_allowances();
/// Drops `WhileConnected` allowances for one peer (empty capability drops all for that peer).
void clear_mesh_consent_allowances(std::string_view peer_id, std::string_view capability);

/// Withdraws any open peer-consent questions belonging to @p peer_id (e.g. on revoke).
void withdraw_peer_consent_questions(std::string_view peer_id);

/// True when an active `WhileConnected` allowance lease covers this exact peer,
/// capability, operation, resource, and capability revision.
[[nodiscard]] bool mesh_consent_allowance_allows(std::string_view peer_id,
                                                 std::string_view capability,
                                                 std::string_view operation,
                                                 std::string_view resource,
                                                 int capability_revision);

/// Policy + optional consent for one inbound call.
/// Allow / Deny / Unsupported pass through. Ask consults active allowances,
/// then asks `peer_consent_questions()` up to `peer_consent_deadline()`.
/// @p consent_id_out receives the QuestionId if a question was opened.
[[nodiscard]] Decision authorize_peer(const PairStore* store, Peer& peer, std::string_view capability,
                                      std::string_view operation, std::string_view resource,
                                      std::string_view local_ipv4 = {},
                                      std::uint64_t* consent_id_out = nullptr);

/// HTTP body helpers. EASK = capability is ask and consent did not allow.
[[nodiscard]] nlohmann::json mesh_ask_refusal(const Peer& peer, std::string_view capability,
                                              std::string_view message,
                                              std::uint64_t consent_id = 0,
                                              int retry_after_ms = 0);
[[nodiscard]] nlohmann::json mesh_grant_refusal(const Peer& peer, std::string_view message);

} // namespace pm::lan
