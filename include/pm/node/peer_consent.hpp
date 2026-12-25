#pragma once

// Pure peer-consent decision model (v4.md §4.12).
// Lives in pm-node-core: zero JSON, zero filesystem, zero UI.

#include "pm/node/admission.hpp"
#include "pm/node/grants.hpp"
#include "pm/node/leases.hpp"
#include "pm/node/peer_record.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pm::node {

enum class ConsentScope {
    Deny,
    ThisRequest,
    WhileConnected,
    Always,
};

struct PeerConsentRequest {
    PeerId peer;
    std::string peer_name;
    std::string capability;
    std::string operation;
    std::string resource;
    Arrival arrival;
    int capability_revision = 0;
    int document_revision = 0;
    std::vector<ConsentScope> offered;
};

struct ConsentDenied {};

struct ConsentAllowedOnce {};

struct PlannedAllowance {
    PeerId peer;
    std::string capability;
    std::string operation;
    std::string resource;
    std::optional<LeaseId> parent;
    std::optional<std::int64_t> until_unix;
};

using ConsentOutcome = std::variant<ConsentDenied, ConsentAllowedOnce, PlannedAllowance, GrantEdit>;

/// Pure function (C3): returns every ConsentScope that `plan_consent` will accept
/// for @p current and @p wants. A dialog button outside this list is a bug.
[[nodiscard]] std::vector<ConsentScope> offered_scopes(const GrantPolicy& current,
                                                       const GrantRequest& wants);

/// Pure function (C1, C2, D9, D10): turns a peer-consent answer into the exact
/// action to perform (Deny, one-shot allow, lease-bound allowance, or GrantEdit).
[[nodiscard]] ConsentOutcome plan_consent(const GrantPolicy& current,
                                          const PeerConsentRequest& asked,
                                          ConsentScope answer,
                                          std::int64_t now_unix = 0,
                                          std::optional<LeaseId> connection_lease = std::nullopt);

/// Pure helper (D12): returns true only when a `tools.call` rule explicitly sets
/// `conditions.consent == "requester"`. Default (absent or `"owner"`) is owner-only.
[[nodiscard]] bool tools_consent_allows_requester(const GrantPolicy& policy) noexcept;

/// Stable wire token for ConsentScope (`"deny"`, `"this_request"`, `"while_connected"`, `"always"`).
[[nodiscard]] std::string_view consent_scope_name(ConsentScope scope) noexcept;
[[nodiscard]] std::optional<ConsentScope> parse_consent_scope(std::string_view token) noexcept;

} // namespace pm::node
