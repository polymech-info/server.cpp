#pragma once

#include "pm/node/grants.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/repositories.hpp"
#include "pm/node/result.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace pm::node {

/// Parsed IPv4 CIDR value type shared by admission and planning.
struct Cidr {
    std::string text;
    std::uint32_t base = 0;
    int prefix = 0;

    [[nodiscard]] static Result<Cidr> parse(std::string_view raw);
    [[nodiscard]] bool contains(std::string_view ipv4) const noexcept;
    bool operator==(const Cidr& other) const noexcept { return base == other.base && prefix == other.prefix; }
};

/// Transport carrier on which a request arrived.
enum class CarrierKind {
    LanTls,
    LoopbackHttp,
    WebRtcData,
    Relay,
};

/// Transport metadata for one incoming request.
struct Arrival {
    CarrierKind carrier = CarrierKind::LanTls;
    std::string local_ipv4;
    std::string remote_ipv4;
    std::string interface_id;
};

/// Authenticated peer plus the arrival context of the current request.
struct Admitted {
    PeerRecord peer;
    Arrival arrival;
};

enum class AdmitStatus {
    Ok,
    MissingToken,
    UnknownToken,
    Revoked,
    GuestExpired,
    StorageError,
};

struct AdmitOutcome {
    AdmitStatus status = AdmitStatus::MissingToken;
    std::optional<Admitted> admitted;
    std::string reason;

    [[nodiscard]] bool ok() const noexcept { return status == AdmitStatus::Ok && admitted.has_value(); }
};

/// Host-supplied SHA-256 hex hasher (keeps `pm-node-core` independent of any crypto library).
using TokenHasher = std::function<TokenHash(std::string_view)>;

/// Answers "who sent this?" from a `PeerRepository` (R7, R8, R12).
/// Checks token presence, hash lookup, `PeerTrust::Paired`, and guest `token_until`.
[[nodiscard]] AdmitOutcome admit(const PeerRepository& repo,
                                 const Arrival& arrival,
                                 std::string_view bearer,
                                 const TokenHasher& hash_token,
                                 std::int64_t now_unix = 0);

/// Answers "may this admitted peer do this?" from the registry, policy, and guest route allowlist.
/// Pure function: opens no files, takes no locks (R12).
[[nodiscard]] GrantDecision permit(const Admitted& admitted,
                                   const GrantRequest& request,
                                   std::int64_t now_unix = 0,
                                   std::string_view http_method = {},
                                   std::string_view http_path = {},
                                   const chat::GuestPolicy* guest_policy = nullptr);

} // namespace pm::node
