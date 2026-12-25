#include "pm/node/admission.hpp"

namespace pm::node {
namespace {

bool parse_decimal_u32(std::string_view text, unsigned max_value, unsigned& out) noexcept
{
    if (text.empty() || text.size() > 3)
        return false;
    if (text.size() > 1 && text[0] == '0')
        return false;
    unsigned value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9')
            return false;
        value = value * 10u + static_cast<unsigned>(ch - '0');
    }
    if (value > max_value)
        return false;
    out = value;
    return true;
}

bool parse_ipv4_u32(std::string_view text, std::uint32_t& out) noexcept
{
    std::uint32_t result = 0;
    std::size_t pos = 0;
    for (int octet = 0; octet < 4; ++octet) {
        const std::size_t dot = (octet < 3) ? text.find('.', pos) : text.size();
        if (octet < 3 && dot == std::string_view::npos)
            return false;
        unsigned part = 0;
        if (!parse_decimal_u32(text.substr(pos, dot - pos), 255u, part))
            return false;
        result = (result << 8) | static_cast<std::uint32_t>(part);
        pos = dot + 1;
    }
    if (pos != text.size() + 1)
        return false;
    out = result;
    return true;
}

bool parse_cidr_parts(std::string_view raw, std::uint32_t& base, int& prefix) noexcept
{
    const auto slash = raw.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= raw.size())
        return false;
    if (!parse_ipv4_u32(raw.substr(0, slash), base))
        return false;
    unsigned bits = 0;
    if (!parse_decimal_u32(raw.substr(slash + 1), 32u, bits))
        return false;
    prefix = static_cast<int>(bits);
    return true;
}

} // namespace

bool ipv4_cidr_valid(std::string_view cidr) noexcept
{
    std::uint32_t base = 0;
    int prefix = 0;
    return parse_cidr_parts(cidr, base, prefix);
}

bool ipv4_cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept
{
    std::uint32_t base = 0;
    std::uint32_t addr = 0;
    int prefix = 0;
    if (!parse_cidr_parts(cidr, base, prefix) || !parse_ipv4_u32(ipv4, addr))
        return false;
    if (prefix == 0)
        return true;
    const std::uint32_t mask = prefix == 32 ? 0xffffffffu : (~0u << (32 - prefix));
    return (base & mask) == (addr & mask);
}

Result<Cidr> Cidr::parse(std::string_view raw)
{
    std::uint32_t base = 0;
    int prefix = 0;
    if (!parse_cidr_parts(raw, base, prefix))
        return fail("invalid CIDR: " + std::string(raw));
    const std::uint32_t mask = prefix == 0 ? 0u : (prefix == 32 ? 0xffffffffu : (~0u << (32 - prefix)));
    return Cidr{
        .text = std::string(raw),
        .base = base & mask,
        .prefix = prefix,
    };
}

bool Cidr::contains(std::string_view ipv4) const noexcept
{
    std::uint32_t addr = 0;
    if (!parse_ipv4_u32(ipv4, addr))
        return false;
    if (prefix == 0)
        return true;
    const std::uint32_t mask = prefix == 32 ? 0xffffffffu : (~0u << (32 - prefix));
    return (base & mask) == (addr & mask);
}

AdmitOutcome admit(const PeerRepository& repo,
                   const Arrival& arrival,
                   std::string_view bearer,
                   const TokenHasher& hash_token,
                   std::int64_t now_unix)
{
    if (bearer.empty())
        return {AdmitStatus::MissingToken, std::nullopt, "missing bearer token"};
    if (!hash_token)
        return {AdmitStatus::StorageError, std::nullopt, "token hasher not configured"};

    const TokenHash digest = hash_token(bearer);
    if (digest.empty())
        return {AdmitStatus::UnknownToken, std::nullopt, "invalid bearer token"};

    auto found = repo.find_by_token_hash(digest);
    if (!found)
        return {AdmitStatus::StorageError, std::nullopt, found.error().message};
    if (!found->has_value())
        return {AdmitStatus::UnknownToken, std::nullopt, "unknown peer token"};

    PeerRecord peer = std::move(**found);
    if (peer.trust != PeerTrust::Paired)
        return {AdmitStatus::Revoked, std::nullopt, "peer is not paired"};

    if (peer.guest && peer.token_until > 0 && now_unix > 0 && now_unix >= peer.token_until)
        return {AdmitStatus::GuestExpired, std::nullopt, "guest token expired"};

    return {
        AdmitStatus::Ok,
        Admitted{.peer = std::move(peer), .arrival = arrival},
        {},
    };
}

GrantDecision permit(const Admitted& admitted,
                     const GrantRequest& request,
                     std::int64_t now_unix,
                     std::string_view http_method,
                     std::string_view http_path,
                     const chat::GuestPolicy* guest_policy)
{
    const auto& policy = guest_policy ? *guest_policy : chat::default_guest_policy();
    const bool is_guest = admitted.peer.guest || policy.is_guest_id(admitted.peer.id);

    if (is_guest) {
        if (admitted.peer.token_until > 0 && now_unix > 0 && now_unix >= admitted.peer.token_until)
            return {Verdict::Deny, "guest token expired"};
        if (!http_path.empty() && !policy.is_allowed_v1_route(http_method, http_path))
            return {Verdict::Deny, "guest route not allowed"};
    }

    const ArrivalContext ctx{
        .local_ipv4 = admitted.arrival.local_ipv4,
        .remote_ipv4 = admitted.arrival.remote_ipv4,
        .interface_id = admitted.arrival.interface_id,
        .peer_id = admitted.peer.id,
    };
    return evaluate_grant(admitted.peer.allow_peer, request, ctx, now_unix);
}

} // namespace pm::node
