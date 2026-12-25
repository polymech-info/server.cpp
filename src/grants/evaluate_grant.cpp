#include "pm/node/grants.hpp"

#include <cstdint>
#include <cstdio>

namespace pm::node {
namespace {

bool parse_ipv4(std::string_view text, std::uint32_t& out) noexcept
{
    unsigned a = 0;
    unsigned b = 0;
    unsigned c = 0;
    unsigned d = 0;
    char extra = 0;
    const std::string buf(text);
    if (std::sscanf(buf.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4)
        return false;
    if (a > 255 || b > 255 || c > 255 || d > 255)
        return false;
    out = (static_cast<std::uint32_t>(a) << 24)
        | (static_cast<std::uint32_t>(b) << 16)
        | (static_cast<std::uint32_t>(c) << 8)
        | static_cast<std::uint32_t>(d);
    return true;
}

bool parse_cidr(std::string_view cidr, std::uint32_t& base, int& prefix) noexcept
{
    const auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= cidr.size())
        return false;
    if (!parse_ipv4(cidr.substr(0, slash), base))
        return false;
    unsigned bits = 0;
    char extra = 0;
    const std::string p(cidr.substr(slash + 1));
    if (std::sscanf(p.c_str(), "%u%c", &bits, &extra) != 1 || bits > 32)
        return false;
    prefix = static_cast<int>(bits);
    return true;
}

Verdict level_verdict(const CapabilitySpec& spec, std::string_view raw_level, std::string_view operation) noexcept
{
    const std::string level = normalize_capability_level(spec, raw_level);
    if (level.empty() || level == "off")
        return Verdict::Deny;

    switch (spec.levels) {
    case LevelFamily::ReadWriteAsk: {
        const bool read_op = operation == "list" || operation == "stat" || operation == "read"
            || operation == "resolve";
        const bool write_op = operation == "write" || operation == "mkdir" || operation == "move"
            || operation == "delete";
        if (level == "ask" && (read_op || write_op))
            return Verdict::Ask;
        if (level == "read" && read_op)
            return Verdict::Allow;
        if (level == "write" && (read_op || write_op))
            return Verdict::Allow;
        return Verdict::Deny;
    }
    case LevelFamily::SearchAsk: {
        const bool query = operation == "query";
        const bool read = operation == "read";
        if (level == "ask" && (query || read))
            return Verdict::Ask;
        if ((level == "metadata" || level == "content") && query)
            return Verdict::Allow;
        if (level == "content" && read)
            return Verdict::Allow;
        return Verdict::Deny;
    }
    case LevelFamily::BinaryAsk: {
        const bool known_op = (spec.id == "audio.capture" && operation == "start")
            || (spec.id == "video.capture" && operation == "start")
            || (spec.id == "chat.turn" && operation == "turn")
            || (spec.id == "tools.call" && operation == "call")
            || (spec.id == "host.wake" && (operation == "send" || operation == "start"));
        if (!known_op)
            return Verdict::Deny;
        if (level == "use")
            return Verdict::Allow;
        if (level == "ask")
            return Verdict::Ask;
        return Verdict::Deny;
    }
    }
    return Verdict::Deny;
}

bool resource_matches_spec(const CapabilitySpec& spec, const ResourceRef& rule_ref, const ResourceRef& req_ref) noexcept
{
    if (rule_ref == req_ref)
        return true;
    // Allow bare resource names when they match the capability's default resource kind (e.g. `photos` vs `mount:photos`).
    if (!spec.resource_kind.empty() && rule_ref.id == req_ref.id) {
        const bool rule_default = rule_ref.kind.empty() || rule_ref.kind == spec.resource_kind;
        const bool req_default = req_ref.kind.empty() || req_ref.kind == spec.resource_kind;
        if (rule_default && req_default)
            return true;
    }
    return false;
}

bool rule_resource_ok(const CapabilitySpec& spec, const CapabilityRule& rule, std::string_view resource,
                      bool describe) noexcept
{
    if (!rule.resources.has_value())
        return true;
    if (rule.resources->empty())
        return false;
    if (resource.empty())
        return describe;
    const ResourceRef req_ref = ResourceRef::parse(resource);
    for (const auto& entry : *rule.resources) {
        if (resource_matches_spec(spec, entry, req_ref))
            return true;
    }
    return false;
}

bool rule_network_ok(const CapabilityRule& rule, std::string_view local_ipv4, bool describe) noexcept
{
    if (!rule.conditions.networks.has_value())
        return true;
    if (rule.conditions.networks->empty())
        return false;
    if (local_ipv4.empty())
        return describe;
    for (const auto& cidr : *rule.conditions.networks) {
        if (ipv4_cidr_contains(cidr, local_ipv4))
            return true;
    }
    return false;
}

bool rule_expired(const CapabilityRule& rule, std::int64_t now_unix) noexcept
{
    return now_unix > 0 && rule.conditions.until > 0 && now_unix >= rule.conditions.until;
}

GrantDecision evaluate_impl(const GrantPolicy& policy, const GrantRequest& request,
                            const ArrivalContext& arrival, std::int64_t now_unix, bool describe)
{
    const CapabilitySpec* spec = find_capability(request.capability);
    if (!spec || spec->status == CapabilityStatus::Reserved)
        return {Verdict::Unsupported, "capability is reserved or unknown"};

    const auto found = policy.capabilities.find(std::string(spec->id));
    if (found == policy.capabilities.end() || found->second.rules.empty())
        return {Verdict::Deny, "no rules for capability"};

    bool saw_ask = false;
    for (const auto& rule : found->second.rules) {
        if (rule_expired(rule, now_unix))
            continue;
        if (!rule_resource_ok(*spec, rule, request.resource, describe))
            continue;
        if (!rule_network_ok(rule, arrival.local_ipv4, describe))
            continue;
        const Verdict v = level_verdict(*spec, rule.level, request.operation);
        if (v == Verdict::Allow)
            return {Verdict::Allow, "allowed by rule"};
        if (v == Verdict::Ask)
            saw_ask = true;
    }
    if (saw_ask)
        return {Verdict::Ask, "consent required"};
    return {Verdict::Deny, "denied by rules"};
}

} // namespace

bool ipv4_cidr_valid(std::string_view cidr) noexcept
{
    std::uint32_t base = 0;
    int prefix = 0;
    return parse_cidr(cidr, base, prefix);
}

bool ipv4_cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept
{
    std::uint32_t base = 0;
    std::uint32_t addr = 0;
    int prefix = 0;
    if (!parse_cidr(cidr, base, prefix) || !parse_ipv4(ipv4, addr))
        return false;
    if (prefix == 0)
        return true;
    const std::uint32_t mask = prefix == 32 ? 0xffffffffu : (~0u << (32 - prefix));
    return (base & mask) == (addr & mask);
}

GrantDecision evaluate_grant(const GrantPolicy& policy, const GrantRequest& request,
                             const ArrivalContext& arrival, std::int64_t now_unix)
{
    return evaluate_impl(policy, request, arrival, now_unix, false);
}

GrantDecision describe_grant(const GrantPolicy& policy, std::string_view capability,
                             std::string_view operation, std::string_view local_ipv4,
                             std::int64_t now_unix)
{
    return evaluate_impl(policy, {capability, operation, {}}, {local_ipv4, {}, {}, {}}, now_unix, true);
}

} // namespace pm::node
