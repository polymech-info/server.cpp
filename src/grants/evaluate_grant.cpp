#include "pm/node/grants.hpp"

#include <cstdint>

namespace pm::node {
namespace {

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
            || (spec.id == "input.control" && (operation == "use" || operation == "send"))
            || (spec.id == "chat.turn" && operation == "turn")
            || (spec.id == "tools.call" && operation == "call")
            || (spec.id == "host.wake" && (operation == "send" || operation == "start"))
            || (spec.id == "host.commands" && (operation == "list" || operation == "run"));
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

    const auto found = policy.capabilities.find(spec->id);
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
