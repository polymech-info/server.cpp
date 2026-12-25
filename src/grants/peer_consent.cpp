#include "pm/node/peer_consent.hpp"

#include <algorithm>

namespace pm::node {
namespace {

bool is_write_operation(std::string_view op) noexcept
{
    return op == "write" || op == "mkdir" || op == "move" || op == "delete"
        || op == "create" || op == "remove" || op == "rename";
}

std::string target_level_for_always(const CapabilitySpec& spec, std::string_view operation)
{
    switch (spec.levels) {
    case LevelFamily::ReadWriteAsk:
        return is_write_operation(operation) ? "write" : "read";
    case LevelFamily::BinaryAsk:
        return "use";
    case LevelFamily::SearchAsk:
        return (operation == "read" || operation == "content") ? "content" : "metadata";
    }
    return {};
}

bool policy_already_restricts_resource(const GrantPolicy& current,
                                       std::string_view capability,
                                       std::string_view resource)
{
    const auto it = current.capabilities.find(capability);
    if (it == current.capabilities.end() || it->second.rules.empty())
        return false;
    const ResourceRef want = ResourceRef::parse(resource);
    for (const auto& rule : it->second.rules) {
        if (!rule.resources.has_value())
            continue;
        for (const auto& ref : *rule.resources) {
            if (ref == want || (!ref.id.empty() && ref.id == want.id && (ref.kind.empty() || want.kind.empty())))
                return true;
        }
    }
    return false;
}

} // namespace

std::vector<ConsentScope> offered_scopes(const GrantPolicy& current, const GrantRequest& wants)
{
    std::vector<ConsentScope> out{
        ConsentScope::Deny,
        ConsentScope::ThisRequest,
        ConsentScope::WhileConnected,
    };

    const CapabilitySpec* spec = find_capability(wants.capability);
    if (!spec)
        return out;

    const std::string level = target_level_for_always(*spec, wants.operation);
    if (level.empty() || !capability_level_valid(*spec, level))
        return out;

    // Verify that plan_grant_edit accepts the resulting edit against `current` (C3).
    PeerConsentRequest probe;
    probe.capability = std::string(wants.capability);
    probe.operation = std::string(wants.operation);
    probe.resource = std::string(wants.resource);
    probe.document_revision = current.revision;
    const ConsentOutcome outcome = plan_consent(current, probe, ConsentScope::Always);
    if (const auto* edit = std::get_if<GrantEdit>(&outcome)) {
        if (plan_grant_edit(current, *edit))
            out.push_back(ConsentScope::Always);
    }
    return out;
}

ConsentOutcome plan_consent(const GrantPolicy& current,
                            const PeerConsentRequest& asked,
                            ConsentScope answer,
                            std::int64_t /*now_unix*/,
                            std::optional<LeaseId> connection_lease)
{
    switch (answer) {
    case ConsentScope::Deny:
        return ConsentDenied{};
    case ConsentScope::ThisRequest:
        return ConsentAllowedOnce{};
    case ConsentScope::WhileConnected: {
        PlannedAllowance out;
        out.peer = asked.peer;
        out.capability = asked.capability;
        out.operation = asked.operation;
        out.resource = asked.resource;
        out.parent = connection_lease;
        return out;
    }
    case ConsentScope::Always: {
        const CapabilitySpec* spec = find_capability(asked.capability);
        if (!spec || spec->status != CapabilityStatus::Active)
            return ConsentDenied{};
        const std::string level = target_level_for_always(*spec, asked.operation);
        if (level.empty() || !capability_level_valid(*spec, level))
            return ConsentDenied{};

        CapabilityEdit ce;
        ce.capability = std::string(spec->id);
        ce.level = level;
        // C1: If the existing rule already restricts resources (e.g. Only{a}), leave
        // `ce.resources` unset so `plan_grant_edit` keeps the resource list unchanged.
        // If the rule was unrestricted and the question named a specific resource,
        // scope the saved grant to just that resource.
        if (!asked.resource.empty()
            && !policy_already_restricts_resource(current, spec->id, asked.resource)) {
            ce.resources = ResourceScope::Only({ResourceRef::parse(asked.resource)});
        }

        GrantEdit edit;
        if (asked.document_revision > 0)
            edit.expected_revision = asked.document_revision;
        edit.capabilities.push_back(std::move(ce));
        return edit;
    }
    }
    return ConsentDenied{};
}

bool tools_consent_allows_requester(const GrantPolicy& policy) noexcept
{
    const auto it = policy.capabilities.find("tools.call");
    if (it == policy.capabilities.end())
        return false;
    for (const auto& rule : it->second.rules) {
        if (rule.level != "off" && rule.conditions.consent == "requester")
            return true;
    }
    return false;
}

std::string_view consent_scope_name(ConsentScope scope) noexcept
{
    switch (scope) {
    case ConsentScope::Deny:
        return "deny";
    case ConsentScope::ThisRequest:
        return "this_request";
    case ConsentScope::WhileConnected:
        return "while_connected";
    case ConsentScope::Always:
        return "always";
    }
    return "deny";
}

std::optional<ConsentScope> parse_consent_scope(std::string_view token) noexcept
{
    if (token == "deny")
        return ConsentScope::Deny;
    if (token == "this_request" || token == "once")
        return ConsentScope::ThisRequest;
    if (token == "while_connected" || token == "session")
        return ConsentScope::WhileConnected;
    if (token == "always" || token == "persist_read" || token == "persist_write" || token == "persist_on")
        return ConsentScope::Always;
    return std::nullopt;
}

} // namespace pm::node
