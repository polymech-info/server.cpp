#include "pm/node/grants.hpp"

#include <algorithm>
#include <cstdio>
#include <set>

namespace pm::node {
namespace {

constexpr int k_min_grant_prefix = 8;
constexpr std::size_t k_max_networks = 16;

bool validate_networks(const std::vector<std::string>& raw, std::vector<std::string>& clean, std::string& err)
{
    clean.clear();
    for (const auto& cidr : raw) {
        if (!ipv4_cidr_valid(cidr)) {
            err = "invalid network CIDR: " + cidr;
            return false;
        }
        const auto slash = cidr.find('/');
        unsigned bits = 0;
        std::sscanf(cidr.substr(slash + 1).c_str(), "%u", &bits);
        if (static_cast<int>(bits) < k_min_grant_prefix) {
            err = "network CIDR is wider than /8: " + cidr;
            return false;
        }
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > k_max_networks) {
        err = "at most 16 networks per device";
        return false;
    }
    return true;
}

ResourceRef canonical_resource(const CapabilitySpec& spec, ResourceRef ref)
{
    if (ref.kind.empty() && !spec.resource_kind.empty())
        ref.kind = std::string(spec.resource_kind);
    return ref;
}

bool remove_resource_from_rules(const CapabilitySpec& spec, std::vector<CapabilityRule>& rules,
                                const ResourceRef& target)
{
    bool removed = false;
    const ResourceRef canon = canonical_resource(spec, target);
    for (auto it = rules.begin(); it != rules.end();) {
        if (!it->resources.has_value()) {
            ++it;
            continue;
        }
        auto& list = *it->resources;
        const auto before = list.size();
        std::erase_if(list, [&](const ResourceRef& item) {
            return canonical_resource(spec, item) == canon;
        });
        if (list.size() != before)
            removed = true;
        if (list.empty())
            it = rules.erase(it);
        else
            ++it;
    }
    return removed;
}

} // namespace

GrantPlanResult plan_grant_change(const GrantPolicy& current, const GrantPatch& patch)
{
    GrantPlanResult result;
    result.next = current;

    if (patch.expected_revision.has_value() && current.revision != *patch.expected_revision) {
        result.error = "expected revision mismatch";
        return result;
    }

    std::set<std::string> affected;

    // 1. Default-level replacements.
    for (const auto& [cap_id, raw_level] : patch.replace_default_levels) {
        const CapabilitySpec* spec = find_capability(cap_id);
        if (!spec || spec->status != CapabilityStatus::Active) {
            result.error = "unknown or reserved capability: " + cap_id;
            return result;
        }
        if (!capability_level_valid(*spec, raw_level)) {
            result.error = "invalid level for " + cap_id + ": " + raw_level;
            return result;
        }
        const std::string level = normalize_capability_level(*spec, raw_level);
        auto& cap = result.next.capabilities[cap_id];
        // Preserve existing network/lifetime conditions from the first rule when replacing the default level.
        RuleConditions preserved{};
        if (!cap.rules.empty())
            preserved = cap.rules.front().conditions;
        cap.rules.clear();
        const bool has_conditions = preserved.networks.has_value() || preserved.until > 0
            || preserved.idle_sec > 0
            || (preserved.unknown_conditions.is_object() && !preserved.unknown_conditions.empty());
        if (level != "off" || has_conditions) {
            CapabilityRule rule;
            rule.level = level;
            rule.conditions = std::move(preserved);
            cap.rules.push_back(std::move(rule));
        }
        affected.insert(cap_id);
    }

    // 2. Per-resource rule edits (multi-rule safe: works for vfs, audio.capture, video.capture, tools.call, ...).
    for (const auto& edit : patch.resource_edits) {
        const CapabilitySpec* spec = find_capability(edit.capability);
        if (!spec || spec->status != CapabilityStatus::Active) {
            result.error = "unknown or reserved capability: " + edit.capability;
            return result;
        }
        if (edit.resource.empty()) {
            result.error = "resource id is required for " + edit.capability;
            return result;
        }
        if (!capability_level_valid(*spec, edit.level)) {
            result.error = "invalid level for " + edit.capability + ": " + edit.level;
            return result;
        }
        std::optional<std::vector<std::string>> clean_nets;
        if (edit.networks.has_value()) {
            std::vector<std::string> validated;
            if (!validate_networks(*edit.networks, validated, result.error))
                return result;
            clean_nets = std::move(validated);
        }
        const std::string level = normalize_capability_level(*spec, edit.level);
        const ResourceRef canon = canonical_resource(*spec, edit.resource);
        auto& cap = result.next.capabilities[edit.capability];
        // Remove any prior entry for this resource before inserting the new level.
        remove_resource_from_rules(*spec, cap.rules, canon);
        if (level != "off") {
            CapabilityRule rule;
            rule.level = level;
            rule.resources = std::vector<ResourceRef>{canon};
            if (clean_nets.has_value())
                rule.conditions.networks = std::move(clean_nets);
            cap.rules.push_back(std::move(rule));
        }
        affected.insert(edit.capability);
    }

    // 3. Network condition replacement (explicit empty list clears networks; omitted preserves them).
    if (patch.replace_networks.has_value()) {
        std::vector<std::string> clean;
        if (!validate_networks(*patch.replace_networks, clean, result.error))
            return result;
        auto apply_nets = [&](const std::string& cap_id) {
            auto& cap = result.next.capabilities[cap_id];
            if (cap.rules.empty() && !clean.empty()) {
                CapabilityRule rule;
                rule.level = "off";
                rule.conditions.networks = clean;
                cap.rules.push_back(std::move(rule));
            } else {
                for (auto& rule : cap.rules)
                    rule.conditions.networks = clean;
            }
            affected.insert(cap_id);
        };
        if (!patch.networks_capability.empty()) {
            const CapabilitySpec* spec = find_capability(patch.networks_capability);
            if (!spec || spec->status != CapabilityStatus::Active) {
                result.error = "unknown or reserved capability: " + patch.networks_capability;
                return result;
            }
            apply_nets(patch.networks_capability);
        } else {
            if (result.next.capabilities.find("vfs") == result.next.capabilities.end() && !clean.empty())
                result.next.capabilities["vfs"] = {};
            for (auto& [cap_id, cap] : result.next.capabilities) {
                const CapabilitySpec* spec = find_capability(cap_id);
                if (!spec || spec->status != CapabilityStatus::Active)
                    continue;
                if (cap.rules.empty() && !clean.empty()) {
                    CapabilityRule rule;
                    rule.level = "off";
                    rule.conditions.networks = clean;
                    cap.rules.push_back(std::move(rule));
                } else {
                    for (auto& rule : cap.rules)
                        rule.conditions.networks = clean;
                }
                affected.insert(cap_id);
            }
        }
    }

    // 4. Lifetime condition update (e.g. chat.turn until / idle_sec).
    if (patch.lifetime.has_value()) {
        const auto& lt = *patch.lifetime;
        const CapabilitySpec* spec = find_capability(lt.capability);
        if (!spec || spec->status != CapabilityStatus::Active) {
            result.error = "unknown or reserved capability: " + lt.capability;
            return result;
        }
        auto& cap = result.next.capabilities[lt.capability];
        if (cap.rules.empty()) {
            CapabilityRule rule;
            rule.level = "off";
            rule.conditions.until = lt.until;
            rule.conditions.idle_sec = lt.idle_sec;
            cap.rules.push_back(std::move(rule));
        } else {
            for (auto& rule : cap.rules) {
                rule.conditions.until = lt.until;
                rule.conditions.idle_sec = lt.idle_sec;
            }
        }
        affected.insert(lt.capability);
    }

    if (!affected.empty()) {
        result.next.revision = current.revision + 1;
        for (const auto& cap_id : affected) {
            auto& cap = result.next.capabilities[cap_id];
            cap.revision = current.capability_revision(cap_id) + 1;
            result.affected_capabilities.push_back(cap_id);
        }
        result.changed = true;
    }

    result.ok = true;
    return result;
}

} // namespace pm::node
