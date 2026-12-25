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

bool conditions_equal(const RuleConditions& a, const RuleConditions& b)
{
    return a.networks == b.networks
        && a.until == b.until
        && a.idle_sec == b.idle_sec
        && a.unknown_conditions == b.unknown_conditions;
}

bool rule_equal(const CapabilityRule& a, const CapabilityRule& b)
{
    return a.level == b.level
        && a.resources == b.resources
        && conditions_equal(a.conditions, b.conditions)
        && a.unknown_fields == b.unknown_fields;
}

bool rules_equal(const std::vector<CapabilityRule>& a, const std::vector<CapabilityRule>& b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!rule_equal(a[i], b[i]))
            return false;
    }
    return true;
}

int level_rank(const CapabilitySpec& spec, std::string_view raw_level) noexcept
{
    const std::string level = normalize_capability_level(spec, raw_level);
    if (level.empty() || level == "off")
        return 0;
    if (level == "ask")
        return 1;
    switch (spec.levels) {
    case LevelFamily::BinaryAsk:
        return level == "use" ? 2 : 0;
    case LevelFamily::ReadWriteAsk:
        if (level == "read")
            return 2;
        if (level == "write")
            return 3;
        return 0;
    case LevelFamily::SearchAsk:
        if (level == "metadata")
            return 2;
        if (level == "content")
            return 3;
        return 0;
    }
    return 0;
}

bool has_any_live_rule(const CapabilitySpec& spec, const std::vector<CapabilityRule>& rules) noexcept
{
    for (const auto& rule : rules) {
        if (level_rank(spec, rule.level) >= 2)
            return true;
    }
    return false;
}

/// Returns true when changing @p before_rules to @p after_rules requires cancelling
/// live sessions for this capability. Pure widening (off -> live, or single-rule
/// level increase with unchanged resources/conditions) does not cancel.
bool capability_needs_cancel(const CapabilitySpec& spec,
                             const std::vector<CapabilityRule>& before_rules,
                             const std::vector<CapabilityRule>& after_rules)
{
    if (rules_equal(before_rules, after_rules))
        return false;
    // Nothing was live before this edit, so there is no active session to cancel.
    if (!has_any_live_rule(spec, before_rules))
        return false;
    // Single-rule pure level widen with identical resources and conditions.
    if (before_rules.size() == 1 && after_rules.size() == 1
        && before_rules[0].resources == after_rules[0].resources
        && conditions_equal(before_rules[0].conditions, after_rules[0].conditions)
        && level_rank(spec, after_rules[0].level) >= level_rank(spec, before_rules[0].level)) {
        return false;
    }
    return true;
}

bool has_preserved_rule_metadata(const CapabilityRule& rule)
{
    return rule.resources.has_value()
        || rule.conditions.networks.has_value()
        || rule.conditions.until > 0
        || rule.conditions.idle_sec > 0
        || (rule.conditions.unknown_conditions.is_object() && !rule.conditions.unknown_conditions.empty())
        || (rule.unknown_fields.is_object() && !rule.unknown_fields.empty());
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

    std::set<std::string> candidates;

    // 1a. Resource- and condition-preserving level updates.
    for (const auto& [cap_id, raw_level] : patch.set_levels) {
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
        if (cap.rules.empty()) {
            if (level != "off") {
                CapabilityRule rule;
                rule.level = level;
                cap.rules.push_back(std::move(rule));
            }
        } else if (cap.rules.size() == 1) {
            cap.rules[0].level = level;
            if (level == "off" && !has_preserved_rule_metadata(cap.rules[0]))
                cap.rules.clear();
        } else {
            if (level == "off") {
                for (auto& rule : cap.rules)
                    rule.level = "off";
            } else {
                bool any_active = false;
                for (auto& rule : cap.rules) {
                    if (rule.level != "off") {
                        rule.level = level;
                        any_active = true;
                    }
                }
                if (!any_active) {
                    for (auto& rule : cap.rules)
                        rule.level = level;
                }
            }
        }
        candidates.insert(cap_id);
    }

    // 1b. Explicit unrestricted default-level replacements (drops per-resource restrictions).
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
        candidates.insert(cap_id);
    }

    // 1c. Whole resource-list replacement on a single rule (keeps level and conditions, single-rule compatible).
    for (const auto& [cap_id, raw_refs] : patch.replace_resources) {
        const CapabilitySpec* spec = find_capability(cap_id);
        if (!spec || spec->status != CapabilityStatus::Active) {
            result.error = "unknown or reserved capability: " + cap_id;
            return result;
        }
        std::vector<ResourceRef> clean_refs;
        clean_refs.reserve(raw_refs.size());
        for (const auto& ref : raw_refs) {
            if (ref.empty()) {
                result.error = "resource id is required for " + cap_id;
                return result;
            }
            const ResourceRef canon = canonical_resource(*spec, ref);
            if (std::find(clean_refs.begin(), clean_refs.end(), canon) == clean_refs.end())
                clean_refs.push_back(canon);
        }
        auto& cap = result.next.capabilities[cap_id];
        std::string preserved_level = "off";
        RuleConditions preserved_conditions{};
        nlohmann::json preserved_unknown = nlohmann::json::object();
        if (!cap.rules.empty()) {
            preserved_level = cap.rules.front().level;
            preserved_conditions = cap.rules.front().conditions;
            preserved_unknown = cap.rules.front().unknown_fields;
        }
        cap.rules.clear();
        CapabilityRule rule;
        rule.level = std::move(preserved_level);
        rule.resources = std::move(clean_refs);
        rule.conditions = std::move(preserved_conditions);
        rule.unknown_fields = std::move(preserved_unknown);
        cap.rules.push_back(std::move(rule));
        candidates.insert(cap_id);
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
        remove_resource_from_rules(*spec, cap.rules, canon);
        if (level != "off") {
            CapabilityRule rule;
            rule.level = level;
            rule.resources = std::vector<ResourceRef>{canon};
            if (clean_nets.has_value())
                rule.conditions.networks = std::move(clean_nets);
            cap.rules.push_back(std::move(rule));
        }
        candidates.insert(edit.capability);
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
            candidates.insert(cap_id);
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
                candidates.insert(cap_id);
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
        candidates.insert(lt.capability);
    }

    // 5. Diff each candidate capability against `current` so no-op edits bump nothing and cancel nothing.
    static const std::vector<CapabilityRule> k_empty_rules;
    for (const auto& cap_id : candidates) {
        const auto prev_it = current.capabilities.find(cap_id);
        const auto& prev_rules = prev_it != current.capabilities.end() ? prev_it->second.rules : k_empty_rules;
        const auto next_it = result.next.capabilities.find(cap_id);
        const auto& next_rules = next_it != result.next.capabilities.end() ? next_it->second.rules : k_empty_rules;

        if (rules_equal(prev_rules, next_rules)) {
            // If the capability did not exist before and still has empty rules, don't leave a phantom map entry.
            if (prev_it == current.capabilities.end() && next_it != result.next.capabilities.end()
                && next_it->second.rules.empty()
                && (!next_it->second.unknown_fields.is_object() || next_it->second.unknown_fields.empty())) {
                result.next.capabilities.erase(next_it);
            }
            continue;
        }

        auto& cap = result.next.capabilities[cap_id];
        cap.revision = current.capability_revision(cap_id) + 1;
        result.affected_capabilities.push_back(cap_id);
        if (const CapabilitySpec* spec = find_capability(cap_id)) {
            if (capability_needs_cancel(*spec, prev_rules, next_rules))
                result.cancel_capabilities.push_back(cap_id);
        }
    }

    if (!result.affected_capabilities.empty()) {
        result.next.revision = current.revision + 1;
        result.changed = true;
    } else {
        result.next = current;
        result.changed = false;
    }

    result.ok = true;
    return result;
}

} // namespace pm::node
