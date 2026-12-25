#include "pm/node/grants.hpp"

#include <algorithm>
#include <cstdio>
#include <set>

namespace pm::node {
namespace {

constexpr int k_min_grant_prefix = 8;
constexpr std::size_t k_max_networks = 16;

Result<std::vector<std::string>> validate_networks(const std::vector<std::string>& raw)
{
    std::vector<std::string> clean;
    for (const auto& cidr : raw) {
        if (!ipv4_cidr_valid(cidr))
            return fail("invalid network CIDR: " + cidr);
        const auto slash = cidr.find('/');
        unsigned bits = 0;
        std::sscanf(cidr.substr(slash + 1).c_str(), "%u", &bits);
        if (static_cast<int>(bits) < k_min_grant_prefix)
            return fail("network CIDR is wider than /8: " + cidr);
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > k_max_networks)
        return fail("at most 16 networks per device");
    return clean;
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
        && a.consent == b.consent
        && a.unknown_conditions_json == b.unknown_conditions_json;
}

bool rule_equal(const CapabilityRule& a, const CapabilityRule& b)
{
    return a.level == b.level
        && a.resources == b.resources
        && conditions_equal(a.conditions, b.conditions)
        && a.unknown_fields_json == b.unknown_fields_json;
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

bool has_preserved_rule_metadata(const CapabilityRule& rule)
{
    return rule.resources.has_value()
        || rule.conditions.networks.has_value()
        || rule.conditions.until > 0
        || rule.conditions.idle_sec > 0
        || !rule.conditions.consent.empty()
        || !rule.conditions.unknown_conditions_json.empty()
        || !rule.unknown_fields_json.empty();
}

bool resources_at_least_as_permissive(const CapabilitySpec& spec,
                                      const std::optional<std::vector<ResourceRef>>& a,
                                      const std::optional<std::vector<ResourceRef>>& b)
{
    if (!a.has_value())
        return true; // Everything covers anything.
    if (!b.has_value())
        return false; // Restricted cannot cover Everything.
    for (const auto& bref : *b) {
        const ResourceRef canon_b = canonical_resource(spec, bref);
        const bool found = std::any_of(a->begin(), a->end(), [&](const ResourceRef& aref) {
            return canonical_resource(spec, aref) == canon_b;
        });
        if (!found)
            return false;
    }
    return true;
}

bool networks_at_least_as_permissive(const std::optional<std::vector<std::string>>& a,
                                     const std::optional<std::vector<std::string>>& b)
{
    if (!a.has_value())
        return true; // No network limit covers any network restriction (D6).
    if (!b.has_value())
        return false; // Adding a network limit narrows an unrestricted rule.
    for (const auto& cidr : *b) {
        if (std::find(a->begin(), a->end(), cidr) == a->end())
            return false;
    }
    return true;
}

bool rule_at_least_as_permissive(const CapabilitySpec& spec,
                                 const CapabilityRule& a,
                                 const CapabilityRule& b)
{
    if (level_rank(spec, a.level) < level_rank(spec, b.level))
        return false;
    if (!resources_at_least_as_permissive(spec, a.resources, b.resources))
        return false;
    if (!networks_at_least_as_permissive(a.conditions.networks, b.conditions.networks))
        return false;
    // 0 means no expiry / no idle timeout (most permissive).
    if (a.conditions.until > 0 && (b.conditions.until == 0 || a.conditions.until < b.conditions.until))
        return false;
    if (a.conditions.idle_sec > 0 && (b.conditions.idle_sec == 0 || a.conditions.idle_sec < b.conditions.idle_sec))
        return false;
    if (a.conditions.consent != b.conditions.consent)
        return false;
    if (a.conditions.unknown_conditions_json != b.conditions.unknown_conditions_json)
        return false;
    if (a.unknown_fields_json != b.unknown_fields_json)
        return false;
    return true;
}

bool rules_cover(const CapabilitySpec& spec,
                 const std::vector<CapabilityRule>& wider,
                 const std::vector<CapabilityRule>& narrower)
{
    for (const auto& b : narrower) {
        if (level_rank(spec, b.level) == 0)
            continue;
        if (b.resources.has_value() && b.resources->empty())
            continue;
        if (b.conditions.networks.has_value() && b.conditions.networks->empty())
            continue;
        const bool covered = std::any_of(wider.begin(), wider.end(), [&](const CapabilityRule& a) {
            return rule_at_least_as_permissive(spec, a, b);
        });
        if (!covered)
            return false;
    }
    return true;
}

CapabilityChange::Kind classify_change(const CapabilitySpec& spec,
                                       const std::vector<CapabilityRule>& before,
                                       const std::vector<CapabilityRule>& after)
{
    if (rules_equal(before, after))
        return CapabilityChange::Kind::Unchanged;

    const bool after_covers_before = rules_cover(spec, after, before);
    const bool before_covers_after = rules_cover(spec, before, after);

    if (after_covers_before && !before_covers_after)
        return CapabilityChange::Kind::Widened;
    if (before_covers_after && !after_covers_before)
        return CapabilityChange::Kind::Narrowed;
    if (!after_covers_before && !before_covers_after)
        return CapabilityChange::Kind::Mixed;
    // Both cover each other's active rules (e.g. off-rule metadata or rule regrouping):
    // nothing active was narrowed.
    return CapabilityChange::Kind::Widened;
}

void apply_networks_to_capability(CapabilityPolicy& cap, const std::vector<std::string>& clean)
{
    if (clean.empty()) {
        // D6: an edit with an empty network list clears the condition; never write `networks: []`.
        for (auto& rule : cap.rules)
            rule.conditions.networks = std::nullopt;
        // Drop rules that are now pure "off" with no preserved metadata.
        std::erase_if(cap.rules, [](const CapabilityRule& rule) {
            return rule.level == "off" && !has_preserved_rule_metadata(rule);
        });
        return;
    }
    if (cap.rules.empty()) {
        CapabilityRule rule;
        rule.level = "off";
        rule.conditions.networks = clean;
        cap.rules.push_back(std::move(rule));
        return;
    }
    for (auto& rule : cap.rules)
        rule.conditions.networks = clean;
}

} // namespace

Result<GrantChange> plan_grant_edit(const GrantPolicy& current, const GrantEdit& edit)
{
    if (edit.expected_revision.has_value() && current.revision != *edit.expected_revision)
        return fail("expected revision mismatch");

    GrantChange out;
    out.next = current;

    std::set<std::string> candidates;

    for (const auto& cap_edit : edit.capabilities) {
        const CapabilitySpec* spec = find_capability(cap_edit.capability);
        if (!spec || spec->status != CapabilityStatus::Active)
            return fail("unknown or reserved capability: " + cap_edit.capability);

        auto& cap = out.next.capabilities[cap_edit.capability];
        const RuleConditions initial_conditions = cap.rules.empty() ? RuleConditions{} : cap.rules.front().conditions;
        const std::string initial_unknown =
            cap.rules.empty() ? std::string{} : cap.rules.front().unknown_fields_json;

        // 1. Level update: preserves resources, conditions, unknown fields, and multi-rule structure.
        if (cap_edit.level.has_value()) {
            if (!capability_level_valid(*spec, *cap_edit.level))
                return fail("invalid level for " + cap_edit.capability + ": " + *cap_edit.level);
            const std::string level = normalize_capability_level(*spec, *cap_edit.level);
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
            candidates.insert(cap_edit.capability);
        }

        // 2. Resource scope replacement (`Everything` or `Only{list}`).
        if (cap_edit.resources.has_value()) {
            const auto& scope = *cap_edit.resources;
            std::string preserved_level = "off";
            RuleConditions preserved_conditions = initial_conditions;
            std::string preserved_unknown = initial_unknown;
            if (!cap.rules.empty()) {
                preserved_level = cap.rules.front().level;
                preserved_conditions = cap.rules.front().conditions;
                preserved_unknown = cap.rules.front().unknown_fields_json;
            }
            if (scope.all) {
                // Only `ResourceScope::Everything()` drops per-resource restrictions.
                cap.rules.clear();
                CapabilityRule rule;
                rule.level = std::move(preserved_level);
                rule.resources = std::nullopt;
                rule.conditions = std::move(preserved_conditions);
                rule.unknown_fields_json = std::move(preserved_unknown);
                if (rule.level != "off" || has_preserved_rule_metadata(rule))
                    cap.rules.push_back(std::move(rule));
            } else {
                std::vector<ResourceRef> clean_refs;
                clean_refs.reserve(scope.items.size());
                for (const auto& ref : scope.items) {
                    if (ref.empty())
                        return fail("resource id is required for " + cap_edit.capability);
                    const ResourceRef canon = canonical_resource(*spec, ref);
                    if (std::find(clean_refs.begin(), clean_refs.end(), canon) == clean_refs.end())
                        clean_refs.push_back(canon);
                }
                cap.rules.clear();
                CapabilityRule rule;
                rule.level = std::move(preserved_level);
                rule.resources = std::move(clean_refs);
                rule.conditions = std::move(preserved_conditions);
                rule.unknown_fields_json = std::move(preserved_unknown);
                cap.rules.push_back(std::move(rule));
            }
            candidates.insert(cap_edit.capability);
        }

        // 3. Per-resource level edits (adds/updates/removes individual resources without disturbing siblings).
        for (const auto& rl : cap_edit.resource_levels) {
            if (rl.resource.empty())
                return fail("resource id is required for " + cap_edit.capability);
            if (!capability_level_valid(*spec, rl.level))
                return fail("invalid level for " + cap_edit.capability + ": " + rl.level);
            RuleConditions rule_conds = initial_conditions;
            if (rl.networks.has_value()) {
                auto clean = validate_networks(*rl.networks);
                if (!clean)
                    return clean.error();
                rule_conds.networks = clean->empty() ? std::nullopt : std::optional<std::vector<std::string>>(*std::move(clean));
            }
            const std::string level = normalize_capability_level(*spec, rl.level);
            const ResourceRef canon = canonical_resource(*spec, rl.resource);
            remove_resource_from_rules(*spec, cap.rules, canon);
            // Also drop placeholder empty-resource "off" rules when adding real per-resource rules.
            std::erase_if(cap.rules, [](const CapabilityRule& rule) {
                return rule.level == "off" && rule.resources.has_value() && rule.resources->empty();
            });
            if (level != "off") {
                // Group with an existing restricted rule that has identical level, conditions, and unknown fields.
                auto existing = std::find_if(cap.rules.begin(), cap.rules.end(), [&](const CapabilityRule& r) {
                    return r.level == level && r.resources.has_value()
                        && conditions_equal(r.conditions, rule_conds)
                        && r.unknown_fields_json == initial_unknown;
                });
                if (existing != cap.rules.end()) {
                    existing->resources->push_back(canon);
                } else {
                    CapabilityRule rule;
                    rule.level = level;
                    rule.resources = std::vector<ResourceRef>{canon};
                    rule.conditions = std::move(rule_conds);
                    rule.unknown_fields_json = initial_unknown;
                    cap.rules.push_back(std::move(rule));
                }
            }
            candidates.insert(cap_edit.capability);
        }

        // 4. Per-capability network replacement.
        if (cap_edit.networks.has_value()) {
            auto clean = validate_networks(*cap_edit.networks);
            if (!clean)
                return clean.error();
            apply_networks_to_capability(cap, *clean);
            candidates.insert(cap_edit.capability);
        }

        // 5. Per-capability lifetime update.
        if (cap_edit.lifetime.has_value()) {
            const auto& lt = *cap_edit.lifetime;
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
            candidates.insert(cap_edit.capability);
        }
    }

    // 6. Peer-wide network replacement across all active capabilities.
    if (edit.peer_networks.has_value()) {
        auto clean = validate_networks(*edit.peer_networks);
        if (!clean)
            return clean.error();
        if (out.next.capabilities.find("vfs") == out.next.capabilities.end() && !clean->empty())
            out.next.capabilities["vfs"] = {};
        for (auto& [cap_id, cap] : out.next.capabilities) {
            const CapabilitySpec* spec = find_capability(cap_id);
            if (!spec || spec->status != CapabilityStatus::Active)
                continue;
            apply_networks_to_capability(cap, *clean);
            candidates.insert(cap_id);
        }
    }

    // 7. Classify each touched capability against `current`.
    static const std::vector<CapabilityRule> k_empty_rules;
    bool any_changed = false;
    for (const auto& cap_id : candidates) {
        const auto prev_it = current.capabilities.find(cap_id);
        const auto& prev_rules = prev_it != current.capabilities.end() ? prev_it->second.rules : k_empty_rules;
        const auto next_it = out.next.capabilities.find(cap_id);
        const auto& next_rules = next_it != out.next.capabilities.end() ? next_it->second.rules : k_empty_rules;

        const CapabilitySpec* spec = find_capability(cap_id);
        if (!spec)
            continue;
        const auto kind = classify_change(*spec, prev_rules, next_rules);
        if (kind == CapabilityChange::Kind::Unchanged) {
            if (prev_it == current.capabilities.end() && next_it != out.next.capabilities.end()
                && next_it->second.rules.empty()
                && next_it->second.unknown_fields_json.empty()) {
                out.next.capabilities.erase(next_it);
            }
            out.changes.push_back({cap_id, CapabilityChange::Kind::Unchanged});
            continue;
        }

        auto& cap = out.next.capabilities[cap_id];
        cap.revision = current.capability_revision(cap_id) + 1;
        out.changes.push_back({cap_id, kind});
        any_changed = true;
    }

    if (any_changed) {
        out.next.revision = current.revision + 1;
    } else {
        out.next = current;
    }

    return out;
}

} // namespace pm::node
