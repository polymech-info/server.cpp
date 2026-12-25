#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

/// Typed resource identifier (`mount:photos`, `audio_in:mic-usb`, `video_in:cam-back`,
/// `tool:read_file`, `mcp:github`). Empty `kind` is only used for legacy bare mount names.
struct ResourceRef {
    std::string kind;
    std::string id;

    [[nodiscard]] bool empty() const noexcept { return id.empty(); }
    [[nodiscard]] std::string format() const;
    [[nodiscard]] static ResourceRef parse(std::string_view text);
    bool operator==(const ResourceRef&) const = default;
};

struct RuleConditions {
    /// Absent means not restricted by arrival network. Present empty vector matches no address.
    std::optional<std::vector<std::string>> networks;
    /// Absolute Unix timestamp (seconds). 0 means no expiry.
    std::int64_t until = 0;
    /// Idle timeout in seconds. 0 means none.
    int idle_sec = 0;
    /// Unmodeled condition keys preserved verbatim across saves.
    nlohmann::json unknown_conditions = nlohmann::json::object();
};

struct CapabilityRule {
    std::string level = "off";
    /// Absent means every resource is allowed. Present empty vector allows none.
    std::optional<std::vector<ResourceRef>> resources;
    RuleConditions conditions;
    /// Unmodeled rule keys preserved verbatim across saves.
    nlohmann::json unknown_fields = nlohmann::json::object();
};

struct CapabilityPolicy {
    int revision = 1;
    std::vector<CapabilityRule> rules;
    /// Unmodeled capability keys preserved verbatim across saves.
    nlohmann::json unknown_fields = nlohmann::json::object();
};

/// Capability-generic grant model. Holds known, reserved, and unknown capabilities
/// in one map so new permissions never require adding scalar fields to `GrantPolicy`.
struct GrantPolicy {
    int revision = 1;
    std::map<std::string, CapabilityPolicy> capabilities;

    [[nodiscard]] int capability_revision(std::string_view capability_id) const noexcept;
};

enum class LevelFamily {
    BinaryAsk,    // off | ask | use  (legacy "on" normalized to "use")
    ReadWriteAsk, // off | ask | read | write
    SearchAsk,    // off | ask | metadata | content
};

enum class CapabilityStatus {
    Active,
    Reserved,
};

struct CapabilitySpec {
    std::string_view id;
    LevelFamily levels;
    std::string_view resource_kind; // "" when capability has no default resource kind
    std::string_view session_scope;
    CapabilityStatus status;
};

[[nodiscard]] const std::vector<CapabilitySpec>& capability_registry() noexcept;
[[nodiscard]] const CapabilitySpec* find_capability(std::string_view id) noexcept;
[[nodiscard]] bool capability_level_valid(const CapabilitySpec& spec, std::string_view level) noexcept;
[[nodiscard]] std::string normalize_capability_level(const CapabilitySpec& spec, std::string_view level);

enum class Verdict {
    Allow,
    Deny,
    Ask,
    Unsupported,
};

struct GrantRequest {
    std::string_view capability;
    std::string_view operation;
    std::string_view resource;
};

struct ArrivalContext {
    std::string_view local_ipv4;
    std::string_view remote_ipv4;
    std::string_view interface_id;
    std::string_view peer_id;
};

struct GrantDecision {
    Verdict verdict = Verdict::Deny;
    std::string reason;
};

/// Pure IPv4 CIDR helpers shared by evaluation and edit validation.
[[nodiscard]] bool ipv4_cidr_valid(std::string_view cidr) noexcept;
[[nodiscard]] bool ipv4_cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept;

/// Evaluates @p request against @p policy at @p now_unix (0 skips clock expiry).
/// Additive positive-rule semantics: Allow > Ask > Deny.
[[nodiscard]] GrantDecision evaluate_grant(const GrantPolicy& policy,
                                           const GrantRequest& request,
                                           const ArrivalContext& arrival = {},
                                           std::int64_t now_unix = 0);

/// Describes whether @p capability / @p operation can be used at all.
/// An empty resource matches a non-empty resource list; an empty arrival matches any network list.
[[nodiscard]] GrantDecision describe_grant(const GrantPolicy& policy,
                                           std::string_view capability,
                                           std::string_view operation,
                                           std::string_view local_ipv4 = {},
                                           std::int64_t now_unix = 0);

struct ResourceRuleEdit {
    std::string capability;
    ResourceRef resource;
    std::string level; // "off" removes the resource from active rules
    std::optional<std::vector<std::string>> networks;
};

struct LifetimeEdit {
    std::string capability;
    std::int64_t until = 0;
    int idle_sec = 0;
};

/// Partial grant update. Omitted fields preserve saved values.
/// `replace_networks` with an empty vector deliberately clears networks.
struct GrantPatch {
    /// Expected document revision. When set, mismatch fails planning.
    std::optional<int> expected_revision;
    /// Updates a capability's level while preserving existing resources, conditions, and unknown fields.
    /// Multi-rule safe: updates active rules without flattening per-resource restrictions.
    std::map<std::string, std::string> set_levels;
    /// Replaces a capability's rule set with one unrestricted rule at the given level.
    /// Explicitly drops per-resource restrictions; prefer `set_levels` unless widening to all resources.
    std::map<std::string, std::string> replace_default_levels;
    /// Replaces a capability's resource list on a single rule (empty vector = share nothing),
    /// preserving level and conditions unless also modified by `set_levels` / `replace_networks`.
    std::map<std::string, std::vector<ResourceRef>> replace_resources;
    /// Adds, updates, or clears individual per-resource rules without disturbing sibling resources.
    std::vector<ResourceRuleEdit> resource_edits;
    /// Replaces `conditions.networks` across all targeted capabilities (or all existing capabilities
    /// when `networks_capability` is empty). Empty vector clears networks.
    std::optional<std::vector<std::string>> replace_networks;
    std::string networks_capability;
    /// Updates lifetime conditions on a capability's rules.
    std::optional<LifetimeEdit> lifetime;
};

struct GrantPlanResult {
    bool ok = false;
    std::string error;
    GrantPolicy next;
    std::vector<std::string> affected_capabilities;
    /// Capabilities whose effective access narrowed or changed conditions/resources such that
    /// live sessions must be cancelled. Pure widening (e.g. off -> use, read -> write) does not cancel.
    std::vector<std::string> cancel_capabilities;
    bool changed = false;
};

/// Pure grant change planner. Validates levels, CIDRs, and expected revision,
/// computes the next `GrantPolicy`, and bumps only affected capability revisions.
[[nodiscard]] GrantPlanResult plan_grant_change(const GrantPolicy& current, const GrantPatch& patch);

} // namespace pm::node
