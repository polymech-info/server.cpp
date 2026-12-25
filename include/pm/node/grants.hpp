#pragma once

#include "pm/node/result.hpp"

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
    /// Tool consent party on `tools.call`: empty / `"owner"` (default) or `"requester"`.
    std::string consent;
    /// Unmodeled condition keys preserved verbatim as a serialized JSON object string (empty when none).
    std::string unknown_conditions_json;
};

struct CapabilityRule {
    std::string level = "off";
    /// Absent means every resource is allowed. Present empty vector allows none.
    std::optional<std::vector<ResourceRef>> resources;
    RuleConditions conditions;
    /// Unmodeled rule keys preserved verbatim as a serialized JSON object string (empty when none).
    std::string unknown_fields_json;
};

struct CapabilityPolicy {
    int revision = 1;
    std::vector<CapabilityRule> rules;
    /// Unmodeled capability keys preserved verbatim as a serialized JSON object string (empty when none).
    std::string unknown_fields_json;
};

/// Capability-generic grant model. Holds known, reserved, and unknown capabilities
/// in one map so new permissions never require adding scalar fields to `GrantPolicy`.
struct GrantPolicy {
    int revision = 1;
    std::map<std::string, CapabilityPolicy, std::less<>> capabilities;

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

/// Scope of resources a capability rule covers.
/// `Everything()` drops per-resource restrictions; `Only(list)` restricts to `list` (empty = share nothing).
struct ResourceScope {
    bool all = false;
    std::vector<ResourceRef> items;

    [[nodiscard]] static ResourceScope Everything() { return ResourceScope{.all = true, .items = {}}; }
    [[nodiscard]] static ResourceScope Only(std::vector<ResourceRef> list)
    {
        return ResourceScope{.all = false, .items = std::move(list)};
    }
    bool operator==(const ResourceScope&) const = default;
};

struct Lifetime {
    std::int64_t until = 0;
    int idle_sec = 0;
    bool operator==(const Lifetime&) const = default;
};

/// One per-resource level edit (e.g. read on folder A, write on folder B).
struct ResourceRuleLevel {
    ResourceRef resource;
    std::string level; // "off" removes the resource from active rules
    std::optional<std::vector<std::string>> networks;
};

/// Named edit to a single capability. Omitted fields preserve saved values.
struct CapabilityEdit {
    std::string capability;
    /// Updates level while preserving existing resources, conditions, and unknown fields.
    std::optional<std::string> level;
    /// Replaces resource scope: `Everything()` drops restrictions; `Only(list)` restricts to `list`.
    std::optional<ResourceScope> resources;
    /// Adds, updates, or removes individual per-resource rules without disturbing siblings.
    std::vector<ResourceRuleLevel> resource_levels;
    /// Replaces `conditions.networks` on this capability. Empty vector clears the network limit (D6).
    std::optional<std::vector<std::string>> networks;
    /// Updates lifetime conditions on this capability's rules.
    std::optional<Lifetime> lifetime;
};

/// Complete named grant edit for one Save.
struct GrantEdit {
    /// Expected document revision. When set, mismatch fails planning.
    std::optional<int> expected_revision;
    std::vector<CapabilityEdit> capabilities;
    /// Applied to every active capability in the policy. Empty vector clears network limits; absent keeps.
    std::optional<std::vector<std::string>> peer_networks;
};

struct CapabilityChange {
    enum class Kind { Unchanged, Widened, Narrowed, Mixed };

    std::string capability;
    Kind kind = Kind::Unchanged;
};

struct GrantChange {
    GrantPolicy next;
    std::vector<CapabilityChange> changes;

    [[nodiscard]] bool changed() const noexcept
    {
        for (const auto& c : changes) {
            if (c.kind != CapabilityChange::Kind::Unchanged)
                return true;
        }
        return false;
    }

    [[nodiscard]] std::vector<std::string> affected_capabilities() const
    {
        std::vector<std::string> out;
        for (const auto& c : changes) {
            if (c.kind != CapabilityChange::Kind::Unchanged)
                out.push_back(c.capability);
        }
        return out;
    }

    [[nodiscard]] std::vector<std::string> cancel_capabilities() const
    {
        std::vector<std::string> out;
        for (const auto& c : changes) {
            if (c.kind == CapabilityChange::Kind::Narrowed || c.kind == CapabilityChange::Kind::Mixed)
                out.push_back(c.capability);
        }
        return out;
    }
};

/// Pure grant edit planner. Validates levels, CIDRs, and expected revision,
/// computes the next `GrantPolicy`, classifies each touched capability, and
/// bumps revisions only for changed capabilities.
[[nodiscard]] Result<GrantChange> plan_grant_edit(const GrantPolicy& current, const GrantEdit& edit);

} // namespace pm::node
