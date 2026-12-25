// What a Grant allows: CIDR matching, rule evaluation, and the `allow_peer`
// JSON shape. No file is opened here.

#include "lan/pair_store.hpp"
#include "pair_store_internal.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace pm::lan {
using namespace detail;

namespace {

bool parse_ipv4(std::string_view text, std::uint32_t& out) noexcept
{
    std::uint32_t value = 0;
    int parts = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        if (text[i] < '0' || text[i] > '9')
            return false;
        std::uint32_t part = 0;
        int digits = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            part = part * 10 + static_cast<std::uint32_t>(text[i] - '0');
            if (++digits > 3 || part > 255)
                return false;
            ++i;
        }
        value = (value << 8) | part;
        ++parts;
        if (i == text.size())
            break;
        if (text[i] != '.' || parts == 4)
            return false;
        ++i;
        if (i == text.size())
            return false;
    }
    if (parts != 4)
        return false;
    out = value;
    return true;
}

bool parse_cidr(std::string_view cidr, std::uint32_t& net, std::uint32_t& mask) noexcept
{
    const auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash + 1 >= cidr.size() || cidr.size() - slash > 3)
        return false;
    int len = 0;
    for (std::size_t i = slash + 1; i < cidr.size(); ++i) {
        if (cidr[i] < '0' || cidr[i] > '9')
            return false;
        len = len * 10 + (cidr[i] - '0');
    }
    if (len > 32)
        return false;
    std::uint32_t address = 0;
    if (!parse_ipv4(cidr.substr(0, slash), address))
        return false;
    mask = len == 0 ? 0u : 0xFFFFFFFFu << (32 - len);
    net = address & mask;
    return true;
}

std::string format_ipv4(std::uint32_t value)
{
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (value >> 24) & 255u, (value >> 16) & 255u,
                  (value >> 8) & 255u, value & 255u);
    return buf;
}

const char* switch_level(const std::string& value) noexcept
{
    if (value == "on")
        return "use";
    // `ask` is stored as written. It never reads as `on`.
    return value == "ask" ? "ask" : "off";
}

bool resource_matches(std::string_view pattern, std::string_view resource) noexcept
{
    if (pattern == "*")
        return true;
    if (!pattern.empty() && pattern.back() == '*') {
        const std::string_view prefix = pattern.substr(0, pattern.size() - 1);
        return resource.size() >= prefix.size() && resource.substr(0, prefix.size()) == prefix;
    }
    return pattern == resource;
}

bool known_rule_level(std::string_view capability, std::string_view level) noexcept
{
    if (capability == k_cap_vfs)
        return level == "off" || level == "ask" || level == "read" || level == "write";
    if (capability == k_cap_search)
        return level == "off" || level == "ask" || level == "metadata" || level == "content";
    return level == "off" || level == "ask" || level == "use";
}

nlohmann::json emit_capability(const Grant& grant, const char* id, int revision, const char* level,
                               const std::vector<std::string>* networks)
{
    nlohmann::json rules;
    const auto extra = grant.capability_extra.find(id);
    if (extra != grant.capability_extra.end() && extra->second.is_object() && extra->second.contains("rules")
        && extra->second["rules"].is_array())
        rules = extra->second["rules"];
    else {
        nlohmann::json rule = {{"level", level}};
        if (networks && !networks->empty())
            rule["conditions"] = {{"networks", *networks}};
        rules = nlohmann::json::array({std::move(rule)});
    }
    return {{"revision", (std::max)(1, revision)}, {"rules", std::move(rules)}};
}

bool rules_valid(const nlohmann::json& rules, std::string& err)
{
    if (!rules.is_array() || rules.empty()) {
        err = "the pair file is not valid";
        return false;
    }
    for (const auto& rule : rules) {
        if (!rule.is_object() || !rule.contains("level") || !rule["level"].is_string()
            || rule["level"].get<std::string>().empty() || rule["level"] == "on") {
            err = "the pair file is not valid";
            return false;
        }
        for (auto key = rule.begin(); key != rule.end(); ++key) {
            if (key.key() != "level" && key.key() != "resources" && key.key() != "conditions") {
                err = "the pair file is not valid";
                return false;
            }
        }
        if (rule.contains("resources")) {
            if (!rule["resources"].is_array()) {
                err = "the pair file is not valid";
                return false;
            }
            for (const auto& item : rule["resources"]) {
                if (!item.is_string() || item.get<std::string>().empty()) {
                    err = "the pair file is not valid";
                    return false;
                }
            }
        }
        if (!rule.contains("conditions"))
            continue;
        if (!rule["conditions"].is_object()) {
            err = "the pair file is not valid";
            return false;
        }
        for (auto it = rule["conditions"].begin(); it != rule["conditions"].end(); ++it) {
            if (it.key() == "until" || it.key() == "idle_sec") {
                if (!it.value().is_number_integer() || it.value().get<std::int64_t>() < 0) {
                    err = "the pair file is not valid";
                    return false;
                }
                continue;
            }
            if (it.key() != "networks" || !it.value().is_array()) {
                err = "the pair file is not valid";
                return false;
            }
            for (const auto& row : it.value()) {
                if (!row.is_string() || !cidr_valid(row.get<std::string>())) {
                    err = "the pair file is not valid";
                    return false;
                }
                const std::string cidr = row.get<std::string>();
                const auto slash = cidr.rfind('/');
                if (slash == std::string::npos || std::stoi(cidr.substr(slash + 1)) < k_min_grant_prefix) {
                    err = "the pair file is not valid";
                    return false;
                }
            }
        }
    }
    return true;
}

bool read_switch_level(const std::string& level, std::string& out, std::string& err)
{
    out = "off";
    if (level.empty() || level == "off")
        return true;
    if (level == "use") {
        out = "on";
        return true;
    }
    if (level == "ask") {
        out = "ask";
        return true;
    }
    err = "the pair file is not valid";
    return false;
}

} // namespace

namespace detail {

/// `off` is an inactive rule. An allowing rule still wins; `off` is not a deny
/// that overrides a broader allow.
bool rule_inactive(const nlohmann::json& rule) noexcept
{
    if (!rule.is_object())
        return true;
    const std::string level = rule.value("level", std::string{});
    return level.empty() || level == "off";
}

} // namespace detail

const char* vfs_grant_name(VfsGrant grant) noexcept
{
    switch (grant) {
    case VfsGrant::Off:   return "off";
    case VfsGrant::Read:  return "read";
    case VfsGrant::Write: return "write";
    }
    return "off";
}

bool parse_vfs_grant(std::string_view text, VfsGrant& out) noexcept
{
    if (text == "off") {
        out = VfsGrant::Off;
        return true;
    }
    if (text == "read") {
        out = VfsGrant::Read;
        return true;
    }
    if (text == "write") {
        out = VfsGrant::Write;
        return true;
    }
    return false;
}

bool cidr_valid(std::string_view cidr) noexcept
{
    std::uint32_t net = 0;
    std::uint32_t mask = 0;
    return parse_cidr(cidr, net, mask);
}

bool cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept
{
    std::uint32_t net = 0;
    std::uint32_t mask = 0;
    std::uint32_t address = 0;
    if (!parse_cidr(cidr, net, mask) || !parse_ipv4(ipv4, address))
        return false;
    return (address & mask) == net;
}

std::string cidr_of(std::string_view ipv4, int prefix_len)
{
    std::uint32_t address = 0;
    if (prefix_len < 0 || prefix_len > 32 || !parse_ipv4(ipv4, address))
        return {};
    const std::uint32_t mask = prefix_len == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix_len);
    return format_ipv4(address & mask) + "/" + std::to_string(prefix_len);
}

bool rule_names_network(const nlohmann::json& rule, std::string_view local_ipv4) noexcept
{
    if (rule_inactive(rule) || !rule.contains("conditions") || !rule["conditions"].is_object()
        || !rule["conditions"].contains("networks") || !rule["conditions"]["networks"].is_array())
        return false;
    for (const auto& row : rule["conditions"]["networks"]) {
        const auto* cidr = row.get_ptr<const std::string*>();
        if (cidr && cidr_contains(*cidr, local_ipv4))
            return true;
    }
    return false;
}

bool network_granted(const Grant& grant, std::string_view local_ipv4) noexcept
{
    // A live rule on any known capability can name the arrival address.
    // An inactive rule does not. A rule with no network list does not match.
    bool saw_rules = false;
    const char* ids[] = {k_cap_vfs, k_cap_audio_capture, k_cap_video_capture,
                         k_cap_chat_turn, k_cap_tools_call, k_cap_search, k_cap_host_wake};
    for (const char* id : ids) {
        const auto found = grant.capability_extra.find(id);
        if (found == grant.capability_extra.end() || !found->second.is_object()
            || !found->second.contains("rules") || !found->second["rules"].is_array())
            continue;
        saw_rules = true;
        for (const auto& rule : found->second["rules"]) {
            if (rule_names_network(rule, local_ipv4))
                return true;
        }
    }
    if (saw_rules)
        return false;
    for (const auto& cidr : grant.networks)
        if (cidr_contains(cidr, local_ipv4))
            return true;
    return false;
}

bool grant_scope_known(std::string_view scope) noexcept
{
    return scope == "files" || scope == "audio" || scope == "video" || scope == "chat" ||
           scope == "tools" || scope == "search" || scope == "wake";
}

bool grant_set_scope(Grant& grant, std::string_view scope)
{
    const char* id = nullptr;
    const char* level = nullptr;
    if (scope == "files") {
        grant.vfs = VfsGrant::Write;
        grant.vfs_ask = false;
        id = k_cap_vfs;
        level = "write";
    } else if (scope == "audio") {
        grant.audio = "on";
        id = k_cap_audio_capture;
        level = "use";
    } else if (scope == "video") {
        grant.video = "on";
        id = k_cap_video_capture;
        level = "use";
    } else if (scope == "chat") {
        grant.chat = "on";
        id = k_cap_chat_turn;
        level = "use";
    } else if (scope == "tools") {
        grant.tools = "on";
        id = k_cap_tools_call;
        level = "use";
    } else if (scope == "search") {
        // A ticket that names search may query. Opening stays off until content.
        grant.search = "metadata";
        id = k_cap_search;
        level = "metadata";
    } else if (scope == "wake") {
        grant.wake = "on";
        id = k_cap_host_wake;
        level = "use";
    }
    if (!id)
        return false;
    // The rule is what grant_authorize reads. The scalar fields are the projection.
    grant.capability_extra[id] = {{"rules", nlohmann::json::array({nlohmann::json{{"level", level}}})}};
    return true;
}

std::vector<std::string> grant_scopes(const Grant& grant)
{
    // A projection of the semantic query. A scope is listed when its
    // capability allows use. `ask` and reserved capabilities never appear.
    struct Scope {
        const char* name;
        const char* capability;
        const char* operation;
    };
    const Scope table[] = {
        {"files", k_cap_vfs, "read"},
        {"audio", k_cap_audio_capture, "start"},
        {"video", k_cap_video_capture, "start"},
        {"chat", k_cap_chat_turn, "turn"},
        {"tools", k_cap_tools_call, "call"},
        {"search", k_cap_search, "query"},
        {"search.content", k_cap_search, "read"},
        {"wake", k_cap_host_wake, "send"},
    };
    std::vector<std::string> scopes;
    for (const Scope& scope : table) {
        if (grant_describe(grant, scope.capability, scope.operation) == Decision::Allow)
            scopes.emplace_back(scope.name);
    }
    return scopes;
}

bool capability_known(std::string_view id) noexcept
{
    return id == k_cap_vfs || id == k_cap_audio_capture || id == k_cap_video_capture ||
           id == k_cap_chat_turn || id == k_cap_tools_call || id == k_cap_search ||
           id == k_cap_host_wake;
}

bool capability_reserved(std::string_view id) noexcept
{
    return id == k_cap_audio_playback || id == k_cap_video_control || id == k_cap_chat_realtime ||
           id == k_cap_speech_stt || id == k_cap_speech_tts || id == k_cap_host_open;
}

bool grant_has_rules(const Grant& grant, std::string_view capability) noexcept
{
    const auto found = grant.capability_extra.find(std::string(capability));
    return found != grant.capability_extra.end() && found->second.is_object()
           && found->second.contains("rules") && found->second["rules"].is_array();
}

ResourcePolicy grant_resource_policy(const Grant& grant, std::string_view capability) noexcept
{
    const auto found = grant.capability_extra.find(std::string(capability));
    if (found != grant.capability_extra.end() && found->second.is_object()
        && found->second.contains("rules")) {
        const auto& rules = found->second["rules"];
        if (!rules.is_array())
            return ResourcePolicy::Invalid;
        bool unrestricted = false;
        bool restricted = false;
        bool live = false;
        for (const auto& rule : rules) {
            if (!rule.is_object())
                return ResourcePolicy::Invalid;
            if (rule_inactive(rule))
                continue;
            live = true;
            if (!rule.contains("resources")) {
                unrestricted = true;
                continue;
            }
            const auto& resources = rule["resources"];
            if (!resources.is_array())
                return ResourcePolicy::Invalid;
            for (const auto& item : resources) {
                if (!item.is_string() || item.get<std::string>().empty())
                    return ResourcePolicy::Invalid;
            }
            restricted = true;
        }
        if (!live)
            return ResourcePolicy::Restricted;
        if (unrestricted)
            return ResourcePolicy::Unrestricted;
        return restricted ? ResourcePolicy::Restricted : ResourcePolicy::Invalid;
    }
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("resources"))
        return ResourcePolicy::Unrestricted;
    const auto& node = found->second["resources"];
    if (!node.is_array())
        return ResourcePolicy::Invalid;
    if (node.empty())
        return ResourcePolicy::Invalid;
    for (const auto& item : node) {
        if (!item.is_string() || item.get<std::string>().empty())
            return ResourcePolicy::Invalid;
    }
    return ResourcePolicy::Restricted;
}

std::vector<std::string> grant_resources(const Grant& grant, std::string_view capability)
{
    std::vector<std::string> out;
    if (grant_resource_policy(grant, capability) != ResourcePolicy::Restricted)
        return out;
    const auto found = grant.capability_extra.find(std::string(capability));
    if (found == grant.capability_extra.end() || !found->second.is_object())
        return out;
    if (found->second.contains("rules") && found->second["rules"].is_array()) {
        for (const auto& rule : found->second["rules"]) {
            if (rule_inactive(rule) || !rule.contains("resources") || !rule["resources"].is_array())
                continue;
            for (const auto& item : rule["resources"]) {
                if (item.is_string() && !item.get<std::string>().empty())
                    out.push_back(item.get<std::string>());
            }
        }
        return out;
    }
    if (!found->second.contains("resources") || !found->second["resources"].is_array())
        return out;
    for (const auto& item : found->second["resources"]) {
        if (item.is_string())
            out.push_back(item.get<std::string>());
    }
    return out;
}

bool grant_resource_allowed(const Grant& grant, std::string_view capability, std::string_view resource)
{
    const ResourcePolicy policy = grant_resource_policy(grant, capability);
    if (policy == ResourcePolicy::Invalid)
        return false;
    if (policy == ResourcePolicy::Unrestricted)
        return true;
    if (resource.empty())
        return false;
    if (grant_has_rules(grant, capability)) {
        const auto& rules = grant.capability_extra.find(std::string(capability))->second["rules"];
        for (const auto& rule : rules) {
            if (rule_inactive(rule) || !rule.contains("resources") || !rule["resources"].is_array())
                continue;
            for (const auto& item : rule["resources"]) {
                if (!item.is_string())
                    continue;
                const auto entry = item.get<std::string>();
                if (resource_matches(entry, resource))
                    return true;
                constexpr std::string_view mount_prefix = "mount:";
                if (capability == k_cap_vfs && resource.substr(0, mount_prefix.size()) == mount_prefix
                    && resource_matches(entry, resource.substr(mount_prefix.size())))
                    return true;
            }
        }
        return false;
    }
    const auto resources = grant_resources(grant, capability);
    // A vfs entry may name the mount bare (`photos`) or as `mount:photos`.
    constexpr std::string_view mount_prefix = "mount:";
    const bool vfs_mount = capability == k_cap_vfs && resource.substr(0, mount_prefix.size()) == mount_prefix;
    for (const auto& entry : resources) {
        if (resource_matches(entry, resource))
            return true;
        if (vfs_mount && resource_matches(entry, resource.substr(mount_prefix.size())))
            return true;
    }
    return false;
}

namespace {

Decision level_decision(std::string_view capability, std::string_view level, std::string_view operation)
{
    if (level.empty() || level == "off")
        return Decision::Deny;
    if (capability == k_cap_vfs) {
        const bool read_op = operation == "list" || operation == "stat" || operation == "read" ||
                             operation == "resolve";
        const bool write_op = operation == "write" || operation == "mkdir" || operation == "move" ||
                              operation == "delete";
        if (level == "ask" && (read_op || write_op))
            return Decision::Ask;
        if (level == "read" && read_op)
            return Decision::Allow;
        if (level == "write" && (read_op || write_op))
            return Decision::Allow;
        return Decision::Deny;
    }
    if (capability == k_cap_search) {
        const bool query = operation == "query";
        const bool read = operation == "read";
        if (level == "ask" && (query || read))
            return Decision::Ask;
        if ((level == "metadata" || level == "content") && query)
            return Decision::Allow;
        if (level == "content" && read)
            return Decision::Allow;
        return Decision::Deny;
    }
    const bool known_op = (capability == k_cap_audio_capture && operation == "start")
                          || (capability == k_cap_video_capture && operation == "start")
                          || (capability == k_cap_chat_turn && operation == "turn")
                          || (capability == k_cap_tools_call && operation == "call")
                          || (capability == k_cap_host_wake && (operation == "send" || operation == "start"));
    if (!known_op)
        return Decision::Deny;
    if (level == "use")
        return Decision::Allow;
    if (level == "ask")
        return Decision::Ask;
    return Decision::Deny;
}

bool rule_resource_ok(std::string_view capability, const nlohmann::json& rule, std::string_view resource,
                      bool describe)
{
    if (!rule.contains("resources"))
        return true;
    if (!rule["resources"].is_array() || rule["resources"].empty())
        return false;
    if (resource.empty())
        return describe;
    constexpr std::string_view mount_prefix = "mount:";
    const bool vfs_mount = capability == k_cap_vfs && resource.size() >= mount_prefix.size()
                           && resource.substr(0, mount_prefix.size()) == mount_prefix;
    for (const auto& item : rule["resources"]) {
        if (!item.is_string())
            return false;
        const auto entry = item.get<std::string>();
        if (resource_matches(entry, resource))
            return true;
        if (vfs_mount && resource_matches(entry, resource.substr(mount_prefix.size())))
            return true;
    }
    return false;
}

bool rule_network_ok(const nlohmann::json& rule, std::string_view local_ipv4, bool describe)
{
    if (!rule.contains("conditions"))
        return true;
    const auto& conditions = rule["conditions"];
    if (!conditions.is_object())
        return false;
    // Lifetime (`until`, `idle_sec`) can sit on a rule with no network list.
    // That is not a deny: the rule still matches every arrival address.
    if (!conditions.contains("networks"))
        return true;
    if (!conditions["networks"].is_array())
        return false;
    // An empty list is the saved form of "no restriction". It must not deny
    // every arrival address: that is how a paired phone lost folder calls
    // while the mount list, which names no folder, still succeeded.
    if (conditions["networks"].empty())
        return true;
    if (local_ipv4.empty())
        return describe;
    for (const auto& row : conditions["networks"]) {
        if (row.is_string() && cidr_contains(row.get<std::string>(), local_ipv4))
            return true;
    }
    return false;
}

} // namespace

static Decision grant_decide(const Grant& grant, std::string_view capability, std::string_view operation,
                            std::string_view resource, std::string_view local_ipv4, bool describe)
{
    if (!capability_known(capability))
        return Decision::Unsupported;
    if (grant_has_rules(grant, capability)) {
        const auto& rules = grant.capability_extra.find(std::string(capability))->second["rules"];
        Decision decision = Decision::Deny;
        for (const auto& rule : rules) {
            if (!rule.is_object())
                continue;
            const auto level = rule.value("level", std::string{});
            const Decision one = level_decision(capability, level, operation);
            if (one == Decision::Deny)
                continue;
            if (!rule_network_ok(rule, local_ipv4, describe))
                continue;
            if (!rule_resource_ok(capability, rule, resource, describe)) {
                // Execution must name the resource. Ask still prompts.
                if (!describe && resource.empty() && one == Decision::Ask)
                    decision = Decision::Ask;
                continue;
            }
            if (one == Decision::Allow)
                return Decision::Allow;
            decision = Decision::Ask;
        }
        return decision;
    }
    return Decision::Deny;
}

Decision grant_authorize(const Grant& grant, std::string_view capability, std::string_view operation,
                         std::string_view resource, std::string_view local_ipv4)
{
    return grant_decide(grant, capability, operation, resource, local_ipv4, false);
}

Decision grant_authorize(const Grant& grant, std::string_view capability, std::string_view operation,
                         std::string_view resource, const ConnectionContext& connection)
{
    return grant_authorize(grant, capability, operation, resource, connection.local_address);
}

Decision grant_describe(const Grant& grant, std::string_view capability, std::string_view operation,
                        std::string_view local_ipv4)
{
    return grant_decide(grant, capability, operation, {}, local_ipv4, true);
}

int grant_capability_revision(const Grant& grant, std::string_view name) noexcept
{
    if (name == k_cap_vfs || name == "files")
        return grant.vfs_revision;
    if (name == k_cap_audio_capture || name == "audio")
        return grant.audio_revision;
    if (name == k_cap_video_capture || name == "video")
        return grant.video_revision;
    if (name == k_cap_chat_turn || name == "chat")
        return grant.chat_revision;
    if (name == k_cap_tools_call || name == "tools")
        return grant.tools_revision;
    if (name == k_cap_search || name == "search" || name == "search.content")
        return grant.search_revision;
    if (name == k_cap_host_wake || name == "wake")
        return grant.wake_revision;
    return 0;
}

nlohmann::json allow_peer_json(const Grant& grant)
{
    const char* vfs_level = grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs);
    const char* search_level = grant.search == "metadata" || grant.search == "content" || grant.search == "ask"
                                   ? grant.search.c_str()
                                   : "off";
    nlohmann::json doc = {
        {k_cap_vfs, emit_capability(grant, k_cap_vfs, grant.vfs_revision, vfs_level, &grant.networks)},
        {k_cap_audio_capture,
         emit_capability(grant, k_cap_audio_capture, grant.audio_revision, switch_level(grant.audio), nullptr)},
        {k_cap_video_capture,
         emit_capability(grant, k_cap_video_capture, grant.video_revision, switch_level(grant.video), nullptr)},
        {k_cap_chat_turn,
         emit_capability(grant, k_cap_chat_turn, grant.chat_revision, switch_level(grant.chat), nullptr)},
        {k_cap_tools_call,
         emit_capability(grant, k_cap_tools_call, grant.tools_revision, switch_level(grant.tools), nullptr)},
        {k_cap_search, emit_capability(grant, k_cap_search, grant.search_revision, search_level, nullptr)},
        {k_cap_host_wake,
         emit_capability(grant, k_cap_host_wake, grant.wake_revision, switch_level(grant.wake), nullptr)},
    };
    for (const auto& entry : grant.unknown_capabilities) {
        if (!capability_known(entry.first))
            doc[entry.first] = entry.second;
    }
    return doc;
}

bool allow_peer_from_json(const nlohmann::json& node, Grant& grant, std::string& err)
{
    grant = {};
    if (!node.is_object()) {
        err = "the pair file is not valid";
        return false;
    }
    for (auto it = node.begin(); it != node.end(); ++it) {
        const std::string& id = it.key();
        if (!capability_known(id)) {
            grant.unknown_capabilities[id] = it.value();
            continue;
        }
        if (!it.value().is_object() || it.value().contains("level") || !it.value().contains("rules")
            || !it.value().contains("revision") || !it.value()["revision"].is_number_integer()) {
            err = "the pair file is not valid";
            return false;
        }
        for (auto key = it.value().begin(); key != it.value().end(); ++key) {
            if (key.key() != "revision" && key.key() != "rules") {
                err = "the pair file is not valid";
                return false;
            }
        }
        const int revision = (std::max)(1, it.value()["revision"].get<int>());
        const nlohmann::json& rules = it.value()["rules"];
        if (!rules_valid(rules, err))
            return false;
        for (const auto& rule : rules) {
            if (!known_rule_level(id, rule["level"].get<std::string>())) {
                err = "the pair file is not valid";
                return false;
            }
        }
        grant.capability_extra[id] = {{"rules", rules}};
        if (id == k_cap_vfs && rules.size() != 1) {
            grant.vfs_revision = revision;
            bool write = false;
            bool read = false;
            bool saw = false;
            bool first_listed = false;
            bool differ = false;
            std::vector<std::string> shared;
            for (const auto& rule : rules) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                const std::string level = rule.value("level", std::string{});
                if (level == "write")
                    write = true;
                else if (level == "read")
                    read = true;
                std::vector<std::string> one;
                const bool listed = rule.contains("conditions") && rule["conditions"].is_object()
                                    && rule["conditions"].contains("networks")
                                    && rule["conditions"]["networks"].is_array();
                if (listed) {
                    for (const auto& row : rule["conditions"]["networks"]) {
                        if (row.is_string())
                            one.push_back(row.get<std::string>());
                    }
                }
                if (!saw) {
                    shared = one;
                    saw = true;
                    first_listed = listed;
                } else if (listed != first_listed || (listed && one != shared)) {
                    differ = true;
                }
            }
            grant.vfs = write ? VfsGrant::Write : read ? VfsGrant::Read : VfsGrant::Off;
            grant.vfs_ask = false;
            // Differing per-rule networks stay on the rules. The scalar list
            // is only filled when every live rule names the same ones.
            if (saw && !differ)
                grant.networks = std::move(shared);
            continue;
        }
        if (id == k_cap_vfs)
            grant.vfs_revision = revision;
        else if (id == k_cap_audio_capture)
            grant.audio_revision = revision;
        else if (id == k_cap_video_capture)
            grant.video_revision = revision;
        else if (id == k_cap_chat_turn)
            grant.chat_revision = revision;
        else if (id == k_cap_tools_call)
            grant.tools_revision = revision;
        else if (id == k_cap_search)
            grant.search_revision = revision;
        else
            grant.wake_revision = revision;
        if (rules.size() != 1)
            continue;
        const std::string level = rules[0]["level"].get<std::string>();
        std::vector<std::string> networks;
        if (rules[0].contains("conditions") && rules[0]["conditions"].is_object()
            && rules[0]["conditions"].contains("networks")
            && rules[0]["conditions"]["networks"].is_array()) {
            for (const auto& row : rules[0]["conditions"]["networks"]) {
                if (row.is_string())
                    networks.push_back(row.get<std::string>());
            }
        }
        if (id == k_cap_vfs) {
            if (level == "ask") {
                grant.vfs = VfsGrant::Off;
                grant.vfs_ask = true;
            } else if (!parse_vfs_grant(level, grant.vfs)) {
                err = "the pair file is not valid";
                return false;
            }
            grant.networks = std::move(networks);
            continue;
        }
        if (id == k_cap_search) {
            if (level != "off" && level != "metadata" && level != "content" && level != "ask") {
                err = "the pair file is not valid";
                return false;
            }
            grant.search = level;
            continue;
        }
        std::string* slot = &grant.tools;
        if (id == k_cap_audio_capture)
            slot = &grant.audio;
        else if (id == k_cap_video_capture)
            slot = &grant.video;
        else if (id == k_cap_chat_turn)
            slot = &grant.chat;
        else if (id == k_cap_host_wake)
            slot = &grant.wake;
        if (!read_switch_level(level, *slot, err))
            return false;
    }
    return true;
}

void grant_clear(Grant& grant)
{
    grant.vfs = VfsGrant::Off;
    grant.vfs_ask = false;
    grant.audio = "off";
    grant.video = "off";
    grant.chat = "off";
    grant.tools = "off";
    grant.search = "off";
    grant.wake = "off";
    grant.networks.clear();
    grant.capability_extra.clear();
    grant.unknown_capabilities.clear();
    ++grant.vfs_revision;
    ++grant.audio_revision;
    ++grant.video_revision;
    ++grant.chat_revision;
    ++grant.tools_revision;
    ++grant.search_revision;
    ++grant.wake_revision;
    ++grant.revision;
}

void grant_succeed(Grant& next, const Grant& prev)
{
    next.revision = (std::max)(2, prev.revision + 1);
    next.vfs_revision = prev.vfs_revision + 1;
    next.audio_revision = prev.audio_revision + 1;
    next.video_revision = prev.video_revision + 1;
    next.chat_revision = prev.chat_revision + 1;
    next.tools_revision = prev.tools_revision + 1;
    next.search_revision = prev.search_revision + 1;
}

} // namespace pm::lan
