#include "pm/node/preset_sharing.hpp"

#include <utility>

namespace pm::node::chat {
namespace {

bool capability_allows_now(const GrantPolicy& policy, std::string_view cap_id,
                           std::string_view op, std::int64_t now_unix)
{
    return describe_grant(policy, cap_id, op, {}, now_unix).verdict == Verdict::Allow;
}

bool policy_has_networks(const GrantPolicy& policy)
{
    for (const auto& [cap_id, cap] : policy.capabilities) {
        for (const auto& rule : cap.rules) {
            if (rule.conditions.networks.has_value() && !rule.conditions.networks->empty())
                return true;
        }
    }
    return false;
}

} // namespace

ChatSharing::ChatSharing(PeerAccessStore& peers, PresetStore& presets, GuestPolicy guest_policy)
    : peers_(peers)
    , presets_(presets)
    , guest_policy_(std::move(guest_policy))
{
}

ChangePresetResult ChatSharing::change_preset(const ChangePresetRequest& request,
                                              const SessionNotifier& notifier)
{
    ChangePresetResult result;
    if (request.peer_id.empty()) {
        result.error = "peer id is required";
        return result;
    }

    PeerRecord current;
    if (!peers_.find_peer(request.peer_id, current, result.error))
        return result;

    const bool turning_off = request.preset_id.empty() || request.preset_id == "off";
    std::string target_chat = "off";
    std::string target_tools = "off";
    std::string target_assignment;

    if (!turning_off) {
        std::vector<PresetCatalogEntry> catalog;
        if (!presets_.load_catalog(catalog, result.error))
            return result;
        const PresetCatalogEntry* chosen = nullptr;
        for (const auto& entry : catalog) {
            if (entry.id == request.preset_id) {
                chosen = &entry;
                break;
            }
        }
        if (!chosen) {
            result.error = "share preset not found: " + request.preset_id;
            return result;
        }
        target_chat = chosen->chat ? "use" : "off";
        target_tools = (chosen->path_tools || chosen->mcp) ? "use" : "off";
        target_assignment = chosen->id;
    }

    const bool was_on = capability_allows_now(current.allow_peer, "chat.turn", "turn", request.now_unix);
    const bool enabling = !was_on && target_chat == "use";
    const bool is_guest = current.guest || guest_policy_.is_guest_id(current.id);

    CapabilityEdit chat_edit{
        .capability = "chat.turn",
        .level = target_chat,
    };
    if (enabling && is_guest && request.guest_networks.has_value() && !policy_has_networks(current.allow_peer))
        chat_edit.networks = *request.guest_networks;
    if (enabling && is_guest && request.now_unix > 0) {
        chat_edit.lifetime = Lifetime{
            .until = request.now_unix + guest_policy_.default_lifetime_sec,
            .idle_sec = 0,
        };
    }

    GrantEdit edit;
    edit.expected_revision = request.expected_revision;
    edit.capabilities.push_back(std::move(chat_edit));
    edit.capabilities.push_back(CapabilityEdit{
        .capability = "tools.call",
        .level = target_tools,
    });

    // Step 1: commit authoritative devices.json first through the single Save owner.
    const auto saved = peers_.save_peer_access({
        .peer_id = request.peer_id,
        .edit = std::move(edit),
    }, notifier);
    if (!saved.ok) {
        result.error = saved.error;
        return result;
    }

    result.peer = saved.peer;
    result.affected_capabilities = saved.affected_capabilities;
    result.committed_grant = true;

    // Step 2: commit share-grants.json second. If this fails, devices.json is already
    // durable and PresetStore::resolve_preset still derives a valid preset from allow_peer.
    if (!presets_.save_assignment(request.peer_id, target_assignment, result.error)) {
        result.assignment_pending = true;
        return result;
    }

    result.assigned_preset = target_assignment;
    result.ok = true;
    return result;
}

} // namespace pm::node::chat
