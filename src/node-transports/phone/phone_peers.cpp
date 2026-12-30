// Paired devices as the phone settings page edits them: the row it shows,
// and grant, rename, revoke and forget.

#include "pm/node/phone_vfs.hpp"

#include "pm/node/phone_share_presets.hpp"

#include "phone_internal.hpp"

#include <ctime>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

bool level_on(const std::string& level)
{
    return level == "on" || level == "use";
}

std::string level_or_off(const std::string& level)
{
    return level.empty() ? "off" : level;
}

/// The rule array of one capability, or null when the grant stores none.
const nlohmann::json* capability_rules(const pm::lan::Grant& grant, std::string_view capability)
{
    const auto found = grant.capability_extra.find(std::string(capability));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return nullptr;
    return &found->second["rules"];
}

/// Unix seconds after which chat is off. 0 is no limit.
std::int64_t peer_chat_until(const pm::lan::Grant& grant)
{
    const nlohmann::json* rules = capability_rules(grant, pm::lan::k_cap_chat_turn);
    if (!rules || rules->empty() || !(*rules)[0].is_object())
        return 0;
    const auto& rule = (*rules)[0];
    if (!rule.contains("conditions") || !rule["conditions"].is_object())
        return 0;
    return json_until(rule["conditions"]);
}

bool installation_id(const std::string& key)
{
    if (key.size() != 16)
        return false;
    for (unsigned char c : key) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

Result<void> refuse_guest_access(const pm::lan::Peer& peer, const PeerGrantOptions& options)
{
    if (options.vfs == pm::lan::VfsGrant::Off)
        return {};
    return refuse_guest_files(peer);
}

Result<void> refuse_guest_access(const pm::lan::Peer& peer, const PeerAccessOptions& options)
{
    const bool files = options.grant.vfs != pm::lan::VfsGrant::Off;
    const bool mic = level_on(options.audio);
    const bool cam = level_on(options.video);
    const bool lib = options.search == "metadata" || options.search == "content" || options.search == "ask";
    if (!files && !mic && !cam && !lib)
        return {};
    return refuse_guest_files(peer);
}

/// Commits one edit via `Node` + `invoke` (M7) and returns the row as stored afterwards.
Result<pm::lan::Peer> save_edit(const PhoneProfile& profile, const std::string& id, GrantEdit edit,
                                const char* fallback)
{
    auto node = open_profile_node(profile);
    if (!node)
        return node.error();
    const auto saved = invoke(
        *node,
        k_method_peer_access_save,
        Owner{"jni"},
        PeerAccessSaveInput{.peer_id = id, .edit = std::move(edit)});
    if (!saved)
        return fail(saved.error().message.empty() ? fallback : saved.error().message);
    if (auto* live = active_node(); live && !saved->changes.empty())
        live->leases().apply(GrantChanged{id, saved->changes});
    return find_peer(profile, id);
}

Result<pm::lan::Peer> set_grant(const PhoneProfile& profile, const std::string& id,
                                const PeerGrantOptions& options)
{
    std::lock_guard<std::mutex> hold(folder_mu);
    const auto current = find_peer(profile, id);
    if (!current)
        return current.error();
    if (const auto refused = refuse_guest_access(*current, options); !refused)
        return refused.error();

    GrantEdit edit;
    edit.expected_revision = current->allow_peer.revision;
    edit.capabilities.push_back(CapabilityEdit{
        .capability = "vfs",
        .level = pm::lan::vfs_grant_name(options.vfs),
    });
    edit.peer_networks = options.networks;
    auto saved = save_edit(profile, id, std::move(edit), "could not update grant");
    if (!saved)
        return saved;
    const pm::lan::Grant& grant = saved->allow_peer;
    note(false, "[phone-vfs] grant peer=" + saved->id + " vfs=" + pm::lan::vfs_grant_name(grant.vfs)
                    + " networks=" + std::to_string(grant.networks.size())
                    + " revision=" + std::to_string(grant.revision));
    return saved;
}

Result<pm::lan::Peer> set_access(const PhoneProfile& profile, const std::string& id,
                                 const PeerAccessOptions& options)
{
    std::lock_guard<std::mutex> hold(folder_mu);
    const auto current = find_peer(profile, id);
    if (!current)
        return current.error();
    if (const auto refused = refuse_guest_access(*current, options); !refused)
        return refused.error();

    GrantEdit edit;
    edit.expected_revision = current->allow_peer.revision;
    edit.capabilities.push_back({.capability = "vfs", .level = pm::lan::vfs_grant_name(options.grant.vfs)});
    edit.capabilities.push_back({.capability = "audio.capture", .level = level_or_off(options.audio)});
    edit.capabilities.push_back({.capability = "video.capture", .level = level_or_off(options.video)});
    edit.capabilities.push_back({.capability = "search", .level = level_or_off(options.search)});
    edit.peer_networks = options.grant.networks;
    auto saved = save_edit(profile, id, std::move(edit), "could not update access");
    if (!saved)
        return saved;
    const pm::lan::Grant& grant = saved->allow_peer;
    note(false, "[phone-vfs] access peer=" + saved->id + " audio=" + grant.audio + " video=" + grant.video
                    + " search=" + grant.search);
    return saved;
}

Result<pm::lan::Peer> save_access_payload(const PhoneProfile& profile, const std::string& id,
                                          const std::string& payload_json)
{
    std::lock_guard<std::mutex> hold(folder_mu);
    const auto current = find_peer(profile, id);
    if (!current)
        return current.error();

    const nlohmann::json doc = nlohmann::json::parse(payload_json.empty() ? "{}" : payload_json, nullptr, false);
    if (doc.is_discarded() || !doc.is_object())
        return fail("access payload is not valid");

    GrantEdit edit;
    if (doc.contains("expected_revision")) {
        if (!doc["expected_revision"].is_number_integer())
            return fail("expected_revision is not valid");
        edit.expected_revision = doc["expected_revision"].get<int>();
    } else {
        edit.expected_revision = current->allow_peer.revision;
    }

    if (doc.contains("capabilities")) {
        if (!doc["capabilities"].is_object())
            return fail("capabilities must be an object");
        for (auto it = doc["capabilities"].begin(); it != doc["capabilities"].end(); ++it) {
            if (!it.value().is_string())
                return fail(it.key() + " is not valid");
            const std::string& cap = it.key();
            const std::string level = it.value().get<std::string>();
            if (cap != "chat.turn" && cap != "tools.call" && level != "off") {
                if (const auto refused = refuse_guest_files(*current); !refused)
                    return refused.error();
            }
            edit.capabilities.push_back(CapabilityEdit{.capability = cap, .level = level});
        }
    }

    if (doc.contains("networks")) {
        if (!doc["networks"].is_array())
            return fail("networks must be a list");
        std::vector<std::string> networks;
        networks.reserve(doc["networks"].size());
        for (const auto& item : doc["networks"]) {
            if (!item.is_string())
                return fail("network is not valid");
            networks.push_back(item.get<std::string>());
        }
        edit.peer_networks = std::move(networks);
    }

    auto saved = save_edit(profile, id, std::move(edit), "could not update access");
    if (!saved)
        return saved;
    note(false, "[phone-vfs] save_access peer=" + saved->id
                    + " caps=" + std::to_string(doc.contains("capabilities") ? doc["capabilities"].size() : 0)
                    + " revision=" + std::to_string(saved->allow_peer.revision));
    return saved;
}

Result<pm::lan::Peer> set_mounts(const PhoneProfile& profile, const std::string& id,
                                 const std::vector<std::string>& mounts)
{
    std::lock_guard<std::mutex> hold(folder_mu);
    const auto current = find_paired_peer(profile, id);
    if (!current)
        return current.error();
    if (const auto refused = refuse_guest_files(*current); !refused)
        return refused.error();

    ResourceScope scope = ResourceScope::Only({});
    if (mounts.size() == 1 && mounts[0] == "*") {
        scope = ResourceScope::Everything();
    } else {
        std::vector<ResourceRef> folders;
        folders.reserve(mounts.size());
        for (const auto& mount : mounts)
            folders.push_back(ResourceRef::parse(mount));
        scope = ResourceScope::Only(std::move(folders));
    }
    GrantEdit edit;
    edit.expected_revision = current->allow_peer.revision;
    edit.capabilities.push_back(CapabilityEdit{
        .capability = "vfs",
        .resources = std::move(scope),
    });
    auto saved = save_edit(profile, id, std::move(edit), "could not update folders");
    if (!saved)
        return saved;
    note(false, "[phone-vfs] mounts peer=" + saved->id + " folders=" + std::to_string(mounts.size())
                    + " revision=" + std::to_string(saved->allow_peer.revision));
    return saved;
}

Result<pm::lan::Peer> rename_peer(const PhoneProfile& profile, const std::string& id, const std::string& name)
{
    const auto current = find_peer(profile, id);
    if (!current)
        return fail("this device is not paired");
    auto node = open_profile_node(profile);
    if (!node)
        return node.error();
    const auto renamed = invoke(
        *node,
        k_method_peer_rename,
        Owner{"jni"},
        PeerRenameInput{.peer_id = id, .name = name, .expected_revision = current->allow_peer.revision});
    if (!renamed)
        return renamed.error();
    note(false, "[phone-vfs] rename peer=" + id);
    return find_peer(profile, id);
}

Result<PeerGrantOptions> parse_grant_text(const std::string& vfs, const std::string& networks_json)
{
    PeerGrantOptions options;
    if (!pm::lan::parse_vfs_grant(vfs, options.vfs))
        return fail("vfs is off, read, or write");
    auto networks = parse_string_list(networks_json, {.not_a_list = "networks must be a list"});
    if (!networks)
        return networks.error();
    options.networks = *std::move(networks);
    return options;
}

/// The reply of a grant or access write: the peer row, or why nothing changed.
PeerUpdateResult update_reply(const Result<pm::lan::Peer>& saved, const std::string& profile_dir)
{
    PeerUpdateResult reply;
    if (!saved) {
        reply.err = saved.error().message;
        return reply;
    }
    reply.ok = true;
    reply.json = peer_json(*saved, profile_dir).dump();
    return reply;
}

PeerUpdateResult update_refused(const Error& error)
{
    PeerUpdateResult reply;
    reply.err = error.message;
    return reply;
}

/// The older entry shape: the peer row as text, or false and @p err.
bool row_reply(const Result<pm::lan::Peer>& saved, const std::string& profile_dir, std::string& json,
               std::string& err)
{
    if (!saved) {
        err = saved.error().message;
        return false;
    }
    json = peer_json(*saved, profile_dir).dump();
    return true;
}

} // namespace

namespace phone_detail {

Result<pm::lan::Peer> find_peer(const PhoneProfile& profile, std::string_view id)
{
    pm::lan::Peer peer;
    std::string err;
    if (!profile.pairs().find(id, peer, err))
        return fail(std::move(err));
    return peer;
}

Result<pm::lan::Peer> find_paired_peer(const PhoneProfile& profile, std::string_view id)
{
    auto peer = find_peer(profile, id);
    if (!peer || peer->trust != pm::lan::Trust::Paired)
        return fail("this device is not paired");
    return peer;
}

Result<void> refuse_guest_files(const pm::lan::Peer& peer)
{
    if (!pm::lan::peer_is_guest(peer))
        return {};
    return fail("a guest can only use chat");
}

std::vector<MountLevel> listed_mounts(const pm::lan::Grant& grant)
{
    std::vector<MountLevel> out;
    const nlohmann::json* rules = capability_rules(grant, pm::lan::k_cap_vfs);
    if (!rules)
        return out;
    for (const auto& rule : *rules) {
        if (!rule.is_object() || !rule.contains("resources") || !rule["resources"].is_array())
            continue;
        const std::string level = json_string(rule, "level");
        if (level != "read" && level != "write")
            continue;
        for (const auto& item : rule["resources"]) {
            if (!item.is_string())
                continue;
            std::string name = item.get<std::string>();
            if (name.rfind("mount:", 0) == 0)
                name.erase(0, 6);
            if (!name.empty())
                out.push_back(MountLevel{std::move(name), level});
        }
    }
    return out;
}

nlohmann::json peer_json(const pm::lan::Peer& peer, const std::string& profile_dir)
{
    const pm::lan::Grant& grant = peer.allow_peer;
    const bool guest = pm::lan::peer_is_guest(peer);
    const bool all_mounts = pm::lan::grant_resource_policy(grant, pm::lan::k_cap_vfs)
                            != pm::lan::ResourcePolicy::Restricted;
    nlohmann::json mounts = nlohmann::json::array();
    nlohmann::json folders = nlohmann::json::array();
    if (!all_mounts) {
        for (const MountLevel& row : listed_mounts(grant)) {
            mounts.push_back(row.mount);
            folders.push_back({{"mount", row.mount}, {"access", row.level}});
        }
    }

    // A chat grant past its end reads as off, and no longer counts as a preset.
    const std::int64_t until = peer_chat_until(grant);
    const bool expired = until > 0 && static_cast<std::int64_t>(std::time(nullptr)) >= until;
    const bool chat_live = level_on(grant.chat) && !expired;
    const std::string chat = level_on(grant.chat) && expired ? std::string("off") : level_or_off(grant.chat);

    return {
        {"id", peer.id},
        {"name", peer.name},
        {"trust", pm::lan::trust_name(peer.trust)},
        {"vfs", pm::lan::vfs_grant_name(grant.vfs)},
        {"audio", level_or_off(grant.audio)},
        {"video", level_or_off(grant.video)},
        {"search", level_or_off(grant.search)},
        {"chat", chat},
        {"chat_until", until},
        {"tools", level_or_off(grant.tools)},
        {"share_preset", share_preset_for_peer(profile_dir, peer.id, guest, chat_live, level_on(grant.tools)).id},
        {"mounts", std::move(mounts)},
        {"folders", std::move(folders)},
        {"allMounts", all_mounts},
        {"revision", grant.revision},
        {"vfs_revision", grant.vfs_revision},
        {"networks", grant.networks},
        {"allow_peer", pm::lan::allow_peer_json(grant)},
        {"has_token", !peer.token_sha256.empty()},
        {"guest", guest},
    };
}

} // namespace phone_detail

bool phone_lan_ensure_peer(const std::string& profile_dir, const std::string& key,
                           const std::string& name, const std::string& tls_fp, std::string& json,
                           std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile || key.empty()) {
        err = "no paired computer";
        return false;
    }
    // The installation id is 16 hex. A pin or a URL is not an id, and hashing
    // either of them makes a second row for the same computer.
    if (!installation_id(key)) {
        err = "the computer has no installation id";
        return false;
    }
    pm::lan::Peer peer;
    if (!profile->pairs().ensure_peer(key, name, tls_fp, peer, err))
        return false;
    json = peer_json(peer, profile_dir).dump();
    return true;
}

PeerUpdateResult phone_lan_set_grant(const PhonePeerTarget& target, const PeerGrantOptions& options)
{
    const auto profile = open_profile(target.profile_dir);
    if (!profile)
        return update_refused(profile.error());
    return update_reply(set_grant(*profile, target.peer_id, options), target.profile_dir);
}

PeerUpdateResult phone_lan_set_access(const PhonePeerTarget& target, const PeerAccessOptions& options)
{
    const auto profile = open_profile(target.profile_dir);
    if (!profile)
        return update_refused(profile.error());
    return update_reply(set_access(*profile, target.peer_id, options), target.profile_dir);
}

PeerUpdateResult phone_lan_set_grant(const std::string& profile_dir, const std::string& id,
                                     const std::string& vfs, const std::string& networks_json)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return update_refused(profile.error());
    const auto options = parse_grant_text(vfs, networks_json);
    if (!options)
        return update_refused(options.error());
    return update_reply(set_grant(*profile, id, *options), profile_dir);
}

PeerUpdateResult phone_lan_set_access(const std::string& profile_dir, const std::string& id,
                                      const std::string& vfs, const std::string& networks_json,
                                      const std::string& audio, const std::string& video,
                                      const std::string& search)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return update_refused(profile.error());
    auto grant = parse_grant_text(vfs, networks_json);
    if (!grant)
        return update_refused(grant.error());
    const PeerAccessOptions options{
        .grant = *std::move(grant),
        .audio = audio,
        .video = video,
        .search = search,
    };
    return update_reply(set_access(*profile, id, options), profile_dir);
}

PeerUpdateResult phone_lan_save_access(const std::string& profile_dir, const std::string& id,
                                       const std::string& payload_json)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return update_refused(profile.error());
    return update_reply(save_access_payload(*profile, id, payload_json), profile_dir);
}

bool phone_lan_set_mounts(const std::string& profile_dir, const std::string& id,
                          const std::string& mounts_json, std::string& json, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    const auto mounts = parse_string_list(
        mounts_json, {.not_a_list = "folders must be a list", .stray_item = "folder name is not valid"});
    if (!mounts)
        return settle(mounts.error(), err);
    return row_reply(set_mounts(*profile, id, *mounts), profile_dir, json, err);
}

bool phone_lan_rename(const std::string& profile_dir, const std::string& id, const std::string& name,
                      std::string& json, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    return row_reply(rename_peer(*profile, id, name), profile_dir, json, err);
}

bool phone_lan_revoke(const std::string& profile_dir, const std::string& id, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    auto node = open_profile_node(*profile);
    if (!node)
        return settle(node.error(), err);
    const auto revoked = invoke(
        *node,
        k_method_peer_revoke,
        Owner{"jni"},
        PeerIdInput{.peer_id = id, .expected_revision = std::nullopt});
    if (!revoked)
        return settle(revoked.error(), err);
    if (auto* live = active_node())
        live->leases().apply(PeerRevoked{id});
    note(false, "[phone-vfs] revoke peer=" + id);
    return true;
}

bool phone_lan_forget(const std::string& profile_dir, const std::string& id, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    auto node = open_profile_node(*profile);
    if (!node)
        return settle(node.error(), err);
    const auto forgotten = invoke(
        *node,
        k_method_peer_forget,
        Owner{"jni"},
        PeerIdInput{.peer_id = id, .expected_revision = std::nullopt});
    if (!forgotten)
        return settle(forgotten.error(), err);
    if (auto* live = active_node())
        live->leases().apply(PeerRevoked{id});
    forget_dial_marks(id);
    note(false, "[phone-vfs] forget peer=" + id);
    return true;
}

} // namespace pm::node
