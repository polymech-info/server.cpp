// Scalar grant editors on PairStore. Each one is a single locked write.
// New callers use `PeerAccessStore::save_peer_access` with a `GrantPatch`.

#include "lan/pair_store.hpp"
#include "pair_store_internal.hpp"

#include "pm/node/sessions.hpp"

#include "string/string_utils.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm::lan {
using namespace detail;

namespace {

/// True when a setter may replace this capability. More than one rule is a
/// policy the scalar editors cannot represent, so they refuse and write nothing.
bool rules_editable(const Grant& grant, const char* id, std::string& err)
{
    const auto found = grant.capability_extra.find(id);
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].size() <= 1)
        return true;
    err = "this capability has more than one rule";
    return false;
}

/// One rule in `capability_extra`. A later edit replaces that capability's rules.
void store_rule(Grant& grant, const char* id, const char* level, const std::vector<std::string>* networks,
                std::string_view resource = {}, const std::vector<std::string>* resources = nullptr)
{
    nlohmann::json rule = {{"level", level}};
    // An explicit list, including an empty one, replaces the rule. One resource
    // string is the consent path. Neither one keeps whatever the rule already named.
    if (resources)
        rule["resources"] = *resources;
    else if (!resource.empty())
        rule["resources"] = nlohmann::json::array({std::string(resource)});
    const auto found = grant.capability_extra.find(id);
    const bool one = found != grant.capability_extra.end() && found->second.is_object()
                     && found->second.contains("rules") && found->second["rules"].is_array()
                     && found->second["rules"].size() == 1 && found->second["rules"][0].is_object();
    // A non-empty list is the only set of listeners. An empty list clears the
    // listener, so the rule matches every address. A null list keeps a
    // condition the scalar editor does not edit.
    if (networks) {
        if (!networks->empty())
            rule["conditions"] = {{"networks", *networks}};
    } else if (one && found->second["rules"][0].contains("conditions"))
        rule["conditions"] = found->second["rules"][0]["conditions"];
    if (!resources && resource.empty() && one && found->second["rules"][0].contains("resources"))
        rule["resources"] = found->second["rules"][0]["resources"];
    grant.capability_extra[id] = {{"rules", nlohmann::json::array({std::move(rule)})}};
}

bool mount_token_ok(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    const unsigned char first = static_cast<unsigned char>(name.front());
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        return false;
    for (unsigned char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            continue;
        return false;
    }
    return true;
}

/// `photos` and `mount:photos` both store `mount:photos`. Empty is a real list.
bool normalize_mount_resources(const std::vector<std::string>& in, std::vector<std::string>& out,
                               std::string& err)
{
    out.clear();
    for (const auto& raw : in) {
        std::string name = raw;
        if (name.rfind("mount:", 0) == 0)
            name.erase(0, 6);
        if (!mount_token_ok(name)) {
            err = "folder name is not valid";
            return false;
        }
        const std::string stored = "mount:" + name;
        if (std::find(out.begin(), out.end(), stored) == out.end())
            out.push_back(stored);
    }
    if (out.size() > 32) {
        err = "at most 32 folders per device";
        return false;
    }
    return true;
}

/// A missing resources list is every published folder, so it never matches an explicit list.
bool mount_resources_match(const Grant& grant, const std::vector<std::string>& stored)
{
    if (grant_resource_policy(grant, k_cap_vfs) != ResourcePolicy::Restricted)
        return false;
    return grant_resources(grant, k_cap_vfs) == stored;
}

bool one_resource_differs(const Grant& grant, std::string_view capability, std::string_view resource)
{
    if (resource.empty())
        return false;
    const auto have = grant_resources(grant, capability);
    return have.size() != 1 || have[0] != resource;
}

int vfs_rule_count(const Grant& grant)
{
    const auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return 0;
    return static_cast<int>(found->second["rules"].size());
}

/// True when every live vfs rule names the same network list. Rules that
/// disagree leave @p differ set and do not yield a list.
bool vfs_networks_agree(const Grant& grant, std::vector<std::string>& shared, bool& differ)
{
    differ = false;
    shared.clear();
    const auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return true;
    bool saw = false;
    bool first_listed = false;
    for (const auto& rule : found->second["rules"]) {
        if (!rule.is_object() || rule_inactive(rule))
            continue;
        std::vector<std::string> one;
        const bool listed = rule.contains("conditions") && rule["conditions"].is_object()
                            && rule["conditions"].contains("networks") && rule["conditions"]["networks"].is_array();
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
    if (differ)
        shared.clear();
    return true;
}

void patch_vfs_networks(Grant& grant, const std::vector<std::string>& networks)
{
    auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return;
    for (auto& rule : found->second["rules"]) {
        if (!rule.is_object())
            continue;
        if (networks.empty())
            rule.erase("conditions");
        else
            rule["conditions"] = {{"networks", networks}};
    }
}

} // namespace

bool PairStore::set_grant(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                          Peer& out, std::string& err, int expected, std::string_view resource,
                          const std::vector<std::string>* mounts) const
{
    std::vector<std::string> clean;
    for (const auto& cidr : networks) {
        if (!cidr_valid(cidr)) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is not a network like 192.168.1.0/24";
            return false;
        }
        // A grant names a network. `0.0.0.0/0` would name all of them.
        if (std::stoi(cidr.substr(cidr.find('/') + 1)) < k_min_grant_prefix) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is wider than one network";
            return false;
        }
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > 16) {
        err = "at most 16 networks per device";
        return false;
    }
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;
    bool changed = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        if (!expected_holds(row->allow_peer.revision, expected, err))
            return false;
        if (!rules_editable(row->allow_peer, k_cap_vfs, err))
            return false;
        const bool mounts_changed = mounts && !mount_resources_match(row->allow_peer, stored_mounts);
        const bool resource_changed = !mounts && one_resource_differs(row->allow_peer, k_cap_vfs, resource);
        // These setters take Off, Read, or Write. Ask is not one of them, so it clears.
        const bool promoted = row->trust == Trust::Verifying;
        changed = row->allow_peer.vfs != vfs || row->allow_peer.networks != clean || mounts_changed
                  || resource_changed || row->allow_peer.vfs_ask || promoted;
        if (changed) {
            row->trust = Trust::Paired;
            row->allow_peer.vfs = vfs;
            row->allow_peer.vfs_ask = false;
            row->allow_peer.networks = std::move(clean);
            // Only the vfs capability changed. Audio, video, chat, and tools keep their revision.
            ++row->allow_peer.vfs_revision;
            ++row->allow_peer.revision;
            // An empty list clears the listener. store_rule then omits the
            // condition, so the grant matches every address.
            store_rule(row->allow_peer, k_cap_vfs, vfs_grant_name(row->allow_peer.vfs),
                       &row->allow_peer.networks, resource,
                       mounts ? &stored_mounts : nullptr);
            if (!write_doc(file_, identity, rows, err))
                return false;
        }
        out = *row;
    }
    if (changed)
        pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::set_caps(std::string_view id, VfsGrant vfs, bool audio, bool video, bool chat,
                         bool tools, Peer& out, std::string& err, int expected) const
{
    // Explicit string_view: bare "on"/"off" would prefer the bool overload
    // (const char* → bool beats const char* → string_view) and recurse forever.
    const std::string_view on{"on"};
    const std::string_view off{"off"};
    return set_caps(id, vfs, audio ? on : off, video ? on : off, chat ? on : off,
                    tools ? on : off, out, err, expected);
}

bool PairStore::set_caps(std::string_view id, VfsGrant vfs, std::string_view audio,
                         std::string_view video, std::string_view chat, std::string_view tools,
                         Peer& out, std::string& err, int expected, std::string_view resource_capability,
                         std::string_view resource, const std::vector<std::string>* mounts) const
{
    auto normalize = [](std::string_view level, std::string& out_level, std::string& err_out) {
        if (level == "on" || level == "use") {
            out_level = "on";
            return true;
        }
        if (level == "ask") {
            out_level = "ask";
            return true;
        }
        if (level.empty() || level == "off") {
            out_level = "off";
            return true;
        }
        err_out = "capability level is off, ask, or on";
        return false;
    };
    std::string audio_flag;
    std::string video_flag;
    std::string chat_flag;
    std::string tools_flag;
    if (!normalize(audio, audio_flag, err) || !normalize(video, video_flag, err)
        || !normalize(chat, chat_flag, err) || !normalize(tools, tools_flag, err))
        return false;
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_vfs, err)
        || !rules_editable(row->allow_peer, k_cap_audio_capture, err)
        || !rules_editable(row->allow_peer, k_cap_video_capture, err)
        || !rules_editable(row->allow_peer, k_cap_chat_turn, err)
        || !rules_editable(row->allow_peer, k_cap_tools_call, err))
        return false;
    const bool mounts_changed = mounts && !mount_resources_match(row->allow_peer, stored_mounts);
    const bool vfs_resource = !mounts && resource_capability == k_cap_vfs
                              && one_resource_differs(row->allow_peer, k_cap_vfs, resource);
    const bool audio_resource = resource_capability == k_cap_audio_capture
                                && one_resource_differs(row->allow_peer, k_cap_audio_capture, resource);
    const bool video_resource = resource_capability == k_cap_video_capture
                                && one_resource_differs(row->allow_peer, k_cap_video_capture, resource);
    const bool chat_resource = resource_capability == k_cap_chat_turn
                               && one_resource_differs(row->allow_peer, k_cap_chat_turn, resource);
    const bool tools_resource = resource_capability == k_cap_tools_call
                                && one_resource_differs(row->allow_peer, k_cap_tools_call, resource);
    const bool same = row->allow_peer.vfs == vfs && !row->allow_peer.vfs_ask && row->allow_peer.audio == audio_flag
                      && row->allow_peer.video == video_flag && row->allow_peer.chat == chat_flag
                      && row->allow_peer.tools == tools_flag && !mounts_changed && !vfs_resource && !audio_resource
                      && !video_resource && !chat_resource && !tools_resource;
    if (same && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    // A capability revision moves only when that capability's switch changed.
    Grant& grant = row->allow_peer;
    std::vector<std::string> dropped;
    const bool vfs_changed = grant.vfs != vfs || grant.vfs_ask || mounts_changed || vfs_resource;
    const bool audio_changed = grant.audio != audio_flag || audio_resource;
    const bool video_changed = grant.video != video_flag || video_resource;
    const bool chat_changed = grant.chat != chat_flag || chat_resource;
    const bool tools_changed = grant.tools != tools_flag || tools_resource;
    if (vfs_changed) {
        dropped.emplace_back("files");
        ++grant.vfs_revision;
    }
    if (audio_changed) {
        ++grant.audio_revision;
        if (grant.audio == "on" && (audio_flag != "on" || audio_resource))
            dropped.emplace_back("audio");
    }
    if (video_changed) {
        ++grant.video_revision;
        if (grant.video == "on" && (video_flag != "on" || video_resource))
            dropped.emplace_back("video");
    }
    if (chat_changed) {
        ++grant.chat_revision;
        if (grant.chat == "on" && (chat_flag != "on" || chat_resource))
            dropped.emplace_back("chat");
    }
    if (tools_changed) {
        ++grant.tools_revision;
        if (grant.tools == "on" && (tools_flag != "on" || tools_resource))
            dropped.emplace_back("tools");
    }
    grant.vfs = vfs;
    grant.vfs_ask = false;
    grant.audio = audio_flag;
    grant.video = video_flag;
    grant.chat = chat_flag;
    grant.tools = tools_flag;
    ++grant.revision;
    auto kept = [&](const char* id) {
        return resource_capability == id ? resource : std::string_view{};
    };
    if (vfs_changed)
        store_rule(grant, k_cap_vfs, grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs), &grant.networks,
                   kept(k_cap_vfs), mounts ? &stored_mounts : nullptr);
    if (audio_changed)
        store_rule(grant, k_cap_audio_capture, audio_flag == "on" ? "use" : audio_flag.c_str(), nullptr,
                   kept(k_cap_audio_capture));
    if (video_changed)
        store_rule(grant, k_cap_video_capture, video_flag == "on" ? "use" : video_flag.c_str(), nullptr,
                   kept(k_cap_video_capture));
    if (chat_changed)
        store_rule(grant, k_cap_chat_turn, chat_flag == "on" ? "use" : chat_flag.c_str(), nullptr,
                   kept(k_cap_chat_turn));
    if (tools_changed)
        store_rule(grant, k_cap_tools_call, tools_flag == "on" ? "use" : tools_flag.c_str(), nullptr,
                   kept(k_cap_tools_call));
    if (chat_changed || tools_changed || vfs_changed) {
        auto stamp = [&](const char* cap) {
            auto found = grant.capability_extra.find(cap);
            if (found == grant.capability_extra.end() || !found->second.is_object()
                || !found->second.contains("rules") || !found->second["rules"].is_array())
                return;
            for (auto& rule : found->second["rules"]) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                                ? rule["conditions"]
                                                : nlohmann::json::object();
                if (!grant.networks.empty())
                    conditions["networks"] = grant.networks;
                rule["conditions"] = std::move(conditions);
            }
        };
        stamp(k_cap_chat_turn);
        stamp(k_cap_tools_call);
    }
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    for (const auto& capability : dropped)
        pm::node::sessions_cancel(id, capability);
    return true;
}

bool PairStore::set_search(std::string_view id, std::string_view level, Peer& out, std::string& err,
                           int expected) const
{
    std::string flag;
    if (level.empty() || level == "off")
        flag = "off";
    else if (level == "metadata" || level == "content" || level == "ask")
        flag = std::string(level);
    else {
        err = "search level is off, metadata, content, or ask";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_search, err))
        return false;
    if (row->allow_peer.search == flag && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (row->allow_peer.search == flag) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    const auto rank = [](const std::string& level) {
        if (level == "content")
            return 3;
        if (level == "metadata")
            return 2;
        if (level == "ask")
            return 1;
        return 0;
    };
    const bool narrower = rank(flag) < rank(row->allow_peer.search);
    row->allow_peer.search = flag;
    ++row->allow_peer.search_revision;
    ++row->allow_peer.revision;
    store_rule(row->allow_peer, k_cap_search, flag.c_str(), nullptr);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    if (narrower) {
        gate.unlock();
        pm::node::sessions_cancel(id, "search");
    }
    return true;
}

bool PairStore::set_wake(std::string_view id, std::string_view level, Peer& out, std::string& err,
                         int expected) const
{
    std::string flag;
    if (level.empty() || level == "off")
        flag = "off";
    else if (level == "on" || level == "use")
        flag = "on";
    else if (level == "ask")
        flag = "ask";
    else {
        err = "wake level is off, ask, or on";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_host_wake, err))
        return false;
    if (row->allow_peer.wake == flag && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (row->allow_peer.wake == flag) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    const bool leaving_on = row->allow_peer.wake == "on" && flag != "on";
    row->allow_peer.wake = flag;
    ++row->allow_peer.wake_revision;
    ++row->allow_peer.revision;
    store_rule(row->allow_peer, k_cap_host_wake, flag == "on" ? "use" : flag.c_str(), nullptr);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    if (leaving_on) {
        gate.unlock();
        pm::node::sessions_cancel(id, "wake");
    }
    return true;
}

bool PairStore::set_vfs_folders(std::string_view id, const std::vector<std::string>& read_mounts,
                               const std::vector<std::string>& write_mounts, Peer& out, std::string& err,
                               int expected) const
{
    std::vector<std::string> stored_read;
    std::vector<std::string> stored_write;
    if (!normalize_mount_resources(read_mounts, stored_read, err)
        || !normalize_mount_resources(write_mounts, stored_write, err))
        return false;
    stored_read.erase(std::remove_if(stored_read.begin(), stored_read.end(),
                                     [&](const std::string& name) {
                                         return std::find(stored_write.begin(), stored_write.end(), name)
                                                != stored_write.end();
                                     }),
                      stored_read.end());
    if (stored_read.size() + stored_write.size() > 32) {
        err = "at most 32 folders per device";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    std::vector<std::string> nets = row->allow_peer.networks;
    if (nets.empty()) {
        bool differ = false;
        vfs_networks_agree(row->allow_peer, nets, differ);
        if (differ) {
            err = "this capability has more than one rule";
            return false;
        }
    }
    nlohmann::json rules = nlohmann::json::array();
    auto push = [&](const char* level, const std::vector<std::string>& stored) {
        if (stored.empty())
            return;
        nlohmann::json rule = {{"level", level}, {"resources", stored}};
        if (!nets.empty())
            rule["conditions"] = {{"networks", nets}};
        rules.push_back(std::move(rule));
    };
    push("write", stored_write);
    push("read", stored_read);
    if (rules.empty())
        rules.push_back({{"level", "off"}});
    const VfsGrant vfs = stored_write.empty()
                             ? (stored_read.empty() ? VfsGrant::Off : VfsGrant::Read)
                             : VfsGrant::Write;
    const auto existing = row->allow_peer.capability_extra.find(std::string(k_cap_vfs));
    const bool same_rules = existing != row->allow_peer.capability_extra.end() && existing->second.is_object()
                            && existing->second.contains("rules") && existing->second["rules"] == rules;
    if (same_rules && row->allow_peer.vfs == vfs && !row->allow_peer.vfs_ask && row->allow_peer.networks == nets
        && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    Grant& grant = row->allow_peer;
    grant.vfs = vfs;
    grant.vfs_ask = false;
    grant.networks = nets;
    grant.capability_extra[std::string(k_cap_vfs)] = {{"rules", std::move(rules)}};
    ++grant.vfs_revision;
    ++grant.revision;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::close_unrestricted_folders(const std::vector<std::string>& published, std::string& err) const
{
    std::vector<std::string> stored;
    if (!normalize_mount_resources(published, stored, err))
        return false;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    std::vector<std::string> changed;
    for (auto& row : rows) {
        if (row.trust != Trust::Paired)
            continue;
        if (grant_resource_policy(row.allow_peer, k_cap_vfs) != ResourcePolicy::Unrestricted)
            continue;
        if (row.allow_peer.vfs != VfsGrant::Read && row.allow_peer.vfs != VfsGrant::Write)
            continue;
        nlohmann::json rules = nlohmann::json::array();
        nlohmann::json rule = {
            {"level", vfs_grant_name(row.allow_peer.vfs)},
            {"resources", stored},
        };
        if (!row.allow_peer.networks.empty()) {
            rule["conditions"] = {{"networks", row.allow_peer.networks}};
        } else {
            const auto cap = row.allow_peer.capability_extra.find(std::string(k_cap_vfs));
            if (cap != row.allow_peer.capability_extra.end() && cap->second.is_object()
                && cap->second.contains("rules") && cap->second["rules"].is_array()) {
                int live = 0;
                nlohmann::json kept;
                bool have = false;
                for (const auto& old : cap->second["rules"]) {
                    if (!old.is_object() || !old.contains("level") || !old["level"].is_string())
                        continue;
                    const std::string level = old["level"].get<std::string>();
                    if (level != "read" && level != "write")
                        continue;
                    ++live;
                    if (old.contains("conditions") && old["conditions"].is_object()) {
                        kept = old["conditions"];
                        have = true;
                    }
                }
                if (live == 1 && have)
                    rule["conditions"] = std::move(kept);
            }
        }
        rules.push_back(std::move(rule));
        row.allow_peer.capability_extra[std::string(k_cap_vfs)] = {{"rules", std::move(rules)}};
        row.allow_peer.vfs_ask = false;
        ++row.allow_peer.vfs_revision;
        ++row.allow_peer.revision;
        changed.push_back(row.id);
    }
    if (changed.empty())
        return true;
    if (!write_doc(file_, identity, rows, err))
        return false;
    gate.unlock();
    for (const auto& id : changed)
        pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::set_access(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                           std::string_view audio, std::string_view video, std::string_view search, Peer& out,
                           std::string& err, const std::vector<std::string>* mounts) const
{
    std::vector<std::string> clean;
    for (const auto& cidr : networks) {
        if (!cidr_valid(cidr)) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is not a network like 192.168.1.0/24";
            return false;
        }
        if (std::stoi(cidr.substr(cidr.find('/') + 1)) < k_min_grant_prefix) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is wider than one network";
            return false;
        }
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > 16) {
        err = "at most 16 networks per device";
        return false;
    }
    auto normalize = [](std::string_view level, std::string& out_level, std::string& err_out) {
        if (level == "on" || level == "use") {
            out_level = "on";
            return true;
        }
        if (level == "ask") {
            out_level = "ask";
            return true;
        }
        if (level.empty() || level == "off") {
            out_level = "off";
            return true;
        }
        err_out = "capability level is off, ask, or on";
        return false;
    };
    std::string audio_flag;
    std::string video_flag;
    if (!normalize(audio, audio_flag, err) || !normalize(video, video_flag, err))
        return false;
    std::string search_flag;
    if (search.empty() || search == "off")
        search_flag = "off";
    else if (search == "metadata" || search == "content" || search == "ask")
        search_flag = std::string(search);
    else {
        err = "search level is off, metadata, content, or ask";
        return false;
    }
    const auto rank = [](const std::string& level) {
        if (level == "content")
            return 3;
        if (level == "metadata")
            return 2;
        if (level == "ask")
            return 1;
        return 0;
    };
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;

    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    const bool multi_vfs = vfs_rule_count(row->allow_peer) > 1;
    std::vector<std::string> agreed;
    bool networks_differ = false;
    vfs_networks_agree(row->allow_peer, agreed, networks_differ);
    if (multi_vfs && (mounts != nullptr || row->allow_peer.vfs != vfs || row->allow_peer.vfs_ask
                      || (networks_differ && clean != row->allow_peer.networks))) {
        err = "this capability has more than one rule";
        return false;
    }
    if ((!multi_vfs && !rules_editable(row->allow_peer, k_cap_vfs, err))
        || !rules_editable(row->allow_peer, k_cap_audio_capture, err)
        || !rules_editable(row->allow_peer, k_cap_video_capture, err)
        || !rules_editable(row->allow_peer, k_cap_search, err))
        return false;
    Grant& grant = row->allow_peer;
    std::vector<std::string> dropped;
    const bool mounts_changed = mounts && !mount_resources_match(grant, stored_mounts);
    const bool vfs_changed = grant.vfs != vfs || grant.vfs_ask || grant.networks != clean || mounts_changed;
    const bool audio_changed = grant.audio != audio_flag;
    const bool video_changed = grant.video != video_flag;
    const bool search_changed = grant.search != search_flag;
    if (vfs_changed) {
        dropped.emplace_back("files");
        grant.vfs = vfs;
        grant.vfs_ask = false;
        grant.networks = std::move(clean);
        ++grant.vfs_revision;
    }
    if (audio_changed) {
        if (grant.audio == "on" && audio_flag != "on")
            dropped.emplace_back("audio");
        grant.audio = audio_flag;
        ++grant.audio_revision;
    }
    if (video_changed) {
        if (grant.video == "on" && video_flag != "on")
            dropped.emplace_back("video");
        grant.video = video_flag;
        ++grant.video_revision;
    }
    if (search_changed) {
        if (rank(search_flag) < rank(grant.search))
            dropped.emplace_back("search");
        grant.search = std::move(search_flag);
        ++grant.search_revision;
    }
    if (!vfs_changed && !audio_changed && !video_changed && !search_changed && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (!vfs_changed && !audio_changed && !video_changed && !search_changed) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    ++grant.revision;
    if (vfs_changed) {
        if (multi_vfs)
            patch_vfs_networks(grant, grant.networks);
        else
            store_rule(grant, k_cap_vfs, grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs), &grant.networks, {},
                       mounts ? &stored_mounts : nullptr);
    }
    if (audio_changed)
        store_rule(grant, k_cap_audio_capture, grant.audio == "on" ? "use" : grant.audio.c_str(), nullptr);
    if (video_changed)
        store_rule(grant, k_cap_video_capture, grant.video == "on" ? "use" : grant.video.c_str(), nullptr);
    if (search_changed)
        store_rule(grant, k_cap_search, grant.search.c_str(), nullptr);
    if (vfs_changed) {
        auto stamp = [&](const char* cap) {
            auto found = grant.capability_extra.find(cap);
            if (found == grant.capability_extra.end() || !found->second.is_object()
                || !found->second.contains("rules") || !found->second["rules"].is_array())
                return;
            for (auto& rule : found->second["rules"]) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                                ? rule["conditions"]
                                                : nlohmann::json::object();
                if (!grant.networks.empty())
                    conditions["networks"] = grant.networks;
                rule["conditions"] = std::move(conditions);
            }
        };
        stamp(k_cap_chat_turn);
        stamp(k_cap_tools_call);
    }
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    for (const auto& capability : dropped)
        pm::node::sessions_cancel(id, capability);
    return true;
}

bool PairStore::stamp_chat_networks(std::string_view id, Peer& out, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    Grant& grant = row->allow_peer;
    auto stamp = [&](const char* cap) {
        auto found = grant.capability_extra.find(cap);
        if (found == grant.capability_extra.end() || !found->second.is_object()
            || !found->second.contains("rules") || !found->second["rules"].is_array())
            return;
        for (auto& rule : found->second["rules"]) {
            if (!rule.is_object() || rule_inactive(rule))
                continue;
            nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                            ? rule["conditions"]
                                            : nlohmann::json::object();
            if (!grant.networks.empty())
                conditions["networks"] = grant.networks;
            rule["conditions"] = std::move(conditions);
        }
    };
    stamp(k_cap_chat_turn);
    stamp(k_cap_tools_call);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

bool PairStore::set_chat_lifetime(std::string_view id, std::int64_t until, int idle_sec, Peer& out,
                                  std::string& err, int expected) const
{
    if (until < 0 || idle_sec < 0) {
        err = "chat lifetime is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    Grant& grant = row->allow_peer;
    auto found = grant.capability_extra.find(k_cap_chat_turn);
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].empty() || !found->second["rules"][0].is_object()) {
        store_rule(grant, k_cap_chat_turn, grant.chat == "on" ? "use" : grant.chat.c_str(),
                   grant.networks.empty() ? nullptr : &grant.networks);
        found = grant.capability_extra.find(k_cap_chat_turn);
    }
    auto& rule = found->second["rules"][0];
    nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                    ? rule["conditions"]
                                    : nlohmann::json::object();
    if (until > 0)
        conditions["until"] = until;
    else
        conditions.erase("until");
    if (idle_sec > 0)
        conditions["idle_sec"] = idle_sec;
    else
        conditions.erase("idle_sec");
    if (!grant.networks.empty())
        conditions["networks"] = grant.networks;
    rule["conditions"] = std::move(conditions);
    ++grant.revision;
    ++grant.chat_revision;
    if (peer_is_guest(*row))
        row->token_until = until;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

} // namespace pm::lan
