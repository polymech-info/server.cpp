// Android host for chat share. Grants, presets, pause, and the guest browser
// ticket live here. The folder listener supplies the socket and the pair file.

#include "pm/node/phone_chat.hpp"
#include "pm/node/phone_host.hpp"

#include <httplib.h>
#include "pm/node/phone_vfs.hpp"
#include "pm/node/phone_agent.hpp"
#include "pm/node/phone_guest.hpp"
#include "pm/node/phone_share_presets.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/json_file_storage.hpp"
#include "pm/node/memory_storage.hpp"
#include "pm/node/owner_methods.hpp"
#include "pm/node/preset_sharing.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/runtime.hpp"
#include "pm/node/node.hpp"

#include "lan/pair_store.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <string>
#include <vector>

namespace pm::node {

bool phone_lan_set_share_preset(const std::string& profile_dir, const std::string& id,
                                const std::string& preset_id, std::string& json, std::string& err);

namespace {

std::vector<LocalNetwork> guest_networks()
{
    std::vector<LocalNetwork> out = phone_host_ticket_networks();
    for (const auto& net : phone_host_local_networks()) {
        if (net.kind != "local" || net.address.empty())
            continue;
        bool seen = false;
        for (const auto& row : out)
            seen = seen || row.address == net.address;
        if (!seen)
            out.push_back(net);
    }
    return out;
}

bool guest_share_host(std::string& host, std::string& err)
{
    host.clear();
    const auto nets = phone_host_ticket_networks();
    for (const auto& net : nets) {
        if (net.kind == "wifi") {
            host = net.address;
            return true;
        }
    }
    if (!nets.empty()) {
        host = nets.front().address;
        return true;
    }
    for (const auto& net : phone_host_local_networks()) {
        if (net.kind == "local" && !net.address.empty()) {
            host = net.address;
            return true;
        }
    }
    err = "this phone is not on a network";
    return false;
}

std::string guest_pair_url(const std::string& host, int port, const std::string& pin,
                           const std::string& secret)
{
    return "https://" + host + ":" + std::to_string(port) + "/pair?fp=" + pin + "#secret=" + secret;
}

bool seen_recently(const std::string& stamp, int window_sec)
{
    if (stamp.size() < 19)
        return false;
    std::tm tm{};
    tm.tm_year = std::atoi(stamp.c_str()) - 1900;
    tm.tm_mon = std::atoi(stamp.c_str() + 5) - 1;
    tm.tm_mday = std::atoi(stamp.c_str() + 8);
    tm.tm_hour = std::atoi(stamp.c_str() + 11);
    tm.tm_min = std::atoi(stamp.c_str() + 14);
    tm.tm_sec = std::atoi(stamp.c_str() + 17);
    const std::time_t then = timegm(&tm);
    const std::time_t now = std::time(nullptr);
    return then > 0 && now >= then && now - then <= window_sec;
}

bool peer_on_address(const pm::lan::Peer& peer, const std::string& address)
{
    // Guest Chat can name networks on chat.turn while folder networks stay empty.
    return pm::lan::network_granted(peer.allow_peer, address);
}

nlohmann::json guest_client_row(const pm::lan::Peer& peer, const std::string& profile_dir)
{
    const std::string chat = peer.allow_peer.chat.empty() ? "off" : peer.allow_peer.chat;
    const bool chat_on = chat == "on" || chat == "use";
    const bool tools_on = peer.allow_peer.tools == "on" || peer.allow_peer.tools == "use";
    const auto preset = share_preset_for_peer(profile_dir, peer.id, pm::lan::peer_is_guest(peer),
                                              chat_on, tools_on);
    return {
        {"id", peer.id},
        {"name", peer.name.empty() ? peer.id : peer.name},
        {"chat", chat},
        {"share_preset", chat_on ? preset.id : "off"},
        {"connected", seen_recently(peer.last_seen, 120)},
    };
}

void load_paired_peers(const std::string& profile_dir, std::vector<pm::lan::Peer>& peers)
{
    peers.clear();
    std::string err;
    if (!pm::lan::PairStore(phone_host_pair_file(profile_dir)).load(peers, err))
        peers.clear();
    std::erase_if(peers, [](const pm::lan::Peer& peer) {
        return peer.trust != pm::lan::Trust::Paired || peer.id.empty();
    });
}

nlohmann::json guest_clients_for(const std::vector<pm::lan::Peer>& peers, const std::string& address,
                                 const std::string& profile_dir)
{
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& peer : peers) {
        if (!pm::lan::peer_is_guest(peer))
            continue;
        if (peer_on_address(peer, address))
            rows.push_back(guest_client_row(peer, profile_dir));
    }
    return rows;
}

nlohmann::json guest_clients_waiting(const std::vector<pm::lan::Peer>& peers,
                                     const std::vector<LocalNetwork>& nets, const std::string& profile_dir)
{
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& peer : peers) {
        if (!pm::lan::peer_is_guest(peer))
            continue;
        bool placed = false;
        for (const auto& net : nets) {
            if (!net.address.empty() && peer_on_address(peer, net.address)) {
                placed = true;
                break;
            }
        }
        if (!placed)
            rows.push_back(guest_client_row(peer, profile_dir));
    }
    return rows;
}

nlohmann::json guest_url_rows(const std::vector<LocalNetwork>& nets, int port, const std::string& pin,
                              const std::string& secret, const std::vector<pm::lan::Peer>& peers,
                              const std::string& profile_dir)
{
    nlohmann::json rows = nlohmann::json::array();
    if (secret.empty() || pin.size() != 64 || port <= 0)
        return rows;
    for (const auto& net : nets) {
        if (net.address.empty())
            continue;
        rows.push_back({
            {"address", net.address},
            {"kind", net.kind},
            {"url", guest_pair_url(net.address, port, pin, secret)},
            {"clients", guest_clients_for(peers, net.address, profile_dir)},
        });
    }
    return rows;
}

} // namespace

void phone_chat_bind_listener(PeerListenerHost& host, const std::string& profile_dir)
{
    phone_agent_bind(profile_dir);
    phone_guest_bind(profile_dir);
    host.features = [] { return android_listener_features(); };
    host.agent_stats = [] {
        const auto stats = phone_agent_stats();
        ListenerTurnStats out;
        out.concurrency = stats.concurrency;
        out.inflight = stats.inflight;
        out.waiting = stats.waiting;
        out.max_waiting = stats.max_waiting;
        return out;
    };
    host.guest_allows = [](const httplib::Request& req) { return phone_guest_chat_route(req); };
    host.guest_paired = [profile_dir](const std::string& peer_id) {
        pm::lan::Peer peer;
        std::string err;
        pm::lan::PairStore store(phone_host_pair_file(profile_dir));
        if (!store.find(peer_id, peer, err) || !pm::lan::peer_is_guest(peer))
            return;
        if (peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use")
            return;
        std::string json;
        if (!phone_lan_set_share_preset(profile_dir, peer_id,
                                        chat::default_guest_policy().default_preset_id, json, err))
            phone_host_note(true, "[phone-chat] guest default " + err);
    };
    host.mount = [](httplib::Server& server,
                    const std::function<bool(const httplib::Request&, httplib::Response&, pm::lan::Peer&)>& admit) {
        register_phone_agent_routes(server, admit, phone_host_note);
        register_phone_guest_routes(server);
    };
}

bool phone_lan_set_chat(const std::string& profile_dir, const std::string& id, const std::string& chat,
                        const std::string& tools, std::int64_t until, int idle_sec, std::string& json,
                        std::string& err)
{
    if (!phone_host_profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::Peer peer;
    {
        std::lock_guard<std::mutex> hold(phone_host_folder_mu());
        pm::lan::PairStore store(phone_host_pair_file(profile_dir));
        if (!store.find(id, peer, err))
            return false;
        const bool was_on = peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use";
        // A preset edit may reapply an existing grant. Only an off-to-on transition
        // starts a new session or supplies a guest's initial networks.
        const bool enabling = !was_on && (chat == "on" || chat == "use");
        const bool guest = pm::lan::peer_is_guest(peer);
        const auto& guest_policy = chat::default_guest_policy();

        CapabilityEdit chat_edit{
            .capability = "chat.turn",
            .level = chat.empty() ? "off" : chat,
        };
        if (until >= 0) {
            chat_edit.lifetime = Lifetime{
                .until = until,
                .idle_sec = idle_sec,
            };
        } else if (enabling && guest) {
            const auto now = static_cast<std::int64_t>(std::time(nullptr));
            chat_edit.lifetime = Lifetime{
                .until = now + guest_policy.default_lifetime_sec,
                .idle_sec = idle_sec > 0 ? idle_sec : 0,
            };
        }

        GrantEdit edit;
        edit.expected_revision = peer.allow_peer.revision;
        edit.capabilities.push_back(std::move(chat_edit));
        edit.capabilities.push_back(CapabilityEdit{
            .capability = "tools.call",
            .level = tools.empty() ? "off" : tools,
        });

        // A new guest pair turns Chat on with Basic. Turning Chat on with no
        // network yet also grants the addresses this phone is sharing, so the
        // browser is not left on ENETWORK after Chat is on.
        if (enabling && guest && peer.allow_peer.networks.empty()) {
            std::vector<std::string> cidrs;
            for (const auto& net : phone_host_local_networks()) {
                if (net.kind == "mobile" || net.cidr.empty())
                    continue;
                if (std::find(cidrs.begin(), cidrs.end(), net.cidr) == cidrs.end())
                    cidrs.push_back(net.cidr);
            }
            if (cidrs.empty()) {
                err = "this phone is not on a network";
                return false;
            }
            edit.peer_networks = std::move(cidrs);
        }

        NodeStorage storage;
        const auto paths = ProfilePaths::for_profile(profile_dir);
        storage.peers = std::make_unique<JsonFilePeerRepository>(paths);
        storage.folders = std::make_unique<MemoryFolderRepository>();
        storage.identity = std::make_unique<MemoryIdentityRepository>();
        storage.dial_cache = std::make_unique<JsonFileDialCache>(paths);
        storage.share_meta = std::make_unique<MemoryShareMetaStore>();
        HostPorts ports;
        ports.now_unix = []() -> std::int64_t { return static_cast<std::int64_t>(std::time(nullptr)); };
        auto node = Node::open(std::move(storage), std::move(ports));
        if (!node) {
            err = node.error().message;
            return false;
        }
        const auto saved = invoke(
            *node,
            k_method_peer_access_save,
            Owner{"jni"},
            PeerAccessSaveInput{.peer_id = id, .edit = std::move(edit)});
        if (!saved) {
            err = saved.error().message.empty() ? "could not update chat grant" : saved.error().message;
            return false;
        }
        if (auto* live = active_node(); live && !saved->changes.empty())
            live->leases().apply(GrantChanged{id, saved->changes});
        if (!store.find(id, peer, err))
            return false;
        // Resume only when the owner turns Chat on. Re-applying a live grant
        // leaves a paused share paused.
        if ((chat == "on" || chat == "use") && !was_on && phone_agent_paused(profile_dir)) {
            if (!phone_agent_set_paused(profile_dir, false, err))
                return false;
        }
        if (chat == "off" || chat.empty()) {
            if (!share_preset_assign(profile_dir, id, "", err))
                return false;
        } else if (pm::lan::peer_is_guest(peer) && share_preset_assigned(profile_dir, id).empty()) {
            const std::string chosen_preset = guest_policy.default_preset_for(tools == "on" || tools == "use");
            if (!share_preset_assign(profile_dir, id, chosen_preset, err))
                return false;
        }
        phone_host_note(false, "[phone-chat] grant peer=" + peer.id + " chat=" + peer.allow_peer.chat
                                   + " tools=" + peer.allow_peer.tools);
    }
    json = phone_host_peer_json(peer, profile_dir).dump();
    return true;
}

std::string phone_lan_share_presets(const std::string& profile_dir)
{
    if (!phone_host_profile_ok(profile_dir))
        return nlohmann::json{{"ok", false}, {"error", "no profile"}}.dump();
    return share_presets_json(profile_dir);
}

bool phone_lan_save_share_presets(const std::string& profile_dir, const std::string& json, std::string& err)
{
    if (!phone_host_profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    nlohmann::json doc = nlohmann::json::parse(json.empty() ? "{}" : json, nullptr, false);
    std::vector<SharePreset> presets;
    if (doc.is_object() && doc.contains("presets") && doc["presets"].is_array()) {
        for (const auto& row : doc["presets"]) {
            if (!row.is_object())
                continue;
            SharePreset preset;
            preset.id = row.value("id", "");
            preset.name = row.value("name", preset.id);
            preset.chat = row.value("chat", true);
            preset.path_tools = row.value("path_tools", false);
            preset.mcp = row.value("mcp", false);
            if (row.contains("allowed_path_tools") && row["allowed_path_tools"].is_array()) {
                for (const auto& item : row["allowed_path_tools"]) {
                    if (item.is_string())
                        preset.allowed_path_tools.push_back(item.get<std::string>());
                }
            }
            if (row.contains("disabled_path_tools") && row["disabled_path_tools"].is_array()) {
                for (const auto& item : row["disabled_path_tools"]) {
                    if (item.is_string())
                        preset.disabled_path_tools.push_back(item.get<std::string>());
                }
            }
            if (row.contains("mcp_servers") && row["mcp_servers"].is_array()) {
                for (const auto& item : row["mcp_servers"]) {
                    if (item.is_string())
                        preset.mcp_servers.push_back(item.get<std::string>());
                }
            }
            if (row.contains("disabled_mcp_servers") && row["disabled_mcp_servers"].is_array()) {
                for (const auto& item : row["disabled_mcp_servers"]) {
                    if (item.is_string())
                        preset.disabled_mcp_servers.push_back(item.get<std::string>());
                }
            }
            if (preset.id.empty())
                continue;
            bool seen = false;
            for (const auto& existing : presets) {
                if (existing.id == preset.id) {
                    seen = true;
                    break;
                }
            }
            if (!seen)
                presets.push_back(std::move(preset));
        }
    }
    if (!share_presets_save(profile_dir, presets, err))
        return false;
    // Assigned peers keep the preset id. Re-apply so Chat and tools.call
    // follow the flags the owner just saved.
    std::vector<pm::lan::Peer> peers;
    std::string load_err;
    if (!pm::lan::PairStore(phone_host_pair_file(profile_dir)).load(peers, load_err)) {
        err = load_err.empty() ? "could not read paired devices" : load_err;
        return false;
    }
    for (const auto& peer : peers) {
        if (peer.trust != pm::lan::Trust::Paired || peer.id.empty())
            continue;
        const auto assigned = share_preset_assigned(profile_dir, peer.id);
        if (assigned.empty())
            continue;
        std::string applied;
        if (!phone_lan_set_share_preset(profile_dir, peer.id, assigned, applied, err))
            return false;
    }
    return true;
}

bool phone_lan_set_share_preset(const std::string& profile_dir, const std::string& id,
                                const std::string& preset_id, std::string& json, std::string& err)
{
    if (!phone_host_profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    pm::lan::Peer peer;
    {
        std::lock_guard<std::mutex> hold(phone_host_folder_mu());
        pm::lan::PairStore store(phone_host_pair_file(profile_dir));
        if (!store.find(id, peer, err))
            return false;
        const bool was_on = peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use";
        std::vector<std::string> cidrs;
        for (const auto& net : phone_host_local_networks()) {
            if (net.kind == "mobile" || net.cidr.empty())
                continue;
            if (std::find(cidrs.begin(), cidrs.end(), net.cidr) == cidrs.end())
                cidrs.push_back(net.cidr);
        }
        const auto paths = ProfilePaths::for_profile(profile_dir);
        PeerAccessStore access_store(paths);
        chat::PresetStore preset_store(paths);
        chat::ChatSharing sharing(access_store, preset_store);
        const auto changed = sharing.change_preset({
            .peer_id = id,
            .expected_revision = peer.allow_peer.revision,
            .preset_id = preset_id,
            .guest_networks = std::move(cidrs),
            .now_unix = static_cast<std::int64_t>(std::time(nullptr)),
        });
        if (!changed.ok) {
            err = changed.error.empty() ? "could not update share preset" : changed.error;
            return false;
        }
        if (!store.find(id, peer, err))
            return false;
        const bool now_on = peer.allow_peer.chat == "on" || peer.allow_peer.chat == "use";
        if (now_on && !was_on && phone_agent_paused(profile_dir)) {
            if (!phone_agent_set_paused(profile_dir, false, err))
                return false;
        }
        phone_host_note(false, "[phone-chat] preset peer=" + peer.id + " preset=" + changed.assigned_preset
                                   + " chat=" + peer.allow_peer.chat + " tools=" + peer.allow_peer.tools);
    }
    json = phone_host_peer_json(peer, profile_dir).dump();
    return true;
}

std::string phone_chat_share_json(const std::string& profile_dir)
{
    if (!phone_host_profile_ok(profile_dir))
        return "{\"ok\":false,\"paused\":false,\"live\":false,\"peers\":0}";
    return phone_agent_share_json(profile_dir);
}

bool phone_chat_share_set_paused(const std::string& profile_dir, bool paused, std::string& err)
{
    if (!phone_host_profile_ok(profile_dir)) {
        err = "no profile";
        return false;
    }
    phone_agent_bind(profile_dir);
    return phone_agent_set_paused(profile_dir, paused, err);
}

std::string phone_lan_open_guest_share(const std::string& profile_dir, const std::string& name)
{
    (void)name;
    const PhoneVfsInfo info = phone_vfs_listen(profile_dir);
    if (!info.listening) {
        return nlohmann::json{
            {"ok", false},
            {"error", info.error.empty() ? "this phone is not listening" : info.error},
        }.dump();
    }
    std::string host;
    std::string host_err;
    if (!guest_share_host(host, host_err)) {
        return nlohmann::json{{"ok", false}, {"error", host_err}}.dump();
    }
    const PhoneHostGuestWindow window = phone_host_open_guest_window(profile_dir);
    if (!window.ok) {
        return nlohmann::json{{"ok", false},
                              {"error", window.error.empty() ? "could not open a guest ticket" : window.error}}
            .dump();
    }
    int port = window.port;
    std::string pin = window.pin;
    if (!phone_host_guest_window_live(profile_dir, window.ticket, port, pin)) {
        phone_host_close_guest_window(window.ticket);
        return nlohmann::json{{"ok", false}, {"error", "this phone is not listening"}}.dump();
    }
    const std::vector<LocalNetwork> nets = guest_networks();
    std::vector<pm::lan::Peer> peers;
    load_paired_peers(profile_dir, peers);
    const nlohmann::json guests = guest_url_rows(nets, port, pin, window.secret, peers, profile_dir);
    if (guests.empty()) {
        phone_host_close_guest_window(window.ticket);
        return nlohmann::json{{"ok", false}, {"error", "could not list chat addresses"}}.dump();
    }
    return nlohmann::json{
        {"ok", true},
        {"ticket", window.ticket},
        {"port", port},
        {"guests", guests},
        {"waiting", guest_clients_waiting(peers, nets, profile_dir)},
    }.dump();
}

std::string phone_lan_guest_clients(const std::string& profile_dir)
{
    if (!phone_host_profile_ok(profile_dir))
        return nlohmann::json{{"ok", false}, {"error", "no profile"}}.dump();
    phone_host_bind_profile_if_empty(profile_dir);
    const bool window = phone_host_touch_guest_window(profile_dir);
    const std::vector<LocalNetwork> nets = guest_networks();
    std::vector<pm::lan::Peer> peers;
    load_paired_peers(profile_dir, peers);
    nlohmann::json guests = nlohmann::json::array();
    for (const auto& net : nets) {
        if (net.address.empty())
            continue;
        guests.push_back({
            {"address", net.address},
            {"clients", guest_clients_for(peers, net.address, profile_dir)},
        });
    }
    return nlohmann::json{
        {"ok", true},
        {"window", window},
        {"guests", guests},
        {"waiting", guest_clients_waiting(peers, nets, profile_dir)},
    }.dump();
}

} // namespace pm::node
