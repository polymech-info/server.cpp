// Android host for the paired-peer listener. The listener, the pair file,
// and the grant check are shared. This file owns the one socket of the app
// process, the pairing and guest windows open on it, and the state the
// settings page reads.

#include "pm/node/phone_vfs.hpp"

#include "android/pm_android_secure_store.hpp"
#include "core/settings_portable.hpp"
#include "lan/tanit_lan_qr.hpp"
#include "node/settings_folder_repository.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/node.hpp"
#include "pm/node/phone_host.hpp"
#include "pm/node/phone_share_presets.hpp"
#include "pm/node/runtime.hpp"

#include "phone_internal.hpp"

#include <algorithm>
#include <ctime>
#include <memory>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

constexpr const char* k_not_listening = "this phone is not listening";
constexpr const char* k_token_invalid = "the peer token is not valid";

/// The one listener of this process and what is open on it. Every member is
/// guarded by `mu`. A ticket is a window the Share or Pair screen holds open.
struct PhoneListener {
    std::mutex mu;
    PeerListener socket;
    std::string profile;
    std::string authority;
    /// Moves when the socket or a window changes. A caller that released the
    /// lock compares it to learn whether what it read is still true.
    std::uint64_t generation = 0;
    std::uint64_t ticket_seq = 0;
    std::uint64_t pair_ticket = 0;
    std::uint64_t guest_ticket = 0;
    std::unique_ptr<Node> node;

    [[nodiscard]] bool serves(const std::string& profile_dir) const
    {
        return socket.listening() && profile == profile_dir;
    }

    [[nodiscard]] PhoneVfsInfo info() const
    {
        PhoneVfsInfo out;
        out.listening = socket.listening();
        out.port = socket.port();
        out.authority = authority;
        out.pin = socket.pin();
        return out;
    }

    void stop()
    {
        socket.stop();
        if (node && active_node() == node.get())
            bind_active_node(nullptr);
        node.reset();
        profile.clear();
        authority.clear();
        pair_ticket = 0;
        guest_ticket = 0;
        ++generation;
    }

    /// A new ticket number. Opening a window invalidates what readers saw.
    [[nodiscard]] std::uint64_t next_ticket()
    {
        ++generation;
        return ++ticket_seq;
    }

    /// Closes the pairing window only when @p ticket is the one still open.
    void close_pair_window(std::uint64_t ticket)
    {
        if (ticket == 0 || ticket != pair_ticket)
            return;
        pair_ticket = 0;
        socket.close_pair_window();
    }

    /// Closes the guest window only when @p ticket is the one still open.
    void close_guest_window(std::uint64_t ticket)
    {
        if (ticket == 0 || ticket != guest_ticket)
            return;
        guest_ticket = 0;
        socket.close_guest_window();
    }
};

PhoneListener& phone_listener()
{
    static PhoneListener listener;
    return listener;
}

/// A `tn1_` dial token wrapped for the pair file. The plaintext is not stored.
Result<std::string> seal_dial_token(const std::string& token)
{
    if (token.rfind("tn1_", 0) != 0)
        return fail(k_token_invalid);
    std::string stored;
    std::string err;
    if (!pm::android::secure_encrypt(token, stored, err))
        return fail(std::move(err));
    return stored;
}

/// What the shared listener needs from this phone for one profile.
PeerListenerHost listener_host(const std::string& profile_dir, const std::string& authority)
{
    PeerListenerHost host;
    host.role = "phone";
    host.authority = authority;
    host.pair_file = pair_file(profile_dir);
    host.roots = [profile_dir] { return live_roots(profile_dir, cached_roots(profile_dir)); };
    host.log = note;
    host.seal_token = [](const std::string& token, std::string& stored, std::string& err) {
        if (token.size() > 256)
            return settle(fail(k_token_invalid), err);
        return settle(seal_dial_token(token), stored, err);
    };
    host.networks = [] { return local_networks(); };
    phone_chat_bind_listener(host, profile_dir);
    host.enter = [profile_dir] { media::portable_settings::set_profile_dir_override(profile_dir); };
    return host;
}

/// Brings the listener up for @p profile_dir, or reports why it is down.
/// A listener already serving that profile is left as it is.
PhoneVfsInfo start_listener(const std::string& profile_dir)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (!android_listener_features().vfs) {
        listener.stop();
        PhoneVfsInfo off;
        off.error = "vfs is off on this phone";
        return off;
    }
    if (!profile_ok(profile_dir))
        return {};
    if (listener.serves(profile_dir))
        return listener.info();
    listener.stop();

    PhoneVfsInfo down;
    const auto authority = load_or_create_authority(profile_dir);
    if (!authority) {
        const std::string& why = authority.error().message;
        down.error = why.empty() ? "could not name this phone" : why;
        return down;
    }
    if (const auto refreshed = refresh_published_folders(profile_dir); !refreshed) {
        down.authority = *authority;
        down.error = refreshed.error().message.empty() ? "could not refresh published folders"
                                                       : refreshed.error().message;
        return down;
    }
    auto opened = open_profile_node(profile_dir);
    if (!opened) {
        down.authority = *authority;
        down.error = opened.error().message.empty() ? "could not open this phone's node"
                                                    : opened.error().message;
        return down;
    }
    listener.node = std::make_unique<Node>(std::move(*opened));
    bind_active_node(listener.node.get());
    std::string err;
    if (!listener.socket.start(listener_host(profile_dir, *authority), err)) {
        listener.stop();
        down.authority = *authority;
        down.error = err.empty() ? "could not start the shared-folder listener" : err;
        return down;
    }
    listener.profile = profile_dir;
    listener.authority = *authority;
    return listener.info();
}

// ---- settings state

/// Unix seconds after which the row's chat grant is off. 0 is no limit.
std::int64_t row_chat_until(const nlohmann::json& row)
{
    const auto allow = row.find("allow_peer");
    if (allow == row.end() || !allow->is_object())
        return 0;
    const auto chat = allow->find("chat.turn");
    if (chat == allow->end() || !chat->is_object())
        return 0;
    const auto rules = chat->find("rules");
    if (rules == chat->end() || !rules->is_array() || rules->empty() || !(*rules)[0].is_object())
        return 0;
    const auto conditions = (*rules)[0].find("conditions");
    if (conditions == (*rules)[0].end() || !conditions->is_object())
        return 0;
    return json_until(*conditions);
}

bool level_on(const std::string& level)
{
    return level == "on" || level == "use";
}

/// Adds what only the phone knows to one shared state row: whether the peer
/// is a guest, when chat ends, and which share preset the grant matches.
void add_phone_fields(nlohmann::json& row, const std::vector<pm::lan::Peer>& peers,
                      const std::string& profile_dir)
{
    const std::string id = row.value("id", "");
    const auto peer = std::ranges::find_if(peers, [&](const pm::lan::Peer& p) { return p.id == id; });
    const bool guest = peer != peers.end() ? pm::lan::peer_is_guest(*peer)
                                           : chat::default_guest_policy().is_guest_id(id);
    const std::int64_t until = row_chat_until(row);
    const bool expired = until > 0 && static_cast<std::int64_t>(std::time(nullptr)) >= until;
    const bool chat_on = level_on(row.value("chat", "off")) && !expired;
    const bool tools_on = level_on(row.value("tools", "off"));
    if (expired && level_on(row.value("chat", "off")))
        row["chat"] = "off";
    row["guest"] = guest;
    row["chat_until"] = until;
    row["share_preset"] = chat_on ? share_preset_for_peer(profile_dir, id, guest, chat_on, tools_on).id
                                  : std::string("off");
}

void append_error(nlohmann::json& body, const std::string& message)
{
    const std::string prior = json_string(body, "error");
    body["error"] = prior.empty() ? message : prior + "; " + message;
}

// ---- pairing window

/// Addresses a pairing code may name. Mobile data is not one of them: the
/// listener does not accept the ticket there. Loopback is not one either.
std::vector<LocalNetwork> ticket_networks()
{
    std::vector<LocalNetwork> out;
    for (const auto& net : local_networks()) {
        if (net.kind == "mobile" || net.kind == "local" || net.address.empty())
            continue;
        out.push_back(net);
    }
    return out;
}

/// The address the code names: the requested one when it is up, else Wi-Fi,
/// else the first other address.
Result<std::string> ticket_host(const std::vector<LocalNetwork>& nets, const std::string& requested)
{
    if (!requested.empty()) {
        const bool up = std::ranges::any_of(
            nets, [&](const LocalNetwork& net) { return net.address == requested; });
        if (!up)
            return fail("that network is not up");
        return requested;
    }
    if (nets.empty())
        return fail("this phone is not on a network");
    const auto wifi = std::ranges::find_if(nets, [](const LocalNetwork& net) { return net.kind == "wifi"; });
    return wifi != nets.end() ? wifi->address : nets.front().address;
}

/// An open pairing window. The link is for the person at the phone; not logged.
struct PairWindow {
    std::uint64_t ticket = 0;
    std::string link;
};

Result<PairWindow> open_pair_window(const std::string& profile_dir, const std::string& name,
                                    const std::string& host)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (!listener.serves(profile_dir))
        return fail(k_not_listening);
    PairWindow window;
    window.ticket = listener.next_ticket();
    listener.pair_ticket = 0;
    std::string err;
    if (!listener.socket.open_pair_window(name, host, window.link, err))
        return fail(err.empty() ? "could not open a pairing window" : err);
    listener.pair_ticket = window.ticket;
    return window;
}

void close_pair_window(std::uint64_t ticket)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    listener.close_pair_window(ticket);
}

/// Port and pin of the listener, when @p ticket is still its open pairing
/// window. A window that outlived its listener is closed.
Result<PhoneVfsInfo> pair_window_endpoint(const std::string& profile_dir, std::uint64_t ticket)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (ticket == 0 || listener.pair_ticket != ticket || !listener.serves(profile_dir)) {
        listener.close_pair_window(ticket);
        return fail(k_not_listening);
    }
    return listener.info();
}

/// A QR symbol as one character per module, `1` for dark.
struct QrCode {
    int size = 0;
    std::string bits;
};

Result<QrCode> draw_qr(const std::string& link)
{
    std::vector<std::uint8_t> modules;
    QrCode code;
    std::string err;
    if (!media_cli::lan::encode_qr(link, modules, code.size, err))
        return fail(err.empty() ? "the pairing code does not fit" : err);
    code.bits.reserve(modules.size());
    for (const std::uint8_t module : modules)
        code.bits.push_back(module ? '1' : '0');
    return code;
}

std::string ticket_refused(const std::string& why)
{
    return nlohmann::json{{"ok", false}, {"error", why}}.dump();
}

} // namespace

void phone_vfs_stop()
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    listener.stop();
}

PhoneVfsInfo phone_vfs_sync(const std::string& profile_dir)
{
    return start_listener(profile_dir);
}

PhoneVfsInfo phone_vfs_listen(const std::string& profile_dir)
{
    return start_listener(profile_dir);
}

PhoneVfsInfo phone_vfs_status(std::string& uris_json)
{
    uris_json = "[]";
    PhoneListener& listener = phone_listener();
    PhoneVfsInfo info;
    std::string profile;
    std::uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        info = listener.info();
        profile = listener.profile;
        generation = listener.generation;
    }
    if (!info.listening)
        return info;
    // Status reads the held catalog and writes nothing. Repair is
    // refresh_published_folders at listener start.
    nlohmann::json uris = nlohmann::json::array();
    for (const auto& root : live_roots(profile, cached_roots(profile)))
        uris.push_back("vfs://" + info.authority + "/" + root.name);

    std::lock_guard<std::mutex> lock(listener.mu);
    if (listener.generation != generation || !listener.socket.listening())
        return listener.info();
    uris_json = uris.dump();
    return info;
}

std::string phone_lan_state(const std::string& profile_dir)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return "{\"peers\":[],\"networks\":[]}";
    phone_host_bind_profile_if_empty(profile_dir);

    const auto authority = read_existing_authority(profile_dir);
    const pm::lan::PairStore store = profile->pairs();
    nlohmann::json body = nlohmann::json::parse(
        peer_state_json(store, authority ? *authority : std::string{}, local_networks()), nullptr, false);
    if (!body.is_object())
        body = nlohmann::json{{"peers", nlohmann::json::array()}, {"networks", nlohmann::json::array()}};

    if (body.contains("peers") && body["peers"].is_array()) {
        std::vector<pm::lan::Peer> peers;
        std::string load_err;
        if (!store.load(peers, load_err))
            peers.clear();
        for (auto& row : body["peers"]) {
            if (row.is_object())
                add_phone_fields(row, peers, profile_dir);
        }
    }
    if (!authority && !authority.error().message.empty())
        append_error(body, authority.error().message);
    return body.dump();
}

std::string phone_lan_open_ticket(const std::string& profile_dir, const std::string& name,
                                  const std::string& requested_host)
{
    const PhoneVfsInfo listening = phone_vfs_listen(profile_dir);
    if (!listening.listening)
        return ticket_refused(listening.error.empty() ? k_not_listening : listening.error);
    const std::vector<LocalNetwork> nets = ticket_networks();
    const auto host = ticket_host(nets, requested_host);
    if (!host)
        return ticket_refused(host.error().message);

    const auto window = open_pair_window(profile_dir, name, *host);
    if (!window)
        return ticket_refused(window.error().message);
    const auto qr = draw_qr(window->link);
    if (!qr) {
        close_pair_window(window->ticket);
        return ticket_refused(qr.error().message);
    }
    // Drawing the code ran unlocked. The listener may have stopped since.
    const auto endpoint = pair_window_endpoint(profile_dir, window->ticket);
    if (!endpoint)
        return ticket_refused(endpoint.error().message);

    nlohmann::json choices = nlohmann::json::array();
    for (const auto& net : nets)
        choices.push_back({{"address", net.address}, {"kind", net.kind}});
    return nlohmann::json{
        {"ok", true},
        {"ticket", window->ticket},
        {"port", endpoint->port},
        {"fingerprint", endpoint->pin},
        {"role", "phone"},
        {"host", *host},
        {"networks", choices},
        {"link", window->link},
        {"qr_size", qr->size},
        {"qr", qr->bits},
    }.dump();
}

void phone_lan_close_ticket(std::uint64_t ticket)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    listener.close_pair_window(ticket);
    listener.close_guest_window(ticket);
}

bool phone_lan_remember_peer(const std::string& profile_dir, const std::string& id,
                             const std::string& name, const std::string& tls_fp,
                             const std::string& url, const std::string& token, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    const auto sealed = seal_dial_token(token);
    if (!sealed)
        return settle(sealed.error(), err);
    pm::lan::Peer stored;
    return profile->pairs().set_dial(id, name, std::vector<std::string>{url}, tls_fp, *sealed, stored, err);
}

std::string phone_lan_pair_offer(const std::string& profile_dir)
{
    nlohmann::json offer{{"device_id", ""}, {"listen", ""}, {"tls_fp", ""}, {"return_token", ""}};
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return offer.dump();
    if (const auto authority = load_or_create_authority(profile_dir))
        offer["device_id"] = *authority;

    PhoneVfsInfo endpoint;
    {
        PhoneListener& listener = phone_listener();
        std::lock_guard<std::mutex> lock(listener.mu);
        if (listener.serves(profile_dir))
            endpoint = listener.info();
    }
    if (endpoint.port <= 0 || endpoint.pin.size() != 64)
        return offer.dump();
    const auto host = ticket_host(ticket_networks(), "");
    if (!host || host->empty() || *host == "127.0.0.1")
        return offer.dump();
    const std::string listen = "https://" + *host + ":" + std::to_string(endpoint.port);
    if (!pm::lan::pair_listen_url(listen))
        return offer.dump();
    std::string token;
    std::string err;
    if (!profile->pairs().make_token(token, err))
        return offer.dump();
    offer["listen"] = listen;
    offer["tls_fp"] = endpoint.pin;
    offer["return_token"] = token;
    return offer.dump();
}

bool phone_lan_remember_mutual(const std::string& profile_dir, const std::string& id,
                               const std::string& name, const std::string& tls_fp,
                               const std::string& url, const std::string& token,
                               const std::string& inbound, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    if (!pm::lan::pair_return_token(inbound))
        return settle(fail(k_token_invalid), err);
    const auto sealed = seal_dial_token(token);
    if (!sealed)
        return settle(sealed.error(), err);
    pm::lan::Peer stored;
    return profile->pairs().set_dial(id, name, std::vector<std::string>{url}, tls_fp, *sealed, inbound, stored,
                                     err);
}

// ---- phone_host.hpp: what chat share uses from this host

bool phone_host_profile_ok(const std::string& profile_dir)
{
    return profile_ok(profile_dir);
}

std::filesystem::path phone_host_pair_file(const std::string& profile_dir)
{
    return pair_file(profile_dir);
}

std::string phone_host_live_profile()
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    return listener.profile;
}

void phone_host_bind_profile_if_empty(const std::string& profile_dir)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (listener.profile.empty())
        listener.profile = profile_dir;
}

nlohmann::json phone_host_peer_json(const pm::lan::Peer& peer, const std::string& profile_dir)
{
    return peer_json(peer, profile_dir);
}

std::vector<LocalNetwork> phone_host_local_networks()
{
    return local_networks();
}

std::vector<LocalNetwork> phone_host_ticket_networks()
{
    return ticket_networks();
}

void phone_host_note(bool warn, const std::string& line)
{
    note(warn, line);
}

std::mutex& phone_host_folder_mu()
{
    return folder_mu;
}

PhoneHostGuestWindow phone_host_open_guest_window(const std::string& profile_dir)
{
    PhoneHostGuestWindow window;
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (!listener.serves(profile_dir)) {
        window.error = k_not_listening;
        return window;
    }
    const std::uint64_t ticket = listener.next_ticket();
    listener.guest_ticket = 0;
    if (!listener.socket.open_guest_window(window.secret, window.error)) {
        if (window.error.empty())
            window.error = "could not open a guest ticket";
        return window;
    }
    listener.guest_ticket = ticket;
    window.ticket = ticket;
    window.port = listener.socket.port();
    window.pin = listener.socket.pin();
    window.ok = true;
    return window;
}

bool phone_host_guest_window_live(const std::string& profile_dir, std::uint64_t ticket, int& port,
                                  std::string& pin)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (ticket == 0 || listener.guest_ticket != ticket || !listener.serves(profile_dir)) {
        listener.close_guest_window(ticket);
        return false;
    }
    port = listener.socket.port();
    pin = listener.socket.pin();
    return true;
}

void phone_host_close_guest_window(std::uint64_t ticket)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    listener.close_guest_window(ticket);
}

bool phone_host_touch_guest_window(const std::string& profile_dir)
{
    PhoneListener& listener = phone_listener();
    std::lock_guard<std::mutex> lock(listener.mu);
    if (listener.guest_ticket == 0 || !listener.serves(profile_dir))
        return false;
    return listener.socket.touch_guest_window();
}

} // namespace pm::node
