// The paired-peer listener. Portable: the Android host and the desktop test
// host both start this file. It does not read the environment.

#include "pm/node/peer_listener.hpp"
#include "pm/node/library_search.hpp"
#include "pm/node/listener_tls.hpp"

#include "lan/mesh_consent.hpp"
#include "lan/pair_store.hpp"
#include "pm/node/pairing_host.hpp"
#include "pm/node/sessions.hpp"
#include "pm/server/features.hpp"
#include "pm/server/secret.hpp"
#include "pm/server/vfs.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "string/string_utils.hpp"

#include <atomic>
#include <chrono>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string_view>
#include <thread>
#if defined(_WIN32)
#include <bcrypt.h>
#endif
#include <utility>

namespace pm::node {

/// The TLS front tells the loopback server which interface accepted the call.
/// A header from anywhere else is ignored.
std::string arrived_on(const httplib::Request& req)
{
    const bool loopback = req.remote_addr == "127.0.0.1" || req.remote_addr == "::1";
    if (loopback) {
        const std::string value = req.get_header_value("X-Tanit-Arrived");
        if (!value.empty() && value.size() <= 64 && value.find(' ') == std::string::npos
            && value.find(':') == std::string::npos)
            return value;
    }
    return req.local_addr;
}

pm::lan::ConnectionContext connection_of(const httplib::Request& req)
{
    pm::lan::ConnectionContext ctx;
    ctx.local_address = arrived_on(req);
    const bool loopback = req.remote_addr == "127.0.0.1" || req.remote_addr == "::1";
    if (loopback) {
        const std::string from = req.get_header_value("X-Tanit-From");
        if (!from.empty() && from.size() <= 64 && from.find(' ') == std::string::npos)
            ctx.remote_address = from;
    }
    if (ctx.remote_address.empty())
        ctx.remote_address = req.remote_addr;
    return ctx;
}

namespace {

/// Query `mount=` on GET/PUT. POST delete/touch/mkdir/move name the mount in JSON.
std::string vfs_request_mount(const httplib::Request& req)
{
    std::string mount = req.get_param_value("mount");
    if (mount.empty() && !req.body.empty() && req.body.size() <= 64 * 1024) {
        const nlohmann::json parsed = nlohmann::json::parse(req.body, nullptr, false);
        if (parsed.is_object() && parsed.contains("mount") && parsed["mount"].is_string())
            mount = parsed["mount"].get<std::string>();
    }
    if (mount.empty() || mount.size() > 64)
        return {};
    for (unsigned char c : mount) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                        || c == '.' || c == '_' || c == '-';
        if (!ok)
            return {};
    }
    return mount;
}

std::string vfs_request_path(const httplib::Request& req)
{
    std::string path = req.get_param_value("path");
    if (path.empty() && !req.body.empty() && req.body.size() <= 64 * 1024) {
        const nlohmann::json parsed = nlohmann::json::parse(req.body, nullptr, false);
        if (parsed.is_object() && parsed.contains("path") && parsed["path"].is_string())
            path = parsed["path"].get<std::string>();
    }
    return path;
}

void send(httplib::Response& res, int status, const nlohmann::json& body)
{
    res.status = status;
    res.set_content(body.dump(), "application/json; charset=utf-8");
}

nlohmann::json refusal(const char* code, const std::string& message)
{
    return {{"ok", false}, {"code", code}, {"error", message}};
}

struct Shared {
    PeerListenerHost host;
    pm::lan::PairStore store;

    explicit Shared(PeerListenerHost h) : host(std::move(h)), store(host.pair_file) {}

    void note(bool warn, const std::string& line) const
    {
        if (host.log)
            host.log(warn, line);
    }

    std::string where(const httplib::Request& req) const
    {
        std::string line = "[phone-vfs] " + req.method + " " + req.path;
        const std::string mount = vfs_request_mount(req);
        if (!mount.empty())
            line += " mount=" + mount;
        const std::string path = vfs_request_path(req);
        if (!path.empty())
            line += " path=" + path.substr(0, 160);
        line += " from=" + req.remote_addr + " on=" + arrived_on(req);
        return line;
    }

    /// Steps 2 and 3 of the header comment. Fills @p peer on success.
    bool admit(const httplib::Request& req, httplib::Response& res, pm::lan::Peer& peer) const
    {
        const std::string bearer = pm::server::request_bearer(req);
        const std::string fp = pm::lan::token_fingerprint(bearer);
        const pm::lan::Access access = store.authorize(bearer);
        if (access.verdict != pm::lan::Verdict::Paired) {
            note(true, where(req) + (access.verdict == pm::lan::Verdict::Revoked
                                         ? " deny revoked peer=" + access.peer.id + " fp=" + fp
                                         : " deny unknown fp=" + fp));
            send(res, 401, refusal("EPAIR", "This device is not paired. Pair again."));
            return false;
        }
        peer = access.peer;
        if (!pm::lan::network_granted(peer.allow_peer, arrived_on(req))) {
            note(true, where(req) + " deny network peer=" + peer.id);
            nlohmann::json body = refusal("ENETWORK", "This network is not granted to this device.");
            body["revision"] = peer.allow_peer.revision;
            body["vfs_revision"] = peer.allow_peer.vfs_revision;
            body["vfs"] = pm::lan::vfs_grant_name(peer.allow_peer.vfs);
            send(res, 403, body);
            return false;
        }
        if (pm::lan::peer_is_guest(peer)
            && !(host.guest_allows && host.guest_allows(req))) {
            note(true, where(req) + " deny guest route peer=" + peer.id);
            send(res, 403, refusal("EGUEST", "This guest can only use chat."));
            return false;
        }
        note(false, where(req) + " ok peer=" + peer.id);
        return true;
    }
};

} // namespace

struct PeerListener::Impl {
    mutable std::mutex mu;
    std::shared_ptr<httplib::Server> server;
    std::thread thread;
    std::thread watch;
    std::atomic<bool> watch_stop{false};
    PhoneTls* tls = nullptr;
    std::string pin;
    int port = 0;
    std::atomic<bool> pair_open{false};
    std::string pair_secret;
    bool pair_held = false;
    std::uint64_t pair_generation = 0;
    std::uint64_t pair_held_generation = 0;
    std::chrono::steady_clock::time_point pair_expires{};
    int pair_failures = 0;
    std::chrono::steady_clock::time_point pair_locked{};
    std::atomic<bool> guest_open{false};
    std::string guest_secret;
    bool guest_held = false;
    std::uint64_t guest_generation = 0;
    std::uint64_t guest_held_generation = 0;
    std::chrono::steady_clock::time_point guest_expires{};
};

bool fill_random(std::uint8_t* out, std::size_t n)
{
#if defined(_WIN32)
    return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out, static_cast<ULONG>(n),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
    std::ifstream in("/dev/urandom", std::ios::binary);
    if (!in)
        return false;
    in.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
    return in.gcount() == static_cast<std::streamsize>(n);
#endif
}

bool same_secret(std::string_view a, std::string_view b)
{
    unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
    const std::size_t n = a.size() < b.size() ? a.size() : b.size();
    for (std::size_t i = 0; i < n; ++i)
        diff |= static_cast<unsigned>(a[i]) ^ static_cast<unsigned>(b[i]);
    return diff == 0;
}

std::string query_encode(std::string_view text)
{
    std::string out;
    for (unsigned char c : text) {
        const bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || c == '-' || c == '_' || c == '.' || c == '~';
        if (plain) {
            out.push_back(static_cast<char>(c));
            continue;
        }
        static const char* hex = "0123456789ABCDEF";
        out.push_back('%');
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0F]);
    }
    return out;
}

void push_address(std::vector<std::string>& out, const std::string& address)
{
    if (address.empty() || address == "0.0.0.0" || address.find(':') != std::string::npos)
        return;
    for (const auto& have : out) {
        if (have == address)
            return;
    }
    out.push_back(address);
}

std::vector<std::string> granted_addresses(const PeerListenerHost& host, const pm::lan::PairStore& store)
{
    std::vector<LocalNetwork> nets;
    if (host.networks)
        nets = host.networks();
    else if (!host.bind_host.empty() && host.bind_host != "0.0.0.0") {
        LocalNetwork one;
        one.address = host.bind_host;
        one.kind = "local";
        one.name = "test";
        nets.push_back(std::move(one));
    }
    std::vector<pm::lan::Peer> rows;
    std::string err;
    if (!store.load(rows, err))
        return {};
    std::vector<std::string> out;
    for (const auto& net : nets) {
        if (net.address.empty() || net.address == "0.0.0.0")
            continue;
        bool granted = false;
        for (const auto& row : rows) {
            if (row.trust == pm::lan::Trust::Paired && pm::lan::network_granted(row.allow_peer, net.address))
                granted = true;
        }
        if (!granted)
            continue;
        bool seen = false;
        for (const auto& have : out)
            seen = seen || have == net.address;
        if (!seen)
            out.push_back(net.address);
    }
    return out;
}

/// While a pairing window is open, Wi-Fi and Ethernet accept the ticket.
/// A granted address stays. Mobile data does not.
std::vector<std::string> listen_addresses(const PeerListenerHost& host, const pm::lan::PairStore& store,
                                          bool pairing)
{
    std::vector<std::string> out = granted_addresses(host, store);
    if (!pairing || !host.networks)
        return out;
    for (const auto& net : host.networks()) {
        if (net.kind == "mobile")
            continue;
        push_address(out, net.address);
    }
    return out;
}

PeerListener::PeerListener() : impl_(std::make_unique<Impl>()) {}

PeerListener::~PeerListener()
{
    stop();
}

bool PeerListener::listening() const
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->server != nullptr;
}

int PeerListener::port() const
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->port;
}

std::string PeerListener::pin() const
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->pin;
}

bool PeerListener::pairing() const
{
    return impl_->pair_open.load() || impl_->guest_open.load();
}

bool PeerListener::open_pair_window(const std::string& name, const std::string& host, std::string& uri,
                                    std::string& err)
{
    uri.clear();
    err.clear();
    std::uint8_t raw[16];
    if (!fill_random(raw, sizeof raw)) {
        err = "could not open a pairing window";
        return false;
    }
    const std::string secret = "tp1_" + media::strutil::base64url(raw, sizeof raw);
    std::string pin;
    int port = 0;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        if (!impl_->server || impl_->pin.size() != 64 || impl_->port <= 0) {
            err = "this phone is not listening";
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (impl_->pair_failures >= 8 && now < impl_->pair_locked) {
            err = "too many pairing attempts";
            return false;
        }
        ++impl_->pair_generation;
        impl_->pair_secret = secret;
        impl_->pair_held = false;
        impl_->pair_open = true;
        impl_->pair_expires = now + std::chrono::seconds(300);
        pin = impl_->pin;
        port = impl_->port;
    }
    std::string label = name;
    std::string link = "tanit://pair?v=1&host=" + host + "&port=" + std::to_string(port)
        + "&fp=" + pin + "&secret=" + secret + "&name=" + query_encode(label);
    while (link.size() > 200 && !label.empty()) {
        label.pop_back();
        link = "tanit://pair?v=1&host=" + host + "&port=" + std::to_string(port)
            + "&fp=" + pin + "&secret=" + secret + "&name=" + query_encode(label);
    }
    if (link.size() > 200) {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->pair_open = false;
        impl_->pair_secret.clear();
        impl_->pair_held = false;
        ++impl_->pair_generation;
        err = "the pairing code does not fit";
        return false;
    }
    uri = link;
    return true;
}

void PeerListener::close_pair_window()
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->pair_open = false;
    impl_->pair_secret.clear();
    impl_->pair_held = false;
    ++impl_->pair_generation;
}

bool PeerListener::open_guest_window(std::string& secret, std::string& err)
{
    secret.clear();
    err.clear();
    std::uint8_t raw[16];
    if (!fill_random(raw, sizeof raw)) {
        err = "could not open a guest ticket";
        return false;
    }
    const std::string next = "tg1_" + media::strutil::base64url(raw, sizeof raw);
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        if (!impl_->server || impl_->pin.size() != 64 || impl_->port <= 0) {
            err = "this phone is not listening";
            return false;
        }
        const auto now = std::chrono::steady_clock::now();
        if (impl_->pair_failures >= 8 && now < impl_->pair_locked) {
            err = "too many pairing attempts";
            return false;
        }
        ++impl_->guest_generation;
        impl_->guest_secret = next;
        impl_->guest_held = false;
        impl_->guest_open = true;
        impl_->guest_expires = now + std::chrono::seconds(300);
    }
    secret = next;
    return true;
}

bool PeerListener::touch_guest_window()
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!impl_->guest_open || impl_->guest_secret.empty())
        return false;
    impl_->guest_expires = std::chrono::steady_clock::now() + std::chrono::seconds(300);
    return true;
}

void PeerListener::close_guest_window()
{
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->guest_open = false;
    impl_->guest_secret.clear();
    impl_->guest_held = false;
    ++impl_->guest_generation;
}

void PeerListener::stop()
{
    impl_->watch_stop.store(true);
    std::shared_ptr<httplib::Server> server;
    std::thread thread;
    std::thread watch;
    PhoneTls* tls = nullptr;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        watch = std::move(impl_->watch);
        tls = impl_->tls;
        impl_->tls = nullptr;
        server = std::move(impl_->server);
        thread = std::move(impl_->thread);
        impl_->port = 0;
        impl_->pair_open = false;
        impl_->pair_secret.clear();
        impl_->pair_held = false;
        ++impl_->pair_generation;
        impl_->guest_open = false;
        impl_->guest_secret.clear();
        impl_->guest_held = false;
        ++impl_->guest_generation;
    }
    if (watch.joinable())
        watch.join();
    phone_tls_close(tls);
    if (server)
        server->stop();
    if (thread.joinable())
        thread.join();
}

bool PeerListener::start(PeerListenerHost host, std::string& err)
{
    stop();
    if (!media_cli::vfs_authority_valid(host.authority)) {
        err = "this device has no vfs name";
        return false;
    }
    if (host.pair_file.empty()) {
        err = "this device has no pair file";
        return false;
    }
    if (host.port_first <= 0 || host.port_last < host.port_first || host.port_last > 65535) {
        err = "the listener port range is not valid";
        return false;
    }
    const auto shared = std::make_shared<const Shared>(std::move(host));

    auto server = std::make_shared<httplib::Server>();
    constexpr std::size_t k_payload_max = 9u * 1024u * 1024u;
    // Streamed VFS writes use ContentReader (not req.body). Cap matches
    // media_cli::k_vfs_write_max_bytes; other routes stay at 9 MiB via pre_routing.
    server->set_payload_max_length(static_cast<size_t>(media_cli::k_vfs_write_max_bytes));
    // Streaming `/v1/vfs/read` (cp + MPV Range) occupies a worker for the whole
    // transfer. Four workers made view-while-copy and multi-pull flaky once the
    // TransferGate was no longer the first bottleneck.
    server->new_task_queue = [] { return new httplib::ThreadPool(16); };

    // Step 1. A network nobody was granted learns nothing, not even the name.
    // Reject oversized Content-Length before the body is buffered.
    server->set_pre_routing_handler([this, shared](const httplib::Request& req, httplib::Response& res) {
        if (shared->host.enter)
            shared->host.enter();
        if (req.has_header("Content-Length")) {
            const auto len = req.get_header_value_u64("Content-Length");
            const bool vfs_write =
                req.method == "PUT" && req.path.rfind("/v1/vfs/write", 0) == 0;
            const auto max =
                vfs_write ? media_cli::k_vfs_write_max_bytes : static_cast<std::uint64_t>(k_payload_max);
            if (len > max) {
                send(res, 413, refusal("EBODY", "The request body is too large."));
                return httplib::Server::HandlerResponse::Handled;
            }
        }
        if (req.method == "POST" && req.path == "/v1/lan/pair")
            return httplib::Server::HandlerResponse::Unhandled;
        // Guest pages are not a /v1 route. A pairing window has to show /pair
        // before any grant names this network. After that, a live chat share
        // is enough to load the shell. The token still gates /v1.
        const auto features = shared->host.features ? shared->host.features() : pm::server::phone_features();
        const bool guest_get = req.method == "GET" && req.path.rfind("/v1/", 0) != 0
                               && req.path != "/health" && req.path != "/ready";
        const bool guest_page =
            guest_get && (impl_->guest_open.load() || impl_->pair_open.load() || features.llm);
        if (!guest_page && !shared->store.any_peer_on(arrived_on(req))) {
            shared->note(true, shared->where(req) + " deny network");
            send(res, 403, refusal("ENETWORK", "This network is not granted."));
            return httplib::Server::HandlerResponse::Handled;
        }
        if (req.path.rfind("/v1/", 0) == 0 && !pm::server::route_enabled(features, req.path)) {
            send(res, 404, refusal("ENOTFOUND", "That route is not on this device."));
            return httplib::Server::HandlerResponse::Handled;
        }
        return httplib::Server::HandlerResponse::Unhandled;
    });

    server->Post("/v1/lan/pair", [this, shared](const httplib::Request& req, httplib::Response& res) {
        const nlohmann::json body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body, nullptr, false);
        if (!body.is_object()) {
            send(res, 400, refusal("EBODY", "The announce is not valid."));
            return;
        }
        const std::string secret = body.value("secret", std::string{});
        const std::string device_id = body.value("device_id", std::string{});
        const std::string device_name = body.value("device_name", std::string{});
        bool guest_ticket = false;
        bool mismatch = false;
        {
            std::lock_guard<std::mutex> lock(impl_->mu);
            const auto now = std::chrono::steady_clock::now();
            if (impl_->pair_open && now >= impl_->pair_expires) {
                impl_->pair_open = false;
                impl_->pair_secret.clear();
                impl_->pair_held = false;
                ++impl_->pair_generation;
            }
            if (impl_->guest_open && now >= impl_->guest_expires) {
                impl_->guest_open = false;
                impl_->guest_secret.clear();
                impl_->guest_held = false;
                ++impl_->guest_generation;
            }
            if (!impl_->pair_open && !impl_->guest_open) {
                send(res, 404, refusal("EPAIR", "No pairing window is open."));
                return;
            }
            if (impl_->pair_failures >= 8 && now < impl_->pair_locked) {
                res.set_header("Retry-After", "30");
                send(res, 429, refusal("EPAIR", "Too many pairing attempts."));
                return;
            }
            const bool native_ok = impl_->pair_open && same_secret(secret, impl_->pair_secret);
            const bool guest_ok = impl_->guest_open && same_secret(secret, impl_->guest_secret);
            if (guest_ok)
                guest_ticket = true;
            else if (!native_ok) {
                ++impl_->pair_failures;
                if (impl_->pair_failures >= 8)
                    impl_->pair_locked = now + std::chrono::seconds(30);
                mismatch = true;
            }
        }
        if (mismatch) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            send(res, 401, refusal("EPAIR", "The pairing secret was not accepted."));
            return;
        }
        if (!pm::lan::peer_id_valid(device_id)) {
            send(res, 400, refusal("EPAIR", "The device id is not valid."));
            return;
        }
        const std::string listen = body.value("listen", std::string{});
        const std::string return_token = body.value("return_token", std::string{});
        const std::string tls_fp = body.value("tls_fp", std::string{});
        const bool mutual = !listen.empty() || !return_token.empty();
        if (guest_ticket) {
            if (!pm::lan::guest_peer_id(device_id) || mutual || !tls_fp.empty()) {
                send(res, 400, refusal("EPAIR", "A guest pairing is not valid."));
                return;
            }
        } else if (pm::lan::guest_peer_id(device_id)) {
            send(res, 400, refusal("EPAIR", "A guest pairing is not valid."));
            return;
        }
        bool pin_ok = tls_fp.size() == 64;
        for (unsigned char c : tls_fp) {
            if (!pin_ok)
                break;
            pin_ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }
        if (mutual && (!pm::lan::pair_listen_url(listen) || !pm::lan::pair_return_token(return_token) || !pin_ok)) {
            send(res, 400, refusal("EPAIR", "The return address is not valid."));
            return;
        }
        std::uint64_t generation = 0;
        {
            std::lock_guard<std::mutex> lock(impl_->mu);
            bool& held = guest_ticket ? impl_->guest_held : impl_->pair_held;
            if (held) {
                send(res, 409, refusal("EPAIR", "Pairing is already being saved."));
                return;
            }
            const bool open = guest_ticket ? impl_->guest_open.load() : impl_->pair_open.load();
            const auto expires = guest_ticket ? impl_->guest_expires : impl_->pair_expires;
            const std::string& held_secret = guest_ticket ? impl_->guest_secret : impl_->pair_secret;
            if (!open) {
                send(res, 404, refusal("EPAIR", "No pairing window is open."));
                return;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= expires) {
                if (guest_ticket) {
                    impl_->guest_open = false;
                    impl_->guest_secret.clear();
                    ++impl_->guest_generation;
                } else {
                    impl_->pair_open = false;
                    impl_->pair_secret.clear();
                    ++impl_->pair_generation;
                }
                send(res, 410, refusal("EPAIR", "The pairing window expired."));
                return;
            }
            if (impl_->pair_failures >= 8 && now < impl_->pair_locked) {
                res.set_header("Retry-After", "30");
                send(res, 429, refusal("EPAIR", "Too many pairing attempts."));
                return;
            }
            if (!same_secret(secret, held_secret)) {
                send(res, 404, refusal("EPAIR", "No pairing window is open."));
                return;
            }
            held = true;
            if (guest_ticket) {
                impl_->guest_held_generation = impl_->guest_generation;
                generation = impl_->guest_generation;
            } else {
                impl_->pair_held_generation = impl_->pair_generation;
                generation = impl_->pair_generation;
            }
        }
        auto release_hold = [this, generation, guest_ticket]() {
            std::lock_guard<std::mutex> lock(impl_->mu);
            if (guest_ticket) {
                if (impl_->guest_held_generation == generation)
                    impl_->guest_held = false;
            } else if (impl_->pair_held_generation == generation) {
                impl_->pair_held = false;
            }
        };
        std::string sealed;
        std::string err;
        if (mutual) {
            if (!shared->host.seal_token || !shared->host.seal_token(return_token, sealed, err)) {
                release_hold();
                const std::string why = err.empty() ? "Pairing was refused." : err;
                shared->note(true, shared->where(req) + " pair refuse seal " + why);
                send(res, 403, refusal("EPAIR", why));
                return;
            }
        }
        pm::lan::Peer peer;
        std::string token;
        const std::vector<std::string> urls = mutual ? std::vector<std::string>{listen} : std::vector<std::string>{};
        PairingWindow window;
        window.open(secret, static_cast<std::int64_t>(std::time(nullptr)) + 300);
        const auto held = window.hold(secret, static_cast<std::int64_t>(std::time(nullptr)));
        PairOffer offer;
        offer.peer_id = device_id;
        offer.name = device_name;
        offer.tls_fp = mutual ? tls_fp : std::string{};
        offer.urls = urls;
        offer.sealed_dial = sealed;
        offer.guest = guest_ticket;
        const auto confirmed = held ? confirm_pairing_at(shared->store.file(), window, offer)
                                    : Result<PairConfirm>(held.error());
        if (!confirmed || !shared->store.find(device_id, peer, err)) {
            release_hold();
            const std::string why = !confirmed ? confirmed.error().message
                                               : (err.empty() ? "Pairing was refused." : err);
            shared->note(true, shared->where(req) + " pair refuse " + why);
            send(res, 403, refusal("EPAIR", why));
            return;
        }
        token = confirmed->token;
        sessions_cancel(device_id, "");
        std::string pin;
        {
            std::lock_guard<std::mutex> lock(impl_->mu);
            if (guest_ticket) {
                if (impl_->guest_held_generation == generation)
                    impl_->guest_held = false;
            } else if (impl_->pair_held_generation == generation) {
                if (same_secret(secret, impl_->pair_secret)) {
                    impl_->pair_open = false;
                    impl_->pair_secret.clear();
                }
                impl_->pair_held = false;
            }
            pin = impl_->pin;
        }
        shared->note(false, std::string("[phone-vfs] paired ") + device_id);
        if (guest_ticket && shared->host.guest_paired)
            shared->host.guest_paired(device_id);
        send(res, 200, {
            {"ok", true},
            {"role", "phone"},
            {"token", token},
            {"device_id", device_id},
            {"host_id", shared->host.authority},
            {"fingerprint", pin},
            {"protocol", 1},
        });
    });

    server->Get("/health", [shared](const httplib::Request&, httplib::Response& res) {
        const auto features = shared->host.features ? shared->host.features() : pm::server::phone_features();
        nlohmann::json body{
            {"ok", true},
            {"role", shared->host.role},
            {"vfs", true},
        };
        if (features.llm) {
            const auto stats = shared->host.agent_stats ? shared->host.agent_stats() : pm::node::ListenerTurnStats{};
            body["service"] = "tanit-llm-agent";
            body["ready"] = true;
            body["concurrency"] = {
                {"limit", stats.concurrency},
                {"inflight", stats.inflight},
                {"waiting", stats.waiting},
                {"max_waiting", stats.max_waiting},
            };
        }
        send(res, 200, body);
    });

    server->Get("/ready", [shared](const httplib::Request&, httplib::Response& res) {
        const auto features = shared->host.features ? shared->host.features() : pm::server::phone_features();
        send(res, 200, {{"ok", true}, {"ready", true}, {"llm", features.llm}, {"tools", features.tools}});
    });

    // The caller's own allow_peer row. A peer whose vfs is off still gets 200
    // here: it is paired, and this is how it learns the permission is off.
    // `allow_peer` is the capability document. The flat fields under `grant`
    // stay for the phone UI. `revision` there is the document generation.
    server->Get("/v1/lan/grant", [shared](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!shared->admit(req, res, peer))
            return;
        send(res, 200, {
            {"ok", true},
            {"id", peer.id},
            {"authority", shared->host.authority},
            {"trust", pm::lan::trust_name(peer.trust)},
            {"allow_peer", pm::lan::allow_peer_json(peer.allow_peer)},
            {"allow_peer_revision", peer.allow_peer.revision},
            {"grant", {
                {"revision", peer.allow_peer.revision},
                {"vfs_revision", peer.allow_peer.vfs_revision},
                {"vfs", pm::lan::vfs_grant_name(peer.allow_peer.vfs)},
                {"audio", peer.allow_peer.audio},
                {"video", peer.allow_peer.video},
                {"wake", peer.allow_peer.wake},
                {"chat", peer.allow_peer.chat},
                {"tools", peer.allow_peer.tools},
            }},
        });
    });

    // A paired peer tells this device where that peer listens. The row is the
    // caller's pair id. The token in the body is what this device sends later,
    // and it is wrapped before it is stored.
    server->Post("/v1/lan/phone-vfs", [shared](const httplib::Request& req, httplib::Response& res) {
        pm::lan::Peer peer;
        if (!shared->admit(req, res, peer))
            return;
        {
            const std::string arrived = arrived_on(req);
            const pm::lan::Decision first =
                pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_vfs, "read", arrived);
            std::uint64_t consent_id = 0;
            const pm::lan::Decision decided =
                first == pm::lan::Decision::Ask
                    ? pm::lan::authorize_peer(&shared->store, peer, pm::lan::k_cap_vfs, "read", "", arrived,
                                              &consent_id)
                    : first;
            if (decided != pm::lan::Decision::Allow) {
                shared->note(true, shared->where(req) + " deny grant peer=" + peer.id);
                const nlohmann::json body =
                    first == pm::lan::Decision::Ask
                        ? pm::lan::mesh_ask_refusal(peer, pm::lan::k_cap_vfs,
                                                    "Folder access needs permission on this device.",
                                                    consent_id)
                        : pm::lan::mesh_grant_refusal(peer, "Folder access is off for this device.");
                send(res, 403, body);
                return;
            }
        }
        if (req.body.size() > 16u * 1024u) {
            send(res, 413, refusal("EBODY", "The announce is too large."));
            return;
        }
        const nlohmann::json doc = nlohmann::json::parse(req.body.empty() ? "{}" : req.body, nullptr, false);
        if (!doc.is_object()) {
            send(res, 400, refusal("EBODY", "The announce is not valid."));
            return;
        }
        const std::string authority = doc.contains("authority") && doc["authority"].is_string()
            ? doc["authority"].get<std::string>()
            : std::string{};
        bool authority_ok = authority.size() >= 7 && authority.size() <= 64 && authority.rfind("phone-", 0) == 0;
        for (unsigned char c : authority) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
            if (!ok)
                authority_ok = false;
        }
        if (!authority_ok) {
            send(res, 400, refusal("EBODY", "The phone name is not valid."));
            return;
        }
        std::vector<std::string> urls;
        if (doc.contains("urls") && doc["urls"].is_array()) {
            for (const auto& url : doc["urls"]) {
                if (!url.is_string() || urls.size() >= 8) {
                    send(res, 400, refusal("EBODY", "A peer address is not usable."));
                    return;
                }
                urls.push_back(url.get<std::string>());
            }
        }
        const std::string tls_fp = doc.contains("tls_fp") && doc["tls_fp"].is_string()
            ? doc["tls_fp"].get<std::string>()
            : std::string{};
        const std::string name = doc.contains("name") && doc["name"].is_string()
            ? doc["name"].get<std::string>()
            : std::string{};
        const std::string token = doc.contains("token") && doc["token"].is_string()
            ? doc["token"].get<std::string>()
            : std::string{};
        if (urls.empty()) {
            send(res, 200, {{"ok", true}, {"authority", authority}, {"token", "missing"}});
            return;
        }
        std::string sealed;
        std::string err;
        if (!token.empty()) {
            if (!shared->host.seal_token || !shared->host.seal_token(token, sealed, err)) {
                shared->note(true, shared->where(req) + " deny token peer=" + peer.id);
                send(res, 400, refusal("ETOKEN", err.empty() ? "This device cannot store a peer token." : err));
                return;
            }
        }
        pm::lan::Peer stored;
        if (!shared->store.set_dial(peer.id, name, urls, tls_fp, sealed, stored, err)) {
            shared->note(true, shared->where(req) + " deny store peer=" + peer.id);
            send(res, 400, refusal("EBODY", err.empty() ? "The announce is not valid." : err));
            return;
        }
        shared->note(false, shared->where(req) + " stored peer=" + peer.id
                                + " token=" + (stored.dial_token.empty() ? "missing" : "held"));
        send(res, 200, {{"ok", true},
                        {"authority", authority},
                        {"token", stored.dial_token.empty() ? "missing" : "held"}});
    });

    media_cli::LlmVfsHost vfs;
    vfs.authority = shared->host.authority;
    vfs.roots = shared->host.roots;
    vfs.authorize = [shared](const httplib::Request& req, httplib::Response& res,
                             media_cli::LlmVfsAccess& access) {
        access = {};
        pm::lan::Peer peer;
        if (!shared->admit(req, res, peer))
            return false;
        const pm::server::RouteGrant need = pm::server::route_grant(req.path);
        // Semantic query on the pair row: `vfs` read. Write and the mount list
        // are narrowed below. `ask` runs the installed mesh consent prompt
        // (default Deny). UI hosts install a prompt on top.
        if (need != pm::server::RouteGrant::Files) {
            shared->note(true, shared->where(req) + " deny grant peer=" + peer.id);
            send(res, 403, pm::lan::mesh_grant_refusal(peer, "Folder access is off for this device."));
            return false;
        }
        const std::string arrived = arrived_on(req);
        const pm::lan::ConnectionContext connection = connection_of(req);
        const std::string mount = vfs_request_mount(req);
        const std::string guarded = mount.empty() ? std::string{} : "mount:" + mount;
        {
            const pm::lan::Decision first =
                guarded.empty()
                    ? pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_vfs, "read", arrived)
                    : pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_vfs, "read", guarded,
                                               connection);
            std::uint64_t consent_id = 0;
            const pm::lan::Decision decided =
                first == pm::lan::Decision::Ask
                    ? pm::lan::authorize_peer(&shared->store, peer, pm::lan::k_cap_vfs, "read", guarded,
                                              arrived, &consent_id)
                    : first;
            if (decided != pm::lan::Decision::Allow) {
                shared->note(true, shared->where(req) + " deny grant peer=" + peer.id);
                const nlohmann::json body =
                    first == pm::lan::Decision::Ask
                        ? pm::lan::mesh_ask_refusal(peer, pm::lan::k_cap_vfs,
                                                    "Folder access needs permission on this device.",
                                                    consent_id)
                        : pm::lan::mesh_grant_refusal(peer, "Folder access is off for this device.");
                send(res, 403, body);
                return false;
            }
        }
        access.device_id = peer.id;
        access.files = true;
        access.search = pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_search, "query", arrived)
                            == pm::lan::Decision::Allow
                        || pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_search, "read", arrived)
                               == pm::lan::Decision::Allow;
        access.search_content =
            pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_search, "read", arrived)
            == pm::lan::Decision::Allow;
        // A read must not ask for write. Ask stays off until a write route prompts.
        access.write = pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_vfs, "write", arrived)
                       == pm::lan::Decision::Allow;
        if (pm::lan::grant_has_rules(peer.allow_peer, pm::lan::k_cap_vfs)) {
            access.operation_allowed = [grant = peer.allow_peer, arrived](std::string_view operation,
                                                                         std::string_view mount) {
                const char* op = operation == "write" ? "write" : "read";
                return pm::lan::grant_authorize(grant, pm::lan::k_cap_vfs, op,
                                                "mount:" + std::string(mount), arrived)
                       == pm::lan::Decision::Allow;
            };
        }
        const pm::lan::ResourcePolicy mounts =
            pm::lan::grant_resource_policy(peer.allow_peer, pm::lan::k_cap_vfs);
        if (mounts == pm::lan::ResourcePolicy::Invalid) {
            access.mount_allowed = [](std::string_view) { return false; };
        } else if (mounts == pm::lan::ResourcePolicy::Restricted) {
            access.mount_allowed = [grant = peer.allow_peer](std::string_view mount) {
                return pm::lan::grant_resource_allowed(grant, pm::lan::k_cap_vfs,
                                                       "mount:" + std::string(mount));
            };
        } else {
            access.all_mounts = true;
        }
        // The stream ends when the token, the vfs revision, or the grant changes.
        access.grant_revision = peer.allow_peer.vfs_revision;
        const bool request_write = req.method == "PUT" || req.method == "POST" || req.method == "DELETE"
                                   || req.method == "PATCH";
        access.still_granted = [shared, id = peer.id, revision = peer.allow_peer.vfs_revision,
                                credential = peer.token_sha256, request_write, guarded, arrived]() {
            pm::lan::Peer now;
            std::string err;
            if (!shared->store.find(id, now, err) || now.trust != pm::lan::Trust::Paired)
                return false;
            if (credential.empty() || now.token_sha256 != credential)
                return false;
            if (now.allow_peer.vfs_revision != revision)
                return false;
            const char* op = request_write ? "write" : "read";
            if (pm::lan::mesh_consent_allowance_allows(id, pm::lan::k_cap_vfs, op, guarded, revision))
                return true;
            return pm::lan::grant_authorize(now.allow_peer, pm::lan::k_cap_vfs, op, guarded, arrived)
                   == pm::lan::Decision::Allow;
        };
        shared->note(false, shared->where(req) + " allow grant="
                                + pm::lan::vfs_grant_name(peer.allow_peer.vfs) + " peer=" + peer.id);
        return true;
    };
    pm::node::register_library_search_routes(
        *server,
        [shared](const httplib::Request& req, httplib::Response& res, pm::node::SearchCaller& caller) {
            pm::lan::Peer peer;
            if (!shared->admit(req, res, peer))
                return false;
            const std::string arrived = arrived_on(req);
            const auto query =
                pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_search, "query", arrived);
            const auto read =
                pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_search, "read", arrived);
            const auto vfs = pm::lan::grant_describe(peer.allow_peer, pm::lan::k_cap_vfs, "read", arrived);
            caller.device_id = peer.id;
            caller.arrived = arrived;
            caller.metadata = query == pm::lan::Decision::Allow;
            caller.content = read == pm::lan::Decision::Allow;
            caller.vfs_read = vfs == pm::lan::Decision::Allow;
            const bool artifact = req.path.rfind("/v1/search/artifacts/", 0) == 0;
            if (artifact) {
                if (!caller.content && !caller.vfs_read) {
                    send(res, 403, refusal("ESEARCH", "Library content is off for this device."));
                    return false;
                }
            } else if (!caller.metadata && !caller.content) {
                send(res, 403, refusal("ESEARCH", "Search is off for this device."));
                return false;
            }
            return true;
        },
        [shared](const pm::node::SearchCaller& caller, const std::filesystem::path& file) {
            if (!shared->host.roots)
                return false;
            pm::lan::Peer peer;
            std::string err;
            const bool paired = !caller.device_id.empty()
                                && shared->store.find(caller.device_id, peer, err)
                                && peer.trust == pm::lan::Trust::Paired;
            if (!caller.device_id.empty() && !paired)
                return false;
            std::error_code ec;
            const auto full = std::filesystem::weakly_canonical(file, ec);
            if (ec)
                return false;
            for (const auto& root : shared->host.roots()) {
                if (root.path.empty())
                    continue;
                if (paired
                    && pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_vfs, "read",
                                                "mount:" + root.name, caller.arrived)
                           != pm::lan::Decision::Allow)
                    continue;
                std::error_code root_ec;
                const auto base = std::filesystem::weakly_canonical(std::filesystem::path(root.path), root_ec);
                if (root_ec)
                    continue;
                const auto rel = full.lexically_relative(base);
                if (rel.empty())
                    continue;
                bool outside = false;
                for (const auto& part : rel) {
                    if (part == "..") {
                        outside = true;
                        break;
                    }
                }
                if (!outside)
                    return true;
            }
            return false;
        });
    media_cli::register_llm_vfs_routes(*server, std::move(vfs));
    if (shared->host.mount) {
        shared->host.mount(*server, [shared](const httplib::Request& req, httplib::Response& res, pm::lan::Peer& peer) {
            return shared->admit(req, res, peer);
        });
    }

    const int backend = server->bind_to_any_port("127.0.0.1");
    if (backend <= 0) {
        err = "could not bind the phone listener";
        return false;
    }
    auto http = std::thread([server] { (void)server->listen_after_bind(); });
    const int announced = shared->host.port_first == shared->host.port_last ? shared->host.port_first : 0;
    std::string pin;
    int chosen = announced == 0 ? shared->host.port_first : announced;
    PhoneTls* tls = phone_tls_open(shared->host.pair_file, chosen, backend, pin, err);
    if (!tls && announced == 0) {
        for (int port = shared->host.port_first + 1; port <= shared->host.port_last && !tls; ++port) {
            tls = phone_tls_open(shared->host.pair_file, port, backend, pin, err);
            if (tls)
                chosen = port;
        }
    }
    if (!tls) {
        server->stop();
        if (http.joinable())
            http.join();
        if (err.empty())
            err = "could not prepare the phone listener";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->server = server;
        impl_->thread = std::move(http);
        impl_->tls = tls;
        impl_->pin = pin;
        impl_->port = chosen;
        impl_->watch_stop.store(false);
        impl_->watch = std::thread([this, shared, tls] {
            std::string applied;
            while (!impl_->watch_stop.load()) {
                {
                    std::lock_guard<std::mutex> lock(impl_->mu);
                    const auto now = std::chrono::steady_clock::now();
                    if (impl_->pair_open && now >= impl_->pair_expires) {
                        impl_->pair_open = false;
                        impl_->pair_secret.clear();
                        impl_->pair_held = false;
                        ++impl_->pair_generation;
                    }
                    if (impl_->guest_open && now >= impl_->guest_expires) {
                        impl_->guest_open = false;
                        impl_->guest_secret.clear();
                        impl_->guest_held = false;
                        ++impl_->guest_generation;
                    }
                }
                const std::vector<std::string> addresses = listen_addresses(
                    shared->host, shared->store, impl_->pair_open.load() || impl_->guest_open.load());
                std::string now;
                for (const auto& address : addresses)
                    now += address + " ";
                if (now != applied) {
                    std::string bind_err;
                    if (phone_tls_set_addresses(tls, addresses, bind_err)) {
                        applied = now;
                        int shown = 0;
                        {
                            std::lock_guard<std::mutex> lock(impl_->mu);
                            shown = impl_->port;
                        }
                        shared->note(false, std::string("[phone-vfs] listen")
                                                + (addresses.empty() ? " none" : " " + now)
                                                + "port=" + std::to_string(shown));
                    } else {
                        if (!bind_err.empty())
                            shared->note(true, "[phone-vfs] " + bind_err);
                        int next = 0;
                        {
                            std::lock_guard<std::mutex> lock(impl_->mu);
                            if (applied.empty() && impl_->port < shared->host.port_last) {
                                ++impl_->port;
                                next = impl_->port;
                            }
                        }
                        if (next > 0)
                            phone_tls_use_port(tls, next);
                    }
                }
                for (int i = 0; i < 4 && !impl_->watch_stop.load(); ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        });
    }
    shared->note(false, "[phone-vfs] ready " + std::to_string(chosen)
                            + " authority=" + shared->host.authority);
    return true;
}

std::string peer_state_json(const pm::lan::PairStore& store, const std::string& authority,
                            const std::vector<LocalNetwork>& networks)
{
    nlohmann::json peers = nlohmann::json::array();
    std::vector<pm::lan::Peer> rows;
    std::string err;
    if (store.load(rows, err)) {
        for (const auto& row : rows) {
            const bool all_mounts = pm::lan::grant_resource_policy(row.allow_peer, pm::lan::k_cap_vfs)
                                    != pm::lan::ResourcePolicy::Restricted;
            nlohmann::json mounts = nlohmann::json::array();
            nlohmann::json folders = nlohmann::json::array();
            if (!all_mounts) {
                const auto found = row.allow_peer.capability_extra.find(std::string(pm::lan::k_cap_vfs));
                if (found != row.allow_peer.capability_extra.end() && found->second.is_object()
                    && found->second.contains("rules") && found->second["rules"].is_array()) {
                    for (const auto& rule : found->second["rules"]) {
                        if (!rule.is_object() || !rule.contains("resources") || !rule["resources"].is_array())
                            continue;
                        if (!rule.contains("level") || !rule["level"].is_string())
                            continue;
                        const std::string level = rule["level"].get<std::string>();
                        if (level != "read" && level != "write")
                            continue;
                        for (const auto& item : rule["resources"]) {
                            if (!item.is_string())
                                continue;
                            std::string name = item.get<std::string>();
                            if (name.rfind("mount:", 0) == 0)
                                name.erase(0, 6);
                            if (name.empty())
                                continue;
                            mounts.push_back(name);
                            folders.push_back({{"mount", name}, {"access", level}});
                        }
                    }
                }
            }
            peers.push_back({
                {"id", row.id},
                {"name", row.name},
                {"trust", pm::lan::trust_name(row.trust)},
                {"vfs", pm::lan::vfs_grant_name(row.allow_peer.vfs)},
                {"audio", row.allow_peer.audio.empty() ? "off" : row.allow_peer.audio},
                {"video", row.allow_peer.video.empty() ? "off" : row.allow_peer.video},
                {"wake", row.allow_peer.wake.empty() ? "off" : row.allow_peer.wake},
                {"search", row.allow_peer.search.empty() ? "off" : row.allow_peer.search},
                {"chat", row.allow_peer.chat.empty() ? "off" : row.allow_peer.chat},
                {"tools", row.allow_peer.tools.empty() ? "off" : row.allow_peer.tools},
                {"mounts", std::move(mounts)},
                {"folders", std::move(folders)},
                {"allMounts", all_mounts},
                {"revision", row.allow_peer.revision},
                {"vfs_revision", row.allow_peer.vfs_revision},
                {"networks", row.allow_peer.networks},
                {"allow_peer", pm::lan::allow_peer_json(row.allow_peer)},
                {"has_token", !row.token_sha256.empty()},
                {"token_fp", row.token_sha256.size() >= 8 ? row.token_sha256.substr(0, 8) : std::string{}},
                {"last_seen", row.last_seen},
                {"urls", row.urls},
                {"pin", row.tls_fp},
            });
        }
    }
    nlohmann::json nets = nlohmann::json::array();
    for (const auto& net : networks) {
        nets.push_back({
            {"cidr", net.cidr},
            {"kind", net.kind},
            {"name", net.name},
            {"address", net.address},
        });
    }
    nlohmann::json out = {
        {"authority", authority},
        {"peers", std::move(peers)},
        {"networks", std::move(nets)},
    };
    if (!err.empty())
        out["error"] = err;
    return out.dump();
}

bool peer_announce_json(const pm::lan::PairStore& store, const std::string& peer_id,
                        const std::string& authority, const std::string& name, int port,
                        const std::string& tls_fp, const std::vector<LocalNetwork>& networks, bool rotate,
                        std::string& json, std::string& err)
{
    json.clear();
    bool pin_ok = tls_fp.size() == 64;
    for (unsigned char c : tls_fp) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex)
            pin_ok = false;
    }
    if (!pin_ok) {
        err = "this device has no certificate pin";
        return false;
    }
    pm::lan::Peer peer;
    if (!store.find(peer_id, peer, err))
        return false;
    if (peer.trust != pm::lan::Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    // A fresh pair has no token hash. Issue one only if it is still empty when
    // the write runs. A return token stored by pairing in between is kept, so
    // the computer that just saved it is not left holding a replaced token.
    const bool fill_empty = !rotate && peer.token_sha256.empty();
    std::string accept = peer.token_sha256.size() >= 8 ? peer.token_sha256.substr(0, 8) : std::string{};
    nlohmann::json urls = nlohmann::json::array();
    // Folder access off, or no granted network, announces no address. A dial
    // then has nothing to open.
    if (port > 0 && peer.allow_peer.vfs != pm::lan::VfsGrant::Off) {
        for (const auto& net : networks) {
            if (urls.size() >= 8)
                break;
            if (!pm::lan::network_granted(peer.allow_peer, net.address))
                continue;
            urls.push_back("https://" + net.address + ":" + std::to_string(port));
        }
    }
    nlohmann::json body = {
        {"authority", authority},
        {"name", name},
        {"urls", std::move(urls)},
        {"tls_fp", tls_fp},
    };
    if (rotate || fill_empty) {
        std::string token;
        const bool issued = rotate ? store.issue_token(peer_id, token, err)
                                   : store.issue_token_if_empty(peer_id, token, err);
        if (!issued)
            return false;
        if (!token.empty()) {
            accept = pm::lan::token_fingerprint(token);
            body["token"] = std::move(token);
        }
    }
    if (accept.size() == 8)
        body["accept"] = accept;
    json = body.dump();
    return true;
}

} // namespace pm::node
