#include "pm/node/phone_vfs_client.hpp"

#include <atomic>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace phone = pm::vfs::phone;
namespace net = pm::commons::net;
using namespace std::chrono_literals;

namespace {
const phone::Peer peer{.id = "phone-fixture", .urls = {"https://old"}, .tls_fp = std::string(64, 'a'),
                       .token = "fixture"};
std::function<net::Response(const net::Request&)> reply;
std::atomic<int> drops = 0;
std::atomic<int> range_requests = 0;

void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

void mounts()
{
    net::Response payload{true, 200};
    reply = [&](const auto& req) {
        return req.url.ends_with("/health") ? net::Response{true, 200} : payload;
    };
    for (const auto* body : {"not-json", "{}", R"({"mounts":null})", R"({"ok":false,"mounts":[]})",
                             R"({"ok":"true","mounts":[]})",
                             R"({"mounts":[{"name":"good","host":"phone-fixture"},{"name":"../bad","host":"phone-fixture"}]})",
                             R"({"mounts":[{"name":"other","host":"wrong"}]})"}) {
        payload.body = body;
        const auto result = phone::mounts(peer.id);
        check(!result.ok && !result.refused && !result.err.empty() && result.mounts.empty(),
              "malformed discovery must not publish a partial/empty success");
    }
    for (const auto* body : {R"({"ok":true,"mounts":[]})", R"({"mounts":[]})"}) {
        payload.body = body;
        const auto empty = phone::mounts(peer.id);
        check(empty.ok && !empty.refused && empty.err.empty() && empty.mounts.empty(), "valid empty mounts");
    }
    for (const long status : {403, 401}) {
        payload.status = status;
        const auto result = phone::mounts(peer.id);
        check(!result.ok && result.refused && !result.err.empty(), "HTTP refusal reported as offline");
    }
    check(drops == 1, "only a 401 drops the matching token");
}

void mount_timeout()
{
    int probes = 0, requests = 0;
    const std::string timeout = "curl_easy_perform: Timeout was reached";
    reply = [&](const auto& req) {
        if (req.url.ends_with("/health")) {
            ++probes;
            return net::Response{true, 200};
        }
        ++requests;
        // Curl can see the HTTP status and receive bytes before the transfer times out.
        const std::string body = R"({"ok":true,"mounts":[]})";
        return requests == 1 ? net::Response{false, 200, body, timeout, "EIO"}
                             : net::Response{true, 200, body};
    };
    const auto failed = phone::mounts(peer.id);
    check(!failed.ok && !failed.refused && failed.err == timeout && failed.mounts.empty(),
          "timed-out mount transfer became an empty success or refusal");
    const auto retry = phone::mounts(peer.id);
    check(retry.ok && retry.err.empty() && retry.mounts.empty() && probes == 2 && requests == 2 && drops == 0,
          "mount timeout dropped the credential or failed to rediscover on retry");
}

void negative()
{
    for (const bool refused : {false, true}) {
        phone::forget_route(peer.id);
        int probes = 0;
        reply = [&](const auto& req) {
            check(req.url.ends_with("/health"), "failed probe led to authenticated request");
            ++probes;
            return refused ? net::Response{true, 403} : net::Response{};
        };
        for (int i = 0; i < 12; ++i) {
            const auto result = phone::mounts(peer.id);
            check(!result.ok && result.refused == refused && !result.err.empty(), "wrong negative outcome");
        }
        check(probes == 1, "negative cache repeated health probe");
    }
}

struct Dial {
    bool ok;
    std::string url, err;
};
Dial dial(const phone::Peer& target, const net::CancelCheck& cancel = {})
{
    Dial r{};
    r.ok = phone::detail::route_for(target, r.url, r.err, nullptr, cancel);
    return r;
}

void budget()
{
    auto offline = peer;
    offline.urls = {"https://one", "https://two", "https://three", "https://four"};
    std::vector<long> timeouts;
    reply = [&](const auto& req) {
        check(req.timeout_ms > 0 && req.connect_timeout_ms <= req.timeout_ms, "unbounded probe");
        timeouts.push_back(req.timeout_ms);
        std::this_thread::sleep_for(std::chrono::milliseconds(req.timeout_ms));
        return net::Response{};
    };
    check(!dial(offline).ok, "offline probe succeeded");
    check(timeouts.size() == 3 && timeouts.back() <= 1050, "last probe exceeded remaining discovery budget");
    check(!dial(offline).ok && timeouts.size() == 3, "deadline failure was not cached");
}

void changed_routes()
{
    auto mobile = peer;
    mobile.urls = {"https://100.64.0.1"};
    int probes = 0;
    reply = [&](const auto& req) {
        ++probes;
        return req.url == "https://100.64.0.1/health" ? net::Response{true, 200} : net::Response{};
    };
    check(dial(mobile).ok, "working mobile route not found");
    mobile.urls.insert(mobile.urls.begin(), "https://192.168.0.1");
    check(dial(mobile).url == mobile.urls.back() && probes == 1, "working route blocked on LAN probe");
    mobile.urls.pop_back();
    check(!dial(mobile).ok && !dial(mobile).ok && probes == 2, "obsolete active URL defeated cooldown");
    std::this_thread::sleep_for(phone::detail::k_negative_route_ttl);
    reply = [&](const auto&) { ++probes; return net::Response{true, 200}; };
    check(dial(mobile).url == mobile.urls.front() && probes == 3, "expired negative cache blocked recovery");
}

void cancelled_probe()
{
    bool cancel = false;
    reply = [&](const auto& req) {
        cancel = true;
        check(req.cancel && req.cancel(), "health transport did not receive caller cancellation");
        return net::Response{};
    };
    const auto stopped = dial(peer, [&] { return cancel; });
    check(!stopped.ok && stopped.err == "cancelled", "cancelled health probe reported offline");
    reply = [](const auto&) { return net::Response{true, 200}; };
    check(dial(peer).ok, "cancelled probe poisoned negative cache");
}

// Hold a health request without sleeping; the timeout also unblocks failed tests.
struct Gate {
    std::promise<void> entered, release;
    std::future<void> started = entered.get_future(), proceed = release.get_future();
    void hold()
    {
        entered.set_value();
        check(proceed.wait_for(4s) == std::future_status::ready, "test gate timed out");
    }
    void wait() { check(started.wait_for(2s) == std::future_status::ready, "probe never started"); }
};

struct Waiter {
    std::promise<void> polling;
    std::future<void> entered = polling.get_future();
    std::atomic<bool> cancel{false};
    template <class Work>
    auto run(Work work)
    {
        return std::async(std::launch::async, [this, work] {
            int checks = 0;
            return work([&] {
                if (++checks == 2) polling.set_value();
                return cancel.load();
            });
        });
    }
    std::future<Dial> start(const phone::Peer& target)
    {
        return run([&target](auto cancel) { return dial(target, cancel); });
    }
    void wait()
    {
        check(entered.wait_for(2s) == std::future_status::ready, "waiter did not enter resolver");
        // The resolver checked cancellation under this mutex, then slept on the CV.
        std::lock_guard lock(phone::detail::route_mutex());
    }
};

void concurrent_reads()
{
    Gate gate;
    std::atomic<int> probes = 0;
    reply = [&](const auto& req) {
        check(req.url.ends_with("/health"), "range read sent unexpected request");
        if (++probes == 1) gate.hold();
        return net::Response{true, 200};
    };
    auto read = [](net::CancelCheck cancel = {}) {
        return phone::read_range(peer.id, "pictures/seed.txt", 1, 1, std::move(cancel));
    };
    auto leader = std::async(std::launch::async, [&] { return read(); });
    gate.wait();
    Waiter cancelled, survivor;
    auto a = cancelled.run(read), b = survivor.run(read);
    cancelled.wait(); survivor.wait();
    cancelled.cancel = true;
    const bool prompt = a.wait_for(1s) == std::future_status::ready;
    gate.release.set_value();
    const auto stopped = a.get();
    check(prompt && !stopped.ok && stopped.err == "cancelled" && stopped.body.empty(),
          "cancelled range read waited for discovery or published bytes");
    for (const auto& r : {leader.get(), b.get(), read()})
        check(r.ok && r.http == 206 && r.body == std::vector<char>{'b'}, "range read lost its bytes");
    check(probes == 1 && range_requests == 3, "waiting/cancelled reads repeated probes or sent extra reads");

    phone::forget_route(peer.id);
    reply = [&](const auto&) { ++probes; return net::Response{}; };
    for (int i = 0; i < 12; ++i) {
        const auto offline = read();
        check(!offline.ok && !offline.err.empty() && offline.body.empty(), "offline range read succeeded");
    }
    check(probes == 2 && range_requests == 3, "range reads ignored discovery cooldown");
}

void waiters(bool throws)
{
    Gate gate;
    std::atomic<int> probes = 0;
    reply = [&](const auto&) {
        if (++probes == 1) {
            gate.hold();
            if (throws) throw std::runtime_error("injected");
        }
        return net::Response{true, 200};
    };
    auto leader = std::async(std::launch::async, [] { return dial(peer); });
    gate.wait();
    Waiter first, second, survivor;
    auto a = first.start(peer), b = second.start(peer), c = survivor.start(peer);
    first.wait(); second.wait(); survivor.wait();
    first.cancel = second.cancel = true;
    const auto cutoff = std::chrono::steady_clock::now() + 1s;
    const bool prompt = a.wait_until(cutoff) == std::future_status::ready
                     && b.wait_until(cutoff) == std::future_status::ready;
    gate.release.set_value();
    try { check(leader.get().ok && !throws, "unexpected leader result"); }
    catch (const std::runtime_error& ex) { check(throws && std::string(ex.what()) == "injected", "unexpected exception"); }
    check(c.get().ok && probes == (throws ? 2 : 1), "surviving waiter lost single-flight");
    const auto x = a.get(), y = b.get();
    check(prompt && !x.ok && !y.ok && x.err == "cancelled" && y.err == "cancelled",
          "cancelled waiters waited for leader");
}

void stale()
{
    Gate old_probe, new_probe;
    std::atomic<int> probes = 0;
    std::atomic<int> old_count = 0, new_count = 0;
    reply = [&](const auto& req) {
        ++probes;
        if (req.url == "https://old/health" && ++old_count == 1) old_probe.hold();
        if (req.url == "https://new/health" && ++new_count == 1) new_probe.hold();
        return net::Response{true, 200};
    };
    auto old = std::async(std::launch::async, [] { return dial(peer); });
    old_probe.wait();
    Waiter stale_waiter;
    auto outdated = stale_waiter.start(peer);
    stale_waiter.wait();
    auto replacement = peer;
    replacement.urls = {"https://new"};
    phone::forget_route(peer.id);
    auto current = std::async(std::launch::async, [&] { return dial(replacement); });
    new_probe.wait();
    old_probe.release.set_value();
    const auto obsolete = old.get();
    const auto waiter = outdated.get();
    // The superseded resolver may neither publish nor release the new claim.
    bool still_resolving;
    {
        std::lock_guard lock(phone::detail::route_mutex());
        const auto& route = phone::detail::routes().at(peer.id);
        still_resolving = route.resolving && route.active_url.empty();
    }
    new_probe.release.set_value();
    const auto live = current.get();
    check(!obsolete.ok && !waiter.ok && !obsolete.err.empty() && !waiter.err.empty(),
          "invalidated discovery or waiter resurrected the old route");
    check(still_resolving && live.ok && live.url == replacement.urls.front()
          && dial(replacement).url == live.url && probes == 2,
          "obsolete resolver disturbed replacement");
}
} // namespace

// Isolate only the host's dial book, diagnostics and network. The code deciding
// what to probe, wait for, cache and publish is the shipped phone client.
net::Response net::request(const Request& req)
{
    check(req.spki_sha256_hex == peer.tls_fp && req.method == "GET", "unpinned discovery request");
    check(req.url.ends_with("/health") ? req.bearer.empty()
          : req.url.ends_with("/v1/vfs/mounts") && req.bearer == peer.token, "unexpected request");
    return reply(req);
}
net::Response net::request_stream(const Request& req, StreamOptions opts)
{
    ++range_requests;
    check(req.url == "https://old/v1/vfs/read?mount=pictures&path=seed.txt" && req.method == "GET"
          && req.spki_sha256_hex == peer.tls_fp && req.bearer == peer.token && opts.range == "bytes=1-1",
          "wrong range request");
    check(opts.on_headers(206, "text/plain", 1, "bytes 1-1/3") && opts.on_body("b", 1), "range rejected");
    return net::Response{true, 206};
}
pm::node::PeerBook& pm::node::peer_book() { static PeerBook book; return book; }
bool pm::node::PeerBook::is_device_mount(std::string_view id) noexcept { return id == peer.id; }
std::optional<phone::Peer> pm::node::PeerBook::find_peer(std::string_view id) const
{ return id == peer.id ? std::optional(peer) : std::nullopt; }
void pm::node::PeerBook::drop_token_if_matches(std::string_view id, std::string_view token)
{ check(id == peer.id && token == peer.token, "wrong credential dropped"); ++drops; }
void pm::node::PeerBook::note_grant(std::string_view, int, const std::string&) {}
std::string pm::lan::token_fingerprint(std::string_view) { return {}; }
void logger::debug(const std::string&) {}
void logger::info(const std::string&) {}

int main(int argc, char** argv) try {
    const std::string which = argc == 2 ? argv[1] : "";
    if (which == "mounts") mounts();
    else if (which == "mount-timeout") mount_timeout();
    else if (which == "reads") concurrent_reads();
    else if (which == "negative") negative();
    else if (which == "budget") budget();
    else if (which == "changed") changed_routes();
    else if (which == "cancelled") cancelled_probe();
    else if (which == "waiters") waiters(false);
    else if (which == "exception") waiters(true);
    else if (which == "stale") stale();
    else throw std::runtime_error("unknown test");
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
