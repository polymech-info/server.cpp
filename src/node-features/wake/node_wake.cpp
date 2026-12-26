// Desktop node: Wake-on-LAN. The caller needs the wake grant. This process
// sends a local magic packet and, when asked, waits until a probe answers.

#include "pm/node/wake_routes.hpp"
#include "pm/node/lan_gate.hpp"
#include "pm/node/lan_routes.hpp"

#include "core/settings_store.hpp"
#include "json/json_utils.hpp"
#include "wake_lan.hpp"
#include "wake_start.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace media_cli {
namespace node_detail {
namespace {

std::mutex g_last_mu;
nlohmann::json g_last = nlohmann::json::object();

nlohmann::json adapters_json()
{
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& adapter : pm::node::wake::lan_adapters()) {
        rows.push_back({
            {"name", adapter.name},
            {"mac", adapter.mac},
            {"ip", adapter.ip},
            {"broadcast", adapter.broadcast},
            {"subnet", adapter.subnet},
        });
    }
    return rows;
}

void write_json(httplib::Response& res, const nlohmann::json& body, int status = 200)
{
    res.status = status;
    res.set_content(body.dump(), "application/json");
}

bool split_probe(std::string_view text, std::string& host, int& port, int fallback_port)
{
    host.clear();
    port = fallback_port;
    if (text.empty())
        return false;
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos) {
        host = std::string(text);
        return !host.empty();
    }
    host = std::string(text.substr(0, colon));
    const std::string port_text(text.substr(colon + 1));
    if (host.empty() || port_text.empty())
        return false;
    int value = 0;
    for (char c : port_text) {
        if (c < '0' || c > '9')
            return false;
        value = value * 10 + (c - '0');
        if (value > 65535)
            return false;
    }
    if (value < 1)
        return false;
    port = value;
    return true;
}

int clamp_wait(int wait_ms)
{
    if (wait_ms < 0)
        return 0;
    if (wait_ms > 60000)
        return 60000;
    return wait_ms;
}

bool parse_ipv4(std::string_view text, std::uint32_t& out)
{
    out = 0;
    if (text.empty())
        return false;
    int parts = 0;
    std::size_t pos = 0;
    while (pos < text.size() && parts < 4) {
        const auto dot = text.find('.', pos);
        const auto end = dot == std::string_view::npos ? text.size() : dot;
        if (end == pos || end - pos > 3)
            return false;
        int octet = 0;
        for (std::size_t i = pos; i < end; ++i) {
            const char c = text[i];
            if (c < '0' || c > '9')
                return false;
            octet = octet * 10 + (c - '0');
        }
        if (octet > 255)
            return false;
        out = (out << 8) | static_cast<std::uint32_t>(octet);
        ++parts;
        if (dot == std::string_view::npos) {
            pos = text.size();
            break;
        }
        pos = dot + 1;
        if (pos == text.size())
            return false;
    }
    return parts == 4 && pos == text.size();
}

bool is_allowed_remote_lan_ipv4(std::uint32_t ip)
{
    const std::uint32_t a = (ip >> 24) & 0xffu;
    const std::uint32_t b = (ip >> 16) & 0xffu;
    // RFC1918 private LANs: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if (a == 10u)
        return true;
    if (a == 172u && b >= 16u && b <= 31u)
        return true;
    if (a == 192u && b == 168u)
        return true;
    // Tailscale / CGNAT overlay: 100.64.0.0/10
    if (a == 100u && b >= 64u && b <= 127u)
        return true;
    return false;
}

struct ProbePlan {
    bool ok = false;
    std::string host;
    int port = 0;
    std::string error;
};

ProbePlan resolve_probe_target(std::string_view requested_host, int requested_port, int listen_port,
                               int public_port,
                               const std::vector<pm::node::wake::LanAdapter>& adapters)
{
    if (requested_port != listen_port && requested_port != public_port) {
        return {false, {}, 0, "probe port must match this node's port"};
    }
    bool local_probe = requested_host == "127.0.0.1" || requested_host == "localhost";
    for (const auto& adapter : adapters) {
        if (adapter.ip == requested_host) {
            local_probe = true;
            break;
        }
    }
    if (local_probe) {
        return {true, "127.0.0.1", listen_port, {}};
    }
    std::uint32_t ipv4 = 0;
    if (!parse_ipv4(requested_host, ipv4) || !is_allowed_remote_lan_ipv4(ipv4)) {
        return {false, {}, 0, "probe host must be a local LAN or Tailscale IPv4 address"};
    }
    const int target_port = requested_port == listen_port ? public_port : requested_port;
    return {true, std::string(requested_host), target_port, {}};
}

class WakeWaitSlot {
public:
    static constexpr int kMaxConcurrent = 2;

    WakeWaitSlot() = default;
    ~WakeWaitSlot() { release(); }
    WakeWaitSlot(const WakeWaitSlot&) = delete;
    WakeWaitSlot& operator=(const WakeWaitSlot&) = delete;

    bool try_acquire()
    {
        int cur = active().load(std::memory_order_relaxed);
        while (cur < kMaxConcurrent) {
            if (active().compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel)) {
                held_ = true;
                return true;
            }
        }
        return false;
    }

    void release()
    {
        if (held_) {
            active().fetch_sub(1, std::memory_order_acq_rel);
            held_ = false;
        }
    }

private:
    static std::atomic<int>& active()
    {
        static std::atomic<int> count{0};
        return count;
    }
    bool held_ = false;
};

std::string resolve_caller_install_dir(const httplib::Request& req)
{
    if (g_lan) {
        for (const auto& secret : request_secrets(req)) {
            lan::DeviceAuth dev;
            if (g_lan->authorize(secret, dev) && !dev.id.empty()) {
                const std::string bound = pm::node::wake::load_peer_install_dir(
                    media::settings::get_config_dir() / "lan", dev.id);
                if (!bound.empty())
                    return bound;
                // Legacy peer with `host.wake` granted before wake-install.json existed:
                // confine to this node's own installation directory.
                return pm::node::wake::resolve_current_install_dir();
            }
        }
    }
    if (machine_local_request(req))
        return pm::node::wake::resolve_current_install_dir();
    return {};
}

} // namespace

void register_wake_routes(httplib::Server& svr, const WakeAuthFn& require_v1_auth, int listen_port,
                          int lan_port)
{
    const int port = listen_port > 0 ? listen_port : 8092;
    const int public_port = lan_port > 0 ? lan_port : 8093;

    svr.Get("/v1/wake", [require_v1_auth, port, public_port](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json last;
        {
            std::lock_guard lock(g_last_mu);
            last = g_last;
        }
        const auto adapters = adapters_json();
        const auto tray = pm::node::wake::inspect_tray_status(resolve_caller_install_dir(req));
        nlohmann::json body{
            {"ok", true},
            {"port", port},
            {"lanPort", public_port},
            {"interfaces", adapters},
            {"tray",
             {
                 {"bound", tray.bound},
                 {"running", tray.running},
                 {"canStart", tray.can_start},
             }},
        };
        if (!adapters.empty()) {
            body["mac"] = adapters[0].value("mac", "");
            body["ip"] = adapters[0].value("ip", "");
            body["broadcast"] = adapters[0].value("broadcast", "");
            body["subnet"] = adapters[0].value("subnet", "");
        }
        if (!last.empty())
            body["last"] = last;
        write_json(res, body);
    });

    svr.Post("/v1/wake", [require_v1_auth, port, public_port](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = media::json::try_parse(req.body);
            if (!body.is_object()) {
                write_json(res, route_error("invalid JSON body"), 400);
                return;
            }
        }
        std::string mac = body.value("mac", std::string{});
        const auto adapters = pm::node::wake::lan_adapters();
        if (mac.empty() && !adapters.empty())
            mac = adapters.front().mac;
        if (mac.empty()) {
            write_json(res, route_error("no MAC address to wake"), 400);
            return;
        }
        const std::string broadcast = body.value("broadcast", std::string{});
        const int wait_ms = clamp_wait(body.value("waitMs", body.value("wait_ms", 0)));
        std::string probe_host = "127.0.0.1";
        int probe_port = port;
        if (body.contains("probe") && body["probe"].is_string()) {
            if (!split_probe(body["probe"].get<std::string>(), probe_host, probe_port, port)) {
                write_json(res, route_error("probe must be host or host:port"), 400);
                return;
            }
        }
        // HTTP binds loopback when LAN is on. A probe of this machine's LAN
        // address on the HTTP port would miss the listener. A remote probe of
        // another machine uses the public TLS port and is confined to private
        // LAN / Tailscale IPv4 addresses on this node's port so the route
        // cannot be used as an arbitrary internal port scanner.
        const auto plan = resolve_probe_target(probe_host, probe_port, port, public_port, adapters);
        if (!plan.ok) {
            write_json(res, route_error(plan.error), 400);
            return;
        }
        probe_host = plan.host;
        probe_port = plan.port;

        WakeWaitSlot wait_slot;
        if (wait_ms > 0 && !probe_host.empty() && !wait_slot.try_acquire()) {
            write_json(res, route_error("too many wake waits already in progress"), 429);
            return;
        }

        const auto sent = pm::node::wake::send_magic(mac, broadcast);
        nlohmann::json out{
            {"ok", sent.ok},
            {"sent", sent.ok},
            {"mac", sent.mac.empty() ? mac : sent.mac},
            {"broadcasts", sent.broadcasts},
            {"via", sent.via},
            {"waitMs", wait_ms},
            {"waitedMs", 0},
            {"state", sent.ok ? "sent" : "failed"},
        };
        if (!probe_host.empty())
            out["probe"] = probe_host + ":" + std::to_string(probe_port);
        if (!sent.ok) {
            out["error"] = sent.error;
            {
                std::lock_guard lock(g_last_mu);
                g_last = out;
            }
            write_json(res, out, 400);
            return;
        }

        if (wait_ms > 0 && !probe_host.empty()) {
            const auto started = std::chrono::steady_clock::now();
            bool awake = pm::node::wake::probe_tcp(probe_host, probe_port, 400);
            while (!awake) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - started)
                                         .count();
                if (elapsed >= wait_ms)
                    break;
                std::this_thread::sleep_for(std::chrono::milliseconds(400));
                const int slice = static_cast<int>(std::min<long long>(400, wait_ms - elapsed));
                awake = pm::node::wake::probe_tcp(probe_host, probe_port, slice);
            }
            const int waited = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                    std::chrono::steady_clock::now() - started)
                                                    .count());
            out["waitedMs"] = waited;
            if (awake) {
                out["state"] = "awake";
                out["ok"] = true;
            } else {
                out["state"] = "timeout";
                out["ok"] = false;
                out["error"] = "the probe did not answer before the timeout";
            }
        }

        {
            std::lock_guard lock(g_last_mu);
            g_last = out;
        }
        write_json(res, out, out.value("ok", false) ? 200 : 504);
    });

    svr.Post("/v1/wake/start", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = media::json::try_parse(req.body);
            if (!body.is_object()) {
                write_json(res, route_error("invalid JSON body"), 400);
                return;
            }
        }
        const int wait_ms = std::clamp(body.value("waitMs", body.value("wait_ms", 8000)), 0, 15000);
        const std::string install_dir = resolve_caller_install_dir(req);
        const auto started = pm::node::wake::start_bound_tray(install_dir, wait_ms);
        nlohmann::json out{
            {"ok", started.ok},
            {"state", started.state},
            {"waitedMs", started.waited_ms},
        };
        if (!started.error.empty())
            out["error"] = started.error;
        const int status = started.ok                        ? 200
                           : started.state == "not_bound"    ? 409
                           : started.state == "install_missing" ? 410
                           : started.state == "timeout"      ? 504
                                                             : 500;
        write_json(res, out, status);
    });
}

} // namespace node_detail
} // namespace media_cli
