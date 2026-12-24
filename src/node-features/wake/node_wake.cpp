// Desktop node: Wake-on-LAN. The caller needs the wake grant. This process
// sends a local magic packet and, when asked, waits until a probe answers.

#include "pm/node/wake_routes.hpp"
#include "pm/node/lan_routes.hpp"

#include "json/json_utils.hpp"
#include "wake_lan.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>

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
        nlohmann::json body{
            {"ok", true},
            {"port", port},
            {"lanPort", public_port},
            {"interfaces", adapters},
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
        // another machine uses the public TLS port.
        bool local_probe = probe_host == "127.0.0.1" || probe_host == "localhost";
        for (const auto& adapter : adapters) {
            if (adapter.ip == probe_host) {
                local_probe = true;
                break;
            }
        }
        if (local_probe) {
            probe_host = "127.0.0.1";
            probe_port = port;
        } else if (probe_port == port) {
            probe_port = public_port;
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
}

} // namespace node_detail
} // namespace media_cli
