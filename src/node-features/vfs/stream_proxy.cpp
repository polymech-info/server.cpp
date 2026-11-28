#include "pm/node/phone_stream_proxy.hpp"

#include "logging/logger.h"
#include "pm/node/phone_vfs_client.hpp"
#include <pm/commons/net/http_client.hpp>

#include <httplib.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <limits>
#include <memory>
#include <mutex>
#include <random>
#include <string_view>
#include <thread>
#include <unordered_map>

namespace pm::vfs::phone {
namespace {

struct Ticket {
    std::string device;
    std::string mount;
    std::string rel;
    std::string base;
    std::string bearer;
    std::string pin;
    std::string mime;
    std::string leaf;
    std::uint64_t expected_size = 0;
};

struct ProxyState {
    std::mutex mu;
    std::unordered_map<std::string, Ticket> tickets;
    std::unique_ptr<httplib::Server> server;
    std::thread thread;
    int port = 0;
    std::atomic<bool> ready{false};
};

ProxyState& state()
{
    static ProxyState s;
    return s;
}

std::string make_ticket_id()
{
    static thread_local std::mt19937_64 rng{
        static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count())};
    std::uniform_int_distribution<std::uint64_t> dist;
    char buf[33];
    const auto a = dist(rng);
    const auto b = dist(rng);
    std::snprintf(
        buf,
        sizeof(buf),
        "%016llx%016llx",
        static_cast<unsigned long long>(a),
        static_cast<unsigned long long>(b));
    return buf;
}

[[nodiscard]] bool path_char_unreserved(unsigned char c) noexcept
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
           || c == '_' || c == '.' || c == '~';
}

[[nodiscard]] std::string percent_encode_path_segment(std::string_view s)
{
    static constexpr char k_hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (path_char_unreserved(c))
            out.push_back(static_cast<char>(c));
        else {
            out.push_back('%');
            out.push_back(k_hex[(c >> 4) & 0x0F]);
            out.push_back(k_hex[c & 0x0F]);
        }
    }
    return out;
}

std::string read_path_for(const Ticket& ticket)
{
    std::string path = "/v1/vfs/read";
    path = detail::append_query_param(path, "mount", ticket.mount);
    path = detail::append_query_param(path, "path", ticket.rel);
    return path;
}

/// Parse `bytes START-END/TOTAL` or `bytes START-END/*`.
[[nodiscard]] bool parse_content_range(
    std::string_view text,
    std::uint64_t& start,
    std::uint64_t& end,
    std::uint64_t& total,
    bool& total_known)
{
    total_known = false;
    total = 0;
    start = 0;
    end = 0;
    if (text.rfind("bytes ", 0) != 0)
        return false;
    text.remove_prefix(6);
    const auto slash = text.find('/');
    if (slash == std::string_view::npos)
        return false;
    const auto dash = text.find('-');
    if (dash == std::string_view::npos || dash >= slash)
        return false;
    try {
        start = std::stoull(std::string(text.substr(0, dash)));
        end = std::stoull(std::string(text.substr(dash + 1, slash - dash - 1)));
        const auto total_text = text.substr(slash + 1);
        if (total_text == "*")
            return end >= start;
        total = std::stoull(std::string(total_text));
        total_known = true;
        return end >= start;
    } catch (...) {
        return false;
    }
}

bool phone_get_stream(
    const Ticket& ticket,
    std::uint64_t from,
    std::uint64_t to,
    httplib::DataSink& sink)
{
    if (to < from)
        return false;
    const std::string range =
        "bytes=" + std::to_string(from) + "-" + std::to_string(to);
    const std::uint64_t want = to - from + 1;

    pm::commons::net::Request req;
    req.method = "GET";
    req.url = detail::join_origin_path(ticket.base, read_path_for(ticket));
    req.bearer = ticket.bearer;
    req.spki_sha256_hex = ticket.pin;
    req.timeout_ms = 0;
    // Cap so a phone that ignores Range cannot dump the whole file into MPV.
    req.max_bytes = want;

    pm::commons::net::StreamOptions opts;
    opts.range = range;
    opts.on_headers =
        [from, to, want, expected = ticket.expected_size](
            long status,
            const std::string& /*content_type*/,
            std::uint64_t content_length,
            const std::string& content_range) -> bool {
            const bool full_as_200 =
                status == 200 && from == 0 && expected > 0 && to + 1 == expected;
            if (status != 206 && !full_as_200) {
                logger::warn(
                    std::string("[phone-vfs] GET-STREAM expected 206 got ")
                    + std::to_string(status)
                    + " range=bytes=" + std::to_string(from) + "-"
                    + std::to_string(to));
                return false;
            }
            if (status == 206) {
                std::uint64_t cr_start = 0;
                std::uint64_t cr_end = 0;
                std::uint64_t cr_total = 0;
                bool total_known = false;
                if (!parse_content_range(
                        content_range, cr_start, cr_end, cr_total, total_known)) {
                    logger::warn(
                        std::string("[phone-vfs] GET-STREAM missing Content-Range: ")
                        + content_range);
                    return false;
                }
                if (cr_start != from || cr_end != to) {
                    logger::warn(
                        std::string("[phone-vfs] GET-STREAM Content-Range mismatch got ")
                        + content_range + " want bytes=" + std::to_string(from) + "-"
                        + std::to_string(to));
                    return false;
                }
                if (total_known && expected > 0 && cr_total != expected) {
                    logger::warn(
                        std::string("[phone-vfs] GET-STREAM Content-Range total=")
                        + std::to_string(cr_total)
                        + " ticket=" + std::to_string(expected));
                    return false;
                }
            }
            if (content_length > 0 && content_length != want) {
                logger::warn(
                    std::string("[phone-vfs] GET-STREAM Content-Length=")
                    + std::to_string(content_length)
                    + " want=" + std::to_string(want));
                return false;
            }
            return true;
        };
    opts.on_body = [&sink](const char* data, std::size_t n) {
        return sink.write(data, n);
    };

    logger::trace(std::string("[phone-vfs] GET-STREAM ") + req.url + " range=" + range);
    const auto resp = pm::commons::net::request_stream(req, std::move(opts));
    if (!resp.ok) {
        // MPV closes the loopback socket on scrub; curl then reports abort.
        const bool cancelled =
            resp.code == "ECANCEL"
            || resp.error.find("abort") != std::string::npos
            || resp.error.find("cancel") != std::string::npos;
        if (cancelled) {
            logger::trace(
                std::string("[phone-vfs] GET-STREAM cancelled range=") + range);
        } else {
            logger::warn(
                std::string("[phone-vfs] GET-STREAM failed")
                + (resp.error.empty() ? std::string{} : " err=" + resp.error)
                + " http=" + std::to_string(resp.status));
        }
        return false;
    }
    return true;
}

bool ensure_proxy(std::string& err)
{
    auto& st = state();
    if (st.ready.load(std::memory_order_acquire) && st.port > 0)
        return true;
    std::lock_guard lock(st.mu);
    if (st.ready.load(std::memory_order_relaxed) && st.port > 0)
        return true;
    if (st.server) {
        err = "Phone stream proxy is starting.";
        return false;
    }
    st.server = std::make_unique<httplib::Server>();
    auto* svr = st.server.get();

    auto resolve = [](const httplib::Request& req, Ticket& ticket) -> bool {
        const std::string id = req.matches.size() > 1 ? req.matches[1].str() : std::string{};
        std::lock_guard lock(state().mu);
        const auto it = state().tickets.find(id);
        if (it == state().tickets.end())
            return false;
        ticket = it->second;
        return true;
    };

    svr->Get(R"(/s/([^/]+)/(.*))", [resolve](const httplib::Request& req, httplib::Response& res) {
        Ticket ticket;
        if (!resolve(req, ticket)) {
            res.status = 404;
            res.set_content("unknown stream", "text/plain");
            return;
        }
        if (ticket.expected_size == 0) {
            res.status = 500;
            res.set_content("stream size unknown", "text/plain");
            return;
        }
        if (ticket.expected_size
            > static_cast<std::uint64_t>((std::numeric_limits<size_t>::max)())) {
            res.status = 413;
            res.set_content("file too large", "text/plain");
            return;
        }

        const std::string mime =
            ticket.mime.empty() ? "application/octet-stream" : ticket.mime;
        res.set_header("Accept-Ranges", "bytes");
        res.set_header("Cache-Control", "no-store");
        // Leave status unset (-1). httplib turns a Range header into 206 and
        // passes absolute offsets into the provider — do not pre-slice here.
        // Stream the provider window in one phone GET. 4K (~60 Mbps) starves
        // if every few MiB pays a new TLS/Range RTT; sink.write failing on
        // scrub still aborts curl promptly.
        res.set_content_provider(
            static_cast<size_t>(ticket.expected_size),
            mime,
            [ticket](size_t offset, size_t length, httplib::DataSink& sink) {
                if (length == 0)
                    return true;
                if (static_cast<std::uint64_t>(offset) >= ticket.expected_size)
                    return false;
                if (sink.is_writable && !sink.is_writable())
                    return false;
                const std::uint64_t from = offset;
                std::uint64_t to = from + length - 1;
                if (to >= ticket.expected_size)
                    to = ticket.expected_size - 1;
                return phone_get_stream(ticket, from, to, sink);
            });
    });

    // cpp-httplib answers HEAD for Get routes without a body.

    int bound = 0;
    for (int port = 17890; port < 17990; ++port) {
        if (svr->bind_to_port("127.0.0.1", port)) {
            bound = port;
            break;
        }
    }
    if (bound == 0) {
        st.server.reset();
        err = "Could not bind the phone stream proxy.";
        return false;
    }
    st.port = bound;
    st.thread = std::thread([svr]() {
        logger::info(
            std::string("[phone-vfs] stream proxy listen 127.0.0.1:")
            + std::to_string(state().port));
        svr->listen_after_bind();
    });
    st.thread.detach();
    st.ready.store(true, std::memory_order_release);
    return true;
}

} // namespace

StreamOpen open_stream(
    std::string_view device,
    std::string_view browse_path,
    std::uint64_t expected_size,
    std::string_view mime)
{
    StreamOpen out;
    std::string mount;
    std::string rel;
    if (!split(device, browse_path, mount, rel) || rel.empty()) {
        out.err = "Phone stream needs a file inside a shared folder.";
        return out;
    }
    const auto peer = detail::find_peer(device);
    if (!peer) {
        out.err = "This phone is not sharing its folders with this computer.";
        return out;
    }
    if (peer->token.empty()) {
        out.err = "This phone has not sent this computer a key yet. Open Tanit on the phone.";
        return out;
    }
    std::string base;
    if (!detail::route_for(*peer, base, out.err))
        return out;
    if (!ensure_proxy(out.err))
        return out;

    std::uint64_t size = expected_size;
    if (size == 0) {
        const auto st = stat(device, browse_path);
        if (!st.ok || !st.exists || st.is_dir || st.size == 0) {
            out.err = st.err.empty()
                ? "Could not determine the remote file size for seeking."
                : st.err;
            return out;
        }
        size = st.size;
    }

    std::string leaf = rel;
    const auto slash = leaf.find_last_of('/');
    if (slash != std::string::npos)
        leaf = leaf.substr(slash + 1);
    if (leaf.empty())
        leaf = "media.bin";

    Ticket ticket;
    ticket.device = std::string(device);
    ticket.mount = std::move(mount);
    ticket.rel = std::move(rel);
    ticket.base = std::move(base);
    ticket.bearer = peer->token;
    ticket.pin = peer->tls_fp;
    ticket.mime = std::string(mime);
    ticket.leaf = leaf;
    ticket.expected_size = size;

    const std::string id = make_ticket_id();
    {
        std::lock_guard lock(state().mu);
        state().tickets[id] = std::move(ticket);
    }
    out.ok = true;
    out.url = "http://127.0.0.1:" + std::to_string(state().port) + "/s/" + id + "/"
        + percent_encode_path_segment(leaf);
    logger::info(
        std::string("[phone-vfs] stream open ") + out.url + " size=" + std::to_string(size));
    return out;
}

} // namespace pm::vfs::phone
