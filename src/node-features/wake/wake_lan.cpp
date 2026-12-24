#include "wake_lan.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace pm::node::wake {
namespace {

int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

bool mac_usable(const std::array<std::uint8_t, 6>& bytes)
{
    bool zero = true;
    bool ff = true;
    for (std::uint8_t b : bytes) {
        if (b != 0)
            zero = false;
        if (b != 0xFF)
            ff = false;
    }
    if (zero || ff)
        return false;
    return (bytes[0] & 0x01u) == 0;
}

std::string lower_ascii(std::string_view text)
{
    std::string out(text.size(), '\0');
    std::transform(text.begin(), text.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool excluded_adapter(std::string_view name)
{
    const std::string lower = lower_ascii(name);
    static constexpr const char* k_skip[] = {
        "tailscale", "wintun", "wireguard", "zerotier", "tap-windows", "virtualbox",
        "vmware",    "hyper-v", "vethernet", "loopback",  "teredo",     "isatap",
        "6to4",      "bluetooth", "wsl",
    };
    for (const char* needle : k_skip) {
        if (lower.find(needle) != std::string::npos)
            return true;
    }
    return false;
}

bool parse_ipv4(std::string_view ip, std::uint32_t& host)
{
    if (ip.empty() || ip.size() > 15)
        return false;
    char buf[16]{};
    std::memcpy(buf, ip.data(), ip.size());
    in_addr addr{};
    if (::inet_pton(AF_INET, buf, &addr) != 1)
        return false;
    host = ntohl(addr.s_addr);
    return true;
}

std::string format_ipv4(std::uint32_t host)
{
    in_addr addr{};
    addr.s_addr = htonl(host);
    char buf[INET_ADDRSTRLEN]{};
    return ::inet_ntop(AF_INET, &addr, buf, sizeof(buf)) ? std::string(buf) : std::string();
}

bool lan_ipv4(std::uint32_t host)
{
    const std::uint32_t a = host >> 24;
    const std::uint32_t b = (host >> 16) & 0xFFu;
    if (a == 0 || a == 127 || (a == 169 && b == 254))
        return false;
    if (a == 100 && b >= 64 && b <= 127)
        return false;
    return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168);
}

bool allowed_broadcast(std::string_view ip, const std::vector<LanAdapter>& adapters)
{
    if (ip == "255.255.255.255")
        return true;
    std::uint32_t host = 0;
    if (!parse_ipv4(ip, host) || host == 0 || (host >> 24) == 127)
        return false;
    for (const auto& adapter : adapters) {
        if (adapter.broadcast == ip)
            return true;
    }
    return false;
}

#if defined(_WIN32)
struct WsaOnce {
    WsaOnce()
    {
        WSADATA data{};
        WSAStartup(MAKEWORD(2, 2), &data);
    }
};

void ensure_wsa()
{
    static WsaOnce once;
    (void)once;
}

std::string wide_utf8(const wchar_t* text)
{
    if (!text || !text[0])
        return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1)
        return {};
    std::string out(static_cast<std::size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), n, nullptr, nullptr);
    return out;
}
#endif

bool send_udp(std::string_view dest, const std::array<std::uint8_t, k_magic_len>& packet, std::string& err)
{
#if defined(_WIN32)
    ensure_wsa();
    SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        err = "could not open a UDP socket";
        return false;
    }
    BOOL yes = TRUE;
    if (::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&yes), sizeof(yes))
        != 0) {
        ::closesocket(sock);
        err = "could not enable UDP broadcast";
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(k_wol_port);
    char host[16]{};
    if (dest.size() >= sizeof(host)) {
        ::closesocket(sock);
        err = "broadcast address is not valid";
        return false;
    }
    std::memcpy(host, dest.data(), dest.size());
    if (::inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        ::closesocket(sock);
        err = "broadcast address is not valid";
        return false;
    }
    const int sent = ::sendto(sock, reinterpret_cast<const char*>(packet.data()),
                              static_cast<int>(packet.size()), 0, reinterpret_cast<sockaddr*>(&addr),
                              sizeof(addr));
    ::closesocket(sock);
    if (sent != static_cast<int>(packet.size())) {
        err = "UDP send failed";
        return false;
    }
    return true;
#else
    const int sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        err = "could not open a UDP socket";
        return false;
    }
    int yes = 1;
    if (::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes)) != 0) {
        ::close(sock);
        err = "could not enable UDP broadcast";
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(k_wol_port);
    char host[16]{};
    if (dest.size() >= sizeof(host) || ::inet_pton(AF_INET, std::string(dest).c_str(), &addr.sin_addr) != 1) {
        ::close(sock);
        err = "broadcast address is not valid";
        return false;
    }
    const auto sent = ::sendto(sock, packet.data(), packet.size(), 0, reinterpret_cast<sockaddr*>(&addr),
                               sizeof(addr));
    ::close(sock);
    if (sent != static_cast<ssize_t>(packet.size())) {
        err = "UDP send failed";
        return false;
    }
    return true;
#endif
}

} // namespace

bool parse_mac(std::string_view raw, std::array<std::uint8_t, 6>& out)
{
    std::string hex;
    hex.reserve(12);
    for (char c : raw) {
        if (c == ':' || c == '-' || c == '.' || c == ' ')
            continue;
        if (hex_nibble(c) < 0)
            return false;
        hex.push_back(c);
    }
    if (hex.size() != 12)
        return false;
    std::array<std::uint8_t, 6> bytes{};
    for (int i = 0; i < 6; ++i) {
        const int hi = hex_nibble(hex[static_cast<std::size_t>(i * 2)]);
        const int lo = hex_nibble(hex[static_cast<std::size_t>(i * 2 + 1)]);
        bytes[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    if (!mac_usable(bytes))
        return false;
    out = bytes;
    return true;
}

std::string format_mac(const std::array<std::uint8_t, 6>& bytes)
{
    char buf[18]{};
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", bytes[0], bytes[1], bytes[2],
                  bytes[3], bytes[4], bytes[5]);
    return std::string(buf, 17);
}

bool build_magic(std::string_view mac, std::array<std::uint8_t, k_magic_len>& out)
{
    std::array<std::uint8_t, 6> bytes{};
    if (!parse_mac(mac, bytes))
        return false;
    std::fill_n(out.data(), 6, static_cast<std::uint8_t>(0xFF));
    for (int r = 0; r < 16; ++r)
        std::memcpy(out.data() + 6 + r * 6, bytes.data(), 6);
    return true;
}

std::vector<LanAdapter> lan_adapters()
{
    std::vector<LanAdapter> found;
#if defined(_WIN32)
    ensure_wsa();
    ULONG bytes = 16 * 1024;
    std::vector<unsigned char> buf(bytes);
    auto* list = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr, list, &bytes);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bytes);
        list = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr, list, &bytes);
    }
    if (rc != NO_ERROR)
        return found;
    for (auto* adapter = list; adapter; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp || adapter->PhysicalAddressLength != 6)
            continue;
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || adapter->IfType == IF_TYPE_TUNNEL)
            continue;
        std::array<std::uint8_t, 6> mac{};
        std::memcpy(mac.data(), adapter->PhysicalAddress, 6);
        if (!mac_usable(mac))
            continue;
        const std::string name = wide_utf8(adapter->FriendlyName);
        const std::string desc = wide_utf8(adapter->Description);
        if (excluded_adapter(name) || excluded_adapter(desc))
            continue;
        for (auto* uni = adapter->FirstUnicastAddress; uni; uni = uni->Next) {
            if (!uni->Address.lpSockaddr || uni->Address.lpSockaddr->sa_family != AF_INET)
                continue;
            const auto* sin = reinterpret_cast<sockaddr_in*>(uni->Address.lpSockaddr);
            const std::uint32_t ip = ntohl(sin->sin_addr.s_addr);
            if (!lan_ipv4(ip))
                continue;
            const UINT8 prefix = uni->OnLinkPrefixLength;
            if (prefix < 1 || prefix > 30)
                continue;
            const std::uint32_t mask = ~0u << (32u - prefix);
            LanAdapter row;
            row.name = name.empty() ? desc : name;
            row.mac = format_mac(mac);
            row.ip = format_ipv4(ip);
            row.broadcast = format_ipv4((ip & mask) | ~mask);
            row.subnet = format_ipv4(ip & mask) + "/" + std::to_string(prefix);
            found.push_back(std::move(row));
            break;
        }
    }
#endif
    return found;
}

SendReport send_magic(std::string_view mac, std::string_view broadcast)
{
    SendReport report;
    std::array<std::uint8_t, 6> bytes{};
    if (!parse_mac(mac, bytes)) {
        report.error = "MAC address is not valid";
        return report;
    }
    report.mac = format_mac(bytes);
    std::array<std::uint8_t, k_magic_len> packet{};
    if (!build_magic(report.mac, packet)) {
        report.error = "could not build the magic packet";
        return report;
    }
    const auto adapters = lan_adapters();
    std::vector<std::string> dests;
    if (!broadcast.empty()) {
        if (!allowed_broadcast(broadcast, adapters)) {
            report.error = "broadcast must be a local LAN address or 255.255.255.255";
            return report;
        }
        dests.emplace_back(broadcast);
    } else {
        for (const auto& adapter : adapters) {
            if (!adapter.broadcast.empty()
                && std::find(dests.begin(), dests.end(), adapter.broadcast) == dests.end())
                dests.push_back(adapter.broadcast);
        }
        dests.emplace_back("255.255.255.255");
    }
    std::string last_err;
    for (const auto& dest : dests) {
        std::string err;
        if (send_udp(dest, packet, err))
            report.broadcasts.push_back(dest);
        else
            last_err = err;
    }
    if (report.broadcasts.empty()) {
        report.error = last_err.empty() ? "no LAN adapter could send the packet" : last_err;
        return report;
    }
    report.ok = true;
    report.via = "udp/9";
    return report;
}

bool probe_tcp(std::string_view host, int port, int timeout_ms)
{
    if (host.empty() || port < 1 || port > 65535 || timeout_ms < 1)
        return false;
#if defined(_WIN32)
    ensure_wsa();
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
        return false;
    u_long nonblock = 1;
    ioctlsocket(sock, FIONBIO, &nonblock);
#else
    const int sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0)
        return false;
    const int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    char name[64]{};
    if (host.size() >= sizeof(name)) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }
    std::memcpy(name, host.data(), host.size());
    if (::inet_pton(AF_INET, name, &addr.sin_addr) != 1) {
#if defined(_WIN32)
        closesocket(sock);
#else
        close(sock);
#endif
        return false;
    }
    const int rc = ::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    bool ok = rc == 0;
    if (!ok) {
#if defined(_WIN32)
        const int pending = WSAGetLastError() == WSAEWOULDBLOCK;
#else
        const int pending = errno == EINPROGRESS;
#endif
        if (pending) {
            fd_set write;
            FD_ZERO(&write);
            FD_SET(sock, &write);
            timeval tv{};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            if (::select(static_cast<int>(sock) + 1, nullptr, &write, nullptr, &tv) > 0) {
                int err = 0;
#if defined(_WIN32)
                int len = sizeof(err);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
#else
                socklen_t len = sizeof(err);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len);
#endif
                ok = err == 0;
            }
        }
    }
#if defined(_WIN32)
    closesocket(sock);
#else
    close(sock);
#endif
    return ok;
}

} // namespace pm::node::wake
