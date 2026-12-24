#pragma once

// Local Wake-on-LAN helpers for the node. Magic packet, MAC parse, and the
// LAN adapters that can actually carry a broadcast. No Tailnet relay.

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node::wake {

inline constexpr std::size_t k_magic_len = 102;
inline constexpr std::uint16_t k_wol_port = 9;

struct LanAdapter {
    std::string name;
    std::string mac;
    std::string ip;
    std::string broadcast;
    std::string subnet;
};

struct SendReport {
    bool ok = false;
    std::string mac;
    std::vector<std::string> broadcasts;
    std::string via;
    std::string error;
};

[[nodiscard]] bool parse_mac(std::string_view raw, std::array<std::uint8_t, 6>& out);
[[nodiscard]] std::string format_mac(const std::array<std::uint8_t, 6>& bytes);
[[nodiscard]] bool build_magic(std::string_view mac, std::array<std::uint8_t, k_magic_len>& out);

[[nodiscard]] std::vector<LanAdapter> lan_adapters();
[[nodiscard]] SendReport send_magic(std::string_view mac, std::string_view broadcast = {});

/// TCP connect to host:port. True when the peer accepts before @p timeout_ms.
[[nodiscard]] bool probe_tcp(std::string_view host, int port, int timeout_ms);

} // namespace pm::node::wake
