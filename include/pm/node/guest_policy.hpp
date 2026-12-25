#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace pm::node::chat {

/// Single source of truth for browser guest pairing and chat allowlist rules.
/// Replaces scattered `"web-"`, `3600`, `"basic"`, and route allowlist literals.
struct GuestPolicy {
    std::string id_prefix = "web-";
    std::size_t min_id_len = 5;
    std::size_t max_id_len = 64;
    std::int64_t default_lifetime_sec = 3600;
    std::string default_preset_id = "basic";
    std::string tools_preset_id = "full";

    [[nodiscard]] bool is_guest_id(std::string_view peer_id) const noexcept;
    [[nodiscard]] bool is_allowed_v1_route(std::string_view method, std::string_view path) const noexcept;
    [[nodiscard]] std::string default_preset_for(bool tools_enabled) const;
};

[[nodiscard]] const GuestPolicy& default_guest_policy() noexcept;

} // namespace pm::node::chat
