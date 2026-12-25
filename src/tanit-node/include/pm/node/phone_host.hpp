#pragma once

// Internal phone-host helpers. The folder listener owns the process socket,
// the profile, and the interfaces. Chat share calls these; JNI does not.

#include "lan/pair_store.hpp"
#include "pm/node/peer_listener.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace pm::node {

[[nodiscard]] bool phone_host_profile_ok(const std::string& profile_dir);
[[nodiscard]] std::filesystem::path phone_host_pair_file(const std::string& profile_dir);
[[nodiscard]] std::string phone_host_live_profile();
void phone_host_bind_profile_if_empty(const std::string& profile_dir);
[[nodiscard]] nlohmann::json phone_host_peer_json(const pm::lan::Peer& peer, const std::string& profile_dir);
[[nodiscard]] std::vector<LocalNetwork> phone_host_local_networks();
[[nodiscard]] std::vector<LocalNetwork> phone_host_ticket_networks();
void phone_host_note(bool warn, const std::string& line);
[[nodiscard]] std::mutex& phone_host_folder_mu();

struct PhoneHostGuestWindow {
    bool ok = false;
    std::string error;
    std::uint64_t ticket = 0;
    int port = 0;
    std::string pin;
    /// Guest secret for the open Share screen. Do not log it.
    std::string secret;
};

/// Opens a browser-guest ticket on the live listener. The secret is
/// plaintext for the one URL list. Callers must not log @p out.secret.
PhoneHostGuestWindow phone_host_open_guest_window(const std::string& profile_dir);

/// Re-reads port and pin when @p ticket is still the open guest window.
bool phone_host_guest_window_live(const std::string& profile_dir, std::uint64_t ticket, int& port,
                                  std::string& pin);

void phone_host_close_guest_window(std::uint64_t ticket);

/// Extends the open guest ticket. False when Share is no longer holding one.
bool phone_host_touch_guest_window(const std::string& profile_dir);

/// Binds the profile and mounts chat, guest pages, and live llm/tools features
/// on the next listener start. The folder host calls this; JNI does not.
void phone_chat_bind_listener(PeerListenerHost& host, const std::string& profile_dir);

} // namespace pm::node
