#pragma once

// Android host for chat share on the paired-peer listener.
// JNI calls this file for chat grants, share presets, pause, and the guest
// browser ticket. Folder grants stay on phone_vfs.hpp.
//
// The listener itself is started by phone_vfs_listen. Chat share uses that
// same socket.

#include <cstdint>
#include <string>

namespace pm::node {

/// Chat and tools for one paired computer. `chat` and `tools` are `off`, `ask`, or `on`.
/// `until` is unix seconds, 0 = forever, negative = leave the stored lifetime.
/// Turning chat on resumes a paused chat share. Folder grants stay.
bool phone_lan_set_chat(const std::string& profile_dir, const std::string& id, const std::string& chat,
                        const std::string& tools, std::int64_t until, int idle_sec, std::string& json,
                        std::string& err);

/// Catalog of guest share presets. `{presets:[...]}`.
std::string phone_lan_share_presets(const std::string& profile_dir);

/// Replaces the catalog from `{presets:[...]}`. An empty list restores the builtins.
bool phone_lan_save_share_presets(const std::string& profile_dir, const std::string& json, std::string& err);

/// Assigns a share preset to one peer and turns Chat on for that preset.
/// `off` turns Chat and tools off. Guests also receive the share networks.
bool phone_lan_set_share_preset(const std::string& profile_dir, const std::string& id,
                                const std::string& preset_id, std::string& json, std::string& err);

/// `{paused, live, peers}` for Home and the sharing notification.
std::string phone_chat_share_json(const std::string& profile_dir);

/// Pause keeps the pair and the chat grants. Resume turns serving back on.
bool phone_chat_share_set_paused(const std::string& profile_dir, bool paused, std::string& err);

/// Opens a pairing window and returns one HTTPS `/pair` URL per reachable
/// address, including loopback for USB debugging. Callers must not log it.
/// A phone with only loopback still gets a ticket.
std::string phone_lan_open_guest_share(const std::string& profile_dir, const std::string& name);

/// Paired clients under each guest address, plus those with no matching
/// network yet. Does not open a pairing window and does not return URLs.
std::string phone_lan_guest_clients(const std::string& profile_dir);

} // namespace pm::node
