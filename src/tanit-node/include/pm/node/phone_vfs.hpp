#pragma once

// Android host for the paired-peer listener (pm/node/peer_listener.hpp).
// This file is what JNI calls. It supplies the profile, the phone's name,
// and the interfaces. Pair rows and the grant check are shared C++.
//
// The socket lives in the app process. It is up while a folder bookmark is
// shared, a pairing window is open, or chat share starts it. A sleeping
// process is an offline peer. This is not a second daemon. Chat grants and
// the guest browser ticket are pm/node/phone_chat.hpp.

#include "lan/pair_store.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pm::node {

/// Profile and peer for one owner edit. Paths stay on this Android host type.
struct PhonePeerTarget {
    std::string profile_dir;
    std::string peer_id;
};

/// Folder grant plus the networks that may use it.
struct PeerGrantOptions {
    pm::lan::VfsGrant vfs = pm::lan::VfsGrant::Off;
    std::vector<std::string> networks;
};

/// Folder grant plus microphone, camera, and library search.
struct PeerAccessOptions {
    PeerGrantOptions grant;
    std::string audio = "off";
    std::string video = "off";
    std::string search = "off";
};

/// Outcome of one grant or access write. `json` is the peer row on success.
struct PeerUpdateResult {
    bool ok = false;
    std::string json;
    std::string err;

    explicit operator bool() const noexcept { return ok; }
};

struct PhoneVfsInfo {
    bool listening = false;
    int port = 0;
    std::string authority;
    /// SHA-256 of this listener's certificate. Empty until it is listening.
    std::string pin;
    std::string error;
};

/// Start the listener even when no folder is shared. Pairing uses this.
PhoneVfsInfo phone_vfs_listen(const std::string& profile_dir);

/// Start when a shared folder exists, stop when none do. Idempotent.
/// Starting grants nothing: a peer still needs a token, a network, and vfs on.
PhoneVfsInfo phone_vfs_sync(const std::string& profile_dir);

void phone_vfs_stop();

/// `uris` is a JSON array of `vfs://phone-<id>/<mount>` strings. Empty when
/// the listener is down.
PhoneVfsInfo phone_vfs_status(std::string& uris_json);

/// `{authority, peers, networks}` for the settings screen.
std::string phone_lan_state(const std::string& profile_dir);

/// Adds the row for a computer this phone is already paired with. @p key is
/// that computer's TLS fingerprint, or its address when it has none. The new
/// row grants nothing. @p json is the row.
bool phone_lan_ensure_peer(const std::string& profile_dir, const std::string& key,
                           const std::string& name, const std::string& tls_fp, std::string& json,
                           std::string& err);

/// The owner's edit. Grant-only writes keep audio, video, search, chat, and tools.
[[nodiscard]] PeerUpdateResult phone_lan_set_grant(const PhonePeerTarget& target,
                                                   const PeerGrantOptions& options);

/// Folder access plus microphone, video, and library search.
/// `audio` and `video` are `off`, `ask`, or `on`. `search` is `off`, `metadata`, `content`, or `ask`.
[[nodiscard]] PeerUpdateResult phone_lan_set_access(const PhonePeerTarget& target,
                                                    const PeerAccessOptions& options);

/// JNI text boundary. @p vfs is `off`, `read`, or `write`. @p networks_json is
/// a JSON array of `a.b.c.d/n`. Validation order matches the previous string API.
[[nodiscard]] PeerUpdateResult phone_lan_set_grant(const std::string& profile_dir, const std::string& id,
                                                   const std::string& vfs, const std::string& networks_json);

/// JNI text boundary for the full access write.
[[nodiscard]] PeerUpdateResult phone_lan_set_access(const std::string& profile_dir, const std::string& id,
                                                    const std::string& vfs, const std::string& networks_json,
                                                    const std::string& audio, const std::string& video,
                                                    const std::string& search);

/// Capability-generic owner edit matching desktop's `save_paired_device_access`.
/// @p payload_json accepts `{"capabilities": {"<id>": "<level>", ...}, "networks": [...], "expected_revision": N}`.
[[nodiscard]] PeerUpdateResult phone_lan_save_access(const std::string& profile_dir, const std::string& id,
                                                     const std::string& payload_json);

/// True when @p path is a real directory that may be published. The Tanit
/// profile and folders inside it may. A parent of the profile may not.
/// The check uses the canonical directory.
bool phone_folder_may_share(const std::string& profile_dir, const std::string& path, std::string& err);

/// Shares or unshares one folder in this profile's settings.json. A new folder
/// is not searchable. Other peers are not granted it.
bool phone_set_shared_folder(const std::string& profile_dir, const std::string& path,
                             const std::string& label, bool share, std::string& err);

/// Replaces one paired computer's folder list. @p mounts_json is a JSON array of
/// mount tokens. An empty array shares no folder. Other grants stay.
bool phone_lan_set_mounts(const std::string& profile_dir, const std::string& id,
                          const std::string& mounts_json, std::string& json, std::string& err);

/// Registers @p path when @p access is read or write and the folder is not
/// shared yet, then sets that peer's access to off, read, or write. Other
/// peers are not given a newly registered folder. Off does not unpublish it.
/// The Tanit profile may be shared. A parent of it may not.
bool phone_lan_grant_folder(const std::string& profile_dir, const std::string& id,
                            const std::string& path, const std::string& label, const std::string& access,
                            std::string& json, std::string& err);

bool phone_lan_revoke(const std::string& profile_dir, const std::string& id, std::string& err);

/// Display name on this phone. The id and the grants stay. A blank name is refused.
bool phone_lan_rename(const std::string& profile_dir, const std::string& id, const std::string& name,
                      std::string& json, std::string& err);

/// Deletes the pair row. A missing id succeeds so the card can go away.
bool phone_lan_forget(const std::string& profile_dir, const std::string& id, std::string& err);

/// Dial for a paired peer. Folder grants do not gate this: a computer
/// remembered from its QR is still the chat, folder, and audio dial.
/// `url` is the first candidate: last success, then on-link, then stored order.
/// `urls` is that order. A caller that cannot connect tries the next one and
/// reports the result with `phone_lan_note_dial`. An observed address is not
/// stored here.
/// @p json is `{url, urls, pin, token, name}`. Callers must not log @p json.
bool phone_lan_peer_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                         std::string& err);

/// Remembers that @p url connected. The pair file is not rewritten.
/// @p kind is empty, or the transport error. A fingerprint mismatch is not tried again.
void phone_lan_note_dial(const std::string& id, const std::string& url, bool ok,
                         const std::string& kind = {});

/// Dial for one paired computer.
/// An explicit id dials that peer. `lan-computer` reads the legacy server row.
/// An empty id dials the computer named on that row, or asks for a choice.
/// @p json is `{id, url, pin, token, name}`. Callers must not log @p json.
bool phone_lan_desktop_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                            std::string& err);

/// Lets a transfer reach the paired computer. Cleared when the run finishes.
void phone_lan_install_desktop_lookup(const std::string& profile_dir);
void phone_lan_clear_desktop_lookup();

/// Adds `https://` dial addresses to a paired row. The token stays.
/// @p urls_json is a JSON array of URL strings.
bool phone_lan_add_dial_urls(const std::string& profile_dir, const std::string& id,
                             const std::string& urls_json, std::string& err);

/// A revoked computer becomes paired again, with nothing granted.
bool phone_lan_repair(const std::string& profile_dir, const std::string& id, std::string& err);

/// The body this phone posts to that computer. `rotate` adds a new token.
bool phone_lan_announce(const std::string& profile_dir, const std::string& id, const std::string& name,
                        bool rotate, std::string& json, std::string& err);

/// Opens a pairing window and returns the QR modules plus the `tanit://pair`
/// link. The link is for the person at the phone to copy. Callers must not log it.
/// An empty @p host uses Wi‑Fi, then the first other non-mobile address.
/// A non-empty @p host must be one of those addresses.
std::string phone_lan_open_ticket(const std::string& profile_dir, const std::string& name,
                                  const std::string& host = "");

/// Closes the pairing window only when @p ticket is the one still open.
void phone_lan_close_ticket(std::uint64_t ticket);

/// Stores the other phone on this phone's pair file. @p token is the `tn1_`
/// plaintext and is wrapped before it is written. The row grants nothing.
bool phone_lan_remember_peer(const std::string& profile_dir, const std::string& id,
                             const std::string& name, const std::string& tls_fp,
                             const std::string& url, const std::string& token, std::string& err);

/// What this phone adds to a confirm when it is itself listening: its dial
/// address, its pin, and a freshly minted return token. `listen` is empty when
/// this phone is not listening, and the caller then omits the mutual fields.
/// The token is plaintext for the one POST. Callers must not log the result.
std::string phone_lan_pair_offer(const std::string& profile_dir);

/// Stores the listener the way `phone_lan_remember_peer` does, and records the
/// hash of @p inbound so this phone accepts that token when the listener dials
/// back. @p inbound is the return token this phone already sent. Neither
/// plaintext is written. The row grants nothing.
bool phone_lan_remember_mutual(const std::string& profile_dir, const std::string& id,
                               const std::string& name, const std::string& tls_fp,
                               const std::string& url, const std::string& token,
                               const std::string& inbound, std::string& err);

} // namespace pm::node
