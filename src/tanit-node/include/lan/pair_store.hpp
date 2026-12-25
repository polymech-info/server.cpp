#pragma once

// Pair rows for one device, and the grant check a listener runs per request.
//
// One row is one peer. `allow_peer` is what this device allows that peer to
// use on this device. This file is the authority for that. The token proves
// who the peer is. It does not carry the grant. `dial_token`, `urls`, and
// `tls_fp` are the other direction: how this device calls that peer.
//
// Version 4 stores `allow_peer` as a capability map. Each known capability
// is `revision` plus `rules`. A rule's level is `off`, `ask`, `read`,
// `write`, `metadata`, `content`, or `use`. There is no capability `level`.
//
//   "allow_peer": {
//     "vfs":           { "revision": 4, "rules": [
//                          { "level": "read",
//                            "conditions": { "networks": ["192.168.1.0/24"] } } ] },
//     "audio.capture": { "revision": 2, "rules": [ { "level": "use" } ] },
//     "video.capture": { ... }, "chat.turn": { ... }, "tools.call": { ... },
//     "some.future":   { ... }   // kept unchanged, never authorized here
//   }
//
// Each capability has its own revision. The row also keeps one generation
// (`allow_peer_revision`) that orders whole documents. Enforcement and
// session cancellation watch the capability revision they consume.
//
// Only the device that owns the file edits it. No route calls the edit
// functions. A new row grants nothing: every capability is off and no
// network is named.
//
// The file is read on every authorize, so an edit applies to the next
// request. A write is a temp file and a rename.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace pm::lan {

/// Capability ids this build interprets. Ids are protocol.
inline constexpr const char* k_cap_vfs = "vfs";
inline constexpr const char* k_cap_audio_capture = "audio.capture";
inline constexpr const char* k_cap_video_capture = "video.capture";
inline constexpr const char* k_cap_chat_turn = "chat.turn";
inline constexpr const char* k_cap_tools_call = "tools.call";
/// `search`. Levels are `off`, `metadata` (titles and excerpts), and `content`
/// (also open a library artifact). VFS read stays a separate capability.
inline constexpr const char* k_cap_search = "search";
/// Local Wake-on-LAN. Levels are `off`, `ask`, or `use`.
inline constexpr const char* k_cap_host_wake = "host.wake";

/// Registered ids with no route behind them yet. They are stored and returned
/// unchanged (in `Grant::unknown_capabilities`), and `grant_authorize` answers
/// `Decision::Unsupported` for them whatever level the file says. They turn on
/// when the route that consumes them is registered and the Grant models them.
inline constexpr const char* k_cap_audio_playback = "audio.playback";
inline constexpr const char* k_cap_video_control = "video.control";
inline constexpr const char* k_cap_chat_realtime = "chat.realtime";
inline constexpr const char* k_cap_speech_stt = "speech.stt";
inline constexpr const char* k_cap_speech_tts = "speech.tts";
inline constexpr const char* k_cap_host_open = "host.open";

enum class Trust { Verifying, Paired, Revoked };
enum class VfsGrant { Off, Read, Write };

[[nodiscard]] const char* trust_name(Trust trust) noexcept;
[[nodiscard]] const char* vfs_grant_name(VfsGrant grant) noexcept;

/// First 8 hex digits of SHA-256(`token`). Empty when `token` is empty.
/// Long enough to compare two stores, short enough to log.
[[nodiscard]] std::string token_fingerprint(std::string_view token);
[[nodiscard]] bool parse_vfs_grant(std::string_view text, VfsGrant& out) noexcept;

/// What this device allows one peer. Serialized as `allow_peer`.
struct Grant {
    /// Generation of the whole document. Counts local edits. The order of two
    /// grants is this number, not a clock. Live guards use the per-capability
    /// revisions below.
    int revision = 1;
    /// `vfs` capability. Its revision moves when vfs or networks change.
    VfsGrant vfs = VfsGrant::Off;
    /// `vfs` file says `level=ask`. `vfs` stays Off: ask is never use. A local
    /// consent decision (not built yet) is what would turn one operation on.
    bool vfs_ask = false;
    /// `on`, `off`, or `ask`. `audio.capture`, `video.capture`, `chat.turn`,
    /// `tools.call`. `ask` is stored and returned, and never authorizes by
    /// itself (`grant_authorize` answers `Decision::Ask`). Nothing reads `ask`
    /// as `on`. A files scope is `vfs`, not one of these.
    std::string audio = "off";
    std::string video = "off";
    std::string chat = "off";
    std::string tools = "off";
    /// `off`, `metadata`, `content`, or `ask`. `ask` is stored and never use.
    /// `metadata` answers a library query. `content` also opens a library artifact.
    std::string search = "off";
    /// `on`, `off`, or `ask`. `host.wake`.
    std::string wake = "off";
/// IPv4 networks (`192.168.1.0/24`) this peer may reach this device on.
/// Empty means none. Clearing the list does not mean every network.
/// Stored under `vfs.conditions.networks`.
    std::vector<std::string> networks;

    /// One revision per known capability. Each moves only when that
    /// capability changes.
    int vfs_revision = 1;
    int audio_revision = 1;
    int video_revision = 1;
    int chat_revision = 1;
    int tools_revision = 1;
    int search_revision = 1;
    int wake_revision = 1;

    /// Members of a known capability this build does not model (`resources`,
    /// extra `conditions`), keyed by capability id. Written back unchanged.
    std::map<std::string, nlohmann::json> capability_extra;
    /// Capabilities this build does not implement. Read and written unchanged.
    /// This build never authorizes them.
    std::map<std::string, nlohmann::json> unknown_capabilities;
};

/// True for the ids this build models and can authorize (`vfs`, `audio.capture`, ...).
[[nodiscard]] bool capability_known(std::string_view id) noexcept;
/// True for ids in the registry that have no route yet (`audio.playback`, ...).
/// They are round-tripped like unknown ids and never authorized.
[[nodiscard]] bool capability_reserved(std::string_view id) noexcept;

/// Answer of `grant_authorize`.
enum class Decision {
    /// Use is granted.
    Allow,
    /// Off, missing, wrong operation for the level, or a resource the capability does not list.
    Deny,
    /// `level=ask`. The caller needs a local consent decision. Nothing here
    /// shows one yet, so a route treats this as a refusal.
    Ask,
    /// Reserved or unknown capability. This build cannot authorize it.
    Unsupported,
};

/// The interface that accepted the connection, and the peer that opened it.
/// `conditions.networks` matches @p local_address. @p remote_address does not
/// grant anything by itself.
struct ConnectionContext {
    std::string local_address;
    std::string remote_address;
    std::string interface_id;
    std::string peer_id;
};

/// Execution check. One capability, one operation, and the concrete resource
/// (`mount:photos`). Operations under `vfs`: `list`, `stat`, `read`, `resolve`
/// need read; `write`, `mkdir`, `move`, `delete` need write. `audio.capture`
/// and `video.capture` take `start`. `chat.turn` takes `turn`. `tools.call`
/// takes `call`. `search` takes `query` or `read`.
///
/// A non-empty `resources` list narrows the rule. An empty @p resource does
/// not satisfy that list. A missing list means every resource. An empty list
/// allows none.
///
/// Each rule is checked on its own. An `off` rule does not override an allow.
/// @p local_ipv4 matches `conditions.networks` against the arrival address.
/// An empty address does not satisfy that rule. An empty network list matches
/// no address. A rule that omits `conditions` is not limited by network.
[[nodiscard]] Decision grant_authorize(const Grant& grant, std::string_view capability,
                                       std::string_view operation, std::string_view resource,
                                       std::string_view local_ipv4 = {});
[[nodiscard]] Decision grant_authorize(const Grant& grant, std::string_view capability,
                                       std::string_view operation, std::string_view resource,
                                       const ConnectionContext& connection);
/// Whether the capability can be used at all. An empty resource matches a
/// non-empty resource list. An empty address matches a network condition.
/// This is not permission to touch a resource.
[[nodiscard]] Decision grant_describe(const Grant& grant, std::string_view capability,
                                      std::string_view operation, std::string_view local_ipv4 = {});
/// True when this capability stores a `rules` array. The array is the policy.
[[nodiscard]] bool grant_has_rules(const Grant& grant, std::string_view capability) noexcept;
/// `resources` of a known capability. Empty when the file names none.
[[nodiscard]] std::vector<std::string> grant_resources(const Grant& grant, std::string_view capability);
/// How `resources` is stored. Absent stays unrestricted. An empty list grants
/// nothing. A value that is not a list of strings is not a grant.
enum class ResourcePolicy { Unrestricted, Restricted, Invalid };
[[nodiscard]] ResourcePolicy grant_resource_policy(const Grant& grant, std::string_view capability) noexcept;
/// A missing list allows @p resource. An empty or malformed list allows none.
/// An empty @p resource allows none when the list is restricted.
[[nodiscard]] bool grant_resource_allowed(const Grant& grant, std::string_view capability,
                                          std::string_view resource);
/// Revision of one capability. @p name is a capability id or a session scope
/// (`files`, `audio`, `video`, `chat`, `tools`). 0 when the name is not known.
[[nodiscard]] int grant_capability_revision(const Grant& grant, std::string_view name) noexcept;
/// The `allow_peer` object for @p grant.
[[nodiscard]] nlohmann::json allow_peer_json(const Grant& grant);
/// Reads an `allow_peer` object. Unknown capabilities are kept. The document
/// generation (`revision`) is not part of the object and is left at 1.
bool allow_peer_from_json(const nlohmann::json& node, Grant& grant, std::string& err);
/// Turns every known capability off, drops networks and unknown capabilities,
/// and moves every capability revision and the generation.
void grant_clear(Grant& grant);
/// Makes @p next follow @p prev: every revision is @p prev's plus one.
void grant_succeed(Grant& next, const Grant& prev);

struct Peer {
    std::string id;
    std::string name;
    /// Ed25519 pairing fingerprint. Empty until a host links that identity.
    std::string peer_fp;
    /// SPKI SHA-256 of the peer's TLS listener, when this device dials it.
    std::string tls_fp;
    /// `https://` addresses of that listener. At most eight. Empty until known.
    std::vector<std::string> urls;
    /// Wrapped token this device sends when it dials the peer. Opaque. Empty
    /// until the peer has issued one. Not the hash in `token_sha256`.
    std::string dial_token;
    /// SHA-256 of the `tn1_` token the peer presents. Empty until one is issued.
    std::string token_sha256;
    /// An unfinished object is not a paired device. Callers that establish a
    /// pairing set this to `Paired` in the same write as the grant.
    Trust trust = Trust::Verifying;
    /// What this device allows this peer to use here. Enforced on inbound requests.
    Grant allow_peer;
    std::string created;
    std::string last_seen;
    /// Browser guest paired through `/pair`. Native Tanit rows stay false.
    bool guest = false;
    /// Unix seconds when a guest token stops working. 0 means no extra expiry.
    std::int64_t token_until = 0;
};

enum class Verdict {
    /// No row holds this token. HTTP 401.
    Unknown,
    /// The row is revoked. HTTP 401.
    Revoked,
    /// The peer is known. The grant decides the rest.
    Paired,
};

struct Access {
    Verdict verdict = Verdict::Unknown;
    Peer peer;
};

/// `a.b.c.d/n`, n from 0 to 32.
[[nodiscard]] bool cidr_valid(std::string_view cidr) noexcept;
[[nodiscard]] bool cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept;
/// The network part of @p ipv4 under @p prefix_len, as `a.b.c.d/n`. Empty on bad input.
[[nodiscard]] std::string cidr_of(std::string_view ipv4, int prefix_len);
/// True when a live rule names a network that contains @p local_ipv4.
/// An inactive rule does not count. Empty means none.
[[nodiscard]] bool network_granted(const Grant& grant, std::string_view local_ipv4) noexcept;

/// Stable row id for a peer known by a fingerprint or an address: 16 hex of its SHA-256.
[[nodiscard]] std::string derive_peer_id(std::string_view key);
[[nodiscard]] bool peer_id_valid(std::string_view id) noexcept;
/// Browser guest ids are `web-` plus the pair-page random suffix.
[[nodiscard]] bool guest_peer_id(std::string_view id) noexcept;
/// Guest flag, or a stored `web-` row from before the flag existed.
[[nodiscard]] bool peer_is_guest(const Peer& peer) noexcept;
/// One `https://` dial address: no userinfo, no spaces, at most 200 characters.
[[nodiscard]] bool pair_listen_url(std::string_view url) noexcept;
/// A `tn1_` token the scanner minted for the listener to store and present later.
[[nodiscard]] bool pair_return_token(std::string_view token) noexcept;
/// `files`, `audio`, `video`, `chat`, `tools`, `search`, or `wake`.
[[nodiscard]] bool grant_scope_known(std::string_view scope) noexcept;
/// `files` becomes vfs write. The others become `on`.
bool grant_set_scope(Grant& grant, std::string_view scope);
/// Flat scope names kept for API compatibility and `RouteGrant`. This is a
/// projection of `grant_describe`: a scope is listed when its capability
/// answers Allow. `ask` and reserved capabilities never appear. Route code
/// that is about to run should call `grant_authorize` with the resource.
[[nodiscard]] std::vector<std::string> grant_scopes(const Grant& grant);

class PairStore {
public:
    explicit PairStore(std::filesystem::path file, std::size_t max_peers = 16);

    [[nodiscard]] const std::filesystem::path& file() const noexcept { return file_; }

    /// A missing file is an empty list. Version 4 is the only schema this reads
    /// and writes. Older version 1–3 files are refused with an error that says to
    /// pair again. A desktop ticket file (`v` plus `scopes`) is refused here;
    /// the desktop imports it once.
    bool load(std::vector<Peer>& out, std::string& err) const;
    bool load_identity(std::string& identity, std::vector<Peer>& out, std::string& err) const;
    /// Replaces the file. `rows` must already be valid. The desktop limit is the caller's.
    bool write(std::string_view identity, const std::vector<Peer>& rows, std::string& err) const;
    bool find(std::string_view id, Peer& out, std::string& err) const;

/// Adds the row when it is missing: verifying, vfs off, no network, revision 1.
/// Verifying is not a paired device. `set_dial`, `confirm_pair`, `issue_token`,
/// and a local grant edit promote it. An existing row keeps its trust and its grant.
    bool ensure_peer(std::string_view id, std::string_view name, std::string_view tls_fp,
                     Peer& out, std::string& err) const;

    /// How this device dials that peer. A missing row is created with nothing
    /// granted. An empty @p dial_token keeps the stored one. @p urls replaces
    /// the stored list. A revoked row is refused. The stored token hash is left
    /// as it is.
    bool set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                  std::string_view tls_fp, std::string_view dial_token, Peer& out, std::string& err) const;

    /// Same as above. When @p inbound_token is a `tn1_` token, the row's
    /// `token_sha256` becomes the hash of that token: it is what this device
    /// will accept when the peer dials back. An empty inbound token does not
    /// clear a hash already stored. The plaintext is not written.
    bool set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                  std::string_view tls_fp, std::string_view dial_token, std::string_view inbound_token,
                  Peer& out, std::string& err) const;

    /// Adds dial addresses already checked as `https://` URLs. Order is the
    /// order given. A duplicate is skipped. A full list (8) drops the oldest
    /// address to keep the new one. The token and the grant stay. An empty
    /// list succeeds and writes nothing. @p changed is set when the file is written.
    bool add_dial_urls(std::string_view id, const std::vector<std::string>& urls, bool& changed,
                       std::string& err) const;

    /// A fresh `tn1_` token. Nothing is written. The caller sends it once and
    /// then stores only its hash.
    bool make_token(std::string& token, std::string& err) const;

    /// Replaces the token hash and returns the plaintext once. The grant stays.
    bool issue_token(std::string_view id, std::string& token, std::string& err) const;

    /// Issues a token only while the row has no hash. A hash already stored,
    /// including one written by a pairing that finished after this call was
    /// decided, is left as it is and @p token comes back empty. The grant stays.
    bool issue_token_if_empty(std::string_view id, std::string& token, std::string& err) const;

    /// Drops the wrapped dial token on a paired row. The grant and the hash
    /// this device accepts stay. A missing token is success.
    bool clear_dial_token(std::string_view id, std::string& err) const;

    /// One pairing confirm. A new row starts with every grant off. An existing
    /// row, including a revoked one, loses its grants and its previous token
    /// and is paired again. The dial address, pin, and wrapped token are
    /// replaced by this call. Omitting them clears the previous dial row.
    /// One write. A failure leaves the file as it was.
    bool confirm_pair(std::string_view id, std::string_view name, std::string_view tls_fp,
                      const std::vector<std::string>& urls, std::string_view sealed_dial,
                      std::string& token, Peer& out, std::string& err, bool guest = false) const;

    /// Local edit of `vfs` and its networks. Only the vfs revision (and the
    /// generation) move, and only when something changed.
    /// @p expected is that peer's generation when the editor last read it.
    /// `-1` skips the check. A mismatch writes nothing.
    /// @p mounts replaces the vfs rule's folder list when non-null. Names are
    /// mount tokens (`photos` or `mount:photos`). An empty list shares no folder.
    /// Null keeps the stored list, and a missing list still means every published folder.
    bool set_grant(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                   Peer& out, std::string& err, int expected = -1,
                   std::string_view resource = {},
                   const std::vector<std::string>* mounts = nullptr) const;

    /// Replaces vfs and the audio, video, chat, and tools switches. Networks stay.
    /// Each capability revision moves only when that capability changed. A
    /// capability that leaves `on` cancels that peer's live calls for it.
    /// Cap levels are `off`, `ask`, or `on`. @p mounts is the same folder list as set_grant.
    bool set_caps(std::string_view id, VfsGrant vfs, std::string_view audio, std::string_view video,
                  std::string_view chat, std::string_view tools, Peer& out, std::string& err,
                  int expected = -1, std::string_view resource_capability = {},
                  std::string_view resource = {},
                  const std::vector<std::string>* mounts = nullptr) const;

    /// Bool form: true → `on`, false → `off`. Prefer the string overload for `ask`.
    bool set_caps(std::string_view id, VfsGrant vfs, bool audio, bool video, bool chat, bool tools,
                  Peer& out, std::string& err, int expected = -1) const;

    /// Copies this peer's network list onto live chat.turn and tools.call rules
    /// so a chat-only grant still names the arrival address. Other conditions stay.
    bool stamp_chat_networks(std::string_view id, Peer& out, std::string& err) const;

    /// `until` is unix seconds, 0 = forever. `idle_sec` 0 = no token gap.
    /// Chat and tools levels stay. The next request refuses an expired grant.
    bool set_chat_lifetime(std::string_view id, std::int64_t until, int idle_sec, Peer& out,
                           std::string& err, int expected = -1) const;

    /// `off`, `metadata`, `content`, or `ask`. Other words fail. Networks and the
    /// other capabilities stay. The search revision moves only when the level changes.
    bool set_search(std::string_view id, std::string_view level, Peer& out, std::string& err,
                    int expected = -1) const;

    /// `off`, `ask`, or `on`. Other words fail. Networks and the other
    /// capabilities stay. The wake revision moves only when the level changes.
    bool set_wake(std::string_view id, std::string_view level, Peer& out, std::string& err,
                  int expected = -1) const;

    /// One write for vfs, its networks, audio, video, and search. Chat and tools
    /// stay as stored. A failure leaves the previous grant. @p mounts replaces the
    /// vfs folder list when non-null; null keeps it.
    /// A vfs capability that already has two rules is left in place. This call
    /// can still change audio, video, search, and — when every rule names the
    /// same networks — that shared network list. It does not flatten the rules.
    bool set_access(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                    std::string_view audio, std::string_view video, std::string_view search, Peer& out,
                    std::string& err, const std::vector<std::string>* mounts = nullptr) const;

    /// Replaces the vfs folder rules for one peer. Read and write are separate
    /// lists, so one folder can be read while another is writable. Names are
    /// mount tokens. A folder named in both lists is writable. An empty pair
    /// stores a single off rule. Networks already on the peer stay on every
    /// rule. Other capabilities stay.
    bool set_vfs_folders(std::string_view id, const std::vector<std::string>& read_mounts,
                         const std::vector<std::string>& write_mounts, Peer& out, std::string& err,
                         int expected = -1) const;

    /// One write. Every paired peer that can see every future folder is limited
    /// to @p published, at the access they already have. Peers with an explicit
    /// list are left alone. A failure writes nothing.
    bool close_unrestricted_folders(const std::vector<std::string>& published, std::string& err) const;

    /// The token stops working. The row stays so the UI can name the peer.
    bool revoke(std::string_view id, std::string& err, int expected = -1) const;

    /// Local display name. The id, grants, and token stay. A blank name is refused.
    /// The same name writes nothing. @p expected matches revoke.
    bool rename(std::string_view id, std::string_view name, Peer& out, std::string& err,
                int expected = -1) const;

    /// Deletes the row and cancels that peer's sessions. A missing id succeeds.
    bool forget(std::string_view id, std::string& err) const;

    /// A revoked row becomes paired again with nothing granted and no token.
    bool repair(std::string_view id, Peer& out, std::string& err) const;

    [[nodiscard]] Access authorize(std::string_view token) const;

    /// True when a paired peer was granted the network @p local_ipv4 is on.
    [[nodiscard]] bool any_peer_on(std::string_view local_ipv4) const;

private:
    std::filesystem::path file_;
    std::size_t max_peers_;
};

/// `profile/lan/devices.json`. Every host reads and writes the pair rows here.
[[nodiscard]] inline std::filesystem::path devices_file(const std::filesystem::path& profile)
{
    return profile / "lan" / "devices.json";
}

/// A missing file is an empty list. Version 1 and 2 files are refused.
inline bool load_devices(const std::filesystem::path& profile, std::vector<Peer>& out, std::string& err,
                         std::size_t max_peers = 16)
{
    return PairStore(devices_file(profile), max_peers).load(out, err);
}

} // namespace pm::lan
