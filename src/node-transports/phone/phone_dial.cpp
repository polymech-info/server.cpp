// Reaching a paired device: which address to try first, what the last
// attempts showed, and the announce that tells the peer where the phone is.

#include "pm/node/phone_vfs.hpp"

#include <pm/node/phone_vfs_client.hpp>

#include "android/constants_android.hpp"
#include "android/pm_android_secure_store.hpp"
#include "android/pm_android_servers.hpp"
#include "pm/node/listener_tls.hpp"

#include "phone_internal.hpp"

#include <algorithm>
#include <unordered_map>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

// ---- what earlier attempts showed

constexpr std::int64_t k_recent_success_ms = 5 * 60 * 1000;
constexpr std::int64_t k_unreachable_retry_ms = 1000;
constexpr std::int64_t k_timeout_step_ms = 15000;
constexpr std::int64_t k_timeout_cap_ms = 120000;
constexpr std::size_t k_max_marked_urls = 32;
constexpr std::size_t k_max_marked_peers = 64;

enum class DialOutcome { Connected, Timeout, Unreachable, PinRejected };

/// The last success and the last failure of one address.
struct DialMark {
    std::int64_t ok_ms = 0;
    std::int64_t fail_ms = 0;
    std::int64_t retry_after_ms = 0;
    std::uint32_t consecutive_failures = 0;
    bool pin_rejected = false;

    /// A wrong certificate is not tried again. A failure waits out its pause.
    [[nodiscard]] bool skip(std::int64_t now) const { return pin_rejected || retry_after_ms > now; }

    /// When this address last connected, if that is recent and not followed by a failure.
    [[nodiscard]] std::int64_t recent_success(std::int64_t now) const
    {
        const bool recent = ok_ms > 0 && ok_ms >= fail_ms && now - ok_ms < k_recent_success_ms;
        return recent ? ok_ms : 0;
    }

    void record(DialOutcome outcome, std::int64_t now)
    {
        if (outcome == DialOutcome::Connected) {
            *this = DialMark{.ok_ms = now};
            return;
        }
        fail_ms = now;
        if (consecutive_failures < 8)
            ++consecutive_failures;
        pin_rejected = outcome == DialOutcome::PinRejected;
        if (outcome == DialOutcome::PinRejected)
            retry_after_ms = 0;
        else if (outcome == DialOutcome::Unreachable)
            retry_after_ms = now + k_unreachable_retry_ms;
        else
            retry_after_ms = now + std::min(k_timeout_step_ms * consecutive_failures, k_timeout_cap_ms);
    }
};

DialOutcome failed_outcome(const std::string& kind)
{
    std::string lower = kind;
    for (char& c : lower) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    const auto says = [&](const char* words) { return lower.find(words) != std::string::npos; };
    if (says("fingerprint does not match") || says("certificate pinning failure"))
        return DialOutcome::PinRejected;
    if (says("unreachable") || says("no route") || says("enetunreach") || says("ehostunreach"))
        return DialOutcome::Unreachable;
    return DialOutcome::Timeout;
}

/// The same address with or without a trailing slash is one address.
std::string dial_key(std::string url)
{
    while (!url.empty() && url.back() == '/')
        url.pop_back();
    return url;
}

/// Removes entries until @p table holds at most @p limit, keeping @p keep.
template <class Table>
void trim_keeping(Table& table, std::size_t limit, const std::string& keep)
{
    while (table.size() > limit) {
        auto drop = table.begin();
        if (drop->first == keep && ++drop == table.end())
            return;
        table.erase(drop);
    }
}

/// In-memory only. The pair file is never rewritten for a dial result.
class DialHealth {
public:
    using Marks = std::unordered_map<std::string, DialMark>;

    [[nodiscard]] Marks marks_for(const std::string& id) const
    {
        std::lock_guard<std::mutex> lock(mu_);
        const auto found = peers_.find(id);
        return found == peers_.end() ? Marks{} : found->second;
    }

    void record(const std::string& id, const std::string& url, DialOutcome outcome)
    {
        const std::int64_t now = steady_now_ms();
        const std::string key = dial_key(url);
        std::lock_guard<std::mutex> lock(mu_);
        Marks& marks = peers_[id];
        marks[key].record(outcome, now);
        trim_keeping(marks, k_max_marked_urls, key);
        trim_keeping(peers_, k_max_marked_peers, id);
    }

    void forget(const std::string& id)
    {
        std::lock_guard<std::mutex> lock(mu_);
        peers_.erase(id);
    }

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, Marks> peers_;
};

DialHealth& dial_health()
{
    static DialHealth health;
    return health;
}

// ---- which address first

std::string dial_host(std::string_view url)
{
    const auto scheme = url.find("://");
    if (scheme == std::string_view::npos)
        return {};
    std::string_view rest = url.substr(scheme + 3);
    rest = rest.substr(0, rest.find('/'));
    if (!rest.empty() && rest.front() == '[') {
        const auto end = rest.find(']');
        if (end == std::string_view::npos || end < 2)
            return {};
        return std::string(rest.substr(1, end - 1));
    }
    return std::string(rest.substr(0, rest.rfind(':')));
}

/// Lower is tried earlier: on-link by interface CIDR, then routed, then unparsable.
int link_distance(const std::string& url, const std::vector<LocalNetwork>& nets)
{
    const std::string host = dial_host(url);
    if (host.empty())
        return 3;
    const bool on_link = std::ranges::any_of(
        nets, [&](const LocalNetwork& net) { return pm::lan::cidr_contains(net.cidr, host); });
    return on_link ? 0 : 2;
}

/// Last success, then on-link, then the stored order. An address that
/// rejected the pin or is waiting out a failure is left out.
std::vector<std::string> order_dial_urls(const std::string& id, const std::vector<std::string>& urls)
{
    struct Candidate {
        std::string url;
        std::int64_t success = 0;
        int distance = 2;
        std::size_t stored_index = 0;
    };
    const std::vector<LocalNetwork> nets = local_networks();
    const DialHealth::Marks marks = dial_health().marks_for(id);
    const std::int64_t now = steady_now_ms();

    std::vector<Candidate> candidates;
    candidates.reserve(urls.size());
    for (std::size_t i = 0; i < urls.size(); ++i) {
        const auto mark = marks.find(dial_key(urls[i]));
        if (mark != marks.end() && mark->second.skip(now))
            continue;
        const std::int64_t success = mark == marks.end() ? 0 : mark->second.recent_success(now);
        candidates.push_back(Candidate{urls[i], success, link_distance(urls[i], nets), i});
    }
    std::ranges::stable_sort(candidates, [](const Candidate& a, const Candidate& b) {
        if (a.success != b.success)
            return a.success > b.success;
        if (a.distance != b.distance)
            return a.distance < b.distance;
        return a.stored_index < b.stored_index;
    });

    std::vector<std::string> ordered;
    ordered.reserve(candidates.size());
    for (auto& candidate : candidates)
        ordered.push_back(std::move(candidate.url));
    return ordered;
}

// ---- the dial itself

enum class DialSource {
    /// A pair row: every stored address, in the order to try.
    PairRow,
    /// A server row from before pairing: one address and no candidate list.
    ServerRow,
};

/// How to reach one device. `token` is plaintext and is never logged.
struct DialTarget {
    /// Set when the caller asked for a computer and needs to know which one answered.
    std::string id;
    std::vector<std::string> urls;
    std::string pin;
    std::string token;
    std::string name;
    DialSource source = DialSource::PairRow;
};

nlohmann::json dial_json(const DialTarget& target)
{
    nlohmann::json doc = {
        {"url", target.urls.front()},
        {"pin", target.pin},
        {"token", target.token},
        {"name", target.name},
    };
    if (target.source == DialSource::PairRow)
        doc["urls"] = target.urls;
    if (!target.id.empty())
        doc["id"] = target.id;
    return doc;
}

bool dial_reply(const Result<DialTarget>& target, std::string& json, std::string& err)
{
    if (!target)
        return settle(target.error(), err);
    json = dial_json(*target).dump();
    return true;
}

/// `allow_peer` is what that device may do here. It does not gate how this
/// phone dials it: a computer remembered from its QR has nothing granted
/// here and is still the chat, folder, and audio dial.
Result<DialTarget> peer_dial(const PhoneProfile& profile, const std::string& id)
{
    const auto found = find_peer(profile, id);
    if (!found)
        return found.error();
    const pm::lan::Peer& peer = *found;
    if (peer.trust != pm::lan::Trust::Paired)
        return fail("this device is not paired");
    if (peer.urls.empty() || peer.dial_token.empty())
        return fail("that device has not shared a folder address");

    DialTarget target;
    std::string unwrap_err;
    if (!pm::android::secure_decrypt(peer.dial_token, target.token, unwrap_err) || target.token.empty())
        return fail("could not read the saved key");
    target.urls = order_dial_urls(id, peer.urls);
    if (target.urls.empty())
        return fail("that device is not reachable");
    if (target.urls.front() != peer.urls.front())
        note(false, "[phone-vfs] dial " + dial_host(target.urls.front()));
    target.pin = peer.tls_fp;
    target.name = peer.name;
    return target;
}

/// The dial for @p id, labelled with that id for a caller that chose a computer.
Result<DialTarget> computer_dial(const PhoneProfile& profile, const std::string& id)
{
    auto target = peer_dial(profile, id);
    if (target)
        target->id = id;
    return target;
}

/// The server rows that name a computer on the LAN, in stored order.
std::vector<nlohmann::json> lan_server_rows(const PhoneProfile& profile)
{
    std::vector<nlohmann::json> rows;
    nlohmann::json doc;
    std::string err;
    if (!pm::android::load_servers_doc(profile.dir, doc, err) || !doc.contains("servers")
        || !doc["servers"].is_array())
        return rows;
    for (const auto& row : doc["servers"]) {
        if (!row.is_object())
            continue;
        if (json_string(row, "id") == pm::android::k_android_lan_server_id
            || json_string(row, "kind") == pm::android::k_android_lan_kind)
            rows.push_back(row);
    }
    return rows;
}

/// A server row that carries its own address and bearer, from before pairing.
std::optional<DialTarget> server_row_dial(const nlohmann::json& row)
{
    pm::android::ServerProfile server;
    std::string err;
    if (!pm::android::server_from_json(row, server, err))
        return std::nullopt;
    const std::string base = pm::android::normalize_base_url(server.base_url);
    const std::string bearer = pm::android::server_authorization_bearer(server, {});
    if (base.empty() || bearer.empty())
        return std::nullopt;
    return DialTarget{
        .id = "lan-computer",
        .urls = {base},
        .pin = server.fingerprint,
        .token = bearer,
        .name = server.label,
        .source = DialSource::ServerRow,
    };
}

/// `lan-computer`: the paired computer the server row names, else the row itself.
Result<DialTarget> legacy_desktop_dial(const PhoneProfile& profile)
{
    for (const auto& row : lan_server_rows(profile)) {
        const std::string pair_id = json_string(row, "pair_id");
        if (!pair_id.empty())
            return computer_dial(profile, pair_id);
        if (auto target = server_row_dial(row))
            return *std::move(target);
    }
    return fail("Desktop server is not configured");
}

/// No id: the computer the server row names. Without one the owner must choose.
Result<DialTarget> chosen_desktop_dial(const PhoneProfile& profile)
{
    const auto rows = lan_server_rows(profile);
    const std::string pair_id = rows.empty() ? std::string{} : json_string(rows.front(), "pair_id");
    if (pair_id.empty())
        return fail("choose a paired computer");
    return computer_dial(profile, pair_id);
}

Result<DialTarget> desktop_dial(const std::string& profile_dir, const std::string& id)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return profile.error();
    if (id.empty())
        return chosen_desktop_dial(*profile);
    if (id == "lan-computer")
        return legacy_desktop_dial(*profile);
    return computer_dial(*profile, id);
}

} // namespace

namespace phone_detail {

void forget_dial_marks(const std::string& id)
{
    dial_health().forget(id);
}

} // namespace phone_detail

bool phone_lan_peer_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                         std::string& err)
{
    json.clear();
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    return dial_reply(peer_dial(*profile, id), json, err);
}

void phone_lan_note_dial(const std::string& id, const std::string& url, bool ok, const std::string& kind)
{
    if (id.empty() || url.empty())
        return;
    dial_health().record(id, url, ok ? DialOutcome::Connected : failed_outcome(kind));
}

bool phone_lan_desktop_dial(const std::string& profile_dir, const std::string& id, std::string& json,
                            std::string& err)
{
    json.clear();
    return dial_reply(desktop_dial(profile_dir, id), json, err);
}

void phone_lan_install_desktop_lookup(const std::string& profile_dir)
{
    pm::vfs::phone::set_extra_peer_lookup([profile_dir](std::string_view authority)
                                              -> std::optional<pm::node::Peer> {
        auto target = desktop_dial(profile_dir, std::string(authority));
        if (!target || target->token.empty())
            return std::nullopt;
        std::erase_if(target->urls, [](const std::string& url) { return url.empty(); });
        if (target->urls.empty())
            return std::nullopt;
        pm::node::Peer peer;
        peer.id = std::string(authority);
        peer.urls = std::move(target->urls);
        peer.token = std::move(target->token);
        peer.tls_fp = std::move(target->pin);
        peer.name = std::move(target->name);
        return peer;
    });
}

void phone_lan_clear_desktop_lookup()
{
    pm::vfs::phone::set_extra_peer_lookup({});
}

bool phone_lan_add_dial_urls(const std::string& profile_dir, const std::string& id,
                             const std::string& urls_json, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    const auto urls = parse_string_list(urls_json, {.not_a_list = "a peer address is not usable",
                                                    .stray_item = "a peer address is not usable"});
    if (!urls)
        return settle(urls.error(), err);
    bool changed = false;
    if (!profile->pairs().add_dial_urls(id, *urls, changed, err))
        return false;
    if (changed)
        note(false, "[phone-vfs] dial routes peer=" + id + " n=" + std::to_string(urls->size()));
    return true;
}

bool phone_lan_repair(const std::string& profile_dir, const std::string& id, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    auto node = open_profile_node(*profile);
    if (!node)
        return settle(node.error(), err);
    const auto repaired = invoke(
        *node,
        k_method_peer_repair,
        Owner{"jni"},
        PeerIdInput{.peer_id = id, .expected_revision = std::nullopt});
    if (!repaired)
        return settle(repaired.error(), err);
    dial_health().forget(id);
    return true;
}

bool phone_lan_announce(const std::string& profile_dir, const std::string& id, const std::string& name,
                        bool rotate, std::string& json, std::string& err)
{
    const auto profile = open_profile(profile_dir);
    if (!profile)
        return settle(profile.error(), err);
    // Announce must not start the socket. Pause and a closed share keep the
    // pair and the pin, and they publish no address.
    std::string uris;
    PhoneVfsInfo info = phone_vfs_status(uris);
    if (info.authority.empty()) {
        auto authority = load_or_create_authority(profile_dir);
        if (!authority)
            return settle(authority.error(), err);
        info.authority = *std::move(authority);
    }
    if (info.authority.empty())
        return false;
    if (info.pin.size() != 64 && !phone_tls_ensure(profile->paths.devices_file, info.pin, err))
        return false;
    if (!info.listening)
        info.port = 0;
    return peer_announce_json(profile->pairs(), id, info.authority, name, info.port, info.pin,
                              local_networks(), rotate, json, err);
}

} // namespace pm::node
