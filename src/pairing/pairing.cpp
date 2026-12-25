#include "pm/node/pairing.hpp"

#include "pm/node/grants.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <ctime>

namespace pm::node {
namespace {

constexpr int k_lock_after = 8;
constexpr std::int64_t k_lock_sec = 30;

std::string clip_name(std::string_view name)
{
    if (name.size() <= 80)
        return std::string(name);
    return std::string(name.substr(0, 80));
}

std::string base64url(const std::uint8_t* data, std::size_t n)
{
    static constexpr char k_tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((n * 4 + 2) / 3);
    std::size_t i = 0;
    while (i + 3 <= n) {
        const unsigned v = (unsigned(data[i]) << 16) | (unsigned(data[i + 1]) << 8) | unsigned(data[i + 2]);
        out.push_back(k_tbl[(v >> 18) & 63]);
        out.push_back(k_tbl[(v >> 12) & 63]);
        out.push_back(k_tbl[(v >> 6) & 63]);
        out.push_back(k_tbl[v & 63]);
        i += 3;
    }
    if (i < n) {
        unsigned v = unsigned(data[i]) << 16;
        if (i + 1 < n)
            v |= unsigned(data[i + 1]) << 8;
        out.push_back(k_tbl[(v >> 18) & 63]);
        out.push_back(k_tbl[(v >> 12) & 63]);
        if (i + 1 < n)
            out.push_back(k_tbl[(v >> 6) & 63]);
    }
    return out;
}

bool https_url(std::string_view url)
{
    return url.size() > 8 && url.substr(0, 8) == "https://";
}

GrantPolicy grants_all_off(const GrantPolicy* previous = nullptr)
{
    GrantPolicy policy;
    policy.revision = previous ? previous->revision + 1 : 1;
    for (const auto& spec : capability_registry()) {
        if (spec.status != CapabilityStatus::Active)
            continue;
        CapabilityPolicy cap;
        cap.revision = 1;
        if (previous) {
            const auto found = previous->capabilities.find(std::string(spec.id));
            if (found != previous->capabilities.end())
                cap.revision = found->second.revision + 1;
        }
        cap.rules.push_back(CapabilityRule{.level = "off"});
        policy.capabilities.emplace(std::string(spec.id), std::move(cap));
    }
    return policy;
}

std::string utc_iso8601(std::int64_t unix)
{
    // Portable civil-from-days (Howard Hinnant) — zero platform #ifdef in pm-node-core.
    std::int64_t days = unix / 86400;
    std::int64_t rem = unix % 86400;
    if (rem < 0) {
        rem += 86400;
        --days;
    }
    const int hour = static_cast<int>(rem / 3600);
    const int min = static_cast<int>((rem % 3600) / 60);
    const int sec = static_cast<int>(rem % 60);

    const std::int64_t z = days + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const std::int64_t y = static_cast<std::int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int year = static_cast<int>(y + (m <= 2 ? 1 : 0));

    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02uT%02d:%02d:%02dZ", year, m, d, hour, min, sec);
    return buf;
}

bool constant_time_equal(std::string_view a, std::string_view b) noexcept
{
    if (a.size() != b.size())
        return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

} // namespace

bool peer_id_ok(std::string_view id) noexcept
{
    if (id.empty() || id.size() > 64)
        return false;
    for (unsigned char c : id) {
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return true;
}

bool pin_ok(std::string_view pin) noexcept
{
    if (pin.size() != 64)
        return false;
    for (unsigned char c : pin) {
        if (!std::isxdigit(c))
            return false;
    }
    return true;
}

void PairingWindow::open(std::string ticket, std::int64_t expires_unix)
{
    ticket_ = std::move(ticket);
    expires_unix_ = expires_unix;
    locked_until_unix_ = 0;
    failures_ = 0;
    phase_ = ticket_.empty() ? PairingPhase::Closed : PairingPhase::Open;
}

void PairingWindow::close()
{
    ticket_.clear();
    expires_unix_ = 0;
    failures_ = 0;
    locked_until_unix_ = 0;
    phase_ = PairingPhase::Closed;
}

bool PairingWindow::locked(std::int64_t now_unix) const noexcept
{
    return failures_ >= k_lock_after && now_unix < locked_until_unix_;
}

bool PairingWindow::expired(std::int64_t now_unix) const noexcept
{
    return phase_ != PairingPhase::Closed && expires_unix_ > 0 && now_unix >= expires_unix_;
}

Result<void> PairingWindow::hold(std::string_view ticket, std::int64_t now_unix)
{
    if (expired(now_unix)) {
        phase_ = PairingPhase::Expired;
        return fail("The pairing window expired.");
    }
    if (locked(now_unix))
        return fail("Too many pairing attempts.");
    if (phase_ == PairingPhase::Locked) {
        failures_ = 0;
        locked_until_unix_ = 0;
        phase_ = ticket_.empty() ? PairingPhase::Closed : PairingPhase::Open;
    }
    if (phase_ != PairingPhase::Open)
        return fail("No pairing window is open.");
    if (!constant_time_equal(ticket, ticket_)) {
        note_failure(now_unix);
        return fail("The pairing secret was not accepted.");
    }
    phase_ = PairingPhase::Held;
    return {};
}

void PairingWindow::release_hold()
{
    if (phase_ == PairingPhase::Held)
        phase_ = PairingPhase::Open;
}

void PairingWindow::note_failure(std::int64_t now_unix)
{
    ++failures_;
    if (failures_ >= k_lock_after) {
        locked_until_unix_ = now_unix + k_lock_sec;
        phase_ = PairingPhase::Locked;
    }
}

void PairingWindow::mark_confirmed()
{
    phase_ = PairingPhase::Confirmed;
    ticket_.clear();
}

void PairingWindow::mark_expired()
{
    phase_ = PairingPhase::Expired;
    ticket_.clear();
}

Result<PairConfirm> confirm_pairing(PairingWindow& window,
                                    const PairOffer& offer,
                                    PeerRepository& store,
                                    const PairingCrypto& crypto,
                                    std::int64_t now_unix,
                                    std::size_t max_peers)
{
    if (!crypto.random_bytes || !crypto.sha256_hex)
        return fail("pairing crypto is not configured");
    if (window.phase() != PairingPhase::Held)
        return fail("No pairing window is held.");
    if (!peer_id_ok(offer.peer_id))
        return fail("the device id is not valid");
    if (offer.guest && !chat::default_guest_policy().is_guest_id(offer.peer_id))
        return fail("the guest id is not valid");
    if (offer.guest && (!offer.urls.empty() || !offer.sealed_dial.empty() || !offer.tls_fp.empty()))
        return fail("a guest pairing has no return address");
    if (!offer.tls_fp.empty() && !pin_ok(offer.tls_fp))
        return fail("the peer certificate pin is not valid");
    const bool dial = !offer.urls.empty() || !offer.sealed_dial.empty();
    if (dial) {
        if (offer.urls.size() != 1 || !https_url(offer.urls.front()) || !pin_ok(offer.tls_fp)
            || offer.sealed_dial.empty())
            return fail("the return address is not valid");
    }

    std::array<std::uint8_t, 32> raw{};
    if (!crypto.random_bytes(raw.data(), raw.size()))
        return fail("no random source for a pair token");
    const std::string fresh = "tn1_" + base64url(raw.data(), raw.size());
    const std::string hash = crypto.sha256_hex(fresh);
    if (hash.size() != 64)
        return fail("could not hash the pair token");

    PairConfirm out;
    const auto written = store.transact([&](PeerDocument& doc) -> Result<bool> {
        PeerRecord* row = nullptr;
        for (auto& peer : doc.peers) {
            if (peer.id == offer.peer_id) {
                row = &peer;
                break;
            }
        }
        if (!row) {
            if (doc.peers.size() >= max_peers) {
                const auto revoked = std::find_if(doc.peers.begin(), doc.peers.end(), [](const PeerRecord& peer) {
                    return peer.trust == PeerTrust::Revoked;
                });
                if (revoked == doc.peers.end())
                    return fail("this device is already paired with the maximum number of others");
                doc.peers.erase(revoked);
            }
            doc.peers.push_back({});
            row = &doc.peers.back();
            row->id = offer.peer_id;
            row->created = utc_iso8601(now_unix);
            row->allow_peer = grants_all_off();
        } else if (!offer.guest || !row->guest) {
            row->allow_peer = grants_all_off(&row->allow_peer);
        }
        row->trust = PeerTrust::Paired;
        row->token_sha256 = hash;
        const std::string label = clip_name(offer.name);
        if (!label.empty())
            row->name = label;
        row->last_seen = utc_iso8601(now_unix);
        row->guest = offer.guest;
        const auto ttl = chat::default_guest_policy().default_lifetime_sec;
        row->token_until = offer.guest ? now_unix + ttl : 0;
        if (pin_ok(offer.tls_fp))
            row->tls_fp = offer.tls_fp;
        else
            row->tls_fp.clear();
        if (dial) {
            row->urls = offer.urls;
            row->dial_token = offer.sealed_dial;
        } else {
            row->urls.clear();
            row->dial_token.clear();
        }
        out.peer = *row;
        return true;
    });
    if (!written)
        return written.error();
    out.token = fresh;
    window.mark_confirmed();
    return out;
}

} // namespace pm::node
