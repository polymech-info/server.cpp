#include "pm/node/grants.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/identity_store.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/peer_book.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/preset_sharing.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/sessions.hpp"

#include "lan/pair_store.hpp"
#include "fs/atomic_write.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line)
{
    if (!cond) {
        std::cerr << "FAIL line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

std::filesystem::path make_temp_dir(const char* tag)
{
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto dir = std::filesystem::temp_directory_path()
        / ("pm-server-policy-" + std::string(tag) + "-" + std::to_string(stamp));
    std::filesystem::create_directories(dir);
    return dir;
}

std::string read_text(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void test_atomic_write_probe()
{
    const auto dir = make_temp_dir("atomic");
    const auto target = dir / "sample.json";
    std::string err;

    // 1. Committed write counter.
    std::vector<std::filesystem::path> committed;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path& p) { committed.push_back(p); },
        });
        CHECK(media::fs::atomic_write(target, "{\"v\":1}\n", err));
    }
    CHECK(committed.size() == 1);
    CHECK(read_text(target) == "{\"v\":1}\n");

    // 2. Fault injection aborts replace and preserves previous live file.
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .before_replace = [&](const std::filesystem::path&, std::string& abort_err) {
                abort_err = "simulated crash before replace";
                return false;
            },
        });
        CHECK(!media::fs::atomic_write(target, "{\"v\":2}\n", err));
        CHECK(err == "simulated crash before replace");
    }
    CHECK(read_text(target) == "{\"v\":1}\n");
    CHECK(!std::filesystem::exists(target.string() + ".tmp"));

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void test_profile_paths()
{
    const auto p = pm::node::ProfilePaths::for_profile("/tmp/tanit-prof");
    CHECK(p.devices_file == std::filesystem::path("/tmp/tanit-prof") / "lan" / "devices.json");
    CHECK(p.node_id_file == std::filesystem::path("/tmp/tanit-prof") / "phone-node-id");
    CHECK(p.guest_assets_dir == std::filesystem::path("/tmp/tanit-prof") / "lan" / "guest-chat");

    const auto custom = pm::node::ProfilePaths::for_profile("/tmp/tanit-prof", {
        .guest_assets_override = "/opt/tanit/dist-guest",
    });
    CHECK(custom.guest_assets_dir == std::filesystem::path("/opt/tanit/dist-guest"));
}

void test_guest_policy()
{
    const auto& policy = pm::node::chat::default_guest_policy();
    CHECK(policy.default_lifetime_sec == 3600);
    CHECK(policy.is_guest_id("web-abc123"));
    CHECK(!policy.is_guest_id("web-"));
    CHECK(!policy.is_guest_id("phone-abc123"));
    CHECK(policy.default_preset_for(false) == "basic");
    CHECK(policy.default_preset_for(true) == "full");

    // T12: guest allowlist
    CHECK(policy.is_allowed_v1_route("POST", "/v1/chat/completions"));
    CHECK(policy.is_allowed_v1_route("GET", "/v1/models"));
    CHECK(policy.is_allowed_v1_route("DELETE", "/v1/chat/session"));
    CHECK(!policy.is_allowed_v1_route("GET", "/v1/vfs/mounts"));
    CHECK(!policy.is_allowed_v1_route("POST", "/v1/audio/capture"));
}

void test_grant_evaluate_and_per_device_rules()
{
    using namespace pm::node;

    GrantPolicy policy;
    // T5 & T6: arrival vs remote, empty networks deny
    {
        auto plan = plan_grant_change(policy, {
            .replace_default_levels = {{"vfs", "read"}},
            .replace_networks = std::vector<std::string>{},
        });
        CHECK(plan.ok);
        const auto d = evaluate_grant(plan.next, {"vfs", "read", "mount:photos"}, {"192.168.1.10", "192.168.1.20"});
        CHECK(d.verdict == Verdict::Deny);
    }

    // Arrival must match local_ipv4, not remote_ipv4.
    {
        auto plan = plan_grant_change(policy, {
            .replace_default_levels = {{"vfs", "read"}},
            .replace_networks = std::vector<std::string>{"192.168.1.0/24"},
        });
        CHECK(plan.ok);
        CHECK(evaluate_grant(plan.next, {"vfs", "read", "mount:photos"}, {"192.168.1.5", "10.0.0.9"}).verdict
              == Verdict::Allow);
        CHECK(evaluate_grant(plan.next, {"vfs", "read", "mount:photos"}, {"10.0.0.9", "192.168.1.5"}).verdict
              == Verdict::Deny);
        CHECK(evaluate_grant(plan.next, {"vfs", "write", "mount:photos"}, {"192.168.1.5", "10.0.0.9"}).verdict
              == Verdict::Deny);
    }

    // T8 & T9: Ask is never Allow; reserved capability is Unsupported.
    {
        auto plan = plan_grant_change(policy, {
            .replace_default_levels = {{"audio.capture", "ask"}},
        });
        CHECK(plan.ok);
        CHECK(evaluate_grant(plan.next, {"audio.capture", "start", "audio_in:mic-0"}).verdict == Verdict::Ask);
        CHECK(evaluate_grant(plan.next, {"video.control", "start", ""}).verdict == Verdict::Unsupported);
        CHECK(evaluate_grant(plan.next, {"future.robot.arm", "move", ""}).verdict == Verdict::Unsupported);
    }

    // T25: Per-device grants on one peer (audio.capture + video.capture) without scalar fields.
    {
        GrantPolicy base;
        base.capabilities["future.custom"] = CapabilityPolicy{
            .revision = 7,
            .rules = {},
            .unknown_fields = nlohmann::json{{"note", "preserve-me"}},
        };
        auto plan = plan_grant_change(base, {
            .expected_revision = 1,
            .resource_edits = {
                {"audio.capture", {"audio_in", "mic-usb"}, "use", std::vector<std::string>{"192.168.1.0/24"}},
                {"audio.capture", {"audio_in", "mic-builtin"}, "ask", std::vector<std::string>{"192.168.1.0/24"}},
                {"video.capture", {"video_in", "cam-back"}, "use", std::vector<std::string>{"192.168.1.0/24"}},
                {"vfs", {"mount", "photos"}, "read", std::vector<std::string>{"192.168.1.0/24"}},
                {"vfs", {"mount", "inbox"}, "write", std::vector<std::string>{"192.168.1.0/24"}},
            },
        });
        CHECK(plan.ok);
        CHECK(plan.changed);
        CHECK(plan.next.revision == 2);
        CHECK(plan.next.capability_revision("audio.capture") == 1);
        CHECK(plan.next.capability_revision("video.capture") == 1);
        CHECK(plan.next.capability_revision("vfs") == 1);
        CHECK(plan.next.capability_revision("chat.turn") == 0);
        // Unknown capability preserved verbatim.
        CHECK(plan.next.capabilities.contains("future.custom"));
        CHECK(plan.next.capabilities.at("future.custom").unknown_fields["note"] == "preserve-me");

        const ArrivalContext lan{"192.168.1.42", "192.168.1.99", "", "peer-1"};
        CHECK(evaluate_grant(plan.next, {"audio.capture", "start", "audio_in:mic-usb"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan.next, {"audio.capture", "start", "audio_in:mic-builtin"}, lan).verdict == Verdict::Ask);
        CHECK(evaluate_grant(plan.next, {"audio.capture", "start", "audio_in:mic-other"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan.next, {"video.capture", "start", "video_in:cam-back"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan.next, {"video.capture", "start", "video_in:cam-front"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan.next, {"vfs", "read", "mount:photos"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan.next, {"vfs", "write", "mount:photos"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan.next, {"vfs", "write", "mount:inbox"}, lan).verdict == Verdict::Allow);

        // T10: Editing only audio.capture leaves vfs revision untouched.
        const int vfs_rev_before = plan.next.capability_revision("vfs");
        const int audio_rev_before = plan.next.capability_revision("audio.capture");
        auto step2 = plan_grant_change(plan.next, {
            .expected_revision = plan.next.revision,
            .resource_edits = {{"audio.capture", {"audio_in", "mic-usb"}, "off", std::nullopt}},
        });
        CHECK(step2.ok);
        CHECK(step2.next.capability_revision("vfs") == vfs_rev_before);
        CHECK(step2.next.capability_revision("audio.capture") == audio_rev_before + 1);
        CHECK(evaluate_grant(step2.next, {"audio.capture", "start", "audio_in:mic-usb"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(step2.next, {"audio.capture", "start", "audio_in:mic-builtin"}, lan).verdict == Verdict::Ask);

        // Stale revision rejected.
        auto stale = plan_grant_change(step2.next, {
            .expected_revision = 1,
            .replace_default_levels = {{"chat.turn", "on"}},
        });
        CHECK(!stale.ok);
    }

    // Injected clock expiry.
    {
        auto p1 = plan_grant_change(policy, {
            .replace_default_levels = {{"chat.turn", "on"}},
            .lifetime = LifetimeEdit{"chat.turn", 1000, 60},
        });
        CHECK(p1.ok);
        CHECK(evaluate_grant(p1.next, {"chat.turn", "turn", ""}, {}, 999).verdict == Verdict::Allow);
        CHECK(evaluate_grant(p1.next, {"chat.turn", "turn", ""}, {}, 1000).verdict == Verdict::Deny);
    }
}

void test_peer_book_uses_atomic_write()
{
    const auto dir = make_temp_dir("peerbook");
    pm::node::PeerBook book;
    book.set_hooks({
        .config_dir = [dir] { return dir; },
        .seal_token = [](const std::string& plain, std::string& stored, std::string&) {
            stored = "wrapped:" + plain;
            return true;
        },
        .open_token = [](const std::string& stored) {
            constexpr std::string_view prefix = "wrapped:";
            if (stored.rfind(prefix, 0) == 0)
                return stored.substr(prefix.size());
            return std::string{};
        },
    });

    int writes = 0;
    bool holds_token = false;
    std::string err;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path&) { ++writes; },
        });
        CHECK(book.store_peer("phone-01", "Test Phone", {"https://192.168.1.50:8443"},
                              "tn1_secret_token_example", std::string(64, 'a'), "owner-1",
                              holds_token, err));
        CHECK(holds_token);
    }
    CHECK(writes == 1);

    // Reading peers causes zero writes.
    writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path&) { ++writes; },
        });
        const auto rows = book.peers();
        CHECK(rows.size() == 1);
        CHECK(rows.front().id == "phone-01");
    }
    CHECK(writes == 0);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void test_peer_codec_v4_roundtrip()
{
    using namespace pm::node;

    PeerDocument doc;
    doc.identity = "node-abc";
    PeerRecord peer;
    peer.id = "peer-1";
    peer.name = "Workstation";
    peer.trust = PeerTrust::Paired;
    peer.token_sha256 = std::string(64, 'b');

    auto plan = plan_grant_change(peer.allow_peer, {
        .resource_edits = {
            {"audio.capture", {"audio_in", "mic-usb"}, "use", std::vector<std::string>{"192.168.1.0/24"}},
            {"video.capture", {"video_in", "cam-back"}, "ask", std::vector<std::string>{"192.168.1.0/24"}},
            {"vfs", {"mount", "photos"}, "read", std::vector<std::string>{"192.168.1.0/24"}},
        },
        .lifetime = LifetimeEdit{"chat.turn", 1700003600, 120},
    });
    CHECK(plan.ok);
    peer.allow_peer = plan.next;
    CHECK(peer.allow_peer.capabilities["chat.turn"].rules.size() == 1);
    CHECK(peer.allow_peer.capabilities["chat.turn"].rules.front().conditions.until == 1700003600);
    peer.allow_peer.capabilities["chat.turn"].rules = {CapabilityRule{
        .level = "use",
        .resources = std::nullopt,
        .conditions = RuleConditions{
            .networks = std::vector<std::string>{"192.168.1.0/24"},
            .until = 1700003600,
            .idle_sec = 120,
            .unknown_conditions = nlohmann::json{{"max_fps", 30}},
        },
        .unknown_fields = nlohmann::json{{"origin", "preset"}},
    }};
    peer.allow_peer.capabilities["future.haptics"] = CapabilityPolicy{
        .revision = 4,
        .rules = {},
        .unknown_fields = nlohmann::json{{"vendor", "polymech"}},
    };
    doc.peers.push_back(peer);

    const auto encoded = encode_peer_document_v4(doc);
    PeerDocument decoded;
    std::string err;
    CHECK(decode_peer_document_v4(encoded, decoded, err));
    CHECK(decoded.version == 4);
    CHECK(decoded.identity == "node-abc");
    CHECK(decoded.peers.size() == 1);
    const auto& p = decoded.peers.front();
    CHECK(p.id == "peer-1");
    CHECK(p.allow_peer.revision == peer.allow_peer.revision);
    CHECK(p.allow_peer.capabilities.contains("future.haptics"));
    CHECK(p.allow_peer.capabilities.at("future.haptics").unknown_fields["vendor"] == "polymech");
    const auto& chat_rule = p.allow_peer.capabilities.at("chat.turn").rules.front();
    CHECK(chat_rule.conditions.until == 1700003600);
    CHECK(chat_rule.conditions.idle_sec == 120);
    CHECK(chat_rule.conditions.unknown_conditions["max_fps"] == 30);
    CHECK(chat_rule.unknown_fields["origin"] == "preset");

    const ArrivalContext lan{"192.168.1.5", "192.168.1.9"};
    CHECK(evaluate_grant(p.allow_peer, {"audio.capture", "start", "audio_in:mic-usb"}, lan).verdict == Verdict::Allow);
    CHECK(evaluate_grant(p.allow_peer, {"video.capture", "start", "video_in:cam-back"}, lan).verdict == Verdict::Ask);
    CHECK(evaluate_grant(p.allow_peer, {"vfs", "read", "mount:photos"}, lan).verdict == Verdict::Allow);
}

void test_save_peer_access_and_session_cancel()
{
    using namespace pm::node;

    const auto dir = make_temp_dir("save-access");
    PeerAccessStore store(ProfilePaths::for_profile(dir));

    // Read-only on missing devices.json -> 0 writes.
    int writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path&) { ++writes; },
        });
        PeerDocument empty_doc;
        std::string err;
        CHECK(store.load_document(empty_doc, err));
        CHECK(empty_doc.peers.empty());
    }
    CHECK(writes == 0);

    // Seed one paired peer.
    PeerDocument seed;
    seed.identity = "host-a";
    PeerRecord peer;
    peer.id = "peer-cancel";
    peer.name = "Phone";
    peer.trust = PeerTrust::Paired;
    seed.peers.push_back(peer);
    std::string err;
    CHECK(store.save_document(seed, err));

    // T11: LiveSession on vfs and audio.capture. Editing vfs cancels ONLY vfs.
    LiveSession vfs_session("peer-cancel", "vfs", 1);
    LiveSession audio_session("peer-cancel", "audio.capture", 1);
    CHECK(!vfs_session.cancelled());
    CHECK(!audio_session.cancelled());

    const auto saved = store.save_peer_access({
        .peer_id = "peer-cancel",
        .patch = {
            .expected_revision = 1,
            .resource_edits = {{"vfs", {"mount", "photos"}, "read", std::nullopt}},
        },
    });
    CHECK(saved.ok);
    CHECK(saved.changed);
    CHECK(vfs_session.cancelled());
    CHECK(!audio_session.cancelled());

    // T20: Stale revision rejected with 0 persisted writes.
    writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path&) { ++writes; },
        });
        const auto stale = store.save_peer_access({
            .peer_id = "peer-cancel",
            .patch = {
                .expected_revision = 1,
                .replace_default_levels = {{"audio.capture", "use"}},
            },
        });
        CHECK(!stale.ok);
    }
    CHECK(writes == 0);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void test_two_profiles_and_preset_two_file_recovery()
{
    using namespace pm::node;
    using namespace pm::node::chat;

    // T21: Two independent profiles in one process, distinct presets, zero cross-talk.
    const auto dir_a = make_temp_dir("prof-a");
    const auto dir_b = make_temp_dir("prof-b");
    PeerAccessStore peers_a(ProfilePaths::for_profile(dir_a));
    PresetStore presets_a(ProfilePaths::for_profile(dir_a));
    PeerAccessStore peers_b(ProfilePaths::for_profile(dir_b));
    PresetStore presets_b(ProfilePaths::for_profile(dir_b));

    // Read-only catalog & assignment on missing files -> 0 writes!
    int writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .on_committed = [&](const std::filesystem::path&) { ++writes; },
        });
        std::vector<PresetCatalogEntry> cat;
        std::string err;
        CHECK(presets_a.load_catalog(cat, err));
        CHECK(cat.size() == 4);
        CHECK(presets_a.load_assignment("web-guest1").empty());
        CHECK(presets_a.resolve_preset("web-guest1", true, true, false).id == "basic");
    }
    CHECK(writes == 0);

    // Seed guest peer on profile A and native peer on profile B.
    std::string err;
    {
        PeerDocument doc_a;
        doc_a.identity = "node-a";
        PeerRecord guest;
        guest.id = "web-guest1";
        guest.name = "Browser Guest";
        guest.trust = PeerTrust::Paired;
        guest.guest = true;
        doc_a.peers.push_back(guest);
        CHECK(peers_a.save_document(doc_a, err));

        PeerDocument doc_b;
        doc_b.identity = "node-b";
        PeerRecord native;
        native.id = "peer-b";
        native.name = "Laptop B";
        native.trust = PeerTrust::Paired;
        doc_b.peers.push_back(native);
        CHECK(peers_b.save_document(doc_b, err));
    }

    // T23: Guest preset enable sets chat.turn + until = now + 3600 + networks in one commit.
    ChatSharing sharing_a(peers_a, presets_a);
    const std::int64_t t0 = 1700000000;
    const auto r1 = sharing_a.change_preset({
        .peer_id = "web-guest1",
        .expected_revision = 1,
        .preset_id = "basic",
        .guest_networks = std::vector<std::string>{"192.168.1.0/24"},
        .now_unix = t0,
    });
    CHECK(r1.ok);
    CHECK(r1.committed_grant);
    CHECK(!r1.assignment_pending);
    CHECK(r1.assigned_preset == "basic");
    CHECK(r1.peer.allow_peer.capabilities.at("chat.turn").rules.front().conditions.until == t0 + 3600);
    CHECK(presets_a.load_assignment("web-guest1") == "basic");
    CHECK(presets_b.load_assignment("web-guest1").empty());

    // T22: Simulate failure on the 2nd file write (share-grants.json) during change_preset("full").
    {
        media::fs::ScopedAtomicWriteProbe probe({
            .before_replace = [&](const std::filesystem::path& path, std::string& abort_err) {
                if (path.filename() == "share-grants.json") {
                    abort_err = "simulated crash before share-grants replace";
                    return false;
                }
                return true;
            },
        });
        const auto r2 = sharing_a.change_preset({
            .peer_id = "web-guest1",
            .expected_revision = r1.peer.allow_peer.revision,
            .preset_id = "full",
            .now_unix = t0 + 10,
        });
        CHECK(!r2.ok);
        CHECK(r2.committed_grant);
        CHECK(r2.assignment_pending);
    }
    // Live share-grants.json was NOT corrupted (still "basic"), while devices.json committed tools=use.
    CHECK(presets_a.load_assignment("web-guest1") == "basic");
    PeerRecord reloaded;
    CHECK(peers_a.find_peer("web-guest1", reloaded, err));
    CHECK(evaluate_grant(reloaded.allow_peer, {"tools.call", "call", ""}, {}, t0 + 10).verdict == Verdict::Allow);

    // Retry converges both files cleanly.
    const auto r3 = sharing_a.change_preset({
        .peer_id = "web-guest1",
        .expected_revision = reloaded.allow_peer.revision,
        .preset_id = "full",
        .now_unix = t0 + 20,
    });
    CHECK(r3.ok);
    CHECK(presets_a.load_assignment("web-guest1") == "full");

    // Cross-codec interop: legacy pm::lan::PairStore reads devices.json written by PeerAccessStore.
    pm::lan::PairStore legacy(ProfilePaths::for_profile(dir_a).devices_file);
    pm::lan::Peer legacy_peer;
    CHECK(legacy.find("web-guest1", legacy_peer, err));
    CHECK(legacy_peer.allow_peer.chat == "on");
    CHECK(legacy_peer.allow_peer.tools == "on");
    CHECK(legacy_peer.allow_peer.revision == r3.peer.allow_peer.revision);

    // Turning preset off also stays v4-valid for legacy PairStore.
    const auto r4 = sharing_a.change_preset({
        .peer_id = "web-guest1",
        .expected_revision = r3.peer.allow_peer.revision,
        .preset_id = "off",
        .now_unix = t0 + 30,
    });
    CHECK(r4.ok);
    CHECK(legacy.find("web-guest1", legacy_peer, err));
    CHECK(legacy_peer.allow_peer.chat == "off");
    CHECK(legacy_peer.allow_peer.tools == "off");

    std::error_code ec;
    std::filesystem::remove_all(dir_a, ec);
    std::filesystem::remove_all(dir_b, ec);
}

void test_lan_only_full_profile_roundtrip_and_identity_store()
{
    using namespace pm::node;

    const auto dir = make_temp_dir("lan-only-roundtrip");
    const auto paths = ProfilePaths::for_profile(dir);
    std::string err;

    // 1. IdentityStore: strictly read-only on missing file, atomic write + version check.
    int writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({.on_committed = [&](const auto&) { ++writes; }});
        InstallationIdentity missing;
        CHECK(read_identity_file(paths.identity_file, missing, err));
        CHECK(missing.id.empty());
        CHECK(writes == 0);
        CHECK(!std::filesystem::exists(paths.identity_file));

        InstallationIdentity ident{.version = 1, .id = "node-desktop-1", .fingerprint = "abcd", .created = "2026-12-25T00:00:00Z"};
        CHECK(write_identity_file(paths.identity_file, ident, err));
        CHECK(writes == 1);

        InstallationIdentity loaded;
        CHECK(read_identity_file(paths.identity_file, loaded, err));
        CHECK(loaded.id == "node-desktop-1");
        CHECK(loaded.fingerprint == "abcd");
    }

    // 2. Full -> LAN-only -> Full profile round-trip:
    // Seed a peer with Chat, Tools, Search, Wake, reserved, and unknown capabilities.
    PeerAccessStore store(paths);
    PeerDocument doc;
    doc.identity = "node-desktop-1";
    PeerRecord peer;
    peer.id = "phone-full-1";
    peer.name = "Phone";
    peer.trust = PeerTrust::Paired;
    peer.token_sha256 = std::string(64, 'c');
    peer.allow_peer.revision = 5;
    peer.allow_peer.capabilities["chat.turn"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{
            .level = "use",
            .conditions = RuleConditions{.until = 1800000000, .idle_sec = 300},
        }},
    };
    peer.allow_peer.capabilities["tools.call"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{.level = "use", .resources = std::vector<ResourceRef>{{"tool", "read_file"}}}},
    };
    peer.allow_peer.capabilities["search"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{.level = "content"}},
    };
    peer.allow_peer.capabilities["host.wake"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{.level = "use"}},
    };
    peer.allow_peer.capabilities["audio.playback"] = CapabilityPolicy{
        .revision = 3,
        .rules = {CapabilityRule{.level = "use"}},
    };
    peer.allow_peer.capabilities["future.haptics"] = CapabilityPolicy{
        .revision = 4,
        .rules = {},
        .unknown_fields = nlohmann::json{{"vendor", "polymech"}},
    };
    doc.peers.push_back(peer);
    CHECK(store.save_document(doc, err, false));

    // A LAN-only host edits ONLY `vfs` and `audio.capture` — Chat/Tools/Search/Wake/reserved/unknown stay intact.
    const auto lan_edit = store.save_peer_access({
        .peer_id = "phone-full-1",
        .patch = GrantPatch{
            .expected_revision = 5,
            .replace_default_levels = {{"vfs", "read"}},
            .resource_edits = {{"audio.capture", {"audio_in", "mic-1"}, "use", std::nullopt}},
        },
    });
    CHECK(lan_edit.ok);
    CHECK(lan_edit.peer.allow_peer.revision == 6);

    PeerRecord reloaded;
    CHECK(store.find_peer("phone-full-1", reloaded, err));
    CHECK(evaluate_grant(reloaded.allow_peer, {"vfs", "read", "mount:any"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(reloaded.allow_peer, {"audio.capture", "start", "audio_in:mic-1"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(reloaded.allow_peer, {"chat.turn", "turn", ""}, {}, 1700000000).verdict == Verdict::Allow);
    CHECK(reloaded.allow_peer.capabilities.at("chat.turn").rules.front().conditions.until == 1800000000);
    CHECK(evaluate_grant(reloaded.allow_peer, {"tools.call", "call", "tool:read_file"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(reloaded.allow_peer, {"search", "read", ""}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(reloaded.allow_peer, {"host.wake", "send", ""}).verdict == Verdict::Allow);
    CHECK(reloaded.allow_peer.capabilities.contains("audio.playback"));
    CHECK(reloaded.allow_peer.capabilities.contains("future.haptics"));
    CHECK(reloaded.allow_peer.capabilities.at("future.haptics").unknown_fields["vendor"] == "polymech");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

} // namespace

int main()
{
    test_atomic_write_probe();
    test_profile_paths();
    test_guest_policy();
    test_grant_evaluate_and_per_device_rules();
    test_peer_book_uses_atomic_write();
    test_peer_codec_v4_roundtrip();
    test_save_peer_access_and_session_cancel();
    test_two_profiles_and_preset_two_file_recovery();
    test_lan_only_full_profile_roundtrip_and_identity_store();

    if (g_failures > 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "ok: node-policy (atomic probe, profile paths, guest policy, per-device grants, v4 codec, save_peer_access, session cancel, two-profile preset recovery, lan-only roundtrip, identity store)\n";
    return 0;
}
