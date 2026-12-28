#include "pm/node/admission.hpp"
#include "pm/node/command_catalog.hpp"
#include "pm/node/grants.hpp"
#include "pm/server/options.hpp"
#include "pm/node/guest_policy.hpp"
#include "pm/node/responses_policy.hpp"
#include "pm/node/tool_registry.hpp"
#include "pm/node/identity_store.hpp"
#include "pm/node/json_file_storage.hpp"
#include "pm/node/leases.hpp"
#include "pm/node/memory_storage.hpp"
#include "pm/node/methods.hpp"
#include "pm/node/owner_methods.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/peer_book.hpp"
#include "pm/node/peer_codec_v4.hpp"
#include "pm/node/peer_consent.hpp"
#include "pm/node/peer_methods.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/server/features.hpp"
#include "pm/node/folders.hpp"
#include "pm/server/shared_folder.hpp"
#include "pm/node/pairing.hpp"
#include "pm/node/preset_sharing.hpp"
#include "pm/node/profile_paths.hpp"
#include "pm/node/runtime.hpp"
#include "pm/node/sessions.hpp"

#include "lan/mesh_consent.hpp"
#include "lan/pair_store.hpp"
#include "fs/atomic_write.hpp"
#include "security/questions.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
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
    CHECK(policy.is_allowed_v1_route("POST", "/v1/responses"));
    CHECK(policy.is_allowed_v1_route("GET", "/v1/models"));
    CHECK(policy.is_allowed_v1_route("DELETE", "/v1/chat/session"));
    CHECK(!policy.is_allowed_v1_route("GET", "/v1/vfs/mounts"));
    CHECK(!policy.is_allowed_v1_route("POST", "/v1/audio/capture"));
}

void test_responses_tool_intersection()
{
    using pm::node::chat::PeerToolAuthority;
    using pm::node::chat::RequestedResponseTool;
    using pm::node::chat::ResponsesToolKind;
    using pm::node::chat::plan_responses_tools;

    RequestedResponseTool files;
    files.kind = ResponsesToolKind::TanitBuiltin;
    files.tanit_pack = "files";
    files.name = "tanit:files";

    PeerToolAuthority owner;
    owner.is_owner_loopback = true;
    owner.expanded_tanit_candidates = {"write_file", "file_read"};
    const auto owner_plan = plan_responses_tools({files}, owner);
    CHECK(owner_plan.tanit_allowed.size() == 2);
    CHECK(owner_plan.tanit_ask.empty());

    RequestedResponseTool empty_allow = files;
    empty_allow.allowed_tools_set = true;
    const auto empty_plan = plan_responses_tools({empty_allow}, owner);
    CHECK(empty_plan.tanit_allowed.empty());

    RequestedResponseTool unknown = files;
    unknown.allowed_tools_set = true;
    unknown.allowed_tools = {"run"};
    const auto unknown_plan = plan_responses_tools({unknown}, owner);
    CHECK(unknown_plan.tanit_allowed.empty());
    CHECK(!unknown_plan.denied.empty());
    CHECK(unknown_plan.denied.front().reason == "tool_not_in_pack");

    PeerToolAuthority peer;
    peer.is_owner_loopback = false;
    peer.has_peer_policy = true;
    peer.expanded_tanit_candidates = {"write_file"};
    peer.peer_policy.capabilities["tools.call"] = pm::node::CapabilityPolicy{
        .rules = {pm::node::CapabilityRule{.level = "off"}},
    };
    const auto denied_plan = plan_responses_tools({files}, peer);
    CHECK(denied_plan.tanit_allowed.empty());
    CHECK(denied_plan.tanit_ask.empty());

    peer.peer_policy.capabilities["tools.call"] = pm::node::CapabilityPolicy{
        .rules = {pm::node::CapabilityRule{.level = "ask"}},
    };
    const auto ask_plan = plan_responses_tools({files}, peer);
    CHECK(ask_plan.tanit_allowed.empty());
    CHECK(ask_plan.tanit_ask.size() == 1);

    RequestedResponseTool mcp;
    mcp.kind = ResponsesToolKind::Mcp;
    mcp.server_label = "demo";
    mcp.server_url = "http://127.0.0.1:9/mcp";
    const auto mcp_plan = plan_responses_tools({mcp}, peer);
    CHECK(mcp_plan.mcp_servers.empty());
    CHECK(!mcp_plan.denied.empty());
    CHECK(mcp_plan.denied.front().reason == "remote_mcp_url_forbidden");

    peer.daemon_no_tools = true;
    const auto mcp_no_tools = plan_responses_tools({mcp}, peer);
    CHECK(mcp_no_tools.mcp_servers.empty());
    CHECK(!mcp_no_tools.denied.empty());
    CHECK(mcp_no_tools.denied.front().reason == "remote_mcp_url_forbidden");

    RequestedResponseTool weather;
    weather.kind = ResponsesToolKind::Function;
    weather.name = "Write_File";
    PeerToolAuthority owner_tools;
    owner_tools.is_owner_loopback = true;
    owner_tools.expanded_tanit_candidates = {"write_file"};
    const auto collide_plan = plan_responses_tools({files, weather}, owner_tools);
    const auto collide_registry = pm::node::chat::build_tool_registry(collide_plan);
    CHECK(!collide_registry.ok);

    RequestedResponseTool lookup;
    lookup.kind = ResponsesToolKind::Function;
    lookup.name = "get_weather";
    const auto mixed_plan = plan_responses_tools({files, lookup}, owner_tools);
    const auto mixed_registry = pm::node::chat::build_tool_registry(mixed_plan);
    CHECK(mixed_registry.ok);
    CHECK(pm::node::chat::find_tool_executor(mixed_registry.registry, "GET_WEATHER")
          == pm::node::chat::ToolExecutor::Client);
    CHECK(pm::node::chat::find_tool_executor(mixed_registry.registry, "write_file")
          == pm::node::chat::ToolExecutor::Tanit);
}

void test_grant_evaluate_and_per_device_rules()
{
    using namespace pm::node;

    GrantPolicy policy;
    // T5 & T6: stored empty networks list matches no address (R8).
    {
        GrantPolicy empty_net_policy;
        empty_net_policy.capabilities["vfs"] = CapabilityPolicy{
            .revision = 1,
            .rules = {CapabilityRule{
                .level = "read",
                .conditions = RuleConditions{.networks = std::vector<std::string>{}},
            }},
        };
        const auto d = evaluate_grant(empty_net_policy, {"vfs", "read", "mount:photos"}, {"192.168.1.10", "192.168.1.20"});
        CHECK(d.verdict == Verdict::Deny);
    }

    // D6: an edit with an empty network list clears the condition (never writes `networks: []`) and is Widened.
    {
        GrantPolicy restricted;
        restricted.capabilities["vfs"] = CapabilityPolicy{
            .revision = 1,
            .rules = {CapabilityRule{
                .level = "read",
                .resources = std::vector<ResourceRef>{{"mount", "photos"}},
                .conditions = RuleConditions{.networks = std::vector<std::string>{"192.168.1.0/24"}},
            }},
        };
        auto cleared = plan_grant_edit(restricted, {
            .expected_revision = 1,
            .capabilities = {CapabilityEdit{
                .capability = "vfs",
                .networks = std::vector<std::string>{},
            }},
        });
        CHECK(static_cast<bool>(cleared));
        CHECK(cleared->changed());
        CHECK(cleared->changes.size() == 1);
        CHECK(cleared->changes[0].kind == CapabilityChange::Kind::Widened);
        CHECK(cleared->cancel_capabilities().empty());
        CHECK(!cleared->next.capabilities.at("vfs").rules[0].conditions.networks.has_value());
        CHECK(evaluate_grant(cleared->next, {"vfs", "read", "mount:photos"}, {"10.0.0.5"}).verdict == Verdict::Allow);
        CHECK(evaluate_grant(cleared->next, {"vfs", "read", "mount:other"}, {"10.0.0.5"}).verdict == Verdict::Deny);
    }

    // Arrival must match local_ipv4, not remote_ipv4.
    {
        auto plan = plan_grant_edit(policy, {
            .capabilities = {CapabilityEdit{
                .capability = "vfs",
                .level = "read",
                .networks = std::vector<std::string>{"192.168.1.0/24"},
            }},
        });
        CHECK(static_cast<bool>(plan));
        CHECK(evaluate_grant(plan->next, {"vfs", "read", "mount:photos"}, {"192.168.1.5", "10.0.0.9"}).verdict
              == Verdict::Allow);
        CHECK(evaluate_grant(plan->next, {"vfs", "read", "mount:photos"}, {"10.0.0.9", "192.168.1.5"}).verdict
              == Verdict::Deny);
        CHECK(evaluate_grant(plan->next, {"vfs", "write", "mount:photos"}, {"192.168.1.5", "10.0.0.9"}).verdict
              == Verdict::Deny);
    }

    // T8 & T9: Ask is never Allow; reserved capability is Unsupported.
    {
        auto plan = plan_grant_edit(policy, {
            .capabilities = {CapabilityEdit{.capability = "audio.capture", .level = "ask"}},
        });
        CHECK(static_cast<bool>(plan));
        CHECK(evaluate_grant(plan->next, {"audio.capture", "start", "audio_in:mic-0"}).verdict == Verdict::Ask);
        CHECK(evaluate_grant(plan->next, {"video.control", "start", ""}).verdict == Verdict::Unsupported);
        CHECK(evaluate_grant(plan->next, {"future.robot.arm", "move", ""}).verdict == Verdict::Unsupported);
    }

    // T25: Per-device grants on one peer (audio.capture + video.capture) without scalar fields.
    {
        GrantPolicy base;
        base.capabilities["future.custom"] = CapabilityPolicy{
            .revision = 7,
            .rules = {},
            .unknown_fields_json = R"({"note":"preserve-me"})",
        };
        const std::vector<std::string> lan_net{"192.168.1.0/24"};
        auto plan = plan_grant_edit(base, {
            .expected_revision = 1,
            .capabilities = {
                CapabilityEdit{
                    .capability = "audio.capture",
                    .resource_levels = {
                        {{"audio_in", "mic-usb"}, "use", lan_net},
                        {{"audio_in", "mic-builtin"}, "ask", lan_net},
                    },
                },
                CapabilityEdit{
                    .capability = "video.capture",
                    .resource_levels = {
                        {{"video_in", "cam-back"}, "use", lan_net},
                    },
                },
                CapabilityEdit{
                    .capability = "vfs",
                    .resource_levels = {
                        {{"mount", "photos"}, "read", lan_net},
                        {{"mount", "inbox"}, "write", lan_net},
                    },
                },
            },
        });
        CHECK(static_cast<bool>(plan));
        CHECK(plan->changed());
        CHECK(plan->next.revision == 2);
        CHECK(plan->next.capability_revision("audio.capture") == 1);
        CHECK(plan->next.capability_revision("video.capture") == 1);
        CHECK(plan->next.capability_revision("vfs") == 1);
        CHECK(plan->next.capability_revision("chat.turn") == 0);
        // Unknown capability preserved verbatim.
        CHECK(plan->next.capabilities.contains("future.custom"));
        CHECK(plan->next.capabilities.at("future.custom").unknown_fields_json == R"({"note":"preserve-me"})");

        const ArrivalContext lan{"192.168.1.42", "192.168.1.99", "", "peer-1"};
        CHECK(evaluate_grant(plan->next, {"audio.capture", "start", "audio_in:mic-usb"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan->next, {"audio.capture", "start", "audio_in:mic-builtin"}, lan).verdict == Verdict::Ask);
        CHECK(evaluate_grant(plan->next, {"audio.capture", "start", "audio_in:mic-other"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan->next, {"video.capture", "start", "video_in:cam-back"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan->next, {"video.capture", "start", "video_in:cam-front"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan->next, {"vfs", "read", "mount:photos"}, lan).verdict == Verdict::Allow);
        CHECK(evaluate_grant(plan->next, {"vfs", "write", "mount:photos"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(plan->next, {"vfs", "write", "mount:inbox"}, lan).verdict == Verdict::Allow);

        // T10: Editing only audio.capture leaves vfs revision untouched.
        const int vfs_rev_before = plan->next.capability_revision("vfs");
        const int audio_rev_before = plan->next.capability_revision("audio.capture");
        auto step2 = plan_grant_edit(plan->next, {
            .expected_revision = plan->next.revision,
            .capabilities = {CapabilityEdit{
                .capability = "audio.capture",
                .resource_levels = {{{"audio_in", "mic-usb"}, "off", std::nullopt}},
            }},
        });
        CHECK(static_cast<bool>(step2));
        CHECK(step2->next.capability_revision("vfs") == vfs_rev_before);
        CHECK(step2->next.capability_revision("audio.capture") == audio_rev_before + 1);
        CHECK(evaluate_grant(step2->next, {"audio.capture", "start", "audio_in:mic-usb"}, lan).verdict == Verdict::Deny);
        CHECK(evaluate_grant(step2->next, {"audio.capture", "start", "audio_in:mic-builtin"}, lan).verdict == Verdict::Ask);

        // Stale revision rejected.
        auto stale = plan_grant_edit(step2->next, {
            .expected_revision = 1,
            .capabilities = {CapabilityEdit{.capability = "chat.turn", .level = "on"}},
        });
        CHECK(!stale);
    }

    // Injected clock expiry.
    {
        auto p1 = plan_grant_edit(policy, {
            .capabilities = {CapabilityEdit{
                .capability = "chat.turn",
                .level = "on",
                .lifetime = Lifetime{1000, 60},
            }},
        });
        CHECK(static_cast<bool>(p1));
        CHECK(evaluate_grant(p1->next, {"chat.turn", "turn", ""}, {}, 999).verdict == Verdict::Allow);
        CHECK(evaluate_grant(p1->next, {"chat.turn", "turn", ""}, {}, 1000).verdict == Verdict::Deny);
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

    const std::vector<std::string> lan_net{"192.168.1.0/24"};
    auto plan = plan_grant_edit(peer.allow_peer, {
        .capabilities = {
            CapabilityEdit{.capability = "audio.capture", .resource_levels = {{{"audio_in", "mic-usb"}, "use", lan_net}}},
            CapabilityEdit{.capability = "video.capture", .resource_levels = {{{"video_in", "cam-back"}, "ask", lan_net}}},
            CapabilityEdit{.capability = "vfs", .resource_levels = {{{"mount", "photos"}, "read", lan_net}}},
            CapabilityEdit{.capability = "chat.turn", .lifetime = Lifetime{1700003600, 120}},
        },
    });
    CHECK(static_cast<bool>(plan));
    peer.allow_peer = plan->next;
    CHECK(peer.allow_peer.capabilities["chat.turn"].rules.size() == 1);
    CHECK(peer.allow_peer.capabilities["chat.turn"].rules.front().conditions.until == 1700003600);
    peer.allow_peer.capabilities["chat.turn"].rules = {CapabilityRule{
        .level = "use",
        .resources = std::nullopt,
        .conditions = RuleConditions{
            .networks = std::vector<std::string>{"192.168.1.0/24"},
            .until = 1700003600,
            .idle_sec = 120,
            .unknown_conditions_json = R"({"max_fps":30})",
        },
        .unknown_fields_json = R"({"origin":"preset"})",
    }};
    peer.allow_peer.capabilities["future.haptics"] = CapabilityPolicy{
        .revision = 4,
        .rules = {},
        .unknown_fields_json = R"({"vendor":"polymech"})",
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
    CHECK(nlohmann::json::parse(p.allow_peer.capabilities.at("future.haptics").unknown_fields_json)["vendor"] == "polymech");
    const auto& chat_rule = p.allow_peer.capabilities.at("chat.turn").rules.front();
    CHECK(chat_rule.conditions.until == 1700003600);
    CHECK(chat_rule.conditions.idle_sec == 120);
    CHECK(nlohmann::json::parse(chat_rule.conditions.unknown_conditions_json)["max_fps"] == 30);
    CHECK(nlohmann::json::parse(chat_rule.unknown_fields_json)["origin"] == "preset");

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

    // Seed one paired peer with vfs=write and audio.capture=use.
    PeerDocument seed;
    seed.identity = "host-a";
    PeerRecord peer;
    peer.id = "peer-cancel";
    peer.name = "Phone";
    peer.trust = PeerTrust::Paired;
    peer.allow_peer.capabilities["vfs"] = CapabilityPolicy{
        .revision = 1,
        .rules = {CapabilityRule{.level = "write"}},
    };
    peer.allow_peer.capabilities["audio.capture"] = CapabilityPolicy{
        .revision = 1,
        .rules = {CapabilityRule{.level = "use"}},
    };
    seed.peers.push_back(peer);
    std::string err;
    CHECK(store.save_document(seed, err));

    // T11: LiveSession on vfs and audio.capture. Narrowing vfs cancels ONLY vfs.
    LiveSession vfs_session("peer-cancel", "vfs", 1);
    LiveSession audio_session("peer-cancel", "audio.capture", 1);
    CHECK(!vfs_session.cancelled());
    CHECK(!audio_session.cancelled());

    const auto saved = store.save_peer_access({
        .peer_id = "peer-cancel",
        .edit = {
            .expected_revision = 1,
            .capabilities = {CapabilityEdit{.capability = "vfs", .level = "read"}},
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
            .edit = {
                .expected_revision = 1,
                .capabilities = {CapabilityEdit{.capability = "audio.capture", .level = "use"}},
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
        .unknown_fields_json = R"({"vendor":"polymech"})",
    };
    doc.peers.push_back(peer);
    CHECK(store.save_document(doc, err, false));

    // A LAN-only host edits ONLY `vfs` and `audio.capture` — Chat/Tools/Search/Wake/reserved/unknown stay intact.
    const auto lan_edit = store.save_peer_access({
        .peer_id = "phone-full-1",
        .edit = GrantEdit{
            .expected_revision = 5,
            .capabilities = {
                CapabilityEdit{.capability = "vfs", .level = "read", .resources = ResourceScope::Everything()},
                CapabilityEdit{.capability = "audio.capture", .resource_levels = {{{"audio_in", "mic-1"}, "use", std::nullopt}}},
            },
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
    CHECK(nlohmann::json::parse(reloaded.allow_peer.capabilities.at("future.haptics").unknown_fields_json)["vendor"] == "polymech");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void test_v4_backport_preserve_resources_noop_and_single_rule()
{
    using namespace pm::node;
    using namespace pm::node::chat;

    const auto dir = make_temp_dir("v4-backport");
    const auto paths = ProfilePaths::for_profile(dir);
    PeerAccessStore store(paths);
    std::string err;

    // Seed a peer with restricted vfs (2 folders + network), restricted tools.call, and active audio.
    PeerDocument doc;
    doc.identity = "host-v4";
    PeerRecord peer;
    peer.id = "phone-restricted";
    peer.name = "RMX3840";
    peer.trust = PeerTrust::Paired;
    peer.token_sha256 = std::string(64, 'd');
    peer.allow_peer.revision = 10;
    peer.allow_peer.capabilities["vfs"] = CapabilityPolicy{
        .revision = 3,
        .rules = {CapabilityRule{
            .level = "write",
            .resources = std::vector<ResourceRef>{{"mount", "photos"}, {"mount", "docs"}},
            .conditions = RuleConditions{.networks = std::vector<std::string>{"192.168.1.0/24"}},
        }},
    };
    peer.allow_peer.capabilities["tools.call"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{
            .level = "use",
            .resources = std::vector<ResourceRef>{{"tool", "read_file"}},
        }},
    };
    peer.allow_peer.capabilities["audio.capture"] = CapabilityPolicy{
        .revision = 2,
        .rules = {CapabilityRule{.level = "use"}},
    };
    doc.peers.push_back(peer);
    CHECK(store.save_document(doc, err, false));

    // V1 (D1): level edit keeps resource list and networks; never widens to other folders.
    const auto v1 = store.save_peer_access({
        .peer_id = "phone-restricted",
        .edit = {
            .expected_revision = 10,
            .capabilities = {CapabilityEdit{.capability = "vfs", .level = "read"}},
        },
    });
    CHECK(v1.ok);
    CHECK(v1.changed);
    CHECK(v1.peer.allow_peer.revision == 11);
    CHECK(evaluate_grant(v1.peer.allow_peer, {"vfs", "read", "mount:photos"}, {"192.168.1.5"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(v1.peer.allow_peer, {"vfs", "read", "mount:docs"}, {"192.168.1.5"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(v1.peer.allow_peer, {"vfs", "read", "mount:secret"}, {"192.168.1.5"}).verdict == Verdict::Deny);
    CHECK(evaluate_grant(v1.peer.allow_peer, {"vfs", "write", "mount:photos"}, {"192.168.1.5"}).verdict == Verdict::Deny);
    CHECK(evaluate_grant(v1.peer.allow_peer, {"vfs", "read", "mount:photos"}, {"10.0.0.5"}).verdict == Verdict::Deny);

    // V2 (D1): replacing networks keeps the folder list and the level.
    const auto v2 = store.save_peer_access({
        .peer_id = "phone-restricted",
        .edit = {
            .expected_revision = 11,
            .capabilities = {CapabilityEdit{
                .capability = "vfs",
                .networks = std::vector<std::string>{"192.168.1.0/24", "10.0.0.0/24"},
            }},
        },
    });
    CHECK(v2.ok);
    CHECK(v2.changed);
    CHECK(evaluate_grant(v2.peer.allow_peer, {"vfs", "read", "mount:photos"}, {"10.0.0.5"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(v2.peer.allow_peer, {"vfs", "read", "mount:secret"}, {"10.0.0.5"}).verdict == Verdict::Deny);

    // V4 (D2): saving identical values writes 0 files, bumps no revision, and cancels no live session.
    LiveSession vfs_sess("phone-restricted", "vfs", 5);
    LiveSession audio_sess("phone-restricted", "audio.capture", 2);
    int writes = 0;
    int notifier_calls = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({.on_committed = [&](const auto&) { ++writes; }});
        const auto noop = store.save_peer_access({
            .peer_id = "phone-restricted",
            .edit = {
                .expected_revision = v2.peer.allow_peer.revision,
                .capabilities = {
                    CapabilityEdit{.capability = "vfs", .level = "read"},
                    CapabilityEdit{.capability = "audio.capture", .level = "use"},
                },
            },
        }, [&](std::string_view, const std::vector<std::string>&) { ++notifier_calls; });
        CHECK(noop.ok);
        CHECK(!noop.changed);
        CHECK(noop.peer.allow_peer.revision == v2.peer.allow_peer.revision);
    }
    CHECK(writes == 0);
    CHECK(notifier_calls == 0);
    CHECK(!vfs_sess.cancelled());
    CHECK(!audio_sess.cancelled());

    // V5 (D2/R9): widening vfs read -> write does NOT cancel vfs_sess or audio_sess.
    const auto widen = store.save_peer_access({
        .peer_id = "phone-restricted",
        .edit = {
            .expected_revision = v2.peer.allow_peer.revision,
            .capabilities = {
                CapabilityEdit{.capability = "vfs", .level = "write"},
                CapabilityEdit{.capability = "audio.capture", .level = "use"},
            },
        },
    });
    CHECK(widen.ok);
    CHECK(widen.changed);
    CHECK(widen.cancel_capabilities.empty());
    CHECK(!vfs_sess.cancelled());
    CHECK(!audio_sess.cancelled());

    // V3 (D1): ChatSharing::change_preset preserves tools.call resource restriction.
    PresetStore presets(paths);
    ChatSharing sharing(store, presets);
    const auto preset_res = sharing.change_preset({
        .peer_id = "phone-restricted",
        .expected_revision = widen.peer.allow_peer.revision,
        .preset_id = "full",
    });
    CHECK(preset_res.ok);
    CHECK(evaluate_grant(preset_res.peer.allow_peer, {"tools.call", "call", "tool:read_file"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(preset_res.peer.allow_peer, {"tools.call", "call", "tool:exec_shell"}).verdict == Verdict::Deny);

    // V4 for presets (D4): Re-applying the same preset is a no-op (no revision bump, no cancel).
    const auto preset_again = sharing.change_preset({
        .peer_id = "phone-restricted",
        .expected_revision = preset_res.peer.allow_peer.revision,
        .preset_id = "full",
    });
    CHECK(preset_again.ok);
    CHECK(preset_again.peer.allow_peer.revision == preset_res.peer.allow_peer.revision);

    // V7 (R6/D3): ResourceScope::Only writes ONE single rule so legacy PairStore can still read & edit it.
    const auto rep = store.save_peer_access({
        .peer_id = "phone-restricted",
        .edit = {
            .expected_revision = preset_again.peer.allow_peer.revision,
            .capabilities = {CapabilityEdit{
                .capability = "vfs",
                .level = "read",
                .resources = ResourceScope::Only({{"mount", "photos"}, {"mount", "music"}}),
            }},
        },
    });
    CHECK(rep.ok);
    CHECK(rep.peer.allow_peer.capabilities.at("vfs").rules.size() == 1);
    pm::lan::PairStore legacy(paths.devices_file);
    pm::lan::Peer legacy_peer;
    CHECK(legacy.find("phone-restricted", legacy_peer, err));
    CHECK(pm::lan::grant_resource_allowed(legacy_peer.allow_peer, pm::lan::k_cap_vfs, "mount:photos"));
    CHECK(pm::lan::grant_resource_allowed(legacy_peer.allow_peer, pm::lan::k_cap_vfs, "mount:music"));
    CHECK(!pm::lan::grant_resource_allowed(legacy_peer.allow_peer, pm::lan::k_cap_vfs, "mount:docs"));
    // Legacy set_grant succeeds because it is a single rule (not refused by rules_editable).
    CHECK(legacy.set_grant("phone-restricted", pm::lan::VfsGrant::Write, {"192.168.1.0/24"}, legacy_peer, err));
    CHECK(pm::lan::grant_resource_allowed(legacy_peer.allow_peer, pm::lan::k_cap_vfs, "mount:photos"));
    CHECK(!pm::lan::grant_resource_allowed(legacy_peer.allow_peer, pm::lan::k_cap_vfs, "mount:docs"));

    // V6 (R1): multi-rule vfs preserves both rules when level changes.
    GrantPolicy multi;
    multi.revision = 1;
    multi.capabilities["vfs"] = CapabilityPolicy{
        .revision = 1,
        .rules = {
            CapabilityRule{.level = "read", .resources = std::vector<ResourceRef>{{"mount", "a"}}},
            CapabilityRule{.level = "write", .resources = std::vector<ResourceRef>{{"mount", "b"}}},
        },
    };
    const auto multi_plan = plan_grant_edit(multi, {
        .expected_revision = 1,
        .capabilities = {CapabilityEdit{.capability = "vfs", .level = "read"}},
    });
    CHECK(static_cast<bool>(multi_plan));
    CHECK(multi_plan->changed());
    CHECK(multi_plan->next.capabilities.at("vfs").rules.size() == 2);
    CHECK(evaluate_grant(multi_plan->next, {"vfs", "read", "mount:a"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(multi_plan->next, {"vfs", "read", "mount:b"}).verdict == Verdict::Allow);
    CHECK(evaluate_grant(multi_plan->next, {"vfs", "write", "mount:b"}).verdict == Verdict::Deny);
    CHECK(evaluate_grant(multi_plan->next, {"vfs", "read", "mount:c"}).verdict == Verdict::Deny);

    // Explicit ResourceScope::Everything drops the resource list (the only way to widen to all folders).
    const auto widen_all = plan_grant_edit(multi, {
        .expected_revision = 1,
        .capabilities = {CapabilityEdit{.capability = "vfs", .level = "read", .resources = ResourceScope::Everything()}},
    });
    CHECK(static_cast<bool>(widen_all));
    CHECK(evaluate_grant(widen_all->next, {"vfs", "read", "mount:c"}).verdict == Verdict::Allow);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void test_v8_table_driven_editors_and_v9_property_and_d7_lock()
{
    using namespace pm::node;

    // V8: table-driven check across every host editor shape against a peer with a resource list,
    // conditions, and unknown fields. Nothing outside the edit's scope may be dropped.
    auto make_rich_policy = [] {
        GrantPolicy p;
        p.revision = 4;
        p.capabilities["vfs"] = CapabilityPolicy{
            .revision = 2,
            .rules = {CapabilityRule{
                .level = "write",
                .resources = std::vector<ResourceRef>{{"mount", "photos"}, {"mount", "docs"}},
                .conditions = RuleConditions{
                    .networks = std::vector<std::string>{"192.168.1.0/24"},
                    .unknown_conditions_json = R"({"custom_cond":42})",
                },
                .unknown_fields_json = R"({"custom_rule":"keep"})",
            }},
            .unknown_fields_json = R"({"custom_cap":"keep-cap"})",
        };
        p.capabilities["tools.call"] = CapabilityPolicy{
            .revision = 3,
            .rules = {CapabilityRule{
                .level = "use",
                .resources = std::vector<ResourceRef>{{"tool", "read_file"}},
                .conditions = RuleConditions{.networks = std::vector<std::string>{"192.168.1.0/24"}},
            }},
        };
        p.capabilities["future.extra"] = CapabilityPolicy{
            .revision = 9,
            .rules = {},
            .unknown_fields_json = R"({"vendor":"tanit"})",
        };
        return p;
    };

    struct EditorCase {
        const char* name;
        GrantEdit edit;
        bool expect_vfs_restricted;
        bool expect_tools_restricted;
    };

    const std::vector<EditorCase> cases = {
        {"ipc:grant", {4, {CapabilityEdit{.capability = "vfs", .level = "read"}}, std::vector<std::string>{"10.0.0.0/24"}}, true, true},
        {"ipc:caps", {4, {{.capability = "vfs", .level = "read"}, {.capability = "audio.capture", .level = "off"}, {.capability = "video.capture", .level = "off"}, {.capability = "chat.turn", .level = "off"}, {.capability = "tools.call", .level = "off"}}, std::nullopt}, true, true},
        {"ipc:levels", {4, {{.capability = "vfs", .level = "read"}, {.capability = "audio.capture", .level = "use"}, {.capability = "video.capture", .level = "off"}, {.capability = "chat.turn", .level = "use"}, {.capability = "tools.call", .level = "use"}}, std::nullopt}, true, true},
        {"ipc:save", {4, {{.capability = "search", .level = "metadata"}}, std::nullopt}, true, true},
        {"ipc:lifetime", {4, {{.capability = "chat.turn", .lifetime = Lifetime{1900000000, 60}}}, std::nullopt}, true, true},
        {"ipc:search", {4, {{.capability = "search", .level = "content"}}, std::nullopt}, true, true},
        {"ipc:wake", {4, {{.capability = "host.wake", .level = "use"}}, std::nullopt}, true, true},
        {"phone:set_grant", {4, {{.capability = "vfs", .level = "read"}}, std::vector<std::string>{"192.168.1.0/24"}}, true, true},
        {"phone:set_access", {4, {{.capability = "vfs", .level = "read"}, {.capability = "audio.capture", .level = "use"}, {.capability = "video.capture", .level = "off"}, {.capability = "search", .level = "metadata"}}, std::vector<std::string>{"192.168.1.0/24"}}, true, true},
        {"phone:set_mounts", {4, {{.capability = "vfs", .resources = ResourceScope::Only({{"mount", "photos"}})}}, std::nullopt}, true, true},
        {"phone:set_chat", {4, {{.capability = "chat.turn", .level = "use", .lifetime = Lifetime{1900000000, 0}}, {.capability = "tools.call", .level = "use"}}, std::nullopt}, true, true},
        {"explicit:everything", {4, {{.capability = "vfs", .resources = ResourceScope::Everything()}}, std::nullopt}, false, true},
    };

    for (const auto& tc : cases) {
        const GrantPolicy base = make_rich_policy();
        const auto planned = plan_grant_edit(base, tc.edit);
        CHECK(static_cast<bool>(planned));
        if (!planned)
            continue;
        // Unknown capability and unknown capability/rule/condition fields always survive.
        CHECK(planned->next.capabilities.contains("future.extra"));
        CHECK(planned->next.capabilities.at("future.extra").unknown_fields_json == R"({"vendor":"tanit"})");
        CHECK(planned->next.capabilities.at("vfs").unknown_fields_json == R"({"custom_cap":"keep-cap"})");
        if (!planned->next.capabilities.at("vfs").rules.empty()) {
            const auto& r = planned->next.capabilities.at("vfs").rules.front();
            CHECK(r.unknown_fields_json == R"({"custom_rule":"keep"})");
            CHECK(r.conditions.unknown_conditions_json == R"({"custom_cond":42})");
            CHECK(r.resources.has_value() == tc.expect_vfs_restricted);
        }
        if (!planned->next.capabilities.at("tools.call").rules.empty()) {
            CHECK(planned->next.capabilities.at("tools.call").rules.front().resources.has_value()
                  == tc.expect_tools_restricted);
        }
    }

    // V9: deterministic seeded property check over random policies and random single-capability edits.
    // Anything the edit did not name is equal after plan_grant_edit.
    const std::vector<std::string> caps = {"vfs", "audio.capture", "video.capture", "search", "chat.turn", "tools.call", "host.wake"};
    std::uint32_t rng = 0x51a7f321u;
    auto next_u32 = [&]() -> std::uint32_t {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };
    auto rand_level = [&](std::string_view cap) -> std::string {
        if (cap == "vfs") {
            static const char* k[] = {"off", "ask", "read", "write"};
            return k[next_u32() % 4];
        }
        if (cap == "search") {
            static const char* k[] = {"off", "ask", "metadata", "content"};
            return k[next_u32() % 4];
        }
        static const char* k[] = {"off", "ask", "use"};
        return k[next_u32() % 3];
    };

    for (int trial = 0; trial < 80; ++trial) {
        GrantPolicy base;
        base.revision = 1 + static_cast<int>(next_u32() % 10);
        for (const auto& c : caps) {
            if (next_u32() % 2 == 0)
                continue;
            CapabilityPolicy cp;
            cp.revision = 1 + static_cast<int>(next_u32() % 5);
            cp.unknown_fields_json = R"({"tag":")" + c + "-" + std::to_string(trial) + R"("})";
            CapabilityRule r;
            r.level = rand_level(c);
            if (next_u32() % 2 == 0)
                r.resources = std::vector<ResourceRef>{{"", "res-" + std::to_string(next_u32() % 3)}};
            if (next_u32() % 2 == 0)
                r.conditions.networks = std::vector<std::string>{"192.168.1.0/24"};
            r.conditions.until = (next_u32() % 2 == 0) ? 1800000000 : 0;
            cp.rules.push_back(std::move(r));
            base.capabilities[c] = std::move(cp);
        }
        const std::string& target = caps[next_u32() % caps.size()];
        GrantEdit edit;
        edit.expected_revision = base.revision;
        CapabilityEdit ce{.capability = target};
        const unsigned mode = next_u32() % 3;
        if (mode == 0)
            ce.level = rand_level(target);
        else if (mode == 1)
            ce.networks = (next_u32() % 2 == 0) ? std::vector<std::string>{} : std::vector<std::string>{"10.0.0.0/24"};
        else
            ce.lifetime = Lifetime{1900000000, 30};
        edit.capabilities.push_back(std::move(ce));

        const auto planned = plan_grant_edit(base, edit);
        CHECK(static_cast<bool>(planned));
        if (!planned)
            continue;
        for (const auto& [cid, orig_cp] : base.capabilities) {
            if (cid == target)
                continue;
            CHECK(planned->next.capabilities.contains(cid));
            const auto& after_cp = planned->next.capabilities.at(cid);
            CHECK(after_cp.revision == orig_cp.revision);
            CHECK(after_cp.unknown_fields_json == orig_cp.unknown_fields_json);
            CHECK(after_cp.rules.size() == orig_cp.rules.size());
        }
        // If edit did not name resources, a restricted target must remain restricted.
        if (base.capabilities.contains(target) && !base.capabilities.at(target).rules.empty()
            && base.capabilities.at(target).rules.front().resources.has_value()
            && planned->next.capabilities.contains(target)
            && !planned->next.capabilities.at(target).rules.empty()) {
            CHECK(planned->next.capabilities.at(target).rules.front().resources.has_value());
        }
    }

    // D7: PairStore and PeerAccessStore share one PairFileLock; sequential/interleaved writes never corrupt.
    {
        const auto dir = make_temp_dir("d7-two-writers");
        const auto paths = ProfilePaths::for_profile(dir);
        pm::lan::PairStore legacy(paths.devices_file);
        PeerAccessStore modern(paths);
        std::string err;

        pm::lan::Peer p;
        CHECK(legacy.ensure_peer("peer-d7", "Phone", "token-secret-d7", p, err));
        const auto saved = modern.save_peer_access({
            .peer_id = "peer-d7",
            .edit = {
                .expected_revision = p.allow_peer.revision,
                .capabilities = {CapabilityEdit{.capability = "vfs", .level = "read"}},
            },
        });
        CHECK(saved.ok);
        pm::lan::Peer reloaded;
        CHECK(legacy.find("peer-d7", reloaded, err));
        CHECK(reloaded.allow_peer.vfs == pm::lan::VfsGrant::Read);
        CHECK(reloaded.allow_peer.revision == saved.peer.allow_peer.revision);

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

void test_v3_contract_pair_store_and_dial_book()
{
    using namespace pm::node;
    using namespace pm::node::chat;

    const auto dir = make_temp_dir("v3-contract");
    const auto paths = ProfilePaths::for_profile(dir);
    std::string err;

    // T1: Pair file version — v3, outbound, and legacy ticket scopes are refused; v4 loads.
    {
        std::filesystem::create_directories(paths.lan_dir);
        auto write_raw = [&](const std::string& body) {
            std::ofstream out(paths.devices_file, std::ios::binary | std::ios::trunc);
            out << body;
        };
        std::vector<pm::lan::Peer> rows;
        pm::lan::PairStore store(paths.devices_file);

        write_raw(R"({"version":3,"identity":"h","devices":[]})");
        CHECK(!store.load(rows, err));

        write_raw(R"({"version":4,"identity":"h","devices":[{"id":"peer-1","outbound":{}}]})");
        CHECK(!store.load(rows, err));

        write_raw(R"({"v":1,"scopes":["files"]})");
        CHECK(!store.load(rows, err));

        write_raw(R"({"version":4,"identity":"h","devices":[]})");
        CHECK(store.load(rows, err));
        CHECK(rows.empty());
    }

    // T2, T3, T19: confirm_pair grants nothing, matching token -> Paired, wrong -> Unknown,
    // Revoked -> Revoked, and mutual dial + inbound token hash keep grants off.
    {
        pm::lan::PairStore store(paths.devices_file);
        std::string token;
        pm::lan::Peer row;
        CHECK(store.confirm_pair("peer-native", "Desk B", std::string(64, 'a'),
                                 {"https://192.168.1.20:8093"}, "w1:sealed-dial-1",
                                 token, row, err, /*guest=*/false));
        CHECK(!token.empty());
        CHECK(row.trust == pm::lan::Trust::Paired);
        CHECK(row.allow_peer.vfs == pm::lan::VfsGrant::Off);
        CHECK(row.allow_peer.audio == "off");
        CHECK(row.allow_peer.video == "off");
        CHECK(row.allow_peer.chat == "off");
        CHECK(row.allow_peer.tools == "off");
        CHECK(row.allow_peer.search == "off");
        CHECK(row.allow_peer.wake == "off");
        CHECK(row.allow_peer.networks.empty());
        CHECK(row.dial_token == "w1:sealed-dial-1");
        CHECK(row.urls.size() == 1);

        const auto ok_acc = store.authorize(token);
        CHECK(ok_acc.verdict == pm::lan::Verdict::Paired);
        CHECK(ok_acc.peer.id == "peer-native");

        const auto bad_acc = store.authorize("tn1_wrong_token_value");
        CHECK(bad_acc.verdict == pm::lan::Verdict::Unknown);

        CHECK(store.revoke("peer-native", err));
        const auto rev_acc = store.authorize(token);
        CHECK(rev_acc.verdict == pm::lan::Verdict::Revoked);
    }

    // T4 & T13: Guest confirm + defaults (chat on, Basic preset, until ≈ +3600, networks set)
    // and expired guest token_until in the past -> Unknown.
    {
        pm::lan::PairStore store(paths.devices_file);
        std::string guest_token;
        pm::lan::Peer guest_row;
        const std::string gid = std::string(default_guest_policy().id_prefix) + "guest1234";
        CHECK(store.confirm_pair(gid, "Browser Guest", "", {}, "", guest_token, guest_row, err, /*guest=*/true));
        CHECK(guest_row.guest);
        CHECK(guest_row.token_until > 0);
        CHECK(store.authorize(guest_token).verdict == pm::lan::Verdict::Paired);

        PeerAccessStore access_store(paths);
        PresetStore preset_store(paths);
        ChatSharing sharing(access_store, preset_store);
        const std::int64_t now = 1766660000;
        const auto applied = sharing.change_preset({
            .peer_id = gid,
            .expected_revision = guest_row.allow_peer.revision,
            .preset_id = default_guest_policy().default_preset_id,
            .guest_networks = std::vector<std::string>{"127.0.0.0/8", "192.168.1.0/24"},
            .now_unix = now,
        });
        CHECK(applied.ok);
        CHECK(applied.assigned_preset == "basic");
        CHECK(evaluate_grant(applied.peer.allow_peer, {"chat.turn", "turn", ""}, {"192.168.1.10"}, now + 60).verdict
              == Verdict::Allow);
        CHECK(evaluate_grant(applied.peer.allow_peer, {"chat.turn", "turn", ""}, {"192.168.1.10"},
                             now + default_guest_policy().default_lifetime_sec + 10).verdict
              == Verdict::Deny);

        // Force token_until into the past -> PairStore::authorize returns Unknown (T4).
        PeerDocument doc;
        CHECK(access_store.load_document(doc, err));
        for (auto& p : doc.peers) {
            if (p.id == gid)
                p.token_until = 1000;
        }
        CHECK(access_store.save_document(doc, err, false));
        CHECK(store.authorize(guest_token).verdict == pm::lan::Verdict::Unknown);
    }

    // T15 & T16: PeerBook dial vs PairStore row (disagreeing tokens stay isolated in their respective stores).
    {
        pm::lan::PairStore store(paths.devices_file);
        pm::lan::Peer row;
        CHECK(store.set_dial("phone-dial-1", "Phone", {"https://192.168.1.50:8093"},
                             std::string(64, 'b'), "w1:sealed-pair-token", row, err));
        PeerBook book;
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
        bool holds_token = false;
        CHECK(book.store_peer("phone-dial-1", "Phone", {"https://192.168.1.99:8093"},
                              "tn1_different_book_token", std::string(64, 'b'), "host-1",
                              holds_token, err));
        CHECK(holds_token);

        pm::lan::Peer loaded_pair;
        CHECK(store.find("phone-dial-1", loaded_pair, err));
        const auto book_rows = book.peers();
        CHECK(book_rows.size() == 1);
        CHECK(loaded_pair.dial_token == "w1:sealed-pair-token");
        CHECK(!loaded_pair.urls.empty() && loaded_pair.urls.front() == "https://192.168.1.50:8093");
        CHECK(!book_rows.empty() && book_rows.front().token == "tn1_different_book_token");
        CHECK(!book_rows.empty() && !book_rows.front().urls.empty()
              && book_rows.front().urls.front() == "https://192.168.1.99:8093");
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

void run_peer_repository_contract(pm::node::PeerRepository& repo, bool check_zero_writes)
{
    using namespace pm::node;

    // 1. Empty snapshot on fresh repository.
    const auto init = repo.snapshot();
    CHECK(static_cast<bool>(init));
    CHECK(init->peers.empty());

    // 2. Transact returning true persists peer with unknown fields (R6).
    const auto insert_res = repo.transact([](PeerDocument& doc) -> Result<bool> {
        doc.identity = "node-contract";
        PeerRecord p;
        p.id = "peer-contract-1";
        p.name = "Tablet";
        p.trust = PeerTrust::Paired;
        p.token_sha256 = std::string(64, 'e');
        p.allow_peer.revision = 1;
        p.allow_peer.capabilities["vfs"] = CapabilityPolicy{
            .revision = 1,
            .rules = {CapabilityRule{
                .level = "read",
                .resources = std::vector<ResourceRef>{{"mount", "photos"}},
                .unknown_fields_json = R"({"origin":"contract"})",
            }},
            .unknown_fields_json = R"({"cap_tag":"v4"})",
        };
        doc.peers.push_back(std::move(p));
        return true;
    });
    CHECK(static_cast<bool>(insert_res));

    // 3. find and find_by_token_hash return the persisted peer with unknown fields intact.
    const auto found = repo.find("peer-contract-1");
    CHECK(static_cast<bool>(found) && found->has_value());
    CHECK((*found)->name == "Tablet");
    CHECK(nlohmann::json::parse((*found)->allow_peer.capabilities.at("vfs").unknown_fields_json)["cap_tag"] == "v4");
    CHECK(nlohmann::json::parse((*found)->allow_peer.capabilities.at("vfs").rules[0].unknown_fields_json)["origin"] == "contract");

    const auto by_hash = repo.find_by_token_hash(std::string(64, 'e'));
    CHECK(static_cast<bool>(by_hash) && by_hash->has_value());
    CHECK((*by_hash)->id == "peer-contract-1");
    const auto missing = repo.find_by_token_hash(std::string(64, 'f'));
    CHECK(static_cast<bool>(missing) && !missing->has_value());

    // 4. Transact returning false writes nothing (R3) and discards draft changes.
    int writes = 0;
    {
        media::fs::ScopedAtomicWriteProbe probe({.on_committed = [&](const auto&) { ++writes; }});
        const auto noop_res = repo.transact([](PeerDocument& doc) -> Result<bool> {
            doc.peers[0].name = "ShouldNotPersist";
            return false;
        });
        CHECK(static_cast<bool>(noop_res));
    }
    if (check_zero_writes)
        CHECK(writes == 0);
    const auto after_noop = repo.find("peer-contract-1");
    CHECK(static_cast<bool>(after_noop) && after_noop->has_value() && (*after_noop)->name == "Tablet");

    // 5. Transact returning error leaves the previous document intact (R4).
    const auto err_res = repo.transact([](PeerDocument& doc) -> Result<bool> {
        doc.peers[0].name = "FailedDraft";
        return fail("simulated failure");
    });
    CHECK(!err_res);
    const auto after_err = repo.find("peer-contract-1");
    CHECK(static_cast<bool>(after_err) && after_err->has_value() && (*after_err)->name == "Tablet");
}

void test_storage_backends_contract()
{
    using namespace pm::node;

    // MemoryStorage
    {
        auto storage = make_memory_storage();
        run_peer_repository_contract(*storage.peers, false);
        CHECK(static_cast<bool>(storage.dial_cache->put({.id = "p1", .name = "P1", .urls = {"https://10.0.0.2:8093"}})));
        const auto list = storage.dial_cache->list();
        CHECK(static_cast<bool>(list) && list->size() == 1);
        CHECK(static_cast<bool>(storage.dial_cache->erase("p1")));
        const auto empty = storage.dial_cache->list();
        CHECK(static_cast<bool>(empty) && empty->empty());
    }

    // JsonFileStorage
    {
        const auto dir = make_temp_dir("json-storage-contract");
        auto storage = JsonFileStorage::open(ProfilePaths::for_profile(dir));
        run_peer_repository_contract(*storage.peers, true);
        CHECK(static_cast<bool>(storage.dial_cache->put({.id = "p1", .name = "P1", .urls = {"https://10.0.0.2:8093"}})));
        const auto list = storage.dial_cache->list();
        CHECK(static_cast<bool>(list) && list->size() == 1);
        CHECK(static_cast<bool>(storage.dial_cache->erase("p1")));
        const auto empty = storage.dial_cache->list();
        CHECK(static_cast<bool>(empty) && empty->empty());
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

void test_m3_admit_permit_and_leases()
{
    using namespace pm::node;

    // Cidr value type
    {
        const auto ok = Cidr::parse("192.168.1.42/24");
        CHECK(static_cast<bool>(ok));
        CHECK(ok->contains("192.168.1.1"));
        CHECK(ok->contains("192.168.1.254"));
        CHECK(!ok->contains("192.168.2.1"));
        CHECK(!Cidr::parse("not-a-cidr"));
        CHECK(!Cidr::parse("192.168.1.0/33"));
    }

    // admit + permit (T3, T4, T12, T17, T18) over MemoryStorage — zero filesystem I/O.
    auto fake_hash = [](std::string_view bearer) -> TokenHash {
        return "hash:" + std::string(bearer);
    };

    PeerDocument doc;
    doc.identity = "node-m3";
    PeerRecord native_peer;
    native_peer.id = "phone-m3";
    native_peer.trust = PeerTrust::Paired;
    native_peer.token_sha256 = fake_hash("tok-native");
    native_peer.allow_peer.capabilities["vfs"] = CapabilityPolicy{
        .revision = 1,
        .rules = {CapabilityRule{
            .level = "read",
            .resources = std::vector<ResourceRef>{{"mount", "photos"}},
            .conditions = RuleConditions{.networks = std::vector<std::string>{"192.168.1.0/24"}},
        }},
    };
    PeerRecord revoked_peer;
    revoked_peer.id = "phone-revoked";
    revoked_peer.trust = PeerTrust::Revoked;
    revoked_peer.token_sha256 = fake_hash("tok-revoked");

    PeerRecord guest_peer;
    guest_peer.id = "guest-m3";
    guest_peer.trust = PeerTrust::Paired;
    guest_peer.guest = true;
    guest_peer.token_until = 2000;
    guest_peer.token_sha256 = fake_hash("tok-guest");
    guest_peer.allow_peer.capabilities["chat.turn"] = CapabilityPolicy{
        .revision = 1,
        .rules = {CapabilityRule{.level = "use", .conditions = RuleConditions{.until = 2500}}},
    };
    doc.peers = {native_peer, revoked_peer, guest_peer};

    MemoryPeerRepository repo(std::move(doc));
    const Arrival lan_arrival{.carrier = CarrierKind::LanTls, .local_ipv4 = "192.168.1.10", .remote_ipv4 = "192.168.1.99"};

    // T3: missing / unknown / revoked refused; valid token admitted.
    CHECK(admit(repo, lan_arrival, "", fake_hash, 1000).status == AdmitStatus::MissingToken);
    CHECK(admit(repo, lan_arrival, "wrong", fake_hash, 1000).status == AdmitStatus::UnknownToken);
    CHECK(admit(repo, lan_arrival, "tok-revoked", fake_hash, 1000).status == AdmitStatus::Revoked);

    const auto ok_native = admit(repo, lan_arrival, "tok-native", fake_hash, 1000);
    CHECK(ok_native.ok());
    CHECK(permit(*ok_native.admitted, {"vfs", "read", "mount:photos"}, 1000).verdict == Verdict::Allow);
    CHECK(permit(*ok_native.admitted, {"vfs", "read", "mount:secret"}, 1000).verdict == Verdict::Deny);
    // Wrong arrival network denied even if remote matches (T17/T18).
    const Arrival wrong_net{.carrier = CarrierKind::LanTls, .local_ipv4 = "10.0.0.5", .remote_ipv4 = "192.168.1.10"};
    const auto ok_wrong_net = admit(repo, wrong_net, "tok-native", fake_hash, 1000);
    CHECK(ok_wrong_net.ok());
    CHECK(permit(*ok_wrong_net.admitted, {"vfs", "read", "mount:photos"}, 1000).verdict == Verdict::Deny);

    // T4 & T12: guest expiry and route allowlist.
    CHECK(admit(repo, lan_arrival, "tok-guest", fake_hash, 2000).status == AdmitStatus::GuestExpired);
    const auto ok_guest = admit(repo, lan_arrival, "tok-guest", fake_hash, 1500);
    CHECK(ok_guest.ok());
    CHECK(permit(*ok_guest.admitted, {"chat.turn", "turn", ""}, 1500, "POST", "/v1/chat/completions").verdict == Verdict::Allow);
    CHECK(permit(*ok_guest.admitted, {"chat.turn", "turn", ""}, 1500, "GET", "/v1/vfs/mounts").verdict == Verdict::Deny);

    // L1: pure leases_ended_by — Narrowed/Mixed end matching capability; Widened/Unchanged/other end none; Revoked ends all.
    {
        const std::vector<LeaseRecord> live = {
            {1, LeaseTerms{.peer = "p1", .capability = "vfs"}},
            {2, LeaseTerms{.peer = "p1", .capability = "audio.capture"}},
            {3, LeaseTerms{.peer = "p2", .capability = "vfs"}},
        };
        const auto narrowed = leases_ended_by(live, GrantChanged{
            .peer = "p1",
            .changes = {
                {"vfs", CapabilityChange::Kind::Narrowed},
                {"audio.capture", CapabilityChange::Kind::Widened},
            },
        });
        CHECK(narrowed.size() == 1);
        CHECK(narrowed[0] == (Ended{1, EndReason::Narrowed}));

        const auto widened_only = leases_ended_by(live, GrantChanged{
            .peer = "p1",
            .changes = {{"vfs", CapabilityChange::Kind::Widened}, {"audio.capture", CapabilityChange::Kind::Unchanged}},
        });
        CHECK(widened_only.empty());

        const auto revoked = leases_ended_by(live, PeerRevoked{.peer = "p1"});
        CHECK(revoked.size() == 2);
        for (const auto& e : revoked)
            CHECK(e.reason == EndReason::Revoked);
    }

    // L2: parent ending ends children (and grandchildren) with ParentEnded; ending a child leaves parent live.
    {
        Leases table;
        EndReason parent_reason = EndReason::Released;
        EndReason child_reason = EndReason::Released;
        EndReason grand_reason = EndReason::Released;
        int child_ended = 0;
        int grand_ended = 0;

        auto parent = table.open({.peer = "p1", .capability = ""}, [&](EndReason r) { parent_reason = r; });
        CHECK(static_cast<bool>(parent));
        auto child = table.open({.peer = "p1", .capability = "audio.capture", .parent = parent->id()},
                                [&](EndReason r) { child_reason = r; ++child_ended; });
        CHECK(static_cast<bool>(child));
        auto sibling = table.open({.peer = "p1", .capability = "video.capture", .parent = parent->id()});
        CHECK(static_cast<bool>(sibling));
        auto grand = table.open({.peer = "p1", .capability = "tools.call", .parent = child->id()},
                                [&](EndReason r) { grand_reason = r; ++grand_ended; });
        CHECK(static_cast<bool>(grand));

        // Ending a child leaves parent intact.
        sibling->release();
        CHECK(parent->active());
        CHECK(child->active());
        CHECK(!sibling->active());

        // Ending parent ends child and grandchild with ParentEnded.
        parent->release();
        CHECK(!parent->active());
        CHECK(!child->active());
        CHECK(!grand->active());
        CHECK(parent_reason == EndReason::Released);
        CHECK(child_ended == 1 && child_reason == EndReason::ParentEnded);
        CHECK(grand_ended == 1 && grand_reason == EndReason::ParentEnded);
    }

    // L3: time expiry + effective_lease_until picks the earlier of guest token_until and rule_until.
    {
        const auto guest_until = effective_lease_until(guest_peer, 2500);
        CHECK(guest_until.has_value() && *guest_until == 2000);
        const auto rule_earlier = effective_lease_until(guest_peer, 1800);
        CHECK(rule_earlier.has_value() && *rule_earlier == 1800);

        Leases table;
        bool expired = false;
        auto lease = table.open({.peer = "guest-m3", .capability = "chat.turn", .until_unix = *guest_until},
                                [&](EndReason r) { expired = (r == EndReason::Expired); });
        CHECK(static_cast<bool>(lease));
        table.apply(TimePassed{.now_unix = 1999});
        CHECK(lease->active() && !expired);
        table.apply(TimePassed{.now_unix = 2000});
        CHECK(!lease->active() && expired);
    }

    // L4: Allowance ("while connected") stops allowing once its parent connection lease ends.
    {
        Leases table;
        auto conn = table.open({.peer = "p1", .capability = ""});
        CHECK(static_cast<bool>(conn));
        auto allow_lease = table.open({.peer = "p1", .capability = "audio.capture", .parent = conn->id()});
        CHECK(static_cast<bool>(allow_lease));
        Allowance allowance{
            .covers = {"audio.capture", "start", ""},
            .lease = *std::move(allow_lease),
        };
        CHECK(allowance.allows({"audio.capture", "start", ""}));
        CHECK(!allowance.allows({"video.capture", "start", ""}));
        conn->release();
        CHECK(!allowance.allows({"audio.capture", "start", ""}));
    }
}

void test_m4_questions_and_consents()
{
    using namespace pm::node;
    using namespace pm::security;

    // Q1–Q7: Portable Questions<Ask, Answer> contract tests (v4.md §4.12, §6).
    {
        struct FakeSurface final : QuestionSurface<std::string> {
            Party served = Party::owner();
            int presents = 0;
            int withdraws = 0;
            std::function<void(const Pending<std::string>&)> on_present;
            bool serves(const Party& p) const override { return p == served; }
            void present(const Pending<std::string>& p) override
            {
                ++presents;
                if (on_present)
                    on_present(p);
            }
            void withdraw(QuestionId) override { ++withdraws; }
        };

        // Q1: deadline
        {
            Questions<std::string, int> q;
            FakeSurface s;
            q.add_surface(&s);
            const auto t0 = QuestionClock::now();
            bool called = false;
            std::optional<int> got = 99;
            q.ask("a", QuestionTerms{"k1", {Party::owner()}, t0 + std::chrono::seconds(5)},
                  [&](std::optional<int> v) { called = true; got = v; });
            q.expire(t0 + std::chrono::seconds(4));
            CHECK(!called && s.withdraws == 0);
            q.expire(t0 + std::chrono::seconds(5));
            CHECK(called && !got.has_value() && s.withdraws == 1 && q.pending().empty());
        }

        // Q2: coalesce
        {
            Questions<std::string, int> q;
            FakeSurface s;
            q.add_surface(&s);
            std::vector<std::optional<int>> results;
            const auto id1 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                                   [&](std::optional<int> v) { results.push_back(v); });
            const auto id2 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                                   [&](std::optional<int> v) { results.push_back(v); });
            const auto id3 = q.ask("same", QuestionTerms{"dup", {Party::owner()}, {}},
                                   [&](std::optional<int> v) { results.push_back(v); });
            CHECK(id1 != 0 && id1 == id2 && id2 == id3 && s.presents == 1);
            CHECK(q.answer(id1, Party::owner(), 42).ok);
            CHECK(results.size() == 3 && *results[0] == 42 && *results[1] == 42 && *results[2] == 42);
        }

        // Q3: no surface
        {
            Questions<std::string, int> q;
            FakeSurface other;
            other.served = Party::requester("peer-b");
            q.add_surface(&other);
            bool called = false;
            std::optional<int> got = 7;
            const auto id = q.ask("orphan", QuestionTerms{"", {Party::owner()}, {}},
                                  [&](std::optional<int> v) { called = true; got = v; });
            CHECK(id == 0 && called && !got.has_value() && other.presents == 0);
        }

        // Q4: named party + isolated withdraw (D12)
        {
            Questions<std::string, int> q;
            FakeSurface s1;
            s1.served = Party::requester("peer-a");
            FakeSurface s2;
            s2.served = Party::requester("peer-b");
            q.add_surface(&s1);
            q.add_surface(&s2);
            std::optional<int> got_a = 99;
            std::optional<int> got_b = 99;
            const auto qa = q.ask("for-a", QuestionTerms{"", {Party::requester("peer-a")}, {}},
                                  [&](std::optional<int> v) { got_a = v; });
            const auto qb = q.ask("for-b", QuestionTerms{"", {Party::requester("peer-b")}, {}},
                                  [&](std::optional<int> v) { got_b = v; });
            const auto bad = q.answer(qa, Party::requester("peer-b"), 1);
            CHECK(!bad.ok && bad.error == QuestionError::Forbidden && q.pending().size() == 2);
            q.withdraw(qb);
            CHECK(!got_b.has_value() && q.pending().size() == 1);
            CHECK(q.answer(qa, Party::requester("peer-a"), 5).ok && got_a && *got_a == 5);
        }

        // Q5: first answer wins
        {
            Questions<std::string, int> q;
            FakeSurface s1;
            FakeSurface s2;
            q.add_surface(&s1);
            q.add_surface(&s2);
            std::optional<int> got;
            const auto id = q.ask("race", QuestionTerms{"", {Party::owner()}, {}},
                                  [&](std::optional<int> v) { got = v; });
            CHECK(s1.presents == 1 && s2.presents == 1);
            CHECK(q.answer(id, Party::owner(), 11).ok);
            const auto second = q.answer(id, Party::owner(), 22);
            CHECK(!second.ok && second.error == QuestionError::NotFound && s2.withdraws == 1
                  && got && *got == 11);
        }

        // Q6: re-entrant synchronous answer inside present()
        {
            Questions<std::string, int> q;
            FakeSurface s;
            s.on_present = [&](const Pending<std::string>& p) {
                q.answer(p.id, Party::owner(), 77);
            };
            q.add_surface(&s);
            std::optional<int> got;
            q.ask("sync", QuestionTerms{"", {Party::owner()}, {}},
                  [&](std::optional<int> v) { got = v; });
            CHECK(got && *got == 77 && q.pending().empty());
        }

        // Q7: lease-bound withdrawal (ending a lease withdraws its open question)
        {
            Leases leases;
            Questions<std::string, int> q;
            FakeSurface s;
            q.add_surface(&s);
            bool called = false;
            std::optional<int> got = 1;
            QuestionId qid = 0;
            auto lease = leases.open({.peer = "peer-q7", .capability = "vfs"},
                                     [&](EndReason) { q.withdraw(qid); });
            CHECK(static_cast<bool>(lease));
            qid = q.ask("leased", QuestionTerms{"", {Party::owner()}, {}},
                        [&](std::optional<int> v) { called = true; got = v; });
            CHECK(q.pending().size() == 1);
            leases.apply(PeerRevoked{.peer = "peer-q7"});
            CHECK(called && !got.has_value() && q.pending().empty() && s.withdraws == 1);
        }
    }

    // C1: Always on an `ask` vfs rule limited to Only{mount:a} yields a GrantEdit
    // for that rule; other capabilities and the resource list are unchanged.
    {
        GrantPolicy policy;
        policy.revision = 4;
        CapabilityRule vfs_rule;
        vfs_rule.level = "ask";
        vfs_rule.resources = std::vector<ResourceRef>{ResourceRef::parse("mount:a")};
        vfs_rule.conditions.networks = std::vector<std::string>{"192.168.1.0/24"};
        policy.capabilities["vfs"].revision = 2;
        policy.capabilities["vfs"].rules.push_back(vfs_rule);

        CapabilityRule audio_rule;
        audio_rule.level = "use";
        policy.capabilities["audio.capture"].revision = 3;
        policy.capabilities["audio.capture"].rules.push_back(audio_rule);

        PeerConsentRequest req;
        req.peer = "peer-c1";
        req.peer_name = "Phone";
        req.capability = "vfs";
        req.operation = "read";
        req.resource = "mount:a";
        req.capability_revision = 2;
        req.document_revision = 4;

        const auto outcome = plan_consent(policy, req, ConsentScope::Always);
        const auto* edit = std::get_if<GrantEdit>(&outcome);
        CHECK(edit != nullptr);
        if (edit) {
            const auto planned = plan_grant_edit(policy, *edit);
            CHECK(static_cast<bool>(planned));
            if (planned) {
                const auto& next_vfs = planned->next.capabilities.at("vfs");
                CHECK(next_vfs.rules.size() == 1);
                CHECK(next_vfs.rules[0].level == "read");
                CHECK(next_vfs.rules[0].resources.has_value());
                CHECK(next_vfs.rules[0].resources->size() == 1);
                CHECK((*next_vfs.rules[0].resources)[0] == ResourceRef::parse("mount:a"));
                CHECK(next_vfs.rules[0].conditions.networks.has_value());
                CHECK(planned->next.capabilities.at("audio.capture").revision == 3);
                CHECK(planned->next.capabilities.at("audio.capture").rules[0].level == "use");
            }
        }
    }

    // C3: offered_scopes never contains a scope plan_consent would refuse (table-driven).
    {
        GrantPolicy base;
        base.revision = 1;
        for (const auto& spec : capability_registry()) {
            const std::vector<std::string_view> ops =
                spec.levels == LevelFamily::ReadWriteAsk
                    ? std::vector<std::string_view>{"read", "write", "list", "delete"}
                : spec.levels == LevelFamily::SearchAsk
                    ? std::vector<std::string_view>{"metadata", "content"}
                    : std::vector<std::string_view>{"start", "use"};
            for (const auto op : ops) {
                const auto scopes = offered_scopes(base, GrantRequest{spec.id, op, ""});
                CHECK(!scopes.empty());
                for (const auto scope : scopes) {
                    PeerConsentRequest probe;
                    probe.peer = "peer-c3";
                    probe.capability = std::string(spec.id);
                    probe.operation = std::string(op);
                    probe.document_revision = base.revision;
                    const auto outcome = plan_consent(base, probe, scope);
                    if (scope != ConsentScope::Deny)
                        CHECK(!std::holds_alternative<ConsentDenied>(outcome));
                    if (const auto* edit = std::get_if<GrantEdit>(&outcome)) {
                        const auto planned = plan_grant_edit(base, *edit);
                        CHECK(static_cast<bool>(planned));
                    }
                }
            }
        }
        // Unknown capability must NOT offer Always.
        const auto unknown_scopes = offered_scopes(base, GrantRequest{"unknown.cap", "use", ""});
        CHECK(std::find(unknown_scopes.begin(), unknown_scopes.end(), ConsentScope::Always)
              == unknown_scopes.end());
    }

    // C8: tools.call conditions.consent codec round-trip + owner-only default (D12).
    {
        GrantPolicy default_policy;
        default_policy.capabilities["tools.call"].rules.push_back(CapabilityRule{.level = "use"});
        CHECK(!tools_consent_allows_requester(default_policy));

        GrantPolicy owner_policy = default_policy;
        owner_policy.capabilities["tools.call"].rules[0].conditions.consent = "owner";
        CHECK(!tools_consent_allows_requester(owner_policy));

        GrantPolicy requester_policy = default_policy;
        requester_policy.capabilities["tools.call"].rules[0].conditions.consent = "requester";
        CHECK(tools_consent_allows_requester(requester_policy));

        PeerDocument doc;
        PeerRecord rec;
        rec.id = "peer-c8";
        rec.name = "Guest";
        rec.allow_peer = requester_policy;
        doc.peers.push_back(rec);
        const auto encoded = encode_peer_document_v4(doc);
        PeerDocument decoded;
        std::string err;
        CHECK(decode_peer_document_v4(encoded, decoded, err));
        CHECK(decoded.peers.size() == 1);
        CHECK(decoded.peers[0].allow_peer.capabilities.at("tools.call").rules[0].conditions.consent == "requester");
        CHECK(tools_consent_allows_requester(decoded.peers[0].allow_peer));
    }

    // C2, C4, C5, C6, C7: authorize_peer over Questions + Leases + commit_grant_edit.
    {
        const auto dir = make_temp_dir("m4-consent");
        const auto paths = ProfilePaths::for_profile(dir);
        std::filesystem::create_directories(paths.lan_dir);
        pm::lan::PairStore store(paths.devices_file);

        auto seed_ask_peer = [&](pm::lan::Peer& out) {
            JsonFilePeerRepository repo(paths);
            PeerDocument doc;
            doc.identity = "node-m4";
            PeerRecord rec;
            rec.id = "peer-m4";
            rec.name = "Tablet";
            rec.trust = PeerTrust::Paired;
            rec.token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            rec.allow_peer.revision = 1;
            rec.allow_peer.capabilities["vfs"].revision = 1;
            rec.allow_peer.capabilities["vfs"].rules.push_back(CapabilityRule{.level = "ask"});
            rec.allow_peer.capabilities["audio.capture"].revision = 1;
            rec.allow_peer.capabilities["audio.capture"].rules.push_back(CapabilityRule{.level = "ask"});
            doc.peers.push_back(rec);
            std::string err;
            CHECK(PeerAccessStore(paths).save_document(doc, err));
            std::vector<pm::lan::Peer> rows;
            CHECK(store.load(rows, err) && rows.size() == 1);
            out = rows[0];
        };

        struct FakePeerSurface final : pm::lan::PeerConsentSurface {
            std::atomic<int> presents{0};
            std::atomic<int> withdraws{0};
            bool active = true;
            std::function<void(const Pending<PeerConsentRequest>&)> on_present;

            bool serves(const Party& p) const override
            {
                return active && p.kind == Party::Kind::Owner;
            }
            void present(const Pending<PeerConsentRequest>& p) override
            {
                presents.fetch_add(1);
                if (on_present)
                    on_present(p);
            }
            void withdraw(QuestionId) override { withdraws.fetch_add(1); }
        };

        pm::lan::clear_mesh_consent_allowances();
        pm::lan::Peer peer;
        seed_ask_peer(peer);

        // C7a: no surface → immediate Deny, consent_id == 0.
        std::uint64_t cid = 999;
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "", "", &cid)
              == pm::lan::Decision::Deny);
        CHECK(cid == 0);

        FakePeerSurface surface;
        pm::lan::peer_consent_questions().add_surface(&surface);

        // C2: ThisRequest allows once and stores nothing; second identical request asks again.
        surface.on_present = [](const Pending<PeerConsentRequest>& p) {
            pm::lan::peer_consent_questions().answer(p.id, Party::owner(), ConsentScope::ThisRequest);
        };
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "")
              == pm::lan::Decision::Allow);
        CHECK(!pm::lan::mesh_consent_allowance_allows(peer.id, pm::lan::k_cap_vfs, "read", "",
                                                      peer.allow_peer.vfs_revision));
        surface.on_present = [](const Pending<PeerConsentRequest>& p) {
            pm::lan::peer_consent_questions().answer(p.id, Party::owner(), ConsentScope::Deny);
        };
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "")
              == pm::lan::Decision::Deny);
        CHECK(surface.presents.load() == 2);

        // C6: WhileConnected creates a lease-backed allowance; sessions_cancel drops it immediately.
        surface.on_present = [](const Pending<PeerConsentRequest>& p) {
            pm::lan::peer_consent_questions().answer(p.id, Party::owner(), ConsentScope::WhileConnected);
        };
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "")
              == pm::lan::Decision::Allow);
        CHECK(pm::lan::mesh_consent_allowance_allows(peer.id, pm::lan::k_cap_vfs, "read", "",
                                                     peer.allow_peer.vfs_revision));
        // Second call uses the allowance without presenting again.
        const int before_presents = surface.presents.load();
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "")
              == pm::lan::Decision::Allow);
        CHECK(surface.presents.load() == before_presents);
        // Narrowing/revoking ends the allowance immediately.
        sessions_cancel(peer.id, "vfs");
        CHECK(!pm::lan::mesh_consent_allowance_allows(peer.id, pm::lan::k_cap_vfs, "read", "",
                                                      peer.allow_peer.vfs_revision));

        // C7b: deadline expiry returns Deny and populates consent_id on EASK body.
        const auto saved_deadline = pm::lan::peer_consent_deadline();
        pm::lan::set_peer_consent_deadline(std::chrono::milliseconds(60));
        surface.on_present = {}; // never answers
        std::uint64_t timed_cid = 0;
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "", "", &timed_cid)
              == pm::lan::Decision::Deny);
        CHECK(timed_cid != 0);
        const auto refusal = pm::lan::mesh_ask_refusal(peer, pm::lan::k_cap_vfs, "need permission", timed_cid, 1000);
        CHECK(refusal.value("code", "") == "EASK");
        CHECK(refusal.value("consent_id", std::uint64_t{0}) == timed_cid);
        CHECK(refusal.value("retry_after_ms", 0) == 1000);
        pm::lan::set_peer_consent_deadline(saved_deadline);

        // C4: stale Always answer (revision moved while prompt was open) is refused and writes nothing.
        surface.on_present = [&](const Pending<PeerConsentRequest>& p) {
            // Simulate a concurrent owner edit bumping the document revision.
            pm::lan::Peer bumped;
            std::string err;
            store.set_search(peer.id, "metadata", bumped, err);
            pm::lan::peer_consent_questions().answer(p.id, Party::owner(), ConsentScope::Always);
        };
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "")
              == pm::lan::Decision::Deny);
        {
            std::vector<pm::lan::Peer> check_rows;
            std::string err;
            CHECK(store.load(check_rows, err) && check_rows.size() == 1);
            CHECK(check_rows[0].allow_peer.vfs == pm::lan::VfsGrant::Off);
            CHECK(check_rows[0].allow_peer.vfs_ask);
            peer = check_rows[0];
        }

        // C5: Always on unrestricted ask with a named resource narrows to Only{mount:photos}.
        surface.on_present = [](const Pending<PeerConsentRequest>& p) {
            pm::lan::peer_consent_questions().answer(p.id, Party::owner(), ConsentScope::Always);
        };
        CHECK(pm::lan::authorize_peer(&store, peer, pm::lan::k_cap_vfs, "read", "mount:photos")
              == pm::lan::Decision::Allow);
        CHECK(pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_vfs, "read", "mount:photos")
              == pm::lan::Decision::Allow);
        CHECK(pm::lan::grant_authorize(peer.allow_peer, pm::lan::k_cap_vfs, "read", "mount:music")
              == pm::lan::Decision::Deny);

        // C7c: two concurrent asks with the same key coalesce into one present.
        seed_ask_peer(peer);
        surface.presents.store(0);
        std::atomic<QuestionId> captured_id{0};
        surface.on_present = [&](const Pending<PeerConsentRequest>& p) {
            captured_id.store(p.id);
        };
        pm::lan::Peer peer_a = peer;
        pm::lan::Peer peer_b = peer;
        pm::lan::Decision d_a = pm::lan::Decision::Deny;
        pm::lan::Decision d_b = pm::lan::Decision::Deny;
        std::thread t1([&] {
            d_a = pm::lan::authorize_peer(&store, peer_a, pm::lan::k_cap_audio_capture, "start", "");
        });
        std::thread t2([&] {
            d_b = pm::lan::authorize_peer(&store, peer_b, pm::lan::k_cap_audio_capture, "start", "");
        });
        for (int i = 0; i < 100 && captured_id.load() == 0; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        CHECK(captured_id.load() != 0);
        CHECK(surface.presents.load() == 1);
        pm::lan::peer_consent_questions().answer(captured_id.load(), Party::owner(),
                                                 ConsentScope::ThisRequest);
        t1.join();
        t2.join();
        CHECK(d_a == pm::lan::Decision::Allow && d_b == pm::lan::Decision::Allow);

        pm::lan::peer_consent_questions().remove_surface(&surface);
        pm::lan::clear_mesh_consent_allowances();
    }
}

void test_m5_pairing_node_folders_and_reach()
{
    using namespace pm::node;

    PairingCrypto crypto;
    int seq = 0;
    crypto.random_bytes = [&](std::uint8_t* out, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i)
            out[i] = static_cast<std::uint8_t>(++seq);
        return true;
    };
    crypto.sha256_hex = [](std::string_view text) {
        std::string hex(64, '0');
        for (std::size_t i = 0; i < text.size() && i < 32; ++i) {
            const unsigned v = static_cast<unsigned char>(text[i]);
            hex[i * 2] = "0123456789abcdef"[v >> 4];
            hex[i * 2 + 1] = "0123456789abcdef"[v & 15];
        }
        return hex;
    };

    // T2: confirm grants nothing.
    {
        auto storage = make_memory_storage();
        PairingWindow window;
        window.open("ticket", 2000);
        CHECK(window.hold("ticket", 1000));
        PairOffer offer;
        offer.peer_id = "peer-native";
        offer.name = "Desk B";
        offer.tls_fp = std::string(64, 'a');
        offer.urls = {"https://192.168.1.20:8093"};
        offer.sealed_dial = "w1:sealed";
        const auto confirmed = confirm_pairing(window, offer, *storage.peers, crypto, 1000);
        CHECK(confirmed);
        CHECK(!confirmed->token.empty());
        CHECK(confirmed->peer.trust == PeerTrust::Paired);
        CHECK(confirmed->peer.allow_peer.capabilities.at("vfs").rules.front().level == "off");
        CHECK(confirmed->peer.urls.size() == 1);
        CHECK(window.phase() == PairingPhase::Confirmed);
    }

    // T19: mutual dial stored, grants still off.
    {
        auto storage = make_memory_storage();
        PairingWindow window;
        window.open("ticket", 2000);
        CHECK(window.hold("ticket", 1000));
        PairOffer offer;
        offer.peer_id = "peer-mutual";
        offer.name = "Phone";
        offer.tls_fp = std::string(64, 'b');
        offer.urls = {"https://192.168.1.30:8093"};
        offer.sealed_dial = "w1:return";
        const auto confirmed = confirm_pairing(window, offer, *storage.peers, crypto, 1000);
        CHECK(confirmed);
        CHECK(confirmed->peer.dial_token == "w1:return");
        CHECK(confirmed->peer.allow_peer.capabilities.at("vfs").rules.front().level == "off");
    }

    // T13: guest confirm writes guest flag and lifetime. Preset is applied after.
    {
        auto storage = make_memory_storage();
        PairingWindow window;
        window.open("ticket", 2000);
        CHECK(window.hold("ticket", 1000));
        PairOffer offer;
        offer.peer_id = "web-guest1234";
        offer.name = "Browser Guest";
        offer.guest = true;
        const auto confirmed = confirm_pairing(window, offer, *storage.peers, crypto, 1000);
        CHECK(confirmed);
        CHECK(confirmed->peer.guest);
        CHECK(confirmed->peer.token_until == 1000 + chat::default_guest_policy().default_lifetime_sec);
        CHECK(confirmed->peer.allow_peer.capabilities.at("chat.turn").rules.front().level == "off");
    }

    // Window lock after 8 failures.
    {
        PairingWindow window;
        window.open("ticket", 5000);
        for (int i = 0; i < 8; ++i)
            window.note_failure(1000);
        CHECK(window.locked(1000));
        CHECK(!window.hold("ticket", 1000));
    }

    // Folder planners.
    {
        FolderCatalog catalog;
        const auto published = plan_publish(catalog, {.path = "/sdcard/Photos", .label = "Photos", .share = true});
        CHECK(published);
        CHECK(published->changed);
        CHECK(published->next.folders.size() == 1);
        CHECK(published->next.folders.front().mount == "photos");
        FolderCatalog unlabeled;
        unlabeled.folders.push_back({
            .path = "C:\\Users\\zx\\Desktop\\notes",
            .share = true,
        });
        const auto roots = pm::server::vfs_roots_from_folders(unlabeled);
        CHECK(roots.size() == 1);
        CHECK(roots.front().name == "notes");
        CHECK(roots.front().label == "notes");
        FolderCatalog path_label;
        path_label.folders.push_back({
            .path = "C:\\Users\\zx\\Desktop\\notes",
            .label = "C:\\Users\\zx\\Desktop\\notes",
            .share = true,
        });
        const auto labeled = pm::server::vfs_roots_from_folders(path_label);
        CHECK(labeled.size() == 1);
        CHECK(labeled.front().name == "notes");
        CHECK(labeled.front().label == "notes");
        const auto again = plan_publish(published->next, {.path = "/sdcard/Photos", .label = "Photos", .share = true});
        CHECK(again);
        CHECK(!again->changed);
        const auto unpublished = plan_publish(published->next, {.path = "/sdcard/Photos", .share = false});
        CHECK(unpublished);
        CHECK(!unpublished->next.folders.front().share);
        CHECK(!unpublished->next.retired_mounts.empty());
    }

    // T21: two Nodes in one process, MemoryStorage, no cross-talk.
    {
        HostPorts ports;
        ports.now_unix = [] { return std::int64_t{1000}; };
        ports.crypto = crypto;
        auto node_a = Node::open(make_memory_storage(), ports);
        auto node_b = Node::open(make_memory_storage(), ports);
        CHECK(node_a);
        CHECK(node_b);
        PairingWindow& window = node_a->pairing();
        window.open("ticket", 2000);
        CHECK(window.hold("ticket", 1000));
        PairOffer offer;
        offer.peer_id = "only-a";
        offer.name = "A";
        const auto confirmed = confirm_pairing(window, offer, node_a->peers(), crypto, 1000);
        CHECK(confirmed);
        const auto found_a = node_a->peers().find("only-a");
        const auto found_b = node_b->peers().find("only-a");
        CHECK(found_a && found_a->has_value());
        CHECK(found_b && !found_b->has_value());
        CHECK(node_a->leases().snapshot().empty());
        CHECK(node_b->consent().pending().empty());
    }

    // Status read leaves a folder catalog unchanged.
    {
        MemoryFolderRepository folders;
        FolderCatalog seed;
        seed.folders.push_back({.path = "/sdcard/Docs", .label = "Docs", .mount = "docs", .share = true});
        CHECK(folders.transact([&](FolderCatalog& live) -> Result<bool> {
            live = seed;
            return true;
        }));
        const auto before = folders.load();
        const auto after = folders.load();
        CHECK(before && after);
        CHECK(before->folders.size() == after->folders.size());
        CHECK(before->folders.front().mount == "docs");
    }

    // T15/T16: dial cache can be deleted. Pair row stays the authority.
    {
        const auto dir = make_temp_dir("dial-cache");
        const auto paths = ProfilePaths::for_profile(dir);
        auto storage = JsonFileStorage::open(paths);
        DialRecord cached;
        cached.id = "phone-dial-1";
        cached.name = "Phone";
        cached.tls_fp = std::string(64, 'c');
        cached.urls = {"https://192.168.1.99:8093"};
        cached.dial_token = "w1:book";
        CHECK(storage.dial_cache->put(cached));
        const auto listed = storage.dial_cache->list();
        CHECK(listed && listed->size() == 1);
        std::error_code ec;
        std::filesystem::remove(paths.peers_file, ec);
        const auto gone = storage.dial_cache->list();
        CHECK(gone && gone->empty());

        PairingWindow window;
        window.open("ticket", 2000);
        CHECK(window.hold("ticket", 1000));
        PairOffer offer;
        offer.peer_id = "phone-dial-1";
        offer.name = "Phone";
        offer.tls_fp = std::string(64, 'c');
        offer.urls = {"https://192.168.1.50:8093"};
        offer.sealed_dial = "w1:pair";
        const auto confirmed = confirm_pairing(window, offer, *storage.peers, crypto, 1000);
        CHECK(confirmed);
        const auto row = storage.peers->find("phone-dial-1");
        CHECK(row && row->has_value());
        CHECK((*row)->urls.front() == "https://192.168.1.50:8093");
        CHECK((*row)->dial_token == "w1:pair");

        const auto fingerprint = [&]() {
            std::string out;
            std::error_code walk_ec;
            for (const auto& entry : std::filesystem::recursive_directory_iterator(dir, walk_ec)) {
                if (!entry.is_regular_file())
                    continue;
                out += entry.path().lexically_relative(dir).generic_string();
                out += read_text(entry.path());
            }
            return out;
        };
        const auto before = fingerprint();
        (void)storage.peers->snapshot();
        (void)storage.peers->find("phone-dial-1");
        (void)storage.dial_cache->list();
        (void)storage.folders->load();
        CHECK(fingerprint() == before);
        std::filesystem::remove_all(dir, ec);
    }
}

void test_m1_to_m5_audit_regressions()
{
    using namespace pm::node;

    // 1. Lease outliving its Leases table must not UAF; active() is false and release() is safe.
    {
        Lease dangling;
        {
            Leases table;
            auto opened = table.open(LeaseTerms{.peer = "p1", .capability = "vfs"});
            CHECK(opened);
            dangling = *std::move(opened);
            CHECK(dangling.active());
        }
        CHECK(!dangling.active());
        dangling.release();
    }

    // 2. Host peer-consent surface registered before bind_active_node survives Node swap.
    {
        struct CountingSurface final : pm::lan::PeerConsentSurface {
            int presents = 0;
            [[nodiscard]] bool serves(const pm::security::Party& p) const override
            {
                return p.kind == pm::security::Party::Kind::Owner;
            }
            void present(const pm::security::Pending<PeerConsentRequest>& p) override
            {
                ++presents;
                pm::lan::peer_consent_questions().answer(p.id, pm::security::Party::owner(),
                                                         ConsentScope::ThisRequest);
            }
            void withdraw(pm::security::QuestionId) override {}
        };
        CountingSurface surface;
        pm::lan::register_peer_consent_surface(&surface);
        HostPorts ports;
        ports.now_unix = [] { return std::int64_t{1000}; };
        auto node = Node::open(make_memory_storage(), ports);
        CHECK(node);
        bind_active_node(&*node);
        std::optional<ConsentScope> got;
        pm::security::QuestionTerms terms;
        terms.may_answer = {pm::security::Party::owner()};
        const auto qid = pm::lan::peer_consent_questions().ask(
            PeerConsentRequest{.peer = "p1", .capability = "vfs", .operation = "read"},
            std::move(terms),
            [&](std::optional<ConsentScope> ans) { got = ans; });
        CHECK(qid != 0);
        CHECK(surface.presents == 1);
        CHECK(got.has_value() && *got == ConsentScope::ThisRequest);
        bind_active_node(nullptr);
        pm::lan::unregister_peer_consent_surface(&surface);
    }

    // 3. plan_consent: search "read" grants "content", sets expected_revision, rejects reserved caps.
    {
        GrantPolicy policy;
        policy.revision = 7;
        policy.capabilities["search"].rules.push_back(CapabilityRule{.level = "ask"});
        PeerConsentRequest req;
        req.peer = "p1";
        req.capability = "search";
        req.operation = "read";
        req.document_revision = 7;
        const auto outcome = plan_consent(policy, req, ConsentScope::Always);
        const auto* edit = std::get_if<GrantEdit>(&outcome);
        CHECK(edit != nullptr);
        CHECK(edit->expected_revision.has_value() && *edit->expected_revision == 7);
        CHECK(edit->capabilities.size() == 1);
        CHECK(edit->capabilities.front().level.has_value() && *edit->capabilities.front().level == "content");
        const auto planned = plan_grant_edit(policy, *edit);
        CHECK(planned);
        CHECK(evaluate_grant(planned->next, {"search", "read", ""}).verdict == Verdict::Allow);

        PeerConsentRequest reserved_req;
        reserved_req.peer = "p1";
        reserved_req.capability = "audio.playback";
        reserved_req.operation = "start";
        CHECK(std::holds_alternative<ConsentDenied>(
            plan_consent(policy, reserved_req, ConsentScope::Always)));
    }

    // 4. PairingWindow: unlocks after 30s lock expiry, rejects double-hold.
    {
        PairingWindow window;
        window.open("secret", 5000);
        for (int i = 0; i < 8; ++i)
            window.note_failure(1000);
        CHECK(window.locked(1029));
        CHECK(!window.hold("secret", 1029));
        CHECK(!window.locked(1030));
        CHECK(window.hold("secret", 1030));
        CHECK(!window.hold("secret", 1030)); // already Held
        window.release_hold();
        CHECK(window.hold("secret", 1031));
    }

    // 5. Strict CIDR parsing rejects leading whitespace, '+', leading zeros.
    {
        CHECK(!ipv4_cidr_valid(" 192.168.1.0/24"));
        CHECK(!ipv4_cidr_valid("+192.168.1.0/24"));
        CHECK(!ipv4_cidr_valid("192.168.1.0/ 24"));
        CHECK(!ipv4_cidr_valid("0192.168.1.0/24"));
        CHECK(!Cidr::parse(" 10.0.0.0/8"));
        CHECK(ipv4_cidr_valid("192.168.1.0/24"));
        CHECK(ipv4_cidr_contains("192.168.1.0/24", "192.168.1.42"));
        CHECK(!ipv4_cidr_contains("192.168.1.0/24", " 192.168.1.42"));
    }

    // 6. plan_folder_grant preserves sibling published folders when narrowing an unrestricted VFS grant.
    {
        GrantPolicy unrestricted;
        unrestricted.revision = 3;
        unrestricted.capabilities["vfs"].rules.push_back(CapabilityRule{.level = "read"});
        const auto plan = plan_folder_grant(unrestricted, "docs", "off", {"docs", "photos", "notes"});
        CHECK(plan);
        const auto applied = plan_grant_edit(unrestricted, plan->edit);
        CHECK(applied);
        CHECK(evaluate_grant(applied->next, {"vfs", "read", "mount:docs"}).verdict == Verdict::Deny);
        CHECK(evaluate_grant(applied->next, {"vfs", "read", "mount:photos"}).verdict == Verdict::Allow);
        CHECK(evaluate_grant(applied->next, {"vfs", "read", "mount:notes"}).verdict == Verdict::Allow);
    }
}

void test_m6_methods_and_input_control()
{
    using namespace pm::node;

    auto make_node = []() {
        NodeStorage storage;
        storage.peers = std::make_unique<MemoryPeerRepository>();
        storage.folders = std::make_unique<MemoryFolderRepository>();
        storage.identity = std::make_unique<MemoryIdentityRepository>();
        storage.dial_cache = std::make_unique<MemoryDialCache>();
        storage.share_meta = std::make_unique<MemoryShareMetaStore>();
        HostPorts ports;
        ports.now_unix = []() -> std::int64_t { return 2000; };
        auto opened = Node::open(std::move(storage), std::move(ports));
        CHECK(opened);
        return std::move(*opened);
    };

    auto seed_peer = [](Node& node, const std::string& id, GrantPolicy grants = {}) {
        grants.revision = (std::max)(1, grants.revision);
        PeerRecord peer;
        peer.id = id;
        peer.name = "Peer " + id;
        peer.trust = PeerTrust::Paired;
        peer.allow_peer = std::move(grants);
        auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
            doc.peers.push_back(peer);
            return true;
        });
        CHECK(tx);
        return peer;
    };

    // 1. D13: input.control is Active, off by default, separate from video.capture, and /v1/video/control maps to RouteGrant::InputControl.
    {
        const auto* spec = find_capability("input.control");
        CHECK(spec != nullptr);
        CHECK(spec->status == CapabilityStatus::Active);
        CHECK(pm::server::route_grant("/v1/video/control") == pm::server::RouteGrant::InputControl);
        CHECK(pm::server::route_grant("/v1/video/mjpeg") == pm::server::RouteGrant::Video);
        CHECK(pm::server::route_grant_allows(pm::server::RouteGrant::Video, {"video"}));
        CHECK(!pm::server::route_grant_allows(pm::server::RouteGrant::InputControl, {"video"}));
        CHECK(pm::server::route_grant_allows(pm::server::RouteGrant::InputControl, {"input.control"}));

        Node node = make_node();
        GrantPolicy video_only;
        video_only.revision = 1;
        video_only.capabilities["video.capture"].rules.push_back(CapabilityRule{.level = "use"});
        PeerRecord peer = seed_peer(node, "peer-vid", video_only);

        Admitted admitted{.peer = peer, .arrival = {.carrier = CarrierKind::LanTls, .local_ipv4 = "192.168.1.10"}};
        static constexpr auto m_video = make_peer_method<VideoCaptureInput, std::string>(
            "video.capture", Shape::Stream, &needs_video_capture,
            [](Node&, const Call& call, const VideoCaptureInput&) -> Result<std::string> {
                CHECK(call.lease != nullptr && call.lease->active());
                return std::string("video-ok");
            });
        static constexpr auto m_input = make_peer_method<InputControlInput, std::string>(
            "input.control", Shape::Unary, &needs_input_control,
            [](Node&, const Call&, const InputControlInput&) -> Result<std::string> {
                return std::string("input-ok");
            });

        // Video allowed, input.control denied!
        CHECK(invoke(node, m_video, admitted, VideoCaptureInput{"screen"}));
        auto denied = invoke(node, m_input, admitted, InputControlInput{"click"});
        CHECK(!denied);
        CHECK(denied.error().code == "EGRANT");

        // Grant input.control via owner IPC decoder + k_method_peer_access_save.
        nlohmann::json save_edit = {
            {"action", "grant.set"},
            {"kind", "save"},
            {"id", "peer-vid"},
            {"expected", 1},
            {"capabilities", {{"input.control", "on"}}},
        };
        auto decoded = decode_pair_edit_grant_set(save_edit);
        CHECK(decoded);
        auto saved = invoke(node, k_method_peer_access_save, Owner{"ipc"}, *decoded);
        CHECK(saved);
        CHECK(saved->revision == 2);

        auto refreshed = node.peers().find("peer-vid");
        CHECK(refreshed && refreshed->has_value());
        admitted.peer = **refreshed;
        auto allowed = invoke(node, m_input, admitted, InputControlInput{"click"});
        CHECK(allowed && *allowed == "input-ok");
    }

    // 2. M1 (one gate): table-driven over every peer method; two codecs (HTTP JSON + IPC JSON) hit the same handler & GrantRequest.
    {
        Node node = make_node();
        GrantPolicy all_caps;
        all_caps.revision = 1;
        all_caps.capabilities["vfs"].rules.push_back(CapabilityRule{.level = "write"});
        all_caps.capabilities["audio.capture"].rules.push_back(CapabilityRule{.level = "use"});
        all_caps.capabilities["video.capture"].rules.push_back(CapabilityRule{.level = "use"});
        all_caps.capabilities["input.control"].rules.push_back(CapabilityRule{.level = "use"});
        all_caps.capabilities["search"].rules.push_back(CapabilityRule{.level = "content"});
        all_caps.capabilities["host.wake"].rules.push_back(CapabilityRule{.level = "use"});
        all_caps.capabilities["chat.turn"].rules.push_back(CapabilityRule{.level = "use"});
        PeerRecord granted_peer = seed_peer(node, "peer-all", all_caps);
        PeerRecord empty_peer = seed_peer(node, "peer-none", {});

        Admitted ok_caller{.peer = granted_peer, .arrival = {.carrier = CarrierKind::LanTls, .local_ipv4 = "192.168.1.10"}};
        Admitted no_caller{.peer = empty_peer, .arrival = {.carrier = CarrierKind::LanTls, .local_ipv4 = "192.168.1.10"}};

        static int hit_count = 0;
        hit_count = 0;

        auto make_table = []() {
            MethodTable table;
            auto add = [&](std::string_view name, Shape shape, std::string cap, GrantRequest (*needs)(const std::string&)) {
                Method<std::string, std::string> m{
                    name,
                    Audience::Peer,
                    shape,
                    needs,
                    [](Node&, const Call&, const std::string& in) -> Result<std::string> {
                        ++hit_count;
                        return "ok:" + in;
                    },
                };
                table.register_method(bind_method(
                    m,
                    std::move(cap),
                    [](const Bytes& b) -> Result<std::string> { return std::string(b.begin(), b.end()); },
                    [](const std::string& s) -> Result<Bytes> { return Bytes(s.begin(), s.end()); }));
            };
            add("vfs.mounts", Shape::Unary, "vfs", [](const std::string&) { return GrantRequest{"vfs", "list", {}}; });
            add("vfs.list", Shape::Unary, "vfs", [](const std::string& s) { return GrantRequest{"vfs", "list", s}; });
            add("vfs.stat", Shape::Unary, "vfs", [](const std::string& s) { return GrantRequest{"vfs", "stat", s}; });
            add("vfs.read", Shape::Stream, "vfs", [](const std::string& s) { return GrantRequest{"vfs", "read", s}; });
            add("vfs.write", Shape::Stream, "vfs", [](const std::string& s) { return GrantRequest{"vfs", "write", s}; });
            add("audio.capture", Shape::Stream, "audio.capture", [](const std::string& s) { return GrantRequest{"audio.capture", "start", s}; });
            add("video.capture", Shape::Stream, "video.capture", [](const std::string& s) { return GrantRequest{"video.capture", "start", s}; });
            add("input.control", Shape::Unary, "input.control", [](const std::string&) { return GrantRequest{"input.control", "use", {}}; });
            add("search.query", Shape::Unary, "search", [](const std::string&) { return GrantRequest{"search", "read", {}}; });
            add("host.wake", Shape::Unary, "host.wake", [](const std::string&) { return GrantRequest{"host.wake", "send", {}}; });
            add("chat.turn", Shape::Stream, "chat.turn", [](const std::string&) { return GrantRequest{"chat.turn", "turn", {}}; });
            register_owner_methods(table);
            return table;
        };

        const MethodTable http_codec = make_table();
        const MethodTable ipc_codec = make_table();

        const std::vector<std::string> peer_methods = {
            "vfs.mounts", "vfs.list", "vfs.stat", "vfs.read", "vfs.write",
            "audio.capture", "video.capture", "input.control",
            "search.query", "host.wake", "chat.turn",
        };
        for (const auto& name : peer_methods) {
            const Bytes payload{'m'};
            const int before = hit_count;
            auto r1 = dispatch(node, http_codec, ok_caller, Request{name, payload});
            auto r2 = dispatch(node, ipc_codec, ok_caller, Request{name, payload});
            CHECK(r1 && r2);
            CHECK(*r1 == *r2);
            CHECK(hit_count == before + 2);

            auto d1 = dispatch(node, http_codec, no_caller, Request{name, payload});
            auto d2 = dispatch(node, ipc_codec, no_caller, Request{name, payload});
            CHECK(!d1 && !d2);
            CHECK(d1.error().code == "EGRANT" && d2.error().code == "EGRANT");
            CHECK(hit_count == before + 2);
        }

        // 3. M2 (audience): table-driven over every owner method; admitted peer is refused through every codec!
        const std::vector<std::pair<std::string, std::string>> owner_calls = {
            {"peer.list", "{}"},
            {"peer.access.save", R"({"id":"peer-all","expected":1,"kind":"wake","wake":"on"})"},
            {"peer.rename", R"({"id":"peer-all","name":"Renamed"})"},
            {"peer.revoke", R"({"id":"peer-all"})"},
            {"peer.forget", R"({"id":"peer-all"})"},
            {"peer.repair", R"({"id":"peer-all"})"},
            {"consent.answer", R"({"id":1,"scope":"deny"})"},
        };
        for (const auto& [name, body_str] : owner_calls) {
            const Bytes body(body_str.begin(), body_str.end());
            auto r_http = dispatch(node, http_codec, ok_caller, Request{name, body});
            auto r_ipc = dispatch(node, ipc_codec, ok_caller, Request{name, body});
            CHECK(!r_http && r_http.error().code == "EGRANT");
            CHECK(!r_ipc && r_ipc.error().code == "EGRANT");
        }
        // Owner caller succeeds on peer.list!
        auto owner_list = dispatch(node, http_codec, Owner{"settings"}, Request{"peer.list", {}});
        CHECK(owner_list);
    }

    // 4. M3 (stream holds a lease): table-driven over every Shape::Stream method.
    {
        struct StreamCase {
            const char* method;
            const char* capability;
            const char* operation;
        };
        const std::vector<StreamCase> streams = {
            {"vfs.read", "vfs", "read"},
            {"vfs.write", "vfs", "write"},
            {"audio.capture", "audio.capture", "start"},
            {"video.capture", "video.capture", "start"},
            {"chat.turn", "chat.turn", "turn"},
        };

        for (const auto& sc : streams) {
            Node node = make_node();
            GrantPolicy pol;
            pol.revision = 1;
            pol.capabilities[sc.capability].rules.push_back(
                CapabilityRule{.level = (std::string(sc.capability) == "vfs") ? "write" : "use"});
            PeerRecord peer = seed_peer(node, "peer-stream", pol);
            Admitted caller{.peer = peer, .arrival = {.carrier = CarrierKind::LanTls, .local_ipv4 = "192.168.1.10"}};

            static const char* current_cap = nullptr;
            static const char* current_op = nullptr;
            current_cap = sc.capability;
            current_op = sc.operation;

            bool ended_by_narrow = false;
            Method<int, bool> m{
                sc.method,
                Audience::Peer,
                Shape::Stream,
                [](const int&) -> GrantRequest { return {current_cap, current_op, {}}; },
                [](Node& n, const Call& call, const int&) -> Result<bool> {
                    CHECK(call.lease != nullptr);
                    CHECK(call.lease->active());
                    // Narrow the capability while the stream is live -> lease must end!
                    GrantEdit narrow;
                    narrow.expected_revision = 1;
                    narrow.capabilities.push_back({.capability = current_cap, .level = "off"});
                    auto saved = invoke(n, k_method_peer_access_save, Owner{"settings"},
                                        PeerAccessSaveInput{"peer-stream", narrow});
                    CHECK(saved);
                    CHECK(!call.lease->active());
                    return true;
                },
            };

            InvokeOptions opts;
            opts.on_lease_end = [&](EndReason reason) {
                if (reason == EndReason::Narrowed)
                    ended_by_narrow = true;
            };
            auto res = invoke(node, m, caller, 0, opts);
            CHECK(res && *res);
            CHECK(ended_by_narrow);
            // Lease must also be cleaned up after invoke returns.
            CHECK(node.leases().snapshot().empty());
        }
    }

    // 5. All seven owner IPC grant.set decoders + stale revision rejection.
    {
        Node node = make_node();
        seed_peer(node, "p-ipc", {});
        int rev = 1;
        const std::vector<nlohmann::json> edits = {
            {{"action", "grant.set"}, {"kind", "grant"}, {"id", "p-ipc"}, {"vfs", "read"}, {"networks", {"192.168.1.0/24"}}},
            {{"action", "grant.set"}, {"kind", "caps"}, {"id", "p-ipc"}, {"vfs", "write"}},
            {{"action", "grant.set"}, {"kind", "levels"}, {"id", "p-ipc"}, {"vfs", "read"}, {"audio", "on"}, {"video", "ask"}, {"chat", "off"}, {"tools", "off"}, {"inputControl", "on"}},
            {{"action", "grant.set"}, {"kind", "search"}, {"id", "p-ipc"}, {"search", "content"}},
            {{"action", "grant.set"}, {"kind", "wake"}, {"id", "p-ipc"}, {"wake", "on"}},
            {{"action", "grant.set"}, {"kind", "lifetime"}, {"id", "p-ipc"}, {"until", 999999}},
            {{"action", "grant.set"}, {"kind", "save"}, {"id", "p-ipc"}, {"capabilities", {{"input.control", "off"}}}},
        };
        for (auto e : edits) {
            e["expected"] = rev;
            auto decoded = decode_pair_edit_grant_set(e);
            CHECK(decoded);
            auto saved = invoke(node, k_method_peer_access_save, Owner{"ipc"}, *decoded);
            CHECK(saved);
            rev = saved->revision;
        }
        // Stale revision rejected.
        nlohmann::json stale = {{"action", "grant.set"}, {"kind", "wake"}, {"id", "p-ipc"}, {"expected", 1}, {"wake", "off"}};
        auto dec_stale = decode_pair_edit_grant_set(stale);
        CHECK(dec_stale);
        auto res_stale = invoke(node, k_method_peer_access_save, Owner{"ipc"}, *dec_stale);
        CHECK(!res_stale);
    }
}

void test_host_commands_capability_and_catalog()
{
    using namespace pm::node;
    // 1. Registry + route mapping (independent of FEATURE_LLM).
    const auto* spec = find_capability("host.commands");
    CHECK(spec != nullptr);
    CHECK(spec->status == CapabilityStatus::Active);
    CHECK(spec->levels == LevelFamily::BinaryAsk);
    CHECK(spec->resource_kind == "command");

    CHECK(pm::server::route_grant("/v1/commands") == pm::server::RouteGrant::Commands);
    CHECK(pm::server::route_grant("/v1/commands/run") == pm::server::RouteGrant::Commands);
    CHECK(!pm::server::route_grant_allows(pm::server::RouteGrant::Commands, {"wake"}));
    CHECK(pm::server::route_grant_allows(pm::server::RouteGrant::Commands, {"host.commands"}));
    CHECK(!pm::server::route_enabled(pm::server::phone_features(), "/v1/commands"));
    CHECK(pm::server::route_enabled(pm::server::node_features(), "/v1/commands"));

    // 2. Per-command resource rules (`command:<id>`) + R1 default deny on empty list.
    GrantPolicy pol;
    pol.capabilities["host.commands"].rules.push_back(CapabilityRule{
        .level = "use",
        .resources = std::vector<ResourceRef>{{"command", "tanit.doctor"}},
    });
    const ArrivalContext arrival{.local_ipv4 = "192.168.1.10"};
    CHECK(evaluate_grant(pol, {"host.commands", "run", "command:tanit.doctor"}, arrival).verdict == Verdict::Allow);
    CHECK(evaluate_grant(pol, {"host.commands", "run", "tanit.doctor"}, arrival).verdict == Verdict::Allow);
    CHECK(evaluate_grant(pol, {"host.commands", "run", "command:tanit.ui.open"}, arrival).verdict == Verdict::Deny);

    // Empty allowlist matches nothing (R1).
    pol.capabilities["host.commands"].rules[0].resources = std::vector<ResourceRef>{};
    CHECK(evaluate_grant(pol, {"host.commands", "run", "command:tanit.doctor"}, arrival).verdict == Verdict::Deny);

    // Everything allows any command.
    pol.capabilities["host.commands"].rules[0].resources = std::nullopt;
    CHECK(evaluate_grant(pol, {"host.commands", "run", "command:tanit.ui.open"}, arrival).verdict == Verdict::Allow);

    // 3. Built-in catalog + pure argv validator + binary safety.
    namespace cmds = pm::node::commands;
    CHECK(cmds::find_command("tanit.start") != nullptr);
    CHECK(cmds::find_command("tanit.doctor") != nullptr);
    CHECK(cmds::find_command("nonexistent.cmd") == nullptr);
    CHECK(cmds::is_safe_binary_name("tanit-cli.exe"));
    CHECK(!cmds::is_safe_binary_name("../evil.exe"));
    CHECK(!cmds::is_safe_binary_name("sub/tanit-cli.exe"));
    CHECK(!cmds::is_safe_binary_name("sub\\tanit-cli.exe"));

    cmds::CommandSpec custom{
        .id = "custom.scan",
        .title = "Scan",
        .group = "library",
        .kind = cmds::CommandKind::Cli,
        .binary = "tanit-cli.exe",
        .fixed_argv = {"--no-gui", "scan"},
        .args = {
            {.name = "mount", .label = "Mount", .type = cmds::ArgType::VfsMount, .required = true, .flag = "--mount"},
            {.name = "depth", .label = "Depth", .type = cmds::ArgType::Int, .required = false, .min_val = 1, .max_val = 5, .flag = "--depth"},
            {.name = "mode", .label = "Mode", .type = cmds::ArgType::Enum, .required = false, .choices = {"fast", "full"}, .flag = "--mode"},
            {.name = "dry", .label = "Dry", .type = cmds::ArgType::Bool, .required = false, .flag = "--dry-run"},
        },
    };
    // Valid args build explicit argv.
    const auto ok_res = cmds::validate_and_build_argv(
        custom, {{"mount", "photos"}, {"depth", "3"}, {"mode", "fast"}, {"dry", "true"}});
    CHECK(ok_res.ok);
    CHECK(ok_res.argv.size() == 9);
    CHECK(ok_res.argv[2] == "--mount");
    CHECK(ok_res.argv[3] == "photos");
    CHECK(ok_res.argv[8] == "--dry-run");

    // Rejects unknown arg, missing required, traversal in mount, out-of-range int, bad enum, control chars.
    CHECK(!cmds::validate_and_build_argv(custom, {{"mount", "photos"}, {"extra", "x"}}).ok);
    CHECK(!cmds::validate_and_build_argv(custom, {}).ok);
    CHECK(!cmds::validate_and_build_argv(custom, {{"mount", "../etc"}}).ok);
    CHECK(!cmds::validate_and_build_argv(custom, {{"mount", "photos"}, {"depth", "99"}}).ok);
    CHECK(!cmds::validate_and_build_argv(custom, {{"mount", "photos"}, {"mode", "shell;rm"}}).ok);
    CHECK(!cmds::validate_and_build_argv(custom, {{"mount", "pho\ntos"}}).ok);

    // 4. Owner IPC save decoder accepts host.commands.
    const nlohmann::json save_ipc = {
        {"action", "grant.set"},
        {"kind", "save"},
        {"id", "p-cmd"},
        {"expected", 1},
        {"capabilities", {{"host.commands", "on"}}},
    };
    const auto decoded = decode_pair_edit_grant_set(save_ipc);
    CHECK(decoded);
    bool found_cmd = false;
    for (const auto& c : decoded->edit.capabilities) {
        if (c.capability == "host.commands" && c.level == "on")
            found_cmd = true;
    }
    CHECK(found_cmd);
}

} // namespace

int main()
{
    test_atomic_write_probe();
    test_profile_paths();
    test_guest_policy();
    test_responses_tool_intersection();
    test_grant_evaluate_and_per_device_rules();
    test_peer_book_uses_atomic_write();
    test_peer_codec_v4_roundtrip();
    test_save_peer_access_and_session_cancel();
    test_two_profiles_and_preset_two_file_recovery();
    test_lan_only_full_profile_roundtrip_and_identity_store();
    test_v4_backport_preserve_resources_noop_and_single_rule();
    test_v8_table_driven_editors_and_v9_property_and_d7_lock();
    test_v3_contract_pair_store_and_dial_book();
    test_storage_backends_contract();
    test_m3_admit_permit_and_leases();
    test_m4_questions_and_consents();
    test_m5_pairing_node_folders_and_reach();
    test_m1_to_m5_audit_regressions();
    test_m6_methods_and_input_control();
    test_host_commands_capability_and_catalog();

    if (g_failures > 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "ok: node-policy (atomic probe, profile paths, guest policy, per-device grants, v4 codec, save_peer_access, session cancel, two-profile preset recovery, lan-only roundtrip, identity store)\n";
    return 0;
}
