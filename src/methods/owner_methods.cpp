#include "pm/node/owner_methods.hpp"
#include "pm/node/peer_access_store.hpp"
#include "pm/node/sessions.hpp"

#include <algorithm>
#include <cctype>

namespace pm::node {

namespace {

Result<nlohmann::json> parse_json_body(const Bytes& body)
{
    if (body.empty())
        return nlohmann::json::object();
    const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
    nlohmann::json parsed = nlohmann::json::parse(text, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object())
        return fail("request body must be a JSON object", "EINVAL");
    return parsed;
}

Result<Bytes> encode_json_body(const nlohmann::json& doc)
{
    const std::string dumped = doc.dump();
    return Bytes(dumped.begin(), dumped.end());
}

Result<PeerAccessSaveOutput> run_peer_access_save(Node& node, const Call&, const PeerAccessSaveInput& in)
{
    if (in.peer_id.empty())
        return fail("peer id is required", "EINVAL");

    const auto saved = commit_grant_edit(
        node.peers(),
        SavePeerAccessRequest{.peer_id = in.peer_id, .edit = in.edit},
        SessionNotifier{[](std::string_view, const std::vector<std::string>&) {}});
    if (!saved.ok)
        return fail(saved.error.empty() ? "could not update that device" : saved.error, "EINVAL");

    if (saved.changed && !saved.changes.empty())
        node.leases().apply(GrantChanged{in.peer_id, saved.changes});

    return PeerAccessSaveOutput{
        .id = saved.peer.id,
        .revision = saved.peer.allow_peer.revision,
        .changes = saved.changes,
    };
}

void clear_peer_grants(GrantPolicy& policy)
{
    for (auto& [id, cap] : policy.capabilities) {
        (void)id;
        cap.rules.clear();
        cap.revision += 1;
    }
    policy.revision += 1;
}

Result<PeerMutationOutput> run_peer_rename(Node& node, const Call&, const PeerRenameInput& in)
{
    if (in.peer_id.empty())
        return fail("peer id is required", "EINVAL");
    std::string label = in.name;
    while (!label.empty() && std::isspace(static_cast<unsigned char>(label.front())))
        label.erase(label.begin());
    while (!label.empty() && std::isspace(static_cast<unsigned char>(label.back())))
        label.pop_back();
    if (label.size() > 80)
        label.resize(80);
    if (label.empty())
        return fail("the name is empty", "EINVAL");

    PeerMutationOutput out;
    out.id = in.peer_id;
    auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
        auto it = std::find_if(doc.peers.begin(), doc.peers.end(), [&](const PeerRecord& p) {
            return p.id == in.peer_id;
        });
        if (it == doc.peers.end())
            return fail("this device is not paired", "ENOENT");
        if (in.expected_revision && it->allow_peer.revision != *in.expected_revision)
            return fail("revision conflict", "ECONFLICT");
        if (it->name == label) {
            out.name = it->name;
            out.revision = it->allow_peer.revision;
            return false;
        }
        it->name = label;
        it->allow_peer.revision += 1;
        out.name = it->name;
        out.revision = it->allow_peer.revision;
        return true;
    });
    if (!tx)
        return tx.error();
    return out;
}

Result<PeerMutationOutput> run_peer_revoke(Node& node, const Call&, const PeerIdInput& in)
{
    if (in.peer_id.empty())
        return fail("peer id is required", "EINVAL");

    PeerMutationOutput out;
    out.id = in.peer_id;
    bool revoked_now = false;
    auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
        auto it = std::find_if(doc.peers.begin(), doc.peers.end(), [&](const PeerRecord& p) {
            return p.id == in.peer_id;
        });
        if (it == doc.peers.end())
            return fail("this device is not paired", "ENOENT");
        if (in.expected_revision && it->allow_peer.revision != *in.expected_revision)
            return fail("revision conflict", "ECONFLICT");
        if (it->trust == PeerTrust::Revoked) {
            out.name = it->name;
            out.revision = it->allow_peer.revision;
            return false;
        }
        it->trust = PeerTrust::Revoked;
        clear_peer_grants(it->allow_peer);
        out.name = it->name;
        out.revision = it->allow_peer.revision;
        revoked_now = true;
        return true;
    });
    if (!tx)
        return tx.error();

    if (revoked_now) {
        node.leases().apply(PeerRevoked{in.peer_id});
        sessions_cancel(in.peer_id, "");
    }
    return out;
}

Result<PeerMutationOutput> run_peer_forget(Node& node, const Call&, const PeerIdInput& in)
{
    if (in.peer_id.empty())
        return fail("peer id is required", "EINVAL");

    PeerMutationOutput out;
    out.id = in.peer_id;
    bool removed = false;
    auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
        auto it = std::find_if(doc.peers.begin(), doc.peers.end(), [&](const PeerRecord& p) {
            return p.id == in.peer_id;
        });
        if (it == doc.peers.end())
            return false;
        out.name = it->name;
        out.revision = it->allow_peer.revision;
        doc.peers.erase(it);
        removed = true;
        return true;
    });
    if (!tx)
        return tx.error();

    if (removed) {
        node.leases().apply(PeerRevoked{in.peer_id});
        sessions_cancel(in.peer_id, "");
    }
    return out;
}

Result<PeerMutationOutput> run_peer_repair(Node& node, const Call&, const PeerIdInput& in)
{
    if (in.peer_id.empty())
        return fail("peer id is required", "EINVAL");

    PeerMutationOutput out;
    out.id = in.peer_id;
    auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
        auto it = std::find_if(doc.peers.begin(), doc.peers.end(), [&](const PeerRecord& p) {
            return p.id == in.peer_id;
        });
        if (it == doc.peers.end())
            return fail("this device is not paired", "ENOENT");
        if (it->trust == PeerTrust::Paired) {
            out.name = it->name;
            out.revision = it->allow_peer.revision;
            return false;
        }
        it->trust = PeerTrust::Paired;
        it->token_sha256.clear();
        it->dial_token.clear();
        it->urls.clear();
        it->tls_fp.clear();
        clear_peer_grants(it->allow_peer);
        out.name = it->name;
        out.revision = it->allow_peer.revision;
        return true;
    });
    if (!tx)
        return tx.error();
    return out;
}

Result<std::vector<PeerRecord>> run_peer_list(Node& node, const Call&, const EmptyInput&)
{
    auto snap = node.peers().snapshot();
    if (!snap)
        return snap.error();
    return snap->peers;
}

Result<bool> run_consent_answer(Node& node, const Call&, const ConsentAnswerInput& in)
{
    if (in.question_id == 0)
        return fail("question id is required", "EINVAL");
    const auto ans = node.consent().answer(in.question_id, pm::security::Party::owner(), in.scope);
    if (!ans) {
        return fail(ans.error == pm::security::QuestionError::Forbidden ? "not allowed to answer" : "question not found",
                    ans.error == pm::security::QuestionError::Forbidden ? "EGRANT" : "ENOENT");
    }
    return true;
}

bool valid_vfs_level(std::string_view level) noexcept
{
    return level == "off" || level == "read" || level == "write" || level == "ask";
}

} // namespace

const Method<PeerAccessSaveInput, PeerAccessSaveOutput> k_method_peer_access_save{
    "peer.access.save",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_access_save,
};

const Method<PeerRenameInput, PeerMutationOutput> k_method_peer_rename{
    "peer.rename",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_rename,
};

const Method<PeerIdInput, PeerMutationOutput> k_method_peer_revoke{
    "peer.revoke",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_revoke,
};

const Method<PeerIdInput, PeerMutationOutput> k_method_peer_forget{
    "peer.forget",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_forget,
};

const Method<PeerIdInput, PeerMutationOutput> k_method_peer_repair{
    "peer.repair",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_repair,
};

const Method<EmptyInput, std::vector<PeerRecord>> k_method_peer_list{
    "peer.list",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_peer_list,
};

const Method<ConsentAnswerInput, bool> k_method_consent_answer{
    "consent.answer",
    Audience::Owner,
    Shape::Unary,
    nullptr,
    &run_consent_answer,
};

Result<PeerAccessSaveInput> decode_pair_edit_grant_set(const nlohmann::json& edit)
{
    if (!edit.is_object())
        return fail("the edit is not valid", "EINVAL");

    const std::string id = edit.value("id", std::string{});
    if (id.empty())
        return fail("device id is empty or not usable", "EINVAL");

    if (!edit.contains("expected") || !edit["expected"].is_number_integer())
        return fail("expected revision is required", "EINVAL");
    const long long raw_expected = edit["expected"].get<long long>();
    if (raw_expected < 0 || raw_expected > 2000000000LL)
        return fail("expected revision is required", "EINVAL");

    std::optional<ResourceScope> mount_scope;
    if (edit.contains("mounts")) {
        if (!edit["mounts"].is_array())
            return fail("folders must be a list", "EINVAL");
        std::vector<std::string> mounts;
        for (const auto& row : edit["mounts"]) {
            if (!row.is_string())
                return fail("folder name is not valid", "EINVAL");
            mounts.push_back(row.get<std::string>());
        }
        if (mounts.size() == 1 && mounts[0] == "*") {
            mount_scope = ResourceScope::Everything();
        } else {
            std::vector<ResourceRef> refs;
            refs.reserve(mounts.size());
            for (const auto& m : mounts)
                refs.push_back(ResourceRef::parse(m));
            mount_scope = ResourceScope::Only(std::move(refs));
        }
    }

    auto apply_mounts = [&](GrantEdit& ge) {
        if (!mount_scope)
            return;
        for (auto& cap : ge.capabilities) {
            if (cap.capability == "vfs") {
                cap.resources = *mount_scope;
                return;
            }
        }
        ge.capabilities.push_back(CapabilityEdit{
            .capability = "vfs",
            .resources = *mount_scope,
        });
    };

    auto read_networks = [&](GrantEdit& ge) {
        if (edit.contains("networks") && edit["networks"].is_array()) {
            std::vector<std::string> networks;
            for (const auto& row : edit["networks"]) {
                if (row.is_string())
                    networks.push_back(row.get<std::string>());
            }
            ge.peer_networks = std::move(networks);
        }
    };

    PeerAccessSaveInput out;
    out.peer_id = id;
    out.edit.expected_revision = static_cast<int>(raw_expected);

    const std::string kind = edit.value("kind", std::string{});
    if (kind == "grant") {
        const std::string vfs = edit.value("vfs", std::string{});
        if (!valid_vfs_level(vfs))
            return fail("folder access is off, read, or write", "EINVAL");
        out.edit.capabilities.push_back({.capability = "vfs", .level = vfs});
        apply_mounts(out.edit);
        read_networks(out.edit);
        return out;
    }

    if (kind == "caps") {
        const std::string vfs = edit.value("vfs", std::string{});
        if (!valid_vfs_level(vfs))
            return fail("folder access is off, read, or write", "EINVAL");
        out.edit.capabilities.push_back({.capability = "vfs", .level = vfs});
        out.edit.capabilities.push_back({.capability = "audio.capture", .level = "off"});
        out.edit.capabilities.push_back({.capability = "video.capture", .level = "off"});
        out.edit.capabilities.push_back({.capability = "chat.turn", .level = "off"});
        out.edit.capabilities.push_back({.capability = "tools.call", .level = "off"});
        apply_mounts(out.edit);
        return out;
    }

    if (kind == "levels") {
        const std::string vfs = edit.value("vfs", std::string{});
        if (!valid_vfs_level(vfs))
            return fail("folder access is off, read, or write", "EINVAL");
        auto level_of = [&](const char* key) -> Result<std::string> {
            if (!edit.contains(key))
                return std::string("off");
            if (!edit[key].is_string())
                return fail(std::string(key) + " is not valid", "EINVAL");
            return edit[key].get<std::string>();
        };
        auto audio = level_of("audio");
        if (!audio)
            return audio.error();
        auto video = level_of("video");
        if (!video)
            return video.error();
        auto chat = level_of("chat");
        if (!chat)
            return chat.error();
        auto tools = level_of("tools");
        if (!tools)
            return tools.error();

        out.edit.capabilities.push_back({.capability = "vfs", .level = vfs});
        out.edit.capabilities.push_back({.capability = "audio.capture", .level = *audio});
        out.edit.capabilities.push_back({.capability = "video.capture", .level = *video});
        out.edit.capabilities.push_back({.capability = "chat.turn", .level = *chat});
        out.edit.capabilities.push_back({.capability = "tools.call", .level = *tools});
        if (edit.contains("inputControl")) {
            auto ic = level_of("inputControl");
            if (!ic)
                return ic.error();
            out.edit.capabilities.push_back({.capability = "input.control", .level = *ic});
        }
        if (edit.contains("commands")) {
            auto cmd = level_of("commands");
            if (!cmd)
                return cmd.error();
            out.edit.capabilities.push_back({.capability = "host.commands", .level = *cmd});
        }
        apply_mounts(out.edit);
        read_networks(out.edit);
        return out;
    }

    if (kind == "save") {
        if (edit.contains("capabilities") && edit["capabilities"].is_object()) {
            for (auto it = edit["capabilities"].begin(); it != edit["capabilities"].end(); ++it) {
                if (!it.value().is_string())
                    return fail(it.key() + " is not valid", "EINVAL");
                out.edit.capabilities.push_back({.capability = it.key(), .level = it.value().get<std::string>()});
            }
        }
        apply_mounts(out.edit);
        read_networks(out.edit);
        if (edit.contains("until")) {
            if (!edit["until"].is_number_integer() && !edit["until"].is_number_unsigned())
                return fail("chat lifetime is not valid", "EINVAL");
            const Lifetime lt{
                .until = edit["until"].get<std::int64_t>(),
                .idle_sec = edit.value("idle_sec", 0),
            };
            bool attached = false;
            for (auto& cap : out.edit.capabilities) {
                if (cap.capability == "chat.turn") {
                    cap.lifetime = lt;
                    attached = true;
                    break;
                }
            }
            if (!attached)
                out.edit.capabilities.push_back({.capability = "chat.turn", .lifetime = lt});
        }
        return out;
    }

    if (kind == "lifetime") {
        if (edit.contains("until") && !edit["until"].is_number_integer() && !edit["until"].is_number_unsigned())
            return fail("chat lifetime is not valid", "EINVAL");
        out.edit.capabilities.push_back({
            .capability = "chat.turn",
            .lifetime = Lifetime{.until = edit.value("until", std::int64_t{0}), .idle_sec = edit.value("idle_sec", 0)},
        });
        return out;
    }

    if (kind == "search") {
        out.edit.capabilities.push_back({.capability = "search", .level = edit.value("search", std::string{})});
        return out;
    }

    if (kind == "wake") {
        out.edit.capabilities.push_back({.capability = "host.wake", .level = edit.value("wake", std::string{})});
        return out;
    }

    return fail("unknown pair edit", "EINVAL");
}

void register_owner_methods(MethodTable& table)
{
    table.register_method(bind_method(
        k_method_peer_access_save,
        {},
        [](const Bytes& body) -> Result<PeerAccessSaveInput> {
            auto j = parse_json_body(body);
            if (!j)
                return j.error();
            return decode_pair_edit_grant_set(*j);
        },
        [](const PeerAccessSaveOutput& out) -> Result<Bytes> {
            return encode_json_body({{"ok", true}, {"id", out.id}, {"revision", out.revision}});
        }));

    table.register_method(bind_method(
        k_method_peer_rename,
        {},
        [](const Bytes& body) -> Result<PeerRenameInput> {
            auto j = parse_json_body(body);
            if (!j)
                return j.error();
            PeerRenameInput in;
            in.peer_id = j->value("id", std::string{});
            in.name = j->value("name", std::string{});
            if (j->contains("expected") && (*j)["expected"].is_number_integer())
                in.expected_revision = (*j)["expected"].get<int>();
            return in;
        },
        [](const PeerMutationOutput& out) -> Result<Bytes> {
            return encode_json_body({{"ok", true}, {"id", out.id}, {"name", out.name}, {"revision", out.revision}});
        }));

    auto bind_id_method = [&](const Method<PeerIdInput, PeerMutationOutput>& m) {
        table.register_method(bind_method(
            m,
            {},
            [](const Bytes& body) -> Result<PeerIdInput> {
                auto j = parse_json_body(body);
                if (!j)
                    return j.error();
                PeerIdInput in;
                in.peer_id = j->value("id", std::string{});
                if (j->contains("expected") && (*j)["expected"].is_number_integer())
                    in.expected_revision = (*j)["expected"].get<int>();
                return in;
            },
            [](const PeerMutationOutput& out) -> Result<Bytes> {
                return encode_json_body({{"ok", true}, {"id", out.id}, {"revision", out.revision}});
            }));
    };
    bind_id_method(k_method_peer_revoke);
    bind_id_method(k_method_peer_forget);
    bind_id_method(k_method_peer_repair);

    table.register_method(bind_method(
        k_method_peer_list,
        {},
        [](const Bytes&) -> Result<EmptyInput> { return EmptyInput{}; },
        [](const std::vector<PeerRecord>& peers) -> Result<Bytes> {
            nlohmann::json rows = nlohmann::json::array();
            for (const auto& p : peers) {
                rows.push_back({
                    {"id", p.id},
                    {"name", p.name},
                    {"revoked", p.trust == PeerTrust::Revoked},
                    {"revision", p.allow_peer.revision},
                });
            }
            return encode_json_body({{"ok", true}, {"peers", std::move(rows)}});
        }));

    table.register_method(bind_method(
        k_method_consent_answer,
        {},
        [](const Bytes& body) -> Result<ConsentAnswerInput> {
            auto j = parse_json_body(body);
            if (!j)
                return j.error();
            ConsentAnswerInput in;
            in.question_id = j->value("id", std::uint64_t{0});
            const auto parsed = parse_consent_scope(j->value("scope", std::string{"deny"}));
            if (!parsed)
                return fail("invalid consent scope", "EINVAL");
            in.scope = *parsed;
            return in;
        },
        [](bool ok) -> Result<Bytes> { return encode_json_body({{"ok", ok}}); }));
}

} // namespace pm::node
