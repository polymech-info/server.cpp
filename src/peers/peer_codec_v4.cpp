#include "pm/node/peer_codec_v4.hpp"

#include <algorithm>

namespace pm::node {
namespace {

std::string text_or(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

nlohmann::json parse_overflow_object(const std::string& raw)
{
    if (raw.empty())
        return nlohmann::json::object();
    const nlohmann::json parsed = nlohmann::json::parse(raw, nullptr, false);
    if (parsed.is_object())
        return parsed;
    return nlohmann::json::object();
}

std::string dump_overflow_object(const nlohmann::json& obj)
{
    if (!obj.is_object() || obj.empty())
        return {};
    return obj.dump();
}

nlohmann::json encode_rule_v4(const CapabilityRule& rule)
{
    nlohmann::json out = parse_overflow_object(rule.unknown_fields_json);
    out["level"] = rule.level;
    if (rule.resources.has_value()) {
        nlohmann::json res = nlohmann::json::array();
        for (const auto& item : *rule.resources)
            res.push_back(item.format());
        out["resources"] = std::move(res);
    }
    nlohmann::json cond = parse_overflow_object(rule.conditions.unknown_conditions_json);
    if (rule.conditions.networks.has_value())
        cond["networks"] = *rule.conditions.networks;
    if (rule.conditions.until > 0)
        cond["until"] = rule.conditions.until;
    if (rule.conditions.idle_sec > 0)
        cond["idle_sec"] = rule.conditions.idle_sec;
    if (!rule.conditions.consent.empty())
        cond["consent"] = rule.conditions.consent;
    if (!cond.empty())
        out["conditions"] = std::move(cond);
    return out;
}

bool decode_rule_v4(const nlohmann::json& row, CapabilityRule& out, std::string& err)
{
    if (!row.is_object() || !row.contains("level") || !row["level"].is_string()) {
        err = "invalid capability rule";
        return false;
    }
    out = {};
    out.level = row["level"].get<std::string>();
    if (row.contains("resources")) {
        if (!row["resources"].is_array()) {
            err = "invalid rule resources";
            return false;
        }
        std::vector<ResourceRef> refs;
        for (const auto& item : row["resources"]) {
            if (!item.is_string() || item.get<std::string>().empty()) {
                err = "invalid rule resource entry";
                return false;
            }
            refs.push_back(ResourceRef::parse(item.get<std::string>()));
        }
        out.resources = std::move(refs);
    }
    if (row.contains("conditions")) {
        if (!row["conditions"].is_object()) {
            err = "invalid rule conditions";
            return false;
        }
        const auto& cond = row["conditions"];
        if (cond.contains("networks")) {
            if (!cond["networks"].is_array()) {
                err = "invalid rule networks";
                return false;
            }
            std::vector<std::string> nets;
            for (const auto& item : cond["networks"]) {
                if (!item.is_string()) {
                    err = "invalid rule network entry";
                    return false;
                }
                nets.push_back(item.get<std::string>());
            }
            out.conditions.networks = std::move(nets);
        }
        if (cond.contains("until") && (cond["until"].is_number_integer() || cond["until"].is_number_unsigned()))
            out.conditions.until = cond["until"].get<std::int64_t>();
        if (cond.contains("idle_sec") && cond["idle_sec"].is_number_integer())
            out.conditions.idle_sec = cond["idle_sec"].get<int>();
        if (cond.contains("consent") && cond["consent"].is_string())
            out.conditions.consent = cond["consent"].get<std::string>();
        nlohmann::json extra_cond = nlohmann::json::object();
        for (auto it = cond.begin(); it != cond.end(); ++it) {
            if (it.key() != "networks" && it.key() != "until" && it.key() != "idle_sec"
                && it.key() != "consent")
                extra_cond[it.key()] = it.value();
        }
        out.conditions.unknown_conditions_json = dump_overflow_object(extra_cond);
    }
    nlohmann::json extra_fields = nlohmann::json::object();
    for (auto it = row.begin(); it != row.end(); ++it) {
        if (it.key() != "level" && it.key() != "resources" && it.key() != "conditions")
            extra_fields[it.key()] = it.value();
    }
    out.unknown_fields_json = dump_overflow_object(extra_fields);
    return true;
}

} // namespace

nlohmann::json encode_grant_policy_v4(const GrantPolicy& policy)
{
    nlohmann::json doc = nlohmann::json::object();
    for (const auto& [cap_id, cap] : policy.capabilities) {
        if (!cap.unknown_fields_json.empty()) {
            const nlohmann::json parsed = nlohmann::json::parse(cap.unknown_fields_json, nullptr, false);
            if (!parsed.is_discarded() && !parsed.is_object()) {
                // Non-object unknown capability preserved verbatim.
                doc[cap_id] = parsed;
                continue;
            }
        }
        nlohmann::json cap_doc = parse_overflow_object(cap.unknown_fields_json);
        cap_doc["revision"] = (std::max)(1, cap.revision);
        nlohmann::json rules = nlohmann::json::array();
        for (const auto& rule : cap.rules)
            rules.push_back(encode_rule_v4(rule));
        // v4 PairStore requires every active capability's `rules` array to be non-empty.
        if (rules.empty()) {
            const CapabilitySpec* spec = find_capability(cap_id);
            if (spec && spec->status == CapabilityStatus::Active)
                rules.push_back({{"level", "off"}});
        }
        cap_doc["rules"] = std::move(rules);
        doc[cap_id] = std::move(cap_doc);
    }
    return doc;
}

bool decode_grant_policy_v4(const nlohmann::json& node, int revision, GrantPolicy& out, std::string& err)
{
    out = {};
    out.revision = (std::max)(1, revision);
    if (!node.is_object()) {
        err = "allow_peer must be an object";
        return false;
    }
    for (auto it = node.begin(); it != node.end(); ++it) {
        const std::string& cap_id = it.key();
        const auto& val = it.value();
        CapabilityPolicy cap;
        if (!val.is_object()) {
            const CapabilitySpec* spec = find_capability(cap_id);
            if (spec && spec->status == CapabilityStatus::Active) {
                err = "invalid capability object: " + cap_id;
                return false;
            }
            cap.unknown_fields_json = val.dump();
            out.capabilities[cap_id] = std::move(cap);
            continue;
        }
        const CapabilitySpec* spec = find_capability(cap_id);
        const bool active = spec && spec->status == CapabilityStatus::Active;
        if (val.contains("revision") && val["revision"].is_number_integer())
            cap.revision = (std::max)(1, val["revision"].get<int>());
        else if (active) {
            err = "missing capability revision: " + cap_id;
            return false;
        }
        if (val.contains("rules")) {
            if (!val["rules"].is_array()) {
                err = "invalid capability rules: " + cap_id;
                return false;
            }
            for (const auto& row : val["rules"]) {
                CapabilityRule rule;
                if (!decode_rule_v4(row, rule, err))
                    return false;
                if (active && !capability_level_valid(*spec, rule.level)) {
                    err = "invalid level for " + cap_id + ": " + rule.level;
                    return false;
                }
                cap.rules.push_back(std::move(rule));
            }
        } else if (active) {
            err = "missing capability rules: " + cap_id;
            return false;
        }
        nlohmann::json extra_cap = nlohmann::json::object();
        for (auto k = val.begin(); k != val.end(); ++k) {
            if (k.key() != "revision" && k.key() != "rules")
                extra_cap[k.key()] = k.value();
        }
        cap.unknown_fields_json = dump_overflow_object(extra_cap);
        out.capabilities[cap_id] = std::move(cap);
    }
    return true;
}

nlohmann::json encode_peer_document_v4(const PeerDocument& doc)
{
    nlohmann::json devices = nlohmann::json::array();
    for (const auto& peer : doc.peers) {
        devices.push_back({
            {"id", peer.id},
            {"name", peer.name},
            {"peer_fp", peer.peer_fp},
            {"tls_fp", peer.tls_fp},
            {"urls", peer.urls},
            {"dial_token", peer.dial_token},
            {"token_sha256", peer.token_sha256},
            {"trust", peer_trust_name(peer.trust)},
            {"allow_peer", encode_grant_policy_v4(peer.allow_peer)},
            {"allow_peer_revision", (std::max)(1, peer.allow_peer.revision)},
            {"created", peer.created},
            {"last_seen", peer.last_seen},
            {"guest", peer.guest},
            {"token_until", peer.token_until},
        });
    }
    return {
        {"version", 4},
        {"identity", doc.identity},
        {"devices", std::move(devices)},
    };
}

bool decode_peer_document_v4(const nlohmann::json& node, PeerDocument& out, std::string& err)
{
    out = {};
    if (!node.is_object() || !node.contains("version") || !node["version"].is_number_integer()
        || node["version"].get<int>() != 4) {
        err = "pair file must be version 4";
        return false;
    }
    out.version = 4;
    out.identity = text_or(node, "identity");
    if (!node.contains("devices") || !node["devices"].is_array()) {
        err = "pair file is missing devices array";
        return false;
    }
    for (const auto& row : node["devices"]) {
        if (!row.is_object()) {
            err = "invalid device row";
            return false;
        }
        PeerRecord peer;
        peer.id = text_or(row, "id");
        if (peer.id.empty()) {
            err = "device row is missing id";
            return false;
        }
        peer.name = text_or(row, "name");
        peer.peer_fp = text_or(row, "peer_fp");
        peer.tls_fp = text_or(row, "tls_fp");
        if (row.contains("urls") && row["urls"].is_array()) {
            for (const auto& u : row["urls"]) {
                if (u.is_string() && !u.get<std::string>().empty())
                    peer.urls.push_back(u.get<std::string>());
            }
        }
        peer.dial_token = text_or(row, "dial_token");
        peer.token_sha256 = text_or(row, "token_sha256");
        if (!parse_peer_trust(text_or(row, "trust"), peer.trust)) {
            err = "invalid peer trust";
            return false;
        }
        const int rev = (row.contains("allow_peer_revision") && row["allow_peer_revision"].is_number_integer())
            ? row["allow_peer_revision"].get<int>()
            : 1;
        if (row.contains("allow_peer")) {
            if (!decode_grant_policy_v4(row["allow_peer"], rev, peer.allow_peer, err))
                return false;
        } else {
            peer.allow_peer.revision = (std::max)(1, rev);
        }
        peer.created = text_or(row, "created");
        peer.last_seen = text_or(row, "last_seen");
        peer.guest = row.contains("guest") && row["guest"].is_boolean() && row["guest"].get<bool>();
        if (row.contains("token_until") && row["token_until"].is_number_integer())
            peer.token_until = row["token_until"].get<std::int64_t>();
        for (const auto& existing : out.peers) {
            if (existing.id == peer.id
                || (!peer.token_sha256.empty() && existing.token_sha256 == peer.token_sha256)) {
                err = "duplicate peer id or token hash";
                return false;
            }
        }
        out.peers.push_back(std::move(peer));
    }
    return true;
}

} // namespace pm::node
