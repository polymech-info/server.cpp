#pragma once

#include "pm/node/grants.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

enum class PeerTrust {
    Verifying,
    Paired,
    Revoked,
};

[[nodiscard]] const char* peer_trust_name(PeerTrust trust) noexcept;
[[nodiscard]] bool parse_peer_trust(std::string_view text, PeerTrust& out) noexcept;

/// Persistent local pairing record stored in `lan/devices.json` (v4).
struct PeerRecord {
    std::string id;
    std::string name;
    std::string peer_fp;
    std::string tls_fp;
    std::vector<std::string> urls;
    std::string dial_token;
    std::string token_sha256;
    PeerTrust trust = PeerTrust::Verifying;
    GrantPolicy allow_peer;
    std::string created;
    std::string last_seen;
    bool guest = false;
    std::int64_t token_until = 0;
};

/// Whole `lan/devices.json` document.
struct PeerDocument {
    int version = 4;
    std::string identity;
    std::vector<PeerRecord> peers;
};

/// Pure v4 codecs. No filesystem I/O.
[[nodiscard]] nlohmann::json encode_grant_policy_v4(const GrantPolicy& policy);
bool decode_grant_policy_v4(const nlohmann::json& node, int revision, GrantPolicy& out, std::string& err);

[[nodiscard]] nlohmann::json encode_peer_document_v4(const PeerDocument& doc);
bool decode_peer_document_v4(const nlohmann::json& node, PeerDocument& out, std::string& err);

} // namespace pm::node
