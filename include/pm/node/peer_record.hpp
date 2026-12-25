#pragma once

#include "pm/node/grants.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pm::node {

using PeerId = std::string;
using TokenHash = std::string;

enum class PeerTrust {
    Verifying,
    Paired,
    Revoked,
};

[[nodiscard]] inline const char* peer_trust_name(PeerTrust trust) noexcept
{
    switch (trust) {
    case PeerTrust::Verifying:
        return "verifying";
    case PeerTrust::Paired:
        return "paired";
    case PeerTrust::Revoked:
        return "revoked";
    }
    return "verifying";
}

[[nodiscard]] inline bool parse_peer_trust(std::string_view text, PeerTrust& out) noexcept
{
    if (text == "verifying") {
        out = PeerTrust::Verifying;
        return true;
    }
    if (text == "paired") {
        out = PeerTrust::Paired;
        return true;
    }
    if (text == "revoked") {
        out = PeerTrust::Revoked;
        return true;
    }
    return false;
}

/// Outbound connection information for reaching a paired peer.
struct DialRecord {
    PeerId id;
    std::string name;
    std::string tls_fp;
    std::vector<std::string> urls;
    std::string dial_token;
    std::string last_seen;
};

/// Persistent local pairing record stored in `lan/devices.json` (v4).
struct PeerRecord {
    PeerId id;
    std::string name;
    std::string peer_fp;
    std::string tls_fp;
    std::vector<std::string> urls;
    std::string dial_token;
    TokenHash token_sha256;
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

} // namespace pm::node
