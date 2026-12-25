#pragma once

#include "pm/node/peer_record.hpp"

#include <nlohmann/json.hpp>

#include <string>

namespace pm::node {

/// Pure v4 JSON codecs. No filesystem I/O. Lives in `pm-server-lib`, not `pm-node-core`.
[[nodiscard]] nlohmann::json encode_grant_policy_v4(const GrantPolicy& policy);
bool decode_grant_policy_v4(const nlohmann::json& node, int revision, GrantPolicy& out, std::string& err);

[[nodiscard]] nlohmann::json encode_peer_document_v4(const PeerDocument& doc);
bool decode_peer_document_v4(const nlohmann::json& node, PeerDocument& out, std::string& err);

} // namespace pm::node
