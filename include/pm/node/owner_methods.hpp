#pragma once

// Canonical owner methods and the eight `apply_pair_edit` decoders (v4.md §4.9–4.10, M6).

#include "pm/node/grants.hpp"
#include "pm/node/methods.hpp"
#include "pm/node/peer_consent.hpp"
#include "pm/node/peer_record.hpp"
#include "pm/node/result.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pm::node {

struct PeerAccessSaveInput {
    PeerId peer_id;
    GrantEdit edit;
};

struct PeerAccessSaveOutput {
    PeerId id;
    int revision = 0;
    std::vector<CapabilityChange> changes;
};

struct PeerIdInput {
    PeerId peer_id;
    std::optional<int> expected_revision;
};

struct PeerRenameInput {
    PeerId peer_id;
    std::string name;
    std::optional<int> expected_revision;
};

struct PeerMutationOutput {
    PeerId id;
    std::string name;
    int revision = 0;
};

struct ConsentAnswerInput {
    std::uint64_t question_id = 0;
    ConsentScope scope = ConsentScope::Deny;
};

struct EmptyInput {};

/// Pure method descriptors (Audience::Owner, Shape::Unary).
extern const Method<PeerAccessSaveInput, PeerAccessSaveOutput> k_method_peer_access_save;
extern const Method<PeerRenameInput, PeerMutationOutput> k_method_peer_rename;
extern const Method<PeerIdInput, PeerMutationOutput> k_method_peer_revoke;
extern const Method<PeerIdInput, PeerMutationOutput> k_method_peer_forget;
extern const Method<PeerIdInput, PeerMutationOutput> k_method_peer_repair;
extern const Method<EmptyInput, std::vector<PeerRecord>> k_method_peer_list;
extern const Method<ConsentAnswerInput, bool> k_method_consent_answer;

/// Decodes the owner IPC `grant.set` JSON kinds (`grant`, `caps`, `levels`, `save`,
/// `lifetime`, `search`, `wake`) into one typed `PeerAccessSaveInput`.
[[nodiscard]] Result<PeerAccessSaveInput> decode_pair_edit_grant_set(const nlohmann::json& edit);

/// Registers all owner methods into @p table with JSON byte codecs.
void register_owner_methods(MethodTable& table);

} // namespace pm::node
