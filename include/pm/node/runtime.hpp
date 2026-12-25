#pragma once

// One runtime object per profile (v4.md §4.8). Knows no file path.

#include "pm/node/folders.hpp"
#include "pm/node/leases.hpp"
#include "pm/node/pairing.hpp"
#include "pm/node/peer_consent.hpp"
#include "pm/node/repositories.hpp"
#include "pm/node/result.hpp"
#include "security/questions.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace pm::node {

struct HostPorts {
    std::function<std::int64_t()> now_unix;
    PairingCrypto crypto;
    std::function<PathVerdict(std::string_view path)> inspect_path;
};

class Node {
public:
    [[nodiscard]] static Result<Node> open(NodeStorage storage, HostPorts ports);

    Node(Node&&) noexcept = default;
    Node& operator=(Node&&) noexcept = default;
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;

    [[nodiscard]] PeerRepository& peers();
    [[nodiscard]] FolderRepository& folders();
    [[nodiscard]] PairingWindow& pairing();
    [[nodiscard]] Leases& leases();
    [[nodiscard]] pm::security::Questions<PeerConsentRequest, ConsentScope>& consent();
    [[nodiscard]] const HostPorts& ports() const noexcept { return ports_; }

private:
    Node() = default;

    NodeStorage storage_;
    HostPorts ports_;
    PairingWindow pairing_;
    std::unique_ptr<Leases> leases_;
    std::unique_ptr<pm::security::Questions<PeerConsentRequest, ConsentScope>> consent_;
};

/// The Node the live listener currently serves. Null when none is open.
void bind_active_node(Node* node);
[[nodiscard]] Node* active_node();

} // namespace pm::node
