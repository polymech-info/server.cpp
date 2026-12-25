#include "pm/node/runtime.hpp"

#include <mutex>

namespace pm::node {
namespace {

std::mutex& active_mu()
{
    static std::mutex mu;
    return mu;
}

Node*& active_slot()
{
    static Node* node = nullptr;
    return node;
}

} // namespace

Result<Node> Node::open(NodeStorage storage, HostPorts ports)
{
    if (!storage.peers)
        return fail("node storage has no peer repository");
    if (!storage.folders)
        return fail("node storage has no folder repository");
    Node node;
    node.storage_ = std::move(storage);
    node.ports_ = std::move(ports);
    node.leases_ = std::make_unique<Leases>();
    node.consent_ = std::make_unique<pm::security::Questions<PeerConsentRequest, ConsentScope>>();
    return node;
}

PeerRepository& Node::peers()
{
    return *storage_.peers;
}

FolderRepository& Node::folders()
{
    return *storage_.folders;
}

PairingWindow& Node::pairing()
{
    return pairing_;
}

Leases& Node::leases()
{
    return *leases_;
}

pm::security::Questions<PeerConsentRequest, ConsentScope>& Node::consent()
{
    return *consent_;
}

void bind_active_node(Node* node)
{
    std::lock_guard<std::mutex> lock(active_mu());
    active_slot() = node;
}

Node* active_node()
{
    std::lock_guard<std::mutex> lock(active_mu());
    return active_slot();
}

} // namespace pm::node
