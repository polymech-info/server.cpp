#include "pm/node/sessions.hpp"

#include "lan/mesh_consent.hpp"

#include <mutex>
#include <unordered_map>

namespace pm::node {
namespace {

struct Row {
    std::string peer;
    std::string capability;
    int revision = 0;
    std::uint64_t epoch = 0;
    std::shared_ptr<std::atomic<bool>> cancel;
};

std::mutex& mu()
{
    static std::mutex gate;
    return gate;
}

std::unordered_map<std::uint64_t, Row>& rows()
{
    static std::unordered_map<std::uint64_t, Row> table;
    return table;
}

std::unordered_map<std::string, std::uint64_t>& epochs()
{
    static std::unordered_map<std::string, std::uint64_t> table;
    return table;
}

std::uint64_t& next_id()
{
    static std::uint64_t id = 1;
    return id;
}

bool same_capability(std::string_view row, std::string_view want)
{
    if (want.empty() || row == want)
        return true;
    auto pair = [&](std::string_view a, std::string_view b) {
        return (row == a && want == b) || (row == b && want == a);
    };
    return pair("files", "vfs") || pair("audio", "audio.capture") || pair("video", "video.capture")
           || pair("chat", "chat.turn") || pair("tools", "tools.call") || pair("search", "search");
}

} // namespace

std::uint64_t sessions_epoch(std::string_view peer_id)
{
    std::lock_guard<std::mutex> lock(mu());
    const auto found = epochs().find(std::string(peer_id));
    return found == epochs().end() ? 0 : found->second;
}

LiveSession::LiveSession(std::string peer_id, std::string capability, int revision)
    : LiveSession(peer_id, std::move(capability), revision, sessions_epoch(peer_id))
{
}

LiveSession::LiveSession(std::string peer_id, std::string capability, int revision, std::uint64_t epoch)
    : cancel_(std::make_shared<std::atomic<bool>>(false))
{
    admit(std::move(peer_id), std::move(capability), revision, epoch);
}

void LiveSession::admit(std::string peer_id, std::string capability, int revision, std::uint64_t epoch)
{
    std::lock_guard<std::mutex> lock(mu());
    peer_ = std::move(peer_id);
    epoch_ = epoch;
    id_ = next_id()++;
    const auto found = epochs().find(peer_);
    const std::uint64_t current = found == epochs().end() ? 0 : found->second;
    if (current != epoch)
        cancel_->store(true);
    rows().emplace(id_, Row{peer_, std::move(capability), revision, epoch, cancel_});
}

LiveSession::~LiveSession()
{
    std::lock_guard<std::mutex> lock(mu());
    rows().erase(id_);
}

bool LiveSession::cancelled() const noexcept
{
    if (!cancel_ || cancel_->load())
        return true;
    try {
        std::lock_guard<std::mutex> lock(mu());
        const auto found = epochs().find(peer_);
        const std::uint64_t current = found == epochs().end() ? 0 : found->second;
        return current != epoch_;
    } catch (...) {
        return true;
    }
}

void sessions_cancel(std::string_view peer_id, std::string_view capability)
{
    {
        std::lock_guard<std::mutex> lock(mu());
        if (capability.empty())
            ++epochs()[std::string(peer_id)];
        for (auto& [id, row] : rows()) {
            (void)id;
            if (row.peer != peer_id)
                continue;
            if (!same_capability(row.capability, capability))
                continue;
            row.cancel->store(true);
        }
    }
    pm::lan::clear_mesh_consent_tickets(peer_id, capability);
}

} // namespace pm::node
