#include "pm/node/peer_access_store.hpp"

#include "pm/node/sessions.hpp"

#include "fs/atomic_write.hpp"

#include <fstream>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <windows.h>
#endif

namespace pm::node {
namespace {

void default_notify_sessions(std::string_view peer_id, const std::vector<std::string>& affected_capabilities)
{
    for (const auto& cap : affected_capabilities)
        sessions_cancel(peer_id, cap);
}

} // namespace

PeerAccessStore::PeerAccessStore(ProfilePaths paths)
    : paths_(std::move(paths))
{
}

bool PeerAccessStore::load_document_locked(PeerDocument& out, std::string& err) const
{
    out = {};
    err.clear();
    std::error_code ec;
    if (!std::filesystem::exists(paths_.devices_file, ec))
        return true;
    std::ifstream in(paths_.devices_file, std::ios::binary);
    if (!in) {
        err = "could not read pair file";
        return false;
    }
    const nlohmann::json parsed = nlohmann::json::parse(in, nullptr, false);
    if (parsed.is_discarded()) {
        err = "pair file is not valid JSON";
        return false;
    }
    return decode_peer_document_v4(parsed, out, err);
}

bool PeerAccessStore::write_document_locked(const PeerDocument& doc, std::string& err, bool backup) const
{
    err.clear();
    const std::string body = encode_peer_document_v4(doc).dump(2);
    std::error_code ec;
    if (backup && std::filesystem::exists(paths_.devices_file, ec)) {
        std::filesystem::path bak = paths_.devices_file;
        bak += ".bak";
#if defined(_WIN32)
        if (!CopyFileW(paths_.devices_file.c_str(), bak.c_str(), FALSE)) {
            err = "could not back up the pair file";
            return false;
        }
#else
        std::filesystem::copy_file(paths_.devices_file, bak,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            err = "could not back up the pair file";
            return false;
        }
#endif
    }
    if (!media::fs::atomic_write(paths_.devices_file, body, err)) {
        if (err.empty())
            err = "could not write the pair file";
        return false;
    }
    return true;
}

bool PeerAccessStore::load_document(PeerDocument& out, std::string& err) const
{
    std::lock_guard<std::mutex> lock(mu_);
    return load_document_locked(out, err);
}

bool PeerAccessStore::find_peer(std::string_view peer_id, PeerRecord& out, std::string& err) const
{
    out = {};
    PeerDocument doc;
    if (!load_document(doc, err))
        return false;
    for (const auto& peer : doc.peers) {
        if (peer.id == peer_id) {
            out = peer;
            return true;
        }
    }
    err = "peer not found";
    return false;
}

bool PeerAccessStore::save_document(const PeerDocument& doc, std::string& err, bool backup)
{
    std::lock_guard<std::mutex> lock(mu_);
    return write_document_locked(doc, err, backup);
}

SavePeerAccessResult PeerAccessStore::save_peer_access(const SavePeerAccessRequest& request,
                                                       const SessionNotifier& notifier)
{
    SavePeerAccessResult result;
    if (request.peer_id.empty()) {
        result.error = "peer id is required";
        return result;
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        PeerDocument doc;
        if (!load_document_locked(doc, result.error))
            return result;

        PeerRecord* target = nullptr;
        for (auto& peer : doc.peers) {
            if (peer.id == request.peer_id) {
                target = &peer;
                break;
            }
        }
        if (!target) {
            result.error = "peer not found";
            return result;
        }

        auto plan = plan_grant_change(target->allow_peer, request.patch);
        if (!plan.ok) {
            result.error = std::move(plan.error);
            return result;
        }

        if (plan.changed) {
            target->allow_peer = std::move(plan.next);
            if (!write_document_locked(doc, result.error, true))
                return result;
        }

        result.peer = *target;
        result.affected_capabilities = std::move(plan.affected_capabilities);
        result.changed = plan.changed;
        result.ok = true;
    }

    if (result.changed && !result.affected_capabilities.empty()) {
        if (notifier)
            notifier(result.peer.id, result.affected_capabilities);
        else
            default_notify_sessions(result.peer.id, result.affected_capabilities);
    }
    return result;
}

} // namespace pm::node
