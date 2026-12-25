#include "pm/node/methods.hpp"

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <variant>

namespace pm::node {

namespace {

std::int64_t resolve_now_unix(const Node& node, const InvokeOptions& opts)
{
    if (opts.now_unix > 0)
        return opts.now_unix;
    if (node.ports().now_unix)
        return node.ports().now_unix();
    return 0;
}

Result<void> apply_permanent_consent(Node& node, const PeerId& peer_id, const GrantEdit& edit)
{
    std::vector<CapabilityChange> changes;
    auto tx = node.peers().transact([&](PeerDocument& doc) -> Result<bool> {
        auto it = std::find_if(doc.peers.begin(), doc.peers.end(), [&](const PeerRecord& p) {
            return p.id == peer_id;
        });
        if (it == doc.peers.end())
            return fail("peer not found", "ENOENT");
        auto planned = plan_grant_edit(it->allow_peer, edit);
        if (!planned)
            return planned.error();
        it->allow_peer = planned->next;
        changes = planned->changes;
        return true;
    });
    if (!tx)
        return tx.error();

    if (!changes.empty())
        node.leases().apply(GrantChanged{peer_id, changes});
    return {};
}

} // namespace

namespace detail {

Result<PeerGateSuccess> gate_peer_call(Node& node,
                                       const Admitted& admitted,
                                       const GrantRequest& request,
                                       const InvokeOptions& opts)
{
    if (request.capability.empty())
        return PeerGateSuccess{request, 0};

    const std::int64_t now_unix = resolve_now_unix(node, opts);
    const GrantDecision decision = permit(admitted,
                                          request,
                                          now_unix,
                                          opts.http_method,
                                          opts.http_path,
                                          opts.guest_policy);

    switch (decision.verdict) {
    case Verdict::Allow:
        return PeerGateSuccess{request, 0};
    case Verdict::Unsupported:
        return fail(decision.reason.empty() ? "capability unsupported" : decision.reason, "EGRANT");
    case Verdict::Deny:
        return fail(decision.reason.empty() ? "access denied" : decision.reason, "EGRANT");
    case Verdict::Ask: {
        if (opts.has_allowance && opts.has_allowance(admitted.peer.id, request))
            return PeerGateSuccess{request, 0};

        PeerConsentRequest ask;
        ask.peer = admitted.peer.id;
        ask.peer_name = admitted.peer.name;
        ask.capability = request.capability;
        ask.operation = request.operation;
        ask.resource = request.resource;
        ask.arrival = admitted.arrival;
        ask.capability_revision = admitted.peer.allow_peer.capability_revision(request.capability);
        ask.document_revision = admitted.peer.allow_peer.revision;
        ask.offered = offered_scopes(admitted.peer.allow_peer, request);

        pm::security::QuestionTerms terms;
        terms.key = admitted.peer.id + "|" + std::string(request.capability) + "|"
                  + std::string(request.operation) + "|" + std::string(request.resource);
        terms.may_answer = {pm::security::Party::owner()};
        if (opts.ask_timeout.count() > 0)
            terms.deadline = pm::security::QuestionClock::now() + opts.ask_timeout;

        struct WaitState {
            std::mutex mu;
            std::condition_variable cv;
            bool done = false;
            std::optional<ConsentScope> answer;
        };
        auto wait = std::make_shared<WaitState>();

        const pm::security::QuestionId qid = node.consent().ask(
            ask,
            terms,
            [wait](std::optional<ConsentScope> ans) {
                {
                    std::lock_guard lock(wait->mu);
                    wait->answer = ans;
                    wait->done = true;
                }
                wait->cv.notify_all();
            });

        if (qid == 0)
            return fail("access denied", "EGRANT");

        bool completed = false;
        std::optional<ConsentScope> answer;
        {
            std::unique_lock lock(wait->mu);
            if (!wait->done && opts.ask_timeout.count() > 0) {
                wait->cv.wait_for(lock, opts.ask_timeout, [&] { return wait->done; });
            }
            completed = wait->done;
            answer = wait->answer;
        }

        if (!completed)
            return fail("waiting for owner approval", "EASK", std::to_string(qid));
        if (!answer.has_value())
            return fail("access denied", "EGRANT");

        const ConsentOutcome plan = plan_consent(admitted.peer.allow_peer, ask, *answer, now_unix);

        if (std::holds_alternative<ConsentDenied>(plan))
            return fail("access denied", "EGRANT");

        if (std::holds_alternative<ConsentAllowedOnce>(plan))
            return PeerGateSuccess{request, 0};

        if (const auto* allow = std::get_if<PlannedAllowance>(&plan)) {
            LeaseTerms lterms;
            lterms.peer = allow->peer;
            lterms.capability = allow->capability;
            lterms.parent = allow->parent;
            lterms.until_unix = allow->until_unix;
            auto lease = node.leases().open(std::move(lterms));
            if (!lease)
                return lease.error();
            if (opts.remember_allowance)
                opts.remember_allowance(admitted.peer.id, request, std::move(*lease));
            return PeerGateSuccess{request, 0};
        }

        if (const auto* edit = std::get_if<GrantEdit>(&plan)) {
            auto applied = apply_permanent_consent(node, admitted.peer.id, *edit);
            if (!applied)
                return applied.error();
            return PeerGateSuccess{request, 0};
        }

        return fail("access denied", "EGRANT");
    }
    }

    return fail("access denied", "EGRANT");
}

Result<Lease> open_stream_lease(Node& node,
                                const Admitted& admitted,
                                const PeerGateSuccess& gate,
                                const InvokeOptions& opts)
{
    LeaseTerms terms;
    terms.peer = admitted.peer.id;
    terms.capability = gate.request.capability;
    terms.until_unix = effective_lease_until(admitted.peer, gate.rule_until);
    return node.leases().open(std::move(terms), opts.on_lease_end);
}

} // namespace detail

bool MethodTable::register_method(MethodEntry entry)
{
    if (entry.name.empty() || !entry.handler)
        return false;
    if (find(entry.name) != nullptr)
        return false;
    entries_.push_back(std::move(entry));
    return true;
}

const MethodEntry* MethodTable::find(std::string_view name) const noexcept
{
    const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const MethodEntry& e) {
        return e.name == name;
    });
    return it == entries_.end() ? nullptr : &*it;
}

std::vector<std::string_view> MethodTable::names() const
{
    std::vector<std::string_view> out;
    out.reserve(entries_.size());
    for (const auto& e : entries_)
        out.push_back(e.name);
    return out;
}

Outcome dispatch(Node& node,
                 const MethodTable& table,
                 const Caller& caller,
                 const Request& request,
                 const InvokeOptions& opts)
{
    const MethodEntry* entry = table.find(request.method);
    if (!entry)
        return fail("unknown method: " + request.method, "ENOENT");
    if (entry->audience == Audience::Owner && !std::holds_alternative<Owner>(caller))
        return fail("owner method requires an owner caller", "EGRANT");
    return entry->handler(node, caller, request.body, opts);
}

} // namespace pm::node
