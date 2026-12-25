#pragma once

// One method table and one gate (v4.md §4.10, R14).
// Pure domain core: zero JSON, HTTP, filesystem, or platform headers.

#include "pm/node/admission.hpp"
#include "pm/node/grants.hpp"
#include "pm/node/leases.hpp"
#include "pm/node/peer_consent.hpp"
#include "pm/node/result.hpp"
#include "pm/node/runtime.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace pm::node {

enum class Audience {
    Peer,
    Owner,
};

enum class Shape {
    Unary,
    Stream,
};

/// Local device owner invoking a method through a host boundary ("settings", "jni", "cli", "ipc").
struct Owner {
    std::string_view surface;
};

using Caller = std::variant<Admitted, Owner>;

struct Call {
    Caller caller;
    /// Non-null for `Shape::Stream` calls made by an `Admitted` peer; released when `invoke` returns.
    const Lease* lease = nullptr;
};

template <class In, class Out>
struct Method {
    std::string_view name;
    Audience audience = Audience::Peer;
    Shape shape = Shape::Unary;
    /// Pure function returning the `GrantRequest` needed for a peer call. Ignored for Owner methods.
    GrantRequest (*needs)(const In&) = nullptr;
    Result<Out> (*run)(Node&, const Call&, const In&) = nullptr;
};

struct InvokeOptions {
    std::int64_t now_unix = 0;
    std::string_view http_method;
    std::string_view http_path;
    const chat::GuestPolicy* guest_policy = nullptr;
    /// Optional callback invoked when a `Shape::Stream` lease ends (e.g. capability narrowed or peer revoked).
    std::function<void(EndReason)> on_lease_end;
    /// Deadline to wait when `permit` returns `Verdict::Ask`. Zero fails immediately if no surface answers synchronously.
    std::chrono::milliseconds ask_timeout{0};
    /// Optional allowance callbacks for "while connected" peer consent.
    std::function<bool(const PeerId&, const GrantRequest&)> has_allowance;
    std::function<void(const PeerId&, const GrantRequest&, Lease)> remember_allowance;
};

namespace detail {

struct PeerGateSuccess {
    GrantRequest request;
    std::int64_t rule_until = 0;
};

/// Non-template gate shared by all `invoke` instantiations.
/// Checks `permit`, handles `Verdict::Ask` through `Node::consent()`, and returns the resolved grant.
[[nodiscard]] Result<PeerGateSuccess> gate_peer_call(Node& node,
                                                     const Admitted& admitted,
                                                     const GrantRequest& request,
                                                     const InvokeOptions& opts);

/// Opens the stream lease for a `Shape::Stream` peer call.
[[nodiscard]] Result<Lease> open_stream_lease(Node& node,
                                              const Admitted& admitted,
                                              const PeerGateSuccess& gate,
                                              const InvokeOptions& opts);

} // namespace detail

/// The single gate (R14). Checks audience, calls `permit` for peer callers,
/// handles `Ask` via `Node::consent()`, opens a `Lease` for `Shape::Stream`, and runs the handler.
template <class In, class Out>
[[nodiscard]] Result<Out> invoke(Node& node,
                                 const Method<In, Out>& method,
                                 const Caller& caller,
                                 const In& in,
                                 const InvokeOptions& opts = {})
{
    if (!method.run)
        return fail("method handler is not bound", "EINVAL");

    if (method.audience == Audience::Owner) {
        if (!std::holds_alternative<Owner>(caller))
            return fail("owner method requires an owner caller", "EGRANT");
        return method.run(node, Call{caller, nullptr}, in);
    }

    // Audience::Peer: an Owner caller (e.g. local serve key / admin) bypasses peer grants.
    if (std::holds_alternative<Owner>(caller))
        return method.run(node, Call{caller, nullptr}, in);

    const auto& admitted = std::get<Admitted>(caller);
    const GrantRequest req = method.needs ? method.needs(in) : GrantRequest{};
    auto gated = detail::gate_peer_call(node, admitted, req, opts);
    if (!gated)
        return gated.error();

    if (method.shape == Shape::Stream) {
        auto lease = detail::open_stream_lease(node, admitted, *gated, opts);
        if (!lease)
            return lease.error();
        return method.run(node, Call{caller, &*lease}, in);
    }

    return method.run(node, Call{caller, nullptr}, in);
}

using Bytes = std::vector<std::uint8_t>;

struct Request {
    std::string method;
    Bytes body;
};

using Outcome = Result<Bytes>;

struct MethodEntry {
    std::string name;
    Audience audience = Audience::Peer;
    Shape shape = Shape::Unary;
    /// Optional canonical capability id for introspection and table-driven tests.
    std::string capability;
    std::function<Outcome(Node&, const Caller&, const Bytes&, const InvokeOptions&)> handler;
};

class MethodTable {
public:
    bool register_method(MethodEntry entry);
    [[nodiscard]] const MethodEntry* find(std::string_view name) const noexcept;
    [[nodiscard]] std::vector<std::string_view> names() const;
    [[nodiscard]] const std::vector<MethodEntry>& entries() const noexcept { return entries_; }

private:
    std::vector<MethodEntry> entries_;
};

/// Looks up `request.method` in `table`, checks audience, and invokes the bound handler.
[[nodiscard]] Outcome dispatch(Node& node,
                               const MethodTable& table,
                               const Caller& caller,
                               const Request& request,
                               const InvokeOptions& opts = {});

/// Binds a typed `Method<In, Out>` with a wire decoder and encoder into a `MethodEntry`.
template <class In, class Out, class DecodeFn, class EncodeFn>
[[nodiscard]] MethodEntry bind_method(const Method<In, Out>& method,
                                      std::string capability,
                                      DecodeFn decode,
                                      EncodeFn encode)
{
    MethodEntry entry;
    entry.name = std::string(method.name);
    entry.audience = method.audience;
    entry.shape = method.shape;
    entry.capability = std::move(capability);
    entry.handler = [method,
                     dec = std::move(decode),
                     enc = std::move(encode)](Node& node,
                                              const Caller& caller,
                                              const Bytes& body,
                                              const InvokeOptions& opts) -> Outcome {
        auto in = dec(body);
        if (!in)
            return in.error();
        auto out = invoke(node, method, caller, *in, opts);
        if (!out)
            return out.error();
        return enc(*out);
    };
    return entry;
}

} // namespace pm::node
