#pragma once

// Phone chat routes on the paired-peer listener. Same OpenAI contract as
// desktop `llm agent --serve`. The turn is this profile's agent and the
// signed-in Tanit cloud account. Guest provider headers are dropped.
//
// Inflight turns stay small so the listener's 16 HTTP workers still answer
// health, consent, and folder calls while a completion is streaming.

#include "lan/pair_store.hpp"
#include "pm/server/features.hpp"

#include <cstdint>
#include <functional>
#include <string>

namespace httplib {
class Server;
struct Request;
struct Response;
}

namespace pm::node {

struct PhoneAgentStats {
    int concurrency = 1;
    int inflight = 0;
    int waiting = 0;
    int max_waiting = 0;
};

/// Bind the profile the next listener start will serve. Empty clears it.
void phone_agent_bind(const std::string& profile_dir);

/// True when chat share is not paused and at least one paired peer has chat.turn.
[[nodiscard]] bool phone_agent_llm_on();
/// True when llm is on and at least one paired peer has tools.call.
[[nodiscard]] bool phone_agent_tools_on();

/// Pause keeps the pair and the grants. Resume turns serving back on.
bool phone_agent_set_paused(const std::string& profile_dir, bool paused, std::string& err);
[[nodiscard]] bool phone_agent_paused(const std::string& profile_dir);
/// `{paused, live, peers}` for the Home card and the notification.
[[nodiscard]] std::string phone_agent_share_json(const std::string& profile_dir);

[[nodiscard]] PhoneAgentStats phone_agent_stats();

using PhoneAdmitFn = std::function<bool(const httplib::Request&, httplib::Response&, pm::lan::Peer&)>;

/// Models, credit, sessions, events, completions, consent, ask, and path-tools.
void register_phone_agent_routes(httplib::Server& server, PhoneAdmitFn admit,
                                 std::function<void(bool warn, const std::string& line)> log);

} // namespace pm::node
