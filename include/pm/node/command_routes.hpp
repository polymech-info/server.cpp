#pragma once

// Desktop node-level command catalog & runner routes (`GET /v1/commands`,
// `POST /v1/commands/run`). Independent of FEATURE_LLM.

#include <httplib.h>

#include <functional>

namespace media_cli {
namespace node_detail {

using CommandAuthFn = std::function<bool(const httplib::Request&, httplib::Response&)>;

void register_command_routes(httplib::Server& svr, const CommandAuthFn& require_v1_auth);

} // namespace node_detail
} // namespace media_cli
