#pragma once

#include <httplib.h>

#include <functional>

namespace media_cli {
namespace node_detail {

using WakeAuthFn = std::function<bool(const httplib::Request&, httplib::Response&)>;

/// @p listen_port is the loopback HTTP port. @p lan_port is the public TLS port
/// a remote probe can reach after this machine wakes. 0 means 8093.
void register_wake_routes(httplib::Server& svr, const WakeAuthFn& require_v1_auth, int listen_port,
                          int lan_port = 0);

} // namespace node_detail
} // namespace media_cli
