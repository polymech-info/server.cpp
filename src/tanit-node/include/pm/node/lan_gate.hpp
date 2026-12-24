#pragma once

// Desktop LAN hop and bearer parsing. No agent include: a phone on the TLS
// proxy arrives from this machine and is not a local caller.

#include "lan/tanit_lan.hpp"
#include "pm/server/features.hpp"

#include <httplib.h>

#include <string>
#include <string_view>
#include <vector>

namespace media_cli {
namespace node_detail {

/// Set while the desktop LAN proxy is running.
extern lan::Service* g_lan;

bool is_loopback_addr(std::string_view addr);
bool lan_hop_present(const httplib::Request& req);
bool lan_hop_ok(const httplib::Request& req);
bool machine_local_request(const httplib::Request& req);
/// The interface this call arrived on. A loopback hop may name it in
/// `X-Tanit-Arrived`. Any other caller is the socket's own local address.
std::string arrived_on(const httplib::Request& req);
std::vector<std::string> request_secrets(const httplib::Request& req);

/// What a route is asking to use. `Files` with an empty mount is the folder
/// list. A tool call names that tool. A capability with no resource list still
/// matches.
enum class RouteResource { Files, Tools, Chat, Audio, Video, Search, Wake };

std::string route_access_resource(RouteResource kind, std::string_view path, std::string_view mount,
                                  std::string_view body);

} // namespace node_detail
} // namespace media_cli
