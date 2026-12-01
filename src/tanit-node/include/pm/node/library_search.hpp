#pragma once

// Local library search for a paired peer. The route never forwards.
// search.cpp stays unaware of sockets. The host installs the scan.

#include <nlohmann/json.hpp>

#include <filesystem>
#include <functional>
#include <string>

namespace httplib {
struct Server;
struct Request;
struct Response;
}

namespace pm::node {

/// Runs one local library query. The JSON is the wire body with no `where`,
/// `roots`, or `transcribe`. The result may contain local `path` values.
/// The route strips those before it answers.
using LibraryScanFn = nlohmann::json (*)(const nlohmann::json& query, std::string& err);

void set_library_scan(LibraryScanFn fn);

struct SearchCaller {
    /// Authenticated peer. Empty when the caller is this device's serve key.
    std::string device_id;
    bool metadata = false;
    bool content = false;
    bool vfs_read = false;
    /// Address the connection arrived on. Empty fails a rule that names a network.
    std::string arrived;
};

/// @p admit rejects the HTTP call itself (401/403/404). @p shared_file is true
/// when @p path is already inside a folder this peer may read through vfs.
void register_library_search_routes(
    httplib::Server& server,
    const std::function<bool(const httplib::Request&, httplib::Response&, SearchCaller&)>& admit,
    const std::function<bool(const SearchCaller&, const std::filesystem::path&)>& shared_file);

} // namespace pm::node
