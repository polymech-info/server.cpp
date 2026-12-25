#pragma once

// The phone listener's certificate. The key file sits next to the pair file
// and is reused across restarts. The pin is the SHA-256 of the SPKI, hex.

#include <filesystem>
#include <string>
#include <vector>

namespace pm::node {

struct PhoneTls;

/// Load or create the listener certificate. @p pin is 64 lowercase hex digits.
[[nodiscard]] bool phone_tls_ensure(const std::filesystem::path& pair_file, std::string& pin,
                                    std::string& err);

/// Load the certificate and remember @p port and the loopback backend. Nothing
/// is bound until `phone_tls_set_addresses`.
[[nodiscard]] PhoneTls* phone_tls_open(const std::filesystem::path& pair_file, int port, int backend,
                                       std::string& pin, std::string& err);

/// One socket per address, all on the port from `phone_tls_open`. An address
/// that is no longer listed stops accepting. Empty means no public socket.
/// The backend sees `X-Tanit-Arrived` set to the address that socket was bound on.
[[nodiscard]] bool phone_tls_set_addresses(PhoneTls* tls, const std::vector<std::string>& addresses,
                                           std::string& err);

/// The port the next bind uses. Only change it while no public socket is open.
void phone_tls_use_port(PhoneTls* tls, int port);

void phone_tls_close(PhoneTls* tls);

/// One pinned HTTPS call to a phone listener.
struct PhoneTlsRequest {
    std::string base;
    std::string path;
    std::string pin;
    std::string bearer;
    std::string method = "GET";
    std::string payload;
};

/// Transport and HTTP outcome together. `ok` is true only for a complete 2xx.
/// A finished HTTP error still fills `http` and `body`. A transport failure
/// leaves `http` at 0. A truncated 2xx fails.
struct PhoneTlsResult {
    bool ok = false;
    long http = 0;
    std::string body;
    std::string err;

    explicit operator bool() const noexcept { return ok; }
};

/// GET, POST, or another method named on @p request. The pin is checked
/// before the bearer or the body is written.
[[nodiscard]] PhoneTlsResult phone_tls_http(const PhoneTlsRequest& request);

/// GET @p request.path on `https://ipv4:port`. Method and payload are ignored.
[[nodiscard]] PhoneTlsResult phone_tls_get(const PhoneTlsRequest& request);

/// POST @p request.payload as `application/json`.
[[nodiscard]] PhoneTlsResult phone_tls_post(const PhoneTlsRequest& request);

} // namespace pm::node
