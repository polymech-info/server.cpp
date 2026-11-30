#pragma once

// Loopback HTTP proxy for phone `/v1/vfs/read` so MPV can Range-seek without
// downloading the whole file first. The phone TLS pin and bearer stay in the
// peer book; the player only sees http://127.0.0.1 with an opaque ticket.

#include <cstdint>
#include <string>
#include <string_view>

namespace pm::vfs::phone {

struct StreamOpen {
    bool ok = false;
    std::string err;
    /// `http://127.0.0.1:<port>/s/<ticket>/<leaf>` for MPV / FileViewer.
    std::string url;
};

/// Register a phone file on the process-local loopback proxy and return a URL
/// MPV can open. Videos and other seekable media should use this instead of
/// caching the whole object first.
///
/// @p expected_size may be 0; the proxy then stats the phone file. Seeking
/// requires a known size — open fails if size cannot be established.
[[nodiscard]] StreamOpen open_stream(
    std::string_view device,
    std::string_view browse_path,
    std::uint64_t expected_size = 0,
    std::string_view mime = {});

/// Drop a stream ticket. @p url_or_id may be the full loopback URL or the
/// raw ticket id. Safe to call with an unknown / already-closed id.
void close_stream(std::string_view url_or_id);

/// Drop every ticket (e.g. viewer teardown). Does not stop the listen thread.
void close_all_streams();

} // namespace pm::vfs::phone
