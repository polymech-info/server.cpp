#pragma once

// Guest browser pages on the phone TLS port. Static files are not a /v1
// route. The pair page posts /v1/lan/pair. The chat shell is the chat-next
// web build, talking to same-origin /v1 with the pair token.

#include <filesystem>
#include <string>

namespace httplib {
class Server;
struct Request;
}

namespace pm::node {

/// Profile whose `lan/guest-chat` directory holds the extracted APK assets.
void phone_guest_bind(const std::string& profile_dir);

/// Bind an explicit static guest-shell directory directly (avoids copying assets
/// into `<profile>/lan/guest-chat` on desktop route registration).
void phone_guest_bind_dir(const std::filesystem::path& assets_dir);

/// GET `/`, `/pair`, and the chat shell files. No bearer. The listener still
/// decides whether this arrival may see a non-/v1 path.
void register_phone_guest_routes(httplib::Server& server);

/// `/v1` paths a browser guest may call. Folders, audio, and pair admin stay off.
[[nodiscard]] bool phone_guest_chat_route(const httplib::Request& req);

} // namespace pm::node
