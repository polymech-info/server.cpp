#include "pm/node/guest_policy.hpp"

namespace pm::node::chat {

bool GuestPolicy::is_guest_id(std::string_view peer_id) const noexcept
{
    if (peer_id.size() < min_id_len || peer_id.size() > max_id_len)
        return false;
    return peer_id.rfind(id_prefix, 0) == 0;
}

bool GuestPolicy::is_allowed_v1_route(std::string_view method, std::string_view path) const noexcept
{
    if (method == "GET") {
        return path == "/v1/models"
            || path == "/v1/credit"
            || path == "/v1/chat/credit"
            || path == "/v1/chat/sessions"
            || path == "/v1/chat/sessions/search"
            || path == "/v1/chat/session"
            || path == "/v1/chat/events";
    }
    if (method == "POST") {
        return path == "/v1/chat/completions"
            || path == "/v1/responses"
            || path == "/v1/chat/ask"
            || path == "/v1/chat/consent"
            || path == "/v1/chat/sessions"
            || path == "/v1/llm/path-tools/call";
    }
    if (method == "DELETE")
        return path == "/v1/chat/session";
    return false;
}

std::string GuestPolicy::default_preset_for(bool tools_enabled) const
{
    return tools_enabled ? tools_preset_id : default_preset_id;
}

const GuestPolicy& default_guest_policy() noexcept
{
    static const GuestPolicy policy{};
    return policy;
}

} // namespace pm::node::chat
