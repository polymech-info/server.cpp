#pragma once

// Canonical peer method descriptors (v4.md §4.10, M6).
// Pure domain core: zero JSON, HTTP, filesystem, or platform headers.

#include "pm/node/methods.hpp"

#include <string>

namespace pm::node {

struct VfsListInput {
    std::string mount;
    std::string path;
};

struct VfsStatInput {
    std::string mount;
    std::string path;
};

struct VfsReadInput {
    std::string mount;
    std::string path;
};

struct VfsWriteInput {
    std::string mount;
    std::string path;
};

struct AudioCaptureInput {
    std::string source;
};

struct VideoCaptureInput {
    std::string source;
};

struct InputControlInput {
    std::string action;
};

struct SearchQueryInput {
    std::string query;
    bool content = false;
};

struct HostWakeInput {
    std::string mac;
};

struct HostCommandsInput {
    std::string command_id;
};

struct ChatTurnInput {
    std::string preset;
};

/// Pure `needs` functions for every peer method.
[[nodiscard]] inline GrantRequest needs_vfs_mounts(const VfsListInput&) { return {"vfs", "list", {}}; }
[[nodiscard]] inline GrantRequest needs_vfs_list(const VfsListInput& in) { return {"vfs", "list", in.mount}; }
[[nodiscard]] inline GrantRequest needs_vfs_stat(const VfsStatInput& in) { return {"vfs", "stat", in.mount}; }
[[nodiscard]] inline GrantRequest needs_vfs_read(const VfsReadInput& in) { return {"vfs", "read", in.mount}; }
[[nodiscard]] inline GrantRequest needs_vfs_write(const VfsWriteInput& in) { return {"vfs", "write", in.mount}; }
[[nodiscard]] inline GrantRequest needs_audio_capture(const AudioCaptureInput& in)
{
    return {"audio.capture", "start", in.source};
}
[[nodiscard]] inline GrantRequest needs_video_capture(const VideoCaptureInput& in)
{
    return {"video.capture", "start", in.source};
}
[[nodiscard]] inline GrantRequest needs_input_control(const InputControlInput&)
{
    return {"input.control", "use", {}};
}
[[nodiscard]] inline GrantRequest needs_search_query(const SearchQueryInput& in)
{
    return {"search", in.content ? "read" : "query", {}};
}
[[nodiscard]] inline GrantRequest needs_host_wake(const HostWakeInput&) { return {"host.wake", "send", {}}; }
[[nodiscard]] inline GrantRequest needs_host_commands_list(const HostCommandsInput&)
{
    return {"host.commands", "list", {}};
}
[[nodiscard]] inline GrantRequest needs_host_commands_run(const HostCommandsInput& in)
{
    return {"host.commands", "run", in.command_id.empty() ? std::string{} : ("command:" + in.command_id)};
}
[[nodiscard]] inline GrantRequest needs_chat_turn(const ChatTurnInput&) { return {"chat.turn", "turn", {}}; }

/// Helper to construct a peer `Method<In, Out>` row with a host-supplied typed handler.
template <class In, class Out>
[[nodiscard]] constexpr Method<In, Out> make_peer_method(std::string_view name,
                                                         Shape shape,
                                                         GrantRequest (*needs)(const In&),
                                                         Result<Out> (*run)(Node&, const Call&, const In&)) noexcept
{
    return Method<In, Out>{name, Audience::Peer, shape, needs, run};
}

} // namespace pm::node
