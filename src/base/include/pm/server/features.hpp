#pragma once

// Which route groups this process mounts. Desktop defaults keep today's
// `llm agent --serve` surface. A phone node turns llm, tools, video_control,
// and host off. A feature that is off is rejected before the handler, so the
// serve key cannot call it either.

#include <string>
#include <string_view>
#include <vector>

namespace pm::server {

struct ServerFeatures {
    bool lan = true;
    bool vfs = true;
    bool audio = true;
    bool video = true;
    bool video_control = true;
    bool llm = true;
    bool tools = true;
    bool host = true;
    /// Library search. Independent of llm. A phone listener keeps this on.
    bool search = true;
    /// Local Wake-on-LAN. The phone listener leaves this off.
    bool wake = true;
    /// Node-level curated command catalog & runner. Independent of llm.
    bool commands = true;
};

inline ServerFeatures phone_features()
{
    ServerFeatures features;
    // The phone listener mounts lan and vfs. Audio and video turn on when
    // those routes are registered. llm and tools start off and follow a live
    // chat or tools grant in android_listener_features().
    features.audio = false;
    features.video = false;
    features.video_control = false;
    features.llm = false;
    features.tools = false;
    features.host = false;
    features.wake = false;
    features.commands = false;
    return features;
}

/// True when this process should answer @p path. Health and ready always do.
inline bool route_enabled(const ServerFeatures& features, std::string_view path)
{
    if (path == "/health" || path == "/ready")
        return true;
    if (path.rfind("/v1/lan", 0) == 0 || path == "/v1/logs")
        return features.lan;
    if (path.rfind("/v1/vfs", 0) == 0)
        return features.vfs;
    if (path.rfind("/v1/search", 0) == 0)
        return features.search;
    if (path == "/v1/video/control")
        return features.video_control;
    if (path.rfind("/v1/video", 0) == 0)
        return features.video;
    if (path.rfind("/v1/audio", 0) == 0)
        return features.audio;
    if (path.rfind("/v1/wake", 0) == 0)
        return features.wake;
    if (path == "/v1/commands" || path.rfind("/v1/commands/", 0) == 0)
        return features.commands;
    if (path == "/v1/host-tool-providers" || path == "/v1/browser/page-model/rank"
        || path == "/v1/ui/open-file" || path == "/v1/sysprobe")
        return features.host;
    if (path == "/v1/llm/path-tools/call" || path == "/v1/llm/each" || path == "/v1/llm/decide"
        || path == "/v1/chat/commands/run" || path == "/v1/ui/open"
        || path == "/v1/realtime/cancel-agent")
        return features.tools;
    // Preset list is a node surface. Completions stay behind llm.
    if (path == "/v1/models")
        return features.lan || features.llm;
    if (path == "/v1/credit" || path.rfind("/v1/chat/", 0) == 0
        || path.rfind("/v1/speak", 0) == 0 || path.rfind("/v1/realtime/", 0) == 0
        || path.rfind("/v1/live/", 0) == 0
        || path == "/v1/chat/completions"
        || path == "/v1/responses")
        return features.llm;
    if (path.rfind("/v1/", 0) == 0)
        return false;
    return true;
}

/// What a caller must hold once `route_enabled` has accepted the path.
/// `Closed` is 403 for a paired device and for a serve key. `LocalAdmin` is the
/// serve key on a request the proxy did not forward. Loopback alone is not it.
enum class RouteGrant {
    Open,
    AnyPaired,
    Files,
    Audio,
    Video,
    InputControl,
    Wake,
    Commands,
    Chat,
    Tools,
    FilesOrTools,
    ChatAndTools,
    Search,
    /// Artifact bytes: explicit library content, or a file the vfs grant already covers.
    SearchContentOrFiles,
    LocalAdmin,
    Closed,
};

inline bool route_path_is(std::string_view path, std::string_view root)
{
    if (path == root)
        return true;
    return path.size() > root.size() && path.substr(0, root.size()) == root
           && path[root.size()] == '/';
}

inline RouteGrant route_grant(std::string_view path)
{
    if (path == "/health" || path == "/ready")
        return RouteGrant::Open;
    if (path == "/v1/lan/pair/begin" || path == "/v1/lan/devices"
        || path == "/v1/lan/devices/revoke" || path == "/v1/host-tool-providers"
        || path == "/v1/browser/page-model/rank"
        || path == "/v1/chat/account" || path == "/v1/chat/credit"
        || path == "/v1/chat/typeahead-presets" || path == "/v1/chat/search-names")
        return RouteGrant::LocalAdmin;
    if (path == "/v1/models" || path == "/v1/lan/info" || path == "/v1/lan/grant")
        return RouteGrant::AnyPaired;
    if (path == "/v1/logs")
        return RouteGrant::Chat;
    if (path == "/v1/video/control")
        return RouteGrant::InputControl;
    if (route_path_is(path, "/v1/video"))
        return RouteGrant::Video;
    if (route_path_is(path, "/v1/audio"))
        return RouteGrant::Audio;
    if (route_path_is(path, "/v1/wake"))
        return RouteGrant::Wake;
    if (route_path_is(path, "/v1/commands"))
        return RouteGrant::Commands;
    if (path.rfind("/v1/vfs", 0) == 0 || path == "/v1/lan/phone-vfs")
        return RouteGrant::Files;
    if (path.rfind("/v1/search/artifacts/", 0) == 0)
        return RouteGrant::SearchContentOrFiles;
    if (path.rfind("/v1/search", 0) == 0)
        return RouteGrant::Search;
    if (path == "/v1/ui/open-file")
        return RouteGrant::FilesOrTools;
    if (path == "/v1/realtime/start" || path == "/v1/live/start")
        return RouteGrant::ChatAndTools;
    if (path == "/v1/llm/path-tools/call" || path == "/v1/chat/commands/run"
        || path == "/v1/llm/each" || path == "/v1/llm/decide" || path == "/v1/ui/open"
        || path == "/v1/realtime/cancel-agent" || path == "/v1/sysprobe")
        return RouteGrant::Tools;
    if (path == "/v1/credit" || path == "/v1/speak" || path == "/v1/speak/stop"
        || path == "/v1/speak/pause" || path == "/v1/speak/resume"
        || path == "/v1/chat/completions" || path == "/v1/responses"
        || path == "/v1/chat/commands"
        || path == "/v1/chat/events" || path == "/v1/chat/consent"
        || path == "/v1/chat/ask" || path == "/v1/chat/skills"
        || path == "/v1/chat/recent-paths" || path == "/v1/chat/xblox-artifacts"
        || path == "/v1/chat/sessions" || path == "/v1/chat/sessions/search"
        || path == "/v1/chat/artifacts/search"
        || path == "/v1/chat/session"
        || path == "/v1/realtime/stop" || path == "/v1/realtime/ptt"
        || path == "/v1/realtime/speaker" || path == "/v1/realtime/events"
        || path == "/v1/live/stop" || path == "/v1/live/mute" || path == "/v1/live/video"
        || path == "/v1/live/events" || path == "/v1/live/status" || path == "/v1/live/sources"
        || path == "/v1/live/preview" || path == "/v1/live/frame")
        return RouteGrant::Chat;
    if (path.rfind("/v1/", 0) == 0)
        return RouteGrant::Closed;
    return RouteGrant::Open;
}

inline bool capability_named(const std::vector<std::string>& capabilities, std::string_view name)
{
    for (const auto& value : capabilities)
        if (value == name)
            return true;
    return false;
}

/// `capabilities` is the serve key's startup set, or a paired device's scopes.
/// An empty set does not pass `AnyPaired`: a key with no grant is not a peer.
inline bool route_grant_allows(RouteGrant grant, const std::vector<std::string>& capabilities)
{
    switch (grant) {
    case RouteGrant::Open:
        return true;
    case RouteGrant::AnyPaired:
        return !capabilities.empty();
    case RouteGrant::Files:
        return capability_named(capabilities, "files");
    case RouteGrant::Audio:
        return capability_named(capabilities, "audio");
    case RouteGrant::Video:
        return capability_named(capabilities, "video");
    case RouteGrant::InputControl:
        return capability_named(capabilities, "input.control");
    case RouteGrant::Wake:
        return capability_named(capabilities, "wake");
    case RouteGrant::Commands:
        return capability_named(capabilities, "host.commands")
            || capability_named(capabilities, "commands");
    case RouteGrant::Chat:
        return capability_named(capabilities, "chat");
    case RouteGrant::Tools:
        return capability_named(capabilities, "tools");
    case RouteGrant::FilesOrTools:
        return capability_named(capabilities, "files") || capability_named(capabilities, "tools");
    case RouteGrant::ChatAndTools:
        return capability_named(capabilities, "chat") && capability_named(capabilities, "tools");
    case RouteGrant::Search:
        return capability_named(capabilities, "search") || capability_named(capabilities, "search.content");
    case RouteGrant::SearchContentOrFiles:
        return capability_named(capabilities, "search.content") || capability_named(capabilities, "files");
    case RouteGrant::LocalAdmin:
    case RouteGrant::Closed:
        return false;
    }
    return false;
}

/// A pairing ticket may offer a scope only when this process mounts that feature.
inline bool scope_enabled(const ServerFeatures& features, std::string_view scope)
{
    if (scope == "files")
        return features.vfs;
    if (scope == "audio")
        return features.audio;
    if (scope == "video")
        return features.video;
    if (scope == "input.control")
        return features.video_control;
    if (scope == "chat")
        return features.llm;
    if (scope == "tools")
        return features.tools;
    if (scope == "search")
        return features.search;
    if (scope == "wake")
        return features.wake;
    if (scope == "host.commands" || scope == "commands")
        return features.commands;
    return false;
}

} // namespace pm::server
