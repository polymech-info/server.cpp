#include "pm/node/grants.hpp"

namespace pm::node {

std::string ResourceRef::format() const
{
    if (kind.empty())
        return id;
    return kind + ":" + id;
}

ResourceRef ResourceRef::parse(std::string_view text)
{
    const auto sep = text.find(':');
    if (sep == std::string_view::npos)
        return ResourceRef{{}, std::string(text)};
    return ResourceRef{std::string(text.substr(0, sep)), std::string(text.substr(sep + 1))};
}

int GrantPolicy::capability_revision(std::string_view capability_id) const noexcept
{
    const auto found = capabilities.find(capability_id);
    if (found == capabilities.end())
        return 0;
    return found->second.revision;
}

const std::vector<CapabilitySpec>& capability_registry() noexcept
{
    static const std::vector<CapabilitySpec> registry = {
        {"vfs", LevelFamily::ReadWriteAsk, "mount", "files", CapabilityStatus::Active},
        {"audio.capture", LevelFamily::BinaryAsk, "audio_in", "audio", CapabilityStatus::Active},
        {"video.capture", LevelFamily::BinaryAsk, "video_in", "video", CapabilityStatus::Active},
        {"input.control", LevelFamily::BinaryAsk, "", "video", CapabilityStatus::Active},
        {"chat.turn", LevelFamily::BinaryAsk, "", "chat", CapabilityStatus::Active},
        {"tools.call", LevelFamily::BinaryAsk, "tool", "tools", CapabilityStatus::Active},
        {"search", LevelFamily::SearchAsk, "", "search", CapabilityStatus::Active},
        {"host.wake", LevelFamily::BinaryAsk, "", "wake", CapabilityStatus::Active},
        {"host.commands", LevelFamily::BinaryAsk, "command", "commands", CapabilityStatus::Active},
        // Reserved capabilities round-trip intact and are never authorized.
        {"audio.playback", LevelFamily::BinaryAsk, "audio_out", "audio", CapabilityStatus::Reserved},
        {"video.control", LevelFamily::BinaryAsk, "video_in", "video", CapabilityStatus::Reserved},
        {"chat.realtime", LevelFamily::BinaryAsk, "", "chat", CapabilityStatus::Reserved},
        {"speech.stt", LevelFamily::BinaryAsk, "", "audio", CapabilityStatus::Reserved},
        {"speech.tts", LevelFamily::BinaryAsk, "", "audio", CapabilityStatus::Reserved},
        {"host.open", LevelFamily::BinaryAsk, "", "host", CapabilityStatus::Reserved},
    };
    return registry;
}

const CapabilitySpec* find_capability(std::string_view id) noexcept
{
    for (const auto& spec : capability_registry()) {
        if (spec.id == id)
            return &spec;
    }
    return nullptr;
}

std::string normalize_capability_level(const CapabilitySpec& spec, std::string_view level)
{
    if (spec.levels == LevelFamily::BinaryAsk && level == "on")
        return "use";
    return std::string(level);
}

bool capability_level_valid(const CapabilitySpec& spec, std::string_view level) noexcept
{
    switch (spec.levels) {
    case LevelFamily::ReadWriteAsk:
        return level == "off" || level == "ask" || level == "read" || level == "write";
    case LevelFamily::SearchAsk:
        return level == "off" || level == "ask" || level == "metadata" || level == "content";
    case LevelFamily::BinaryAsk:
        return level == "off" || level == "ask" || level == "use" || level == "on";
    }
    return false;
}

} // namespace pm::node
