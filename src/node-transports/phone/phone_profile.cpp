// What every phone unit needs before it can do its own job: a profile it may
// open, the folder edit lock, the log line, and two JSON readers.

#include "phone_internal.hpp"

#include "logging/logger.h"
#include "pm/node/json_file_storage.hpp"
#include "pm/node/memory_storage.hpp"

#include <android/log.h>
#include <ctime>

namespace pm::node::phone_detail {

std::mutex folder_mu;

bool profile_ok(const std::string& profile_dir)
{
    return !profile_dir.empty() && profile_dir.find("://") == std::string::npos;
}

std::filesystem::path pair_file(const std::string& profile_dir)
{
    return ProfilePaths::for_profile(profile_dir).devices_file;
}

Result<PhoneProfile> open_profile(const std::string& profile_dir)
{
    if (!profile_ok(profile_dir))
        return fail("no profile");
    return PhoneProfile{profile_dir, ProfilePaths::for_profile(profile_dir)};
}

Result<Node> open_profile_node(const PhoneProfile& profile)
{
    NodeStorage storage;
    storage.peers = std::make_unique<JsonFilePeerRepository>(profile.paths);
    storage.folders = std::make_unique<MemoryFolderRepository>();
    storage.identity = std::make_unique<MemoryIdentityRepository>();
    storage.dial_cache = std::make_unique<JsonFileDialCache>(profile.paths);
    storage.share_meta = std::make_unique<MemoryShareMetaStore>();
    HostPorts ports;
    ports.now_unix = []() -> std::int64_t { return static_cast<std::int64_t>(std::time(nullptr)); };
    return Node::open(std::move(storage), std::move(ports));
}

void note(bool warn, const std::string& line)
{
    if (warn)
        logger::warn(line);
    else
        logger::info(line);
    __android_log_print(warn ? ANDROID_LOG_WARN : ANDROID_LOG_INFO, "phone-vfs", "%s", line.c_str());
}

std::int64_t json_until(const nlohmann::json& conditions)
{
    if (!conditions.is_object() || !conditions.contains("until"))
        return 0;
    const auto& until = conditions["until"];
    if (until.is_number_integer() || until.is_number_unsigned())
        return until.get<std::int64_t>();
    return 0;
}

std::string json_string(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

Result<std::vector<std::string>> parse_string_list(const std::string& text, ListWords words)
{
    const nlohmann::json parsed = nlohmann::json::parse(text.empty() ? "[]" : text, nullptr, false);
    if (!parsed.is_array())
        return fail(words.not_a_list);
    std::vector<std::string> out;
    for (const auto& item : parsed) {
        if (item.is_string())
            out.push_back(item.get<std::string>());
        else if (words.stray_item)
            return fail(words.stray_item);
    }
    return out;
}

} // namespace pm::node::phone_detail
