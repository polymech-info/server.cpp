#include "pm/node/identity_store.hpp"

#include "fs/atomic_write.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <sstream>

namespace pm::node {

bool read_identity_file(const std::filesystem::path& file, InstallationIdentity& out, std::string& err)
{
    out = {};
    err.clear();
    std::error_code ec;
    if (!std::filesystem::exists(file, ec))
        return true;

    std::ifstream ifs(file, std::ios::binary);
    if (!ifs) {
        err = "could not read identity.json";
        return false;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const nlohmann::json parsed = nlohmann::json::parse(ss.str(), nullptr, false);
    int version = 0;
    if (parsed.is_object() && parsed.contains("v") && parsed["v"].is_number_integer())
        version = parsed["v"].get<int>();
    if (!parsed.is_object() || version != 1) {
        err = "identity.json is version " + std::to_string(version)
              + "; only version 1 is supported. Delete it and pair the devices again";
        return false;
    }
    out.version = version;
    out.id = parsed.value("id", std::string{});
    out.fingerprint = parsed.value("fingerprint", std::string{});
    out.created = parsed.value("created", std::string{});
    return true;
}

bool write_identity_file(const std::filesystem::path& file, const InstallationIdentity& identity,
                         std::string& err)
{
    const nlohmann::json doc{
        {"v", 1},
        {"id", identity.id},
        {"fingerprint", identity.fingerprint},
        {"created", identity.created},
    };
    return media::fs::atomic_write_json(file, doc, err);
}

} // namespace pm::node
