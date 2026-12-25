#pragma once

#include "pm/node/profile_paths.hpp"

#include <filesystem>
#include <string>

namespace pm::node {

struct InstallationIdentity {
    int version = 1;
    std::string id;
    std::string fingerprint;
    std::string created;
};

/// Strictly read-only reader for `lan/identity.json` (version 1).
/// A missing file returns true with empty fields and zero disk writes.
bool read_identity_file(const std::filesystem::path& file, InstallationIdentity& out, std::string& err);

/// Atomic writer for `lan/identity.json` (version 1).
bool write_identity_file(const std::filesystem::path& file, const InstallationIdentity& identity,
                         std::string& err);

} // namespace pm::node
