#pragma once

// Private to node-core/pair. The store, the grant reader, and the scalar
// editors are separate units that share one locked read and one write.

#include "lan/pair_store.hpp"
#include "pm/node/pair_file_lock.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace pm::lan::detail {

/// The widest network a grant may name: `10.0.0.0/8`, `127.0.0.0/8`.
inline constexpr int k_min_grant_prefix = 8;

/// Holds the pair file lock for one read or one read-modify-write.
class StoreGate {
public:
    StoreGate(const std::filesystem::path& file, std::string& err, bool exclusive = true)
        : lock_(file,
                exclusive ? pm::node::PairFileLock::Mode::Exclusive : pm::node::PairFileLock::Mode::Shared,
                err)
    {
    }

    StoreGate(const StoreGate&) = delete;
    StoreGate& operator=(const StoreGate&) = delete;

    explicit operator bool() const { return static_cast<bool>(lock_); }

    /// Drop the store lock before a callback that may read the pair file.
    void unlock() { lock_.unlock(); }

private:
    pm::node::PairFileLock lock_;
};

/// Caller holds `store_mutex`. A missing file yields no peers. A file that
/// cannot be read or parsed yields an error and does not look like an empty store.
bool read_cached(const std::filesystem::path& file, std::string& identity, std::vector<Peer>& out,
                 std::string& err);

/// Caller holds the exclusive gate. Replaces the file and the cached copy.
bool write_doc(const std::filesystem::path& file, std::string_view identity,
               const std::vector<Peer>& rows, std::string& err, bool backup = true);

[[nodiscard]] Peer* row_of(std::vector<Peer>& rows, std::string_view id);

/// @p expected below zero skips the check. A mismatch sets @p err and writes nothing.
bool expected_holds(int current, int expected, std::string& err);

/// `off` is an inactive rule. An allowing rule still wins; `off` is not a deny
/// that overrides a broader allow.
[[nodiscard]] bool rule_inactive(const nlohmann::json& rule) noexcept;

} // namespace pm::lan::detail
