#pragma once

#include <filesystem>
#include <shared_mutex>
#include <string>

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <windows.h>
#endif

namespace pm::node {

/// Cross-process + in-process RAII lock for `<devices_file>.lock`.
/// Shared by both `pm::lan::PairStore` and `pm::node::PeerAccessStore` so
/// concurrent writers (and other processes like `tanit-cli`) never clobber
/// each other's updates to `devices.json`.
class PairFileLock {
public:
    enum class Mode { Shared, Exclusive };

    PairFileLock(const std::filesystem::path& file, Mode mode, std::string& err);
    ~PairFileLock();

    PairFileLock(const PairFileLock&) = delete;
    PairFileLock& operator=(const PairFileLock&) = delete;

    [[nodiscard]] explicit operator bool() const noexcept { return held_; }

    /// Releases both the in-process mutex and the OS file lock early.
    void unlock() noexcept;

private:
    bool acquire_os_lock(const std::filesystem::path& file, Mode mode, std::string& err);
    void release_os_lock() noexcept;
    void drop_mem_lock() noexcept;

    bool held_ = false;
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
    std::unique_lock<std::shared_mutex> unique_;
    std::shared_lock<std::shared_mutex> shared_;
};

} // namespace pm::node
