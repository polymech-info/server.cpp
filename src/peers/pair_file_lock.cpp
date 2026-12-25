#include "pm/node/pair_file_lock.hpp"

#include <system_error>

#if !defined(_WIN32)
#    include <fcntl.h>
#    include <sys/file.h>
#    include <unistd.h>
#endif

namespace pm::node {
namespace {

std::shared_mutex& process_pair_mutex()
{
    static std::shared_mutex mu;
    return mu;
}

} // namespace

PairFileLock::PairFileLock(const std::filesystem::path& file, Mode mode, std::string& err)
{
    std::error_code ec;
    if (mode == Mode::Exclusive && !file.parent_path().empty())
        std::filesystem::create_directories(file.parent_path(), ec);
    if (!acquire_os_lock(file, mode, err))
        return;
    if (mode == Mode::Exclusive)
        unique_ = std::unique_lock<std::shared_mutex>(process_pair_mutex());
    else
        shared_ = std::shared_lock<std::shared_mutex>(process_pair_mutex());
    held_ = true;
}

PairFileLock::~PairFileLock()
{
    unlock();
}

void PairFileLock::unlock() noexcept
{
    drop_mem_lock();
    release_os_lock();
    held_ = false;
}

void PairFileLock::drop_mem_lock() noexcept
{
    if (unique_.owns_lock())
        unique_.unlock();
    if (shared_.owns_lock())
        shared_.unlock();
}

bool PairFileLock::acquire_os_lock(const std::filesystem::path& file, Mode mode, std::string& err)
{
    std::filesystem::path lock_path = file;
    lock_path += ".lock";
#if defined(_WIN32)
    handle_ = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle_ == INVALID_HANDLE_VALUE) {
        err = "could not lock the pair file";
        return false;
    }
    OVERLAPPED overlapped{};
    const DWORD flags = mode == Mode::Exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0;
    if (!LockFileEx(handle_, flags, 0, 1, 0, &overlapped)) {
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
        err = "could not lock the pair file";
        return false;
    }
#else
    fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT, 0600);
    if (fd_ < 0 || ::flock(fd_, mode == Mode::Exclusive ? LOCK_EX : LOCK_SH) != 0) {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = -1;
        err = "could not lock the pair file";
        return false;
    }
#endif
    return true;
}

void PairFileLock::release_os_lock() noexcept
{
#if defined(_WIN32)
    if (handle_ == INVALID_HANDLE_VALUE)
        return;
    OVERLAPPED overlapped{};
    UnlockFileEx(handle_, 0, 1, 0, &overlapped);
    CloseHandle(handle_);
    handle_ = INVALID_HANDLE_VALUE;
#else
    if (fd_ < 0)
        return;
    ::flock(fd_, LOCK_UN);
    ::close(fd_);
    fd_ = -1;
#endif
}

} // namespace pm::node
