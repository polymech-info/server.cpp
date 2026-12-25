// What the phone is on the LAN: its interfaces and its stable authority id.

#include "phone_internal.hpp"

#include "string/string_utils.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <condition_variable>
#include <fcntl.h>
#include <ifaddrs.h>
#include <initializer_list>
#include <linux/fs.h>
#include <memory>
#include <net/if.h>
#include <netinet/in.h>
#include <optional>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace pm::node {
using namespace phone_detail;

namespace {

// ---- interfaces

struct InterfaceKind {
    const char* kind;
    std::initializer_list<const char*> name_prefixes;
};

/// First match wins. 100.64.0.0/10 is also carrier CGNAT, so a tunnel is
/// recognised by its interface name and not by its address.
const InterfaceKind k_interface_kinds[] = {
    {"vpn", {"tun", "tailscale", "wg", "ppp"}},
    {"wifi", {"wlan", "swlan", "ap"}},
    {"mobile", {"rmnet", "ccmni", "pdp", "radio"}},
    {"ethernet", {"eth", "usb", "rndis"}},
};

std::string network_kind(const std::string& name, const std::string& address)
{
    if (name == "lo" || media::strutil::starts_with_ascii_ci(address, "127."))
        return "local";
    for (const InterfaceKind& row : k_interface_kinds) {
        for (const char* prefix : row.name_prefixes) {
            if (media::strutil::starts_with_ascii_ci(name, prefix))
                return row.kind;
        }
    }
    return "other";
}

/// Leading one bits of a netmask. -1 when the mask is not contiguous.
int prefix_length(std::uint32_t mask_host_order)
{
    int bits = 0;
    while (bits < 32 && (mask_host_order & (0x80000000u >> bits)))
        ++bits;
    if (bits < 32 && (mask_host_order & (0xffffffffu >> bits)) != 0)
        return -1;
    return bits;
}

/// One IPv4 interface as a network a peer can be granted. Link-local
/// 169.254 and a mask that is not a prefix are not such a network.
std::optional<LocalNetwork> network_of(const ifaddrs& entry)
{
    if (!entry.ifa_addr || entry.ifa_addr->sa_family != AF_INET || !entry.ifa_netmask)
        return std::nullopt;
    if (!(entry.ifa_flags & IFF_UP))
        return std::nullopt;
    char text[INET_ADDRSTRLEN] = {};
    const auto* in = reinterpret_cast<const sockaddr_in*>(entry.ifa_addr);
    if (!inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text)))
        return std::nullopt;
    const std::string address(text);
    if (media::strutil::starts_with_ascii_ci(address, "169.254."))
        return std::nullopt;
    const auto* mask = reinterpret_cast<const sockaddr_in*>(entry.ifa_netmask);
    const int bits = prefix_length(ntohl(mask->sin_addr.s_addr));
    if (bits < 0)
        return std::nullopt;

    LocalNetwork net;
    net.address = address;
    net.name = entry.ifa_name ? entry.ifa_name : "";
    net.cidr = pm::lan::cidr_of(address, bits);
    net.kind = network_kind(net.name, address);
    if (net.cidr.empty())
        return std::nullopt;
    return net;
}

std::vector<LocalNetwork> read_interface_networks()
{
    std::vector<LocalNetwork> out;
    ifaddrs* head = nullptr;
    if (getifaddrs(&head) != 0)
        return out;
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> list(head, &freeifaddrs);
    for (const ifaddrs* it = list.get(); it; it = it->ifa_next) {
        auto net = network_of(*it);
        if (!net)
            continue;
        const bool seen = std::ranges::any_of(
            out, [&](const LocalNetwork& row) { return row.address == net->address; });
        if (!seen)
            out.push_back(*std::move(net));
    }
    return out;
}

/// One scan shared by every caller that asks within two seconds.
struct NetCache {
    std::mutex mu;
    std::condition_variable cv;
    bool scanning = false;
    std::int64_t at_ms = 0;
    std::vector<LocalNetwork> rows;
};

// ---- descriptors

/// An owned descriptor, closed once. Linux releases the descriptor before
/// close reports EINTR, and a second close can close a different file.
class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd() { (void)close(); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    explicit operator bool() const noexcept { return fd_ >= 0; }
    [[nodiscard]] int get() const noexcept { return fd_; }

    /// False when the kernel reported a write error at close.
    bool close() noexcept
    {
        if (fd_ < 0)
            return true;
        const int fd = std::exchange(fd_, -1);
        return ::close(fd) == 0 || errno == EINTR;
    }

private:
    int fd_;
};

/// Fills @p out completely, or fails. A short file is a failure.
bool read_exact(int fd, std::uint8_t* out, std::size_t n)
{
    std::size_t got = 0;
    while (got < n) {
        const ssize_t nread = read(fd, out + got, n - got);
        if (nread < 0 && errno == EINTR)
            continue;
        if (nread <= 0)
            return false;
        got += static_cast<std::size_t>(nread);
    }
    return true;
}

bool write_all(int fd, std::string_view data)
{
    std::size_t put = 0;
    while (put < data.size()) {
        const ssize_t wrote = write(fd, data.data() + put, data.size() - put);
        if (wrote < 0 && errno == EINTR)
            continue;
        if (wrote <= 0)
            return false;
        put += static_cast<std::size_t>(wrote);
    }
    return true;
}

bool fsync_retry(int fd)
{
    while (fsync(fd) < 0) {
        if (errno != EINTR)
            return false;
    }
    return true;
}

/// Exclusive advisory lock across processes, held for the object's lifetime.
class FileLock {
public:
    explicit FileLock(const std::filesystem::path& path)
        : fd_(open(path.string().c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600))
    {
        if (!fd_)
            return;
        while (flock(fd_.get(), LOCK_EX) < 0) {
            if (errno == EINTR)
                continue;
            (void)fd_.close();
            return;
        }
    }

    ~FileLock()
    {
        if (!fd_)
            return;
        while (flock(fd_.get(), LOCK_UN) < 0 && errno == EINTR) {
        }
    }

    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;

    explicit operator bool() const noexcept { return static_cast<bool>(fd_); }

private:
    Fd fd_;
};

/// A name that exists only until the value is published under its final one.
class StagedFile {
public:
    explicit StagedFile(std::filesystem::path path) : path_(std::move(path)) {}
    ~StagedFile()
    {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }
    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    /// Writes @p body and flushes it to storage before the name is published.
    [[nodiscard]] bool write(std::string_view body) const
    {
        Fd fd(open(path_.string().c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600));
        if (!fd)
            return false;
        const bool stored = write_all(fd.get(), body) && fsync_retry(fd.get());
        return fd.close() && stored;
    }

private:
    std::filesystem::path path_;
};

// ---- authority

constexpr const char* k_name_unreadable = "this phone's name could not be read";
constexpr const char* k_name_invalid = "this phone's name is not valid";
constexpr const char* k_name_not_stored = "could not store this phone's vfs name";

bool authority_ok(const std::string& id)
{
    if (id.size() < 7 || id.size() > 64 || id.compare(0, 6, "phone-") != 0)
        return false;
    return media_cli::vfs_authority_valid(id);
}

/// Serializes readers and the one writer inside this process.
std::mutex& authority_mu()
{
    static std::mutex gate;
    return gate;
}

/// The first line of a small file. Empty optional when it cannot be read.
std::optional<std::string> read_first_line(const std::filesystem::path& path)
{
    const Fd fd(open(path.string().c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd)
        return std::nullopt;
    std::string body;
    char buf[128];
    while (body.size() < sizeof buf) {
        const ssize_t nread = read(fd.get(), buf, sizeof buf);
        if (nread < 0 && errno == EINTR)
            continue;
        if (nread < 0)
            return std::nullopt;
        if (nread == 0)
            break;
        body.append(buf, static_cast<std::size_t>(nread));
    }
    std::string line = body.substr(0, body.find('\n'));
    while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
        line.pop_back();
    return line;
}

/// The stored id. An empty optional means this profile has none yet.
Result<std::optional<std::string>> read_authority_file(const std::filesystem::path& path)
{
    std::error_code ec;
    const auto kind = std::filesystem::status(path, ec).type();
    if (ec == std::errc::no_such_file_or_directory || (!ec && kind == std::filesystem::file_type::not_found))
        return std::optional<std::string>{};
    if (ec)
        return fail(k_name_unreadable);
    if (kind != std::filesystem::file_type::regular)
        return fail(k_name_invalid);
    auto id = read_first_line(path);
    if (!id)
        return fail(k_name_unreadable);
    if (!authority_ok(*id))
        return fail(k_name_invalid);
    return id;
}

/// 0 when @p staged now exists as @p target and @p target did not exist before.
int publish_create_only(const std::filesystem::path& staged, const std::filesystem::path& target)
{
    // Modern Android denies hard links in app-private storage. The syscall
    // predates Bionic's API 30 wrapper; the app still supports API 24.
    if (syscall(SYS_renameat2, AT_FDCWD, staged.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE) == 0)
        return 0;
    if (errno != ENOSYS && errno != EOPNOTSUPP && errno != EINVAL)
        return errno;
    // Older systems retain create-only publication; a plain rename could
    // overwrite an identity. The staged name is removed by its owner.
    return link(staged.c_str(), target.c_str()) == 0 ? 0 : errno;
}

void sync_directory(const std::filesystem::path& dir)
{
    const Fd fd(open(dir.string().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (fd)
        (void)fsync_retry(fd.get());
}

/// Stores @p id create-only. When another process published first, its id is
/// the phone's id and is what this returns.
Result<std::string> store_authority(const std::filesystem::path& path, const std::string& id)
{
    const StagedFile staged(path.parent_path() / "phone-node-id.tmp");
    if (!staged.write(id + "\n"))
        return fail(k_name_not_stored);
    const int error = publish_create_only(staged.path(), path);
    if (error == EEXIST) {
        const auto winner = read_authority_file(path);
        if (winner && *winner)
            return **winner;
    }
    if (error != 0)
        return fail(k_name_not_stored);
    sync_directory(path.parent_path());
    return id;
}

} // namespace

namespace phone_detail {

std::vector<LocalNetwork> local_networks()
{
    static NetCache cache;
    std::unique_lock<std::mutex> lock(cache.mu);
    const std::int64_t now = steady_now_ms();
    if (cache.at_ms > 0 && now >= cache.at_ms && now - cache.at_ms < 2000)
        return cache.rows;
    if (cache.scanning) {
        cache.cv.wait(lock, [&] { return !cache.scanning; });
        return cache.rows;
    }
    cache.scanning = true;
    lock.unlock();
    auto rows = read_interface_networks();
    const std::int64_t finished = steady_now_ms();
    lock.lock();
    cache.rows = std::move(rows);
    cache.at_ms = finished;
    cache.scanning = false;
    cache.cv.notify_all();
    return cache.rows;
}

std::optional<std::string> random_hex(std::size_t bytes)
{
    const Fd fd(open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    std::vector<std::uint8_t> raw(bytes);
    if (!fd || !read_exact(fd.get(), raw.data(), raw.size()))
        return std::nullopt;
    static constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(bytes * 2);
    for (const std::uint8_t byte : raw) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 0x0f]);
    }
    return text;
}

Result<std::string> read_existing_authority(const std::string& profile)
{
    std::lock_guard<std::mutex> lock(authority_mu());
    auto stored = read_authority_file(ProfilePaths::for_profile(profile).node_id_file);
    if (!stored)
        return stored.error();
    return stored->value_or(std::string{});
}

Result<std::string> load_or_create_authority(const std::string& profile)
{
    std::lock_guard<std::mutex> lock(authority_mu());
    const std::filesystem::path path = ProfilePaths::for_profile(profile).node_id_file;
    const FileLock held(path.parent_path() / "phone-node-id.lock");
    if (!held)
        return fail(k_name_not_stored);
    auto stored = read_authority_file(path);
    if (!stored)
        return stored.error();
    if (*stored)
        return **stored;
    const auto suffix = random_hex(16);
    if (!suffix)
        return fail("no random source for this phone's name");
    return store_authority(path, "phone-" + *suffix);
}

} // namespace phone_detail

} // namespace pm::node
