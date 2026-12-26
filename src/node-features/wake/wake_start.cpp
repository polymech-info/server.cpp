#include "wake_start.hpp"

#include "core/app_exe_directory.hpp"
#include "fs/atomic_write.hpp"
#include "fs/path_sanitizer.hpp"
#include "json/json_utils.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <cwctype>
#include <fstream>
#include <iterator>
#include <mutex>
#include <thread>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace pm::node::wake {
namespace {

namespace fs = std::filesystem;

constexpr const char* k_install_file = "wake-install.json";

std::mutex g_install_file_mu;

bool is_unc_path(std::string_view raw)
{
    return raw.size() >= 2
        && ((raw[0] == '\\' && raw[1] == '\\') || (raw[0] == '/' && raw[1] == '/'));
}

bool path_within_root(const fs::path& root, const fs::path& candidate)
{
    auto r_it = root.begin();
    auto c_it = candidate.begin();
    for (; r_it != root.end(); ++r_it, ++c_it) {
        if (c_it == candidate.end())
            return false;
#if defined(_WIN32)
        const std::wstring r_part = r_it->wstring();
        const std::wstring c_part = c_it->wstring();
        if (r_part.size() != c_part.size())
            return false;
        for (size_t i = 0; i < r_part.size(); ++i) {
            if (::towlower(r_part[i]) != ::towlower(c_part[i]))
                return false;
        }
#else
        if (*r_it != *c_it)
            return false;
#endif
    }
    return true;
}

nlohmann::json read_install_doc_locked(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return nlohmann::json{{"version", 1}, {"peers", nlohmann::json::object()}};
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    auto doc = media::json::try_parse(text);
    if (!doc.is_object())
        return nlohmann::json{{"version", 1}, {"peers", nlohmann::json::object()}};
    if (!doc.contains("peers") || !doc["peers"].is_object())
        doc["peers"] = nlohmann::json::object();
    return doc;
}

#if defined(_WIN32)
bool launch_path_present(const fs::path& exe, bool& is_app_exec_alias)
{
    is_app_exec_alias = false;
    if (exe.empty())
        return false;
    const DWORD attr = ::GetFileAttributesW(exe.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return false;
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = ::FindFirstFileW(exe.c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            ::FindClose(h);
            if (fd.dwReserved0 == IO_REPARSE_TAG_APPEXECLINK) {
                is_app_exec_alias = true;
                return true;
            }
        }
    }
    return true;
}
#endif

} // namespace

std::string resolve_current_install_dir()
{
#if defined(_WIN32)
    const fs::path cli = media::app::launchable_cli_executable();
    if (cli.empty())
        return {};
    std::error_code ec;
    const fs::path parent = cli.parent_path();
    const fs::path canon = fs::weakly_canonical(parent, ec);
    return media::path::path_to_utf8(ec ? parent : canon);
#else
    return {};
#endif
}

fs::path resolve_bound_cli_exe(std::string_view install_dir, std::string& err)
{
    err.clear();
    if (install_dir.empty()) {
        err = "no Tanit installation is bound for this device";
        return {};
    }
    if (is_unc_path(install_dir)) {
        err = "network installation paths are not allowed";
        return {};
    }
    std::error_code ec;
    const fs::path raw_dir = media::path::path_from_utf8(std::string(install_dir));
    const fs::path canon_dir = fs::weakly_canonical(raw_dir, ec);
    if (ec || canon_dir.empty() || !fs::is_directory(canon_dir, ec) || ec) {
        err = "bound Tanit installation directory does not exist";
        return {};
    }
#if defined(_WIN32)
    fs::path cli_name = media::app::launchable_cli_executable().filename();
    if (cli_name.empty())
        cli_name = L"tanit-cli.exe";
    const fs::path exe_candidate = canon_dir / cli_name;
    bool is_app_exec_alias = false;
    if (!launch_path_present(exe_candidate, is_app_exec_alias)) {
        err = "tanit-cli was not found in the bound installation";
        return {};
    }
    if (is_app_exec_alias)
        return exe_candidate;
    const fs::path canon_exe = fs::weakly_canonical(exe_candidate, ec);
    if (ec || canon_exe.empty() || !path_within_root(canon_dir, canon_exe)) {
        err = "bound tanit-cli path escapes the installation directory";
        return {};
    }
    return canon_exe;
#else
    const fs::path exe_candidate = canon_dir / "tanit-cli";
    const fs::path canon_exe = fs::weakly_canonical(exe_candidate, ec);
    if (ec || canon_exe.empty() || !path_within_root(canon_dir, canon_exe)) {
        err = "bound tanit-cli path escapes the installation directory";
        return {};
    }
    if (!fs::is_regular_file(canon_exe, ec) || ec) {
        err = "tanit-cli was not found in the bound installation";
        return {};
    }
    return canon_exe;
#endif
}

std::string load_peer_install_dir(const fs::path& lan_dir, std::string_view peer_id)
{
    if (lan_dir.empty() || peer_id.empty())
        return {};
    std::lock_guard lock(g_install_file_mu);
    const auto doc = read_install_doc_locked(lan_dir / k_install_file);
    const auto& peers = doc["peers"];
    const std::string key(peer_id);
    if (!peers.contains(key) || !peers[key].is_object())
        return {};
    return peers[key].value("install_dir", std::string{});
}

bool bind_peer_install(const fs::path& lan_dir, std::string_view peer_id,
                       std::string_view install_dir)
{
    if (lan_dir.empty() || peer_id.empty() || install_dir.empty() || is_unc_path(install_dir))
        return false;
    std::lock_guard lock(g_install_file_mu);
    std::error_code ec;
    fs::create_directories(lan_dir, ec);
    const fs::path file = lan_dir / k_install_file;
    auto doc = read_install_doc_locked(file);
    doc["version"] = 1;
    doc["peers"][std::string(peer_id)] = {
        {"install_dir", std::string(install_dir)},
        {"bound_at", static_cast<std::int64_t>(std::time(nullptr))},
    };
    std::string err;
    return media::fs::atomic_write_json(file, doc, err);
}

bool clear_peer_install(const fs::path& lan_dir, std::string_view peer_id)
{
    if (lan_dir.empty() || peer_id.empty())
        return false;
    std::lock_guard lock(g_install_file_mu);
    const fs::path file = lan_dir / k_install_file;
    std::error_code ec;
    if (!fs::exists(file, ec))
        return true;
    auto doc = read_install_doc_locked(file);
    const std::string key(peer_id);
    if (!doc["peers"].contains(key))
        return true;
    doc["peers"].erase(key);
    std::string err;
    return media::fs::atomic_write_json(file, doc, err);
}

bool tray_is_running()
{
#if defined(_WIN32)
    HANDLE mutex = ::OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\PolyMech_pm-image_tray_mutex");
    if (!mutex)
        return false;
    ::CloseHandle(mutex);
    return true;
#else
    return false;
#endif
}

StartTrayStatus inspect_tray_status(std::string_view install_dir)
{
    StartTrayStatus status;
    status.running = tray_is_running();
    if (install_dir.empty())
        return status;
    status.bound = true;
    std::string err;
    status.can_start = !resolve_bound_cli_exe(install_dir, err).empty();
    return status;
}

StartTrayResult start_bound_tray(std::string_view install_dir, int wait_ms)
{
    static std::mutex start_mu;
    std::lock_guard lock(start_mu);

    StartTrayResult out;
    if (install_dir.empty()) {
        out.state = "not_bound";
        out.error = "no Tanit installation is bound for this device";
        return out;
    }
    if (tray_is_running()) {
        out.ok = true;
        out.state = "already_running";
        return out;
    }
#if !defined(_WIN32)
    (void)wait_ms;
    out.state = "failed";
    out.error = "starting the tray is only supported on Windows";
    return out;
#else
    std::string err;
    const fs::path exe = resolve_bound_cli_exe(install_dir, err);
    if (exe.empty()) {
        out.state = "install_missing";
        out.error = err.empty() ? "tanit-cli was not found in the bound installation" : err;
        return out;
    }
    const fs::path work_dir = exe.parent_path();
    std::wstring cmd = L"\"" + exe.wstring() + L"\" tray";
    std::vector<wchar_t> mutable_cmd(cmd.begin(), cmd.end());
    mutable_cmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION created{};
    const DWORD flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS;
    if (!::CreateProcessW(exe.c_str(), mutable_cmd.data(), nullptr, nullptr, FALSE, flags,
                          nullptr, work_dir.c_str(), &si, &created)) {
        out.state = "failed";
        out.error = "could not start tanit-cli tray";
        return out;
    }
    ::CloseHandle(created.hThread);
    ::CloseHandle(created.hProcess);

    const int budget = std::clamp(wait_ms, 0, 15000);
    const auto started = std::chrono::steady_clock::now();
    bool up = tray_is_running();
    while (!up && budget > 0) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - started)
                                 .count();
        if (elapsed >= budget)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        up = tray_is_running();
    }
    out.waited_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - started)
                                         .count());
    if (up || budget == 0) {
        out.ok = true;
        out.state = "started";
        return out;
    }
    out.state = "timeout";
    out.error = "the tray did not register before the timeout";
    return out;
#endif
}

} // namespace pm::node::wake
