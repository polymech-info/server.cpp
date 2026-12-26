#pragma once

// Installation-bound "Start Tanit" launcher for desktop Win32 nodes.
// Launches `tanit-cli.exe tray` (the `services.json` tray outlet) from the
// canonical installation directory recorded when `host.wake` was enabled for
// that paired peer (`<config_dir>/lan/wake-install.json`).

#include <filesystem>
#include <string>
#include <string_view>

namespace pm::node::wake {

struct StartTrayStatus {
    bool bound = false;
    bool running = false;
    bool can_start = false;
};

struct StartTrayResult {
    bool ok = false;
    /// `started`, `already_running`, `not_bound`, `install_missing`, `timeout`, or `failed`.
    std::string state;
    std::string error;
    int waited_ms = 0;
};

/// Canonical directory containing the currently running executable (UTF-8).
[[nodiscard]] std::string resolve_current_install_dir();

/// Validates that @p install_dir is a local canonical directory containing a
/// regular `tanit-cli.exe` that does not escape @p install_dir via symlinks/junctions.
[[nodiscard]] std::filesystem::path resolve_bound_cli_exe(std::string_view install_dir,
                                                          std::string& err);

/// Read-only lookup of the bound installation directory for @p peer_id.
[[nodiscard]] std::string load_peer_install_dir(const std::filesystem::path& lan_dir,
                                                std::string_view peer_id);

/// Persist @p install_dir as the bound installation for @p peer_id.
bool bind_peer_install(const std::filesystem::path& lan_dir, std::string_view peer_id,
                       std::string_view install_dir);

/// Remove any saved installation binding for @p peer_id.
bool clear_peer_install(const std::filesystem::path& lan_dir, std::string_view peer_id);

/// True when the Windows session tray (`tanit-cli tray`) mutex is open.
[[nodiscard]] bool tray_is_running();

/// Read-only inspection of whether the bound tray host is available and running.
[[nodiscard]] StartTrayStatus inspect_tray_status(std::string_view install_dir);

/// Launch `"<install_dir>\tanit-cli.exe" tray` (or report `already_running`
/// if the session tray mutex is already held).
[[nodiscard]] StartTrayResult start_bound_tray(std::string_view install_dir, int wait_ms = 8000);

} // namespace pm::node::wake
