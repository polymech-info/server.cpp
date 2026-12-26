# Wake-on-LAN (Win32) & Bound "Start Tanit" / Command Runner

This document maps the current Wake-on-LAN (WOL) implementation across Win32 and Android, and specifies how to add **"Start Tanit"** bound to the specific Windows installation that granted the permission per device/node — and then generalize the same endpoint and grant model to run any registered Tanit command via an Android picker.

---

## 1. Current Implementation Map

### 1.1 Capability, Grants & Routing

| Layer | File | Responsibility |
| --- | --- | --- |
| Capability registry | `packages/server.cpp/src/grants/capability_registry.cpp` | Registers `"host.wake"` (`LevelFamily::BinaryAsk`, legacy scope `"wake"`, status `Active`). |
| Grant evaluation | `packages/server.cpp/src/grants/evaluate_grant.cpp` | Allows `host.wake` operations `"send"` and `"start"` (note: `"start"` is already recognized by the evaluator). |
| Pair store & codecs | `packages/server.cpp/src/tanit-node/include/lan/pair_store.hpp`, `packages/server.cpp/src/node-core/pair/pair_grant.cpp`, `packages/server.cpp/src/node-core/pair/pair_store_edits.cpp` | Persists per-peer `wake` (`off` \| `ask` \| `on`) in `devices.json` (`k_cap_host_wake`), bumps revision, cancels sessions on revoke. |
| Owner IPC & Settings | `packages/server.cpp/src/methods/owner_methods.cpp`, `apps/settings/src/settings/devices/DeviceDetailPane.tsx`, `apps/settings/src/settings/devices/deviceGrants.ts`, `apps/shared/settings/devRpc.ts` | Exposes the per-device **Wake** switch (`off` / `ask` / `on`) in desktop Settings -> Devices. |
| Route table & gate | `packages/server.cpp/src/base/include/pm/server/features.hpp`, `packages/server.cpp/src/node-core/auth/desktop_gate.cpp`, `packages/server.cpp/src/node-core/auth/lan_gate.cpp` | Maps `/v1/wake` (and `/v1/wake/*`) to `RouteGrant::Wake` (`RouteResource::Wake` -> `"wake:<path>"`). Enabled on `node serve` and `llm agent --serve`; disabled on Android (`phone_features().wake = false`). |
| Mount points | `packages/server.cpp/src/node-core/routes/node_serve.cpp`, `packages/server.cpp/src/node-features/agent/node.cpp` | Calls `register_wake_routes(server, require_v1_auth, http_port, lan_port)`. |

### 1.2 Win32 WOL Backend

- **`packages/server.cpp/src/node-features/wake/wake_lan.hpp` & `wake_lan.cpp`**
  - `lan_adapters()`: Uses Win32 `GetAdaptersAddresses` (`iphlpapi.lib`) to enumerate physical LAN IPv4 adapters, excluding virtual/tunnel interfaces (`tailscale`, `wintun`, `wireguard`, `zerotier`, `hyper-v`, `wsl`, `vmware`, `virtualbox`, `loopback`, `bluetooth`, etc.) and CGNAT (`100.64.0.0/10`). Returns `{ name, mac, ip, broadcast, subnet }`.
  - `build_magic()` / `send_magic()`: Builds the standard 102-byte WOL magic packet (`6 × 0xFF` + `16 × MAC`) and sends it via UDP to port `9` (`k_wol_port`) on the requested directed broadcast or all local LAN broadcasts (`255.255.255.255` fallback).
  - `probe_tcp(host, port, timeout_ms)`: Non-blocking TCP connect probe used to confirm the target listener came up.
- **`packages/server.cpp/src/node-features/wake/node_wake.cpp`**
  - `GET /v1/wake`: Returns `{ ok, port, lanPort, interfaces, mac, ip, broadcast, subnet, last }`. Used by Android to cache the computer's MAC/broadcast/subnet while it is awake.
  - `POST /v1/wake`: Body `{ mac?, broadcast?, waitMs? (0..60000), probe? ("host" | "host:port") }`. Sends the magic packet, optionally polls `probe_tcp` until `waitMs`, and returns `{ ok, sent, mac, broadcasts, via, waitMs, waitedMs, state ("sent"|"awake"|"timeout"|"failed"), probe, error? }` (HTTP `504` on timeout). Local probes rewrite the host's LAN IP + HTTP port to `127.0.0.1:<http_port>`; remote probes rewrite the HTTP port to `lanPort` (default `8093`).

### 1.3 Android WOL Client & UI

- **`android/tanit/app/src/main/kotlin/com/polymech/pmimage/chat/DesktopWake.kt`**
  - Caches `{ mac, ip, port, broadcast, subnet }` per `peerId` in `SharedPreferences("tanit_wake")` whenever `pull()` or `status()` receives HTTP 2xx from `GET /v1/wake`.
  - `status()`: Calls `GET /v1/wake` via `DesktopVideo.hopWake(...)` (`up = true`, `granted = true/false`). If unreachable, falls back to TCP probes on the cached LAN IP and saved Tailscale endpoints (`DesktopVideo.wakeEndpoints(...)`).
  - `wake()`: Chooses one of three paths:
    1. **Target node reachable** -> `POST /v1/wake` to the target node.
    2. **Target sleeping & phone on same LAN** -> Phone sends the UDP magic packet directly (`sendLocal`), then polls TCP on LAN + Tailscale endpoints (`wait`).
    3. **Phone on Tailscale only** -> Relays `POST /v1/wake` through another reachable paired computer on the target LAN.
- **`android/tanit/app/src/main/kotlin/com/polymech/pmimage/ui/PeerWake.kt`**
  - Reusable Compose button (`PeerWake`) used in `PairedDeviceActivity`, `WatchActivity`, `VoiceActivity`, `DesktopAudioList`, and `PhoneSharedFolders`.
  - Polls `DesktopWake.status()` every 5 s. Button is disabled (gray) while `alreadyUp == true`, and replaced by a notice when `granted == false`.

### 1.4 Existing Win32 Process Launch & Command Catalog Primitives

Two pieces already exist in the agent server and serve as direct building blocks:

1. **Win32 Tanit GUI Launcher (`packages/server.cpp/src/node-features/agent/node_host.cpp:37-126`)**:
   - `tanit_gui_exe()` resolves `tanit.exe` next to the current executable (`GetModuleFileNameW`) or in `%LOCALAPPDATA%\Microsoft\WindowsApps\tanit.exe`.
   - `spawn_tanit_ui(args)` uses `CreateProcessW` with `CREATE_NEW_PROCESS_GROUP` and waits up to 12 s for `media::cmd_ipc::list_instances()` to register a `ProcessKind::Ui` instance.
   - `send_ui_app_cmd(command, args)` sends `app_cmd` over `cmd_ipc` to an already-running UI instance instead of spawning a duplicate.
2. **Agent Command Catalog (`packages/server.cpp/src/node-features/agent/node_chat.cpp:369-396`, `lan_gate.cpp:96`)**:
   - `GET /v1/chat/commands` returns `media::launcher::chat_commands_catalog_json()`.
   - `POST /v1/chat/commands/run` runs `media::launcher::run_chat_command(id)`.
   - `route_access_resource()` in `lan_gate.cpp:96` already extracts `"command:<id>"` from the JSON body for per-command policy checks.

---

## 2. Why Wake-on-LAN Alone Is Not Enough ("Start Tanit")

When a Windows PC wakes from sleep (or boots with `tanit-cli node serve` running in the background):

1. The **machine** is awake and `node serve` (port `8093` TLS) answers, so Android's `PeerWake` turns gray (`alreadyUp = true`).
2. However, the **Tanit desktop app** (`tanit.exe`) or the **LLM agent** (`tanit-cli llm agent --serve`) may not be running yet.
3. On a developer or multi-install Windows machine, there may be several Tanit installations (`dist\win-x64`, portable folder, installed release). Starting "whatever `tanit.exe` is in `PATH`" is ambiguous and unsafe.

Therefore, **"Start Tanit"** must:
- Live on the **node** (`node serve`, not only `llm agent --serve`), because the node is the always-on listener that survives when the UI and agent are closed.
- Be **bound to the specific Tanit installation** where the owner enabled that permission for that paired device/node.

---

## 3. Design: Installation-Bound "Start Tanit" (Tray Outlet)

### 3.1 Installation Binding (Per Device / Node)

When the desktop owner enables `host.wake` for a paired peer `peer_id` from Settings -> Devices (or CLI/IPC via `apply_pair_edit` in `lan_win.cpp`):

1. **Capture the granting installation**:
   - Resolve the canonical installation directory of the running Tanit binary (`pm::node::wake::resolve_current_install_dir()` via `GetModuleFileNameW` + `std::filesystem::weakly_canonical`).
   - Verify `tanit-cli.exe` exists inside that directory (`resolve_bound_cli_exe`) with strict canonical containment (no UNC paths, no symlink/junction escape).
2. **Persist the binding per peer**:
   - Stored in `<config_dir>/lan/wake-install.json` (`pm::node::wake::bind_peer_install` / `load_peer_install_dir` / `clear_peer_install`, written via `media::fs::atomic_write_json`):
     ```json
     {
       "version": 1,
       "peers": {
         "<peer_id>": {
           "install_dir": "C:\\Users\\zx\\Desktop\\pixlwiz\\pixlwiz\\dist\\win-x64",
           "bound_at": 1766760000
         }
       }
     }
     ```
   - **Owner-only write**: Only `LocalAdmin` (`apply_pair_edit` in `lan_win.cpp`) writes or clears `wake-install.json`. Remote peers can never supply or override `install_dir`.
   - **Revocation / disable**: Setting `wake` to `"off"`, revoking, or forgetting the peer clears its binding automatically.

### 3.2 Win32 Execution Semantics (`tanit-cli.exe tray`)

- **Target process**: `tanit-cli.exe tray` — the session tray outlet (`dist/data/services.json` host), identical to `spawn_tray_host()` in `src/win/settings_services.cpp`.
- **Running check**: `pm::node::wake::tray_is_running()` opens `Local\PolyMech_pm-image_tray_mutex` (read-only, zero side effects).
- **Launch**: `pm::node::wake::start_bound_tray(install_dir, wait_ms)` validates `resolve_bound_cli_exe`, launches `"<install_dir>\tanit-cli.exe" tray` via `CreateProcessW` with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS` and `lpCurrentDirectory = install_dir`, then polls `tray_is_running()` up to `wait_ms` (default `8000`, clamped `0..15000`).
- **Session 0 caveat**: In normal sleep/wake (S3 / Modern Standby), `node serve` runs inside the logged-in user session and `CreateProcessW` launches the tray directly into that session. If `node serve` is ever run as a pre-logon Windows Service (Session 0), tray launch will require a per-user Scheduled Task or `WTSQueryUserToken` + `CreateProcessAsUserW`.

### 3.3 Endpoint Shape (Implemented — Phase 1)

Mounted in `packages/server.cpp/src/node-features/wake/node_wake.cpp` (available on both `node serve` and `llm agent --serve`):

- **`GET /v1/wake`** (read-only):
  - Includes a `tray` status block resolved for the calling peer's bound installation (never leaks local filesystem paths):
    ```json
    {
      "ok": true,
      "tray": {
        "bound": true,
        "running": false,
        "canStart": true
      }
    }
    ```
- **`POST /v1/wake/start`**:
  - Gated by `RouteGrant::Wake` (`host.wake`, operation `"start"`).
  - Body (optional): `{ "waitMs": 8000 }`.
  - Returns `{ ok, state ("started"|"already_running"|"not_bound"|"install_missing"|"timeout"|"failed"), waitedMs, error? }` with HTTP `200`, `409` (`not_bound`), `410` (`install_missing`), `504` (`timeout`), or `500`.

---

## 4. Generalizing to "Run Any Tanit Command" (Android Picker)

Because **"Start Tanit"** is simply a catalogued command executed from the bound installation over an authenticated node endpoint, the same architecture generalizes cleanly to **any Tanit command** with a picker on Android.

### 4.1 Unified Node Command Catalog & Runner

Instead of inventing a second ad-hoc runner, lift the command catalog concept from `node_chat.cpp` (`/v1/chat/commands`, `/v1/chat/commands/run`) to a **node-level** surface mounted by `node serve` (and `llm agent --serve`):

| Endpoint | Grant / Resource | Behavior |
| --- | --- | --- |
| `GET /v1/commands` | Peer holds `host.wake` or `tools.call` (filtered to what this peer is allowed to run) | Returns the curated catalog of commands available for this peer's bound installation, including built-in node commands (`tanit.start`, `tanit.agent.start`, `tanit.settings.open`) and registered Tanit launcher/CLI commands. |
| `POST /v1/commands/run` | Capability check with named resource `command:<id>` (already supported in `lan_gate.cpp:96`) | Executes **only** a catalogued command ID resolved against the peer's bound `install_dir`. Rejects unknown IDs (`404`) and disallowed `command:<id>` (`403`). |

#### Catalog Entry Shape (`GET /v1/commands`)

```json
{
  "ok": true,
  "commands": [
    {
      "id": "tanit.start",
      "title": "Start Tanit",
      "group": "app",
      "kind": "launch",
      "running": false,
      "requiresConfirm": false
    },
    {
      "id": "tanit.agent.start",
      "title": "Start LLM Server",
      "group": "app",
      "kind": "launch",
      "running": true,
      "requiresConfirm": false
    },
    {
      "id": "tanit.cli.library_scan",
      "title": "Scan Library",
      "group": "library",
      "kind": "cli",
      "args": [
        { "name": "mount", "type": "vfs_mount", "required": false }
      ],
      "requiresConfirm": false
    }
  ]
}
```

### 4.2 Execution Rules & Safety Invariants

1. **ID-only dispatch — never raw shell strings**:
   - The phone sends `{ "id": "tanit.start", "args": { ... } }`.
   - The desktop looks up `id` in a server-owned command registry (`CommandSpec`), maps typed `args` into an explicit `argv` vector, and launches `binding.install_dir / spec.binary` via `CreateProcessW` (no `cmd.exe`, no shell interpolation, no user-controlled executable path).
2. **Strict installation confinement**:
   - Every command binary (`tanit.exe`, `tanit-cli.exe`) is resolved relative to the peer's bound `install_dir` and verified with `weakly_canonical` to remain inside `install_dir`.
3. **Per-device & per-command authorization**:
   - Reuses the existing `CapabilityPolicy` / `CapabilityRule` + `command:<id>` resource matching:
     - `host.wake` (`start`) covers `tanit.start` and `tanit.agent.start`.
     - Broader Tanit commands use `tools.call` (or a dedicated `host.commands` capability with allowlist rules like `command:tanit.*`), editable per device in Settings -> Devices (`off` / `ask` / `on` + optional per-command allowlist).
   - `ask` level opens the desktop consent prompt (`mesh_consent_ui_win.hpp`) showing the peer name and command title before execution.
4. **Loopback-only admin binding**:
   - `serve_api_key` remains loopback-only (`desktop_gate.cpp`); remote phones must authenticate with their paired `tn1_…` token over pinned LAN TLS.
5. **Process & output limits**:
   - Short-lived CLI commands run with a bounded timeout and stdout/stderr cap; long-lived launches (`tanit.start`, `tanit.agent.start`) detach with `CREATE_NEW_PROCESS_GROUP` and report startup status via `cmd_ipc` / `bound.json`.

### 4.3 Android Picker UX

- **Entry point (`PeerWake.kt` / `PairedDeviceActivity.kt`)**:
  - When the computer is **sleeping** (`!alreadyUp`): show **Wake Up** (existing WOL flow).
  - When the computer is **awake** (`alreadyUp`):
    - If `tanit.running == false` and `tanit.canStart == true`, show a primary **"Start Tanit"** button right beside/replacing the disabled Wake button.
    - Offer a **"Commands…"** action (icon or button) that fetches `GET /v1/commands` and opens a Material 3 bottom-sheet picker grouped by category (`App`, `Library`, `Tools`, etc.).
- **Flow**:
  1. Tap a command in the picker (e.g., **Start Tanit**, **Start LLM Server**, or any registered Tanit CLI command).
  2. If the command declares typed `args` (like a VFS mount or preset), show a compact inline parameter form using existing pickers.
  3. `POST /v1/commands/run` over the paired TLS client (`DesktopVideo` / `DesktopWake` transport).
  4. Show inline progress + result (`Started`, `Already running`, `Waiting for desktop approval…` on `EASK`, or error).

---

## 5. Phased Implementation Plan

1. **Phase 1 — Installation binding on peer grants (`packages/server.cpp`)**:
   - Add pure value type `InstallBinding { install_dir, ui_exe, cli_exe }` and helper `resolve_current_install_binding()`.
   - Record `InstallBinding` on the peer's `host.wake` rule when enabled via `owner_methods.cpp` / `PairStore::set_wake`.
   - Add `pm::node::launch_bound_tanit(const InstallBinding&, LaunchTarget)` with canonical path confinement and `cmd_ipc` deduplication.
   - Add `tanit` status fields to `GET /v1/wake` and add `POST /v1/wake/start` in `node_wake.cpp`.
2. **Phase 2 — Android "Start Tanit" (`android/tanit`)**:
   - Extend `DesktopWake.Status` with `tanitBound`, `tanitRunning`, `canStartTanit` from `GET /v1/wake`.
   - Add `DesktopWake.startTanit(profileDir, peerId)` calling `POST /v1/wake/start`.
   - Update `PeerWake.kt` to offer **Start Tanit** when the host is awake and Tanit UI is not running.
3. **Phase 3 — General Tanit Command Catalog & Android Picker**:
   - Introduce a node-level `CommandRegistry` (seeded with `tanit.start`, `tanit.agent.start`, plus curated launcher/CLI commands) mounted at `GET /v1/commands` and `POST /v1/commands/run`.
   - Enforce `command:<id>` capability rules and `ask` consent prompts.
   - Add the Android command picker bottom sheet in `PairedDeviceActivity` / `PeerWake`.
   - Add pure unit tests (path confinement, command ID/arg validation, grant evaluation) and orchestrator smoke tests (`test-node-serve.mjs`).
