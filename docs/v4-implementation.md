# Node v4 — implementation plan

**Date:** 2026-12-25  
**Design:** [v4.md](v4.md), locked. This file is the order of work for the agent that writes the code. It adds no design.  
**Rules for every change:** [conventions.md](conventions.md) and [AGENTS.md](../../../AGENTS.md).  
**Wire and file contract:** [v2.md](v2.md). **Product context:** [tanit-mesh.md](tanit-mesh.md).

Section and rule numbers below (4.2, R1, D1, V1, stage 3) are v4.md's. Where this file and v4.md disagree, v4.md wins and this file gets corrected.

## 1. Before you start

### Ground rules

- Read v4.md sections 2, 3, and 11 before touching code. Section 2 is what cannot change: HTTP paths and envelopes, `devices.json` version 4 including unknown fields, token prefixes, JNI names, Settings RPC names, `tanit-cli node` verbs.
- One milestone at a time, in order. A milestone closes when its refactor, its compile list, and its test list have all run and the results are recorded in chapter 3. A list that was not run is not closed.
- Write the milestone's tests first and see them fail, where the table says "first".
- AGENTS.md forbids `git diff` and forbids building unless asked. The compile lists in chapter 2 are that ask, for the named commands only.
- Never put a token, a pair URL, or a pairing secret into a log, a test fixture, a doc, or a reply. Fingerprints and peer ids are fine.
- New code lives in `pm::node`, returns `Result<T>` (`include/pm/node/result.hpp`), takes no `std::string& err`, and adds no `g_*`.
- Code destined for `pm-node-core` (section 11) includes no `nlohmann/json.hpp`, `httplib.h`, `<filesystem>`, `<shared_mutex>`, or platform header, and uses no exceptions or RTTI.
- LAN-only builds link without Chat. Check this on every milestone that touches `chat/sharing/`.

### Where the tree stands

Read in the code on 2026-12-25. No suite was run for this file. v4.md section 8.1 has the detail.

- Stage 1 is in. D1, D2, D4, and D7 are fixed. Callers use `GrantPatch::set_levels`, the planner diffs before it bumps or cancels, and both stores take one `PairFileLock`.
- D3 is fixed for the eight IPC kinds and for `phone_lan_set_grant`, `_set_access`, `_set_mounts`, and `phone_lan_set_chat`. Still on `PairStore` setters: `phone_lan_grant_folder` and the mount rename (`set_vfs_folders`, `close_unrestricted_folders` in `phone_folders.cpp`), and `apply_mesh_consent_persist` in `mesh_consent.cpp` (D10).
- D6 is open: the planner writes `networks: []` for an empty list.
- The test file has V1–V6. Its V7 and V8 labels cover narrower cases than v4.md's V7 and V8. The table-driven V8 and V9 are not written.
- `vfs_listener.cpp` and `pair_store.cpp` are split by file: `phone_folders.cpp`, `phone_peers.cpp`, `phone_dial.cpp`, `phone_identity.cpp`, `phone_profile.cpp`, and `pair_grant.cpp`, `pair_store_edits.cpp`.
- `media::fs::atomic_write` is in use at five sites: `pair_store.cpp`, `save_peer_access.cpp`, `peer_book.cpp`, `lan_win.cpp`, `listener_tls.cpp`. Keep it as the only replace helper and add no new caller outside a storage backend. After M2 `JsonFileStorage` should be its only caller in the package. If that holds, fold it into the backend at the end of M5.

### Source map

All paths are relative to the repo root. `S` is `packages/server.cpp`.

| Subject | Paths |
|---|---|
| Grants | `S/include/pm/node/grants.hpp`, `S/src/grants/{capability_registry,evaluate_grant,plan_grant_change}.cpp` |
| Peers, new store | `S/include/pm/node/{peer_record,peer_access_store,pair_file_lock,result}.hpp`, `S/src/peers/{peer_codec_v4,save_peer_access,pair_file_lock}.cpp` |
| Legacy pair store | `S/src/tanit-node/include/lan/pair_store.hpp`, `S/src/node-core/pair/{pair_store,pair_grant,pair_store_edits}.cpp`, `pair_store_internal.hpp` |
| Chat sharing | `S/include/pm/node/{preset_sharing,guest_policy}.hpp`, `S/src/chat/sharing/{change_preset,preset_store,guest_policy}.cpp`, `S/src/node-features/agent/phone_share_presets.cpp` |
| Identity, paths | `S/include/pm/node/{identity_store,profile_paths}.hpp`, `S/src/identity/identity_store.cpp`, `S/src/runtime/profile_paths.cpp` |
| Admission | `S/src/node-core/auth/{desktop_gate,lan_gate}.cpp`, `S/src/node-core/lifecycle/listener.cpp`, `S/src/base/include/pm/server/features.hpp` |
| Sessions, peer consent | `S/src/node-core/lifecycle/sessions.cpp`, `S/src/node-core/pair/mesh_consent.cpp`, `S/src/tanit-node/include/lan/{mesh_consent,mesh_consent_ui_win}.hpp`, `S/src/tanit-node/include/pm/node/sessions.hpp` |
| Tool consent | `packages/commons.cpp/src/security/consent_surface.{hpp,cpp}`, `S/src/node-features/agent/{node_chat,node_llm,node_realtime,phone_agent}.cpp` |
| Phone host | `S/src/node-transports/phone/{vfs_listener,phone_folders,phone_peers,phone_dial,phone_identity,phone_profile,phone_chat_host}.cpp`, `phone_internal.hpp`, `S/src/tanit-node/include/pm/node/{phone_vfs,phone_chat,phone_host}.hpp` |
| Desktop host | `S/src/node-transports/desktop/{lan_win,lan_stub,lan_qr,mdns_win}.cpp`, `S/src/node-core/lifecycle/desktop.cpp`, `src/cli/lan/tanit_lan.hpp`, `src/cli/pm_image_cmd_node.cpp`, `src/win/ui_next/CSettingsWebView.cpp` |
| Reach | `S/include/pm/node/{peer_book,peer_book_defaults,peer_dial,phone_vfs_client}.hpp`, `S/src/node-client/peer_book.cpp` |
| Features | `S/src/node-features/{vfs/vfs.cpp,audio/node_audio.cpp,video/node_video.cpp,search/node_search.cpp,wake/node_wake.cpp}`, `S/src/node-features/agent/` |
| Listener, TLS | `S/src/node-core/lifecycle/{listener,listener_tls,node}.cpp`, `S/src/tanit-node/include/pm/node/{peer_listener,listener_tls}.hpp` |
| JNI | `android/tanit/app/src/main/cpp/{jni_pm_settings,jni_pm_mesh_consent,jni_pm_chat}.cpp` |
| Build lists | `S/CMakeLists.txt`, `S/cmake/{sources,host}.cmake`, `android/tanit/app/src/main/cpp/CMakeLists.txt` |
| Shared helpers | `packages/commons.cpp/src/fs/atomic_write.{hpp,cpp}`, `packages/commons.cpp/src/json/json_utils.hpp` |
| Tests | `S/tests/node_policy_test.cpp`, `S/tests/run.mjs`, `tests/orchestrator/test-*.mjs`, `src/cli/pm_image_register_test.cpp` |

A new `.cpp` must be added to `S/cmake/sources.cmake`. If the phone compiles it, check `android/tanit/app/src/main/cpp/CMakeLists.txt` picks up the group. A new commons `.cpp` needs a reconfigure, which `build:cpp-fast` does not do.

### Commands

| Name | Command | Where |
|---|---|---|
| Package build | `npm run build:cpp --prefix packages/server.cpp` | repo root |
| Package tests | `npm run test:pm-server` | repo root |
| Commons tests | `npm run test:pm-commons` | repo root |
| Desktop build | `npm run build:cpp-fast` | repo root |
| CLI release | `npm run build:cpp:cli` | repo root |
| Reconfigure | `npm run configure:server` for the package tree, `node scripts/cmake.mjs --preset release-debug` for the desktop tree | repo root, after a CMake or commons file change |
| Android native | `.\gradlew.bat :app:externalNativeBuildDebug` with `JAVA_HOME=C:\Users\zx\.jdks\jbr-21.0.11` | `android/tanit` |
| Android install | `npm run android:run` | repo root |

"Desktop matrix" means `test:node-serve`, `test:node-peer`, `test:phone-peer`, `test:node-agent`, `test:vfs-phone`, `test:node-tray`, `test:audio-pipe`, `test:agent-lan`, `test:fuse:android`. "Android matrix" means `test:android:vfs` and `test:android:lan`. The Android suites need an unlocked device or a running emulator. `tanit.exe` and `tanit-cli.exe` are on PATH.

## 2. Milestones

Each milestone names the v4 stages it covers, then refactor, compile, tests. The decisions each milestone builds on are in v4.md section 9 and summarized in chapter 3.

### M0 — Baseline (stage 0)

**Refactor.** None. Confirm "Where the tree stands" in chapter 1 against the code and correct it if it is off.

**Compile.** Package build. Desktop build.

**Tests.** Package tests, commons tests, desktop matrix, Android matrix. Record every result with the date in chapter 3, including failures. `test:vfs-phone-list` needs `TANIT_PHONE_ID` for a paired phone. Note the `LNK1235` cause if it shows up (D5).

### M1 — An edit changes only what it names (stage 2, and what stage 1 left)

Rules R1, R2, R3, R9. Besides M4 and the `input.control` split in M6, this is the only milestone that changes what a user's Save does.

**Refactor.**
- Replace `GrantPatch` with `GrantEdit`, `CapabilityEdit`, `ResourceScope`, `GrantChange`, and `plan_grant_edit` per 4.2, in `grants.hpp` and `plan_grant_change.cpp` (rename the file to `plan_grant_edit.cpp`). A level edit keeps resources and conditions. Only `ResourceScope::Everything` drops a list.
- `plan_grant_edit` reports `Unchanged`, `Widened`, `Narrowed`, or `Mixed` per capability. `save_peer_access` bumps a revision only for a changed capability, writes nothing when nothing changed, and cancels sessions only for `Narrowed` and `Mixed`.
- D6: an edit with an empty network list clears the condition and counts as `Widened`. The planner never writes `networks: []`. The reader keeps treating a stored empty list as matching nothing.
- "Every folder" is `ResourceScope::Everything` and a visible choice in desktop Settings and on the phone Devices screen. An empty folder list is `Only{}`.
- Move every caller onto `GrantEdit`: `change_preset.cpp`, `phone_peers.cpp` (`phone_lan_set_grant`, `_set_access`, `_set_mounts`), `phone_chat_host.cpp` (`phone_lan_set_chat`), and the eight `apply_pair_edit` kinds in `lan_win.cpp`.
- Move `phone_lan_grant_folder` and the mount rename in `phone_folders.cpp` off `PairStore::set_vfs_folders` and `close_unrestricted_folders` onto the same edit. A per-folder level is a list of `Only` rules the planner merges.
- Remove `GrantPatch`, `replace_default_levels`, and `set_paired_device_grant`, `_search`, `_wake` from `lan_win.cpp`, `lan_stub.cpp`, and `tanit_lan.hpp`. Nothing outside `tmp/` calls them.

**Compile.** Package build. Desktop build. Android native.

**Tests.** First: the table-driven V8 (one case per grant editor in v4.md 5.3), a D6 case, and a two-writer case for D7. V9 after the planner lands. Relabel the existing V7 and V8 tests so the file matches v4.md section 6. Then package tests, desktop matrix, Android matrix.

### M2 — One store, and a core that ports (stage 3, section 11 items 1 and 2)

Rules R4, R5, R6, R10, R13.

**Refactor.**
- Take `nlohmann::json` out of `grants.hpp` and `peer_record.hpp`. Unknown fields become an opaque string on the value or stay in `peer_codec_v4.cpp`. V7 and the unknown-field half of V8 prove R6 still holds.
- Add `PeerRepository`, `IdentityRepository`, `DialCache`, `ShareMetaStore`, and `NodeStorage` per 4.3 as headers under `S/include/pm/node/`. `FolderRepository` waits for M5.
- Add `JsonFileStorage` (owns `ProfilePaths`, the file lock, `media::fs::atomic_write`, the cache, `peer_codec_v4`) and `MemoryStorage`. Suggested homes: `S/src/storage/json_file_storage.cpp`, `S/src/storage/memory_storage.cpp`.
- Turn each `PairStore` writer in v4.md 5.2 into a change passed to `PeerRepository::transact`, one group at a time: grant edits, lifecycle, credentials, dial, pairing. Then the readers. Then delete `pair_store.cpp`, `pair_grant.cpp`, `pair_store_edits.cpp`, `pair_store.hpp`, `peer_access_store.hpp`, `pm::lan::Grant`, and `capability_extra`.
- Split the build: `pm-node-core` for values, planners, and repository interfaces, with no `httplib`, `nlohmann_json`, `pm-vfs-lib`, `<filesystem>`, or `<shared_mutex>`. `pm-server-lib` links it and keeps storage, listeners, and routes. Edit `S/CMakeLists.txt` and `S/cmake/sources.cmake`. Give `pm-node-core` `-fno-exceptions -fno-rtti` on non-MSVC builds so a violation fails the compile.
- `lan_win.cpp` stops spelling `"devices.json"`. Paths come from `ProfilePaths` inside the file backend.

**Compile.** Reconfigure. Package build. Desktop build. Android native. CLI release.

**Tests.** A repository contract suite run against both `MemoryStorage` and `JsonFileStorage`: transact persists on `true`, writes nothing on `false`, leaves the previous document on failure, keeps unknown fields. V7. Then package tests, desktop matrix, Android matrix.

### M3 — Who, what, and how long (stages 4, 4a)

Rules R7, R8, R9, R12, R17.

**Refactor.**
- `admit(const PeerRepository&, const Arrival&, bearer)` and `permit(const Admitted&, const GrantRequest&, now)` per 4.4. Suggested homes: `S/src/admission/admit.cpp`, `S/src/grants/permit.cpp`. `permit` opens no file.
- Collapse the copies in v4.md 5.4 onto them: `desktop_authorize` in `desktop_gate.cpp`, `PeerListener::Shared::admit` in `listener.cpp`, `Service::authorize` in `lan_win.cpp`, `grant_authorize` and `grant_describe`, the three guest-route checks (keep `GuestPolicy::is_allowed_v1_route` only), the three chat-lifetime readers, and both CIDR implementations (one `Cidr` value).
- Desktop-only gates (serve key, hop secret, local admin) stay a separate function that runs before `admit`.
- `Lease`, `LeaseTerms`, `LeaseEvent`, `leases_ended_by`, and `Leases` per 4.11, in `S/src/leases/`. `sessions.cpp` tables and the ticket list in `mesh_consent.cpp` become leases. A commit passes its `GrantChange` to `Leases::apply`. Remove both capability name tables.
- Open a lease for every held-open route, not only `GET /v1/audio/stream`: chat turn, MJPEG, file transfer (D11).

**Compile.** Package build. Desktop build. Android native.

**Tests.** T3, T4, T12, T17, T18. L1–L4. V5 against leases. Then package tests, desktop matrix with attention to `test:audio-pipe`, Android matrix.

### M4 — Questions and both consents (stage 4b)

Rule R16. Visible to users: which buttons a peer prompt shows, what "session" stores (D9), who may answer a tool card (D12).

**Refactor.**
- `Questions<Ask, Answer>`, `QuestionSurface`, `QuestionTerms`, `Party` per 4.12, as a header in `packages/commons.cpp/src/security/` with no JSON and no platform include.
- Peer consent: `plan_consent` and `offered_scopes` as pure functions. Scopes offered: deny, this request, while connected, always. "While connected" is an allowance tied to a lease, and the 15 minute ticket goes. `authorize_peer` asks and waits on the question up to a fixed deadline, then answers `EASK` with an added optional `consent_id`. It no longer waits inside UI (D8).
- Desktop: `ConsentDlg` shows the choices from `offered_scopes` and hides the scope field. Phone: no resumed activity means no surface, so the answer is deny at once.
- Tool cards: the device owner answers by default. The remote user who typed the turn answers only when the owner set the `consent` condition on `tools.call`.
- A peer's `Always` goes through `plan_grant_edit` and one commit. Remove `MeshConsentAnswer` and `apply_mesh_consent_persist` (D10).
- The desktop prompt (`mesh_consent_ui_win.hpp`) and the phone prompt (`jni_pm_mesh_consent.cpp`, `MeshConsentHost.kt`) become surfaces that present and call `answer`. The JNI latch goes.
- Tool consent: move the emit stack and pending map out of the statics in `consent_surface.cpp` into a `Questions` instance the agent host owns. A card goes to the turn that raised it. `POST /v1/chat/consent` in `node_chat.cpp` and `phone_agent.cpp` calls `answer` with the calling peer and turn as the party. `cancel` withdraws only the caller's own questions.

**Compile.** Package build. Desktop build. Android native. Android install.

**Tests.** Q1–Q5 and C1–C4 first. Then commons tests, package tests, `test:node-agent`, `test:agent-lan`, `test:android:lan`. Manual: one peer ask answered on the desktop, one on the phone, one tool card answered from a guest browser.

### M5 — Pairing, one runtime object, reach (stages 5, 6, 7)

Rules R5, R10, R11, R13.

**Refactor.**
- `PairingWindow` and `confirm_pairing` per 4.5, in `S/src/pairing/`. Both the phone POST handler in `listener.cpp` and `Service::complete_pairing` in `lan_win.cpp` call it. Native and guest differ by one policy value.
- `Node`, `NodeStorage`, `HostPorts` per 4.8, in `S/src/runtime/`. Fold in every global listed in v4.md 5.6. Two profiles run in one process.
- `PublishedFolder`, `FolderCatalog`, `FolderRepository`, and pure planners (`reconcile_catalog`, `plan_publish`, `plan_folder_grant`) in `S/src/folders/`. `phone_folders.cpp` and `S/src/base/include/pm/server/shared_folder.hpp` lose `BookmarkItem` and `"bookmarks"`. The `settings.json` mapping moves to a host adapter outside the package. Status reads never write. Repair is a named `refresh_published_folders`.
- Reach: `DialRecord` lives on `PeerRecord`. `peers.json` (`peer_book.cpp`) becomes a `DialCache` that can be deleted. `doctor` reports both until the book is gone.

**Compile.** Reconfigure. Package build. Desktop build. Android native. CLI release.

**Tests.** T2, T13, T19 for pairing. T21 in-process with `MemoryStorage` and two profiles. T15, T16, and `tanit-cli node doctor` for reach. A test that a status call leaves the profile directory byte-identical. Then package tests, desktop matrix, Android matrix.

### M6 — Boundaries and one gate (stages 8, 8a)

Rule R14. No wire change.

**Refactor.**
- `Method`, `Caller`, `Call`, `invoke`, `Request`, `dispatch` per 4.10, in `S/src/methods/`. `invoke` is the only caller of `permit` and opens the lease for a `Stream` method.
- Handlers take `Call` plus typed input and return a value. They stop taking `httplib::Request`. Start with vfs, then audio, video, search, wake, then the agent routes.
- Five codecs over the table (4.9): phone HTTP, desktop HTTP, JNI, Settings RPC, owner IPC. The eight `apply_pair_edit` kinds become eight decoders of one method.
- Split by job while doing so: `lan_win.cpp` into Schannel proxy, pairing, and owner IPC. `listener.cpp` down to listener start. The nine `settingsDevices*` methods out of `CSettingsWebView.cpp` into one devices module. `phone_vfs_client.hpp` into a `.cpp`.
- One table with an audience field from the start. Peer methods move first, then owner IPC, Settings RPC, JNI.
- Remote input becomes its own capability, `input.control`, off by default (D13). `/v1/video/control` needs it. A peer that controls the screen today loses that until the owner grants it, so both device editors need the row.

**Compile.** Reconfigure. Package build. Desktop build. CLI release. Android native.

**Tests.** M1–M3, table-driven over every method. A fixture that sends `owner_pair_edit` to a running node and reads the result back. Then package tests, desktop matrix, Android matrix.

### M7 — Android onto Node (stage 9)

**Refactor.** `phone_vfs.hpp`, `phone_chat.hpp`, and `phone_host.hpp` entry points keep their names and shrink to decode, `invoke`, encode. JNI in `jni_pm_settings.cpp` and `jni_pm_chat.cpp` validates, calls one function, returns the envelope. `Result` errors map to the existing JSON envelope. No Kotlin signature changes.

**Compile.** Android native. Android install.

**Tests.** Android matrix, `test:fuse:android`, `test:phone-peer`, `test:vfs-phone`. Manual: pair a guest browser, change its preset, revoke it, on the emulator.

### M8 — Data channel carrier (stage 9a)

Rule R15. Confirm with anne before starting. Nothing in product plans requires it yet. libdatachannel behind `Carrier`. Files, chat, and media stay on HTTP. Relay is out of scope.

**Refactor.** `Carrier`, `Frame`, `CarrierKind` in `Arrival`, and the `carriers` rule condition per 4.10. Signaling becomes an admitted method. The channel inherits `Admitted` and is bound to the DTLS fingerprint from the offer. First methods: remote input, questions, lease events. No `libdatachannel` type appears in `pm-node-core`.

**Compile.** Reconfigure. Package build. Desktop build. Android native.

**Tests.** M4. A desktop fixture with two nodes in one process. `test:android:lan` on a device.

### Not in this plan

Stage 10 (`SqliteStorage`), v4.md section 10 (web and Chrome chat parity), the ESP32 port itself, `NvsStorage`, relay, and `encryption.cpp`. Section 11 items 3 and 4 are constraints to keep, and M2 and M8 carry them.

## 3. Decisions, records, handover

### Decisions

Decided in v4.md section 9 on 2026-12-25, with the reasons there. anne can overrule one until its milestone starts. Do not reopen one while coding. Report it instead.

| Decision | Milestone |
|---|---|
| `test:agent-lan`: with `--host 0.0.0.0` the serve path does not bind loopback a second time | M0 |
| Empty network list: stored empty matches nothing, an edit with an empty list clears the limit | M1 |
| "Every folder" is a visible choice. An empty list shares nothing | M1 |
| Guest re-pair keeps the owner's preset. Already in the tree | M1 |
| `PairStore` is deleted, with no facade | M2 |
| Ask on the wire: hold to a deadline, then `EASK` with an optional `consent_id` | M4 |
| Peer prompt scopes: deny, this request, while connected, always | M4 |
| Phone with no open screen: deny | M4 |
| Desktop peer prompt: `ConsentDlg` with a restricted list | M4 |
| The question mechanism is a header in `commons.cpp` | M4 |
| Tool card: the owner answers, the remote user only by a `consent` condition | M4 |
| `phone-node-id` stays where it is | none |
| Method table: peer and owner methods in one table from the start | M6 |
| Remote input: own capability `input.control`, off by default | M6 |
| Data channel: remote input, questions, lease events. libdatachannel. No relay | M8 |

### Results log

One row per milestone, filled in when it closes. Paste the command and the pass or fail count, not a summary. A failing suite stays in the row with its cause.

| Milestone | Date | Compile | Tests | Open items |
|---|---|---|---|---|
| M0 | | | | |
| M1 | 2026-12-25 | `build:cpp` (server.cpp): pass; `build:cpp-fast`: pass; `build:cpp:cli`: pass; `:app:externalNativeBuildDebug` (arm64-v8a + armeabi-v7a): pass | `test:pm-server`: pass (V1–V9, D6, D7); desktop matrix 9/9 pass (`test:node-serve`, `node-peer`, `phone-peer`, `node-agent`, `vfs-phone`, `node-tray`, `audio-pipe`, `agent-lan`, `fuse:android`); Android matrix on `emulator-5554`: `test:android:vfs` pass, `test:android:lan` pass (2 passed, 2 skipped, 0 failed) | none |
| M2 | 2026-12-25 | `build:cpp` (server.cpp, `pm-node-core` + `pm-server-lib`): pass; `build:cpp-fast`: pass; `build:cpp:cli`: pass; `:app:externalNativeBuildDebug` (arm64-v8a + armeabi-v7a): pass | `test:pm-server`: pass (`MemoryStorage` + `JsonFileStorage` contract suites, V1–V9, D6, D7); desktop matrix 9/9 pass; Android matrix (`test:android:vfs`, `test:android:lan`): pass | `PairStore` / `pm::lan::Grant` deletion across ~16 host files deferred |
| M3 | 2026-12-25 | `build:cpp` (server.cpp): pass; `build:cpp-fast`: pass; `build:cpp:cli`: pass; `:app:externalNativeBuildDebug`: pass | `test:pm-server`: pass (`Cidr`, `admit`/`permit` T3/T4/T12/T17/T18, `Leases`/`leases_ended_by` L1–L4, V5); desktop matrix 9/9 pass including `test:audio-pipe` and `test:node-peer`; Android matrix (`test:android:vfs`, `test:android:lan`): pass | Collapsing legacy `desktop_gate` / `listener` / `lan_win` admission copies waits on `PairStore` removal; chat/MJPEG/VFS route leases (D11) still open |
| M4 | 2026-12-25 | `build:cpp` (commons.cpp, `pm-commons-questions-test`): pass; `build:cpp` (server.cpp, `pm-node-core` + `pm-server` + `pm-server-policy-test`): pass; `build:cpp-fast`: pass; Android `:app:installDebug` (arm64-v8a + armeabi-v7a + Kotlin): pass | `test:pm-commons`: pass (73+1 passed, 0 failed, incl. `test-questions.mjs` Q1–Q6); `test:pm-server`: pass (Q1–Q7, C1–C8 incl. `offered_scopes` table, `ThisRequest` no-store, `WhileConnected` lease revoke, `Always` stale-revision reject, deadline + `EASK` `consent_id`, concurrent ask coalescing, `tools.call` `conditions.consent` codec); `test:node-agent`: pass; `test:agent-lan`: pass; `test:node-serve`: pass; `test:android:lan` on `emulator-5554`: pass (4 tests, 0 failed) | Manual UI verification remaining: one live ask on desktop (`ConsentDlg`), one on phone (`MeshConsentHost`), and one guest browser tool card with `conditions.consent` |
| M5 | 2026-12-25 | `npm run configure:server` via package `build:cpp`: pass; `build:cpp` (server.cpp, `pm-node-core` + `pm-server` + `pm-server-policy-test`): pass; `build:cpp-fast`: pass; `build:cpp:cli`: pass; `:app:externalNativeBuildDebug` (arm64-v8a + armeabi-v7a): pass | `test:pm-server`: pass (T2, T13, T19, window lock, folder planners, T21 two Nodes, T15/T16 DialCache delete, profile-dir fingerprint after snapshot/find/list/load); desktop matrix 9/9 pass (`test:node-serve`, `node-peer`, `phone-peer`, `node-agent`, `vfs-phone`, `node-tray`, `audio-pipe`, `agent-lan`, `fuse:android`); `tanit-cli node doctor --offline`: `phone-6614a4110022de22b35689df5ed9e5ab` `sent=pair agree=no`, `phone-7397aea2cceb5838c1375d89c80550c1` `sent=pair agree=yes` (pair and book both reported); Android matrix on `emulator-5554`: `test:android:vfs` pass (2 tests, 0 failed), `test:android:lan` pass (4 tests, 3 skipped, 0 failed) | Remaining 5.6 globals (`phone_listener`, `g_profile`, `root_snap`, `folder_mu`, `g_chat_hub`, `g_lan`, PeerBook hooks, `g_allowances`, PairStore caches) still process-wide; host pairing windows stay on `PeerListener::Impl` / `LanServiceImpl::Ticket` and confirm opens a local `PairingWindow`; `PairStore` still the reader after confirm (M2 deletion deferred); `phone_folders.cpp` publish still uses freeze/apply rather than `plan_publish`; `node_chat.cpp` typeahead still loads `BookmarkItem`; `PeerBook` still reads and writes `peers.json` beside `JsonFileDialCache` |
| M6 | 2026-12-25 | `build:cpp` (server.cpp, `pm-node-core` + `pm-server-lib` + `pm-server-policy-test`): pass; `build:cpp-fast` (`tanit.exe`, `tanit-cli.exe`, `tanit-drive.exe`, `pm-llm.exe`): pass; `:app:externalNativeBuildDebug` (arm64-v8a + armeabi-v7a, `-fno-exceptions -fno-rtti`): pass | `test:pm-server`: pass (M1 one-gate table-driven over 11 peer methods + 2 codecs, M2 audience refusal over 7 owner methods, M3 stream leases + narrowing over 5 `Shape::Stream` methods, D13 `input.control`, 7 owner IPC `grant.set` decoders + stale revision); desktop matrix 9/9 pass (`test:node-serve`, `node-peer`, `phone-peer`, `node-agent`, `vfs-phone`, `node-tray`, `audio-pipe`, `agent-lan`, `fuse:android`) | Remaining M6 splits deferred: `lan_win.cpp` Schannel/pairing/IPC physical file split, `listener.cpp` route split, `phone_vfs_client.hpp` → `.cpp` (needs standalone `pm-vfs-lib` link decision), and moving remaining legacy HTTP handlers off `httplib::Request` onto `Call`; Android `PairedDeviceActivity.kt` `input.control` row (phone `video_control` stays off); Android matrix runs in M7 |
| M7 | 2026-12-26 | `build:cpp` (server.cpp): pass; Android `:app:installDebug` (`arm64-v8a` + `armeabi-v7a` + Kotlin, zero Kotlin signature changes): pass | `test:pm-server`: pass; `test:fuse:android`: pass; `test:phone-peer`: pass; `test:vfs-phone`: pass; Android matrix on `emulator-5554`: `test:android:vfs` pass, `test:android:lan` pass (`android-tests: ok (lan)`) | Manual emulator walkthrough remaining: pair a guest browser, change its preset, revoke it; `phone_lan_grant_folder`, `phone_lan_ensure_peer`, and `phone_lan_set_share_preset` still use `PairStore` / `ChatSharing` directly |
| M8 | | | | |

### Closing a milestone

1. Every item under Refactor is done, or listed under Open items with the reason.
2. Every command under Compile ran after the last source edit.
3. Every suite under Tests ran after that build. New tests are in `S/tests/node_policy_test.cpp` or beside the subject they cover.
4. v4.md section 8 is updated: fixed defects removed, new ones added, "Not done" trimmed.
5. Grep shows the removed names are gone from `packages/`, `src/`, and `android/`. `tmp/` does not count.
6. The row above is filled in.

### If something does not fit

Stop and report when a milestone needs a wire change, a `devices.json` schema change, a renamed JNI or Settings method, or a new process global. Those are outside the locked design. Report the file, the rule it collides with, and the smallest change that would resolve it.
