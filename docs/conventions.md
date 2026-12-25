# Tanit Node conventions

Review guide for new and extracted C++ in the node package, phone JNI hosts, and Settings devices RPC. `AGENTS.md` carries the sticky subset. Keep existing wire keys, profile formats, JNI names, Settings method names, and exported entry points. Apply these conventions where a responsibility moves. Do not rename a live file in place before that file has one job.

Reads with [Tanit-Node-v3-Structure.md](../../../tmp/Tanit-Node-v3-Structure.md) for layout, [v2.md](v2.md) for the live contract, and [v3.md](v3.md) for the inventory. New names follow this file and the structure plan. v3 section 18.2 is the earlier naming sketch.

## Name the promise a caller can rely on

Use `PascalCase` for types and `snake_case` for functions, fields and files. Write one sentence explaining what the caller gets and what can change. If the best description of a getter includes “and repairs saved grants”, extract that repair first.

| Intent | Verb | Example | Contract |
| --- | --- | --- | --- |
| Read held state | `snapshot`, `find` | `folders.snapshot()` | No persistent writes. Owns the returned contents. |
| Read from storage | `load` | `store.load_peer(id)` | May perform I/O. Migration is a named step. |
| Evaluate a rule | `evaluate` | `evaluate_grant(grant, request)` | Returns a decision, preserving Ask and Unsupported |
| Prepare a change | `plan` | `plan_mount_changes(current, edit)` | Returns proposed changes without applying them |
| Persist a change | `save`, `commit` | `save_peer_access(edit)` | Owns revision checking and the outcome of the save |
| Convert a value | `encode` | `encode_peer_reply(summary)` | No profile lookup, store access or listener lock |
| Repair published state | `refresh` | `refresh_published_folders()` | Named write. Runs at init and on settings change. |

Status, LAN state, peer replies, listings, and encode stay read-only. A first listing after install may show in-memory defaults. Creating a missing catalog or `phone-node-id` is a named write at profile or listener start.

Use `is_` and `has_` for genuine two-way questions. A four-way decision deserves a result type. Distinguish a saved `PeerRecord`, an outbound `DialRecord` and a displayed `PeerSummary`. Keep the direction visible when naming fields, especially what we grant a peer versus how we reach it.

Keep platform prefixes on compatibility functions. Inside the package, `phone` or `desktop` names a genuine platform difference. No new `g_*`. Pass a profile runtime by reference.

## Make the call site explain the change

- `Options` configures an operation. Defaults apply to omitted options.
- `Patch` describes a partial update. Omitted fields keep their saved values.
- `replace_…` supplies the complete value for the named scope. Validate completeness before saving.

For example, `replace_networks({})` deliberately clears the network list on a peer-bound editor. A patch with no networks field preserves it. Keep those different meanings explicit in tests.

For a preset selection, keep the request this narrow.

```cpp
return chat_sharing.change_preset({
    .peer_id = selected.id,
    .expected_revision = selected.revision,
    .preset_id = choice.id,
});
```

Use designated initializers in C++20 targets. Accept one named edit type per operation. Avoid interchangeable positional strings and Boolean overloads.

One Save has one owner. Decode at the JNI, Settings, or IPC boundary. Plan over values. Commit through `save_peer_access`. Notify affected sessions. Encode the existing reply. Do not chain independently committing setters. Keep the revision from the edit view. A revision freshly fetched at Save cannot detect changes since the dialog opened.

Keep permissions capability-generic (`CapabilityPolicy`, `CapabilityRule`, `ResourceRef`, one registry table). Do not add new per-capability `audio=` / `video=` parameters, `*_revision` ints, or `set_<cap>()` setters; project legacy flat keys only at external JSON boundaries.

Reuse `media::fs::atomic_write` for profile files. Do not add a second replace helper.

## Organize by the code a maintainer needs together

- Keep related model, codec, storage and tests easy to find. Start with `peers/peer_codec_v4.cpp`, `peers/peer_store.cpp` and matching tests. Reserve public headers for callers outside the module.
- Group by subject: `peers/`, `grants/`, `pairing/`, `admission/`, `folders/`, `chat/sharing/`, `client/`, `runtime/`, `transport/`, `host/`. Inside a subject, data files know paths and JSON. Logic functions decide over values and open no files.
- Keep shared calculations independently testable. Let one named operation coordinate a save. Put JSON decoding and response formatting at the corresponding boundary.
- Match a directory, namespace and build target when a component has a real independent dependency or build requirement. A new helper rarely deserves a new library.
- Let the host assemble LAN, optional Chat and optional providers. The LAN-only target should compile and link without Chat. An unrelated save must preserve dormant policy.
- Keep each public operation readable from top to bottom. Extract a helper when the name lets a reader safely skip its body. Document ordering, lock ownership and failure recovery where the code alone cannot explain them.
- Public headers live under `include/pm/node/`. Private headers sit beside their implementation. New code uses `pm::node`.

A developer should be able to follow “change this peer’s Chat preset” from the button to the committed change without reading the TLS proxy.

## References worth opening

| Reference | What to inspect |
| --- | --- |
| [Qt API Design Principles](https://wiki.qt.io/API_Design_Principles#The_Art_of_Naming) | Naming by meaning, side effects and consistency |
| [Chromium bookmarks](https://chromium.googlesource.com/chromium/src/+/main/components/bookmarks/browser/) | Compare [storage](https://chromium.googlesource.com/chromium/src/+/main/components/bookmarks/browser/bookmark_storage.h), [codec](https://chromium.googlesource.com/chromium/src/+/main/components/bookmarks/browser/bookmark_codec.cc) and their neighboring tests |
| [KDE Connect](https://github.com/KDE/kdeconnect-kde#how-does-it-work) | Distinguish a device from its current link and feature implementations |
| [Bitcoin Core library design](https://github.com/bitcoin/bitcoin/blob/master/doc/design/libraries.md) | Compare the node and wallet dependency arrows with the interfaces they use |
| [Abseil 173](https://abseil.io/tips/173) and [94](https://abseil.io/tips/94) | Options, object lifetimes and readable calls |
| [C++ Core Guidelines](https://isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines) | F.2, F.20, I.24 and NL.7 |
| [clang-tidy naming](https://clang.llvm.org/extra/clang-tidy/checks/readability/identifier-naming.html) and [swappable parameters](https://clang.llvm.org/extra/clang-tidy/checks/bugprone/easily-swappable-parameters.html) | Start with warnings on changed C++ files. Review meaning and side effects manually. |

# C++ policy — functions, values and classes

**Default to plain values and pure free functions. Introduce a class when it has a specific invariant, resource lifetime or synchronization responsibility to protect.**

## 1. Represent data with values

Use a `struct` when callers can safely set its fields independently. Use `enum class` for distinct modes. Give each operation a focused input type.

- `Options` supplies configuration with defaults.
- `Patch` describes changes. Omitted fields preserve their current values.
- `Snapshot` captures state at a point in time and owns the data it exposes.

```cpp
enum class CaptureMode { Off, Ask, On };

struct CaptureAccess {
    CaptureMode microphone = CaptureMode::Off;
    CaptureMode camera = CaptureMode::Off;
};

struct CapturePatch {
    std::optional<CaptureMode> microphone;
    std::optional<CaptureMode> camera;
};
```

## 2. Express decisions as pure functions

Pass every input that affects the result. Return a value. Keep clocks, global state, file access, logging and callbacks outside the calculation. Local mutation of a private copy is fine.

```cpp
[[nodiscard]] CaptureAccess apply_patch(CaptureAccess current,
                                        const CapturePatch& patch)
{
    current.microphone = patch.microphone.value_or(current.microphone);
    current.camera = patch.camera.value_or(current.camera);
    return current;
}
```

Use named initialization at C++20 call sites. In C++17 adapters, assign fields by name.

```cpp
const auto updated = apply_patch(current, {.camera = CaptureMode::Off});
```

The microphone retains its previous mode. The original value remains unchanged.

For time-dependent rules, pass the time explicitly.

```cpp
[[nodiscard]] bool is_expired(const ChatLifetime& lifetime, TimePoint now)
{
    return lifetime.until && now >= *lifetime.until;
}
```

Keep this function in the optional Chat module. Shared LAN code must build without Chat.

## 3. Make side effects visible

Separate reading, deciding, committing and encoding. A free function can perform I/O. Give it a name that makes the effect clear.

| Operation | Contract |
| --- | --- |
| `catalog.snapshot()` | Read held state without repairing or saving anything |
| `load_peer(id)` | Read persisted state |
| `plan_grant_change(current, patch)` | Calculate a proposed change |
| `commit_grant_change(target, plan)` | Verify the expected revision and persist the change |
| `encode_peer_reply(summary)` | Serialize the supplied value without consulting a live profile |

For example, move mount repair out of `cached_roots()` into an explicit `refresh_published_folders()` operation. A status query must never rewrite grants.

## 4. Give each class a reason to exist

Use a class when construction establishes a valid state, destruction releases an owned resource, or private state must be accessed under a consistent locking rule. Use RAII for cleanup. Prefer existing standard types when they already provide the guarantee.

```cpp
class FolderCatalog {
public:
    [[nodiscard]] FolderSnapshot snapshot() const
    {
        std::lock_guard lock(mutex_);
        return folders_;
    }

    void replace(FolderSnapshot next)
    {
        std::lock_guard lock(mutex_);
        folders_ = std::move(next);
    }

private:
    mutable std::mutex mutex_;
    FolderSnapshot folders_;
};
```

The catalog protects concurrent access. Build the next snapshot before calling `replace`. Perform disk I/O, callbacks and serialization outside the lock. Never return references to state that becomes unprotected when the method returns.

## 5. Organize by responsibility

Use `PascalCase` for types, `snake_case` for functions, fields and files, and a trailing underscore for private members. Group related free functions in a namespace. Avoid classes containing only static functions.

| Prefer | Avoid |
| --- | --- |
| `grants::evaluate(grant, request)` | `GrantManager::getInstance().check(request)` |
| `chat::resolve_preset(catalog, id)` | `ChatPresetService::processOptions(...)` |
| `folders::plan_mount_changes(current, edit)` | `FolderUtils::handleUpdate(...)` |

Keep a subject’s model, operations and tests close together. Introduce an interface for a concrete substitution need. Keep JNI, HTTP, Settings and platform dependencies at their respective boundaries.

**Review rule.** For every new class, name the guarantee it provides. For every pure function, demonstrate the behavior with a test that supplies ordinary values and needs no running listener, filesystem or process setup.

