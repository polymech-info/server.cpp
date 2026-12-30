// Desktop node: curated command catalog & installation-bound runner.
// Independent of FEATURE_LLM so lightweight `node serve` distros expose
// GET /v1/commands and POST /v1/commands/run without an LLM agent server.

#include "pm/node/command_routes.hpp"
#include "pm/node/command_catalog.hpp"
#include "pm/node/lan_gate.hpp"
#include "pm/node/lan_routes.hpp"
#include "pm/node/methods.hpp"
#include "pm/node/runtime.hpp"

#include "core/settings_store.hpp"
#include "json/json_utils.hpp"
#include "launcher_commands.hpp"
#include "commands/command_control.hpp"
#include "logging/logger.h"
#include "process/process_runner.hpp"
#include "../wake/wake_start.hpp"

#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
#include "ipc/cmd_ipc.hpp"
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace media_cli {
namespace node_detail {
namespace {

namespace fs = std::filesystem;
namespace cmds = pm::node::commands;

void write_json(httplib::Response& res, const nlohmann::json& body, int status = 200)
{
    res.status = status;
    res.set_content(body.dump(), "application/json");
}

bool is_unc_path(std::string_view p) noexcept
{
    return p.size() >= 2 && ((p[0] == '\\' && p[1] == '\\') || (p[0] == '/' && p[1] == '/'));
}

bool path_within_dir(const fs::path& dir, const fs::path& candidate)
{
    auto d = dir.begin();
    auto c = candidate.begin();
    for (; d != dir.end(); ++d, ++c) {
        if (c == candidate.end() || *d != *c)
            return false;
    }
    return true;
}

fs::path resolve_bound_binary(std::string_view install_dir, std::string_view binary, std::string& err)
{
    err.clear();
    if (install_dir.empty()) {
        err = "no Tanit installation is bound for this device";
        return {};
    }
    if (!cmds::is_safe_binary_name(binary)) {
        err = "command binary name is invalid";
        return {};
    }
    if (is_unc_path(install_dir)) {
        err = "network UNC installation paths are not allowed";
        return {};
    }
    std::error_code ec;
    const fs::path base = fs::weakly_canonical(fs::u8path(std::string(install_dir)), ec);
    if (ec || base.empty() || !fs::is_directory(base, ec)) {
        err = "bound installation directory is missing";
        return {};
    }
    const fs::path candidate = base / fs::u8path(std::string(binary));
    if (!fs::is_regular_file(candidate, ec)) {
        err = std::string(binary) + " was not found in the bound installation";
        return {};
    }
    const fs::path resolved = fs::weakly_canonical(candidate, ec);
    if (ec || resolved.empty() || !path_within_dir(base, resolved)) {
        err = "bound command binary escapes the installation directory";
        return {};
    }
    return resolved;
}

#if defined(_WIN32)
bool win32_mutex_open(std::string_view name)
{
    if (name.empty())
        return false;
    const std::wstring wname = media::process::widen_utf8(std::string(name));
    if (wname.empty())
        return false;
    HANDLE m = ::OpenMutexW(SYNCHRONIZE, FALSE, wname.c_str());
    if (!m)
        return false;
    ::CloseHandle(m);
    return true;
}
#endif

bool command_is_running(const cmds::CommandSpec& spec)
{
#if defined(_WIN32)
    return spec.kind == cmds::CommandKind::Launch && win32_mutex_open(spec.mutex_name);
#else
    (void)spec;
    return false;
#endif
}

struct CallerIdentity {
    bool is_local_admin = false;
    std::string peer_id;
    std::string arrived_ipv4;
    std::string install_dir;
};

CallerIdentity resolve_caller(const httplib::Request& req)
{
    CallerIdentity id;
    id.arrived_ipv4 = arrived_on(req);
    if (g_lan) {
        for (const auto& secret : request_secrets(req)) {
            lan::DeviceAuth dev;
            if (g_lan->authorize(secret, dev) && !dev.id.empty()) {
                id.peer_id = dev.id;
                id.install_dir = pm::node::wake::load_peer_install_dir(
                    media::settings::get_config_dir() / "lan", dev.id);
                if (id.install_dir.empty())
                    id.install_dir = pm::node::wake::resolve_current_install_dir();
                return id;
            }
        }
    }
    if (machine_local_request(req)) {
        id.is_local_admin = true;
        id.install_dir = pm::node::wake::resolve_current_install_dir();
    }
    return id;
}

enum class CommandVisibility {
    Hidden,
    Allow,
    Ask,
};

CommandVisibility evaluate_id_visibility(const CallerIdentity& caller, const std::string& command_id,
                                         bool wake_accessible)
{
    if (caller.is_local_admin)
        return CommandVisibility::Allow;
    auto* node = pm::node::active_node();
    if (!node || caller.peer_id.empty())
        return CommandVisibility::Hidden;
    auto found = node->peers().find(caller.peer_id);
    if (!found || !found->has_value())
        return CommandVisibility::Hidden;
    const auto& policy = (**found).allow_peer;
    const pm::node::ArrivalContext arrival{
        .local_ipv4 = caller.arrived_ipv4,
    };
    const auto cmd_dec = pm::node::evaluate_grant(
        policy, {"host.commands", "run", "command:" + command_id}, arrival);
    if (cmd_dec.verdict == pm::node::Verdict::Allow)
        return CommandVisibility::Allow;
    if (cmd_dec.verdict == pm::node::Verdict::Ask)
        return CommandVisibility::Ask;
    if (wake_accessible) {
        const auto wake_dec = pm::node::evaluate_grant(policy, {"host.wake", "start", {}}, arrival);
        if (wake_dec.verdict == pm::node::Verdict::Allow)
            return CommandVisibility::Allow;
        if (wake_dec.verdict == pm::node::Verdict::Ask)
            return CommandVisibility::Ask;
    }
    return CommandVisibility::Hidden;
}

CommandVisibility evaluate_command_visibility(const CallerIdentity& caller, const cmds::CommandSpec& spec)
{
    return evaluate_id_visibility(caller, spec.id, spec.wake_accessible);
}

struct RunGateOutcome {
    bool allowed = false;
    bool ask_pending = false;
    std::string error;
    std::string code;
};

RunGateOutcome authorize_id_run(const CallerIdentity& caller, const std::string& command_id,
                                bool wake_accessible, const httplib::Request& req)
{
    if (caller.is_local_admin)
        return {true, false, {}, {}};
    auto* node = pm::node::active_node();
    if (!node || caller.peer_id.empty())
        return {false, false, "peer not found", "insufficient_scope"};
    auto found = node->peers().find(caller.peer_id);
    if (!found || !found->has_value())
        return {false, false, "peer not found", "insufficient_scope"};

    pm::node::Admitted admitted;
    admitted.peer = **found;
    admitted.arrival.carrier = pm::node::CarrierKind::LanTls;
    admitted.arrival.local_ipv4 = caller.arrived_ipv4;

    pm::node::InvokeOptions iopts;
    iopts.http_method = req.method;
    iopts.http_path = req.path;

    static constexpr pm::node::Method<std::string, bool> k_cmd_run_gate{
        "commands.run",
        pm::node::Audience::Peer,
        pm::node::Shape::Unary,
        [](const std::string& id) -> pm::node::GrantRequest {
            return {"host.commands", "run", "command:" + id};
        },
        [](pm::node::Node&, const pm::node::Call&, const std::string&) -> pm::node::Result<bool> {
            return true;
        },
    };

    auto gated = pm::node::invoke(*node, k_cmd_run_gate, admitted, command_id, iopts);
    if (gated && *gated)
        return {true, false, {}, {}};

    if (!gated && gated.error().code == "EASK")
        return {false, true, gated.error().message, "EASK"};

    if (wake_accessible) {
        static constexpr pm::node::Method<std::monostate, bool> k_wake_start_gate{
            "wake.start",
            pm::node::Audience::Peer,
            pm::node::Shape::Unary,
            [](const std::monostate&) -> pm::node::GrantRequest { return {"host.wake", "start", {}}; },
            [](pm::node::Node&, const pm::node::Call&, const std::monostate&) -> pm::node::Result<bool> {
                return true;
            },
        };
        auto wake_gated = pm::node::invoke(*node, k_wake_start_gate, admitted, std::monostate{}, iopts);
        if (wake_gated && *wake_gated)
            return {true, false, {}, {}};
        if (!wake_gated && wake_gated.error().code == "EASK")
            return {false, true, wake_gated.error().message, "EASK"};
    }

    return {false, false, "this peer is not allowed to run that command", "insufficient_scope"};
}

RunGateOutcome authorize_command_run(const CallerIdentity& caller, const cmds::CommandSpec& spec,
                                     const httplib::Request& req)
{
    return authorize_id_run(caller, spec.id, spec.wake_accessible, req);
}

class CommandRunSlot {
public:
    static constexpr int kMaxConcurrent = 2;

    CommandRunSlot() = default;
    ~CommandRunSlot() { release(); }
    CommandRunSlot(const CommandRunSlot&) = delete;
    CommandRunSlot& operator=(const CommandRunSlot&) = delete;

    bool try_acquire()
    {
        int cur = active().load(std::memory_order_relaxed);
        while (cur < kMaxConcurrent) {
            if (active().compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel)) {
                held_ = true;
                return true;
            }
        }
        return false;
    }

    void release()
    {
        if (held_) {
            active().fetch_sub(1, std::memory_order_acq_rel);
            held_ = false;
        }
    }

private:
    static std::atomic<int>& active()
    {
        static std::atomic<int> count{0};
        return count;
    }
    bool held_ = false;
};

struct CommandExecResult {
    bool ok = false;
    std::string state;
    int exit_code = 0;
    bool has_exit_code = false;
    std::string output;
    int waited_ms = 0;
    std::string error;
};

CommandExecResult run_captured_process(media::process::RunOptions opts)
{
    opts.mode = media::process::RunMode::Captured;
    opts.capture_max_bytes = 64 * 1024;
    opts.redirect_stdin_null = true;

    const auto started = std::chrono::steady_clock::now();
    const media::process::RunResult r = media::process::run(opts);

    CommandExecResult out;
    out.waited_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - started)
                                         .count());
    out.output = r.stdout_text;
    if (!r.stderr_text.empty()) {
        if (!out.output.empty() && out.output.back() != '\n')
            out.output.push_back('\n');
        out.output += r.stderr_text;
    }
    if (r.timed_out) {
        out.state = "timeout";
        out.error = r.error.empty() ? "command timed out" : r.error;
        return out;
    }
    if (!r.ok && r.exit_code < 0) {
        out.state = "failed";
        out.error = r.error.empty() ? "could not start command" : r.error;
        return out;
    }
    out.has_exit_code = true;
    out.exit_code = r.exit_code;
    out.state = "completed";
    out.ok = (r.exit_code == 0);
    if (!out.ok)
        out.error = r.error.empty() ? ("command exited with code " + std::to_string(out.exit_code)) : r.error;
    return out;
}

CommandExecResult execute_command(const cmds::CommandSpec& spec, const fs::path& exe,
                                  const std::vector<std::string>& argv, int wait_ms)
{
    CommandExecResult out;
#if !defined(_WIN32)
    (void)spec;
    (void)exe;
    (void)argv;
    (void)wait_ms;
    out.state = "failed";
    out.error = "command execution is only supported on Windows";
    return out;
#else
    const std::string exe_utf8 = media::process::narrow_utf8(exe.wstring());
    const std::string work_dir_utf8 = media::process::narrow_utf8(exe.parent_path().wstring());

    if (spec.kind == cmds::CommandKind::Launch) {
        static std::mutex launch_mu;
        std::lock_guard lock(launch_mu);
        if (command_is_running(spec)) {
            out.ok = true;
            out.state = "already_running";
            return out;
        }
        media::process::RunOptions opt;
        opt.executable = exe_utf8;
        opt.args = argv;
        opt.cwd = work_dir_utf8;
        opt.mode = media::process::RunMode::Async;
        opt.bind_to_parent = false;
        opt.close_policy = media::process::ClosePolicy::Persist;
        opt.command_id = spec.id;
        const media::process::RunResult spawned = media::process::run(opt);
        if (!spawned.ok) {
            out.state = "failed";
            out.error = spawned.error.empty() ? ("could not launch " + spec.binary) : spawned.error;
            return out;
        }

        const int budget = std::clamp(wait_ms, 0, spec.timeout_ms);
        if (spec.mutex_name.empty() || budget == 0) {
            out.ok = true;
            out.state = "started";
            return out;
        }
        const auto started = std::chrono::steady_clock::now();
        bool up = win32_mutex_open(spec.mutex_name);
        while (!up) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - started)
                                     .count();
            if (elapsed >= budget)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            up = win32_mutex_open(spec.mutex_name);
        }
        out.waited_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                             std::chrono::steady_clock::now() - started)
                                             .count());
        if (up) {
            out.ok = true;
            out.state = "started";
            return out;
        }
        out.state = "timeout";
        out.error = "the launched process did not register before the timeout";
        return out;
    }

    media::process::RunOptions opt;
    opt.executable = exe_utf8;
    opt.args = argv;
    opt.cwd = work_dir_utf8;
    opt.timeout_ms = std::clamp(wait_ms > 0 ? wait_ms : spec.timeout_ms, 500, spec.timeout_ms);
    return run_captured_process(std::move(opt));
#endif
}

nlohmann::json spec_to_json(const cmds::CommandSpec& spec, CommandVisibility vis)
{
    nlohmann::json args_json = nlohmann::json::array();
    for (const auto& a : spec.args) {
        nlohmann::json row{
            {"name", a.name},
            {"label", a.label},
            {"type", std::string(cmds::arg_type_name(a.type))},
            {"required", a.required},
        };
        if (!a.choices.empty())
            row["choices"] = a.choices;
        args_json.push_back(std::move(row));
    }
    return nlohmann::json{
        {"id", spec.id},
        {"title", spec.title},
        {"group", spec.group},
        {"description", spec.description},
        {"kind", std::string(cmds::command_kind_name(spec.kind))},
        {"running", command_is_running(spec)},
        {"requiresConfirm", vis == CommandVisibility::Ask},
        {"args", std::move(args_json)},
    };
}

bool launcher_entry_in_catalog(const media::launcher::LauncherEntry& e)
{
    if (e.id.empty())
        return false;
    return !e.executable.empty() || !e.shellLine.empty() || !e.variableId.empty()
           || !e.appCommand.empty() || !e.openUrl.empty() || !e.openPath.empty()
           || !e.cliCommand.empty();
}

bool launcher_entry_is_running(const media::launcher::LauncherEntry& e)
{
    if (!e.variableId.empty())
        return media::launcher::entry_variable_active(e);
    return media::command_control::is_command_running(e.id);
}

std::string launcher_entry_kind(const media::launcher::LauncherEntry& e)
{
    if (!e.variableId.empty())
        return "variable";
    if (e.toggle)
        return "toggle";
    if (e.executable.empty() && e.shellLine.empty()
        && (!e.appCommand.empty() || !e.openUrl.empty() || !e.openPath.empty()))
        return "app";
    return "command";
}

nlohmann::json launcher_entry_to_json(const media::launcher::LauncherEntry& e, CommandVisibility vis)
{
#if defined(_WIN32)
    std::string title = media::process::narrow_utf8(e.label);
    std::string group = media::process::narrow_utf8(e.groupLabel);
    std::string desc = media::process::narrow_utf8(e.tooltip);
#else
    std::string title = e.id;
    std::string group;
    std::string desc;
#endif
    if (title.empty())
        title = e.id;
    if (group.empty())
        group = "Uncategorized";
    return nlohmann::json{
        {"id", e.id},
        {"title", std::move(title)},
        {"group", std::move(group)},
        {"description", std::move(desc)},
        {"kind", launcher_entry_kind(e)},
        {"running", launcher_entry_is_running(e)},
        {"requiresConfirm", vis == CommandVisibility::Ask},
        {"source", "commands.json"},
        {"args", nlohmann::json::array()},
    };
}

#if defined(_WIN32)
struct UiAppCommandRequest {
    std::string command;
    nlohmann::json args = nlohmann::json::object();
};

[[nodiscard]] std::optional<UiAppCommandRequest> plan_ui_app_command(
    const media::launcher::LauncherEntry& e,
    const nlohmann::json& supplied_args)
{
    UiAppCommandRequest req;
    if (!e.userDataJson.empty()) {
        const nlohmann::json parsed = media::json::try_parse(e.userDataJson);
        if (parsed.is_object())
            req.args = parsed;
    }
    if (supplied_args.is_object()) {
        for (auto it = supplied_args.begin(); it != supplied_args.end(); ++it)
            req.args[it.key()] = it.value();
    }
    if (!e.id.empty())
        req.args["sourceId"] = e.id;

    if (!e.appCommand.empty()) {
        const std::size_t pipe = e.appCommand.find('|');
        if (pipe != std::string::npos) {
            req.command = e.appCommand.substr(0, pipe);
            const std::string inline_extra = e.appCommand.substr(pipe + 1);
            if (!inline_extra.empty() && !req.args.contains("extra"))
                req.args["extra"] = inline_extra;
        } else {
            req.command = e.appCommand;
        }
        return req;
    }
    if (!e.openUrl.empty()) {
        req.command = "openurl";
        req.args["url"] = media::process::narrow_utf8(e.openUrl);
        return req;
    }
    if (!e.openPath.empty()) {
        req.command = "open";
        req.args["path"] = media::process::narrow_utf8(e.openPath);
        return req;
    }
    return std::nullopt;
}

CommandExecResult forward_ui_app_command(const UiAppCommandRequest& req, int wait_ms)
{
    CommandExecResult out;
#if defined(FEATURE_COMMAND_IPC_NEXT) && FEATURE_COMMAND_IPC_NEXT
    const auto started = std::chrono::steady_clock::now();
    const int timeout_ms = std::clamp(wait_ms > 0 ? wait_ms : 8000, 500, 15000);
    bool saw_ui = false;
    std::string last_error;

    for (const auto& inst : media::cmd_ipc::list_instances()) {
        if (inst.kind != media::cmd_ipc::ProcessKind::Ui)
            continue;
        saw_ui = true;
        nlohmann::json reply;
        std::string err;
        const bool sent = media::cmd_ipc::send_action(
            inst,
            "app_cmd",
            {
                {"command", req.command},
                {"args", req.args},
            },
            reply,
            err,
            timeout_ms);
        if (sent && reply.value("type", std::string{}) == "app_cmd_ack") {
            out.ok = true;
            out.state = "started";
            out.output = "Sent " + req.command + " to Tanit (" + inst.id + ")";
            out.waited_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                 std::chrono::steady_clock::now() - started)
                                                 .count());
            logger::info("[node.commands] app_cmd '" + req.command + "' -> " + inst.id);
            return out;
        }
        const std::string reply_err = reply.is_object() ? reply.value("error", std::string{}) : std::string{};
        last_error = !reply_err.empty() ? reply_err : (!err.empty() ? err : req.command + " was not accepted");
        logger::warn("[node.commands] app_cmd '" + req.command + "' -> " + inst.id + " failed: " + last_error);
    }

    out.waited_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - started)
                                         .count());
    if (!saw_ui) {
        out.state = "needs_ui";
        out.error = "No open Tanit window was found for " + req.command + ".";
        return out;
    }
    out.state = "failed";
    out.error = last_error.empty() ? (req.command + " was not accepted by the Tanit window.") : last_error;
    return out;
#else
    (void)wait_ms;
    out.state = "needs_ui";
    out.error = "This command runs inside the Tanit desktop window (" + req.command + "), and command IPC is disabled.";
    return out;
#endif
}
#endif

CommandExecResult execute_launcher_entry(
    const media::launcher::LauncherEntry& raw_entry,
    const nlohmann::json& supplied_args,
    int wait_ms)
{
    CommandExecResult out;
#if !defined(_WIN32)
    (void)raw_entry;
    (void)supplied_args;
    (void)wait_ms;
    out.state = "failed";
    out.error = "command execution is only supported on Windows";
    return out;
#else
    if (!raw_entry.variableId.empty()) {
        const nlohmann::json res = media::launcher::run_chat_command(raw_entry.id);
        const bool ok = res.is_object() && res.value("ok", false);
        out.ok = ok;
        out.state = ok ? "completed" : "failed";
        if (ok) {
            const bool active = media::launcher::entry_variable_active(raw_entry);
            out.output = raw_entry.variableId + " = " + (active ? "active" : "inactive");
        } else {
            out.error = res.is_object() ? res.value("error", std::string("failed to update variable"))
                                        : "failed to update variable " + raw_entry.variableId;
        }
        return out;
    }

    if (raw_entry.toggle
        && (!raw_entry.executable.empty() || !raw_entry.shellLine.empty())
        && media::command_control::is_command_running(raw_entry.id)) {
        media::command_control::stop_command_by_id(raw_entry.id, "node.commands");
        out.ok = true;
        out.state = "stopped";
        out.output = "Stopped " + raw_entry.id;
        return out;
    }

    media::launcher::LauncherEntry e = raw_entry;
    media::launcher::resolve_entry_variables(e);

    if (e.executable.empty() && e.shellLine.empty()) {
        if (const auto ui_req = plan_ui_app_command(e, supplied_args))
            return forward_ui_app_command(*ui_req, wait_ms);
        out.state = "needs_ui";
        out.error = "This command has no executable action.";
        return out;
    }

    const bool use_runner = e.toggle || e.externalShellMode || e.runNewShellWindow;
    if (use_runner) {
        media::cmd_run::RunOptions opt;
        opt.commandId = e.id;
        opt.sequential = e.sequential;
        opt.executable = e.executable;
        opt.args = e.args;
        opt.externalShellMode = e.externalShellMode;
        opt.shellLine = e.shellLine;
        opt.shellInterpreter = e.shellInterpreter;
        opt.cwd = e.cwd;
        opt.newConsoleWindow = e.runNewShellWindow;
        opt.closeOnExit = e.closeOnExit;
        opt.closePolicy = e.closePolicy;
        opt.validateExpanded = media::cmd_run::user_data_marks_agent_authored(e.userDataJson);
        opt.extraEnv.push_back({L"PM_IMAGE_COMMAND_ID", media::process::widen_utf8(e.id)});

        const std::uint64_t run_id = media::cmd_run::Runner::instance().start(std::move(opt));
        if (run_id == 0) {
            out.state = "failed";
            out.error = "could not start command " + e.id;
            return out;
        }
        out.ok = true;
        out.state = "started";
        out.output = "Started " + e.id + " (run #" + std::to_string(run_id) + ")";
        return out;
    }

    // One-shot executable command: run through media::process::run(Captured)
    // so the phone console receives bounded stdout+stderr output.
    if (media::cmd_run::user_data_marks_agent_authored(e.userDataJson)) {
        media::cmd_run::RunOptions check_opt;
        check_opt.commandId = e.id;
        check_opt.executable = e.executable;
        check_opt.args = e.args;
        check_opt.validateExpanded = true;
        const std::string deny = media::cmd_run::validate_expanded_command(check_opt);
        if (!deny.empty()) {
            out.state = "failed";
            out.error = "command blocked by policy: " + deny;
            return out;
        }
    }

    media::process::RunOptions opt;
    opt.executable = media::process::narrow_utf8(e.executable);
    opt.args.reserve(e.args.size());
    for (const auto& a : e.args)
        opt.args.push_back(media::process::narrow_utf8(a));
    const fs::path exe_path(e.executable);
    opt.cwd = !e.cwd.empty()
                  ? media::process::narrow_utf8(e.cwd)
                  : media::process::narrow_utf8(exe_path.parent_path().wstring());
    opt.timeout_ms = std::clamp(wait_ms > 0 ? wait_ms : 30000, 500, 60000);
    opt.extra_env.push_back({"PM_IMAGE_COMMAND_ID", e.id});
    return run_captured_process(std::move(opt));
#endif
}

} // namespace

void register_command_routes(httplib::Server& svr, const CommandAuthFn& require_v1_auth)
{
    svr.Get("/v1/commands", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        const CallerIdentity caller = resolve_caller(req);
        nlohmann::json rows = nlohmann::json::array();
        std::unordered_set<std::string> seen_ids;
        for (const auto& spec : cmds::default_node_commands()) {
            seen_ids.insert(spec.id);
            const auto vis = evaluate_command_visibility(caller, spec);
            if (vis == CommandVisibility::Hidden)
                continue;
            rows.push_back(spec_to_json(spec, vis));
        }
        for (const auto& entry : media::launcher::load_all_entries()) {
            if (!launcher_entry_in_catalog(entry))
                continue;
            if (!seen_ids.insert(entry.id).second)
                continue;
            const auto vis = evaluate_id_visibility(caller, entry.id, false);
            if (vis == CommandVisibility::Hidden)
                continue;
            rows.push_back(launcher_entry_to_json(entry, vis));
        }
        write_json(res, {
                            {"ok", true},
                            {"bound", !caller.install_dir.empty()},
                            {"commands", std::move(rows)},
                        });
    });

    svr.Post("/v1/commands/run", [require_v1_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_v1_auth(req, res))
            return;
        nlohmann::json body = nlohmann::json::object();
        if (!req.body.empty()) {
            body = media::json::try_parse(req.body);
            if (!body.is_object()) {
                write_json(res, route_error("invalid JSON body"), 400);
                return;
            }
        }
        const std::string id = body.value("id", std::string{});
        if (id.empty()) {
            write_json(res, route_error("command id is required"), 400);
            return;
        }
        const CallerIdentity caller = resolve_caller(req);
        const cmds::CommandSpec* spec = cmds::find_command(id);
        if (!spec) {
            const auto entry = media::launcher::load_entry_by_id(id);
            if (!entry || !launcher_entry_in_catalog(*entry)) {
                write_json(res, route_error("unknown command: " + id), 404);
                return;
            }
            const RunGateOutcome gate = authorize_id_run(caller, entry->id, false, req);
            if (!gate.allowed) {
                write_json(res,
                           route_error(gate.error.empty() ? "command not allowed" : gate.error,
                                       "invalid_request_error",
                                       gate.code.empty() ? "insufficient_scope" : gate.code.c_str()),
                           403);
                return;
            }
            CommandRunSlot slot;
            if (!slot.try_acquire()) {
                write_json(res, route_error("too many commands already running"), 429);
                return;
            }
            nlohmann::json supplied_args = nlohmann::json::object();
            if (body.contains("args") && !body["args"].is_null()) {
                if (!body["args"].is_object()) {
                    write_json(res, route_error("args must be an object"), 400);
                    return;
                }
                supplied_args = body["args"];
            }
            const int wait_ms = body.value("waitMs", body.value("wait_ms", 30000));
            const CommandExecResult exec = execute_launcher_entry(*entry, supplied_args, wait_ms);
            nlohmann::json out{
                {"ok", exec.ok},
                {"id", entry->id},
                {"state", exec.state},
                {"waitedMs", exec.waited_ms},
            };
            if (exec.has_exit_code)
                out["exitCode"] = exec.exit_code;
            if (!exec.output.empty())
                out["output"] = exec.output;
            if (!exec.error.empty())
                out["error"] = exec.error;
            const int status = exec.state == "timeout" ? 504 : 200;
            write_json(res, out, status);
            return;
        }

        const RunGateOutcome gate = authorize_command_run(caller, *spec, req);
        if (!gate.allowed) {
            write_json(res,
                       route_error(gate.error.empty() ? "command not allowed" : gate.error,
                                   "invalid_request_error",
                                   gate.code.empty() ? "insufficient_scope" : gate.code.c_str()),
                       403);
            return;
        }

        std::map<std::string, std::string> supplied_args;
        if (body.contains("args")) {
            if (!body["args"].is_object()) {
                write_json(res, route_error("args must be an object"), 400);
                return;
            }
            for (auto it = body["args"].begin(); it != body["args"].end(); ++it) {
                if (it.value().is_string()) {
                    supplied_args[it.key()] = it.value().get<std::string>();
                } else if (it.value().is_boolean()) {
                    supplied_args[it.key()] = it.value().get<bool>() ? "true" : "false";
                } else if (it.value().is_number_integer()) {
                    supplied_args[it.key()] = std::to_string(it.value().get<long long>());
                } else {
                    write_json(res, route_error("unsupported argument type: " + it.key()), 400);
                    return;
                }
            }
        }

        const auto validated = cmds::validate_and_build_argv(*spec, supplied_args);
        if (!validated.ok) {
            write_json(res, route_error(validated.error), 400);
            return;
        }

        if (caller.install_dir.empty()) {
            write_json(res,
                       {{"ok", false},
                        {"id", spec->id},
                        {"state", "not_bound"},
                        {"error", "no Tanit installation is bound for this device"}},
                       409);
            return;
        }

        std::string resolve_err;
        const fs::path exe = resolve_bound_binary(caller.install_dir, spec->binary, resolve_err);
        if (exe.empty()) {
            write_json(res,
                       {{"ok", false},
                        {"id", spec->id},
                        {"state", "install_missing"},
                        {"error", resolve_err}},
                       410);
            return;
        }

        CommandRunSlot slot;
        if (!slot.try_acquire()) {
            write_json(res, route_error("too many commands already running"), 429);
            return;
        }

        const int wait_ms = body.value("waitMs", body.value("wait_ms", spec->timeout_ms));
        const CommandExecResult exec = execute_command(*spec, exe, validated.argv, wait_ms);

        nlohmann::json out{
            {"ok", exec.ok},
            {"id", spec->id},
            {"state", exec.state},
            {"waitedMs", exec.waited_ms},
        };
        if (exec.has_exit_code)
            out["exitCode"] = exec.exit_code;
        if (!exec.output.empty())
            out["output"] = exec.output;
        if (!exec.error.empty())
            out["error"] = exec.error;

        const int status = exec.state == "timeout" ? 504 : 200;
        write_json(res, out, status);
    });
}

} // namespace node_detail
} // namespace media_cli
