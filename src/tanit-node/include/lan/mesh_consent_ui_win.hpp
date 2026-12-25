#pragma once

// Win32 QuestionSurface for peer consent (v4.md §4.12, D8, D9).
//
// `ensure_win32_mesh_consent_prompt()` registers `Win32PeerConsentSurface` on
// `peer_consent_questions()`. `present()` returns immediately and runs
// `ConsentDlg` on a dedicated UI thread with the scope edit hidden and only
// the buttons from `offered_scopes` enabled. `withdraw()` posts `WM_CLOSE`.
//
// Not the LLM `/v1/chat/consent` pipe.

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "lan/mesh_consent.hpp"

#include "security/types.hpp"
#include "security/ui/win/ConsentDlg.hpp"
#include "security/ui/win/ConsentDlg_i18n.hpp"

#include "settings/win/settings_store.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace pm::lan {
namespace mesh_consent_ui_detail {

inline bool desktop_interactive() noexcept
{
    HDESK d = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!d)
        return false;
    ::CloseDesktop(d);
    return true;
}

inline bool theme_is_dark(media::settings::Theme t) noexcept
{
    switch (t) {
    case media::settings::Theme::Light:
        return false;
    case media::settings::Theme::Dark:
        return true;
    case media::settings::Theme::System:
    default:
        break;
    }
    HKEY key = nullptr;
    bool dark = false;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                        0, KEY_READ, &key) == ERROR_SUCCESS) {
        DWORD value = 1;
        DWORD size = sizeof(value);
        DWORD type = 0;
        if (::RegQueryValueExW(key, L"AppsUseLightTheme", nullptr, &type,
                               reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS
            && type == REG_DWORD)
            dark = value == 0;
        ::RegCloseKey(key);
    }
    return dark;
}

inline const char* capability_label(const pm::security::ui::i18n::MeshStrings& s,
                                    std::string_view capability) noexcept
{
    if (capability == k_cap_vfs)
        return s.cap_vfs;
    if (capability == k_cap_audio_capture)
        return s.cap_audio_capture;
    if (capability == k_cap_video_capture)
        return s.cap_video_capture;
    if (capability == k_cap_host_wake)
        return s.cap_other;
    if (capability == k_cap_chat_turn)
        return s.cap_chat_turn;
    if (capability == k_cap_tools_call)
        return s.cap_tools_call;
    return s.cap_other;
}

inline std::string operation_label(const pm::security::ui::i18n::MeshStrings& s,
                                   const std::string& operation)
{
    if (operation == "read" || operation == "stat" || operation == "resolve")
        return s.op_read;
    if (operation == "write" || operation == "mkdir" || operation == "move" || operation == "delete")
        return s.op_write;
    if (operation == "list")
        return s.op_list;
    if (operation.empty())
        return s.op_other;
    return operation;
}

inline std::string format_why(const pm::security::ui::i18n::MeshStrings& s,
                              const pm::node::PeerConsentRequest& ask)
{
    const char* cap = capability_label(s, ask.capability);
    char buf[512];
    if (!ask.operation.empty()) {
        const std::string op = operation_label(s, ask.operation);
        std::snprintf(buf, sizeof(buf), s.why_op_fmt, ask.peer_name.c_str(), cap, op.c_str());
    } else {
        std::snprintf(buf, sizeof(buf), s.why_fmt, ask.peer_name.c_str(), cap);
    }
    return std::string(buf);
}

inline std::vector<pm::security::GrantLifetime> lifetimes_for_offered(
    const std::vector<pm::node::ConsentScope>& offered)
{
    using pm::node::ConsentScope;
    using pm::security::GrantLifetime;
    std::vector<GrantLifetime> out;
    for (const ConsentScope s : offered) {
        switch (s) {
        case ConsentScope::ThisRequest:
            out.push_back(GrantLifetime::Once);
            break;
        case ConsentScope::WhileConnected:
            out.push_back(GrantLifetime::Session);
            break;
        case ConsentScope::Always:
            out.push_back(GrantLifetime::Permanent);
            break;
        case ConsentScope::Deny:
            break;
        }
    }
    return out;
}

inline pm::security::ui::ConsentUiOptions load_ui_options(
    const std::vector<pm::node::ConsentScope>& offered)
{
    pm::security::ui::ConsentUiOptions opts;
    media::settings::AppearanceSettings app;
    std::string err;
    if (media::settings::load_appearance(app, err)) {
        opts.language = app.display_language.empty() ? "en" : app.display_language;
        opts.dark = theme_is_dark(app.theme);
    } else {
        opts.language = "en";
        opts.dark = true;
    }
    opts.aiAutoAvailable = false;
    opts.hideScopeEdit = true;
    opts.allowedLifetimes = lifetimes_for_offered(offered);
    opts.makeGrant = [](const pm::security::ToolRequest& r, pm::security::GrantLifetime lt,
                        std::vector<std::string> scopes) {
        pm::security::CapabilityGrant g;
        g.tool = r.tool;
        g.action = r.action;
        g.lifetime = lt;
        g.resourceScopes = std::move(scopes);
        g.sessionId = r.sessionId;
        g.approvedBy = "human";
        return g;
    };
    try {
        opts.settingsPath = media::settings::get_config_dir().generic_string();
    } catch (...) {
    }
    return opts;
}

} // namespace mesh_consent_ui_detail

inline pm::security::ConsentRequest to_security_consent_request(
    const pm::node::PeerConsentRequest& ask, std::string_view language)
{
    using pm::security::Action;
    using pm::security::Actor;
    using pm::security::ConsentRequest;
    using pm::security::Risk;
    using pm::security::ToolRequest;

    const auto& copy = pm::security::ui::i18n::mesh_strings_for(language);

    ConsentRequest out;
    out.title = copy.title;
    out.risk = (ask.capability == k_cap_vfs
                && (ask.operation == "write" || ask.operation == "mkdir" || ask.operation == "move"
                    || ask.operation == "delete"))
                   ? Risk::High
                   : Risk::Medium;
    out.whyNeeded = mesh_consent_ui_detail::format_why(copy, ask);
    out.possibleRisk = copy.possible_risk;
    if (!ask.resource.empty())
        out.resourcePreview.push_back(ask.resource);

    ToolRequest tool;
    tool.actor = Actor::User;
    tool.tool.toolId = "mesh." + ask.capability;
    tool.tool.provider = "builtin";
    tool.action = (ask.operation == "write" || ask.operation == "mkdir" || ask.operation == "move"
                   || ask.operation == "delete")
                      ? Action::Write
                      : Action::Read;
    tool.userVisibleIntent = out.whyNeeded;
    tool.sessionId = ask.peer;
    if (!ask.resource.empty()) {
        pm::security::ResourceTarget target;
        target.uri = ask.resource;
        tool.target = std::move(target);
    }
    out.request = std::move(tool);
    return out;
}

/// Maps `ConsentDlg` result directly to `ConsentScope` (fixes D9: Session → WhileConnected,
/// never a permanent grant).
inline pm::node::ConsentScope from_security_consent_result(
    const pm::security::ConsentResult& picked) noexcept
{
    using pm::node::ConsentScope;
    using pm::security::DecisionKind;
    using pm::security::GrantLifetime;

    if (picked.kind != DecisionKind::Allow)
        return ConsentScope::Deny;
    const GrantLifetime life = picked.grant ? picked.grant->lifetime : GrantLifetime::Once;
    switch (life) {
    case GrantLifetime::Once:
        return ConsentScope::ThisRequest;
    case GrantLifetime::Session:
        return ConsentScope::WhileConnected;
    case GrantLifetime::Permanent:
        return ConsentScope::Always;
    case GrantLifetime::Task:
        return ConsentScope::ThisRequest;
    }
    return ConsentScope::Deny;
}

class Win32PeerConsentSurface final : public PeerConsentSurface {
public:
    [[nodiscard]] bool serves(const pm::security::Party& party) const override
    {
        return party.kind == pm::security::Party::Kind::Owner
            && mesh_consent_ui_detail::desktop_interactive();
    }

    void present(const pm::security::Pending<pm::node::PeerConsentRequest>& pending) override
    {
        const pm::security::QuestionId qid = pending.id;
        const pm::node::PeerConsentRequest ask = pending.ask;
        std::thread([this, qid, ask]() {
            auto opts = mesh_consent_ui_detail::load_ui_options(ask.offered);
            opts.onWindowHandle = [this, qid](void* raw_hwnd) {
                std::lock_guard lock(mu_);
                if (raw_hwnd) {
                    if (withdrawn_.erase(qid) > 0) {
                        ::PostMessageW(reinterpret_cast<HWND>(raw_hwnd), WM_CLOSE, 0, 0);
                        return;
                    }
                    windows_[qid] = reinterpret_cast<HWND>(raw_hwnd);
                } else {
                    windows_.erase(qid);
                    withdrawn_.erase(qid);
                }
            };
            const auto req = to_security_consent_request(ask, opts.language);
            const auto picked = pm::security::ui::show_consent_dialog(req, opts);
            const auto scope = from_security_consent_result(picked);
            peer_consent_questions().answer(qid, pm::security::Party::owner(), scope);
        }).detach();
    }

    void withdraw(pm::security::QuestionId qid) override
    {
        HWND hwnd = nullptr;
        {
            std::lock_guard lock(mu_);
            const auto it = windows_.find(qid);
            if (it != windows_.end()) {
                hwnd = it->second;
            } else {
                withdrawn_.insert(qid);
            }
        }
        if (hwnd)
            ::PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }

private:
    std::mutex mu_;
    std::unordered_map<pm::security::QuestionId, HWND> windows_;
    std::unordered_set<pm::security::QuestionId> withdrawn_;
};

/// Registers the Win32 peer-consent surface once.
inline void ensure_win32_mesh_consent_prompt()
{
    static std::atomic_flag installed = ATOMIC_FLAG_INIT;
    if (installed.test_and_set(std::memory_order_relaxed))
        return;
    static Win32PeerConsentSurface surface;
    register_peer_consent_surface(&surface);
}

} // namespace pm::lan

#endif // _WIN32
