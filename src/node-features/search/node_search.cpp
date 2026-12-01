// POST /v1/search/library and GET /v1/search/artifacts/<id>/{media,text}.
// The scan runs on this device only. The request cannot name roots or peers.

#include "pm/node/library_search.hpp"

#include <httplib.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace pm::node {
namespace {

LibraryScanFn g_scan = nullptr;
std::mutex g_artifacts_mu;
std::unordered_map<std::string, std::string> g_artifacts;

constexpr std::size_t k_query_max = 2u * 1024u;
constexpr std::size_t k_snippet_max = 512;
constexpr std::size_t k_body_max = 256u * 1024u;
constexpr int k_hit_max = 50;

std::string fnv_hex(std::string_view text)
{
    std::uint64_t hash = 14695981039346656037ull;
    for (unsigned char c : text)
        hash = (hash ^ c) * 1099511628211ull;
    static constexpr char hex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = hex[hash & 0xfu];
        hash >>= 4;
    }
    return out;
}

std::string utf8_limit(std::string text, std::size_t max_bytes)
{
    if (text.size() <= max_bytes)
        return text;
    std::size_t cut = max_bytes;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xc0) == 0x80)
        --cut;
    text.resize(cut);
    return text;
}

bool day_word(std::string_view text)
{
    return text == "today" || text == "yesterday";
}

void send_json(httplib::Response& res, int status, nlohmann::json body)
{
    res.status = status;
    res.set_content(body.dump(), "application/json");
}

bool remember(const std::string& id, const std::string& path)
{
    if (id.empty() || path.empty() || path.find("://") != std::string::npos)
        return false;
    std::lock_guard<std::mutex> lock(g_artifacts_mu);
    g_artifacts[id] = path;
    return true;
}

std::string artifact_path(const std::string& id)
{
    std::lock_guard<std::mutex> lock(g_artifacts_mu);
    const auto found = g_artifacts.find(id);
    return found == g_artifacts.end() ? std::string{} : found->second;
}

nlohmann::json wire_hit(const nlohmann::json& hit, const SearchCaller& caller,
                        const std::function<bool(const SearchCaller&, const std::filesystem::path&)>& shared_file)
{
    const std::string path = hit.value("path", std::string{});
    const std::string id = "a" + fnv_hex(path.empty() ? hit.value("artifact_id", std::string{}) : path);
    const bool file = !path.empty() && path.find("://") == std::string::npos;
    const bool on_vfs = file && caller.vfs_read && shared_file
                        && shared_file(caller, std::filesystem::path(path));
    const bool library = file && caller.content;
    const bool media = on_vfs || library;
    const bool text = caller.content && hit.value("has_text", false);
    if (media || text)
        remember(id, path);
    const std::string get = (media || text)
        ? std::string("/v1/search/artifacts/") + id + (media ? "/media" : "/text")
        : std::string{};
    const char* via = "none";
    if (on_vfs)
        via = "vfs";
    else if (library || text)
        via = "library";
    nlohmann::json row = {
        {"id", id},
        {"artifact_id", hit.value("artifact_id", std::string{})},
        {"kind", hit.value("kind", std::string{})},
        {"title", hit.value("title", std::string{})},
        {"snippet", utf8_limit(hit.value("snippet", std::string{}), k_snippet_max)},
        {"when_ms", hit.value("when_ms", static_cast<std::int64_t>(0))},
        {"modified_ms", hit.value("modified_ms", static_cast<std::int64_t>(0))},
        {"time_source", hit.value("time_source", std::string{})},
        {"day", hit.value("day", std::string{})},
        {"has_text", hit.value("has_text", false)},
        {"text_source", hit.value("text_source", std::string{})},
        {"access", {{"media", media}, {"text", text}, {"via", via}}},
    };
    if (!get.empty())
        row["get"] = get;
    return row;
}

bool reject_shape(const nlohmann::json& body, httplib::Response& res)
{
    if (!body.is_object()) {
        send_json(res, 400, {{"ok", false}, {"error", "search body must be an object"}});
        return true;
    }
    for (const char* key : {"where", "roots", "root", "transcribe", "device", "path", "paths"}) {
        if (body.contains(key)) {
            send_json(res, 400, {{"ok", false}, {"error", std::string("search does not accept ") + key}});
            return true;
        }
    }
    const std::string query = body.value("query", std::string{});
    if (query.size() > k_query_max) {
        send_json(res, 400, {{"ok", false}, {"error", "search query is too long"}});
        return true;
    }
    if (day_word(body.value("day", std::string{})) || day_word(body.value("from", std::string{}))
        || day_word(body.value("to", std::string{}))) {
        send_json(res, 400, {{"ok", false}, {"error", "resolve today and yesterday before the request"}});
        return true;
    }
    return false;
}

} // namespace

void set_library_scan(LibraryScanFn fn)
{
    g_scan = fn;
}

void register_library_search_routes(
    httplib::Server& server,
    const std::function<bool(const httplib::Request&, httplib::Response&, SearchCaller&)>& admit,
    const std::function<bool(const SearchCaller&, const std::filesystem::path&)>& shared_file)
{
    server.Post("/v1/search/library", [admit, shared_file](const httplib::Request& req, httplib::Response& res) {
        SearchCaller caller;
        if (!admit(req, res, caller))
            return;
        if (!caller.metadata && !caller.content) {
            send_json(res, 403, {{"ok", false}, {"error", "search is off for this device"}});
            return;
        }
        const nlohmann::json body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body, nullptr, false);
        if (reject_shape(body, res))
            return;
        if (!g_scan) {
            send_json(res, 503, {{"ok", false}, {"error", "library search is not ready on this device"}});
            return;
        }
        std::string err;
        nlohmann::json found = g_scan(body, err);
        if (!found.is_object() || !found.value("ok", false)) {
            send_json(res, 500, {{"ok", false}, {"error", err.empty() ? found.value("error", std::string{"search failed"}) : err}});
            return;
        }
        nlohmann::json hits = nlohmann::json::array();
        const nlohmann::json rows = found.value("hits", nlohmann::json::array());
        if (rows.is_array()) {
            for (const auto& hit : rows) {
                if (!hit.is_object())
                    continue;
                if (static_cast<int>(hits.size()) >= k_hit_max)
                    break;
                hits.push_back(wire_hit(hit, caller, shared_file));
            }
        }
        nlohmann::json stats = found.value("stats", nlohmann::json::object());
        if (!stats.is_object())
            stats = nlohmann::json::object();
        stats["returned"] = hits.size();
        nlohmann::json out = {{"ok", true}, {"hits", std::move(hits)}, {"stats", std::move(stats)}};
        if (out.dump().size() > k_body_max) {
            send_json(res, 200, {{"ok", true},
                                 {"hits", nlohmann::json::array()},
                                 {"stats", {{"returned", 0}, {"limit_truncated", true}}},
                                 {"note", "response cap"}});
            return;
        }
        send_json(res, 200, std::move(out));
    });

    auto artifact = [admit](const httplib::Request& req, httplib::Response& res, bool media) {
        SearchCaller caller;
        if (!admit(req, res, caller))
            return;
        const std::string prefix = "/v1/search/artifacts/";
        const std::string suffix = media ? "/media" : "/text";
        if (req.path.size() <= prefix.size() + suffix.size() || req.path.compare(0, prefix.size(), prefix) != 0
            || req.path.compare(req.path.size() - suffix.size(), suffix.size(), suffix) != 0) {
            send_json(res, 404, {{"ok", false}, {"error", "unknown artifact"}});
            return;
        }
        const std::string id = req.path.substr(prefix.size(), req.path.size() - prefix.size() - suffix.size());
        const std::string path = artifact_path(id);
        if (path.empty()) {
            send_json(res, 404, {{"ok", false}, {"error", "unknown artifact"}});
            return;
        }
        const bool opened = media ? (caller.content || caller.vfs_read) : caller.content;
        if (!opened) {
            send_json(res, 403, {{"ok", false}, {"error", "library content is off for this device"}});
            return;
        }
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) {
            send_json(res, 404, {{"ok", false}, {"error", "artifact is not a local file"}});
            return;
        }
        if (!media) {
            std::ifstream in(std::filesystem::path(path), std::ios::binary);
            std::string text(k_body_max, '\0');
            in.read(text.data(), static_cast<std::streamsize>(text.size()));
            text.resize(static_cast<std::size_t>(in.gcount()));
            send_json(res, 200, {{"ok", true}, {"text", utf8_limit(std::move(text), k_body_max)}});
            return;
        }
        auto file = std::make_shared<std::ifstream>(std::filesystem::path(path), std::ios::binary);
        if (!file->is_open()) {
            send_json(res, 404, {{"ok", false}, {"error", "artifact is not a local file"}});
            return;
        }
        file->seekg(0, std::ios::end);
        const auto length = static_cast<std::size_t>(file->tellg());
        file->seekg(0);
        res.status = 200;
        res.set_content_provider(
            length, "application/octet-stream",
            [file](size_t offset, size_t count, httplib::DataSink& sink) {
                file->clear();
                file->seekg(static_cast<std::streamoff>(offset));
                std::string buf(count, '\0');
                file->read(buf.data(), static_cast<std::streamsize>(count));
                const auto got = static_cast<std::size_t>(file->gcount());
                return got == 0 || sink.write(buf.data(), got);
            });
    };
    server.Get(R"(^/v1/search/artifacts/([A-Za-z0-9]+)/media$)", [artifact](const httplib::Request& req, httplib::Response& res) {
        artifact(req, res, true);
    });
    server.Get(R"(^/v1/search/artifacts/([A-Za-z0-9]+)/text$)", [artifact](const httplib::Request& req, httplib::Response& res) {
        artifact(req, res, false);
    });
}

} // namespace pm::node
