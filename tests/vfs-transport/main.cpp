#include "pm/server/vfs.hpp"
#include "fs/path_sanitizer.hpp"
#include "logging/logger.h"
#include <nlohmann/json.hpp>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <stdexcept>
#include <thread>

namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace media_cli;

// Keep production logging bootstrap (and its profile paths) out of this binary.
void logger::warn(const std::string& message) { std::cerr << message << '\n'; }

namespace {
void check(bool ok, const std::string& message)
{
    if (!ok) throw std::runtime_error(message);
}

struct Scratch {
    fs::path path;
    Scratch()
    {
        std::random_device random;
        do {
            path = fs::temp_directory_path() / ("vfs-transport-" + std::to_string(random()));
        } while (!fs::create_directory(path));
    }
    ~Scratch() { std::error_code ec; fs::remove_all(path, ec); }
};

struct Listener {
    httplib::Server& server;
    std::thread thread;
    explicit Listener(httplib::Server& s) : server(s), thread([&s] { s.listen_after_bind(); })
    {
        server.wait_until_ready();
    }
    ~Listener() { server.stop(); thread.join(); }
};

void check_disk(const fs::path& path, const json& expected, const std::string& id)
{
    if (expected.is_null()) {
        check(!fs::exists(path), id + ": unexpected file");
        return;
    }
    std::ifstream in(path, std::ios::binary);
    check(in.is_open(), id + ": missing file");
    const std::string actual{std::istreambuf_iterator<char>(in), {}};
    check(actual == expected.get_ref<const std::string&>(), id + ": disk bytes differ");
}

void run(const json& fixture)
{
    Scratch mount;
    std::atomic<int> revision{1}; // read -> write -> narrowed back to read
    std::atomic<bool> files_scope{true}, notes_visible{false};
    httplib::Server server;
    server.new_task_queue = [] { return new httplib::ThreadPool(2); };
    server.set_keep_alive_max_count(64);
    LlmVfsHost host;
    host.roots = [&] { return std::vector<VfsRoot>{{"notes", "Notes", media::path::path_to_utf8(mount.path)}}; };
    host.authorize = [&](const auto&, auto&, LlmVfsAccess& access) {
        access.files = files_scope.load();
        access.device_id = "fixture-peer";
        access.grant_revision = revision.load();
        access.write = access.grant_revision == 2;
        access.mount_allowed = [visible = notes_visible.load()](auto name) { return visible && name == "notes"; };
        return true;
    };
    register_llm_vfs_routes(server, std::move(host));
    server.set_post_routing_handler([](const auto& req, auto& res) {
        res.set_header("X-Test-Peer-Port", std::to_string(req.remote_port));
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    check(port > 0, "could not bind loopback");
    Listener listening(server);
    httplib::Client client("127.0.0.1", port);
    client.set_keep_alive(true);
    std::string peer_port;
    auto response = [&](httplib::Result result, const std::string& id, int status) {
        check(bool(result), id + ": transport: " + httplib::to_string(result.error()));
        check(result->status == status, id + ": expected " + std::to_string(status) + ", got "
              + std::to_string(result->status) + " " + result->body);
        const auto seen = result->get_header_value("X-Test-Peer-Port");
        check(!seen.empty() && std::stoi(seen) > 0, id + ": missing TCP peer port");
        if (peer_port.empty()) peer_port = seen;
        check(peer_port == seen, id + ": client reconnected");
        return json::parse(result->body);
    };
    auto mounts = [&](const char* id, int status) {
        return response(client.Get("/v1/vfs/mounts"), id, status);
    };
    const auto empty = mounts("authorized empty mounts", 200);
    check(empty.at("ok") == true && empty.at("mounts") == json::array(), "hidden root escaped mount filter");
    files_scope = false;
    const auto refused = mounts("files grant removed", 403);
    check(refused.at("ok") == false && refused.at("code") == "EACCES" && !refused.contains("mounts"),
          "removed files grant returned an empty success");
    files_scope = notes_visible = true;
    const auto listed = mounts("visible mounts", 200);
    check(listed.at("mounts").size() == 1 && listed.at("mounts").at(0).at("name") == "notes",
          "restored grant did not publish the fixture root");
    auto put = [&](const json& row) {
        const auto id = row.at("id").get<std::string>();
        const auto path = row.at("path").get<std::string>();
        httplib::Params params{{"mount", "notes"}, {"path", path}};
        if (row.at("create").get<bool>()) params.emplace("create", "1");
        const auto url = httplib::append_query_params("/v1/vfs/write", params);
        httplib::Headers headers;
        if (row.contains("op")) headers.emplace("X-Tanit-Op", row.at("op").get<std::string>());
        const int status = row.at("status");
        const auto result = response(client.Put(url, headers, row.at("body").get_ref<const std::string&>(),
                                                "application/octet-stream"), id, status);
        check(result.at("ok") == (status == 200), id + ": wrong JSON outcome");
        if (row.contains("code")) check(result.at("code") == row.at("code"), id + ": wrong errno");
        if (status == 403) check(result.at("vfs_revision") == revision.load(), id + ": stale grant");
        check_disk(mount.path / path, row.at("contents"), id);
        std::cout << id << ": " << status << ' ' << result.value("code", "OK") << ", disk OK\n";
        return result;
    };
    int rows = 0;
    json created;
    for (auto group : {"read", "commit", "write", "narrowed"}) {
        revision.store(std::string_view(group) == "read" ? 1 : std::string_view(group) == "narrowed" ? 3 : 2);
        for (const auto& row : fixture.at(group)) {
            const auto body = put(row);
            if (row.at("id") == "write.exclusive-create") created = body;
            if (row.at("id") == "write.exact-replay") check(body == created, "replay changed response");
            ++rows;
        }
    }
    check(rows == 8, "expected eight fixture cases");

    revision.store(2);
    std::string large(CPPHTTPLIB_RECV_BUFSIZ * 4 + 17, '\0');
    for (size_t i = 0; i < large.size(); ++i) large[i] = static_cast<char>(i % 251);
    json bulk = {{"id","large.create"}, {"path","large.bin"}, {"create",true}, {"op","bulk-create"},
                 {"body",large}, {"contents",large}, {"status",200}};
    const auto original = put(bulk);
    // A cached receipt alone cannot prove there was no second write. An
    // independent edit must survive replay of the original request verbatim.
    {
        std::fstream edited(mount.path / "large.bin", std::ios::in | std::ios::out | std::ios::binary);
        edited.put('!');
        edited.close();
        check(bool(edited), "could not mark the file between create and replay");
    }
    auto marked = large;
    marked.front() = '!';
    bulk["contents"] = marked;
    bulk["id"] = "large.replay";
    check(put(bulk) == original, "large replay changed response");
    bulk.erase("op"); // Force Store::write_stream to refuse MustNotExist before calling its feed.
    bulk.update(json{{"id","large.create-existing"}, {"status",409}, {"code","EEXIST"},
                     {"body",std::string(large.size(), 'x')}});
    put(bulk);
    auto stat = response(client.Get("/v1/vfs/stat?mount=notes&path=large.bin"), "post-refusal stat", 200);
    check(stat.at("node").at("size") == large.size(), "post-refusal stat size");
    std::cout << rows << " fixture cases; " << large.size() << "-byte create/replay/refusal and follow-up stat; "
              << "one TCP connection (peer port " << peer_port << ")\n";
}
} // namespace

int main(int argc, char** argv)
{
    try {
        check(argc == 2, "usage: vfs-transport-test conditional-writes.json");
        std::ifstream fixture(argv[1]);
        run(json::parse(fixture));
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
