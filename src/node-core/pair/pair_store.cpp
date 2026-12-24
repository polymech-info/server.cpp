#include "lan/pair_store.hpp"

#include "pm/node/sessions.hpp"

#include "commands/batch_queue.hpp"
#include "string/string_utils.hpp"

#include <nlohmann/json.hpp>
#include <picosha2.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <system_error>
#include <unordered_map>
#if defined(_WIN32)
#    include <io.h>
#else
#    include <fcntl.h>
#    include <sys/file.h>
#    include <unistd.h>
#endif

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <windows.h>
#    include <bcrypt.h>
#    if defined(_MSC_VER)
#        pragma comment(lib, "bcrypt.lib")
#    endif
#endif

namespace pm::lan {
namespace {

/// The widest network a grant may name: `10.0.0.0/8`, `127.0.0.0/8`.
constexpr int k_min_grant_prefix = 8;

/// Writers take this exclusively, with an exclusive file lock.
/// Readers share it and a shared file lock. Another process writes when it
/// acquires the exclusive file lock.
std::shared_mutex& store_mutex()
{
    static std::shared_mutex mu;
    return mu;
}

std::mutex& cache_mutex()
{
    static std::mutex mu;
    return mu;
}

struct DocCache {
    bool present = false;
    /// SHA-256 of the file bytes. A same-mtime replacement still misses.
    std::string hash;
    std::string identity;
    std::vector<Peer> rows;
};

std::unordered_map<std::string, DocCache>& doc_cache()
{
    static std::unordered_map<std::string, DocCache> table;
    return table;
}

std::string cache_key(const std::filesystem::path& file)
{
    return file.lexically_normal().generic_string();
}

void publish_cache(const std::filesystem::path& file, std::string_view identity, const std::vector<Peer>& rows,
                   std::string hash);

bool random_bytes(std::uint8_t* out, std::size_t n)
{
#if defined(_WIN32)
    return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out, static_cast<ULONG>(n),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
    std::ifstream in("/dev/urandom", std::ios::binary);
    if (!in)
        return false;
    in.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
    return in.gcount() == static_cast<std::streamsize>(n);
#endif
}

std::string sha256_hex(std::string_view text)
{
    return picosha2::hash256_hex_string(std::string(text));
}

} // namespace

std::string token_fingerprint(std::string_view token)
{
    if (token.empty())
        return {};
    const std::string hex = picosha2::hash256_hex_string(std::string(token));
    return hex.size() >= 8 ? hex.substr(0, 8) : hex;
}

namespace {

bool same_bytes(std::string_view a, std::string_view b) noexcept
{
    unsigned diff = static_cast<unsigned>(a.size() ^ b.size());
    const std::size_t n = a.size() < b.size() ? a.size() : b.size();
    for (std::size_t i = 0; i < n; ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

bool parse_ipv4(std::string_view text, std::uint32_t& out) noexcept
{
    std::uint32_t value = 0;
    int parts = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        if (text[i] < '0' || text[i] > '9')
            return false;
        std::uint32_t part = 0;
        int digits = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            part = part * 10 + static_cast<std::uint32_t>(text[i] - '0');
            if (++digits > 3 || part > 255)
                return false;
            ++i;
        }
        value = (value << 8) | part;
        ++parts;
        if (i == text.size())
            break;
        if (text[i] != '.' || parts == 4)
            return false;
        ++i;
        if (i == text.size())
            return false;
    }
    if (parts != 4)
        return false;
    out = value;
    return true;
}

bool parse_cidr(std::string_view cidr, std::uint32_t& net, std::uint32_t& mask) noexcept
{
    const auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash + 1 >= cidr.size() || cidr.size() - slash > 3)
        return false;
    int len = 0;
    for (std::size_t i = slash + 1; i < cidr.size(); ++i) {
        if (cidr[i] < '0' || cidr[i] > '9')
            return false;
        len = len * 10 + (cidr[i] - '0');
    }
    if (len > 32)
        return false;
    std::uint32_t address = 0;
    if (!parse_ipv4(cidr.substr(0, slash), address))
        return false;
    mask = len == 0 ? 0u : 0xFFFFFFFFu << (32 - len);
    net = address & mask;
    return true;
}

std::string format_ipv4(std::uint32_t value)
{
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (value >> 24) & 255u, (value >> 16) & 255u,
                  (value >> 8) & 255u, value & 255u);
    return buf;
}

Trust parse_trust(const std::string& text) noexcept
{
    if (text == "paired")
        return Trust::Paired;
    if (text == "verifying")
        return Trust::Verifying;
    // An unknown word must not read as paired.
    return Trust::Revoked;
}

const char* switch_level(const std::string& value) noexcept
{
    if (value == "on")
        return "use";
    // `ask` is stored as written. It never reads as `on`.
    return value == "ask" ? "ask" : "off";
}

bool resource_matches(std::string_view pattern, std::string_view resource) noexcept
{
    if (pattern == "*")
        return true;
    if (!pattern.empty() && pattern.back() == '*') {
        const std::string_view prefix = pattern.substr(0, pattern.size() - 1);
        return resource.size() >= prefix.size() && resource.substr(0, prefix.size()) == prefix;
    }
    return pattern == resource;
}

/// `off` is an inactive rule. An allowing rule still wins; `off` is not a deny
/// that overrides a broader allow.
bool rule_inactive(const nlohmann::json& rule) noexcept
{
    if (!rule.is_object())
        return true;
    const std::string level = rule.value("level", std::string{});
    return level.empty() || level == "off";
}

bool known_rule_level(std::string_view capability, std::string_view level) noexcept
{
    if (capability == k_cap_vfs)
        return level == "off" || level == "ask" || level == "read" || level == "write";
    if (capability == k_cap_search)
        return level == "off" || level == "ask" || level == "metadata" || level == "content";
    return level == "off" || level == "ask" || level == "use";
}

/// True when a setter may replace this capability. More than one rule is a
/// policy the scalar editors cannot represent, so they refuse and write nothing.
bool rules_editable(const Grant& grant, const char* id, std::string& err)
{
    const auto found = grant.capability_extra.find(id);
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].size() <= 1)
        return true;
    err = "this capability has more than one rule";
    return false;
}

/// One rule in `capability_extra`. A later edit replaces that capability's rules.
void store_rule(Grant& grant, const char* id, const char* level, const std::vector<std::string>* networks,
                std::string_view resource = {}, const std::vector<std::string>* resources = nullptr)
{
    nlohmann::json rule = {{"level", level}};
    // An explicit list, including an empty one, replaces the rule. One resource
    // string is the consent path. Neither one keeps whatever the rule already named.
    if (resources)
        rule["resources"] = *resources;
    else if (!resource.empty())
        rule["resources"] = nlohmann::json::array({std::string(resource)});
    const auto found = grant.capability_extra.find(id);
    const bool one = found != grant.capability_extra.end() && found->second.is_object()
                     && found->second.contains("rules") && found->second["rules"].is_array()
                     && found->second["rules"].size() == 1 && found->second["rules"][0].is_object();
    // A non-empty list is the only set of listeners. An empty list clears the
    // listener, so the rule matches every address. A null list keeps a
    // condition the scalar editor does not edit.
    if (networks) {
        if (!networks->empty())
            rule["conditions"] = {{"networks", *networks}};
    } else if (one && found->second["rules"][0].contains("conditions"))
        rule["conditions"] = found->second["rules"][0]["conditions"];
    if (!resources && resource.empty() && one && found->second["rules"][0].contains("resources"))
        rule["resources"] = found->second["rules"][0]["resources"];
    grant.capability_extra[id] = {{"rules", nlohmann::json::array({std::move(rule)})}};
}

nlohmann::json emit_capability(const Grant& grant, const char* id, int revision, const char* level,
                               const std::vector<std::string>* networks)
{
    nlohmann::json rules;
    const auto extra = grant.capability_extra.find(id);
    if (extra != grant.capability_extra.end() && extra->second.is_object() && extra->second.contains("rules")
        && extra->second["rules"].is_array())
        rules = extra->second["rules"];
    else {
        nlohmann::json rule = {{"level", level}};
        if (networks && !networks->empty())
            rule["conditions"] = {{"networks", *networks}};
        rules = nlohmann::json::array({std::move(rule)});
    }
    return {{"revision", (std::max)(1, revision)}, {"rules", std::move(rules)}};
}

bool rules_valid(const nlohmann::json& rules, std::string& err)
{
    if (!rules.is_array() || rules.empty()) {
        err = "the pair file is not valid";
        return false;
    }
    for (const auto& rule : rules) {
        if (!rule.is_object() || !rule.contains("level") || !rule["level"].is_string()
            || rule["level"].get<std::string>().empty() || rule["level"] == "on") {
            err = "the pair file is not valid";
            return false;
        }
        for (auto key = rule.begin(); key != rule.end(); ++key) {
            if (key.key() != "level" && key.key() != "resources" && key.key() != "conditions") {
                err = "the pair file is not valid";
                return false;
            }
        }
        if (rule.contains("resources")) {
            if (!rule["resources"].is_array()) {
                err = "the pair file is not valid";
                return false;
            }
            for (const auto& item : rule["resources"]) {
                if (!item.is_string() || item.get<std::string>().empty()) {
                    err = "the pair file is not valid";
                    return false;
                }
            }
        }
        if (!rule.contains("conditions"))
            continue;
        if (!rule["conditions"].is_object()) {
            err = "the pair file is not valid";
            return false;
        }
        for (auto it = rule["conditions"].begin(); it != rule["conditions"].end(); ++it) {
            if (it.key() == "until" || it.key() == "idle_sec") {
                if (!it.value().is_number_integer() || it.value().get<std::int64_t>() < 0) {
                    err = "the pair file is not valid";
                    return false;
                }
                continue;
            }
            if (it.key() != "networks" || !it.value().is_array()) {
                err = "the pair file is not valid";
                return false;
            }
            for (const auto& row : it.value()) {
                if (!row.is_string() || !cidr_valid(row.get<std::string>())) {
                    err = "the pair file is not valid";
                    return false;
                }
                const std::string cidr = row.get<std::string>();
                const auto slash = cidr.rfind('/');
                if (slash == std::string::npos || std::stoi(cidr.substr(slash + 1)) < k_min_grant_prefix) {
                    err = "the pair file is not valid";
                    return false;
                }
            }
        }
    }
    return true;
}

bool read_switch_level(const std::string& level, std::string& out, std::string& err)
{
    out = "off";
    if (level.empty() || level == "off")
        return true;
    if (level == "use") {
        out = "on";
        return true;
    }
    if (level == "ask") {
        out = "ask";
        return true;
    }
    err = "the pair file is not valid";
    return false;
}

std::string text_of(const nlohmann::json& row, const char* key)
{
    return row.contains(key) && row[key].is_string() ? row[key].get<std::string>() : std::string{};
}

bool same_pin(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        unsigned char x = static_cast<unsigned char>(a[i]);
        unsigned char y = static_cast<unsigned char>(b[i]);
        if (x >= 'A' && x <= 'F')
            x = static_cast<unsigned char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'F')
            y = static_cast<unsigned char>(y - 'A' + 'a');
        if (x != y)
            return false;
    }
    return true;
}

bool pin_hex(std::string_view text)
{
    if (text.size() != 64)
        return false;
    for (unsigned char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex)
            return false;
    }
    return true;
}

/// `https://hostname[:port][/]`, `https://ipv4[:port][/]`, or `https://[ipv6][:port][/]`.
/// No userinfo, query, fragment, or other path.
bool https_url(std::string_view url)
{
    if (url.size() < 9 || url.size() > 200 || url.rfind("https://", 0) != 0)
        return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7f || c == '"' || c == '\\' || c == '@' || c == '?' || c == '#')
            return false;
    }
    std::string_view rest = url.substr(8);
    if (rest.empty())
        return false;
    if (rest.front() == '[') {
        const auto end = rest.find(']');
        if (end == std::string_view::npos || end < 2)
            return false;
        const std::string_view host = rest.substr(1, end - 1);
        if (host.find(':') == std::string_view::npos)
            return false;
        rest.remove_prefix(end + 1);
    } else {
        const auto slash = rest.find('/');
        const auto colon = rest.find(':');
        const auto host_end = (std::min)(slash, colon);
        if (host_end == 0)
            return false;
        const std::string_view host = rest.substr(0, host_end == std::string_view::npos ? rest.size() : host_end);
        if (host.empty())
            return false;
        for (unsigned char c : host) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
                            || c == '-' || c == '_';
            if (!ok)
                return false;
        }
        rest.remove_prefix(host.size());
    }
    if (!rest.empty() && rest.front() == ':') {
        rest.remove_prefix(1);
        if (rest.empty() || rest.front() == '/')
            return false;
        int port = 0;
        std::size_t i = 0;
        while (i < rest.size() && rest[i] >= '0' && rest[i] <= '9') {
            port = port * 10 + (rest[i] - '0');
            if (port > 65535)
                return false;
            ++i;
        }
        if (i == 0 || port < 1)
            return false;
        rest.remove_prefix(i);
    }
    return rest.empty() || rest == "/";
}

/// Empty, or a wrapped token. `w1:` is the desktop secret store. `aks:v1:` is
/// the phone keystore. A `tn1_` token is plaintext and is never stored.
bool wrapped_dial_token(std::string_view token)
{
    if (token.empty())
        return true;
    if (token.size() > 4096 || token.rfind("tn1_", 0) == 0)
        return false;
    return token.rfind("w1:", 0) == 0 || token.rfind("aks:v1:", 0) == 0;
}

bool read_urls(const nlohmann::json& row, std::vector<std::string>& urls, std::string& err)
{
    urls.clear();
    if (!row.contains("urls"))
        return true;
    if (!row["urls"].is_array()) {
        err = "the pair file is not valid";
        return false;
    }
    for (const auto& item : row["urls"]) {
        if (!item.is_string() || !https_url(item.get<std::string>())) {
            err = "the pair file is not valid";
            return false;
        }
        urls.push_back(item.get<std::string>());
    }
    if (urls.size() > 8) {
        err = "the pair file is not valid";
        return false;
    }
    return true;
}

bool read_text(const std::filesystem::path& file, std::string& bytes, std::string& err)
{
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        err = "could not open the pair file";
        return false;
    }
    char buf[4096];
    while (in) {
        in.read(buf, sizeof(buf));
        bytes.append(buf, static_cast<std::size_t>(in.gcount()));
    }
    if (in.bad()) {
        err = "could not open the pair file";
        return false;
    }
    return true;
}

bool read_doc(std::string_view text, std::string& identity, std::vector<Peer>& out, std::string& err)
{
    out.clear();
    identity.clear();
    const nlohmann::json doc = nlohmann::json::parse(text, nullptr, false);
    if (!doc.is_object() || !doc.contains("devices") || !doc["devices"].is_array()) {
        err = "the pair file is not valid";
        return false;
    }
    // The desktop ticket file used `v`. This store uses `version`.
    if (doc.contains("v") && !doc.contains("version")) {
        err = "pair file uses ticket scopes";
        return false;
    }
    int version = 0;
    if (doc.contains("version") && doc["version"].is_number_integer())
        version = doc["version"].get<int>();
    if (version != 4) {
        err = "the pair file is version " + std::to_string(version)
              + "; only version 4 is supported. Delete it and pair the devices again";
        return false;
    }
    if (doc.contains("identity") && doc["identity"].is_string())
        identity = doc["identity"].get<std::string>();
    for (const auto& row : doc["devices"]) {
        if (!row.is_object() || (row.contains("scopes") && !row.contains("allow_peer"))) {
            err = row.is_object() && row.contains("scopes") ? "pair file uses ticket scopes"
                                                            : "the pair file is not valid";
            return false;
        }
        if (row.contains("outbound")) {
            err = "the pair file uses outbound; only allow_peer is supported. Delete it and pair the devices again";
            return false;
        }
        Peer peer;
        peer.id = text_of(row, "id");
        if (!peer_id_valid(peer.id)) {
            err = "the pair file has a device id that is not valid";
            return false;
        }
        peer.name = text_of(row, "name");
        peer.peer_fp = text_of(row, "peer_fp");
        peer.tls_fp = text_of(row, "tls_fp");
        if (!read_urls(row, peer.urls, err))
            return false;
        peer.dial_token = text_of(row, "dial_token");
        if (!wrapped_dial_token(peer.dial_token)) {
            err = "the pair file is not valid";
            return false;
        }
        peer.token_sha256 = text_of(row, "token_sha256");
        if (!peer.token_sha256.empty() && peer.token_sha256.size() != 64) {
            err = "the pair file is not valid";
            return false;
        }
        peer.trust = parse_trust(text_of(row, "trust"));
        if (!allow_peer_from_json(row.contains("allow_peer") ? row["allow_peer"] : nlohmann::json::object(),
                                  peer.allow_peer, err))
            return false;
        if (row.contains("allow_peer_revision")) {
            if (!row["allow_peer_revision"].is_number_integer()) {
                err = "the pair file is not valid";
                return false;
            }
            peer.allow_peer.revision = (std::max)(1, row["allow_peer_revision"].get<int>());
        }
        peer.created = text_of(row, "created");
        peer.last_seen = text_of(row, "last_seen");
        peer.guest = row.contains("guest") && row["guest"].is_boolean() && row["guest"].get<bool>();
        if (row.contains("token_until") && row["token_until"].is_number_integer())
            peer.token_until = row["token_until"].get<std::int64_t>();
        for (const auto& have : out) {
            if (have.id == peer.id
                || (!peer.token_sha256.empty() && have.token_sha256 == peer.token_sha256)) {
                err = "the pair file is not valid";
                return false;
            }
        }
        out.push_back(std::move(peer));
    }
    return true;
}

bool write_doc(const std::filesystem::path& file, std::string_view identity,
               const std::vector<Peer>& rows, std::string& err, bool backup = true)
{
    nlohmann::json devices = nlohmann::json::array();
    for (const auto& peer : rows) {
        devices.push_back({
            {"id", peer.id},
            {"name", peer.name},
            {"peer_fp", peer.peer_fp},
            {"tls_fp", peer.tls_fp},
            {"urls", peer.urls},
            {"dial_token", peer.dial_token},
            {"token_sha256", peer.token_sha256},
            {"trust", trust_name(peer.trust)},
            {"allow_peer", allow_peer_json(peer.allow_peer)},
            {"allow_peer_revision", peer.allow_peer.revision},
            {"created", peer.created},
            {"last_seen", peer.last_seen},
            {"guest", peer.guest},
            {"token_until", peer.token_until},
        });
    }
    std::error_code ec;
    if (!file.parent_path().empty())
        std::filesystem::create_directories(file.parent_path(), ec);
    std::filesystem::path tmp = file;
    tmp += ".tmp";
    std::filesystem::path bak = file;
    bak += ".bak";
    const std::string body =
        nlohmann::json{{"version", 4}, {"identity", std::string(identity)}, {"devices", std::move(devices)}}
            .dump(2);
#if defined(_WIN32)
    FILE* fp = _wfopen(tmp.c_str(), L"wb");
#else
    FILE* fp = std::fopen(tmp.string().c_str(), "wb");
#endif
    if (!fp) {
        err = "could not write the pair file";
        return false;
    }
    bool wrote = std::fwrite(body.data(), 1, body.size(), fp) == body.size();
    if (wrote && std::fflush(fp) != 0)
        wrote = false;
#if defined(_WIN32)
    if (wrote && _commit(_fileno(fp)) != 0)
        wrote = false;
#else
    if (wrote && fsync(fileno(fp)) != 0)
        wrote = false;
#endif
    std::fclose(fp);
    if (!wrote) {
        std::filesystem::remove(tmp, ec);
        err = "could not write the pair file";
        return false;
    }
    if (backup && std::filesystem::exists(file, ec)) {
#if defined(_WIN32)
        if (!CopyFileW(file.c_str(), bak.c_str(), FALSE)) {
            std::filesystem::remove(tmp, ec);
            err = "could not back up the pair file";
            return false;
        }
#else
        std::filesystem::copy_file(file, bak, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            err = "could not back up the pair file";
            return false;
        }
#endif
    }
#if defined(_WIN32)
    // Replace a file a listener may still have open.
    bool replaced = false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(tmp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            replaced = true;
            break;
        }
        ::Sleep(10);
    }
    if (!replaced) {
        std::filesystem::remove(tmp, ec);
        err = "could not replace the pair file";
        return false;
    }
#else
    std::filesystem::rename(tmp, file, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        err = "could not replace the pair file";
        return false;
    }
#endif
    publish_cache(file, identity, rows, sha256_hex(body));
    return true;
}

void publish_cache(const std::filesystem::path& file, std::string_view identity, const std::vector<Peer>& rows,
                   std::string hash)
{
    std::lock_guard<std::mutex> cache(cache_mutex());
    DocCache slot;
    slot.present = true;
    slot.hash = std::move(hash);
    slot.identity = std::string(identity);
    slot.rows = rows;
    doc_cache()[cache_key(file)] = std::move(slot);
}

/// Caller holds `store_mutex`. A missing file yields no peers. A file that
/// cannot be read or parsed yields an error and does not look like an empty store.
bool read_cached(const std::filesystem::path& file, std::string& identity, std::vector<Peer>& out,
                 std::string& err)
{
    out.clear();
    identity.clear();
    std::error_code ec;
    const bool exists = std::filesystem::is_regular_file(file, ec);
    std::lock_guard<std::mutex> cache(cache_mutex());
    auto& slot = doc_cache()[cache_key(file)];
    if (!exists) {
        slot = {};
        return true;
    }
    if (ec) {
        err = "could not open the pair file";
        return false;
    }
    std::string bytes;
    if (!read_text(file, bytes, err))
        return false;
    const std::string hash = sha256_hex(bytes);
    if (slot.present && slot.hash == hash) {
        identity = slot.identity;
        out = slot.rows;
        return true;
    }
    if (!read_doc(bytes, identity, out, err)) {
        slot = {};
        return false;
    }
    slot.present = true;
    slot.hash = hash;
    slot.identity = identity;
    slot.rows = out;
    return true;
}

class StoreGate {
public:
    StoreGate(const std::filesystem::path& file, std::string& err, bool exclusive = true)
    {
        std::error_code ec;
        if (!file.parent_path().empty())
            std::filesystem::create_directories(file.parent_path(), ec);
        if (!acquire(file, exclusive, err))
            return;
        if (exclusive)
            unique_ = std::unique_lock<std::shared_mutex>(store_mutex());
        else
            shared_ = std::shared_lock<std::shared_mutex>(store_mutex());
        held_ = true;
    }

    ~StoreGate()
    {
        drop_mem();
        release();
    }

    StoreGate(const StoreGate&) = delete;
    StoreGate& operator=(const StoreGate&) = delete;

    explicit operator bool() const { return held_; }

    /// Drop the store lock before a callback that may read the pair file.
    void unlock()
    {
        drop_mem();
        release();
        held_ = false;
    }

private:
    void drop_mem()
    {
        if (unique_.owns_lock())
            unique_.unlock();
        if (shared_.owns_lock())
            shared_.unlock();
    }

    bool acquire(const std::filesystem::path& file, bool exclusive, std::string& err)
    {
        std::filesystem::path lock_path = file;
        lock_path += ".lock";
#if defined(_WIN32)
        handle_ = CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            err = "could not lock the pair file";
            return false;
        }
        OVERLAPPED overlapped{};
        const DWORD flags = exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0;
        if (!LockFileEx(handle_, flags, 0, 1, 0, &overlapped)) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            err = "could not lock the pair file";
            return false;
        }
#else
        fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT, 0600);
        if (fd_ < 0 || ::flock(fd_, exclusive ? LOCK_EX : LOCK_SH) != 0) {
            if (fd_ >= 0)
                ::close(fd_);
            fd_ = -1;
            err = "could not lock the pair file";
            return false;
        }
#endif
        return true;
    }

    void release()
    {
#if defined(_WIN32)
        if (handle_ == INVALID_HANDLE_VALUE)
            return;
        OVERLAPPED overlapped{};
        UnlockFileEx(handle_, 0, 1, 0, &overlapped);
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
#else
        if (fd_ < 0)
            return;
        ::flock(fd_, LOCK_UN);
        ::close(fd_);
        fd_ = -1;
#endif
    }

    bool held_ = false;
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
    std::unique_lock<std::shared_mutex> unique_;
    std::shared_lock<std::shared_mutex> shared_;
};

bool read_locked(const std::filesystem::path& file, std::string& identity, std::vector<Peer>& out,
                 std::string& err)
{
    StoreGate gate(file, err, false);
    if (!gate)
        return false;
    return read_cached(file, identity, out, err);
}

Peer* row_of(std::vector<Peer>& rows, std::string_view id)
{
    for (auto& row : rows)
        if (row.id == id)
            return &row;
    return nullptr;
}

} // namespace

bool pair_listen_url(std::string_view url) noexcept
{
    return https_url(url) && url.find('@') == std::string_view::npos;
}

bool pair_return_token(std::string_view token) noexcept
{
    if (token.size() < 20 || token.size() > 120 || token.rfind("tn1_", 0) != 0)
        return false;
    for (unsigned char c : token) {
        if (c <= 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

const char* trust_name(Trust trust) noexcept
{
    switch (trust) {
    case Trust::Verifying: return "verifying";
    case Trust::Paired:    return "paired";
    case Trust::Revoked:   return "revoked";
    }
    return "revoked";
}

const char* vfs_grant_name(VfsGrant grant) noexcept
{
    switch (grant) {
    case VfsGrant::Off:   return "off";
    case VfsGrant::Read:  return "read";
    case VfsGrant::Write: return "write";
    }
    return "off";
}

bool parse_vfs_grant(std::string_view text, VfsGrant& out) noexcept
{
    if (text == "off") {
        out = VfsGrant::Off;
        return true;
    }
    if (text == "read") {
        out = VfsGrant::Read;
        return true;
    }
    if (text == "write") {
        out = VfsGrant::Write;
        return true;
    }
    return false;
}

bool cidr_valid(std::string_view cidr) noexcept
{
    std::uint32_t net = 0;
    std::uint32_t mask = 0;
    return parse_cidr(cidr, net, mask);
}

bool cidr_contains(std::string_view cidr, std::string_view ipv4) noexcept
{
    std::uint32_t net = 0;
    std::uint32_t mask = 0;
    std::uint32_t address = 0;
    if (!parse_cidr(cidr, net, mask) || !parse_ipv4(ipv4, address))
        return false;
    return (address & mask) == net;
}

std::string cidr_of(std::string_view ipv4, int prefix_len)
{
    std::uint32_t address = 0;
    if (prefix_len < 0 || prefix_len > 32 || !parse_ipv4(ipv4, address))
        return {};
    const std::uint32_t mask = prefix_len == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix_len);
    return format_ipv4(address & mask) + "/" + std::to_string(prefix_len);
}

bool rule_names_network(const nlohmann::json& rule, std::string_view local_ipv4) noexcept
{
    if (rule_inactive(rule) || !rule.contains("conditions") || !rule["conditions"].is_object()
        || !rule["conditions"].contains("networks") || !rule["conditions"]["networks"].is_array())
        return false;
    for (const auto& row : rule["conditions"]["networks"]) {
        const auto* cidr = row.get_ptr<const std::string*>();
        if (cidr && cidr_contains(*cidr, local_ipv4))
            return true;
    }
    return false;
}

bool network_granted(const Grant& grant, std::string_view local_ipv4) noexcept
{
    // A live rule on any known capability can name the arrival address.
    // An inactive rule does not. A rule with no network list does not match.
    bool saw_rules = false;
    const char* ids[] = {k_cap_vfs, k_cap_audio_capture, k_cap_video_capture,
                         k_cap_chat_turn, k_cap_tools_call, k_cap_search, k_cap_host_wake};
    for (const char* id : ids) {
        const auto found = grant.capability_extra.find(id);
        if (found == grant.capability_extra.end() || !found->second.is_object()
            || !found->second.contains("rules") || !found->second["rules"].is_array())
            continue;
        saw_rules = true;
        for (const auto& rule : found->second["rules"]) {
            if (rule_names_network(rule, local_ipv4))
                return true;
        }
    }
    if (saw_rules)
        return false;
    for (const auto& cidr : grant.networks)
        if (cidr_contains(cidr, local_ipv4))
            return true;
    return false;
}

std::string derive_peer_id(std::string_view key)
{
    return sha256_hex(key).substr(0, 16);
}

bool peer_id_valid(std::string_view id) noexcept
{
    if (id.empty() || id.size() > 64)
        return false;
    for (unsigned char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok)
            return false;
    }
    return true;
}

bool guest_peer_id(std::string_view id) noexcept
{
    if (id.size() < 5 || id.size() > 64 || id.rfind("web-", 0) != 0)
        return false;
    return peer_id_valid(id);
}

bool peer_is_guest(const Peer& peer) noexcept
{
    return peer.guest || guest_peer_id(peer.id);
}

bool grant_scope_known(std::string_view scope) noexcept
{
    return scope == "files" || scope == "audio" || scope == "video" || scope == "chat" ||
           scope == "tools" || scope == "search" || scope == "wake";
}

bool grant_set_scope(Grant& grant, std::string_view scope)
{
    const char* id = nullptr;
    const char* level = nullptr;
    if (scope == "files") {
        grant.vfs = VfsGrant::Write;
        grant.vfs_ask = false;
        id = k_cap_vfs;
        level = "write";
    } else if (scope == "audio") {
        grant.audio = "on";
        id = k_cap_audio_capture;
        level = "use";
    } else if (scope == "video") {
        grant.video = "on";
        id = k_cap_video_capture;
        level = "use";
    } else if (scope == "chat") {
        grant.chat = "on";
        id = k_cap_chat_turn;
        level = "use";
    } else if (scope == "tools") {
        grant.tools = "on";
        id = k_cap_tools_call;
        level = "use";
    } else if (scope == "search") {
        // A ticket that names search may query. Opening stays off until content.
        grant.search = "metadata";
        id = k_cap_search;
        level = "metadata";
    } else if (scope == "wake") {
        grant.wake = "on";
        id = k_cap_host_wake;
        level = "use";
    }
    if (!id)
        return false;
    // The rule is what grant_authorize reads. The scalar fields are the projection.
    grant.capability_extra[id] = {{"rules", nlohmann::json::array({nlohmann::json{{"level", level}}})}};
    return true;
}

std::vector<std::string> grant_scopes(const Grant& grant)
{
    // A projection of the semantic query. A scope is listed when its
    // capability allows use. `ask` and reserved capabilities never appear.
    struct Scope {
        const char* name;
        const char* capability;
        const char* operation;
    };
    const Scope table[] = {
        {"files", k_cap_vfs, "read"},
        {"audio", k_cap_audio_capture, "start"},
        {"video", k_cap_video_capture, "start"},
        {"chat", k_cap_chat_turn, "turn"},
        {"tools", k_cap_tools_call, "call"},
        {"search", k_cap_search, "query"},
        {"search.content", k_cap_search, "read"},
        {"wake", k_cap_host_wake, "send"},
    };
    std::vector<std::string> scopes;
    for (const Scope& scope : table) {
        if (grant_describe(grant, scope.capability, scope.operation) == Decision::Allow)
            scopes.emplace_back(scope.name);
    }
    return scopes;
}

bool capability_known(std::string_view id) noexcept
{
    return id == k_cap_vfs || id == k_cap_audio_capture || id == k_cap_video_capture ||
           id == k_cap_chat_turn || id == k_cap_tools_call || id == k_cap_search ||
           id == k_cap_host_wake;
}

bool capability_reserved(std::string_view id) noexcept
{
    return id == k_cap_audio_playback || id == k_cap_video_control || id == k_cap_chat_realtime ||
           id == k_cap_speech_stt || id == k_cap_speech_tts || id == k_cap_host_open;
}

bool grant_has_rules(const Grant& grant, std::string_view capability) noexcept
{
    const auto found = grant.capability_extra.find(std::string(capability));
    return found != grant.capability_extra.end() && found->second.is_object()
           && found->second.contains("rules") && found->second["rules"].is_array();
}

ResourcePolicy grant_resource_policy(const Grant& grant, std::string_view capability) noexcept
{
    const auto found = grant.capability_extra.find(std::string(capability));
    if (found != grant.capability_extra.end() && found->second.is_object()
        && found->second.contains("rules")) {
        const auto& rules = found->second["rules"];
        if (!rules.is_array())
            return ResourcePolicy::Invalid;
        bool unrestricted = false;
        bool restricted = false;
        bool live = false;
        for (const auto& rule : rules) {
            if (!rule.is_object())
                return ResourcePolicy::Invalid;
            if (rule_inactive(rule))
                continue;
            live = true;
            if (!rule.contains("resources")) {
                unrestricted = true;
                continue;
            }
            const auto& resources = rule["resources"];
            if (!resources.is_array())
                return ResourcePolicy::Invalid;
            for (const auto& item : resources) {
                if (!item.is_string() || item.get<std::string>().empty())
                    return ResourcePolicy::Invalid;
            }
            restricted = true;
        }
        if (!live)
            return ResourcePolicy::Restricted;
        if (unrestricted)
            return ResourcePolicy::Unrestricted;
        return restricted ? ResourcePolicy::Restricted : ResourcePolicy::Invalid;
    }
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("resources"))
        return ResourcePolicy::Unrestricted;
    const auto& node = found->second["resources"];
    if (!node.is_array())
        return ResourcePolicy::Invalid;
    if (node.empty())
        return ResourcePolicy::Invalid;
    for (const auto& item : node) {
        if (!item.is_string() || item.get<std::string>().empty())
            return ResourcePolicy::Invalid;
    }
    return ResourcePolicy::Restricted;
}

std::vector<std::string> grant_resources(const Grant& grant, std::string_view capability)
{
    std::vector<std::string> out;
    if (grant_resource_policy(grant, capability) != ResourcePolicy::Restricted)
        return out;
    const auto found = grant.capability_extra.find(std::string(capability));
    if (found == grant.capability_extra.end() || !found->second.is_object())
        return out;
    if (found->second.contains("rules") && found->second["rules"].is_array()) {
        for (const auto& rule : found->second["rules"]) {
            if (rule_inactive(rule) || !rule.contains("resources") || !rule["resources"].is_array())
                continue;
            for (const auto& item : rule["resources"]) {
                if (item.is_string() && !item.get<std::string>().empty())
                    out.push_back(item.get<std::string>());
            }
        }
        return out;
    }
    if (!found->second.contains("resources") || !found->second["resources"].is_array())
        return out;
    for (const auto& item : found->second["resources"]) {
        if (item.is_string())
            out.push_back(item.get<std::string>());
    }
    return out;
}

bool grant_resource_allowed(const Grant& grant, std::string_view capability, std::string_view resource)
{
    const ResourcePolicy policy = grant_resource_policy(grant, capability);
    if (policy == ResourcePolicy::Invalid)
        return false;
    if (policy == ResourcePolicy::Unrestricted)
        return true;
    if (resource.empty())
        return false;
    if (grant_has_rules(grant, capability)) {
        const auto& rules = grant.capability_extra.find(std::string(capability))->second["rules"];
        for (const auto& rule : rules) {
            if (rule_inactive(rule) || !rule.contains("resources") || !rule["resources"].is_array())
                continue;
            for (const auto& item : rule["resources"]) {
                if (!item.is_string())
                    continue;
                const auto entry = item.get<std::string>();
                if (resource_matches(entry, resource))
                    return true;
                constexpr std::string_view mount_prefix = "mount:";
                if (capability == k_cap_vfs && resource.substr(0, mount_prefix.size()) == mount_prefix
                    && resource_matches(entry, resource.substr(mount_prefix.size())))
                    return true;
            }
        }
        return false;
    }
    const auto resources = grant_resources(grant, capability);
    // A vfs entry may name the mount bare (`photos`) or as `mount:photos`.
    constexpr std::string_view mount_prefix = "mount:";
    const bool vfs_mount = capability == k_cap_vfs && resource.substr(0, mount_prefix.size()) == mount_prefix;
    for (const auto& entry : resources) {
        if (resource_matches(entry, resource))
            return true;
        if (vfs_mount && resource_matches(entry, resource.substr(mount_prefix.size())))
            return true;
    }
    return false;
}

namespace {

Decision level_decision(std::string_view capability, std::string_view level, std::string_view operation)
{
    if (level.empty() || level == "off")
        return Decision::Deny;
    if (capability == k_cap_vfs) {
        const bool read_op = operation == "list" || operation == "stat" || operation == "read" ||
                             operation == "resolve";
        const bool write_op = operation == "write" || operation == "mkdir" || operation == "move" ||
                              operation == "delete";
        if (level == "ask" && (read_op || write_op))
            return Decision::Ask;
        if (level == "read" && read_op)
            return Decision::Allow;
        if (level == "write" && (read_op || write_op))
            return Decision::Allow;
        return Decision::Deny;
    }
    if (capability == k_cap_search) {
        const bool query = operation == "query";
        const bool read = operation == "read";
        if (level == "ask" && (query || read))
            return Decision::Ask;
        if ((level == "metadata" || level == "content") && query)
            return Decision::Allow;
        if (level == "content" && read)
            return Decision::Allow;
        return Decision::Deny;
    }
    const bool known_op = (capability == k_cap_audio_capture && operation == "start")
                          || (capability == k_cap_video_capture && operation == "start")
                          || (capability == k_cap_chat_turn && operation == "turn")
                          || (capability == k_cap_tools_call && operation == "call")
                          || (capability == k_cap_host_wake && (operation == "send" || operation == "start"));
    if (!known_op)
        return Decision::Deny;
    if (level == "use")
        return Decision::Allow;
    if (level == "ask")
        return Decision::Ask;
    return Decision::Deny;
}

bool rule_resource_ok(std::string_view capability, const nlohmann::json& rule, std::string_view resource,
                      bool describe)
{
    if (!rule.contains("resources"))
        return true;
    if (!rule["resources"].is_array() || rule["resources"].empty())
        return false;
    if (resource.empty())
        return describe;
    constexpr std::string_view mount_prefix = "mount:";
    const bool vfs_mount = capability == k_cap_vfs && resource.size() >= mount_prefix.size()
                           && resource.substr(0, mount_prefix.size()) == mount_prefix;
    for (const auto& item : rule["resources"]) {
        if (!item.is_string())
            return false;
        const auto entry = item.get<std::string>();
        if (resource_matches(entry, resource))
            return true;
        if (vfs_mount && resource_matches(entry, resource.substr(mount_prefix.size())))
            return true;
    }
    return false;
}

bool rule_network_ok(const nlohmann::json& rule, std::string_view local_ipv4, bool describe)
{
    if (!rule.contains("conditions"))
        return true;
    const auto& conditions = rule["conditions"];
    if (!conditions.is_object())
        return false;
    // Lifetime (`until`, `idle_sec`) can sit on a rule with no network list.
    // That is not a deny: the rule still matches every arrival address.
    if (!conditions.contains("networks"))
        return true;
    if (!conditions["networks"].is_array())
        return false;
    // An empty list is the saved form of "no restriction". It must not deny
    // every arrival address: that is how a paired phone lost folder calls
    // while the mount list, which names no folder, still succeeded.
    if (conditions["networks"].empty())
        return true;
    if (local_ipv4.empty())
        return describe;
    for (const auto& row : conditions["networks"]) {
        if (row.is_string() && cidr_contains(row.get<std::string>(), local_ipv4))
            return true;
    }
    return false;
}

} // namespace

static Decision grant_decide(const Grant& grant, std::string_view capability, std::string_view operation,
                            std::string_view resource, std::string_view local_ipv4, bool describe)
{
    if (!capability_known(capability))
        return Decision::Unsupported;
    if (grant_has_rules(grant, capability)) {
        const auto& rules = grant.capability_extra.find(std::string(capability))->second["rules"];
        Decision decision = Decision::Deny;
        for (const auto& rule : rules) {
            if (!rule.is_object())
                continue;
            const auto level = rule.value("level", std::string{});
            const Decision one = level_decision(capability, level, operation);
            if (one == Decision::Deny)
                continue;
            if (!rule_network_ok(rule, local_ipv4, describe))
                continue;
            if (!rule_resource_ok(capability, rule, resource, describe)) {
                // Execution must name the resource. Ask still prompts.
                if (!describe && resource.empty() && one == Decision::Ask)
                    decision = Decision::Ask;
                continue;
            }
            if (one == Decision::Allow)
                return Decision::Allow;
            decision = Decision::Ask;
        }
        return decision;
    }
    return Decision::Deny;
}

Decision grant_authorize(const Grant& grant, std::string_view capability, std::string_view operation,
                         std::string_view resource, std::string_view local_ipv4)
{
    return grant_decide(grant, capability, operation, resource, local_ipv4, false);
}

Decision grant_authorize(const Grant& grant, std::string_view capability, std::string_view operation,
                         std::string_view resource, const ConnectionContext& connection)
{
    return grant_authorize(grant, capability, operation, resource, connection.local_address);
}

Decision grant_describe(const Grant& grant, std::string_view capability, std::string_view operation,
                        std::string_view local_ipv4)
{
    return grant_decide(grant, capability, operation, {}, local_ipv4, true);
}

int grant_capability_revision(const Grant& grant, std::string_view name) noexcept
{
    if (name == k_cap_vfs || name == "files")
        return grant.vfs_revision;
    if (name == k_cap_audio_capture || name == "audio")
        return grant.audio_revision;
    if (name == k_cap_video_capture || name == "video")
        return grant.video_revision;
    if (name == k_cap_chat_turn || name == "chat")
        return grant.chat_revision;
    if (name == k_cap_tools_call || name == "tools")
        return grant.tools_revision;
    if (name == k_cap_search || name == "search" || name == "search.content")
        return grant.search_revision;
    if (name == k_cap_host_wake || name == "wake")
        return grant.wake_revision;
    return 0;
}

nlohmann::json allow_peer_json(const Grant& grant)
{
    const char* vfs_level = grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs);
    const char* search_level = grant.search == "metadata" || grant.search == "content" || grant.search == "ask"
                                   ? grant.search.c_str()
                                   : "off";
    nlohmann::json doc = {
        {k_cap_vfs, emit_capability(grant, k_cap_vfs, grant.vfs_revision, vfs_level, &grant.networks)},
        {k_cap_audio_capture,
         emit_capability(grant, k_cap_audio_capture, grant.audio_revision, switch_level(grant.audio), nullptr)},
        {k_cap_video_capture,
         emit_capability(grant, k_cap_video_capture, grant.video_revision, switch_level(grant.video), nullptr)},
        {k_cap_chat_turn,
         emit_capability(grant, k_cap_chat_turn, grant.chat_revision, switch_level(grant.chat), nullptr)},
        {k_cap_tools_call,
         emit_capability(grant, k_cap_tools_call, grant.tools_revision, switch_level(grant.tools), nullptr)},
        {k_cap_search, emit_capability(grant, k_cap_search, grant.search_revision, search_level, nullptr)},
        {k_cap_host_wake,
         emit_capability(grant, k_cap_host_wake, grant.wake_revision, switch_level(grant.wake), nullptr)},
    };
    for (const auto& entry : grant.unknown_capabilities) {
        if (!capability_known(entry.first))
            doc[entry.first] = entry.second;
    }
    return doc;
}

bool allow_peer_from_json(const nlohmann::json& node, Grant& grant, std::string& err)
{
    grant = {};
    if (!node.is_object()) {
        err = "the pair file is not valid";
        return false;
    }
    for (auto it = node.begin(); it != node.end(); ++it) {
        const std::string& id = it.key();
        if (!capability_known(id)) {
            grant.unknown_capabilities[id] = it.value();
            continue;
        }
        if (!it.value().is_object() || it.value().contains("level") || !it.value().contains("rules")
            || !it.value().contains("revision") || !it.value()["revision"].is_number_integer()) {
            err = "the pair file is not valid";
            return false;
        }
        for (auto key = it.value().begin(); key != it.value().end(); ++key) {
            if (key.key() != "revision" && key.key() != "rules") {
                err = "the pair file is not valid";
                return false;
            }
        }
        const int revision = (std::max)(1, it.value()["revision"].get<int>());
        const nlohmann::json& rules = it.value()["rules"];
        if (!rules_valid(rules, err))
            return false;
        for (const auto& rule : rules) {
            if (!known_rule_level(id, rule["level"].get<std::string>())) {
                err = "the pair file is not valid";
                return false;
            }
        }
        grant.capability_extra[id] = {{"rules", rules}};
        if (id == k_cap_vfs && rules.size() != 1) {
            grant.vfs_revision = revision;
            bool write = false;
            bool read = false;
            bool saw = false;
            bool first_listed = false;
            bool differ = false;
            std::vector<std::string> shared;
            for (const auto& rule : rules) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                const std::string level = rule.value("level", std::string{});
                if (level == "write")
                    write = true;
                else if (level == "read")
                    read = true;
                std::vector<std::string> one;
                const bool listed = rule.contains("conditions") && rule["conditions"].is_object()
                                    && rule["conditions"].contains("networks")
                                    && rule["conditions"]["networks"].is_array();
                if (listed) {
                    for (const auto& row : rule["conditions"]["networks"]) {
                        if (row.is_string())
                            one.push_back(row.get<std::string>());
                    }
                }
                if (!saw) {
                    shared = one;
                    saw = true;
                    first_listed = listed;
                } else if (listed != first_listed || (listed && one != shared)) {
                    differ = true;
                }
            }
            grant.vfs = write ? VfsGrant::Write : read ? VfsGrant::Read : VfsGrant::Off;
            grant.vfs_ask = false;
            // Differing per-rule networks stay on the rules. The scalar list
            // is only filled when every live rule names the same ones.
            if (saw && !differ)
                grant.networks = std::move(shared);
            continue;
        }
        if (id == k_cap_vfs)
            grant.vfs_revision = revision;
        else if (id == k_cap_audio_capture)
            grant.audio_revision = revision;
        else if (id == k_cap_video_capture)
            grant.video_revision = revision;
        else if (id == k_cap_chat_turn)
            grant.chat_revision = revision;
        else if (id == k_cap_tools_call)
            grant.tools_revision = revision;
        else if (id == k_cap_search)
            grant.search_revision = revision;
        else
            grant.wake_revision = revision;
        if (rules.size() != 1)
            continue;
        const std::string level = rules[0]["level"].get<std::string>();
        std::vector<std::string> networks;
        if (rules[0].contains("conditions") && rules[0]["conditions"].is_object()
            && rules[0]["conditions"].contains("networks")
            && rules[0]["conditions"]["networks"].is_array()) {
            for (const auto& row : rules[0]["conditions"]["networks"]) {
                if (row.is_string())
                    networks.push_back(row.get<std::string>());
            }
        }
        if (id == k_cap_vfs) {
            if (level == "ask") {
                grant.vfs = VfsGrant::Off;
                grant.vfs_ask = true;
            } else if (!parse_vfs_grant(level, grant.vfs)) {
                err = "the pair file is not valid";
                return false;
            }
            grant.networks = std::move(networks);
            continue;
        }
        if (id == k_cap_search) {
            if (level != "off" && level != "metadata" && level != "content" && level != "ask") {
                err = "the pair file is not valid";
                return false;
            }
            grant.search = level;
            continue;
        }
        std::string* slot = &grant.tools;
        if (id == k_cap_audio_capture)
            slot = &grant.audio;
        else if (id == k_cap_video_capture)
            slot = &grant.video;
        else if (id == k_cap_chat_turn)
            slot = &grant.chat;
        else if (id == k_cap_host_wake)
            slot = &grant.wake;
        if (!read_switch_level(level, *slot, err))
            return false;
    }
    return true;
}

void grant_clear(Grant& grant)
{
    grant.vfs = VfsGrant::Off;
    grant.vfs_ask = false;
    grant.audio = "off";
    grant.video = "off";
    grant.chat = "off";
    grant.tools = "off";
    grant.search = "off";
    grant.wake = "off";
    grant.networks.clear();
    grant.capability_extra.clear();
    grant.unknown_capabilities.clear();
    ++grant.vfs_revision;
    ++grant.audio_revision;
    ++grant.video_revision;
    ++grant.chat_revision;
    ++grant.tools_revision;
    ++grant.search_revision;
    ++grant.wake_revision;
    ++grant.revision;
}

void grant_succeed(Grant& next, const Grant& prev)
{
    next.revision = (std::max)(2, prev.revision + 1);
    next.vfs_revision = prev.vfs_revision + 1;
    next.audio_revision = prev.audio_revision + 1;
    next.video_revision = prev.video_revision + 1;
    next.chat_revision = prev.chat_revision + 1;
    next.tools_revision = prev.tools_revision + 1;
    next.search_revision = prev.search_revision + 1;
}

PairStore::PairStore(std::filesystem::path file, std::size_t max_peers)
    : file_(std::move(file)), max_peers_(max_peers == 0 ? 1 : max_peers)
{
}

bool PairStore::load(std::vector<Peer>& out, std::string& err) const
{
    std::string identity;
    return read_locked(file_, identity, out, err);
}

bool PairStore::load_identity(std::string& identity, std::vector<Peer>& out, std::string& err) const
{
    return read_locked(file_, identity, out, err);
}

bool PairStore::write(std::string_view identity, const std::vector<Peer>& rows, std::string& err) const
{
    if (rows.size() > max_peers_) {
        err = "too many paired devices";
        return false;
    }
    for (const auto& row : rows) {
        if (!peer_id_valid(row.id)) {
            err = "the pair file has a device id that is not valid";
            return false;
        }
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    return write_doc(file_, identity, rows, err);
}

bool PairStore::find(std::string_view id, Peer& out, std::string& err) const
{
    std::vector<Peer> rows;
    std::string identity;
    if (!read_locked(file_, identity, rows, err))
        return false;
    const Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    out = *row;
    return true;
}

bool PairStore::ensure_peer(std::string_view id, std::string_view name, std::string_view tls_fp,
                            Peer& out, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string now = media::utc_now_iso8601();
    if (Peer* row = row_of(rows, id)) {
        const std::string label = media::strutil::clip_text(name, 80);
        const std::string fp = media::strutil::clip_text(tls_fp, 128);
        if (!label.empty())
            row->name = label;
        // A known pin stays. Discovery must not replace the key a grant trusts.
        if (!fp.empty() && row->tls_fp.empty())
            row->tls_fp = fp;
        row->last_seen = now;
        out = *row;
        return write_doc(file_, identity, rows, err, false);
    }
    if (rows.size() >= max_peers_) {
        // A revoked row gives up its place. A paired one never does.
        const auto revoked = std::find_if(rows.begin(), rows.end(), [](const Peer& row) {
            return row.trust == Trust::Revoked;
        });
        if (revoked == rows.end()) {
            err = "this device is already paired with " + std::to_string(max_peers_) + " others";
            return false;
        }
        rows.erase(revoked);
    }
    Peer peer;
    peer.id = std::string(id);
    peer.name = media::strutil::clip_text(name, 80);
    peer.tls_fp = media::strutil::clip_text(tls_fp, 128);
    peer.trust = Trust::Verifying;
    peer.created = now;
    peer.last_seen = now;
    rows.push_back(peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = std::move(peer);
    return true;
}

bool PairStore::set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                         std::string_view tls_fp, std::string_view dial_token, Peer& out,
                         std::string& err) const
{
    return set_dial(id, name, urls, tls_fp, dial_token, {}, out, err);
}

bool PairStore::make_token(std::string& token, std::string& err) const
{
    token.clear();
    std::array<std::uint8_t, 32> raw{};
    if (!random_bytes(raw.data(), raw.size())) {
        err = "no random source for a pair token";
        return false;
    }
    token = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
    if (!pair_return_token(token)) {
        token.clear();
        err = "the return token is not valid";
        return false;
    }
    return true;
}

bool PairStore::set_dial(std::string_view id, std::string_view name, const std::vector<std::string>& urls,
                         std::string_view tls_fp, std::string_view dial_token, std::string_view inbound_token,
                         Peer& out, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    if (!inbound_token.empty() && !pair_return_token(inbound_token)) {
        err = "the return token is not valid";
        return false;
    }
    if (!pin_hex(tls_fp)) {
        err = "the peer certificate pin is not valid";
        return false;
    }
    if (urls.empty() || urls.size() > 8) {
        err = "a peer address is not usable";
        return false;
    }
    for (const auto& url : urls) {
        if (!https_url(url)) {
            err = "a peer address is not usable";
            return false;
        }
    }
    // An empty token keeps the one already stored. A new row still needs one.
    if (!dial_token.empty() && !wrapped_dial_token(dial_token)) {
        err = "the peer token is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string now = media::utc_now_iso8601();
    if (Peer* row = row_of(rows, id)) {
        bool renewed = false;
        if (row->trust == Trust::Revoked) {
            grant_clear(row->allow_peer);
            row->trust = Trust::Paired;
            row->token_sha256.clear();
            renewed = true;
        }
        const std::string label = media::strutil::clip_text(name, 80);
        if (!label.empty())
            row->name = label;
        if (!row->tls_fp.empty() && !same_pin(row->tls_fp, tls_fp)) {
            err = "the peer certificate pin does not match";
            return false;
        }
        if (row->tls_fp.empty())
            row->tls_fp = std::string(tls_fp);
        row->urls.assign(urls.begin(), urls.end());
        if (!dial_token.empty())
            row->dial_token = std::string(dial_token);
        if (!inbound_token.empty())
            row->token_sha256 = sha256_hex(inbound_token);
        if (row->trust == Trust::Verifying)
            row->trust = Trust::Paired;
        row->last_seen = now;
        out = *row;
        if (!write_doc(file_, identity, rows, err))
            return false;
        if (renewed) {
            gate.unlock();
            pm::node::sessions_cancel(id, "");
        }
        return true;
    }
    if (rows.size() >= max_peers_) {
        err = "this device is already paired with " + std::to_string(max_peers_) + " others";
        return false;
    }
    if (!wrapped_dial_token(dial_token)) {
        err = "the peer token is not valid";
        return false;
    }
    Peer peer;
    peer.id = std::string(id);
    peer.name = media::strutil::clip_text(name, 80);
    peer.tls_fp = std::string(tls_fp);
    peer.urls.assign(urls.begin(), urls.end());
    peer.dial_token = std::string(dial_token);
    if (!inbound_token.empty())
        peer.token_sha256 = sha256_hex(inbound_token);
    peer.trust = Trust::Paired;
    peer.created = now;
    peer.last_seen = now;
    rows.push_back(peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = std::move(peer);
    return true;
}

bool PairStore::add_dial_urls(std::string_view id, const std::vector<std::string>& urls, bool& changed,
                              std::string& err) const
{
    changed = false;
    err.clear();
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    for (const auto& url : urls) {
        if (!https_url(url)) {
            err = "a peer address is not usable";
            return false;
        }
    }
    if (urls.empty())
        return true;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || row->trust != Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    for (const auto& url : urls) {
        bool have = false;
        for (const auto& old : row->urls)
            have = have || old == url;
        if (have)
            continue;
        if (row->urls.size() >= 8)
            row->urls.erase(row->urls.begin());
        row->urls.push_back(url);
        changed = true;
    }
    if (!changed)
        return true;
    row->last_seen = media::utc_now_iso8601();
    return write_doc(file_, identity, rows, err);
}

bool PairStore::issue_token(std::string_view id, std::string& token, std::string& err) const
{
    token.clear();
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        row->trust = Trust::Paired;
        std::array<std::uint8_t, 32> raw{};
        if (!random_bytes(raw.data(), raw.size())) {
            err = "no random source for a pair token";
            return false;
        }
        std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
        row->token_sha256 = sha256_hex(fresh);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        token = std::move(fresh);
        wrote = true;
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return wrote;
}

bool PairStore::issue_token_if_empty(std::string_view id, std::string& token, std::string& err) const
{
    token.clear();
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        // A pairing that stored its return token while this announce was being
        // built keeps that hash. Replacing it would leave the computer holding
        // a token this device no longer accepts.
        if (!row->token_sha256.empty())
            return true;
        row->trust = Trust::Paired;
        std::array<std::uint8_t, 32> raw{};
        if (!random_bytes(raw.data(), raw.size())) {
            err = "no random source for a pair token";
            return false;
        }
        std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
        row->token_sha256 = sha256_hex(fresh);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        token = std::move(fresh);
        wrote = true;
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return true;
}

bool PairStore::clear_dial_token(std::string_view id, std::string& err) const
{
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || row->trust != Trust::Paired) {
        err = "this device is not paired";
        return false;
    }
    if (row->dial_token.empty())
        return true;
    row->dial_token.clear();
    row->last_seen = media::utc_now_iso8601();
    return write_doc(file_, identity, rows, err);
}

bool PairStore::confirm_pair(std::string_view id, std::string_view name, std::string_view tls_fp,
                             const std::vector<std::string>& urls, std::string_view sealed_dial,
                             std::string& token, Peer& out, std::string& err, bool guest) const
{
    token.clear();
    if (!peer_id_valid(id)) {
        err = "the device id is not valid";
        return false;
    }
    if (guest && !guest_peer_id(id)) {
        err = "the guest id is not valid";
        return false;
    }
    if (guest && (!urls.empty() || !sealed_dial.empty() || !tls_fp.empty())) {
        err = "a guest pairing has no return address";
        return false;
    }
    const bool dial = !urls.empty() || !sealed_dial.empty();
    if (!tls_fp.empty() && !pin_hex(tls_fp)) {
        err = "the peer certificate pin is not valid";
        return false;
    }
    if (dial) {
        if (urls.size() != 1 || !https_url(urls.front()) || !pin_hex(tls_fp) || sealed_dial.empty()
            || !wrapped_dial_token(sealed_dial)) {
            err = "the return address is not valid";
            return false;
        }
    }
    std::array<std::uint8_t, 32> raw{};
    if (!random_bytes(raw.data(), raw.size())) {
        err = "no random source for a pair token";
        return false;
    }
    const std::string fresh = "tn1_" + media::strutil::base64url(raw.data(), raw.size());
    const std::string hash = sha256_hex(fresh);
    bool wrote = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        const std::string now = media::utc_now_iso8601();
        if (Peer* row = row_of(rows, id)) {
            grant_clear(row->allow_peer);
            row->trust = Trust::Paired;
            row->token_sha256 = hash;
            const std::string label = media::strutil::clip_text(name, 80);
            if (!label.empty())
                row->name = label;
            row->last_seen = now;
            row->guest = guest;
            row->token_until = guest ? static_cast<std::int64_t>(std::time(nullptr)) + 3600 : 0;
            // A new pairing replaces the previous dial row. Missing fields do not
            // keep the credentials from the pairing this one replaces.
            if (pin_hex(tls_fp))
                row->tls_fp = std::string(tls_fp);
            else
                row->tls_fp.clear();
            if (dial) {
                row->urls.assign(urls.begin(), urls.end());
                row->dial_token = std::string(sealed_dial);
            } else {
                row->urls.clear();
                row->dial_token.clear();
            }
            if (!write_doc(file_, identity, rows, err))
                return false;
            token = fresh;
            out = *row;
            wrote = true;
        } else {
            if (rows.size() >= max_peers_) {
                const auto revoked = std::find_if(rows.begin(), rows.end(), [](const Peer& row) {
                    return row.trust == Trust::Revoked;
                });
                if (revoked == rows.end()) {
                    err = "this device is already paired with " + std::to_string(max_peers_) + " others";
                    return false;
                }
                rows.erase(revoked);
            }
            Peer peer;
            peer.id = std::string(id);
            peer.name = media::strutil::clip_text(name, 80);
            peer.trust = Trust::Paired;
            peer.token_sha256 = hash;
            peer.created = now;
            peer.last_seen = now;
            peer.guest = guest;
            peer.token_until = guest ? static_cast<std::int64_t>(std::time(nullptr)) + 3600 : 0;
            if (pin_hex(tls_fp))
                peer.tls_fp = std::string(tls_fp);
            if (dial) {
                peer.urls.assign(urls.begin(), urls.end());
                peer.dial_token = std::string(sealed_dial);
            }
            rows.push_back(peer);
            if (!write_doc(file_, identity, rows, err))
                return false;
            token = fresh;
            out = std::move(peer);
            wrote = true;
        }
    }
    if (wrote)
        pm::node::sessions_cancel(id, "");
    return wrote;
}

namespace {

bool expected_holds(int current, int expected, std::string& err)
{
    if (expected < 0 || current == expected)
        return true;
    err = "the pair file changed";
    return false;
}

} // namespace

namespace {

bool mount_token_ok(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    const unsigned char first = static_cast<unsigned char>(name.front());
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        return false;
    for (unsigned char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            continue;
        return false;
    }
    return true;
}

/// `photos` and `mount:photos` both store `mount:photos`. Empty is a real list.
bool normalize_mount_resources(const std::vector<std::string>& in, std::vector<std::string>& out,
                               std::string& err)
{
    out.clear();
    for (const auto& raw : in) {
        std::string name = raw;
        if (name.rfind("mount:", 0) == 0)
            name.erase(0, 6);
        if (!mount_token_ok(name)) {
            err = "folder name is not valid";
            return false;
        }
        const std::string stored = "mount:" + name;
        if (std::find(out.begin(), out.end(), stored) == out.end())
            out.push_back(stored);
    }
    if (out.size() > 32) {
        err = "at most 32 folders per device";
        return false;
    }
    return true;
}

/// A missing resources list is every published folder, so it never matches an explicit list.
bool mount_resources_match(const Grant& grant, const std::vector<std::string>& stored)
{
    if (grant_resource_policy(grant, k_cap_vfs) != ResourcePolicy::Restricted)
        return false;
    return grant_resources(grant, k_cap_vfs) == stored;
}

bool one_resource_differs(const Grant& grant, std::string_view capability, std::string_view resource)
{
    if (resource.empty())
        return false;
    const auto have = grant_resources(grant, capability);
    return have.size() != 1 || have[0] != resource;
}

int vfs_rule_count(const Grant& grant)
{
    const auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return 0;
    return static_cast<int>(found->second["rules"].size());
}

/// True when every live vfs rule names the same network list. Rules that
/// disagree leave @p differ set and do not yield a list.
bool vfs_networks_agree(const Grant& grant, std::vector<std::string>& shared, bool& differ)
{
    differ = false;
    shared.clear();
    const auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return true;
    bool saw = false;
    bool first_listed = false;
    for (const auto& rule : found->second["rules"]) {
        if (!rule.is_object() || rule_inactive(rule))
            continue;
        std::vector<std::string> one;
        const bool listed = rule.contains("conditions") && rule["conditions"].is_object()
                            && rule["conditions"].contains("networks") && rule["conditions"]["networks"].is_array();
        if (listed) {
            for (const auto& row : rule["conditions"]["networks"]) {
                if (row.is_string())
                    one.push_back(row.get<std::string>());
            }
        }
        if (!saw) {
            shared = one;
            saw = true;
            first_listed = listed;
        } else if (listed != first_listed || (listed && one != shared)) {
            differ = true;
        }
    }
    if (differ)
        shared.clear();
    return true;
}

void patch_vfs_networks(Grant& grant, const std::vector<std::string>& networks)
{
    auto found = grant.capability_extra.find(std::string(k_cap_vfs));
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array())
        return;
    for (auto& rule : found->second["rules"]) {
        if (!rule.is_object())
            continue;
        if (networks.empty())
            rule.erase("conditions");
        else
            rule["conditions"] = {{"networks", networks}};
    }
}

} // namespace

bool PairStore::set_grant(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                          Peer& out, std::string& err, int expected, std::string_view resource,
                          const std::vector<std::string>* mounts) const
{
    std::vector<std::string> clean;
    for (const auto& cidr : networks) {
        if (!cidr_valid(cidr)) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is not a network like 192.168.1.0/24";
            return false;
        }
        // A grant names a network. `0.0.0.0/0` would name all of them.
        if (std::stoi(cidr.substr(cidr.find('/') + 1)) < k_min_grant_prefix) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is wider than one network";
            return false;
        }
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > 16) {
        err = "at most 16 networks per device";
        return false;
    }
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;
    bool changed = false;
    {
        StoreGate gate(file_, err);
        if (!gate)
            return false;
        std::vector<Peer> rows;
        std::string identity;
        if (!read_cached(file_, identity, rows, err))
            return false;
        Peer* row = row_of(rows, id);
        if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
            err = "this device is not paired";
            return false;
        }
        if (!expected_holds(row->allow_peer.revision, expected, err))
            return false;
        if (!rules_editable(row->allow_peer, k_cap_vfs, err))
            return false;
        const bool mounts_changed = mounts && !mount_resources_match(row->allow_peer, stored_mounts);
        const bool resource_changed = !mounts && one_resource_differs(row->allow_peer, k_cap_vfs, resource);
        // These setters take Off, Read, or Write. Ask is not one of them, so it clears.
        const bool promoted = row->trust == Trust::Verifying;
        changed = row->allow_peer.vfs != vfs || row->allow_peer.networks != clean || mounts_changed
                  || resource_changed || row->allow_peer.vfs_ask || promoted;
        if (changed) {
            row->trust = Trust::Paired;
            row->allow_peer.vfs = vfs;
            row->allow_peer.vfs_ask = false;
            row->allow_peer.networks = std::move(clean);
            // Only the vfs capability changed. Audio, video, chat, and tools keep their revision.
            ++row->allow_peer.vfs_revision;
            ++row->allow_peer.revision;
            // An empty list clears the listener. store_rule then omits the
            // condition, so the grant matches every address.
            store_rule(row->allow_peer, k_cap_vfs, vfs_grant_name(row->allow_peer.vfs),
                       &row->allow_peer.networks, resource,
                       mounts ? &stored_mounts : nullptr);
            if (!write_doc(file_, identity, rows, err))
                return false;
        }
        out = *row;
    }
    if (changed)
        pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::set_caps(std::string_view id, VfsGrant vfs, bool audio, bool video, bool chat,
                         bool tools, Peer& out, std::string& err, int expected) const
{
    // Explicit string_view: bare "on"/"off" would prefer the bool overload
    // (const char* → bool beats const char* → string_view) and recurse forever.
    const std::string_view on{"on"};
    const std::string_view off{"off"};
    return set_caps(id, vfs, audio ? on : off, video ? on : off, chat ? on : off,
                    tools ? on : off, out, err, expected);
}

bool PairStore::set_caps(std::string_view id, VfsGrant vfs, std::string_view audio,
                         std::string_view video, std::string_view chat, std::string_view tools,
                         Peer& out, std::string& err, int expected, std::string_view resource_capability,
                         std::string_view resource, const std::vector<std::string>* mounts) const
{
    auto normalize = [](std::string_view level, std::string& out_level, std::string& err_out) {
        if (level == "on" || level == "use") {
            out_level = "on";
            return true;
        }
        if (level == "ask") {
            out_level = "ask";
            return true;
        }
        if (level.empty() || level == "off") {
            out_level = "off";
            return true;
        }
        err_out = "capability level is off, ask, or on";
        return false;
    };
    std::string audio_flag;
    std::string video_flag;
    std::string chat_flag;
    std::string tools_flag;
    if (!normalize(audio, audio_flag, err) || !normalize(video, video_flag, err)
        || !normalize(chat, chat_flag, err) || !normalize(tools, tools_flag, err))
        return false;
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_vfs, err)
        || !rules_editable(row->allow_peer, k_cap_audio_capture, err)
        || !rules_editable(row->allow_peer, k_cap_video_capture, err)
        || !rules_editable(row->allow_peer, k_cap_chat_turn, err)
        || !rules_editable(row->allow_peer, k_cap_tools_call, err))
        return false;
    const bool mounts_changed = mounts && !mount_resources_match(row->allow_peer, stored_mounts);
    const bool vfs_resource = !mounts && resource_capability == k_cap_vfs
                              && one_resource_differs(row->allow_peer, k_cap_vfs, resource);
    const bool audio_resource = resource_capability == k_cap_audio_capture
                                && one_resource_differs(row->allow_peer, k_cap_audio_capture, resource);
    const bool video_resource = resource_capability == k_cap_video_capture
                                && one_resource_differs(row->allow_peer, k_cap_video_capture, resource);
    const bool chat_resource = resource_capability == k_cap_chat_turn
                               && one_resource_differs(row->allow_peer, k_cap_chat_turn, resource);
    const bool tools_resource = resource_capability == k_cap_tools_call
                                && one_resource_differs(row->allow_peer, k_cap_tools_call, resource);
    const bool same = row->allow_peer.vfs == vfs && !row->allow_peer.vfs_ask && row->allow_peer.audio == audio_flag
                      && row->allow_peer.video == video_flag && row->allow_peer.chat == chat_flag
                      && row->allow_peer.tools == tools_flag && !mounts_changed && !vfs_resource && !audio_resource
                      && !video_resource && !chat_resource && !tools_resource;
    if (same && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    // A capability revision moves only when that capability's switch changed.
    Grant& grant = row->allow_peer;
    std::vector<std::string> dropped;
    const bool vfs_changed = grant.vfs != vfs || grant.vfs_ask || mounts_changed || vfs_resource;
    const bool audio_changed = grant.audio != audio_flag || audio_resource;
    const bool video_changed = grant.video != video_flag || video_resource;
    const bool chat_changed = grant.chat != chat_flag || chat_resource;
    const bool tools_changed = grant.tools != tools_flag || tools_resource;
    if (vfs_changed) {
        dropped.emplace_back("files");
        ++grant.vfs_revision;
    }
    if (audio_changed) {
        ++grant.audio_revision;
        if (grant.audio == "on" && (audio_flag != "on" || audio_resource))
            dropped.emplace_back("audio");
    }
    if (video_changed) {
        ++grant.video_revision;
        if (grant.video == "on" && (video_flag != "on" || video_resource))
            dropped.emplace_back("video");
    }
    if (chat_changed) {
        ++grant.chat_revision;
        if (grant.chat == "on" && (chat_flag != "on" || chat_resource))
            dropped.emplace_back("chat");
    }
    if (tools_changed) {
        ++grant.tools_revision;
        if (grant.tools == "on" && (tools_flag != "on" || tools_resource))
            dropped.emplace_back("tools");
    }
    grant.vfs = vfs;
    grant.vfs_ask = false;
    grant.audio = audio_flag;
    grant.video = video_flag;
    grant.chat = chat_flag;
    grant.tools = tools_flag;
    ++grant.revision;
    auto kept = [&](const char* id) {
        return resource_capability == id ? resource : std::string_view{};
    };
    if (vfs_changed)
        store_rule(grant, k_cap_vfs, grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs), &grant.networks,
                   kept(k_cap_vfs), mounts ? &stored_mounts : nullptr);
    if (audio_changed)
        store_rule(grant, k_cap_audio_capture, audio_flag == "on" ? "use" : audio_flag.c_str(), nullptr,
                   kept(k_cap_audio_capture));
    if (video_changed)
        store_rule(grant, k_cap_video_capture, video_flag == "on" ? "use" : video_flag.c_str(), nullptr,
                   kept(k_cap_video_capture));
    if (chat_changed)
        store_rule(grant, k_cap_chat_turn, chat_flag == "on" ? "use" : chat_flag.c_str(), nullptr,
                   kept(k_cap_chat_turn));
    if (tools_changed)
        store_rule(grant, k_cap_tools_call, tools_flag == "on" ? "use" : tools_flag.c_str(), nullptr,
                   kept(k_cap_tools_call));
    if (chat_changed || tools_changed || vfs_changed) {
        auto stamp = [&](const char* cap) {
            auto found = grant.capability_extra.find(cap);
            if (found == grant.capability_extra.end() || !found->second.is_object()
                || !found->second.contains("rules") || !found->second["rules"].is_array())
                return;
            for (auto& rule : found->second["rules"]) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                                ? rule["conditions"]
                                                : nlohmann::json::object();
                if (!grant.networks.empty())
                    conditions["networks"] = grant.networks;
                rule["conditions"] = std::move(conditions);
            }
        };
        stamp(k_cap_chat_turn);
        stamp(k_cap_tools_call);
    }
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    for (const auto& capability : dropped)
        pm::node::sessions_cancel(id, capability);
    return true;
}

bool PairStore::set_search(std::string_view id, std::string_view level, Peer& out, std::string& err,
                           int expected) const
{
    std::string flag;
    if (level.empty() || level == "off")
        flag = "off";
    else if (level == "metadata" || level == "content" || level == "ask")
        flag = std::string(level);
    else {
        err = "search level is off, metadata, content, or ask";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_search, err))
        return false;
    if (row->allow_peer.search == flag && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (row->allow_peer.search == flag) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    const auto rank = [](const std::string& level) {
        if (level == "content")
            return 3;
        if (level == "metadata")
            return 2;
        if (level == "ask")
            return 1;
        return 0;
    };
    const bool narrower = rank(flag) < rank(row->allow_peer.search);
    row->allow_peer.search = flag;
    ++row->allow_peer.search_revision;
    ++row->allow_peer.revision;
    store_rule(row->allow_peer, k_cap_search, flag.c_str(), nullptr);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    if (narrower) {
        gate.unlock();
        pm::node::sessions_cancel(id, "search");
    }
    return true;
}

bool PairStore::set_wake(std::string_view id, std::string_view level, Peer& out, std::string& err,
                         int expected) const
{
    std::string flag;
    if (level.empty() || level == "off")
        flag = "off";
    else if (level == "on" || level == "use")
        flag = "on";
    else if (level == "ask")
        flag = "ask";
    else {
        err = "wake level is off, ask, or on";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (!rules_editable(row->allow_peer, k_cap_host_wake, err))
        return false;
    if (row->allow_peer.wake == flag && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (row->allow_peer.wake == flag) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    const bool leaving_on = row->allow_peer.wake == "on" && flag != "on";
    row->allow_peer.wake = flag;
    ++row->allow_peer.wake_revision;
    ++row->allow_peer.revision;
    store_rule(row->allow_peer, k_cap_host_wake, flag == "on" ? "use" : flag.c_str(), nullptr);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    if (leaving_on) {
        gate.unlock();
        pm::node::sessions_cancel(id, "wake");
    }
    return true;
}

bool PairStore::set_vfs_folders(std::string_view id, const std::vector<std::string>& read_mounts,
                               const std::vector<std::string>& write_mounts, Peer& out, std::string& err,
                               int expected) const
{
    std::vector<std::string> stored_read;
    std::vector<std::string> stored_write;
    if (!normalize_mount_resources(read_mounts, stored_read, err)
        || !normalize_mount_resources(write_mounts, stored_write, err))
        return false;
    stored_read.erase(std::remove_if(stored_read.begin(), stored_read.end(),
                                     [&](const std::string& name) {
                                         return std::find(stored_write.begin(), stored_write.end(), name)
                                                != stored_write.end();
                                     }),
                      stored_read.end());
    if (stored_read.size() + stored_write.size() > 32) {
        err = "at most 32 folders per device";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    std::vector<std::string> nets = row->allow_peer.networks;
    if (nets.empty()) {
        bool differ = false;
        vfs_networks_agree(row->allow_peer, nets, differ);
        if (differ) {
            err = "this capability has more than one rule";
            return false;
        }
    }
    nlohmann::json rules = nlohmann::json::array();
    auto push = [&](const char* level, const std::vector<std::string>& stored) {
        if (stored.empty())
            return;
        nlohmann::json rule = {{"level", level}, {"resources", stored}};
        if (!nets.empty())
            rule["conditions"] = {{"networks", nets}};
        rules.push_back(std::move(rule));
    };
    push("write", stored_write);
    push("read", stored_read);
    if (rules.empty())
        rules.push_back({{"level", "off"}});
    const VfsGrant vfs = stored_write.empty()
                             ? (stored_read.empty() ? VfsGrant::Off : VfsGrant::Read)
                             : VfsGrant::Write;
    const auto existing = row->allow_peer.capability_extra.find(std::string(k_cap_vfs));
    const bool same_rules = existing != row->allow_peer.capability_extra.end() && existing->second.is_object()
                            && existing->second.contains("rules") && existing->second["rules"] == rules;
    if (same_rules && row->allow_peer.vfs == vfs && !row->allow_peer.vfs_ask && row->allow_peer.networks == nets
        && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    Grant& grant = row->allow_peer;
    grant.vfs = vfs;
    grant.vfs_ask = false;
    grant.networks = nets;
    grant.capability_extra[std::string(k_cap_vfs)] = {{"rules", std::move(rules)}};
    ++grant.vfs_revision;
    ++grant.revision;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::close_unrestricted_folders(const std::vector<std::string>& published, std::string& err) const
{
    std::vector<std::string> stored;
    if (!normalize_mount_resources(published, stored, err))
        return false;
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    std::vector<std::string> changed;
    for (auto& row : rows) {
        if (row.trust != Trust::Paired)
            continue;
        if (grant_resource_policy(row.allow_peer, k_cap_vfs) != ResourcePolicy::Unrestricted)
            continue;
        if (row.allow_peer.vfs != VfsGrant::Read && row.allow_peer.vfs != VfsGrant::Write)
            continue;
        nlohmann::json rules = nlohmann::json::array();
        nlohmann::json rule = {
            {"level", vfs_grant_name(row.allow_peer.vfs)},
            {"resources", stored},
        };
        if (!row.allow_peer.networks.empty()) {
            rule["conditions"] = {{"networks", row.allow_peer.networks}};
        } else {
            const auto cap = row.allow_peer.capability_extra.find(std::string(k_cap_vfs));
            if (cap != row.allow_peer.capability_extra.end() && cap->second.is_object()
                && cap->second.contains("rules") && cap->second["rules"].is_array()) {
                int live = 0;
                nlohmann::json kept;
                bool have = false;
                for (const auto& old : cap->second["rules"]) {
                    if (!old.is_object() || !old.contains("level") || !old["level"].is_string())
                        continue;
                    const std::string level = old["level"].get<std::string>();
                    if (level != "read" && level != "write")
                        continue;
                    ++live;
                    if (old.contains("conditions") && old["conditions"].is_object()) {
                        kept = old["conditions"];
                        have = true;
                    }
                }
                if (live == 1 && have)
                    rule["conditions"] = std::move(kept);
            }
        }
        rules.push_back(std::move(rule));
        row.allow_peer.capability_extra[std::string(k_cap_vfs)] = {{"rules", std::move(rules)}};
        row.allow_peer.vfs_ask = false;
        ++row.allow_peer.vfs_revision;
        ++row.allow_peer.revision;
        changed.push_back(row.id);
    }
    if (changed.empty())
        return true;
    if (!write_doc(file_, identity, rows, err))
        return false;
    gate.unlock();
    for (const auto& id : changed)
        pm::node::sessions_cancel(id, "files");
    return true;
}

bool PairStore::set_access(std::string_view id, VfsGrant vfs, const std::vector<std::string>& networks,
                           std::string_view audio, std::string_view video, std::string_view search, Peer& out,
                           std::string& err, const std::vector<std::string>* mounts) const
{
    std::vector<std::string> clean;
    for (const auto& cidr : networks) {
        if (!cidr_valid(cidr)) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is not a network like 192.168.1.0/24";
            return false;
        }
        if (std::stoi(cidr.substr(cidr.find('/') + 1)) < k_min_grant_prefix) {
            err = "\"" + media::strutil::clip_text(cidr, 40) + "\" is wider than one network";
            return false;
        }
        if (std::find(clean.begin(), clean.end(), cidr) == clean.end())
            clean.push_back(cidr);
    }
    if (clean.size() > 16) {
        err = "at most 16 networks per device";
        return false;
    }
    auto normalize = [](std::string_view level, std::string& out_level, std::string& err_out) {
        if (level == "on" || level == "use") {
            out_level = "on";
            return true;
        }
        if (level == "ask") {
            out_level = "ask";
            return true;
        }
        if (level.empty() || level == "off") {
            out_level = "off";
            return true;
        }
        err_out = "capability level is off, ask, or on";
        return false;
    };
    std::string audio_flag;
    std::string video_flag;
    if (!normalize(audio, audio_flag, err) || !normalize(video, video_flag, err))
        return false;
    std::string search_flag;
    if (search.empty() || search == "off")
        search_flag = "off";
    else if (search == "metadata" || search == "content" || search == "ask")
        search_flag = std::string(search);
    else {
        err = "search level is off, metadata, content, or ask";
        return false;
    }
    const auto rank = [](const std::string& level) {
        if (level == "content")
            return 3;
        if (level == "metadata")
            return 2;
        if (level == "ask")
            return 1;
        return 0;
    };
    std::vector<std::string> stored_mounts;
    if (mounts && !normalize_mount_resources(*mounts, stored_mounts, err))
        return false;

    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    const bool multi_vfs = vfs_rule_count(row->allow_peer) > 1;
    std::vector<std::string> agreed;
    bool networks_differ = false;
    vfs_networks_agree(row->allow_peer, agreed, networks_differ);
    if (multi_vfs && (mounts != nullptr || row->allow_peer.vfs != vfs || row->allow_peer.vfs_ask
                      || (networks_differ && clean != row->allow_peer.networks))) {
        err = "this capability has more than one rule";
        return false;
    }
    if ((!multi_vfs && !rules_editable(row->allow_peer, k_cap_vfs, err))
        || !rules_editable(row->allow_peer, k_cap_audio_capture, err)
        || !rules_editable(row->allow_peer, k_cap_video_capture, err)
        || !rules_editable(row->allow_peer, k_cap_search, err))
        return false;
    Grant& grant = row->allow_peer;
    std::vector<std::string> dropped;
    const bool mounts_changed = mounts && !mount_resources_match(grant, stored_mounts);
    const bool vfs_changed = grant.vfs != vfs || grant.vfs_ask || grant.networks != clean || mounts_changed;
    const bool audio_changed = grant.audio != audio_flag;
    const bool video_changed = grant.video != video_flag;
    const bool search_changed = grant.search != search_flag;
    if (vfs_changed) {
        dropped.emplace_back("files");
        grant.vfs = vfs;
        grant.vfs_ask = false;
        grant.networks = std::move(clean);
        ++grant.vfs_revision;
    }
    if (audio_changed) {
        if (grant.audio == "on" && audio_flag != "on")
            dropped.emplace_back("audio");
        grant.audio = audio_flag;
        ++grant.audio_revision;
    }
    if (video_changed) {
        if (grant.video == "on" && video_flag != "on")
            dropped.emplace_back("video");
        grant.video = video_flag;
        ++grant.video_revision;
    }
    if (search_changed) {
        if (rank(search_flag) < rank(grant.search))
            dropped.emplace_back("search");
        grant.search = std::move(search_flag);
        ++grant.search_revision;
    }
    if (!vfs_changed && !audio_changed && !video_changed && !search_changed && row->trust == Trust::Paired) {
        out = *row;
        return true;
    }
    row->trust = Trust::Paired;
    if (!vfs_changed && !audio_changed && !video_changed && !search_changed) {
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        return true;
    }
    ++grant.revision;
    if (vfs_changed) {
        if (multi_vfs)
            patch_vfs_networks(grant, grant.networks);
        else
            store_rule(grant, k_cap_vfs, grant.vfs_ask ? "ask" : vfs_grant_name(grant.vfs), &grant.networks, {},
                       mounts ? &stored_mounts : nullptr);
    }
    if (audio_changed)
        store_rule(grant, k_cap_audio_capture, grant.audio == "on" ? "use" : grant.audio.c_str(), nullptr);
    if (video_changed)
        store_rule(grant, k_cap_video_capture, grant.video == "on" ? "use" : grant.video.c_str(), nullptr);
    if (search_changed)
        store_rule(grant, k_cap_search, grant.search.c_str(), nullptr);
    if (vfs_changed) {
        auto stamp = [&](const char* cap) {
            auto found = grant.capability_extra.find(cap);
            if (found == grant.capability_extra.end() || !found->second.is_object()
                || !found->second.contains("rules") || !found->second["rules"].is_array())
                return;
            for (auto& rule : found->second["rules"]) {
                if (!rule.is_object() || rule_inactive(rule))
                    continue;
                nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                                ? rule["conditions"]
                                                : nlohmann::json::object();
                if (!grant.networks.empty())
                    conditions["networks"] = grant.networks;
                rule["conditions"] = std::move(conditions);
            }
        };
        stamp(k_cap_chat_turn);
        stamp(k_cap_tools_call);
    }
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    gate.unlock();
    for (const auto& capability : dropped)
        pm::node::sessions_cancel(id, capability);
    return true;
}

bool PairStore::stamp_chat_networks(std::string_view id, Peer& out, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    Grant& grant = row->allow_peer;
    auto stamp = [&](const char* cap) {
        auto found = grant.capability_extra.find(cap);
        if (found == grant.capability_extra.end() || !found->second.is_object()
            || !found->second.contains("rules") || !found->second["rules"].is_array())
            return;
        for (auto& rule : found->second["rules"]) {
            if (!rule.is_object() || rule_inactive(rule))
                continue;
            nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                            ? rule["conditions"]
                                            : nlohmann::json::object();
            if (!grant.networks.empty())
                conditions["networks"] = grant.networks;
            rule["conditions"] = std::move(conditions);
        }
    };
    stamp(k_cap_chat_turn);
    stamp(k_cap_tools_call);
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

bool PairStore::set_chat_lifetime(std::string_view id, std::int64_t until, int idle_sec, Peer& out,
                                  std::string& err) const
{
    if (until < 0 || idle_sec < 0) {
        err = "chat lifetime is not valid";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row || (row->trust != Trust::Paired && row->trust != Trust::Verifying)) {
        err = "this device is not paired";
        return false;
    }
    Grant& grant = row->allow_peer;
    auto found = grant.capability_extra.find(k_cap_chat_turn);
    if (found == grant.capability_extra.end() || !found->second.is_object()
        || !found->second.contains("rules") || !found->second["rules"].is_array()
        || found->second["rules"].empty() || !found->second["rules"][0].is_object()) {
        store_rule(grant, k_cap_chat_turn, grant.chat == "on" ? "use" : grant.chat.c_str(),
                   grant.networks.empty() ? nullptr : &grant.networks);
        found = grant.capability_extra.find(k_cap_chat_turn);
    }
    auto& rule = found->second["rules"][0];
    nlohmann::json conditions = rule.contains("conditions") && rule["conditions"].is_object()
                                    ? rule["conditions"]
                                    : nlohmann::json::object();
    if (until > 0)
        conditions["until"] = until;
    else
        conditions.erase("until");
    if (idle_sec > 0)
        conditions["idle_sec"] = idle_sec;
    else
        conditions.erase("idle_sec");
    if (!grant.networks.empty())
        conditions["networks"] = grant.networks;
    rule["conditions"] = std::move(conditions);
    ++grant.revision;
    ++grant.chat_revision;
    if (peer_is_guest(*row))
        row->token_until = until;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

bool PairStore::revoke(std::string_view id, std::string& err, int expected) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (row->trust == Trust::Revoked)
        return true;
    row->trust = Trust::Revoked;
    grant_clear(row->allow_peer);
    if (!write_doc(file_, identity, rows, err))
        return false;
    gate.unlock();
    pm::node::sessions_cancel(id, "");
    return true;
}

bool PairStore::rename(std::string_view id, std::string_view name, Peer& out, std::string& err,
                       int expected) const
{
    const std::string label = media::strutil::clip_text(media::strutil::trim(std::string(name)), 80);
    if (label.empty()) {
        err = "the name is empty";
        return false;
    }
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (!expected_holds(row->allow_peer.revision, expected, err))
        return false;
    if (row->name == label) {
        out = *row;
        return true;
    }
    row->name = label;
    ++row->allow_peer.revision;
    if (!write_doc(file_, identity, rows, err))
        return false;
    out = *row;
    return true;
}

bool PairStore::forget(std::string_view id, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    const std::string key(id);
    std::vector<Peer> kept;
    kept.reserve(rows.size());
    bool found = false;
    for (const Peer& row : rows) {
        if (row.id == key) {
            found = true;
            continue;
        }
        kept.push_back(row);
    }
    if (found && !write_doc(file_, identity, kept, err))
        return false;
    if (found) {
        gate.unlock();
        pm::node::sessions_cancel(key, "");
    }
    return true;
}

bool PairStore::repair(std::string_view id, Peer& out, std::string& err) const
{
    StoreGate gate(file_, err);
    if (!gate)
        return false;
    std::vector<Peer> rows;
    std::string identity;
    if (!read_cached(file_, identity, rows, err))
        return false;
    Peer* row = row_of(rows, id);
    if (!row) {
        err = "this device is not paired";
        return false;
    }
    if (row->trust != Trust::Paired) {
        row->trust = Trust::Paired;
        row->token_sha256.clear();
        row->dial_token.clear();
        row->urls.clear();
        row->tls_fp.clear();
        grant_clear(row->allow_peer);
        row->last_seen = media::utc_now_iso8601();
        if (!write_doc(file_, identity, rows, err))
            return false;
        out = *row;
        gate.unlock();
        pm::node::sessions_cancel(id, "");
        return true;
    }
    out = *row;
    return true;
}

Access PairStore::authorize(std::string_view token) const
{
    Access access;
    if (token.size() < 8 || token.size() > 256 || token.substr(0, 4) != "tn1_")
        return access;
    std::vector<Peer> rows;
    std::string identity;
    std::string err;
    if (!read_locked(file_, identity, rows, err))
        return access;
    const std::string hash = sha256_hex(token);
    for (const auto& row : rows) {
        if (row.token_sha256.empty() || !same_bytes(row.token_sha256, hash))
            continue;
        access.peer = row;
        if (row.trust == Trust::Paired)
            access.verdict = Verdict::Paired;
        else if (row.trust == Trust::Revoked)
            access.verdict = Verdict::Revoked;
        else
            access.verdict = Verdict::Unknown;
        if (access.verdict == Verdict::Paired && peer_is_guest(row) && row.token_until > 0
            && static_cast<std::int64_t>(std::time(nullptr)) >= row.token_until)
            access.verdict = Verdict::Unknown;
        return access;
    }
    return access;
}

bool PairStore::any_peer_on(std::string_view local_ipv4) const
{
    std::vector<Peer> rows;
    std::string identity;
    std::string err;
    if (!read_locked(file_, identity, rows, err))
        return false;
    for (const auto& row : rows) {
        if (row.trust == Trust::Paired && network_granted(row.allow_peer, local_ipv4))
            return true;
    }
    return false;
}

} // namespace pm::lan
