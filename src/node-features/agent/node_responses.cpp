// Open Responses POST /v1/responses. Client owns type:"function" tools.
// Hosted tanit:* / MCP run only after caller, grant, and daemon policy agree.
#include "node_internal.hpp"

#include "kbot.h"
#include "llm_client.h"
#include "llm/agent_runner.hpp"
#include "llm/llama_agent_client.hpp"
#include "llm/loopback_agent_client.hpp"
#include "llm/path_tool_catalog.hpp"
#include "pm/node/lan_gate.hpp"
#include "pm/node/responses_policy.hpp"
#include "pm/node/tool_registry.hpp"
#include "pm/node/runtime.hpp"

#include <chrono>
#include <deque>
#include <optional>
#include <unordered_map>
#include <unordered_set>

#if defined(_WIN32)
#  include <windows.h>
#  include <bcrypt.h>
#else
#  include <fstream>
#endif

namespace media_cli {
namespace node_detail {
namespace {

constexpr std::size_t k_max_stored_responses = 256;
constexpr std::size_t k_max_stored_per_principal = 32;
constexpr std::int64_t k_response_ttl_sec = 3600;

struct StoredResponse {
    std::string                              principal;
    std::int64_t                             expires_unix = 0;
    std::vector<polymech::kbot::ChatMessage> messages;
    nlohmann::json                           tools         = nlohmann::json::array();
    nlohmann::json                           chat_tools    = nlohmann::json::array();
    nlohmann::json                           response_json = nlohmann::json::object();
    std::string                              model;
};

struct ResponseStore {
    std::mutex                                       mu;
    std::unordered_map<std::string, StoredResponse>  by_id;
    std::deque<std::string>                          order;
};

ResponseStore& response_store()
{
    static ResponseStore store;
    return store;
}

bool fill_random(std::uint8_t* out, std::size_t n)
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

std::string next_response_id()
{
    std::uint8_t raw[16]{};
    if (!fill_random(raw, sizeof(raw))) {
        static std::atomic<std::uint64_t> seq{0};
        const auto ms = openai_created_unix();
        return "resp_tanit_" + std::to_string(ms) + "_" + std::to_string(++seq);
    }
    return "resp_" + media::strutil::to_hex(raw, sizeof(raw));
}

std::string next_item_id(std::string_view prefix)
{
    std::uint8_t raw[8]{};
    if (!fill_random(raw, sizeof(raw))) {
        static std::atomic<std::uint64_t> seq{0};
        return std::string(prefix) + "_tanit_" + std::to_string(++seq);
    }
    return std::string(prefix) + "_" + media::strutil::to_hex(raw, sizeof(raw));
}

void evict_expired_locked(ResponseStore& store, std::int64_t now)
{
    for (auto it = store.order.begin(); it != store.order.end();) {
        const auto found = store.by_id.find(*it);
        if (found == store.by_id.end() || found->second.expires_unix <= now) {
            if (found != store.by_id.end())
                store.by_id.erase(found);
            it = store.order.erase(it);
        } else {
            ++it;
        }
    }
}

void store_response(const std::string& id, StoredResponse rec)
{
    auto& store = response_store();
    std::lock_guard lock(store.mu);
    const std::int64_t now = openai_created_unix();
    evict_expired_locked(store, now);
    rec.expires_unix = now + k_response_ttl_sec;
    if (store.by_id.find(id) == store.by_id.end())
        store.order.push_back(id);
    store.by_id[id] = std::move(rec);

    std::size_t principal_count = 0;
    const std::string principal = store.by_id[id].principal;
    for (const auto& stored_id : store.order) {
        const auto it = store.by_id.find(stored_id);
        if (it != store.by_id.end() && it->second.principal == principal)
            ++principal_count;
    }
    while (principal_count > k_max_stored_per_principal && !store.order.empty()) {
        const std::string oldest = store.order.front();
        const auto it = store.by_id.find(oldest);
        if (it != store.by_id.end() && it->second.principal == principal) {
            store.by_id.erase(it);
            store.order.pop_front();
            --principal_count;
            continue;
        }
        break;
    }
    while (store.order.size() > k_max_stored_responses) {
        store.by_id.erase(store.order.front());
        store.order.pop_front();
    }
}

std::optional<StoredResponse> load_response(const std::string& id, const std::string& principal)
{
    auto& store = response_store();
    std::lock_guard lock(store.mu);
    evict_expired_locked(store, openai_created_unix());
    const auto it = store.by_id.find(id);
    if (it == store.by_id.end() || it->second.principal != principal)
        return std::nullopt;
    return it->second;
}

std::string json_string_field(const nlohmann::json& obj, const char* key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return {};
    return obj[key].get<std::string>();
}

void respond_error(httplib::Response& res, int status, const std::string& message,
                   const std::string& type, const std::string& code)
{
    res.status = status;
    res.set_content(openai_error(message, type, code).dump(), "application/json");
}

std::string flatten_content(const nlohmann::json& content)
{
    if (content.is_string())
        return content.get<std::string>();
    if (content.is_null())
        return {};
    if (!content.is_array())
        return content.dump();
    std::string out;
    for (const auto& part : content) {
        if (part.is_string()) {
            out += part.get<std::string>();
            continue;
        }
        if (!part.is_object())
            continue;
        const std::string type = part.value("type", "");
        if (type == "input_text" || type == "output_text" || type == "text" || type.empty()) {
            if (part.contains("text") && part["text"].is_string())
                out += part["text"].get<std::string>();
        }
    }
    return out;
}

std::string image_url_from_part(const nlohmann::json& part)
{
    if (!part.is_object() || !part.contains("image_url"))
        return {};
    const auto& image = part["image_url"];
    if (image.is_string())
        return image.get<std::string>();
    if (image.is_object() && image.contains("url") && image["url"].is_string())
        return image["url"].get<std::string>();
    return {};
}

nlohmann::json normalize_content_parts(const nlohmann::json& content)
{
    nlohmann::json parts = nlohmann::json::array();
    if (!content.is_array())
        return parts;
    bool saw_image = false;
    for (const auto& part : content) {
        if (part.is_string()) {
            parts.push_back({{"type", "input_text"}, {"text", part.get<std::string>()}});
            continue;
        }
        if (!part.is_object())
            continue;
        const std::string type = part.value("type", std::string{});
        if (type == "input_text" || type == "output_text" || type == "text" || type.empty()) {
            if (part.contains("text") && part["text"].is_string())
                parts.push_back({{"type", "input_text"}, {"text", part["text"].get<std::string>()}});
            continue;
        }
        if (type == "input_image" || type == "image_url") {
            const std::string url = image_url_from_part(part);
            if (!url.empty()) {
                parts.push_back({{"type", "input_image"}, {"image_url", url}});
                saw_image = true;
            }
        }
    }
    if (!saw_image)
        return nlohmann::json::array();
    return parts;
}

void assign_message_content(polymech::kbot::ChatMessage& msg, const nlohmann::json& content)
{
    msg.content       = flatten_content(content);
    msg.content_parts = normalize_content_parts(content);
}

std::string json_as_string(const nlohmann::json& value)
{
    if (value.is_string())
        return value.get<std::string>();
    if (value.is_null())
        return {};
    return value.dump();
}

bool is_function_tool(const nlohmann::json& tool)
{
    if (!tool.is_object())
        return false;
    if (tool.contains("type") && !tool["type"].is_string() && !tool["type"].is_null())
        return false;
    const std::string type = json_string_field(tool, "type");
    if (type == "function")
        return true;
    return type.empty() && tool.contains("name") && tool["name"].is_string();
}

nlohmann::json to_chat_tool(const nlohmann::json& tool)
{
    if (tool.contains("function") && tool["function"].is_object())
        return tool;
    nlohmann::json fn = nlohmann::json::object();
    fn["name"]        = json_string_field(tool, "name");
    if (tool.contains("description"))
        fn["description"] = tool["description"];
    if (tool.contains("parameters"))
        fn["parameters"] = tool["parameters"];
    else
        fn["parameters"] = nlohmann::json{{"type", "object"}, {"properties", nlohmann::json::object()}};
    if (tool.contains("strict"))
        fn["strict"] = tool["strict"];
    return nlohmann::json{{"type", "function"}, {"function", std::move(fn)}};
}

nlohmann::json to_chat_tool_choice(const nlohmann::json& choice)
{
    if (choice.is_null() || choice.is_string())
        return choice;
    if (!choice.is_object())
        return choice;
    if (choice.contains("function"))
        return choice;
    const std::string type = json_string_field(choice, "type");
    if (type == "function" && choice.contains("name")) {
        return nlohmann::json{{"type", "function"},
                              {"function", {{"name", choice["name"]}}}};
    }
    return choice;
}

bool is_tanit_type(std::string_view type)
{
    return type.size() > 6 && type.substr(0, 6) == "tanit:";
}

bool known_tanit_pack(std::string_view pack)
{
    return pack == "tools" || pack == "files" || pack == "search" || pack == "image";
}

std::vector<std::string> expand_tanit_pack(std::string_view pack)
{
    std::vector<std::string> names;
    if (!known_tanit_pack(pack))
        return names;
    const auto catalog = media::llm::path::tool_catalog();
    const bool files   = pack == "files";
    const bool search  = pack == "search";
    const bool image   = pack == "image";
    const bool all     = pack == "tools";
    for (const auto& def : catalog) {
        const std::string& n = def.name;
        if (all) {
            names.push_back(n);
            continue;
        }
        if (files
            && (n == "list_images" || n == "file_glob" || n == "file_read" || n == "file_search"
                || n == "write_file" || n == "file_compose" || n == "file_str_replace"
                || n == "file_delete")) {
            names.push_back(n);
            continue;
        }
        if (search && (n.find("search") != std::string::npos || n == "file_search" || n == "file_glob")) {
            names.push_back(n);
            continue;
        }
        if (image && n.find("image") != std::string::npos)
            names.push_back(n);
    }
    return names;
}

bool parse_tools(const nlohmann::json& body, nlohmann::json& tools, nlohmann::json& chat_tools,
                 std::vector<pm::node::chat::RequestedResponseTool>& requested, std::string& err,
                 std::string& code)
{
    tools      = nlohmann::json::array();
    chat_tools = nlohmann::json::array();
    requested.clear();
    if (!body.contains("tools") || body["tools"].is_null())
        return true;
    if (!body["tools"].is_array()) {
        err  = "tools must be an array";
        code = "invalid_tools";
        return false;
    }
    for (const auto& tool : body["tools"]) {
        if (!tool.is_object()) {
            err  = "each tools[] entry must be an object";
            code = "invalid_tools";
            return false;
        }
        if (tool.contains("type") && !tool["type"].is_string() && !tool["type"].is_null()) {
            err  = "tools[].type must be a string";
            code = "invalid_tools";
            return false;
        }
        const std::string type = tool.contains("type") && tool["type"].is_string()
                                     ? tool["type"].get<std::string>()
                                     : "function";
        pm::node::chat::RequestedResponseTool req;
        if (is_function_tool(tool)) {
            const nlohmann::json chat = to_chat_tool(tool);
            const std::string name    = json_string_field(chat["function"], "name");
            if (name.empty()) {
                err  = "function tool is missing name";
                code = "invalid_tools";
                return false;
            }
            req.kind = pm::node::chat::ResponsesToolKind::Function;
            req.name = name;
            requested.push_back(std::move(req));
            tools.push_back(tool);
            chat_tools.push_back(chat);
            continue;
        }
        if (is_tanit_type(type)) {
            req.kind       = pm::node::chat::ResponsesToolKind::TanitBuiltin;
            req.tanit_pack = type.substr(6);
            req.name       = type;
            if (!known_tanit_pack(req.tanit_pack)) {
                err  = "unknown Tanit tool pack '" + type + "'";
                code = "unsupported_parameter";
                return false;
            }
            if (tool.contains("allowed_tools")) {
                if (!tool["allowed_tools"].is_array()) {
                    err  = "allowed_tools must be an array";
                    code = "invalid_tools";
                    return false;
                }
                req.allowed_tools_set = true;
                for (const auto& n : tool["allowed_tools"]) {
                    if (!n.is_string()) {
                        err  = "allowed_tools entries must be strings";
                        code = "invalid_tools";
                        return false;
                    }
                    req.allowed_tools.push_back(n.get<std::string>());
                }
            }
            requested.push_back(std::move(req));
            tools.push_back(tool);
            continue;
        }
        if (type == "mcp") {
            req.kind = pm::node::chat::ResponsesToolKind::Mcp;
            if (tool.contains("server_label") && !tool["server_label"].is_string()) {
                err  = "mcp.server_label must be a string";
                code = "invalid_tools";
                return false;
            }
            if (tool.contains("server_url") && !tool["server_url"].is_string()) {
                err  = "mcp.server_url must be a string";
                code = "invalid_tools";
                return false;
            }
            req.server_label = json_string_field(tool, "server_label");
            if (req.server_label.empty())
                req.server_label = json_string_field(tool, "server_name");
            req.server_url = json_string_field(tool, "server_url");
            req.name       = req.server_label;
            if (tool.contains("allowed_tools")) {
                if (!tool["allowed_tools"].is_array()) {
                    err  = "allowed_tools must be an array";
                    code = "invalid_tools";
                    return false;
                }
                req.allowed_tools_set = true;
                for (const auto& n : tool["allowed_tools"]) {
                    if (!n.is_string()) {
                        err  = "allowed_tools entries must be strings";
                        code = "invalid_tools";
                        return false;
                    }
                    req.allowed_tools.push_back(n.get<std::string>());
                }
            }
            requested.push_back(std::move(req));
            tools.push_back(tool);
            continue;
        }
        err  = "unsupported tool type '" + type + "'";
        code = "unsupported_parameter";
        return false;
    }
    return true;
}

nlohmann::json messages_to_seed(const std::vector<polymech::kbot::ChatMessage>& messages)
{
    nlohmann::json seed = nlohmann::json::array();
    for (const auto& msg : messages) {
        if (msg.role == "system")
            continue;
        nlohmann::json item{{"role", msg.role},
                            {"content", msg.content_parts.is_array() && !msg.content_parts.empty()
                                            ? msg.content_parts
                                            : nlohmann::json(msg.content)}};
        if (!msg.tool_call_id.empty())
            item["tool_call_id"] = msg.tool_call_id;
        if (msg.tool_calls.is_array() && !msg.tool_calls.empty())
            item["tool_calls"] = msg.tool_calls;
        seed.push_back(std::move(item));
    }
    return seed;
}

std::string transcript_content_string(const nlohmann::json& content)
{
    if (content.is_string())
        return content.get<std::string>();
    if (content.is_null())
        return {};
    return content.dump();
}

std::vector<polymech::kbot::ChatMessage> messages_from_transcript(const nlohmann::json& transcript)
{
    std::vector<polymech::kbot::ChatMessage> out;
    if (!transcript.is_object() || !transcript.contains("messages") || !transcript["messages"].is_array())
        return out;
    for (const auto& item : transcript["messages"]) {
        if (!item.is_object())
            continue;
        const std::string role = item.value("role", std::string{});
        if (role.empty() || role == "system")
            continue;
        polymech::kbot::ChatMessage msg;
        msg.role = role;
        if (item.contains("content") && item["content"].is_array()) {
            msg.content_parts = item["content"];
            msg.content       = flatten_content(item["content"]);
        } else if (item.contains("content")) {
            msg.content = transcript_content_string(item["content"]);
        }
        if (item.contains("tool_call_id") && item["tool_call_id"].is_string())
            msg.tool_call_id = item["tool_call_id"].get<std::string>();
        if (item.contains("tool_calls") && item["tool_calls"].is_array())
            msg.tool_calls = item["tool_calls"];
        out.push_back(std::move(msg));
    }
    return out;
}

std::string leading_instructions(const std::vector<polymech::kbot::ChatMessage>& messages)
{
    if (!messages.empty() && messages.front().role == "system")
        return messages.front().content;
    return {};
}

void append_assistant_tool_call(std::vector<polymech::kbot::ChatMessage>& messages,
                                const nlohmann::json& item)
{
    nlohmann::json call{
        {"id", !json_string_field(item, "call_id").empty() ? json_string_field(item, "call_id")
                                                          : json_string_field(item, "id")},
        {"type", "function"},
        {"function",
         {{"name", json_string_field(item, "name")},
          {"arguments", json_as_string(item.contains("arguments") ? item["arguments"]
                                                                  : nlohmann::json::object())}}},
    };
    if (!messages.empty() && messages.back().role == "assistant"
        && messages.back().tool_calls.is_array() && !messages.back().tool_calls.empty()) {
        messages.back().tool_calls.push_back(std::move(call));
        return;
    }
    polymech::kbot::ChatMessage msg;
    msg.role       = "assistant";
    msg.tool_calls = nlohmann::json::array({std::move(call)});
    messages.push_back(std::move(msg));
}

bool append_input_items(const nlohmann::json& input,
                        std::vector<polymech::kbot::ChatMessage>& messages,
                        std::string& err)
{
    if (input.is_null()) {
        err = "input is required";
        return false;
    }
    if (input.is_string()) {
        messages.push_back(polymech::kbot::ChatMessage{"user", input.get<std::string>()});
        return true;
    }
    if (!input.is_array()) {
        err = "input must be a string or an array of items";
        return false;
    }
    for (const auto& item : input) {
        if (item.is_string()) {
            messages.push_back(polymech::kbot::ChatMessage{"user", item.get<std::string>()});
            continue;
        }
        if (!item.is_object()) {
            err = "input items must be objects or strings";
            return false;
        }
        if (item.contains("type") && !item["type"].is_string() && !item["type"].is_null()) {
            err = "input item type must be a string";
            return false;
        }
        const std::string type = item.contains("type") && item["type"].is_string()
                                     ? item["type"].get<std::string>()
                                     : (item.contains("role") ? "message" : "");
        if (type == "message" || type.empty()) {
            if (item.contains("role") && !item["role"].is_string()) {
                err = "message role must be a string";
                return false;
            }
            const std::string role = item.contains("role") ? item["role"].get<std::string>() : "user";
            if (role != "user" && role != "assistant" && role != "system" && role != "developer") {
                err = "unsupported message role '" + role + "'";
                return false;
            }
            polymech::kbot::ChatMessage msg;
            msg.role = role == "developer" ? "system" : role;
            assign_message_content(msg, item.contains("content") ? item["content"] : nlohmann::json());
            if (role == "assistant" && item.contains("tool_calls"))
                msg.tool_calls = item["tool_calls"];
            messages.push_back(std::move(msg));
            continue;
        }
        if (type == "function_call") {
            append_assistant_tool_call(messages, item);
            continue;
        }
        if (type == "function_call_output") {
            polymech::kbot::ChatMessage msg;
            msg.role         = "tool";
            if (item.contains("call_id") && !item["call_id"].is_string()) {
                err = "function_call_output call_id must be a string";
                return false;
            }
            msg.tool_call_id = json_string_field(item, "call_id");
            msg.content      = json_as_string(item.contains("output") ? item["output"]
                                                                      : nlohmann::json());
            if (msg.tool_call_id.empty()) {
                err = "function_call_output is missing call_id";
                return false;
            }
            messages.push_back(std::move(msg));
            continue;
        }
        if (type == "reasoning" || type == "item_reference")
            continue;
        err = "unsupported input item type '" + type + "'";
        return false;
    }
    return true;
}

void apply_instructions(const nlohmann::json& body,
                        std::vector<polymech::kbot::ChatMessage>& messages)
{
    if (!body.contains("instructions") || body["instructions"].is_null())
        return;
    const std::string text = flatten_content(body["instructions"]);
    if (text.empty())
        return;
    if (!messages.empty() && messages.front().role == "system") {
        messages.front().content = text;
        return;
    }
    messages.insert(messages.begin(), polymech::kbot::ChatMessage{"system", text});
}

void drop_leading_system(std::vector<polymech::kbot::ChatMessage>& messages)
{
    if (!messages.empty() && messages.front().role == "system")
        messages.erase(messages.begin());
}

nlohmann::json usage_from_meta(const std::string& provider_meta_json)
{
    nlohmann::json usage{{"input_tokens", 0},
                         {"output_tokens", 0},
                         {"total_tokens", 0},
                         {"input_tokens_details", {{"cached_tokens", 0}}},
                         {"output_tokens_details", {{"reasoning_tokens", 0}}}};
    if (provider_meta_json.empty())
        return usage;
    try {
        const auto meta = nlohmann::json::parse(provider_meta_json);
        const auto raw  = meta.contains("usage") ? meta["usage"] : meta;
        const int in    = raw.value("prompt_tokens", raw.value("input_tokens", 0));
        const int out   = raw.value("completion_tokens", raw.value("output_tokens", 0));
        usage["input_tokens"]  = in;
        usage["output_tokens"] = out;
        usage["total_tokens"]  = raw.value("total_tokens", in + out);
    } catch (...) {
    }
    return usage;
}

nlohmann::json make_message_item(const std::string& text, const std::string& id = {})
{
    return nlohmann::json{
        {"id", id.empty() ? next_item_id("msg") : id},
        {"type", "message"},
        {"status", "completed"},
        {"role", "assistant"},
        {"content",
         nlohmann::json::array({nlohmann::json{{"type", "output_text"},
                                              {"text", text},
                                              {"annotations", nlohmann::json::array()}}})},
    };
}

nlohmann::json make_function_call_item(const polymech::kbot::ToolCall& call)
{
    const std::string call_id = call.id.empty() ? next_item_id("call") : call.id;
    const std::string args    = call.arguments.is_string() ? call.arguments.get<std::string>()
                                                           : call.arguments.dump();
    return nlohmann::json{
        {"id", call.item_id.empty() ? next_item_id("fc") : call.item_id},
        {"type", "function_call"},
        {"status", "completed"},
        {"call_id", call_id},
        {"name", call.name},
        {"arguments", args},
    };
}

void filter_tool_calls(polymech::kbot::LLMResponse& resp, const nlohmann::json& tool_choice)
{
    if (tool_choice.is_string() && tool_choice.get<std::string>() == "none") {
        resp.tool_calls.clear();
        return;
    }
    std::string named;
    if (tool_choice.is_object()) {
        if (tool_choice.contains("name") && tool_choice["name"].is_string())
            named = tool_choice["name"].get<std::string>();
        else if (tool_choice.contains("function") && tool_choice["function"].is_object())
            named = tool_choice["function"].value("name", "");
    }
    if (named.empty())
        return;
    std::erase_if(resp.tool_calls, [&](const polymech::kbot::ToolCall& call) {
        return call.name != named;
    });
}

nlohmann::json encode_response(const std::string& id,
                               const std::string& model,
                               const std::string& status,
                               const nlohmann::json& output,
                               const nlohmann::json& tools,
                               const nlohmann::json& tool_choice,
                               const nlohmann::json& usage,
                               const nlohmann::json& body,
                               const std::string& previous_response_id)
{
    std::string output_text;
    for (const auto& item : output) {
        if (item.value("type", "") != "message" || !item.contains("content"))
            continue;
        for (const auto& part : item["content"]) {
            if (part.value("type", "") == "output_text")
                output_text += part.value("text", "");
        }
    }
    nlohmann::json instructions = nullptr;
    if (body.contains("instructions") && !body["instructions"].is_null())
        instructions = flatten_content(body["instructions"]);
    return nlohmann::json{
        {"id", id},
        {"object", "response"},
        {"created_at", openai_created_unix()},
        {"status", status},
        {"error", nullptr},
        {"incomplete_details", nullptr},
        {"instructions", instructions},
        {"metadata", body.contains("metadata") ? body["metadata"] : nlohmann::json(nullptr)},
        {"model", model},
        {"output", output},
        {"output_text", output_text},
        {"parallel_tool_calls", body.value("parallel_tool_calls", true)},
        {"temperature", body.contains("temperature") ? body["temperature"] : nlohmann::json(nullptr)},
        {"max_output_tokens",
         body.contains("max_output_tokens") ? body["max_output_tokens"] : nlohmann::json(nullptr)},
        {"tool_choice", tool_choice.is_null() ? nlohmann::json("auto") : tool_choice},
        {"tools", tools},
        {"previous_response_id",
         previous_response_id.empty() ? nlohmann::json(nullptr) : nlohmann::json(previous_response_id)},
        {"usage", usage},
    };
}

struct ResolvedLaunch {
    media::llm::agent::launch::AgentLaunchResolved resolved;
    std::string                                    model;
    std::string                                    error;
};

ResolvedLaunch resolve_launch(const AgentServerOptions& opt, const nlohmann::json& body,
                              const std::string& req_provider_key,
                              const std::string& req_provider_base,
                              bool hosted)
{
    ResolvedLaunch out;
    media::llm::agent::launch::AgentLaunchSpec launch_spec;
    launch_spec.preset         = opt.preset;
    launch_spec.router         = opt.router;
    launch_spec.model          = opt.model;
    launch_spec.api_key        = opt.api_key;
    launch_spec.base_url       = opt.base_url;
    launch_spec.timeout_ms     = opt.timeout_ms;
    launch_spec.max_iterations = hosted ? opt.max_iterations : 0;
    launch_spec.no_tools       = hosted ? opt.no_tools : true;
    launch_spec.api_mode       = opt.api_mode;
    launch_spec.streaming      = opt.streaming;
    launch_spec.runner         = opt.runner;
    launch_spec.planner_enabled = false;

    if (body.contains("model") && !body["model"].is_string() && !body["model"].is_null()) {
        out.error = "model must be a string";
        return out;
    }
    const std::string req_model = json_string_field(body, "model");
    if (!req_model.empty()) {
        if (looks_like_loopback_script(req_model)) {
            launch_spec.model = req_model;
            if (launch_spec.router.empty())
                launch_spec.router = "loopback";
        } else if (looks_like_preset(req_model)) {
            launch_spec.preset = req_model;
            launch_spec.model.clear();
        } else if (req_model != "default") {
            launch_spec.model = req_model;
        }
    }

    std::string launch_err;
    if (!media::llm::agent::launch::resolve_agent_launch(launch_spec, out.resolved, launch_err)) {
        out.error = launch_err.empty() ? "resolve_agent_launch failed" : launch_err;
        return out;
    }
    if (!req_provider_base.empty()) {
        // A caller-supplied endpoint must never receive daemon-managed credentials.
        out.resolved.provider.base_url = req_provider_base;
        out.resolved.provider.api_key  = req_provider_key;
    } else if (out.resolved.provider.router == "tanit" && !req_provider_key.empty()) {
        out.resolved.provider.api_key = req_provider_key;
    }
    out.model = !out.resolved.provider.model.empty()
                    ? out.resolved.provider.model
                    : (!req_model.empty() ? req_model
                                          : (!launch_spec.preset.empty() ? launch_spec.preset
                                                                         : "default"));
    if (looks_like_loopback_script(out.model))
        out.model = "loopback";
    return out;
}

polymech::kbot::LLMResponse execute_one_round(
    const media::llm::agent::ProviderSettings& provider,
    const std::vector<polymech::kbot::ChatMessage>& messages,
    const nlohmann::json& chat_tools,
    const nlohmann::json& tool_choice,
    const std::function<bool(const std::string&)>& on_text_delta,
    const std::function<bool()>& cancel_check)
{
    using media::llm::agent::llama_client::is_llama_router;
    using media::llm::agent::loopback_client::is_loopback_router;

    if (is_loopback_router(provider.router)) {
        return media::llm::agent::loopback_client::execute_chat_messages(
            messages, provider.model, chat_tools, tool_choice, provider.timeout_ms, cancel_check);
    }
    if (is_llama_router(provider.router)) {
        return media::llm::agent::llama_client::execute_chat_messages(
            messages, provider.model, chat_tools, tool_choice, provider.timeout_ms);
    }

    polymech::kbot::KBotOptions opts;
    opts.router            = provider.router;
    opts.base_url          = provider.base_url;
    opts.api_key           = provider.api_key;
    opts.model             = provider.model;
    opts.llm_timeout_ms    = provider.timeout_ms;
    opts.cancel_check      = cancel_check;
    opts.temperature       = provider.temperature;
    opts.max_output_tokens = provider.max_output_tokens;
    polymech::kbot::LLMClient client(opts);
    if (on_text_delta) {
        auto resp = client.execute_chat_messages(messages, chat_tools, tool_choice, std::nullopt,
                                                 on_text_delta);
        if (resp.success && resp.text.empty() && resp.tool_calls.empty() && resp.error.empty())
            resp = client.execute_chat_messages(messages, chat_tools, tool_choice);
        return resp;
    }
    return client.execute_chat_messages(messages, chat_tools, tool_choice);
}

struct HostedTurnResult {
    polymech::kbot::LLMResponse              resp;
    std::vector<polymech::kbot::ChatMessage> continuation;
};

HostedTurnResult run_hosted_turn(
    const AgentServerOptions& opt,
    const media::llm::agent::launch::AgentLaunchResolved& resolved,
    const std::vector<polymech::kbot::ChatMessage>& messages,
    const nlohmann::json& chat_tools,
    const nlohmann::json& tool_choice,
    const std::vector<std::string>& tanit_allowed,
    const std::vector<std::string>& tanit_ask,
    bool mcp_enabled,
    const std::vector<std::string>& mcp_labels,
    const std::vector<std::string>& mcp_tools,
    bool mcp_tools_set,
    const std::string& cwd,
    bool fs_jail,
    bool consent_auto_allow,
    const std::function<bool(const std::string&)>& on_text_delta,
    const std::function<bool()>& cancel_check)
{
    media::llm::agent::launch::AgentLaunchSpec spec;
    spec.preset          = opt.preset;
    spec.router          = resolved.provider.router;
    spec.model           = resolved.provider.model;
    spec.timeout_ms      = resolved.provider.timeout_ms;
    spec.max_iterations  = resolved.provider.max_iterations;
    spec.no_tools        = false;
    spec.planner_enabled = false;

    media::llm::agent::Turn turn;
    turn.folder_hint                     = cwd;
    turn.chat_history_policy             = media::llm::agent::Turn::ChatHistoryPolicy::ClientOnly;
    turn.preserve_tool_history_messages  = true;
    turn.seed_chat_messages              = messages_to_seed(messages);
    turn.client_function_tools           = chat_tools.is_array() ? chat_tools : nlohmann::json::array();
    turn.tool_choice_override            = tool_choice.is_null() ? nlohmann::json() : tool_choice;
    turn.allowed_path_tools              = tanit_allowed;
    turn.allowed_path_tools.insert(turn.allowed_path_tools.end(), tanit_ask.begin(), tanit_ask.end());
    turn.planner_path_tool_allowlist_set = true;
    turn.path_tool_ceiling_set           = true;
    turn.path_tool_ceiling               = turn.allowed_path_tools;
    turn.ask_path_tools                  = tanit_ask;
    turn.tool_consent_auto_allow         = consent_auto_allow;
    turn.mcp_tools_enabled               = mcp_enabled;
    turn.mcp_server_allowlist_set        = mcp_enabled;
    turn.allowed_mcp_servers             = mcp_labels;
    turn.mcp_tool_allowlist_set          = mcp_tools_set;
    turn.allowed_mcp_tools               = mcp_tools;
    turn.skills_enabled                  = false;
    turn.skill_policy_override_set       = true;
    turn.planner_enabled                 = false;
    turn.allow_request_tools             = mcp_enabled;
    turn.fs_jail                         = fs_jail || opt.fs_jail;
    turn.cancel_check                    = cancel_check;
    const std::string instructions = leading_instructions(messages);
    if (!instructions.empty())
        turn.system_extra = instructions;
    media::llm::agent::launch::apply_launch_policy_to_turn(spec, resolved, turn);
    turn.allowed_path_tools              = tanit_allowed;
    turn.allowed_path_tools.insert(turn.allowed_path_tools.end(), tanit_ask.begin(), tanit_ask.end());
    turn.planner_path_tool_allowlist_set = true;
    turn.path_tool_ceiling_set           = true;
    turn.path_tool_ceiling               = turn.allowed_path_tools;
    turn.ask_path_tools                  = tanit_ask;
    turn.mcp_tools_enabled               = mcp_enabled;
    turn.mcp_server_allowlist_set        = mcp_enabled;
    turn.allowed_mcp_servers             = mcp_labels;
    turn.mcp_tool_allowlist_set          = mcp_tools_set;
    turn.allowed_mcp_tools               = mcp_tools;
    turn.client_function_tools           = chat_tools;

    media::llm::agent::AgentRunnerOptions runner;
    runner.kind = media::llm::agent::AgentRunnerKind::Native;
    auto result = media::llm::agent::run_agent_turn(
        turn, resolved.provider, runner, [&](const media::llm::agent::Event& ev) {
            if (on_text_delta && ev.kind == media::llm::agent::Event::TextDelta && !ev.text.empty())
                return on_text_delta(ev.text);
            return true;
        });

    HostedTurnResult out;
    out.resp.success = result.ok;
    out.resp.error   = result.error;
    out.resp.text    = result.final_text;
    if (!result.pending_client_tool_calls.empty()) {
        out.resp.success = true;
        for (const auto& call : result.pending_client_tool_calls) {
            polymech::kbot::ToolCall tc;
            tc.id   = call.call_id;
            tc.name = call.name;
            try {
                tc.arguments = nlohmann::json::parse(call.arguments_json);
            } catch (...) {
                tc.arguments = call.arguments_json;
            }
            out.resp.tool_calls.push_back(std::move(tc));
        }
    }
    if (result.llm_usage_aggregate.is_object())
        out.resp.provider_meta_json = nlohmann::json{{"usage", result.llm_usage_aggregate}}.dump();
    out.continuation = messages_from_transcript(result.transcript);
    return out;
}

struct RequestCaller {
    std::string                       principal = "anonymous";
    pm::node::chat::PeerToolAuthority authority;
};

RequestCaller caller_for_request(const httplib::Request& req, const AgentServerOptions& opt)
{
    RequestCaller caller;
    caller.authority.daemon_no_tools = opt.no_tools;
    caller.authority.now_unix        = openai_created_unix();
    caller.authority.arrived_local_ipv4 = arrived_on(req);
    media_cli::parse_agent_disable_tools(opt.disable_tools, opt.no_tools,
                                         caller.authority.daemon_disabled_tools, nullptr);
    media_cli::parse_agent_enable_tools(opt.enable_tools, opt.no_tools,
                                        caller.authority.daemon_allowed_tools,
                                        caller.authority.daemon_allowlist_set);

    const auto secrets = request_secrets(req);
    if (!opt.serve_api_key.empty()) {
        for (const auto& secret : secrets) {
            if (lan::constant_time_equal(secret, opt.serve_api_key)) {
                caller.principal = "owner";
                caller.authority.is_owner_loopback = true;
                caller.authority.peer_id = "owner";
                return caller;
            }
        }
    } else if (!lan_hop_present(req) && is_loopback_addr(req.remote_addr)) {
        caller.principal = "owner";
        caller.authority.is_owner_loopback = true;
        caller.authority.peer_id = "owner";
        return caller;
    }

    caller.authority.is_owner_loopback = false;
    if (g_lan) {
        for (const auto& secret : secrets) {
            lan::DeviceAuth dev;
            if (!g_lan->authorize(secret, dev) || dev.id.empty())
                continue;
            caller.principal = "peer:" + dev.id;
            caller.authority.peer_id = dev.id;
            if (auto* node = pm::node::active_node()) {
                if (auto found = node->peers().find(dev.id); found && found->has_value()) {
                    caller.authority.has_peer_policy = true;
                    caller.authority.peer_policy = (*found)->allow_peer;
                }
            }
            if (!dev.has("tools"))
                caller.authority.daemon_no_tools = true;
            return caller;
        }
    }
    caller.authority.daemon_no_tools = true;
    return caller;
}

std::string sse_event(std::string_view event, const nlohmann::json& data)
{
    return std::string("event: ") + std::string(event) + "\ndata: " + data.dump() + "\n\n";
}

struct ResponsesSseWriter {
    httplib::DataSink& sink;
    int                seq = 0;

    bool emit(std::string_view type, nlohmann::json payload)
    {
        payload["type"]            = type;
        payload["sequence_number"] = seq++;
        const std::string wire     = sse_event(type, payload);
        return sink.write(wire.data(), wire.size());
    }
};

struct TextItemStream {
    std::string item_id;
    int         output_index = 0;
    std::string text;
    bool        started = false;

    bool start(ResponsesSseWriter& writer)
    {
        if (started)
            return true;
        started = true;
        if (item_id.empty())
            item_id = next_item_id("msg");
        if (!writer.emit("response.output_item.added",
                         {{"output_index", output_index},
                          {"item",
                           {{"id", item_id},
                            {"type", "message"},
                            {"status", "in_progress"},
                            {"role", "assistant"},
                            {"content", nlohmann::json::array()}}}}))
            return false;
        return writer.emit("response.content_part.added",
                           {{"item_id", item_id},
                            {"output_index", output_index},
                            {"content_index", 0},
                            {"part",
                             {{"type", "output_text"},
                              {"text", ""},
                              {"annotations", nlohmann::json::array()}}}});
    }

    bool delta(ResponsesSseWriter& writer, const std::string& chunk)
    {
        if (chunk.empty())
            return true;
        if (!start(writer))
            return false;
        text += chunk;
        return writer.emit("response.output_text.delta",
                           {{"item_id", item_id},
                            {"output_index", output_index},
                            {"content_index", 0},
                            {"delta", chunk}});
    }

    bool finish(ResponsesSseWriter& writer, const std::string& final_text)
    {
        if (!started) {
            if (!final_text.empty()) {
                if (!delta(writer, final_text))
                    return false;
            } else if (!start(writer)) {
                return false;
            }
        } else if (text.empty() && !final_text.empty()) {
            if (!delta(writer, final_text))
                return false;
        }
        const std::string done_text = text.empty() ? final_text : text;
        if (!writer.emit("response.output_text.done",
                         {{"item_id", item_id},
                          {"output_index", output_index},
                          {"content_index", 0},
                          {"text", done_text}}))
            return false;
        if (!writer.emit("response.content_part.done",
                         {{"item_id", item_id},
                          {"output_index", output_index},
                          {"content_index", 0},
                          {"part",
                           {{"type", "output_text"},
                            {"text", done_text},
                            {"annotations", nlohmann::json::array()}}}}))
            return false;
        return writer.emit("response.output_item.done",
                           {{"output_index", output_index},
                            {"item", make_message_item(done_text, item_id)}});
    }
};

bool emit_function_call_stream(ResponsesSseWriter& writer,
                               polymech::kbot::ToolCall& call,
                               int output_index,
                               nlohmann::json& completed_item)
{
    if (call.id.empty())
        call.id = next_item_id("call");
    if (call.item_id.empty())
        call.item_id = next_item_id("fc");
    completed_item            = make_function_call_item(call);
    nlohmann::json added_item = completed_item;
    added_item["status"]      = "in_progress";
    added_item["arguments"]   = "";
    if (!writer.emit("response.output_item.added",
                     {{"output_index", output_index}, {"item", added_item}}))
        return false;
    const std::string args = completed_item.value("arguments", std::string{});
    if (!args.empty()
        && !writer.emit("response.function_call_arguments.delta",
                        {{"item_id", call.item_id},
                         {"output_index", output_index},
                         {"delta", args}}))
        return false;
    if (!writer.emit("response.function_call_arguments.done",
                     {{"item_id", call.item_id},
                      {"output_index", output_index},
                      {"arguments", args}}))
        return false;
    return writer.emit("response.output_item.done",
                       {{"output_index", output_index}, {"item", completed_item}});
}

void append_round_to_history(std::vector<polymech::kbot::ChatMessage>& messages,
                             const polymech::kbot::LLMResponse& resp)
{
    if (!resp.tool_calls.empty()) {
        nlohmann::json tc_array = nlohmann::json::array();
        for (const auto& tc : resp.tool_calls) {
            tc_array.push_back({
                {"id", tc.id},
                {"type", "function"},
                {"function",
                 {{"name", tc.name},
                  {"arguments", tc.arguments.is_string() ? tc.arguments.get<std::string>()
                                                         : tc.arguments.dump()}}},
            });
        }
        polymech::kbot::ChatMessage asst;
        asst.role       = "assistant";
        asst.content    = resp.text;
        asst.tool_calls = std::move(tc_array);
        messages.push_back(std::move(asst));
        return;
    }
    messages.push_back(polymech::kbot::ChatMessage{"assistant", resp.text});
}

} // namespace

void register_responses_routes(httplib::Server& svr, const AgentServerOptions& opt, InflightGate& gate,
                               const AuthFn& require_v1_auth)
{
    svr.Post("/v1/responses",
             [&opt, &gate, require_v1_auth](const httplib::Request& req, httplib::Response& res) {
                 if (!require_v1_auth(req, res))
                     return;

                 nlohmann::json body;
                 try {
                     body = nlohmann::json::parse(req.body.empty() ? "{}" : req.body);
                 } catch (const std::exception& e) {
                     respond_error(res, 400, std::string("invalid JSON: ") + e.what(),
                                   "invalid_request_error", "invalid_json");
                     return;
                 }
                 if (!body.is_object()) {
                     respond_error(res, 400, "body must be a JSON object", "invalid_request_error",
                                   "invalid_json");
                     return;
                 }

                 const std::string request_id = next_response_id();

               try {
                 nlohmann::json tools;
                 nlohmann::json chat_tools;
                 std::vector<pm::node::chat::RequestedResponseTool> requested;
                 std::string    tools_err;
                 std::string    tools_code;
                 if (!parse_tools(body, tools, chat_tools, requested, tools_err, tools_code)) {
                     respond_error(res, 400, tools_err, "invalid_request_error", tools_code);
                     return;
                 }

                 const auto caller = caller_for_request(req, opt);
                 if (body.contains("previous_response_id") && !body["previous_response_id"].is_string()
                     && !body["previous_response_id"].is_null()) {
                     respond_error(res, 400, "previous_response_id must be a string",
                                   "invalid_request_error", "invalid_previous_response_id");
                     return;
                 }
                 const std::string previous_response_id = json_string_field(body, "previous_response_id");
                 std::vector<polymech::kbot::ChatMessage> messages;
                 if (!previous_response_id.empty()) {
                     auto stored = load_response(previous_response_id, caller.principal);
                     if (!stored) {
                         logger::warn("llm-server responses phase=previous_missing id=" + request_id
                                      + " previous=" + previous_response_id);
                         respond_error(res, 404, "previous_response_id not found",
                                       "invalid_request_error", "previous_response_not_found");
                         return;
                     }
                     messages = stored->messages;
                     drop_leading_system(messages);
                     if (!body.contains("tools") && tools.empty()) {
                         nlohmann::json stored_body{{"tools", stored->tools}};
                         if (!parse_tools(stored_body, tools, chat_tools, requested, tools_err,
                                          tools_code)) {
                             respond_error(res, 400, tools_err, "invalid_request_error", tools_code);
                             return;
                         }
                     }
                 }

                 auto authority = caller.authority;
                 for (const auto& tool : requested) {
                     if (tool.kind != pm::node::chat::ResponsesToolKind::TanitBuiltin)
                         continue;
                     for (const auto& name : expand_tanit_pack(tool.tanit_pack))
                         authority.expanded_tanit_candidates.push_back(name);
                 }
                 const auto plan = pm::node::chat::plan_responses_tools(requested, authority);
                 for (const auto& denied : plan.denied) {
                     logger::info("llm-server responses phase=tool_denied id=" + request_id
                                  + " name=" + denied.name + " reason=" + denied.reason);
                     if (denied.reason == "remote_mcp_url_forbidden") {
                         respond_error(res, 400,
                                       "MCP server_url is not allowed for this caller; use a preset server_label",
                                       "invalid_request_error", "remote_mcp_url_forbidden");
                         return;
                     }
                     if (denied.reason == "tool_not_in_pack") {
                         respond_error(res, 400, "allowed_tools contains a name outside the requested pack",
                                       "invalid_request_error", "tool_not_in_pack");
                         return;
                     }
                 }
                 if (const auto registry = pm::node::chat::build_tool_registry(plan); !registry.ok) {
                     respond_error(res, 400, registry.error, "invalid_request_error",
                                   "tool_name_collision");
                     return;
                 }
                 const std::vector<std::string> tanit_allowed = plan.tanit_allowed;
                 const std::vector<std::string> tanit_ask     = plan.tanit_ask;
                 const bool hosted = !tanit_allowed.empty() || !tanit_ask.empty()
                                     || (!opt.no_mcp && !plan.mcp_servers.empty());
                 std::vector<std::string> mcp_labels;
                 std::vector<std::string> mcp_tools;
                 bool mcp_tools_set = false;
                 if (!opt.no_mcp) {
                     for (const auto& mcp : plan.mcp_servers) {
                         if (!mcp.server_label.empty())
                             mcp_labels.push_back(mcp.server_label);
                         if (mcp.allowed_tools_set) {
                             mcp_tools_set = true;
                             mcp_tools.insert(mcp_tools.end(), mcp.allowed_tools.begin(),
                                              mcp.allowed_tools.end());
                         }
                     }
                 }
                 std::string req_cwd = opt.cwd;
                 bool req_fs_jail    = opt.fs_jail || !caller.authority.is_owner_loopback;
                 if (caller.authority.is_owner_loopback && req.has_header("X-Tanit-Cwd")) {
                     const std::string header = req.get_header_value("X-Tanit-Cwd");
                     if (!header.empty())
                         req_cwd = header;
                 }
                 const bool consent_auto_allow = opt.consent_ui == "auto-allow";
                 const bool persist_response =
                     !(body.contains("store") && body["store"].is_boolean() && !body["store"].get<bool>());

                 std::string input_err;
                 if (!append_input_items(body.contains("input") ? body["input"] : nlohmann::json(),
                                         messages, input_err)) {
                     respond_error(res, 400, input_err, "invalid_request_error", "invalid_input");
                     return;
                 }
                 apply_instructions(body, messages);

                 nlohmann::json tool_choice = nullptr;
                 if (body.contains("tool_choice"))
                     tool_choice = body["tool_choice"];
                 const nlohmann::json chat_choice = to_chat_tool_choice(tool_choice);
                 nlohmann::json       call_tools  = chat_tools;
                 if (chat_choice.is_string() && chat_choice.get<std::string>() == "none")
                     call_tools = nlohmann::json::array();

                 std::string req_provider_key;
                 std::string req_provider_base;
                 apply_request_provider_overrides(req, body, req_provider_key, req_provider_base);
                 ResolvedLaunch launch =
                     resolve_launch(opt, body, req_provider_key, req_provider_base, hosted);
                 if (!launch.error.empty()) {
                     logger::warn("llm-server responses phase=launch_error id=" + request_id
                                  + " error=" + launch.error);
                     respond_error(res, 400, launch.error, "invalid_request_error", "launch_error");
                     return;
                 }
                 if (body.contains("temperature") && !body["temperature"].is_null()) {
                     if (!body["temperature"].is_number()) {
                         respond_error(res, 400, "temperature must be a number",
                                       "invalid_request_error", "invalid_temperature");
                         return;
                     }
                     launch.resolved.provider.temperature = body["temperature"].get<float>();
                 }
                 if (body.contains("max_output_tokens") && !body["max_output_tokens"].is_null()) {
                     if (!body["max_output_tokens"].is_number_integer()
                         || body["max_output_tokens"].get<int>() <= 0) {
                         respond_error(res, 400, "max_output_tokens must be a positive integer",
                                       "invalid_request_error", "invalid_max_output_tokens");
                         return;
                     }
                     launch.resolved.provider.max_output_tokens = body["max_output_tokens"].get<int>();
                 }

                 if (body.contains("stream") && !body["stream"].is_boolean() && !body["stream"].is_null()) {
                     respond_error(res, 400, "stream must be a boolean", "invalid_request_error",
                                   "invalid_stream");
                     return;
                 }
                 const bool stream = body.contains("stream") && body["stream"].is_boolean()
                                         ? body["stream"].get<bool>()
                                         : false;
                 logger::info("llm-server responses phase=received id=" + request_id
                              + " stream=" + (stream ? "1" : "0")
                              + " tools=" + std::to_string(chat_tools.size())
                              + " hosted=" + (hosted ? "1" : "0"));

                 auto persist_history = [&](std::vector<polymech::kbot::ChatMessage>& hist,
                                            const polymech::kbot::LLMResponse& resp,
                                            std::vector<polymech::kbot::ChatMessage> continuation) {
                     if (!continuation.empty()) {
                         hist = std::move(continuation);
                         return;
                     }
                     append_round_to_history(hist, resp);
                 };

                 auto run_round = [&](std::vector<polymech::kbot::ChatMessage>& hist,
                                      const std::function<bool(const std::string&)>& on_delta,
                                      const std::function<bool()>& cancel_check)
                     -> HostedTurnResult {
                     HostedTurnResult out;
                     if (hosted) {
                         out = run_hosted_turn(opt, launch.resolved, hist, call_tools, chat_choice,
                                               tanit_allowed, tanit_ask, !plan.mcp_servers.empty(),
                                               mcp_labels, mcp_tools, mcp_tools_set, req_cwd,
                                               req_fs_jail, consent_auto_allow, on_delta, cancel_check);
                     } else {
                         out.resp = execute_one_round(launch.resolved.provider, hist, call_tools,
                                                      chat_choice, on_delta, cancel_check);
                     }
                     filter_tool_calls(out.resp, tool_choice.is_null() ? chat_choice : tool_choice);
                     return out;
                 };

                 auto finish_ok = [&](std::vector<polymech::kbot::ChatMessage>& hist,
                                      HostedTurnResult turn) -> nlohmann::json {
                     auto& resp = turn.resp;
                     nlohmann::json output = nlohmann::json::array();
                     if (!resp.tool_calls.empty()) {
                         if (!resp.text.empty())
                             output.push_back(make_message_item(resp.text));
                         for (auto& call : resp.tool_calls) {
                             if (call.id.empty())
                                 call.id = next_item_id("call");
                             output.push_back(make_function_call_item(call));
                         }
                     } else {
                         output.push_back(make_message_item(resp.text));
                     }
                     auto encoded = encode_response(request_id, launch.model, "completed", output, tools,
                                                    tool_choice, usage_from_meta(resp.provider_meta_json),
                                                    body, previous_response_id);
                     persist_history(hist, resp, std::move(turn.continuation));
                     StoredResponse stored;
                     stored.principal     = caller.principal;
                     stored.messages      = hist;
                     stored.tools         = tools;
                     stored.chat_tools    = chat_tools;
                     stored.response_json = encoded;
                     stored.model         = launch.model;
                     if (persist_response)
                         store_response(request_id, std::move(stored));
                     return encoded;
                 };

                 if (stream) {
                     {
                         const auto gs = gate.stats();
                         logger::info("llm-server responses phase=gate_wait id=" + request_id
                                      + " inflight=" + std::to_string(gs.inflight)
                                      + " waiting=" + std::to_string(gs.waiting));
                     }
                     auto slot = std::make_shared<InflightGate::Slot>(gate, serve_budget_ms(opt));
                     if (!*slot) {
                         logger::warn("llm-server responses phase=gate_rejected id=" + request_id
                                      + (slot->expired() ? " reason=timeout" : " reason=full"));
                         respond_queue_full(res, slot->expired());
                         return;
                     }
                     logger::info("llm-server responses phase=gate_acquired id=" + request_id
                                  + " wait_ms=" + std::to_string(slot->queue_wait_ms()));
                     res.status = 200;
                     res.set_header("Cache-Control", "no-cache");
                     res.set_header("Connection", "keep-alive");
                     res.set_chunked_content_provider(
                         "text/event-stream; charset=utf-8",
                         [slot, body, tools, chat_tools, call_tools, tool_choice, chat_choice,
                          previous_response_id, request_id, launch, messages, hosted, tanit_allowed,
                          tanit_ask, mcp_labels, mcp_tools, mcp_tools_set, req_cwd, req_fs_jail,
                          consent_auto_allow, persist_response, principal = caller.principal, opt,
                          plan](
                             size_t, httplib::DataSink& sink) mutable -> bool {
                             (void)slot;
                             const auto t_exec0 = std::chrono::steady_clock::now();
                             bool client_connected = true;
                             bool logged_close     = false;
                             auto note_closed = [&]() {
                                 if (logged_close)
                                     return;
                                 logged_close     = true;
                                 client_connected = false;
                                 logger::warn("llm-server responses phase=client_closed id="
                                              + request_id);
                             };
                             media::cli::ScopedTurnClientProbe client_probe([&]() {
                                 if (!client_connected)
                                     return false;
                                 if (sink.is_writable && !sink.is_writable()) {
                                     note_closed();
                                     return false;
                                 }
                                 return true;
                             });
                             auto cancel_check = [&]() {
                                 if (!client_connected)
                                     return true;
                                 if (sink.is_writable && !sink.is_writable()) {
                                     note_closed();
                                     return true;
                                 }
                                 return false;
                             };
                             ResponsesSseWriter writer{sink};
                             nlohmann::json created = encode_response(
                                 request_id, launch.model, "in_progress", nlohmann::json::array(),
                                 tools, tool_choice, nlohmann::json(nullptr), body,
                                 previous_response_id);
                             if (!writer.emit("response.created", {{"response", created}})
                                 || !writer.emit("response.in_progress", {{"response", created}})) {
                                 note_closed();
                                 sink.done();
                                 return false;
                             }
                             TextItemStream text_stream;
                             auto on_delta = [&](const std::string& delta) -> bool {
                                 if (!text_stream.delta(writer, delta)) {
                                     note_closed();
                                     return false;
                                 }
                                 return true;
                             };
                             HostedTurnResult turn;
                             if (hosted) {
                                 turn = run_hosted_turn(opt, launch.resolved, messages, call_tools,
                                                        chat_choice, tanit_allowed, tanit_ask,
                                                        !plan.mcp_servers.empty(), mcp_labels,
                                                        mcp_tools, mcp_tools_set, req_cwd,
                                                        req_fs_jail, consent_auto_allow, on_delta,
                                                        cancel_check);
                             } else {
                                 turn.resp = execute_one_round(launch.resolved.provider, messages,
                                                               call_tools, chat_choice, on_delta,
                                                               cancel_check);
                             }
                             filter_tool_calls(turn.resp, tool_choice.is_null() ? chat_choice : tool_choice);
                             auto& resp = turn.resp;
                             if (!resp.success) {
                                 const auto exec_ms =
                                     std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - t_exec0)
                                         .count();
                                 logger::warn("llm-server responses phase=finished id=" + request_id
                                              + " ok=0 exec_ms=" + std::to_string(exec_ms));
                                 nlohmann::json failed = created;
                                 failed["status"]      = "failed";
                                 failed["error"]       = {{"code", "server_error"},
                                                          {"message", resp.error.empty()
                                                                          ? "response failed"
                                                                          : resp.error}};
                                 (void)writer.emit("response.failed", {{"response", failed}});
                                 static const char done[] = "data: [DONE]\n\n";
                                 (void)sink.write(done, sizeof(done) - 1u);
                                 sink.done();
                                 return false;
                             }
                             nlohmann::json output = nlohmann::json::array();
                             int output_index      = 0;
                             if (!resp.tool_calls.empty() && (text_stream.started || !resp.text.empty())) {
                                 if (!text_stream.finish(writer, resp.text)) {
                                     sink.done();
                                     return false;
                                 }
                                 output.push_back(make_message_item(
                                     text_stream.text.empty() ? resp.text : text_stream.text,
                                     text_stream.item_id));
                                 ++output_index;
                             }
                             if (!resp.tool_calls.empty()) {
                                 for (auto& call : resp.tool_calls) {
                                     nlohmann::json item;
                                     if (!emit_function_call_stream(writer, call, output_index, item)) {
                                         sink.done();
                                         return false;
                                     }
                                     output.push_back(std::move(item));
                                     ++output_index;
                                 }
                             } else {
                                 if (!text_stream.finish(writer, resp.text)) {
                                     sink.done();
                                     return false;
                                 }
                                 output.push_back(make_message_item(
                                     text_stream.text.empty() ? resp.text : text_stream.text,
                                     text_stream.item_id));
                             }
                             auto encoded = encode_response(
                                 request_id, launch.model, "completed", output, tools, tool_choice,
                                 usage_from_meta(resp.provider_meta_json), body, previous_response_id);
                             if (!turn.continuation.empty())
                                 messages = std::move(turn.continuation);
                             else
                                 append_round_to_history(messages, resp);
                             StoredResponse stored;
                             stored.principal     = principal;
                             stored.messages      = messages;
                             stored.tools         = tools;
                             stored.chat_tools    = chat_tools;
                             stored.response_json = encoded;
                             stored.model         = launch.model;
                             if (persist_response)
                                 store_response(request_id, std::move(stored));
                             (void)writer.emit("response.completed", {{"response", encoded}});
                             static const char done[] = "data: [DONE]\n\n";
                             (void)sink.write(done, sizeof(done) - 1u);
                             sink.done();
                             const auto exec_ms =
                                 std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t_exec0)
                                     .count();
                             logger::info("llm-server responses phase=finished id=" + request_id
                                          + " ok=1 exec_ms=" + std::to_string(exec_ms));
                             return false;
                         });
                     return;
                 }

                 {
                     const auto gs = gate.stats();
                     logger::info("llm-server responses phase=gate_wait id=" + request_id
                                  + " inflight=" + std::to_string(gs.inflight)
                                  + " waiting=" + std::to_string(gs.waiting));
                 }
                 InflightGate::Slot slot(gate, serve_budget_ms(opt));
                 if (!slot) {
                     logger::warn("llm-server responses phase=gate_rejected id=" + request_id
                                  + (slot.expired() ? " reason=timeout" : " reason=full"));
                     respond_queue_full(res, slot.expired());
                     return;
                 }
                 logger::info("llm-server responses phase=gate_acquired id=" + request_id
                              + " wait_ms=" + std::to_string(slot.queue_wait_ms()));
                 const auto t_exec0 = std::chrono::steady_clock::now();
                 auto turn = run_round(messages, {}, {});
                 const auto exec_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::steady_clock::now() - t_exec0)
                                          .count();
                 if (!turn.resp.success) {
                     logger::warn("llm-server responses phase=finished id=" + request_id
                                  + " ok=0 exec_ms=" + std::to_string(exec_ms));
                     respond_error(res, 500, turn.resp.error.empty() ? "response failed" : turn.resp.error,
                                   "server_error", "response_error");
                     return;
                 }
                 logger::info("llm-server responses phase=finished id=" + request_id
                              + " ok=1 exec_ms=" + std::to_string(exec_ms));
                 res.status = 200;
                 res.set_content(finish_ok(messages, std::move(turn)).dump(), "application/json");
               } catch (const nlohmann::json::exception& e) {
                   respond_error(res, 400, std::string("invalid request: ") + e.what(),
                                 "invalid_request_error", "invalid_json");
               }
             });
}

} // namespace node_detail
} // namespace media_cli
