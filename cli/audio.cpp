// One local stream and one play route. A group room is a later caller.

#include "pm/node/media_routes.hpp"
#include "node-features/audio/audio_host.hpp"

#include "pm/audio/opus_stream.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

double rms(const std::vector<std::int16_t>& pcm)
{
    if (pcm.empty())
        return 0;
    double acc = 0;
    for (std::int16_t s : pcm)
        acc += static_cast<double>(s) * static_cast<double>(s);
    return std::sqrt(acc / static_cast<double>(pcm.size()));
}

std::vector<std::int16_t> tone(int rate, int channels, int frames)
{
    std::vector<std::int16_t> pcm(static_cast<std::size_t>(frames) * static_cast<std::size_t>(channels));
    for (int i = 0; i < frames; ++i) {
        const double t = static_cast<double>(i) / rate;
        const auto left = static_cast<std::int16_t>(std::sin(2 * 3.141592653589793 * 440.0 * t) * 8000);
        for (int c = 0; c < channels; ++c)
            pcm[static_cast<std::size_t>(i * channels + c)] = left;
    }
    return pcm;
}

bool fail(const std::string& name, const std::string& detail)
{
    std::cout << "{\"ok\":false,\"check\":\"" << name << "\",\"detail\":\"" << detail << "\"}\n";
    return false;
}

} // namespace

int pm_server_audio_selftest()
{
    using media_cli::node_detail::audio_source_host;
    using media_cli::node_detail::register_audio_routes;

    httplib::Server svr;
    register_audio_routes(svr, [](const httplib::Request&, httplib::Response&) { return true; });
    const int port = svr.bind_to_any_port("127.0.0.1");
    if (port <= 0)
        return fail("bind", "port") ? 1 : 1;
    std::thread serve([&] { svr.listen_after_bind(); });

    auto host = audio_source_host();
    const auto opened = host ? host->open_feed(48000) : pm::audio::SourceReply{500, {}};
    if (!host || opened.status != 200) {
        svr.stop();
        serve.join();
        return fail("feed", "open") ? 1 : 1;
    }

    std::atomic<bool> run{true};
    const auto block = tone(48000, 2, 960);
    std::thread feeder([&] {
        while (run.load()) {
            host->feed(block.data(), 960);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });

    auto stop = [&] {
        run.store(false);
        if (feeder.joinable())
            feeder.join();
        host->stop();
        svr.stop();
        if (serve.joinable())
            serve.join();
    };

    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(2, 0);
    cli.set_read_timeout(2, 0);

    std::string codec;
    std::vector<std::uint8_t> opus_bytes;
    pm::audio::opus_stream::PacketReader live;
    int opus_packets = 0;
    bool opus_fault = false;
    // Stopping the chunked body makes httplib return a null Result. The packets count.
    const auto opus = cli.Get(
        "/v1/audio/stream?codec=opus",
        [&](const httplib::Response& res) {
            codec = res.get_header_value("X-Audio-Codec");
            return res.status == 200;
        },
        [&](const char* data, std::size_t n) {
            opus_bytes.insert(opus_bytes.end(), reinterpret_cast<const std::uint8_t*>(data),
                              reinterpret_cast<const std::uint8_t*>(data) + n);
            live.write(reinterpret_cast<const std::uint8_t*>(data), n);
            for (;;) {
                const auto next = live.next();
                if (next.fault) {
                    opus_fault = true;
                    return false;
                }
                if (!next.ready)
                    break;
                ++opus_packets;
            }
            return opus_packets < 2;
        });
    if (codec != "opus" || opus_packets < 2 || opus_fault) {
        stop();
        std::string detail = codec.empty() ? "no codec header" : codec;
        detail += " packets=" + std::to_string(opus_packets);
        detail += " bytes=" + std::to_string(opus_bytes.size());
        if (opus_fault)
            detail += " fault";
        if (!opus)
            detail += " err=" + httplib::to_string(opus.error());
        return fail("opus stream", detail) ? 1 : 1;
    }

    pm::audio::opus_stream::Decoder dec;
    if (!dec.open(48000, 2)) {
        stop();
        return fail("decoder", "open") ? 1 : 1;
    }
    pm::audio::opus_stream::PacketReader reader;
    reader.write(opus_bytes.data(), opus_bytes.size());
    std::vector<std::int16_t> heard;
    for (;;) {
        const auto next = reader.next();
        if (!next.ready)
            break;
        const auto frame = dec.decode(next.packet.data(), next.packet.size());
        if (frame.empty()) {
            stop();
            return fail("opus frame", "decode") ? 1 : 1;
        }
        if (!heard.empty())
            heard.insert(heard.end(), frame.begin(), frame.end());
        else
            heard = frame;
    }
    if (rms(heard) < 1000) {
        stop();
        return fail("opus level", std::to_string(rms(heard))) ? 1 : 1;
    }

    std::vector<std::int16_t> pcm;
    std::string pcm_codec;
    const auto raw = cli.Get(
        "/v1/audio/stream",
        [&](const httplib::Response& res) {
            pcm_codec = res.get_header_value("X-Audio-Codec");
            return res.status == 200 && res.get_header_value("Content-Type").find("octet-stream") != std::string::npos;
        },
        [&](const char* data, std::size_t n) {
            const auto* s = reinterpret_cast<const std::int16_t*>(data);
            pcm.insert(pcm.end(), s, s + n / sizeof(std::int16_t));
            return pcm.size() < 960 * 2;
        });
    if (pcm_codec != "pcm" || pcm.size() < 960 * 2 || rms(pcm) < 1000) {
        stop();
        std::string detail = pcm_codec.empty() ? "no codec header" : pcm_codec;
        detail += " samples=" + std::to_string(pcm.size());
        detail += " rms=" + std::to_string(static_cast<int>(rms(pcm)));
        if (!raw)
            detail += " err=" + httplib::to_string(raw.error());
        return fail("pcm stream", detail) ? 1 : 1;
    }

    const auto bad = cli.Get("/v1/audio/stream?codec=nope");
    if (!bad || bad->status != 400) {
        stop();
        return fail("codec", bad ? std::to_string(bad->status) : "no response") ? 1 : 1;
    }

    pm::audio::opus_stream::Encoder enc;
    if (!enc.open(48000, 2)) {
        stop();
        return fail("encoder", "open") ? 1 : 1;
    }
    const auto packet = enc.encode(block.data(), block.size());
    std::vector<std::uint8_t> body;
    pm::audio::opus_stream::append_packet(body, packet.data(), packet.size());
    httplib::Headers headers = {{"X-Audio-Sample-Rate", "48000"}, {"X-Audio-Channels", "2"}};
    const auto played = cli.Post("/v1/audio/play", headers, reinterpret_cast<const char*>(body.data()), body.size(),
                                 "audio/opus");
    if (!played || played->status != 409) {
        stop();
        return fail("play opus", played ? std::to_string(played->status) : "no response") ? 1 : 1;
    }
    const auto short_play = cli.Post("/v1/audio/play", headers, "\0\0", 2, "audio/opus");
    if (!short_play || short_play->status != 400) {
        stop();
        return fail("play short", short_play ? std::to_string(short_play->status) : "no response") ? 1 : 1;
    }

    stop();
    std::cout << "{\"ok\":true,\"role\":\"audio\",\"checks\":5}\n";
    return 0;
}
