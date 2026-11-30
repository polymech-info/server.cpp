// Standalone check that the portable node library links.
// The desktop serve process and the phone glue stay on the host.

#include "pm/server/vfs.hpp"

#include <CLI/CLI.hpp>

#include <iostream>

int pm_server_audio_selftest();

int main(int argc, char** argv)
{
    CLI::App app{"pm-server"};
    app.require_subcommand(0, 1);
    auto* version = app.add_subcommand("version", "Print the library role");
    auto* audio = app.add_subcommand("audio", "One LAN audio stream and one speaker");
    audio->require_subcommand(1);
    auto* selftest = audio->add_subcommand("selftest", "Tone through the stream and play routes");
    CLI11_PARSE(app, argc, argv);
    if (selftest->parsed())
        return pm_server_audio_selftest();
    if (version->parsed() || argc < 2) {
        std::cout << "{\"ok\":true,\"role\":\"server\"}\n";
        return 0;
    }
    std::cerr << "{\"ok\":false,\"error\":\"unknown command\"}\n";
    return 2;
}
