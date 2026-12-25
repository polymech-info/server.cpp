#include "pm/node/pairing_host.hpp"

#include "pm/node/json_file_storage.hpp"
#include "pm/node/profile_paths.hpp"

#include <picosha2.h>

#include <ctime>
#include <filesystem>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#else
#include <fstream>
#endif

namespace pm::node {
namespace {

bool host_random(std::uint8_t* out, std::size_t n)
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

} // namespace

PairingCrypto host_pairing_crypto()
{
    PairingCrypto crypto;
    crypto.random_bytes = host_random;
    crypto.sha256_hex = [](std::string_view text) {
        return picosha2::hash256_hex_string(std::string(text));
    };
    return crypto;
}

Result<PairConfirm> confirm_pairing_at(const std::filesystem::path& devices_file,
                                       PairingWindow& window,
                                       const PairOffer& offer)
{
    const auto lan = devices_file.parent_path();
    const auto profile = lan.parent_path();
    JsonFilePeerRepository store(ProfilePaths::for_profile(profile));
    return confirm_pairing(window, offer, store, host_pairing_crypto(),
                           static_cast<std::int64_t>(std::time(nullptr)));
}

} // namespace pm::node
