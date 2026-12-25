#pragma once

#include "pm/node/pairing.hpp"

#include <filesystem>

namespace pm::node {

[[nodiscard]] PairingCrypto host_pairing_crypto();

[[nodiscard]] Result<PairConfirm> confirm_pairing_at(const std::filesystem::path& devices_file,
                                                     PairingWindow& window,
                                                     const PairOffer& offer);

} // namespace pm::node
