#pragma once

// The capture host behind /v1/audio/stream. The audio CLI feeds it.
// A group room would be another caller of the same routes, not a second host.

#include "pm/audio/source_host.hpp"

#include <memory>

namespace media_cli {
namespace node_detail {

std::shared_ptr<pm::audio::SourceHost> audio_source_host();

} // namespace node_detail
} // namespace media_cli
