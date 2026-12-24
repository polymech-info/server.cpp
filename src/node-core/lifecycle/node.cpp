// Feature set for the phone listener. vfs_listener.cpp mounts health and vfs
// only when this says vfs is on. Chat share fills llm and tools from the live
// grant. It does not link the desktop node.

#include "pm/node/node.hpp"
#include "pm/node/phone_agent.hpp"

namespace pm::node {

pm::server::ServerFeatures android_listener_features()
{
    auto features = phone_features();
    features.llm = phone_agent_llm_on();
    features.tools = phone_agent_tools_on();
    return features;
}

} // namespace pm::node
