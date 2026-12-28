# Canonical source ownership. Public headers stay under src/base/include
# and src/tanit-node/include. Callers consume groups instead of spelling paths.

function(_pm_server_root out_var)
  get_filename_component(_root "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." ABSOLUTE)
  set(${out_var} "${_root}" PARENT_SCOPE)
endfunction()

# Pure domain core: values, planners, admission, leases, and repository interfaces.
# Zero JSON, HTTP, filesystem, shared_mutex, VFS, or platform headers. Compiles with -fno-exceptions -fno-rtti.
function(pm_node_core_sources out_var)
  _pm_server_root(_root)
  set(${out_var}
    "${_root}/src/grants/capability_registry.cpp"
    "${_root}/src/grants/evaluate_grant.cpp"
    "${_root}/src/grants/plan_grant_edit.cpp"
    "${_root}/src/grants/peer_consent.cpp"
    "${_root}/src/chat/sharing/guest_policy.cpp"
    "${_root}/src/chat/responses_policy.cpp"
    "${_root}/src/chat/tool_registry.cpp"
    "${_root}/src/admission/admit.cpp"
    "${_root}/src/leases/leases.cpp"
    "${_root}/src/pairing/pairing.cpp"
    "${_root}/src/folders/plan_folders.cpp"
    "${_root}/src/runtime/runtime_node.cpp"
    "${_root}/src/methods/methods.cpp"
    "${_root}/src/node-features/commands/command_catalog.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_portable_sources out_var)
  _pm_server_root(_root)
  set(${out_var}
    "${_root}/src/storage/memory_storage.cpp"
    "${_root}/src/storage/json_file_storage.cpp"
    "${_root}/src/methods/owner_methods.cpp"
    "${_root}/src/peers/pair_file_lock.cpp"
    "${_root}/src/peers/peer_codec_v4.cpp"
    "${_root}/src/peers/save_peer_access.cpp"
    "${_root}/src/chat/sharing/preset_store.cpp"
    "${_root}/src/chat/sharing/change_preset.cpp"
    "${_root}/src/identity/identity_store.cpp"
    "${_root}/src/runtime/profile_paths.cpp"
    "${_root}/src/node-client/peer_book.cpp"
    "${_root}/src/node-features/vfs/vfs.cpp"
    "${_root}/src/node-core/lifecycle/listener.cpp"
    "${_root}/src/node-core/lifecycle/listener_tls.cpp"
    "${_root}/src/node-core/lifecycle/sessions.cpp"
    "${_root}/src/node-core/pair/pair_store.cpp"
    "${_root}/src/node-core/pair/pair_grant.cpp"
    "${_root}/src/node-core/pair/pair_store_edits.cpp"
    "${_root}/src/node-core/pair/mesh_consent.cpp"
    "${_root}/src/node-core/pair/pairing_host.cpp"
    "${_root}/src/node-features/search/node_search.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_desktop_transport_sources out_var)
  _pm_server_root(_root)
  if(WIN32)
    set(_platform
      "${_root}/src/node-transports/desktop/lan_win.cpp"
      "${_root}/src/node-transports/desktop/mdns_win.cpp")
  else()
    set(_platform
      "${_root}/src/node-transports/desktop/lan_stub.cpp"
      "${_root}/src/node-transports/desktop/mdns_stub.cpp")
  endif()
  set(${out_var}
    ${_platform}
    "${_root}/src/node-transports/desktop/lan_qr.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_lan_sources out_var)
  _pm_server_root(_root)
  if(WIN32)
    set(_platform "${_root}/src/node-transports/desktop/lan_win.cpp")
  else()
    set(_platform "${_root}/src/node-transports/desktop/lan_stub.cpp")
  endif()
  set(${out_var}
    ${_platform}
    "${_root}/src/node-transports/desktop/lan_qr.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_mdns_sources out_var)
  _pm_server_root(_root)
  if(WIN32)
    set(_platform "${_root}/src/node-transports/desktop/mdns_win.cpp")
  else()
    set(_platform "${_root}/src/node-transports/desktop/mdns_stub.cpp")
  endif()
  set(${out_var} ${_platform} PARENT_SCOPE)
endfunction()

function(pm_server_agent_sources out_var)
  _pm_server_root(_root)
  set(_agent "${_root}/src/node-features/agent")
  set(${out_var}
    "${_agent}/node.cpp"
    "${_agent}/node_llm.cpp"
    "${_agent}/node_responses.cpp"
    "${_agent}/node_chat.cpp"
    "${_agent}/node_realtime.cpp"
    "${_agent}/node_live.cpp"
    "${_root}/src/node-features/audio/node_audio.cpp"
    "${_root}/src/node-features/video/node_video.cpp"
    "${_root}/src/node-features/wake/wake_lan.cpp"
    "${_root}/src/node-features/wake/wake_start.cpp"
    "${_root}/src/node-features/wake/node_wake.cpp"
    "${_root}/src/node-features/commands/node_commands.cpp"
    "${_agent}/node_host.cpp"
    "${_agent}/node_logs.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_desktop_core_sources out_var)
  _pm_server_root(_root)
  set(${out_var}
    "${_root}/src/node-core/auth/lan_gate.cpp"
    "${_root}/src/node-core/auth/desktop_gate.cpp"
    "${_root}/src/node-core/lifecycle/desktop.cpp"
    "${_root}/src/node-features/agent/node_lan.cpp"
    "${_root}/src/node-features/agent/node_agent_forward.cpp"
    "${_root}/src/node-features/agent/phone_guest.cpp"
    "${_root}/src/node-features/agent/phone_share_presets.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_add_stream_proxy target)
  if(NOT TARGET ${target})
    return()
  endif()
  get_target_property(_srcs ${target} SOURCES)
  if(_srcs MATCHES "stream_proxy\\.cpp")
    return()
  endif()
  _pm_server_root(_root)
  target_sources(${target} PRIVATE "${_root}/src/node-features/vfs/stream_proxy.cpp")
endfunction()

function(pm_server_phone_agent_sources out_var)
  _pm_server_root(_root)
  set(${out_var}
    "${_root}/src/node-features/agent/phone_agent.cpp"
    "${_root}/src/node-features/agent/phone_guest.cpp"
    "${_root}/src/node-features/agent/phone_share_presets.cpp"
    PARENT_SCOPE)
endfunction()

function(pm_server_phone_sources out_var)
  pm_node_core_sources(_core)
  pm_server_portable_sources(_portable)
  pm_server_phone_agent_sources(_agent)
  _pm_server_root(_root)
  set(${out_var}
    ${_core}
    ${_portable}
    ${_agent}
    "${_root}/src/node-core/lifecycle/node.cpp"
    "${_root}/src/node-transports/phone/vfs_listener.cpp"
    "${_root}/src/node-transports/phone/phone_profile.cpp"
    "${_root}/src/node-transports/phone/phone_identity.cpp"
    "${_root}/src/node-transports/phone/phone_folders.cpp"
    "${_root}/src/node-transports/phone/phone_peers.cpp"
    "${_root}/src/node-transports/phone/phone_dial.cpp"
    "${_root}/src/node-transports/phone/phone_chat_host.cpp"
    "${_root}/src/node-transports/desktop/lan_qr.cpp"
    PARENT_SCOPE)
endfunction()
