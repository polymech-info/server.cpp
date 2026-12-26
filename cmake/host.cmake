# Host translation units. They include the desktop CLI, the agent, and Win32.
# The library does not compile them. A host calls these after it exists.
# Source lists live in sources.cmake.

if(COMMAND pm_server_add_lan)
  return()
endif()
if(NOT PM_SERVER_ROOT)
  get_filename_component(PM_SERVER_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
endif()
include("${PM_SERVER_ROOT}/cmake/sources.cmake")

function(pm_server_add_lan target)
  if(NOT TARGET ${target})
    return()
  endif()
  pm_server_lan_sources(_sources)
  target_sources(${target} PRIVATE ${_sources})
  get_filename_component(_repo "${PM_SERVER_ROOT}/../.." ABSOLUTE)
  target_sources(${target} PRIVATE "${_repo}/src/node/settings_folder_repository.cpp")
endfunction()

function(pm_server_add_desktop_core target)
  if(NOT TARGET ${target})
    return()
  endif()
  get_target_property(_srcs ${target} SOURCES)
  if(_srcs MATCHES "lifecycle/desktop\\.cpp")
    return()
  endif()
  pm_server_desktop_core_sources(_core)
  target_sources(${target} PRIVATE ${_core})
  get_filename_component(_repo "${PM_SERVER_ROOT}/../.." ABSOLUTE)
  get_target_property(_srcs ${target} SOURCES)
  if(NOT _srcs MATCHES "settings_folder_repository\\.cpp")
    target_sources(${target} PRIVATE "${_repo}/src/node/settings_folder_repository.cpp")
  endif()
endfunction()

function(pm_server_add_desktop_node target)
  if(NOT TARGET ${target})
    return()
  endif()
  pm_server_add_desktop_core(${target})
  get_target_property(_srcs ${target} SOURCES)
  if(_srcs MATCHES "routes/node_serve\\.cpp")
    return()
  endif()
  _pm_server_root(_root)
  target_sources(${target} PRIVATE "${_root}/src/node-core/routes/node_serve.cpp")
  target_include_directories(${target} PRIVATE "${_root}/src/node-features/wake")
  # Audio and video routes live next to the agent sources. A viewer has the
  # node and not the agent, so those two units have to be compiled here or
  # node serve cannot link.
  if(NOT FEATURE_COMMAND_LLM)
    get_target_property(_srcs ${target} SOURCES)
    if(NOT _srcs MATCHES "node_audio\\.cpp")
      target_sources(${target} PRIVATE
        "${_root}/src/node-features/audio/node_audio.cpp"
        "${_root}/src/node-features/video/node_video.cpp"
        "${_root}/src/node-features/wake/wake_lan.cpp"
        "${_root}/src/node-features/wake/wake_start.cpp"
        "${_root}/src/node-features/wake/node_wake.cpp"
        "${_root}/src/node-features/commands/node_commands.cpp")
    endif()
  endif()
endfunction()

function(pm_server_add_mdns target)
  if(NOT TARGET ${target})
    return()
  endif()
  get_target_property(_srcs ${target} SOURCES)
  if(_srcs MATCHES "mdns_win\\.cpp|mdns_stub\\.cpp")
    return()
  endif()
  pm_server_mdns_sources(_sources)
  target_sources(${target} PRIVATE ${_sources})
endfunction()
