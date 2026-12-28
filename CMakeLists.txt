cmake_minimum_required(VERSION 3.20)

# Tanit node. The portable library is the vfs routes and the paired-peer
# listener. Desktop route bodies, mDNS, and the LAN proxy stay in this tree
# and are compiled by the host (cmake/host.cmake). Android compiles
# tanit-node/android itself. encryption.cpp is a later sibling and is not
# linked here.

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(pm-server
    VERSION 0.1.0
    DESCRIPTION "Tanit node: vfs routes and the paired-peer listener"
    LANGUAGES CXX)
endif()

set(PM_SERVER_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/sources.cmake")

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  include(FetchContent)
  get_filename_component(_pm_repo_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
  set(_pm_deps "${_pm_repo_root}/build/release-debug/_deps")
  foreach(_dep IN ITEMS nlohmann_json cli11 cpp_httplib picosha2)
    string(TOUPPER ${_dep} _key)
    if(EXISTS "${_pm_deps}/${_dep}-src" AND NOT FETCHCONTENT_SOURCE_DIR_${_key})
      set(FETCHCONTENT_SOURCE_DIR_${_key} "${_pm_deps}/${_dep}-src")
    endif()
  endforeach()
  if(NOT TARGET nlohmann_json::nlohmann_json)
    set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(nlohmann_json
      GIT_REPOSITORY https://github.com/nlohmann/json.git
      GIT_TAG v3.11.3
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(nlohmann_json)
  endif()
  if(NOT TARGET CLI11::CLI11)
    set(CLI11_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(CLI11_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(cli11
      GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
      GIT_TAG v2.4.2
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(cli11)
  endif()
  if(NOT TARGET httplib::httplib)
    set(HTTPLIB_USE_ZLIB_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
    set(HTTPLIB_REQUIRE_ZLIB OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(cpp_httplib
      GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
      GIT_TAG v0.16.3
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(cpp_httplib)
  endif()
  if(NOT TARGET pm-commons-lib)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../commons.cpp"
                     "${CMAKE_CURRENT_BINARY_DIR}/pm-commons-lib" EXCLUDE_FROM_ALL)
  endif()
  if(NOT TARGET pm-vfs-lib)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../vfs.cpp"
                     "${CMAKE_CURRENT_BINARY_DIR}/pm-vfs-lib" EXCLUDE_FROM_ALL)
  endif()
  if(NOT picosha2_SOURCE_DIR)
    FetchContent_Declare(picosha2
      GIT_REPOSITORY https://github.com/okdshin/PicoSHA2.git
      GIT_TAG master
      GIT_SHALLOW TRUE)
    FetchContent_GetProperties(picosha2)
    if(NOT picosha2_POPULATED)
      FetchContent_Populate(picosha2)
    endif()
  endif()
endif()

# Pure domain core: compiles with no JSON, HTTP, filesystem, VFS, or platform headers.
pm_node_core_sources(_pm_node_core_sources)
add_library(pm-node-core STATIC ${_pm_node_core_sources})
target_include_directories(pm-node-core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/../commons.cpp/src")
if(TARGET pm-commons-lib)
  target_link_libraries(pm-node-core PUBLIC pm-commons-lib)
endif()
target_compile_features(pm-node-core PUBLIC cxx_std_20)
if(MSVC)
  target_compile_definitions(pm-node-core PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
  target_compile_options(pm-node-core PRIVATE /W3 /utf-8 /EHsc)
else()
  target_compile_options(pm-node-core PRIVATE -Wall -Wextra -fno-exceptions -fno-rtti)
endif()

# Portable on every image that serves /v1/vfs. One copy. Host targets link
# this library. They do not compile these files again.
pm_server_portable_sources(_pm_server_portable_sources)
add_library(pm-server-lib STATIC ${_pm_server_portable_sources})
target_include_directories(pm-server-lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/base/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/tanit-node/include")
if(picosha2_SOURCE_DIR)
  target_include_directories(pm-server-lib PRIVATE "${picosha2_SOURCE_DIR}")
endif()
target_compile_features(pm-server-lib PUBLIC cxx_std_20)
target_link_libraries(pm-server-lib PUBLIC
  pm-node-core
  pm-commons-lib
  pm-vfs-lib
  nlohmann_json::nlohmann_json
  httplib::httplib)
if(TARGET logger)
  target_link_libraries(pm-server-lib PUBLIC logger)
endif()
if(TARGET pm-commons-net)
  target_link_libraries(pm-server-lib PUBLIC pm-commons-net)
endif()
if(TARGET mbedtls)
  target_compile_definitions(pm-server-lib PRIVATE PM_PHONE_TLS)
  if(MBEDTLS_INCLUDE_DIR)
    target_include_directories(pm-server-lib PRIVATE "${MBEDTLS_INCLUDE_DIR}")
  endif()
  target_link_libraries(pm-server-lib PUBLIC mbedcrypto mbedx509 mbedtls)
endif()
if(MSVC)
  target_compile_definitions(pm-server-lib PRIVATE
    _CRT_SECURE_NO_WARNINGS
    NOMINMAX
    _WIN32_WINNT=0x0A00)
  target_compile_options(pm-server-lib PRIVATE /W3 /utf-8 /EHsc)
else()
  target_compile_options(pm-server-lib PRIVATE -Wall -Wextra)
endif()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/host.cmake")

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(FEATURE_AUDIO_SOURCES ON CACHE BOOL "" FORCE)
  if(NOT TARGET pm-audio-lib)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../audio.cpp"
                     "${CMAKE_CURRENT_BINARY_DIR}/pm-audio-lib" EXCLUDE_FROM_ALL)
  endif()
  add_executable(pm-server
    cli/main.cpp
    cli/audio.cpp
    src/node-features/audio/node_audio.cpp
    "${CMAKE_CURRENT_SOURCE_DIR}/../audio.cpp/src/miniaudio_impl.cpp")
  target_compile_definitions(pm-server PRIVATE FEATURE_AUDIO_SOURCES=1 PM_SERVER_AUDIO_CLI=1)
  target_include_directories(pm-server PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_link_libraries(pm-server PRIVATE pm-server-lib pm-audio-lib CLI11::CLI11)
  target_compile_features(pm-server PRIVATE cxx_std_20)
  if(MSVC)
    target_compile_definitions(pm-server PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    target_compile_options(pm-server PRIVATE /W3 /utf-8 /EHsc)
  else()
    target_compile_options(pm-server PRIVATE -Wall -Wextra)
  endif()

  enable_testing()
  add_executable(pm-server-policy-test tests/node_policy_test.cpp)
  target_link_libraries(pm-server-policy-test PRIVATE pm-server-lib)
  target_compile_features(pm-server-policy-test PRIVATE cxx_std_20)
  if(MSVC)
    target_compile_definitions(pm-server-policy-test PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    target_compile_options(pm-server-policy-test PRIVATE /W3 /utf-8 /EHsc)
  else()
    target_compile_options(pm-server-policy-test PRIVATE -Wall -Wextra)
  endif()
  add_test(NAME node-policy COMMAND pm-server-policy-test)
endif()
