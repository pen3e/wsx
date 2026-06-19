cmake_minimum_required(VERSION 3.20)
project(wsx
        VERSION 1.0.0
        DESCRIPTION "High-performance, hardened C++20 WebSocket stack (RFC 6455)"
        LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
option(WSX_ENABLE_TLS         "Build TLS/wss support (requires OpenSSL >= 1.1.1)" ON)
option(WSX_ENABLE_DEFLATE     "Build permessage-deflate support (requires zlib)" ON)
option(WSX_BUILD_TESTS        "Build unit tests"        ON)
option(WSX_BUILD_EXAMPLES     "Build example programs"  ON)
option(WSX_BUILD_BENCHMARKS   "Build microbenchmarks"   ON)
option(WSX_ENABLE_SANITIZERS  "Build with ASan+UBSan (debug/CI)" OFF)
option(WSX_ENABLE_HARDENING   "Enable production hardening flags" ON)
option(WSX_ENABLE_LTO         "Enable link-time optimization (release)" ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/Hardening.cmake)

# ---------------------------------------------------------------------------
# The library is header-only: expose it as an INTERFACE target.
# ---------------------------------------------------------------------------
add_library(wsx INTERFACE)
add_library(wsx::wsx ALIAS wsx)
target_include_directories(wsx INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(wsx INTERFACE cxx_std_20)

find_package(Threads REQUIRED)
target_link_libraries(wsx INTERFACE Threads::Threads)

# accept4(), eventfd(), SOCK_NONBLOCK, SO_REUSEPORT, MSG_NOSIGNAL, EPOLLRDHUP
# are GNU/Linux extensions hidden under a strict -std=c++20 (non-gnu) dialect.
# Expose them explicitly so we can keep CMAKE_CXX_EXTENSIONS OFF.
if(UNIX AND NOT APPLE)
    target_compile_definitions(wsx INTERFACE _GNU_SOURCE)
endif()

if(WSX_ENABLE_TLS)
    find_package(OpenSSL 1.1.1 REQUIRED)
    target_compile_definitions(wsx INTERFACE WSX_ENABLE_TLS)
    target_link_libraries(wsx INTERFACE OpenSSL::SSL OpenSSL::Crypto)
    message(STATUS "wsx: TLS enabled (OpenSSL ${OPENSSL_VERSION})")
endif()

if(WSX_ENABLE_DEFLATE)
    find_package(ZLIB REQUIRED)
    target_compile_definitions(wsx INTERFACE WSX_ENABLE_DEFLATE)
    target_link_libraries(wsx INTERFACE ZLIB::ZLIB)
    message(STATUS "wsx: permessage-deflate enabled (zlib ${ZLIB_VERSION_STRING})")
endif()

# Helper to apply the project's compile flags uniformly to our executables.
function(wsx_configure target)
    target_link_libraries(${target} PRIVATE wsx)
    wsx_apply_warnings(${target})
    wsx_apply_hardening(${target})
    wsx_apply_sanitizers(${target})
    wsx_apply_lto(${target})
endfunction()

# ---------------------------------------------------------------------------
# Examples
# ---------------------------------------------------------------------------
if(WSX_BUILD_EXAMPLES AND UNIX AND NOT APPLE)
    add_executable(echo_server examples/echo_server.cpp)
    wsx_configure(echo_server)

    add_executable(ws_client examples/ws_client.cpp)
    wsx_configure(ws_client)
endif()

if(WSX_BUILD_BENCHMARKS)
    add_executable(bench_codec examples/bench_codec.cpp)
    wsx_configure(bench_codec)
endif()

# ---------------------------------------------------------------------------
# Tests (platform independent: protocol + utils)
# ---------------------------------------------------------------------------
if(WSX_BUILD_TESTS)
    enable_testing()
    add_executable(wsx_unit_tests tests/unit_tests.cpp)
    target_include_directories(wsx_unit_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    wsx_configure(wsx_unit_tests)
    add_test(NAME wsx_unit_tests COMMAND wsx_unit_tests)
endif()

# ---------------------------------------------------------------------------
# Install (headers only)
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS wsx EXPORT wsxTargets)
install(EXPORT wsxTargets
        FILE wsxTargets.cmake
        NAMESPACE wsx::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/wsx)
