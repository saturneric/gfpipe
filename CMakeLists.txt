# SPDX-License-Identifier: GPL-3.0-or-later
#
# gfpipe on its own: builds only GpgFrontend's gfpipe from a GpgFrontend
# checkout, without Qt or any other part of the application.
#
#   cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
#         -DGF_SOURCE_DIR=/path/to/GpgFrontend
#   cmake --build build
#
# The target below follows GpgFrontend's src/pipe/CMakeLists.txt. When that
# file gains or loses a source or a library, change it here too.

cmake_minimum_required(VERSION 3.22)

set(GF_SOURCE_DIR "" CACHE PATH "GpgFrontend source tree to build gfpipe from")
if(NOT GF_SOURCE_DIR OR NOT EXISTS "${GF_SOURCE_DIR}/src/pipe/main.cpp")
  message(FATAL_ERROR
    "GF_SOURCE_DIR must name a GpgFrontend checkout that has src/pipe/main.cpp "
    "(GpgFrontend 2.3.0 or later); got '${GF_SOURCE_DIR}'")
endif()
get_filename_component(GF_SOURCE_DIR "${GF_SOURCE_DIR}" ABSOLUTE)

# The version is GpgFrontend's, derived from its git tags exactly as its own
# build does.
include("${GF_SOURCE_DIR}/cmake/GitVersion.cmake")
gf_git_version("${GF_SOURCE_DIR}")

project(gfpipe VERSION ${GF_VERSION_CORE} LANGUAGES C CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

# --- GpgFrontendBuildInfo.h -------------------------------------------------
# gfpipe reads only VERSION_MAJOR/MINOR/PATCH from it; the rest is filled so
# the header is complete.
set(GIT_COMMIT_HASH "${GF_VERSION_COMMIT}")
set(GIT_BRANCH_NAME "${GF_VERSION_REF}")
set(BUILD_VERSION
  "${PROJECT_VERSION}_${CMAKE_SYSTEM}_${CMAKE_SYSTEM_PROCESSOR}_${CMAKE_BUILD_TYPE}")
set(GIT_VERSION "${GIT_BRANCH_NAME}_${GIT_COMMIT_HASH}")
string(TIMESTAMP BUILD_TIMESTAMP UTC)
set(BUILD_FLAG 0)
set(APP_INSTALL_FLAG "portable")
set(GPGFRONTEND_INSTALL_KIND "source")
set(GPGFRONTEND_APP_DISPLAY_NAME "GpgFrontend")
set(GPGFRONTEND_APP_PROFILE_NAME "GpgFrontend")
set(HTTP_REQUEST_USER_AGENT "gfpipe/${GF_VERSION}")
set(GPGFRONTEND_BUILD_PORTABLE_INT 1)
if(GF_VERSION_PRERELEASE STREQUAL "")
  set(GPGFRONTEND_BUILD_STABLE_INT 1)
else()
  set(GPGFRONTEND_BUILD_STABLE_INT 0)
endif()

set(GF_GENERATED_SOURCE_DIR "${CMAKE_BINARY_DIR}/gen")
configure_file("${GF_SOURCE_DIR}/src/GpgFrontendBuildInfo.h.in"
  "${GF_GENERATED_SOURCE_DIR}/GpgFrontendBuildInfo.h" @ONLY)

# --- The Rust engine ----------------------------------------------------------
# The same Corrosion GpgFrontend pins (third_party/corrosion submodule), used
# the same way as its third_party/CMakeLists.txt. Its build script writes
# src/core/GFCoreRust.h into the GpgFrontend tree, which gfpipe includes.
if(NOT EXISTS "${GF_SOURCE_DIR}/third_party/corrosion/CMakeLists.txt")
  message(FATAL_ERROR
    "Corrosion is missing; run: git -C ${GF_SOURCE_DIR} submodule update "
    "--init third_party/corrosion")
endif()
add_subdirectory("${GF_SOURCE_DIR}/third_party/corrosion"
  "${CMAKE_BINARY_DIR}/corrosion")

corrosion_import_crate(MANIFEST_PATH "${GF_SOURCE_DIR}/rust/Cargo.toml"
  LOCKED CRATE_TYPES staticlib)
# Built for size: gfpipe ships as a download and sits beside portable
# installs. Cargo reads these over the crate's own [profile.release], so
# GpgFrontend's Cargo.toml stays as it is. Fat LTO over the whole crate graph
# (the standard library included, as this is a staticlib) and one codegen unit
# let unused code go; GFPIPE_RUST_OPT_LEVEL trades speed for size. panic stays
# "unwind": the engine catches panics at its C boundary and reports them.
set(GFPIPE_RUST_OPT_LEVEL "s" CACHE STRING "Rust opt-level for the engine (3, s or z)")
corrosion_set_env_vars(gf_rust
  GFR_ENGINE_VERSION=${PROJECT_VERSION}
  CARGO_PROFILE_RELEASE_OPT_LEVEL=${GFPIPE_RUST_OPT_LEVEL}
  CARGO_PROFILE_RELEASE_LTO=fat
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
  CARGO_PROFILE_RELEASE_DEBUG=0)

# Corrosion passes on only the libraries Rust's standard library needs; the
# getrandom crate also needs bcrypt (BCryptGenRandom) on Windows. GpgFrontend
# adds it in src/core/CMakeLists.txt, which this build does not include.
if(WIN32)
  target_link_libraries(gf_rust INTERFACE bcrypt)
endif()

# See GpgFrontend's third_party/CMakeLists.txt: Corrosion's hard-coded CLT
# SDK link directory breaks linking once the CLT SDK is newer than Xcode.
if(APPLE)
  foreach(_gf_rust_lib gf_rust-static gf_rust-shared)
    if(TARGET ${_gf_rust_lib})
      set_property(TARGET ${_gf_rust_lib} PROPERTY INTERFACE_LINK_DIRECTORIES "")
    endif()
  endforeach()
endif()

# --- gfpipe -------------------------------------------------------------------
set(GF_PIPE_DIR "${GF_SOURCE_DIR}/src/pipe")
set(GF_PIPE_PLATFORM_DIR "${GF_SOURCE_DIR}/src/plat")

add_executable(gfpipe "${GF_PIPE_DIR}/main.cpp" "${GF_PIPE_DIR}/PipeHost.cpp")

if(WIN32)
  target_sources(gfpipe PRIVATE "${GF_PIPE_PLATFORM_DIR}/windows/WinPipeHost.cpp")
  target_link_libraries(gfpipe PRIVATE advapi32 credui)
elseif(APPLE)
  target_sources(gfpipe PRIVATE
    "${GF_PIPE_PLATFORM_DIR}/macos/MacPipeHost.cpp"
    "${GF_PIPE_PLATFORM_DIR}/unix/UnixPipeTerminal.cpp")
  target_link_libraries(gfpipe PRIVATE
    "-framework Security" "-framework CoreFoundation")
elseif(CMAKE_SYSTEM_NAME MATCHES "Linux|FreeBSD")
  target_sources(gfpipe PRIVATE
    "${GF_PIPE_PLATFORM_DIR}/linux/LinuxPipeHost.cpp"
    "${GF_PIPE_PLATFORM_DIR}/unix/UnixPipeTerminal.cpp")
  target_link_libraries(gfpipe PRIVATE ${CMAKE_DL_LIBS})
else()
  target_sources(gfpipe PRIVATE "${GF_PIPE_PLATFORM_DIR}/common/StubPipeHost.cpp")
endif()

target_compile_definitions(gfpipe PRIVATE HAS_RUST_SUPPORT)
target_include_directories(gfpipe PRIVATE
  "${GF_GENERATED_SOURCE_DIR}"
  "${GF_SOURCE_DIR}/src")
target_compile_features(gfpipe PRIVATE cxx_std_17)
target_link_libraries(gfpipe PRIVATE gf_rust)

# Small rather than fast: the C++ part is a thin host whose speed does not
# matter. Most of the engine is key management gfpipe never calls; leave it
# out, and fold identical functions where the linker can (lld, as in the LLVM
# MinGW toolchain; zig's linker driver does not pass --icf on).
option(GFPIPE_LINKER_ICF "Fold identical code when the linker is lld" ON)
if(MSVC)
  target_compile_options(gfpipe PRIVATE /O1)
  target_link_options(gfpipe PRIVATE "/OPT:REF" "/OPT:ICF")
else()
  target_compile_options(gfpipe PRIVATE -Os)
  if(APPLE)
    target_link_options(gfpipe PRIVATE "LINKER:-dead_strip")
  else()
    target_compile_options(gfpipe PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(gfpipe PRIVATE "LINKER:--gc-sections")
  endif()
  if(GFPIPE_LINKER_ICF AND CMAKE_CXX_COMPILER_LINKER_ID STREQUAL "LLD")
    target_link_options(gfpipe PRIVATE "LINKER:--icf=all")
  endif()
endif()

# The C++ runtime too, so a copy needs only the C library.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
  target_link_options(gfpipe PRIVATE -static-libstdc++ -static-libgcc)
endif()

# On MinGW, link everything statically so gfpipe.exe needs only Windows' own
# DLLs (no libwinpthread-1.dll, no libc++.dll).
if(MINGW)
  target_link_options(gfpipe PRIVATE -static)
endif()

# Cross builds strip when linking, as the host's strip may not read their
# architecture (scripts/build.sh sets this for zig builds).
option(GFPIPE_STRIP_AT_LINK "Strip gfpipe when linking it" OFF)
if(GFPIPE_STRIP_AT_LINK)
  target_link_options(gfpipe PRIVATE -s)
endif()

install(TARGETS gfpipe RUNTIME DESTINATION bin)

# --- Test tools ---------------------------------------------------------------
# gfpack-make writes key packages for tests/run.py. It links the same engine
# with the same toolchain, so it runs wherever gfpipe runs (under qemu-user
# for another architecture). It is never installed or shipped, and gfpipe is
# built the same with or without it.
option(GFPIPE_BUILD_TEST_TOOLS "Build gfpack-make for the test suite" OFF)
if(GFPIPE_BUILD_TEST_TOOLS)
  add_executable(gfpack-make
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/tools/gfpack_make.cpp"
    "${GF_PIPE_DIR}/PipeHost.cpp")
  target_compile_definitions(gfpack-make PRIVATE HAS_RUST_SUPPORT)
  target_include_directories(gfpack-make PRIVATE "${GF_SOURCE_DIR}/src")
  target_compile_features(gfpack-make PRIVATE cxx_std_17)
  target_link_libraries(gfpack-make PRIVATE gf_rust)
  if(WIN32)
    target_link_libraries(gfpack-make PRIVATE advapi32)
  elseif(CMAKE_SYSTEM_NAME MATCHES "Linux|FreeBSD")
    target_link_libraries(gfpack-make PRIVATE ${CMAKE_DL_LIBS})
  elseif(APPLE)
    target_link_libraries(gfpack-make PRIVATE
      "-framework Security" "-framework CoreFoundation")
  endif()
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
    target_link_options(gfpack-make PRIVATE -static-libstdc++ -static-libgcc)
  endif()
  if(MINGW)
    target_link_options(gfpack-make PRIVATE -static)
  endif()
endif()

message(STATUS "gfpipe ${GF_VERSION} from ${GF_SOURCE_DIR} (${GF_VERSION_COMMIT})")
