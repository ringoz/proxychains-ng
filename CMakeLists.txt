#
# proxychains-ng - CMake build
#
# POSIX builds produce proxychains4, proxychains4-daemon and the
# libproxychains4 preload library.  Windows cross builds (llvm-mingw)
# produce the portable chain engine pxc_core plus the pxc_* test
# programs.  See cmake/toolchain-llvm-mingw-*.cmake.
#

cmake_minimum_required(VERSION 3.16)

project(proxychains_ng VERSION 4.17 LANGUAGES C)

include(GNUInstallDirs)
include(CheckCSourceCompiles)
include(CheckCSourceRuns)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

#
# Pragmatic sanitizer support.
#
# POSIX: instruments the chain engine, preload library, tools and test
# clients.  Windows: instruments pxc_core plus the direct link/chain tests;
# the injected hook DLL is deliberately left alone because the sanitizer
# runtime would have to be loaded into every target process.
#
set(PXC_SANITIZE "" CACHE STRING
  "Comma-separated sanitizers: address, address,undefined, undefined or thread (empty = off)")
set_property(CACHE PXC_SANITIZE PROPERTY STRINGS "" address "address,undefined" undefined thread)

set(PXC_SAN_FLAGS "")
if(PXC_SANITIZE)
  if(MSVC)
    if(NOT PXC_SANITIZE STREQUAL "address")
      message(FATAL_ERROR "The MSVC build only supports -DPXC_SANITIZE=address")
    endif()
    set(PXC_SAN_FLAGS /fsanitize=address)
  else()
    set(PXC_SAN_FLAGS -fsanitize=${PXC_SANITIZE} -fno-omit-frame-pointer -g)
    if(PXC_SANITIZE MATCHES "undefined")
      list(APPEND PXC_SAN_FLAGS -fno-sanitize-recover=undefined)
    endif()
  endif()
  if(WIN32 AND PXC_SANITIZE MATCHES "thread")
    message(FATAL_ERROR "ThreadSanitizer is not supported for Windows targets")
  endif()
  message(STATUS "Sanitizers: ${PXC_SANITIZE}")
endif()

function(pxc_sanitize_target target)
  if(NOT PXC_SAN_FLAGS OR NOT TARGET ${target})
    return()
  endif()
  target_compile_options(${target} PRIVATE ${PXC_SAN_FLAGS})
  target_link_options(${target} PRIVATE ${PXC_SAN_FLAGS})
endfunction()

# MinGW ASan builds need the clang runtime and its C++ dependencies next to
# each test executable.
function(pxc_copy_asan_runtime target)
  if(NOT WIN32 OR NOT PXC_SANITIZE MATCHES "address")
    return()
  endif()
  get_filename_component(_cc_dir "${CMAKE_C_COMPILER}" DIRECTORY)
  get_filename_component(_root "${_cc_dir}" DIRECTORY)
  get_filename_component(_triple "${CMAKE_C_COMPILER}" NAME_WE)
  string(REGEX REPLACE "-clang$" "" _triple "${_triple}")
  set(_rtdir "${_root}/${_triple}/bin")
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    set(_asan_arch x86_64)
  else()
    set(_asan_arch i386)
  endif()
  foreach(_lib
      "libclang_rt.asan_dynamic-${_asan_arch}.dll"
      "libc++.dll"
      "libunwind.dll"
      "libwinpthread-1.dll")
    if(EXISTS "${_rtdir}/${_lib}")
      add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${_rtdir}/${_lib}" "$<TARGET_FILE_DIR:${target}>"
        VERBATIM)
    endif()
  endforeach()
endfunction()

#
# User-visible options (names mirror the old configure switches where it
# makes sense).
#
option(IGNORE_CVE
  "Ignore CVE-2015-3887 and allow preloading the library from the current directory (insecure)" OFF)
option(PXC_FAT_BINARY
  "macOS: build a fat binary for i386 and x86_64 (legacy --fat-binary)" OFF)
option(PXC_FAT_BINARY_M1
  "macOS: build a fat binary for arm64/arm64e and x86_64 (legacy --fat-binary-m1)" OFF)
option(PXC_FAT_BINARY_M2
  "macOS: build a fat binary for arm64/arm64e and x86_64 (legacy --fat-binary-m2)" OFF)

set(PXC_HOOKMETHOD "auto" CACHE STRING
  "macOS hook method: auto, dlsym or dyld (auto uses dyld on macOS 12+)")
set_property(CACHE PXC_HOOKMETHOD PROPERTY STRINGS auto dlsym dyld)

if(NOT PXC_DLL_NAME)
  if(APPLE)
    set(PXC_DLL_NAME "libproxychains4.dylib")
  else()
    set(PXC_DLL_NAME "libproxychains4.so")
  endif()
endif()
set(PXC_DLL_NAME "${PXC_DLL_NAME}" CACHE STRING
  "File name of the preload library (DLL_NAME at compile time)")

# Keep the built shared library in sync with DLL_NAME so that overriding it
# does not leave proxychains4 looking for a file that is never produced.
if(NOT WIN32)
  get_filename_component(_pxc_dll_stem "${PXC_DLL_NAME}" NAME_WE)
  string(REGEX REPLACE "^lib" "" PXC_LIB_OUTPUT_NAME "${_pxc_dll_stem}")
  if(NOT PXC_LIB_OUTPUT_NAME)
    set(PXC_LIB_OUTPUT_NAME proxychains4)
  endif()
else()
  set(PXC_LIB_OUTPUT_NAME proxychains4)
endif()

set(PXC_SYSCONFDIR "${CMAKE_INSTALL_FULL_SYSCONFDIR}" CACHE PATH
  "Directory searched for proxychains.conf at run time (SYSCONFDIR at compile time)")
set(PXC_LIB_DIR "${CMAKE_INSTALL_FULL_LIBDIR}" CACHE PATH
  "Directory searched for the preload library at run time (LIB_DIR at compile time)")
set(PXC_ZSHCOMPLETIONDIR "${CMAKE_INSTALL_DATADIR}/zsh/site-functions" CACHE STRING
  "Install directory for the zsh completion (relative to the prefix unless absolute)")

if(PXC_HOOKMETHOD STREQUAL "auto")
  set(_pxc_hookmethod_auto ON)
elseif(PXC_HOOKMETHOD STREQUAL "dlsym")
  set(_pxc_hookmethod_auto OFF)
elseif(PXC_HOOKMETHOD STREQUAL "dyld")
  set(_pxc_hookmethod_auto OFF)
  set(PXC_HOOKMETHOD_DYLD ON)
else()
  message(FATAL_ERROR "PXC_HOOKMETHOD must be auto, dlsym or dyld")
endif()

#
# Legacy --fat-binary* switches map onto CMAKE_OSX_ARCHITECTURES.  The
# modern way is simply -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64".
#
if(APPLE AND NOT CMAKE_OSX_ARCHITECTURES)
  if(PXC_FAT_BINARY)
    set(CMAKE_OSX_ARCHITECTURES "i386;x86_64")
  elseif(PXC_FAT_BINARY_M1)
    set(CMAKE_OSX_ARCHITECTURES "arm64;arm64e;x86_64")
  elseif(PXC_FAT_BINARY_M2)
    set(CMAKE_OSX_ARCHITECTURES "arm64;arm64e;x86_64")
  endif()
  if(CMAKE_OSX_ARCHITECTURES)
    message(STATUS "macOS fat binary architectures: ${CMAKE_OSX_ARCHITECTURES}")
  endif()
endif()

#
# src/version.h is generated into the build tree from tools/version.sh.
# It is regenerated on every build, but only touched when the value changes.
#
set(PXC_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${PXC_GENERATED_DIR}")
set(PXC_VERSION_HEADER "${PXC_GENERATED_DIR}/version.h")

set(_pxc_version_args
  -DPXC_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
  -DPXC_VERSION_SCRIPT=${CMAKE_CURRENT_SOURCE_DIR}/tools/version.sh
  -DPXC_OUTPUT=${PXC_VERSION_HEADER}
  -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenerateVersion.cmake)

execute_process(COMMAND ${CMAKE_COMMAND} ${_pxc_version_args})

add_custom_target(pxc_version_header ALL
  COMMAND ${CMAKE_COMMAND} ${_pxc_version_args}
  BYPRODUCTS "${PXC_VERSION_HEADER}"
  COMMENT "Generating version.h"
  VERBATIM)

#
# Feature detection.  The old configure script wrote these to config.mak;
# they are now compile definitions for the targets that need them.
#
set(PXC_WARN_FLAGS -Wall -Wno-unknown-pragmas)
if(NOT WIN32)
  set(PXC_POSIX_DEFINITIONS _GNU_SOURCE)
  set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)

  check_c_source_compiles("
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
int main(void) { int fd[2]; return pipe2(fd, O_CLOEXEC); }"
    PXC_HAVE_PIPE2)

  check_c_source_compiles("
#define _GNU_SOURCE
#include <sys/socket.h>
int main(void) { return (int)socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0); }"
    PXC_HAVE_SOCK_CLOEXEC)

  check_c_source_compiles("
#define _GNU_SOURCE
#include <time.h>
int main(void) { struct timespec ts; return clock_gettime(CLOCK_REALTIME, &ts); }"
    PXC_HAVE_CLOCK_GETTIME)

  check_c_source_compiles("
#define _GNU_SOURCE
#include <netdb.h>
int main(void) {
  struct servent *se = 0;
  struct servent se_buf;
  char buf[1024];
  getservbyname_r(\"foo\", (void *)0, &se_buf, buf, sizeof(buf), &se);
  return 0;
}"
    PXC_HAVE_GNU_GETSERVBYNAME_R)

  if(PXC_HAVE_PIPE2)
    list(APPEND PXC_POSIX_DEFINITIONS HAVE_PIPE2)
  endif()
  if(PXC_HAVE_SOCK_CLOEXEC)
    list(APPEND PXC_POSIX_DEFINITIONS HAVE_SOCK_CLOEXEC)
  endif()
  if(PXC_HAVE_CLOCK_GETTIME)
    list(APPEND PXC_POSIX_DEFINITIONS HAVE_CLOCK_GETTIME)
  endif()
  if(PXC_HAVE_GNU_GETSERVBYNAME_R)
    list(APPEND PXC_POSIX_DEFINITIONS HAVE_GNU_GETSERVBYNAME_R)
  endif()

  #
  # getnameinfo() prototypes differ between libc implementations.  Try the
  # same candidates the former configure script used, most common first.
  #
  check_c_source_compiles("
#define _GNU_SOURCE
#include <netdb.h>
int getnameinfo(const struct sockaddr *, socklen_t, char *, socklen_t, char *, socklen_t, int);
int main(void) { return 0; }"
    PXC_GN_SOCKLEN_INT)
  if(PXC_GN_SOCKLEN_INT)
    list(APPEND PXC_POSIX_DEFINITIONS
      GN_NODELEN_T=socklen_t GN_SERVLEN_T=socklen_t GN_FLAGS_T=int)
  else()
    check_c_source_compiles("
#define _GNU_SOURCE
#include <netdb.h>
int getnameinfo(const struct sockaddr *, socklen_t, char *, socklen_t, char *, socklen_t, unsigned);
int main(void) { return 0; }"
      PXC_GN_SOCKLEN_UNSIGNED)
    if(PXC_GN_SOCKLEN_UNSIGNED)
      list(APPEND PXC_POSIX_DEFINITIONS
        GN_NODELEN_T=socklen_t GN_SERVLEN_T=socklen_t GN_FLAGS_T=unsigned)
    else()
      check_c_source_compiles("
#define _GNU_SOURCE
#include <netdb.h>
int getnameinfo(const struct sockaddr *, socklen_t, char *, socklen_t, char *, size_t, int);
int main(void) { return 0; }"
        PXC_GN_SIZE_T_INT)
      if(PXC_GN_SIZE_T_INT)
        list(APPEND PXC_POSIX_DEFINITIONS
          GN_NODELEN_T=socklen_t GN_SERVLEN_T=size_t GN_FLAGS_T=int)
      else()
        check_c_source_compiles("
#define _GNU_SOURCE
#include <netdb.h>
int getnameinfo(const struct sockaddr *, socklen_t, char *, size_t, char *, size_t, int);
int main(void) { return 0; }"
          PXC_GN_SIZE_T)
        if(PXC_GN_SIZE_T)
          list(APPEND PXC_POSIX_DEFINITIONS
            GN_NODELEN_T=size_t GN_SERVLEN_T=size_t GN_FLAGS_T=int)
        else()
          message(FATAL_ERROR "Could not determine the getnameinfo() prototype")
        endif()
      endif()
    endif()
  endif()

  unset(CMAKE_REQUIRED_DEFINITIONS)

  set(PXC_PLATFORM_LIBS "")
  if(APPLE)
    list(APPEND PXC_POSIX_DEFINITIONS IS_MAC)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD" OR
         CMAKE_SYSTEM_NAME STREQUAL "OpenBSD" OR
         CMAKE_SYSTEM_NAME STREQUAL "NetBSD" OR
         CMAKE_SYSTEM_NAME STREQUAL "DragonFly")
    list(APPEND PXC_POSIX_DEFINITIONS IS_BSD)
    if(CMAKE_SYSTEM_NAME STREQUAL "OpenBSD")
      list(APPEND PXC_POSIX_DEFINITIONS IS_OPENBSD)
      if(NOT CMAKE_CROSSCOMPILING)
        check_c_source_runs("
#include <stdio.h>
#include <stdlib.h>
int close(int x) { exit(0); }
int main(void) { fclose(stdin); return 1; }"
          PXC_BROKEN_FCLOSE)
        if(PXC_BROKEN_FCLOSE)
          list(APPEND PXC_POSIX_DEFINITIONS BROKEN_FCLOSE)
        endif()
      else()
        message(STATUS "OpenBSD cross build: BROKEN_FCLOSE check skipped")
      endif()
    endif()
  elseif(CMAKE_SYSTEM_NAME STREQUAL "SunOS")
    list(APPEND PXC_POSIX_DEFINITIONS IS_SOLARIS __EXTENSIONS__)
    list(APPEND PXC_PLATFORM_LIBS socket nsl)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "Haiku")
    list(APPEND PXC_POSIX_DEFINITIONS IS_HAIKU)
  endif()

  if(APPLE)
    if(_pxc_hookmethod_auto)
      check_c_source_compiles("
#if !defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__) || \
    __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ < 120000
#error older than macOS 12
#endif
int main(void) { return 0; }"
        PXC_MACOS_12_OR_NEWER)
      if(PXC_MACOS_12_OR_NEWER)
        set(PXC_HOOKMETHOD_DYLD ON)
      endif()
    endif()
    if(PXC_HOOKMETHOD_DYLD)
      message(STATUS "Using Monterey style DYLD hooking")
      list(APPEND PXC_POSIX_DEFINITIONS MONTEREY_HOOKING)
    endif()
  endif()

  #
  # -Wl,--no-as-needed keeps libdl/libuv in the preload library's DT_NEEDED
  # list; the old Makefile passed it unconditionally on ELF systems.
  #
  set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,--no-as-needed")
  check_c_source_compiles("int main(void) { return 0; }"
    PXC_HAVE_NO_AS_NEEDED)
  unset(CMAKE_REQUIRED_LINK_OPTIONS)
endif()

#
# Targets
#
if(WIN32)

  set(PXC_CORE_SOURCES
    src/version.c
    src/core.c
    src/config.c
    src/common.c
    src/hostsreader.c
    src/hash.c
    src/pxc.c
    src/win32/rdns_win32.c
    src/win32/pxc_io_win32.c)

  add_library(pxc_core STATIC ${PXC_CORE_SOURCES})

  target_include_directories(pxc_core PUBLIC
    "${PXC_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/compat_win32")
  target_compile_definitions(pxc_core PUBLIC _WIN32_WINNT=0x0601)
  target_compile_options(pxc_core PRIVATE ${PXC_WARN_FLAGS} -Wextra -Wno-unused-parameter)
  target_link_libraries(pxc_core PUBLIC ws2_32)
  add_dependencies(pxc_core pxc_version_header)

  set(PXC_CORE_TARGET pxc_core)
  if(PXC_SANITIZE)
    # Separate instrumented engine for the standalone tests; pxc_core stays
    # clean because it is linked into the injected hook DLL.
    add_library(pxc_core_san STATIC ${PXC_CORE_SOURCES})
    target_include_directories(pxc_core_san PUBLIC
      "${PXC_GENERATED_DIR}"
      "${CMAKE_CURRENT_SOURCE_DIR}/src"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/compat_win32")
    target_compile_definitions(pxc_core_san PUBLIC _WIN32_WINNT=0x0601)
    target_compile_options(pxc_core_san PRIVATE ${PXC_WARN_FLAGS} -Wextra -Wno-unused-parameter)
    target_link_libraries(pxc_core_san PUBLIC ws2_32)
    add_dependencies(pxc_core_san pxc_version_header)
    pxc_sanitize_target(pxc_core_san)
    set(PXC_CORE_TARGET pxc_core_san)
  endif()

  #
  # MinHook (BSD-2-Clause, vendored in third_party/minhook) provides the
  # inline hooks used by proxychains4_hook.dll.  It supports x86 and x64
  # only; ARM64 keeps the portable engine and its tests for now.
  #
  set(PXC_WIN_HOOKS_SUPPORTED FALSE)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86|x86)$")
    set(PXC_WIN_HOOKS_SUPPORTED TRUE)
  endif()

  if(PXC_WIN_HOOKS_SUPPORTED)
    add_library(pxc_minhook STATIC
      third_party/minhook/src/buffer.c
      third_party/minhook/src/hook.c
      third_party/minhook/src/trampoline.c
      third_party/minhook/src/hde/hde32.c
      third_party/minhook/src/hde/hde64.c)
    target_include_directories(pxc_minhook
      PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/minhook/include"
      PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/minhook/src")
    target_compile_definitions(pxc_minhook PRIVATE _WIN32_WINNT=0x0601)
    target_compile_options(pxc_minhook PRIVATE ${PXC_WARN_FLAGS})

    add_library(pxc_hook SHARED
      src/win32/dll/dllmain.c
      src/win32/dll/hooks.c
      src/win32/dll/dns_hooks.c
      src/win32/dll/udp_hooks.c
      src/win32/inject.c)
    set_target_properties(pxc_hook PROPERTIES
      OUTPUT_NAME proxychains4_hook
      PREFIX "")
    target_link_libraries(pxc_hook PRIVATE pxc_core pxc_minhook ws2_32)
    target_compile_definitions(pxc_hook PRIVATE _WIN32_WINNT=0x0601)
    target_compile_options(pxc_hook PRIVATE ${PXC_WARN_FLAGS} -Wextra -Wno-unused-parameter)

    add_executable(proxychains4
      src/win32/launcher.c
      src/win32/inject.c)
    target_link_libraries(proxychains4 PRIVATE pxc_core ws2_32 shell32)
    target_compile_definitions(proxychains4 PRIVATE _WIN32_WINNT=0x0601)
    target_compile_options(proxychains4 PRIVATE ${PXC_WARN_FLAGS} -Wextra -Wno-unused-parameter)
    add_dependencies(proxychains4 pxc_hook)
  endif()

else()

  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads REQUIRED)

  #
  # libuv is needed for <uv.h> and the uv_close hook.  Prefer pkg-config,
  # but fall back to a plain header/library search with a clear error.
  #
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(PXC_LIBUV QUIET IMPORTED_TARGET libuv)
  endif()
  if(TARGET PkgConfig::PXC_LIBUV)
    set(PXC_LIBUV_TARGET PkgConfig::PXC_LIBUV)
  else()
    find_path(PXC_LIBUV_INCLUDE_DIR uv.h)
    find_library(PXC_LIBUV_LIBRARY NAMES uv libuv)
    if(NOT PXC_LIBUV_INCLUDE_DIR OR NOT PXC_LIBUV_LIBRARY)
      message(FATAL_ERROR
        "libuv was not found (uv.h / libuv).  Install libuv and its development "
        "headers, or set PXC_LIBUV_INCLUDE_DIR and PXC_LIBUV_LIBRARY.")
    endif()
    add_library(pxc_libuv INTERFACE)
    target_include_directories(pxc_libuv INTERFACE "${PXC_LIBUV_INCLUDE_DIR}")
    target_link_libraries(pxc_libuv INTERFACE "${PXC_LIBUV_LIBRARY}")
    set(PXC_LIBUV_TARGET pxc_libuv)
  endif()

  set(PXC_SHARED_SOURCES
    src/version.c
    src/core.c
    src/common.c
    src/libproxychains.c
    src/config.c
    src/pxc.c
    src/allocator_thread.c
    src/rdns.c
    src/hostsreader.c
    src/hash.c
    src/debug.c)

  add_library(libproxychains4 SHARED ${PXC_SHARED_SOURCES})
  set_target_properties(libproxychains4 PROPERTIES
    OUTPUT_NAME "${PXC_LIB_OUTPUT_NAME}"
    POSITION_INDEPENDENT_CODE ON)
  target_include_directories(libproxychains4 PRIVATE
    "${PXC_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_compile_definitions(libproxychains4 PRIVATE ${PXC_POSIX_DEFINITIONS})
  target_compile_options(libproxychains4 PRIVATE ${PXC_WARN_FLAGS})
  target_link_libraries(libproxychains4 PRIVATE
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${PXC_PLATFORM_LIBS}
    ${PXC_LIBUV_TARGET})
  if(PXC_HAVE_NO_AS_NEEDED)
    target_link_options(libproxychains4 PRIVATE "-Wl,--no-as-needed")
  endif()
  add_dependencies(libproxychains4 pxc_version_header)

  add_executable(proxychains4 src/main.c src/common.c)
  target_include_directories(proxychains4 PRIVATE
    "${PXC_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_compile_definitions(proxychains4 PRIVATE
    ${PXC_POSIX_DEFINITIONS}
    LIB_DIR="${PXC_LIB_DIR}"
    SYSCONFDIR="${PXC_SYSCONFDIR}"
    DLL_NAME="${PXC_DLL_NAME}")
  target_compile_options(proxychains4 PRIVATE ${PXC_WARN_FLAGS})
  target_link_libraries(proxychains4 PRIVATE
    ${CMAKE_DL_LIBS}
    ${PXC_PLATFORM_LIBS})
  add_dependencies(proxychains4 pxc_version_header)
  if(NOT IGNORE_CVE)
    target_compile_definitions(proxychains4 PRIVATE SUPER_SECURE)
  endif()

  # daemon.c defines _GNU_SOURCE itself before including <unistd.h>.
  set(PXC_DAEMON_DEFINITIONS ${PXC_POSIX_DEFINITIONS})
  list(REMOVE_ITEM PXC_DAEMON_DEFINITIONS _GNU_SOURCE)

  add_executable(proxychains4-daemon
    src/daemon/daemon.c
    src/daemon/hsearch.c
    src/daemon/sblist.c
    src/daemon/sblist_delete.c
    src/daemon/udpserver.c)
  target_include_directories(proxychains4-daemon PRIVATE
    "${PXC_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_compile_definitions(proxychains4-daemon PRIVATE ${PXC_DAEMON_DEFINITIONS})
  target_compile_options(proxychains4-daemon PRIVATE ${PXC_WARN_FLAGS})
  target_link_libraries(proxychains4-daemon PRIVATE Threads::Threads)
  add_dependencies(proxychains4-daemon pxc_version_header)

  install(TARGETS proxychains4 proxychains4-daemon libproxychains4
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}")
  install(FILES src/proxychains.conf
    DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}")
  install(FILES completions/zsh/_proxychains4
    DESTINATION "${PXC_ZSHCOMPLETIONDIR}")

  if(PXC_SANITIZE)
    foreach(_pxc_san_target proxychains4 proxychains4-daemon libproxychains4)
      pxc_sanitize_target(${_pxc_san_target})
    endforeach()
  endif()

endif()

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_subdirectory(tests)
endif()
