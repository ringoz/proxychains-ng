# AGENTS.md

## Build system

CMake only. `Makefile`, `configure` and `tools/install.sh` were removed; do
not run `./configure` or `make`.

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

POSIX needs libuv headers + Python 3 (the test harness is Python). The
`build*` directories in the repo root are stale/ignored; build out of tree.
If CMake cannot find Ninja, add `-DCMAKE_MAKE_PROGRAM=/usr/bin/ninja`.

### Windows cross build (llvm-mingw + Wine)

```sh
export PATH=/opt/llvm-mingw/bin:$PATH
cmake -S . -B build-win64 -G Ninja \
  -DCMAKE_MAKE_PROGRAM=/usr/bin/ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-llvm-mingw-x86_64.cmake
cmake --build build-win64
ctest --test-dir build-win64 --output-on-failure   # runs via Wine
```

The i686 and aarch64 toolchains live beside the x86_64 one. MinHook is
x86/x64 only, so aarch64 builds `pxc_core` and its tests only. x64 produces
`proxychains4.exe` and `proxychains4_hook.dll`; the DLL must stay next to the
launcher.

## Architecture

- `src/core.c` is the portable chain engine. `src/pxc.{c,h}` and
  `src/compat_win32/` bridge socket types, errno/WSA errors, poll and time.
- POSIX injection/hooks: `src/libproxychains.c` + `src/hooks.h`
  (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`).
- Windows: `src/win32/launcher.c`, `src/win32/inject.c`, and
  `src/win32/dll/{dllmain,hooks,dns_hooks,udp_hooks}.c`. MinHook is vendored
  in `third_party/minhook`.
- Win32 cannot re-point a `SOCKET`; the chain handshake runs on the app's own
  socket via `connect_proxy_chain_on_socket()`. Do not reintroduce
  `dup2`-based socket replacement.
- Windows remote DNS is fake-IP (`src/win32/rdns_win32.c` plus
  `GetAddrInfoW`/`getaddrinfo` hooks). Child processes are re-injected through
  a `CreateProcessW` hook. UDP hooks are POSIX `libproxychains.c` and Win32
  `udp_hooks.c`, both using helpers from `core.c`.
- On Windows the chain runs on the application's socket, so
  `dynamic_chain`/`round_robin_chain` abort on a failed step instead of
  retrying; prefer `strict_chain` for unreliable proxies.
- Sanitizer builds intentionally do not instrument the injected hook DLL.

## Tests

- `tests/harness/socks5.py` binds ephemeral ports and prints one JSON line;
  drivers generate a config per test. Never hardcode a proxy/port or touch a
  real local service (for example `127.0.0.1:1080`); ports must come from the
  harness. Fuzz/config fixtures use RFC 5737/3849 addresses only.
- POSIX scenarios: `tests/posix/run_proxychains.py` (14 CTest cases).
  Windows: `tests/win32/*_test.py` (15 CTest cases).
- Run one test with `ctest --test-dir build -R posix_udp_basic
  --output-on-failure`; list with `ctest -N`. Windows tests are named
  `win32_*` and run under Wine.
- Tests assert through the harness event log, so they prove traffic really
  went through the proxy. The stock `src/proxychains.conf` uses
  `socks4 127.0.0.1 9050`; the tests always pass `-f` with a generated config.

## Sanitizers and fuzzing

- `-DPXC_SANITIZE=address,undefined` instruments all POSIX targets; Windows
  uses a separate `pxc_core_san` for the chain/header tests. TSan is POSIX
  only. Preload tests need `detect_leaks=0` and
  `verify_asan_link_order=0` (CMake sets these).
- Fuzz targets live in `tests/fuzz/`; build/run them outside the tree per
  `tests/fuzz/README.md` or `tests/fuzz/run.sh`. They must not perform
  network I/O or use real addresses.

## Repo conventions

- Work on `udp-support`. `origin` is `ringoz/proxychains-ng`; `upstream` is
  `rofl0r/proxychains-ng`. Commit or push only when explicitly asked.
- The README intro still says "TCP only"; this branch supports SOCKS5 UDP on
  POSIX and Windows.
- `src/version.h` is generated in the build tree. Never create it in `src/`.
- `.gitignore` no longer hides `src/config.c`/`src/config.h`; do not
  reintroduce a broad `config.*` rule.
- `SUPER_SECURE` is enabled by default; `-DIGNORE_CVE=ON` disables it.
- The sample config install is opt-in (`-DPXC_INSTALL_CONFIG=ON`); installing
  it shadows `/etc/proxychains.conf`, so it is off by default.
- Do not link libuv into `libproxychains4`: `uv_close` is resolved with
  `dlsym`, and the preload must load in environments without `libuv.so.1`
  (for example the Steam Runtime).
- A user-provided Win11 VM is reachable at `ssh elite.local`. If you use it,
  work only in `%TEMP%` directories, never change registry/services/firewall/
  Defender settings, and remove temp dirs and tunnels afterwards.
