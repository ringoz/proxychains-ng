# Chain-engine libFuzzer targets

Pragmatic libFuzzer harnesses for the portable, input-parsing parts of the
proxychains-ng chain engine.  They are intended to be built and run outside
the source tree (for example under `/tmp/opencode/fuzz`) so no build artifacts
or fuzzer corpora end up in the repository.

All seed configurations use documentation-only addresses from RFC 5737 /
RFC 3849 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`).  Do not point these fixtures at a real service.

## Targets

| Target | Source | Exercises |
| --- | --- | --- |
| `fuzz_udp_header` | `fuzz_udp_header.c` | `read_udp_header()`, `unsocksify_single_udp_packet()` on arbitrary bytes.  Input is copied to an exact-sized heap allocation so out-of-bounds reads are caught. |
| `fuzz_socksify` | `fuzz_socksify.c` | Builds a 0/1/2-node in-memory `udp_relay_chain`, runs `socksify_udp_packet()` into an exact-sized output buffer, then `unsocksify_udp_packet()` on the result.  IPv4, IPv6 and remote-DNS (`ATYP_DOM`) destinations are covered. |
| `fuzz_config` | `fuzz_config.c` | Writes the input to a temporary config file and parses it with `get_chain_data()` in a forked child.  `exit(1)` from malformed configurations is contained; sanitizer failures are turned into normal libFuzzer crashes. |

`stubs.c` supplies the real-I/O function pointers and `rdns_*` entry points
needed to link `core.c` without `libproxychains.c`/`rdns.c`.

## No network I/O

None of the targets perform network I/O:

* `stubs.c` defines `true_connect`, `true_send`, `true_read`, `true_write`
  and `true_close`; they never create or touch a socket and simply return
  `-1`/`0`.
* `rdns_get_ip_for_host()` / `rdns_get_host_for_ip()` are deterministic
  stubs; they perform no DNS or socket work.
* `fuzz_config` only parses a temporary file.  `get_chain_data()` performs
  `sscanf`, `inet_pton` and table updates; it does not connect to proxies.
  `PROXYCHAINS_CONF_FILE` points at the temporary file so the environment
  proxy fallback is not used.
* `fuzz_socksify` uses an in-memory relay chain and never calls
  `open_relay_chain()` or any socket API.
* `fuzz_udp_header` only parses a memory buffer.

The only name resolution in the real engine that could reach the network
(`rdns_get_ip_for_host`) is replaced by the stub above.

## Build

Linux, Clang with the libFuzzer and ASan/UBSan runtimes.

```sh
ROOT=$(git rev-parse --show-toplevel)
OUT=/tmp/opencode/fuzz
mkdir -p "$OUT" /tmp/opencode/fuzz-artifacts

CFLAGS="-g -O1 -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=undefined -I$ROOT/src -D_GNU_SOURCE \
  -DHAVE_PIPE2 -DHAVE_SOCK_CLOEXEC -DHAVE_CLOCK_GETTIME \
  -DHAVE_GNU_GETSERVBYNAME_R \
  -DGN_NODELEN_T=socklen_t -DGN_SERVLEN_T=socklen_t -DGN_FLAGS_T=int"

COMMON="$ROOT/src/core.c $ROOT/src/config.c $ROOT/src/common.c \
  $ROOT/src/pxc.c $ROOT/src/hostsreader.c $ROOT/src/hash.c \
  $ROOT/tests/fuzz/stubs.c"

clang $CFLAGS $COMMON "$ROOT/tests/fuzz/fuzz_udp_header.c" \
  -o "$OUT/fuzz_udp_header"
clang $CFLAGS $COMMON "$ROOT/tests/fuzz/fuzz_socksify.c" \
  -o "$OUT/fuzz_socksify"
clang $CFLAGS $COMMON "$ROOT/tests/fuzz/fuzz_config.c" \
  -o "$OUT/fuzz_config"
```

`-D_GNU_SOURCE` and the `HAVE_*`/`GN_*` defines mirror the normal CMake build;
they are needed for `pipe2`, `SOCK_CLOEXEC` and the `getnameinfo` prototypes.

`-fno-sanitize-recover=undefined` makes UBSan abort instead of merely printing
a diagnostic.  If you omit it, run with
`UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1`.

## Run

libFuzzer writes newly discovered corpus units into its first corpus
argument.  Use a copy under `/tmp`, not the repository:

```sh
mkdir -p /tmp/opencode/fuzz/corpus
rm -rf /tmp/opencode/fuzz/corpus/udp
cp -R "$ROOT/tests/fuzz/corpus/udp" /tmp/opencode/fuzz/corpus/udp

ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
"$OUT/fuzz_udp_header" -max_total_time=60 -timeout=2 -max_len=8192 \
  -artifact_prefix=/tmp/opencode/fuzz-artifacts/ \
  /tmp/opencode/fuzz/corpus/udp
```

For `fuzz_socksify`, copy `tests/fuzz/corpus/socksify` the same way and use
`-max_len=8192`.

For `fuzz_config`:

```sh
rm -rf /tmp/opencode/fuzz/corpus/config
cp -R "$ROOT/tests/fuzz/corpus/config" /tmp/opencode/fuzz/corpus/config

ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
"$OUT/fuzz_config" -max_total_time=60 -timeout=2 -max_len=16384 \
  -keep_seed=1 -cross_over_uniform_dist=1 \
  -dict="$ROOT/tests/fuzz/proxychains.dict" \
  -artifact_prefix=/tmp/opencode/fuzz-artifacts/ \
  /tmp/opencode/fuzz/corpus/config
```

To also run without ASan abort-on-error:

```sh
ASAN_OPTIONS=detect_leaks=0 "$OUT/fuzz_udp_header" ...
```

`tests/fuzz/run.sh` builds all three targets and runs each for 60 seconds
(two passes by default) using temporary corpus copies.

### Config-target caveat

`get_chain_data()` exits on malformed input, so `fuzz_config` forks for every
input.  Coverage collected inside the child is not visible to the parent
libFuzzer process, so the config target behaves more like a dictionary-guided
mutator than a fully coverage-guided fuzzer.  The hand-written seeds and
`findings/` reproducers are therefore important.  The fork isolation itself is
sound and no target performs network I/O.

## Findings

The inputs in `tests/fuzz/corpus/findings/` are kept as regression seeds;
all of them are clean on the current tree.  Reproduce an individual input
with:

```sh
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
"$OUT/fuzz_udp_header" -runs=1 tests/fuzz/corpus/findings/<file>
```

Fixed in the current tree:

* `udp5_unknown_atyp.bin`, `udp_fuzz_buflen5.bin` - 5-byte datagrams with
  unknown ATYP values.  `read_udp_header()` now rejects unknown ATYP and
  bounds the final port read.
* `udp_v6_buflen16.bin`, `udp_v6_buflen20.bin` - truncated ATYP_V6 headers.
  The precedence bug in the length check (`4 + 2 + v6 ? 16 : 4`) is fixed.
* `socksify_one_v4_tiny_buf`, `socksify_small_outbuf_v6node.bin` - output
  buffers smaller than the full UDP header.  `write_udp_header()` now
  checks the whole header (4 + address + 1 for ATYP_DOM + 2 for the port).
* `config_localnet_prefix0.conf` - `localnet .../0` no longer shifts a
  32-bit value by 32.
* `config_http_long_user_at_max_chain.conf` - `proxy_from_string()` now
  enforces the 255-byte user/pass limit for every proxy type, and the
  proxy-list `sscanf` fields are bounded.

Also fixed at the same time: empty relay chains are rejected by
decapsulate/encapsulate, and unknown ATYP values can no longer reach the
union copy in `unsocksify_single_udp_packet()`.

Fuzzing is intentionally limited to these parsers.  The networking code
and the Windows hook layer are covered by the integration tests under
`tests/posix` and `tests/win32`, not by libFuzzer.
