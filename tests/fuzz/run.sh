#!/usr/bin/env bash
#
# Build and run the chain-engine fuzz targets for a fixed amount of time.
# Build outputs, temporary corpora and crash artifacts all stay under /tmp.
#
#   PXC_FUZZ_SECONDS=60 PXC_FUZZ_SINGLE_PASS=1 tests/fuzz/run.sh
#
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT=${PXC_FUZZ_OUT:-/tmp/opencode/fuzz}
ART=${PXC_FUZZ_ARTIFACTS:-/tmp/opencode/fuzz-artifacts}
WORK=${PXC_FUZZ_WORK:-/tmp/opencode/fuzz-run}
SECS=${PXC_FUZZ_SECONDS:-60}
CC=${CC:-clang}

mkdir -p "$OUT" "$ART" "$WORK/corpus" "$WORK/logs"

FLAGS=(
	-g -O1 -fsanitize=fuzzer,address,undefined
	-fno-sanitize-recover=undefined
	"-I$ROOT/src" -D_GNU_SOURCE
	-DHAVE_PIPE2 -DHAVE_SOCK_CLOEXEC -DHAVE_CLOCK_GETTIME
	-DHAVE_GNU_GETSERVBYNAME_R
	-DGN_NODELEN_T=socklen_t -DGN_SERVLEN_T=socklen_t -DGN_FLAGS_T=int
)

COMMON=(
	"$ROOT/src/core.c" "$ROOT/src/config.c" "$ROOT/src/common.c"
	"$ROOT/src/pxc.c" "$ROOT/src/hostsreader.c" "$ROOT/src/hash.c"
	"$ROOT/tests/fuzz/stubs.c"
)

build_target() {
	local target=$1
	echo "== building fuzz_$target"
	"$CC" "${FLAGS[@]}" "${COMMON[@]}" \
		"$ROOT/tests/fuzz/fuzz_$target.c" \
		-o "$OUT/fuzz_$target" || exit 1
}

run_pass() {
	local target=$1 maxlen=$2 pass=$3
	shift 3
	local corpus="$WORK/corpus/$target"
	local log="$WORK/logs/$target-$pass.log"
	local rc

	echo "== running fuzz_$target ($pass, ${SECS}s)"
	if [ "$pass" = second ]; then
		ASAN_OPTIONS=detect_leaks=0 \
			timeout $((SECS + 30)) "$OUT/fuzz_$target" \
			-max_total_time="$SECS" -timeout=2 -max_len="$maxlen" \
			"$@" -artifact_prefix="$ART/" "$corpus" >"$log" 2>&1
	else
		ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
		UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 \
			timeout $((SECS + 30)) "$OUT/fuzz_$target" \
			-max_total_time="$SECS" -timeout=2 -max_len="$maxlen" \
			"$@" -artifact_prefix="$ART/" "$corpus" >"$log" 2>&1
	fi
	rc=$?
	printf '   exit=%s log=%s\n' "$rc" "$log"
	if [ "$rc" -ne 0 ]; then
		grep -m1 -E 'AddressSanitizer|UndefinedBehaviorSanitizer|Test unit written|deadly signal' "$log" || true
	fi
}

run_target() {
	local target=$1
	local seedname=$target
	local maxlen=8192
	local -a extra=()

	case "$target" in
		udp_header)
			seedname=udp
			maxlen=8192
			;;
		config)
			seedname=config
			maxlen=16384
			extra=(-keep_seed=1 -cross_over_uniform_dist=1
			       "-dict=$ROOT/tests/fuzz/proxychains.dict")
			;;
		*)
			maxlen=8192
			;;
	esac

	local corpus="$WORK/corpus/$seedname"
	rm -rf "$corpus"
	mkdir -p "$corpus"
	cp -R "$ROOT/tests/fuzz/corpus/$seedname/." "$corpus/"

	run_pass "$target" "$maxlen" first "${extra[@]}"
	if [ "${PXC_FUZZ_SINGLE_PASS:-0}" != "1" ]; then
		run_pass "$target" "$maxlen" second "${extra[@]}"
	fi
}

for target in udp_header socksify config; do
	build_target "$target"
done

for target in udp_header socksify config; do
	run_target "$target"
done

echo "== artifacts in $ART"
find "$ART" -maxdepth 1 -type f -printf '%f\n' 2>/dev/null | sort || true
