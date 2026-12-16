#!/bin/sh
# Build and run one fuzz target with libFuzzer coverage feedback on the STABLE compiler.
#
# usage: scripts/fuzz.sh <target> [seconds]     (default 30 s)
#
# Environment:
#   TOKENSCOPE_FUZZ_SEED       libFuzzer -seed for a repeatable mutation order (default: libFuzzer's own)
#   TOKENSCOPE_FUZZ_SANITIZER  none (default) or address. `address` needs a compiler that accepts
#                              -Zsanitizer=address (nightly) on a host that supports it. When the
#                              compiler or host rejects it, the script prints "unverified" and exits 3.
#                              It never runs without the sanitizer after it was requested.
#
# Every run first prints a "fuzz-config:" record (target, duration, compiler, host, sanitizer,
# seed, seed-corpus size and digest) on stderr so a result can be tied to its configuration.
#
# The flags are the SanitizerCoverage flags `cargo fuzz` applies, minus the nightly-only
# AddressSanitizer. With a nightly toolchain you can instead run: cargo +nightly fuzz run <target>
# from the repository root. New inputs go to a scratch directory; the committed seed corpus in
# fuzz/corpus/<target>/ is only read. Crashes land in fuzz/artifacts/<target>/.
set -eu
TARGET=${1:?usage: scripts/fuzz.sh <target> [seconds]}
SECS=${2:-30}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${TOKENSCOPE_FUZZ_TARGET_DIR:-"${TMPDIR:-/tmp}/tokenscope-fuzz-target"}
SANITIZER=${TOKENSCOPE_FUZZ_SANITIZER:-none}
SEED=${TOKENSCOPE_FUZZ_SEED:-}
HOST=$(rustc -vV | sed -n 's/^host: //p')
CORPUS="$ROOT/fuzz/corpus/$TARGET"
[ -d "$CORPUS" ] || { echo "no seed corpus at $CORPUS" >&2; exit 2; }
case "$SANITIZER" in
  none) SAN_FLAGS="" ;;
  address)
    # rustc creates temporary files beside its output, so the probe needs a writable directory.
    PROBE=$(mktemp -d)
    if ! echo 'fn main() {}' | rustc -Zsanitizer=address --target "$HOST" --crate-type bin -o "$PROBE/probe" - >/dev/null 2>&1; then
      rm -rf "$PROBE"
      echo "unverified: AddressSanitizer is unsupported by $(rustc --version) on $HOST (needs a nightly compiler and a supported host)" >&2
      exit 3
    fi
    rm -rf "$PROBE"
    SAN_FLAGS="-Zsanitizer=address" ;;
  *) echo "TOKENSCOPE_FUZZ_SANITIZER must be none or address" >&2; exit 2 ;;
esac
CORPUS_COUNT=$(find "$CORPUS" -type f | wc -l | tr -d ' ')
CORPUS_DIGEST=$(cd "$CORPUS" && find . -type f | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done | shasum -a 256 | cut -d' ' -f1)
echo "fuzz-config: target=$TARGET seconds=$SECS rustc=\"$(rustc --version)\" host=$HOST sanitizer=$SANITIZER seed=${SEED:-default} corpus_files=$CORPUS_COUNT corpus_sha256=$CORPUS_DIGEST" >&2
SCRATCH=$(mktemp -d)
ART="$ROOT/fuzz/artifacts/$TARGET"
mkdir -p "$ART"
FLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Cdebug-assertions -Ccodegen-units=1 -Cdebuginfo=0 $SAN_FLAGS"
if [ "$TARGET" = replay_scenario ]; then
  set -- --features engine
else
  set --
fi
# An explicit --target keeps the flags off build scripts and proc macros (as cargo-fuzz does).
(cd "$ROOT/fuzz" && RUSTFLAGS="$FLAGS" CARGO_TARGET_DIR="$OUT" \
  cargo build --locked --release --target "$HOST" --bin "$TARGET" "$@" >&2)
"$OUT/$HOST/release/$TARGET" -max_total_time="$SECS" -max_len=65536 -print_final_stats=1 \
  ${SEED:+-seed="$SEED"} -artifact_prefix="$ART/" "$SCRATCH" "$CORPUS"
rm -rf "$SCRATCH"
