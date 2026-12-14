#!/bin/sh
# Build the demo programs from source to target/sbf-programs/:
#   demo_escrow_vulnerable.so, demo_escrow_corrected.so (programs/demo-escrow, two feature flavors)
#   demo_hook.so (programs/demo-hook, a Token-2022 transfer-hook fixture)
#   demo_forwarder.so (programs/demo-forwarder, a Token-2022 CPI forwarder fixture)
#   demo_share_ledger_faulty.so, demo_share_ledger_corrected.so (test-only share ledger)
# Requires: cargo-build-sbf (anza-xyz/cargo-build-sbf 4.5.0) and the Solana platform-tools v1.58
# extracted at $TOKENSCOPE_PLATFORM_TOOLS (default: ~/.cache/solana/v1.58/platform-tools).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PT="${TOKENSCOPE_PLATFORM_TOOLS:-$HOME/.cache/solana/v1.58/platform-tools}"
OUT="${TOKENSCOPE_PROGRAM_DIR:-$ROOT/target/sbf-programs}"
case "$(cargo-build-sbf --version)" in
  "cargo-build-sbf 4.5.0"*) ;;
  *) echo "cargo-build-sbf 4.5.0 required on PATH" >&2; exit 1 ;;
esac
[ -x "$PT/rust/bin/rustc" ] || { echo "platform-tools not found at $PT (see docs/toolchain.md)" >&2; exit 1; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
unset RUSTFLAGS
for flavor in vulnerable corrected; do
  features=""
  [ "$flavor" = corrected ] && features="--features corrected"
  (cd "$ROOT/programs/demo-escrow" && \
    PATH="$PT/rust/bin:$PATH" RUSTC="$PT/rust/bin/rustc" \
    cargo-build-sbf --no-rustup-override --skip-tools-install --tools-version v1.58 \
      --sbf-out-dir "$TMP" $features -- --locked >&2)
  cp "$TMP/demo_escrow.so" "$OUT/demo_escrow_$flavor.so"
  echo "built $OUT/demo_escrow_$flavor.so"
done

# Transfer-hook fixture program (single flavor).
(cd "$ROOT/programs/demo-hook" && \
  PATH="$PT/rust/bin:$PATH" RUSTC="$PT/rust/bin/rustc" \
  cargo-build-sbf --no-rustup-override --skip-tools-install --tools-version v1.58 \
    --sbf-out-dir "$TMP" -- --locked >&2)
cp "$TMP/demo_hook.so" "$OUT/demo_hook.so"
echo "built $OUT/demo_hook.so"

# CPI forwarder fixture program (single flavor).
(cd "$ROOT/programs/demo-forwarder" && \
  PATH="$PT/rust/bin:$PATH" RUSTC="$PT/rust/bin/rustc" \
  cargo-build-sbf --no-rustup-override --skip-tools-install --tools-version v1.58 \
    --sbf-out-dir "$TMP" -- --locked >&2)
cp "$TMP/demo_forwarder.so" "$OUT/demo_forwarder.so"
echo "built $OUT/demo_forwarder.so"

for flavor in faulty corrected; do
  set --
  [ "$flavor" != faulty ] || set -- --features faulty
  (cd "$ROOT/programs/demo-share-ledger" && \
    PATH="$PT/rust/bin:$PATH" RUSTC="$PT/rust/bin/rustc" \
    cargo-build-sbf --no-rustup-override --skip-tools-install --tools-version v1.58 \
      --sbf-out-dir "$TMP" "$@" -- --locked >&2)
  cp "$TMP/demo_share_ledger.so" "$OUT/demo_share_ledger_$flavor.so"
  echo "built $OUT/demo_share_ledger_$flavor.so"
done

python3 "$ROOT/scripts/verify-programs.py" "$OUT" --write-manifest
