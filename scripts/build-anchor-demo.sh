#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PT="${TOKENSCOPE_PLATFORM_TOOLS:-$HOME/.cache/solana/v1.58/platform-tools}"
OUT="${TOKENSCOPE_DEMO_DIR:-$ROOT/target/demo}"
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
(cd "$ROOT/demo/escrow-anchor/programs/escrow" &&
  PATH="$PT/rust/bin:$PATH" RUSTC="$PT/rust/bin/rustc" \
  cargo-build-sbf --no-rustup-override --skip-tools-install --tools-version v1.58 \
    --sbf-out-dir "$TMP" -- --locked >&2)
cp "$ROOT/demo/escrow-anchor/idl.json" "$TMP/escrow-idl.json"
python3 "$ROOT/scripts/verify-programs.py" "$TMP" --anchor-demo --write-manifest
cp "$TMP/escrow.so" "$TMP/escrow-idl.json" "$TMP/ANCHOR_SHA256SUMS" "$OUT/"
