#!/bin/sh
# Local verification that matches what CI checks, so a change is verified once, before it is pushed.
#
#   scripts/verify-local.sh fast [--base REF]   changed, staged and untracked files against REF
#                                               (default origin/main): fmt, clippy and tests for the
#                                               affected crates only, widening to the workspace
#                                               when a root, fixture, program or script input changed
#   scripts/verify-local.sh full                the whole workspace, as the CI `framework` job runs it
#   scripts/verify-local.sh tools [--install]   report the pinned tools; install only with --install
#   scripts/verify-local.sh install-hook        opt in to a pre-push hook that runs `fast`
#   scripts/verify-local.sh uninstall-hook      remove that hook (only if this script wrote it)
#
# Nothing here installs anything or writes a git hook unless you ask. It reuses installed tools.
# Batch related changes into one push. Documentation-only changes need no Rust verification.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
MODE=${1:-fast}
[ $# -gt 0 ] && shift
BASE=origin/main
INSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --base) BASE=${2:?--base needs a ref}; shift 2 ;;
    --install) INSTALL=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
MARK="# tokenscope-framework verify-local hook"

need_toolchain() {
  want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
  have=$(rustc --version | cut -d' ' -f2)
  if [ "$want" != "$have" ]; then
    echo "rustc $have is active but rust-toolchain.toml pins $want (run: scripts/verify-local.sh tools)" >&2
    exit 2
  fi
}

fixtures() {
  if [ ! -d target/sbf-programs ] || [ -z "$(ls target/sbf-programs 2>/dev/null)" ]; then
    echo "building the SBF fixtures (needs cargo-build-sbf and the platform tools)"
    ./scripts/build-programs.sh
  fi
}

case "$MODE" in
  tools)
    want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
    echo "pinned rust: $want, active: $(rustc --version)"
    for t in rustfmt clippy-driver cargo-build-sbf cargo-audit; do
      if command -v "$t" >/dev/null 2>&1; then echo "found   $t"; else echo "missing $t"; fi
    done
    if [ "$INSTALL" = 1 ]; then
      rustup toolchain list | grep -q "^$want" || rustup toolchain install "$want" --profile minimal --component rustfmt,clippy
      command -v cargo-build-sbf >/dev/null 2>&1 || cargo install cargo-build-sbf --version 4.5.0 --locked
      command -v cargo-audit >/dev/null 2>&1 || cargo install cargo-audit --version 0.23.0 --locked
      echo "Solana platform-tools v1.58 are installed by CI with a pinned checksum; see docs/toolchain.md for the local steps."
    else
      echo "nothing installed. Re-run with --install to install what is missing."
    fi
    ;;
  fast)
    need_toolchain
    out=$(python3 scripts/ci-affected.py --local --base "$BASE")
    echo "$out"
    scope=$(echo "$out" | sed -n 's/^scope=//p')
    crates=$(echo "$out" | sed -n 's/^crates=//p')
    fuzz=$(echo "$out" | sed -n 's/^fuzz=//p')
    case "$scope" in
      none) python3 scripts/export-claims.py --check; echo "no Rust input changed: nothing more to verify"; exit 0 ;;
      crates) pkgs=$(printf -- '-p %s ' $crates) ;;
      *) pkgs=--workspace ;;
    esac
    fixtures
    python3 scripts/export-claims.py --check
    cargo fmt --all -- --check
    # shellcheck disable=SC2086
    cargo clippy --locked $pkgs --all-targets -- -D warnings
    # shellcheck disable=SC2086
    cargo test --locked $pkgs
    if [ "$fuzz" = true ]; then
      echo "fuzz critical path touched: running the fuzz smoke test"
      ./scripts/fuzz.sh parse_scenario 30
    fi
    echo "verify-local fast: passed"
    ;;
  full)
    need_toolchain
    fixtures
    ./scripts/build-programs.sh
    python3 scripts/export-claims.py --check
    cargo fmt --all -- --check
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo build --locked --workspace
    cargo test --locked --workspace
    cargo test --locked -p tokenscope-executor --features sbf-coverage --test ext_memo_transfer
    ./scripts/fuzz.sh parse_scenario 30
    echo "verify-local full: passed"
    ;;
  install-hook)
    hook=$(git rev-parse --git-path hooks/pre-push)
    if [ -e "$hook" ] && ! grep -qF "$MARK" "$hook"; then
      echo "a different pre-push hook exists at $hook; not overwriting it" >&2
      exit 1
    fi
    mkdir -p "$(dirname "$hook")"
    printf '#!/bin/sh\n%s\nexec "$(git rev-parse --show-toplevel)/scripts/verify-local.sh" fast\n' "$MARK" > "$hook"
    chmod +x "$hook"
    echo "installed $hook (bypass once with: git push --no-verify)"
    ;;
  uninstall-hook)
    hook=$(git rev-parse --git-path hooks/pre-push)
    if [ -e "$hook" ] && grep -qF "$MARK" "$hook"; then rm "$hook"; echo "removed $hook"; else echo "no hook written by this script"; fi
    ;;
  *) echo "usage: scripts/verify-local.sh fast|full|tools|install-hook|uninstall-hook" >&2; exit 2 ;;
esac
