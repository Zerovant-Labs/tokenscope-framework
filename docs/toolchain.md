# Framework toolchain and fixtures

| Tool | Version |
| --- | --- |
| Rust, Cargo, rustfmt and Clippy | [Rust 1.99.0](../rust-toolchain.toml) |
| SBF build driver | `cargo install cargo-build-sbf --version 4.5.0 --locked` |
| Solana SBF compiler and linker | [Anza platform-tools v1.58](https://github.com/anza-xyz/platform-tools/releases/expanded_assets/v1.58) |
| Fixture checksum verification | Python 3.11 or later |

Download the platform-tools release asset for your host and verify its
published SHA-256 before extracting it. The [Linux CI workflow](../.github/workflows/ci.yml)
pins the Linux x86-64 SHA-256. Extract the asset into
`~/.cache/solana/v1.58/platform-tools` so it contains `rust/bin/rustc`,
or set `TOKENSCOPE_PLATFORM_TOOLS` to the extraction directory. Put the
pinned build driver's directory first in `PATH` if the Solana CLI installation
supplies an older driver.

## Fixture output contract

```sh
./scripts/build-programs.sh
export TOKENSCOPE_PROGRAM_DIR="$PWD/target/sbf-programs"
python3 scripts/verify-programs.py "$TOKENSCOPE_PROGRAM_DIR"
```

The script defaults to `target/sbf-programs` under the Framework checkout.
Set `TOKENSCOPE_PROGRAM_DIR` before building to select another output
directory. Tests and consumers can use the same directory by exporting that
variable. Required tests fail when a fixture is absent.

The driver uses each fixture's checked-in lockfile and strips build paths
through its default remapping behavior. The script verifies the six ELF bytes
against the checked-in [SHA-256 manifest](../fixtures/SHA256SUMS) and emits
its verified copy alongside the ELFs. Consumers verify against the manifest
from the same pinned Framework revision. A changed fixture hash requires a
separate review of the source and toolchain inputs.

The four existing release fixtures are the two escrow flavors, transfer hook
and CPI forwarder. The two share-ledger builds belong to local test
verification. Build outputs and generated keypairs stay out of Git.

The [Anchor demonstration](../demo/README.md) has its own lockfile. Run
`./scripts/build-anchor-demo.sh` to build the test-only ELF and copy the
matching IDL to `target/demo`. Set `TOKENSCOPE_DEMO_DIR` to redirect the output.
Both files are verified using the pinned manifest for
[macOS arm64](../fixtures/anchor-darwin-arm64.SHA256SUMS) or
[Linux x86-64](../fixtures/anchor-linux-x86_64.SHA256SUMS).
The build driver installs the selected manifest as `ANCHOR_SHA256SUMS`.
The platform-tools standard library embeds a host-specific source path in
this ELF. The IDL digest is shared by both hosts.
The [TokenScope product toolchain guide](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/toolchain.md)
covers installation and distribution checks.

## S14 defensive verification

Framework verifies bounded saved-evidence import, kind and schema rejection,
legacy round trips, trace and profile parsing, archive access, and checksum
validation. The isolated read-only regression starts a child with an empty
environment and a private temporary working directory. It reads the
synthetic redacted control and rejects an oversized local document. Import
and rendering retain the saved bytes and run without SBF fixtures.

The stable fuzz-target tests exercise the checked-in seeds and deterministic
mutations, including the existing engine-backed cases with checksum-verified
local fixtures. They supplement the hosted fuzz smoke test. Per-adapter
timing, CPU and memory collection boundaries are defined in the resource
contract. Service sandboxing, request authorization and external enforcement
belong to Master. [Resource measurements](benchmarks.md#observation-1-v1-resource-measurements) · [Fuzz controls](../fuzz/README.md)

## Installer and host audit scope

Framework installs `cargo-build-sbf` and the CI audit tool at their pinned
tool versions. Their own installer diagnostics follow their separate lock
graphs. Scope Framework host warnings to its checked-in `Cargo.lock`,
detached fuzz and Anchor warnings to those locks, and composed product
warnings to the Master lock. [Current host dispositions](dependency-review.md#r13--stable-host-warnings-and-tool-installation)

## E11 deterministic evidence controls

The two owned corpus controls have immutable input bytes and expected outcomes.
`e11_controls_serialize_repeatably` runs each case twice and compares the
complete serialized campaign bytes on one host. With
`TOKENSCOPE_CONTROL_DIR` set it saves the raw and comparison JSON, exact
compiler and host details, the Cargo lock digest, runtime package versions,
scenario IDs, loaded ELF fingerprints and outcomes. The controls use the
default local engine, with opt-in resource timing disabled.

For comparison across hosts, the comparison JSON blanks only the recorded
host OS and architecture inside the environment. The raw artifact retains
these fields. A differing control, toolchain revision, lock, ELF digest or
runtime version is a scope mismatch. Host identity explains an expected raw
difference and remains available in the raw evidence and receipt.

## V14 verification of saved controls

Set `TOKENSCOPE_CONTROL_REFERENCE` and `TOKENSCOPE_CONTROL_DIR` to two captured
E11 directories, then run `v14_verifies_saved_control_receipts` in the core
acceptance suite. The verifier checks exact identity before comparing bytes,
and derives comparison JSON again from the original campaign. A same-host
pair must also match the complete raw bytes. The verifier accepts recorded
macOS arm64 and Linux x86-64 host identities for this control.

Two independent captures were compared locally on Darwin arm64. A synthetic
pair tests the handling of host metadata and rejects counterexamples with
mismatched runtime identity or modified comparison bytes. The synthetic pair
is a verifier regression and carries no Linux execution evidence. The local
Docker daemon was unavailable.
