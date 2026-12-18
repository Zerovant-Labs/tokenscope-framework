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
through its default remapping behavior. The script verifies the eleven ELF bytes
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

## E12 runtime control matrix

The pinned build is Rust 1.99.0 at
`b940084d7eb6a299eb4bfeb8e34901bc051e7ac4`, Mollusk 0.16.2,
Solana program runtime and SVM feature-set 4.3.2, and SBPF 0.23.0. The
control used the default debug-profile engine and the locked graph at SHA-256
`c61b81beb96f0809336b50bf4fd9b6c3238ea6c5bf13df22ed85c47d7e652e69`.
The E11 receipt includes the exact scenario IDs and loaded ELF hashes for
both controls.

| Runtime and host | Owned control | Expected | Observed |
| --- | --- | --- | --- |
| Pinned graph, Darwin 27.3 arm64 | Corrected corpus case | Pass | Pass in both independent captures. Canonical SHA-256 `a65f3a26551010e64c77951fcdd4529649984a806ff298351c8e4ebfd01a02d4`. |
| Pinned graph, Darwin 27.3 arm64 | Vulnerable corpus case | Invariant violation | Invariant violation in both independent captures. Canonical SHA-256 `e105bab7bb2984844a85cc70d848c974145132d592940165cf29ccbb7b0542f5`. |
| Pinned graph, hosted Ubuntu 24.04 x86-64 | Corrected corpus case | Pass | Pass in [run 49481748025](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49481748025) at `6cb6062`. Canonical SHA-256 `a65f3a26551010e64c77951fcdd4529649984a806ff298351c8e4ebfd01a02d4`, equal to Darwin. |
| Pinned graph, hosted Ubuntu 24.04 x86-64 | Vulnerable corpus case | Invariant violation | Invariant violation in the same run. Canonical SHA-256 `e105bab7bb2984844a85cc70d848c974145132d592940165cf29ccbb7b0542f5`, equal to Darwin. |
| Other Mollusk, compiler or feature-set revisions | Corrected and vulnerable cases | Same declared case expectations | Unmeasured. |
| Local Agave validator 3.1.11 (a different runtime from the pinned graph) | Validator fidelity control | Separate transaction-level expectations | Fee, signature and blockhash differences recorded in [E13 validator fidelity control](architecture.md#e13-validator-fidelity-control). Other runtime pairs are unmeasured. |

The Ubuntu rows record the E11 and E12 hosted capture of 2026-12-15, which this table omitted when first published.
Raw JSON differs from Darwin only in `host_os` and `host_arch`. The Ubuntu raw SHA-256 digests are
`1802ebe1c1b86ace644596472dccdd54bfae161ca8c3c640986d8467a53cf42e` (corrected) and
`9707726955a3269267a70689c531b427bd5746fcf48975e7a630244790c86e64` (vulnerable). The V14 verifier also passed
against the saved Darwin and downloaded Ubuntu directories ([PR #12](https://github.com/Zerovant-Labs/tokenscope-framework/pull/12)).
The local Agave control used Agave 3.1.11 (`f3d3324c`), a different runtime from the pinned graph.

Linux CI captures these controls during its existing workspace test command
and retains the small synthetic receipt and campaign JSON as
`framework-runtime-controls-linux-x86_64`. To compare with an independent
capture, use V14 and retain the job and artifact identity. A green workflow
reports execution for its own host and runtime. Cross-host parity requires
verified matching captures. [Workflow](../.github/workflows/ci.yml) · [Local control expectations](specifications/property-evidence.md#local-controls-and-limits)

## Token-2022 extension evidence scope

The extension inventory, composition matrix and their dated evidence are in
[Supported Token-2022 behavior](supported-extensions.md#version-platform-and-feature-scope-d10).
Fixture-dependent extension tests (CPI forwarder, transfer hook and the round 3 composition) fail unless the SBF
fixtures were built and verified as described above. A local run without them is not evidence for those rows.
The pinned Token-2022 ELF predates `spl-token-2022-interface` 3.1.2, so interface rules newer than the ELF can
disagree with the runtime. Treat each disagreement as inconclusive in the support page until an observation resolves it.

The [versioned support matrix](supported-extensions.md#versioned-support-matrix-v15) records the evidence state per
extension for this exact identity. Notes for reproducing it:

* The fixture-dependent tests need Anza platform-tools v1.58 for `scripts/build-programs.sh`. A host without it
  runs the other extension suites and reports the fixture-dependent tests as failed on the missing ELF. Those
  failures are an environment limit, not a behavior result. The 2026-12-16 local run on Darwin arm64 had
  no platform-tools, so 26 fixture-dependent tests (`ext_cpi_forwarder` 13, `ext_transfer_hook` 12 and the
  round 3 composition test 1) were not exercised.
* Time-dependent extension tests (interest accrual and scheduled UI-amount multipliers) need an exact clock.
  `Harness::advance_clock` warps the slot, and the Mollusk warp resets the clock to its default before the
  seconds are added. Its seconds argument therefore acts as an absolute timestamp. The tests set the clock
  through a helper that asserts the resulting timestamp.
* A realloc that leaves an account below its rent-exempt minimum panics in Mollusk's rent check instead of
  returning a program error. Metadata and group tests fund the mint for its new size first, and the
  under-funded case is not exercised as a denial.

## Sanitizer toolchain policy

Framework pins Rust 1.99.0 stable for every build, test and CI job. AddressSanitizer needs a nightly compiler, which
is outside that pin. A sanitizer run therefore needs a separately recorded nightly version, a supported host and the
detached `fuzz/Cargo.lock`, and it never changes the product lock. On the pinned stable compiler `scripts/fuzz.sh` reports
a sanitizer request as unverified and exits 3 without running. A recorded AddressSanitizer run on aarch64-apple-darwin
with `nightly-2026-12-15`, its isolated installation steps and its limits are in the
[fuzzing guide](../fuzz/README.md#compatible-sanitizer-setup-v13). The hosted CI smoke test remains a 30 second stable
SanitizerCoverage run without a sanitizer.

## Local verification and CI job selection

Verify once locally, then push once. `scripts/verify-local.sh` runs the same checks as CI:

| Command | What it runs |
|---|---|
| `scripts/verify-local.sh fast [--base REF]` | fmt, clippy and tests for the crates changed since `REF` (default `origin/main`), their staged and untracked files included, and every crate that depends on them. Any root, fixture, program, script, workflow, toolchain or dependency input widens it to the workspace |
| `scripts/verify-local.sh full` | The CI `framework` job: fmt, clippy, build, workspace tests, the `sbf-coverage` test and the fuzz smoke test |
| `scripts/verify-local.sh tools [--install]` | Reports the pinned tools. Installs only what is missing, and only with `--install` |
| `scripts/verify-local.sh install-hook` | Opt in to a pre-push hook that runs `fast`. Never installed automatically, never overwrites another hook |

CI selects jobs from the change. The classifier and the affected-crate script run from the base branch, so a change
cannot narrow its own verification. Anything uncertain runs everything, and the required `gate` fails when a job that
was needed did not succeed.

| Change | Jobs |
|---|---|
| Documentation no source reads | `classify`, `gate` |
| A push to `main` of a tree whose pull request already passed `gate` | `classify`, `gate` |
| Crate source only | `classify`, `framework` (fmt, clippy and tests for the changed crates and their dependents), `gate` |
| `tokenscope-model`, `fuzz/`, `scripts/fuzz.sh`, fuzz harness, root manifest or lock | the above plus the fuzz smoke test (critical path) |
| Fixtures, programs, scripts, `.cargo/`, workflows, or a root input | `framework` for the whole workspace |
| Any `Cargo.toml`, `Cargo.lock`, toolchain file, `.cargo/`, `.github/` or `scripts/ci-*` change | the above plus `audit` |
| Weekly schedule | `audit`, every fuzz target, and a refresh of the tool caches |

`cargo-build-sbf`, the Solana platform tools and `cargo-audit` have separate caches keyed only by their pinned
version or checksum. Pull requests restore them and never write them. Only runs on `main` save. The platform
tools are used from a cache only when it records the pinned archive checksum, and are otherwise downloaded and
verified as before.

## Claims export

`docs/claims.json` is the machine-readable form of [supported-extensions.md](supported-extensions.md) and
[pilot-claims.md](pilot-claims.md): every table of the first and every section of the second, with the links each
cites. It is generated and adds nothing the documents do not say. After editing either document run
`python3 scripts/export-claims.py` and commit the result. `python3 scripts/export-claims.py --check` fails when
the file disagrees with the documents. The `classify` job and `verify-local.sh` both run it.
