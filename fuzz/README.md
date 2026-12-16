# Fuzzing

Targets (`fuzz/fuzz_targets/`), each a thin libFuzzer wrapper around a body in
`crates/tokenscope-fuzz-harness`:

| Target | Component | Input | Checks |
|---|---|---|---|
| `parse_scenario` | scenario parser | bytes as JSON | accepted input validates, round-trips, stable ID |
| `parse_finding` | finding parser | JSON | validates, round-trips |
| `parse_campaign` | campaign parser + report rendering | JSON | report consistent with campaign; JSON/text render; round-trips |
| `parse_corpus_case` | corpus-case parser | JSON | validates, round-trips |
| `evaluate_trace` | invariant engine on arbitrary traces | JSON trace | no panic; findings only from violations |
| `shrink_scenario` | shrinker | JSON scenario + synthetic predicate | result valid, satisfies predicate, never larger |
| `reference_model_scenario` | `TokenReferenceModel` (`tokenscope-model`) | JSON scenario | balance bounds, fee ceiling, atomic rollback |
| `replay_scenario` | real SVM execution (`--features engine`) | JSON scenario | outcome self-consistent |

Seeds are real engine output (`cargo run -p tokenscope-fuzz-harness --example make_seeds`) plus
regression inputs found by fuzzing (`regression-*.json`).

## Running

* Standard (nightly): `cargo +nightly fuzz run <target>` from the repository root.
* Stable compiler (what was used here, since nightly was not installable in the sandbox):
  `scripts/fuzz.sh <target> [seconds]`. It builds with the same SanitizerCoverage flags
  `cargo fuzz` uses, **without AddressSanitizer** (nightly only), and runs libFuzzer.

For `replay_scenario`, use the stable runner below. For nightly builds with
the `engine` feature, select Dalek's serial backend with the Rust compiler flag
`--cfg curve25519_dalek_backend="serial"`. RustSec identifies the nightly
AVX-512 backend in the pinned Dalek 4.1.3 graph as affected.
[Dependency review](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/dependency-review.md#dependency-audit)

## Is this coverage-guided?

Yes for the parser, shrinker and invariant targets: libFuzzer reads SanitizerCoverage edge counters
and trace-compare data from the instrumented binary and uses them to select and mutate inputs
(visible as growing `cov:` / `ft:` / `corp:` in its output). It is **not** a claim about the escrow
programs themselves: no target fuzzes the on-chain code, and `scenarios::generate_guided` is
guided by *input-space* dimensions, not code coverage.

## Results actually obtained (stable compiler, no ASan, 1 vCPU, short runs)

| Target | Seconds | Executions | Edge cov (start -> end) | Corpus (start -> end) | Crashes |
|---|---|---|---|---|---|
| `parse_scenario` | 40 | 9,590,969 | 705 -> 2,291 | 23 -> 2,673 | 0 |
| `parse_finding` | 30 | 5,183,507 | 522 -> 2,291 | 6 -> 2,668 | 0 |
| `parse_campaign` | 30 | 2,442,987 | 1,229 -> 3,481 | 1 -> 2,451 | 0 |
| `parse_corpus_case` | 30 | 6,757,629 | 464 -> 1,951 | 2 -> 2,605 | 0 |
| `evaluate_trace` (after fix) | 75 | 7,918,816 | 720 -> 2,427 | 5 -> 2,959 | 0 |
| `shrink_scenario` | 30 | 7,314,932 | 539 -> 2,014 | 22 -> 2,653 | 0 |

These are minutes, not hours; they show the targets work and found one bug, not that the
components are free of bugs.

**Bug found:** the first `evaluate_trace` run crashed after ~98 thousand executions: `evaluate`
returned each step's self-reported `index` and `findings` used it to index the step list, so a
trace whose `index` fields did not match positions panicked (`index out of bounds`). Fixed by using
the step position and bounds-checked lookup; the crashing input is committed as
`corpus/evaluate_trace/regression-step-index-out-of-bounds.json` with unit tests.

The original runs above omitted `replay_scenario`. During T08, all eight wrappers
built with the detached lockfile, Rust 1.99.0, and SanitizerCoverage flags on
macOS arm64. Each completed 100 runs with `-seed=7` and no crashes. The replay
wrapper exercised the host SVM path and local fixture scenarios. These are
short smoke runs without AddressSanitizer. SBF instruction coverage was
outside the measurement.

Use `scripts/fuzz.sh replay_scenario 1` for a short stable replay smoke run
with the built SBF fixtures available. The runner selects the `engine`
feature required by replay and builds against the detached lockfile.

## Sanitizer verification (Q18)

Date 2026-12-15. Inputs are first-party parser and model bodies only. No on-chain program or external target was fuzzed.

`scripts/fuzz.sh` now prints a `fuzz-config:` record before each run: target, duration, compiler, host, sanitizer, seed,
seed-corpus file count and digest. `TOKENSCOPE_FUZZ_SEED` fixes libFuzzer's `-seed`. `TOKENSCOPE_FUZZ_SANITIZER=address`
requests AddressSanitizer. The script probes the compiler first. If the compiler or host rejects `-Zsanitizer=address`,
it prints `unverified: ...` and exits 3. It never falls back to an unsanitized run after the request.

| Configuration | Compiler | Host | Result |
|---|---|---|---|
| SanitizerCoverage only (`sanitizer=none`), `parse_scenario`, 20 s, seed 7 | rustc 1.99.0 (`b940084d7`) stable | aarch64-apple-darwin | Completed. 1,007,814 executions in 21 s, edge coverage 2,003, 24 seed files to a 1,662-entry corpus, no crash or artifact |
| AddressSanitizer requested, `parse_scenario` | rustc 1.99.0 stable | aarch64-apple-darwin | **Unverified.** The compiler rejects `-Zsanitizer=address` (stable). The script exited 3 before building |
| AddressSanitizer on a nightly compiler, 2026-12-15 | None installed then | None | **Unverified** at that date. No nightly toolchain was available |
| AddressSanitizer, all eight wrappers, 2026-12-17 | rustc 1.102.0-nightly (`995a63205`) | aarch64-apple-darwin | Completed. See [the sanitizer run](#compatible-sanitizer-setup-v13) |

Seed corpus for this run: 24 files, SHA-256 of the sorted file digests
`ca70148b62bb286bb1f7abee12dc28560109c596d9d3570606952a28187fad0f`. The script reads the committed seeds and writes new
inputs to a scratch directory.

Reading the results: the 2026-12-15 stable run shows that the parser body survives about a million mutated inputs under
SanitizerCoverage with debug assertions on. It says nothing about memory errors. AddressSanitizer evidence is the
2026-12-17 run below and applies only to the configuration recorded there.

The probe behind the script's "unverified" result used to write to `/dev/null`. `rustc` creates temporary files beside
its output, so the probe failed with any compiler on macOS, including a nightly one. It now writes to a temporary
directory. The stable result above is unchanged: stable still rejects the sanitizer and exits 3.

## Sustained first-party run (V12)

Date 2026-12-15. All eight wrappers in the table at the top, each for 60 s through `scripts/fuzz.sh` with
`TOKENSCOPE_FUZZ_SEED=7`, in sequence on one host: aarch64-apple-darwin, rustc 1.99.0 (`b940084d7`) stable, detached
`fuzz/Cargo.lock`, SanitizerCoverage without AddressSanitizer, `-max_len=65536`. The approved input corpus is the
committed seed corpus under `fuzz/corpus/<target>/`, which the script only reads. `replay_scenario` ran with the built
SBF fixtures and the `engine` feature.

| Target | Seed files (digest prefix) | Executions | Edge cov (start -> end) | Corpus (start -> end) | Peak RSS | Crashes |
|---|---|---:|---|---|---:|---:|
| `parse_scenario` | 24 (`ca70148b62bb`) | 3,065,294 | 715 -> 2,167 | 23 -> 2,284 | 33 MB | 0 |
| `parse_finding` | 8 (`24178da00b97`) | 2,869,333 | 510 -> 2,192 | 6 -> 2,369 | 34 MB | 0 |
| `parse_campaign` | 1 (`58e1eac5986e`) | 2,345,940 | 1,341 -> 3,682 | 1 -> 2,528 | 58 MB | 0 |
| `parse_corpus_case` | 2 (`d7feac84b00a`) | 3,098,395 | 481 -> 1,901 | 2 -> 2,270 | 33 MB | 0 |
| `evaluate_trace` | 6 (`2341dc2667d0`) | 2,884,072 | 773 -> 2,304 | 5 -> 2,283 | 37 MB | 0 |
| `shrink_scenario` | 24 (`ca70148b62bb`) | 3,087,696 | 553 -> 1,944 | 21 -> 2,265 | 33 MB | 0 |
| `reference_model_scenario` | 24 (`ca70148b62bb`) | 3,100,558 | 426 -> 1,810 | 20 -> 2,189 | 33 MB | 0 |
| `replay_scenario` | 6 (`f4990098a8a7`) | 736,831 | 3,583 -> 4,704 | 6 -> 1,445 | 48 MB | 0 |

The `fuzz-config:` line of each run records the full corpus digest. A fixed seed repeats the mutation order, but a
time-bounded run stops at a different execution count each time, so the figures describe this run and are not
reproducible to the execution. Each run left `fuzz/artifacts/<target>/` without a crash file.

Deterministic regression follow-up, with no libFuzzer or sanitizer involved: `cargo test -p tokenscope-fuzz-harness`
(5 tests, all passed) runs every committed seed and regression input through the same target bodies. A future crash
becomes a `regression-*.json` file in the target's corpus and a unit test, as for the earlier `evaluate_trace` finding.

Scope and limits: 8 minutes of fuzzing, about 21 million executions in total, on first-party parser, shrinker,
invariant and reference-model bodies plus the real-SVM replay body. The SVM replay body exercises only the checked-in
fixture scenarios. It does not fuzz on-chain program code, reach SBF instruction-level coverage or use AddressSanitizer
(see [Sanitizer verification](#sanitizer-verification-q18)). A run with no crash shows no finding in this bounded run and
makes no claim that the components are free of defects. An earlier pass over six of the targets ran with an older
script revision that lacked the seed and configuration record, so I discarded it and reran those targets.

## Compatible sanitizer setup (V13)

Date 2026-12-17. AddressSanitizer ran on all eight wrappers. Inputs are the committed seed corpus and mutations of it.
No on-chain program code or external target was instrumented or fuzzed.

### Configuration

| Item | Value |
|---|---|
| Source | Framework `50425c1d1cfd5f2bbed8545c1249974d32f16942` with the probe fix in `scripts/fuzz.sh` |
| Compiler | rustc 1.102.0-nightly, `995a63205eff9820d50bcdd66137a222c8f67cc2` (toolchain `nightly-2026-12-15`, LLVM 23.1.7), `rust-src` |
| Host and target | aarch64-apple-darwin, macOS 27.3 |
| Sanitizer | `-Zsanitizer=address` with the SanitizerCoverage flags and `-Cdebug-assertions` set by the script |
| Standard library | Rebuilt and instrumented with `CARGO_UNSTABLE_BUILD_STD=std,panic_unwind` |
| Dalek backend | `serial`, as emitted by the `curve25519-dalek` build script on this target |
| Lock | Detached `fuzz/Cargo.lock`, `--locked`, SHA-256 `fadbe0ac24d2bda6e96cbdb36ac1cac67d22214c5e4c4e727b2e2ca208b1e570` |
| Runtime options | `ASAN_OPTIONS` unset. Leak detection is not listed as supported on this target and was not enabled |
| `cargo-fuzz` | 0.13.2. `cargo fuzz build parse_scenario` succeeds with this nightly; the runs below used `scripts/fuzz.sh` |

The [Rust sanitizer documentation](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html) lists
AddressSanitizer for aarch64-apple-darwin, and the
[cargo-fuzz setup guide](https://rust-fuzz.github.io/book/cargo-fuzz/setup.html) requires a nightly compiler.

Instrumentation checks: each fuzz binary links the ASan runtime library and contains `__asan_` symbols. A separate
control program with a deliberate one-byte heap over-read, built with the same compiler and flag, was stopped with
`heap-buffer-overflow`.

### Results

A 10 second smoke run of every wrapper (without the rebuilt standard library) completed first. The sustained run then
repeated the V12 procedure: 60 s per wrapper, seed 7, `-max_len=65536`, in sequence.

| Target | Seed files / bytes (digest prefix) | Executions | Edge cov (start -> end) | Corpus (end) | Peak RSS | Crashes and ASan reports |
|---|---|---:|---|---:|---:|---:|
| `parse_scenario` | 24 / 9,760 (`ca70148b62bb`) | 923,201 | 1,306 -> 3,252 | 1,876 | 721 MB | 0 |
| `parse_finding` | 8 / 18,766 (`24178da00b97`) | 884,125 | 1,168 -> 3,236 | 1,761 | 620 MB | 0 |
| `parse_campaign` | 1 / 27,669 (`58e1eac5986e`) | 636,684 | 2,595 -> 5,302 | 1,864 | 673 MB | 0 |
| `parse_corpus_case` | 2 / 1,246 (`d7feac84b00a`) | 914,427 | 1,037 -> 2,937 | 1,694 | 759 MB | 0 |
| `evaluate_trace` | 6 / 21,211 (`2341dc2667d0`) | 800,482 | 1,618 -> 3,684 | 1,822 | 718 MB | 0 |
| `shrink_scenario` | 24 / 9,760 (`ca70148b62bb`) | 846,966 | 938 -> 2,914 | 1,873 | 687 MB | 0 |
| `reference_model_scenario` | 24 / 9,760 (`ca70148b62bb`) | 894,488 | 799 -> 2,821 | 1,821 | 776 MB | 0 |
| `replay_scenario` | 6 / 2,047 (`f4990098a8a7`) | 285,716 | 7,469 -> 9,040 | 1,284 | 502 MB | 0 |

Total: 6,186,089 executions. Edge counts and execution rates are not comparable with V12, because instrumentation
differs. `replay_scenario` ran with the `engine` feature and SBF fixtures that passed `scripts/verify-programs.py`.

### Reproducing

Run from the repository root. The two `export` lines for `RUSTUP_HOME` and `CARGO_HOME` keep the nightly toolchain out
of the normal installation; `rustup` must already be on `PATH`.

```sh
export RUSTUP_HOME="$(mktemp -d)" CARGO_HOME="$(mktemp -d)"
rustup toolchain install nightly-2026-12-15 --profile minimal --component rust-src --no-self-update
export RUSTUP_TOOLCHAIN=nightly-2026-12-15
export CARGO_UNSTABLE_BUILD_STD=std,panic_unwind
export TOKENSCOPE_FUZZ_SANITIZER=address TOKENSCOPE_FUZZ_SEED=7
export TOKENSCOPE_PROGRAM_DIR="$PWD/target/sbf-programs"  # replay_scenario only
for t in parse_scenario parse_finding parse_campaign parse_corpus_case \
         evaluate_trace shrink_scenario reference_model_scenario replay_scenario; do
  scripts/fuzz.sh "$t" 60 || break
done
```

### Dependency policy

`Cargo.lock`, `fuzz/Cargo.lock`, `rust-toolchain.toml` and the workspace manifests are unchanged. The CI `audit` job
passed on the source revision, including its review of the detached fuzz lock. `cargo audit` was not rerun locally. The
Dalek 4.1.3 and unmaintained-package findings recorded in
[R12](../docs/dependency-review.md#r12--detached-dependency-scopes) still apply.

### Limits

This is about eight minutes of fuzzing on one host and one compiler. A clean run makes no claim that the components
are free of memory errors. On-chain SBF code, native code compiled by build scripts, leak detection and every other
host, including x86-64 Linux, remain unverified. CI still runs stable without a sanitizer. A run with a different
compiler or host needs its own record.
