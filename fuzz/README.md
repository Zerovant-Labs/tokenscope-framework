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
| AddressSanitizer on a nightly compiler | None installed here | None | **Unverified.** No nightly toolchain was available. The script's enabled path and `cargo +nightly fuzz` have not been run on any host |

Seed corpus for this run: 24 files, SHA-256 of the sorted file digests
`ca70148b62bb286bb1f7abee12dc28560109c596d9d3570606952a28187fad0f`. The script reads the committed seeds and writes new
inputs to a scratch directory.

Reading the results: the stable run shows that the parser body survives about a million mutated inputs under
SanitizerCoverage with debug assertions on. It does not show absence of memory errors that AddressSanitizer would catch.
Safe Rust and the pinned parser dependencies reduce that class of defect, but this record does not measure it. Any
sanitizer claim stays unverified until a supported configuration has run.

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

Date 2026-12-15. This section records what a supported AddressSanitizer run needs, what was checked on this host and
what stays unverified. No sanitizer run took place.

| Check | Result |
|---|---|
| Pinned compiler: [`rust-toolchain.toml`](../rust-toolchain.toml) and CI use Rust 1.99.0 stable | AddressSanitizer is not available there. `rustc -Zsanitizer=address` and `cargo fuzz build parse_scenario` both fail with "the option `Z` is only accepted on the nightly compiler" |
| Installed toolchains | 1.84.0, 1.93.1, 1.98.0, 1.98.1, 1.99.0 and stable. No nightly |
| `cargo-fuzz` | 0.13.2 is installed. It adds `-Zsanitizer=address`, so it needs a nightly compiler |
| `scripts/fuzz.sh` with `TOKENSCOPE_FUZZ_SANITIZER=address` | Exits 3 with "unverified" on this setup. Its enabled path has not run |
| Host | aarch64-apple-darwin. Upstream support for AddressSanitizer on this target was not checked against a toolchain here |
| Fuzz dependency lock | [`fuzz/Cargo.lock`](Cargo.lock) is detached and pins `libfuzzer-sys` 0.4.13. [R12](../docs/dependency-review.md#r12--detached-dependency-scopes) reviewed it, and the Dalek 4.1.3 advisory still applies to it |

### Requirements for a supported run

1. A nightly compiler selected by an exact dated version, recorded with the result. It sits outside the pinned
   Rust 1.99.0 toolchain, so installing it is a decision for the repository lead, not part of a routine run.
2. A host the compiler lists as supporting AddressSanitizer. Record `rustc -vV` and the host triple.
3. The detached `fuzz/Cargo.lock` with `--locked`, and no change to `Cargo.lock` or the product lock.
4. For `replay_scenario` with the `engine` feature on nightly, set `--cfg curve25519_dalek_backend="serial"`, as
   described in the dependency review, because the AVX-512 backend in Dalek 4.1.3 is affected.
5. The same bounded procedure as V12 with the `fuzz-config:` record showing `sanitizer=address`.
6. Treat every other configuration as unverified: a stable compiler, an unlisted host, or a toolchain whose
   sanitizer runtime fails to link.

Decision: the sustained sanitizer run is not authorized or run here. The stable SanitizerCoverage results in V12 stand
for what they measure and say nothing about memory errors an AddressSanitizer run would find. Do not describe the
first-party targets as sanitizer-verified until a run records the configuration above.
