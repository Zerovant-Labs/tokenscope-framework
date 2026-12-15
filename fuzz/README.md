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
