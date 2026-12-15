# Benchmarks

This page records two experiments. The historical benchmark harness measured
single-worker costs on a shared Linux VM. The later T12 experiment measured
one and four workers on the macOS arm64 CLI. Each section describes its own
workload, build profile, and sample method.

## Historical single-worker benchmarks

### How to reproduce

```sh
./scripts/build-programs.sh                                         # once
cargo run --release -p tokenscope-core --example bench              # optimized
cargo run           -p tokenscope-core --example bench              # dev profile (unoptimized)
```

The [benchmark harness](../crates/tokenscope-core/examples/bench.rs) runs one
untimed warm-up followed by `n` timed iterations on one thread. It reports wall
time as minimum, median, mean, p95, and maximum, with throughput derived from
the median. These historical samples record timing and throughput. Peak RSS
was collected for the later CLI experiment.

### Startup, compilation and steady state are separate

* **Compilation** is not in any timing. Measured on this VM: the optimized build of the CLI and
  the bench (`cargo build --release -p tokenscope-core --example bench -p tokenscope-cli`, all
  dependencies included, cold) took about **350 s wall time** over two tool invocations
  (including a short idle gap); a cold dev build of the dependency tree took about 3 minutes
  earlier in this project.
* **SVM startup** (`Harness::new()`) is timed on its own and is paid once per scenario.
* **Steady state** is a single instruction on an already-built harness
  (`TransferChecked with fee`).
* Every `run_scenario`/campaign number includes the full per-scenario startup and setup.

### Results: optimized (release profile, debug assertions off)

#### Environment

- date (UTC): 2026-10-30T10:02:34Z
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz x 1 logical cpu(s), avx2 (as reported by /proc/cpuinfo)
- memory: 3995 MB
- os: Linux 6.18.44-fc-v185
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- profile: release (optimized, debug assertions off)
- method: 1 untimed warm-up call, then n timed iterations; single thread; wall-clock

#### SVM startup and steady-state execution (executor level)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| Harness::new() (Mollusk + system + Token-2022) |   30 |   3006.898 |   3671.850 |   3702.219 |   4307.646 |   4535.235 |        272.3 |
| load_program (escrow ELF, ~14 KB)              |   30 |     61.561 |     66.626 |     79.263 |    126.398 |    205.855 |      15009.2 |
| fresh harness + fee mint + 2 token accounts + mint_to |   30 |   2969.126 |   3225.493 |   3986.487 |   5207.439 |   7093.353 |        310.0 |
| TransferChecked with fee (steady state, 1 ix)  | 2000 |     43.416 |     57.813 |     70.463 |    162.564 |    344.564 |      17297.1 |

#### Scenario generation (pure CPU, no SVM)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| generate(1000 random fee scenarios)            |   50 |    238.307 |    272.562 |    274.694 |    320.281 |    338.731 |    3668890.0 |
| generate_extended(1000 extension scenarios)    |   50 |    360.186 |    408.042 |    410.357 |    453.890 |    485.906 |    2450728.1 |
| generate_guided(50 of ~300 candidates)         |   20 |  33744.895 |  34781.378 |  34657.602 |  35334.938 |  35389.696 |       1437.6 |

#### Invariant evaluation (pure CPU)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| evaluate(trace of 5 steps) x 6 invariants      | 5000 |      0.861 |      1.259 |      1.325 |      1.370 |     77.346 |     794281.2 |
| findings(scenario, trace, evaluations)         | 5000 |      6.295 |      8.071 |      8.924 |     12.909 |    126.977 |     123900.4 |

#### Scenario execution, replay, shrinking and campaigns (real SVM)

| benchmark                                      |    n |     min ms |  median ms |    mean ms |     p95 ms |     max ms | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| run_scenario control-no-fee                    |   30 |      6.965 |      7.343 |      7.323 |      7.911 |      7.930 |        136.2 |
| run_scenario fee-2pct-deposit                  |   30 |      6.856 |      7.572 |      7.671 |      8.377 |      8.435 |        132.1 |
| run_scenario fee-2pct-deposit-withdraw         |   30 |      7.125 |      7.468 |      7.424 |      7.879 |      8.331 |        133.9 |
| run_scenario noisy (5 actions, fee)            |   30 |      5.666 |      5.959 |      6.411 |      8.137 |      8.446 |        167.8 |
| replay_finding (re-execute + compare)          |   30 |      5.573 |      5.790 |      5.952 |      6.627 |      8.549 |        172.7 |
| minimize noisy finding (21 executions)         |    5 |    109.788 |    112.944 |    113.471 |    118.228 |    118.228 |        185.9 |
| run_campaign core suite (14 scenarios)         |    5 |     53.470 |     54.224 |     54.038 |     54.565 |     54.565 |        258.2 |
| run_campaign extension suite (10 scenarios)    |    5 |     40.041 |     40.786 |     40.651 |     40.971 |     40.971 |        245.2 |
| run_campaign 50 generated scenarios            |    3 |    191.903 |    194.146 |    194.634 |    197.852 |    197.852 |        257.5 |
| render_json(campaign report)                   |  200 |      0.050 |      0.051 |      0.056 |      0.077 |      0.128 |      19497.4 |
| end to end: generate 20 + run + render JSON    |    3 |     80.255 |     82.342 |     81.746 |     82.641 |     82.641 |        242.9 |

#### Reading the optimized results

* The sampled scenarios took about 6–8 ms. SVM startup (`Harness::new()`)
  contributed about 3.7 ms. The steady-state `TransferChecked` measurement was
  about 58 µs with a prebuilt harness.
* Pure-CPU components are cheap: evaluating all six invariants over a 5-step trace takes about
  1.3 us, building findings about 8 us, generating 1,000 scenarios about 0.27-0.41 ms.
  `generate_guided` is the heavy generator (about 35 ms for 50 scenarios) because it scores
  candidates greedily.
* Replay (`replay_finding`) costs one scenario run (about 5.8 ms). Minimizing the noisy finding
  took 21 real executions in about 113 ms.
* Interpret the medians alongside the measured ranges for each workload on
  the shared VM.

### Results: dev profile (unoptimized, debug assertions on) - baseline verification

An earlier dev-profile run reported medians of 63.6, 66.4, and 69.8 ms for
the three single-scenario workloads. The remeasurement below reports the
sample ranges for the same profile on the shared VM.

#### Environment

- date (UTC): 2026-10-30T09:55:36Z
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz x 1 logical cpu(s), avx2 (as reported by /proc/cpuinfo)
- memory: 3995 MB
- os: Linux 6.18.44-fc-v185
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- profile: dev (unoptimized, debug assertions on)
- method: 1 untimed warm-up call, then n timed iterations; single thread; wall-clock

#### SVM startup and steady-state execution (executor level)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| Harness::new() (Mollusk + system + Token-2022) |   30 |  32442.827 |  34146.645 |  36184.787 |  46777.771 |  54535.640 |         29.3 |
| load_program (escrow ELF, ~14 KB)              |   30 |    752.763 |    809.271 |    832.396 |    910.697 |   1063.070 |       1235.7 |
| fresh harness + fee mint + 2 token accounts + mint_to |   30 |  42142.982 |  44357.550 |  46950.663 |  65281.739 |  80416.288 |         22.5 |
| TransferChecked with fee (steady state, 1 ix)  | 2000 |   1192.989 |   1343.169 |   1430.461 |   1992.998 |   7526.057 |        744.5 |

#### Scenario generation (pure CPU, no SVM)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| generate(1000 random fee scenarios)            |   50 |    380.003 |    402.898 |    403.318 |    445.953 |    467.228 |    2482017.8 |
| generate_extended(1000 extension scenarios)    |   50 |    512.510 |    554.240 |    573.639 |    704.520 |    918.811 |    1804272.5 |
| generate_guided(50 of ~300 candidates)         |   20 |  87517.327 |  97129.661 | 113945.716 | 155128.066 | 169416.433 |        514.8 |

#### Invariant evaluation (pure CPU)

| benchmark                                      |    n |     min us |  median us |    mean us |     p95 us |     max us | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| evaluate(trace of 5 steps) x 6 invariants      | 5000 |      1.805 |      1.884 |      2.482 |      2.853 |    952.771 |     530785.6 |
| findings(scenario, trace, evaluations)         | 5000 |     53.885 |     55.354 |     63.221 |     89.956 |    833.007 |      18065.5 |

#### Scenario execution, replay, shrinking and campaigns (real SVM)

| benchmark                                      |    n |     min ms |  median ms |    mean ms |     p95 ms |     max ms | items/s @med |
|------------------------------------------------|------|------------|------------|------------|------------|------------|--------------|
| run_scenario control-no-fee                    |   30 |     53.232 |     59.398 |     61.992 |     85.988 |     86.378 |         16.8 |
| run_scenario fee-2pct-deposit                  |   30 |     53.015 |     62.187 |     67.046 |     87.747 |     88.728 |         16.1 |
| run_scenario fee-2pct-deposit-withdraw         |   30 |     56.296 |     61.497 |     63.970 |     84.650 |     86.050 |         16.3 |
| run_scenario noisy (5 actions, fee)            |   30 |     58.876 |     63.756 |     67.024 |     90.092 |     90.527 |         15.7 |
| replay_finding (re-execute + compare)          |   30 |     57.756 |     64.761 |     66.298 |     82.720 |     87.126 |         15.4 |
| minimize noisy finding (21 executions)         |    5 |   1285.508 |   1444.077 |   1410.276 |   1471.103 |   1471.103 |         14.5 |
| run_campaign core suite (14 scenarios)         |    5 |    724.482 |    797.253 |    822.523 |    921.900 |    921.900 |         17.6 |
| run_campaign extension suite (10 scenarios)    |    5 |    650.785 |    732.673 |    715.542 |    756.883 |    756.883 |         13.6 |
| run_campaign 50 generated scenarios            |    3 |   3406.340 |   3797.491 |   3738.806 |   4012.588 |   4012.588 |         13.2 |
| render_json(campaign report)                   |  200 |      1.028 |      1.234 |      1.367 |      2.039 |      3.531 |        810.6 |
| end to end: generate 20 + run + render JSON    |    3 |   1217.842 |   1295.437 |   1302.352 |   1393.778 |   1393.778 |         15.4 |

### Limitations

- The historical runs used one shared VM with one logical CPU and the default
  release or dev build profile. Sample counts are shown with the timing rows.
- Slow workloads had few samples. The medians describe this host and this
  workload, with variability visible in the reported ranges.


## Local worker comparison

T12 used the dev-profile CLI on macOS 27.3 arm64 with Rust 1.99.0. Each trial
started a fresh process to run 50 generated scenarios on the corrected escrow
with seed 7 and the built-in suite disabled. The first trial for each worker
count was excluded, leaving three timed samples per configuration.

Wall time includes generation, execution, and artifact writes. The recorded
measurement used per-child Python timing and `getrusage`. Throughput is 50
scenarios divided by the median wall time. Peak RSS is the maximum of the three
measured child-process peaks for each worker count.

| Workers | Wall-time samples (s) | Median (s) | Scenarios per second | Peak RSS (bytes) |
|---|---|---:|---:|---:|
| 1 | 3.233, 3.238, 3.245 | 3.238 | 15.4 | 18,366,464 |
| 4 | 0.912, 0.914, 0.911 | 0.912 | 54.8 | 36,847,616 |

In a [TokenScope product checkout](https://github.com/Zerovant-Labs/tokenscope), build the CLI with
`cargo build -p tokenscope-cli --locked` and bootstrap its pinned SBF fixtures.
Set `jobs` to 1 or 4 and create a fresh output directory for each measured process.

```sh
jobs=4
sample_dir=$(mktemp -d)
target/debug/tokenscope run --target demo-escrow-corrected --no-suite \
  --count 50 --seed 7 --jobs "$jobs" --out "$sample_dir"
```

The measured campaign JSON matched byte for byte. The recorded debug
output on stderr predates the T13c CLI logging fix. Worker count remains an
opt-in CLI setting with a default of one. Three samples per configuration on
one host describe local throughput and peak memory for this workload.
[T12 evidence](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/development-status.md#checkpoint-23--t12-bounded-local-parallel-campaigns) · [T13c logging evidence](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/development-status.md#checkpoint-26--t13c-parallel-cli-diagnostics)

## E20 compute and performance regression policy

The regression mode of the [benchmark harness](../crates/tokenscope-core/examples/bench.rs) runs workloads that need
no SBF fixtures. It measures exact Token-2022 compute units and repeated-round timings. The historical sections above
remain single-host descriptions and are not regression baselines.

```sh
cargo run --release -p tokenscope-core --example bench -- --regression
# Save the "Baseline lines" block it prints, then compare a later run:
TOKENSCOPE_BENCH_BASELINE=path/to/baseline.txt \
  cargo run --release -p tokenscope-core --example bench -- --regression
```

`TOKENSCOPE_BENCH_ROUNDS` sets the rounds per timing workload (3 to 50, default 5). The exit status is 0 for no
regression or no baseline, 1 for a regression and 2 when the baseline is incomparable.

### Workloads and checks

| Workload | Measure | Correctness check before timing |
|---|---|---|
| `transfer_checked_with_fee_1000` | Compute units | The instruction succeeds and the destination holds 980 of the 1,000 transferred at 200 bp |
| `transfer_checked_no_fee_1000` | Compute units | The instruction succeeds and the destination holds 1,000 |
| `harness_new` | Wall time, 30 samples per round | None beyond construction |
| `transfer_checked_with_fee_steady_state` | Wall time, 2,000 samples per round | Same as the first row, on the prebuilt harness |
| `generate_1000_fee_scenarios`, `generate_extended_1000_scenarios` | Wall time, 50 samples per round | 1,000 scenarios, and two runs with the same seed are identical |

All workloads are local and synthetic, with no network access, external targets or live programs. Escrow-based
workloads need the SBF fixtures and are not part of this policy.

### Policy

| Rule | Value |
|---|---|
| Compute units | Exact. Any difference from the baseline is a change. An increase is a regression. A decrease needs a reviewed baseline update |
| Timing statistic | Median of the per-round medians. Warm-up call before the first round |
| Noise | Spread of the round medians (maximum minus minimum) divided by the central value, recorded with each baseline |
| Timing regression | Central value above the baseline by more than max(25%, 3 times the larger recorded noise) |
| Inconclusive | Current or baseline noise above 50%, in which case no timing verdict is given |
| Incomparable | The baseline runner identity differs: OS, architecture, CPU, logical CPUs, rustc or build profile. Rebaseline on the new runner. Never compare across runners |

A baseline records the runner identity, so it is not portable. Establish one per runner class with at least three
independent processes, and keep the CU values and the range of central values.

### Baseline for this runner

Date 2026-12-15. Runner: Darwin arm64, Apple M2, 8 logical CPUs, 16 GiB, rustc 1.99.0
(`b940084d7`), release profile, Token-2022 ELF `b2a7ce1e...612da4`. Three independent processes with 5 rounds each.

| Workload | Run 1 | Run 2 | Run 3 | Noise range |
|---|---:|---:|---:|---:|
| `transfer_checked_with_fee_1000` CU | 2,816 | 2,816 | 2,816 | exact |
| `transfer_checked_no_fee_1000` CU | 1,720 | 1,720 | 1,720 | exact |
| `harness_new` central us | 596.416 | 596.750 | 590.500 | 1.1% to 3.7% |
| `transfer_checked_with_fee_steady_state` central us | 38.792 | 40.167 | 40.041 | 1.8% to 2.3% |
| `generate_1000_fee_scenarios` central us | 119.125 | 119.209 | 117.792 | 3.9% to 6.4% |
| `generate_extended_1000_scenarios` central us | 154.833 | 154.500 | 156.041 | 0.5% to 1.6% |

The central values stayed within about 3.6% between runs, well inside the 25% tolerance floor. The values describe this
workload on this runner. They cover no other Token-2022 instruction, extension, program or host.

Not covered: the escrow and campaign paths, extension transfers (hook, fee harvest), multi-worker throughput, memory
and CPU time (see [OBSERVATION-1](#observation-1-v1-resource-measurements)), and any hosted runner. A hosted CI runner
needs its own baseline from repeated runs before it can gate a change. Master owns external limits and enforcement.

## V22 comparability of benchmark receipts

Accept an E20 receipt for comparison only when every row below matches. A mismatch makes the comparison
incomparable, not a pass or a failure. The harness enforces runner identity and exact compute units. A reviewer checks the
remaining rows from the receipt.

| Dimension | Comparable when | Enforced by |
|---|---|---|
| Workload | Same workload names, the same sample counts and the same correctness checks passed before timing | Fixed in the harness. A reviewer compares the names in the receipt |
| Hardware | Same OS, architecture, CPU model and logical CPU count | Runner identity in the baseline file |
| Runtime | Same rustc, build profile and Token-2022 ELF hash | Runner identity for rustc and profile. A reviewer compares the ELF hash and `Cargo.lock` |
| Repeated samples | At least 3 rounds, and noise at or below 50% in both receipts | The harness limits rounds to 3 or more and reports noise as inconclusive above 50% |
| Correctness | The destination balances (980 with fee, 1,000 without), deterministic generation and the expected compute units | Assertions before the first timed round |

Verification on 2026-12-15 used the E20 baseline from one run on the Darwin arm64 runner and the release build above.
Each control changes one baseline field and checks the verdict.

| Control | Expected | Observed |
|---|---|---|
| Unchanged baseline, new process | Exit 0. Compute units unchanged, timing within tolerance | Exit 0. Timing changes between -0.7% and +1.0% |
| Baseline with 2,800 instead of 2,816 compute units for the fee transfer | Exit 1. Compute unit change | Exit 1 |
| Baseline with another CPU model | Exit 2. Incomparable | Exit 2, with no verdict |
| Baseline with 20 us instead of 38.8 us for the steady-state transfer | Exit 1. Timing regression | Exit 1, +107.1% against a 25% tolerance |
| Baseline noise of 60% for one generation workload | Inconclusive for that workload only | Inconclusive (noise) for that workload, the others still judged |

In the fourth control the harness also reported `generate_1000_fee_scenarios` as inconclusive, because a single round
on this workstation spiked above 50% noise. The spike is real noise on a shared machine and is the reason for the
rule. It does not reflect a code change.

The E20 receipts are accepted for same-runner comparison only. They establish no performance claim for
another host, extension, program or build profile. Hosted CI runners need their own repeated-run baseline. A
composed input has not changed, so M04 is not required for this task.

## D11 benchmark and evaluation methodology

Report a benchmark in this order: runner identity, runtime identity, workload names with sample counts, the
correctness checks that passed, the statistic with its noise, and the verdict. Compare two reports only when
workload, hardware, runtime, repeated samples and correctness checks all match, as the
[V22 comparability rules](#v22-comparability-of-benchmark-receipts) require. The
[evaluation guide](guides/evaluation.md) covers claim types, the procedure and how to read each verdict.

| Section above | Role | Use as a regression baseline |
|---|---|---|
| Historical single-worker benchmarks | One shared Linux VM, one logical CPU, October 2026 | No. Runner and fixtures differ from current runs |
| Local worker comparison | One macOS arm64 CLI workload with three samples per worker count | No. Descriptive, from a product checkout |
| E20 regression policy | Fixture-free workloads with exact CU and noise handling | Yes, on a matching runner only |
| OBSERVATION-1 | Units and collection boundaries for resource fields | No. It defines measurements |

Equivalent workloads for parallel runs need the same seed, scenario count, target build and output location rules.
Fresh processes and an excluded first trial keep warm-up out of the samples. The worker comparison above follows
that rule, and its reproduction commands live in the product repository.

## Verification records

The [Framework CI workflow](../.github/workflows/ci.yml) records standalone tests.
The [release handoff](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/release-candidate.md) records archive, dependency, and
hosted candidate status.

## OBSERVATION-1 v1 resource measurements

The optional trace `resources` record carries one collection boundary and independently available values. Legacy traces without this record have unknown resource history. An explicit zero is an observed value.

| Field | Unit | Collection |
|---|---|---|
| `wall_time_ns` | Nanoseconds | Monotonic elapsed time around one adapter invocation, including setup and trace capture. |
| `user_cpu_time_ns`, `system_cpu_time_ns` | Nanoseconds | Child-process CPU accounting at exit when the host collector supplies it. |
| `peak_rss_bytes` | Bytes | Child-process peak resident memory at exit, normalized to bytes by the collector. |
| `output_bytes` | Bytes | At `adapter_run`, UTF-8 bytes of retained step log lines, excluding separators. At `child_process_exit`, the collector supplies the bytes it captured and documents the streams. |

`Engine::with_resource_observations` implements the adapter-run boundary. It captures wall time and retained log bytes. CPU and peak RSS are unavailable at this boundary, including when campaigns use concurrent workers. An adapter setup failure can leave the trace absent. Resource timing is opt-in so default serialized evidence remains deterministic. These observations describe a measured workload. Master O11 owns external limits and enforcement.

A single Darwin 27.3 arm64 process running the synthetic resource regression
recorded 41,764,791 ns elapsed, 2,163,000 ns user CPU, 3,473,000 ns system
CPU, 3,522,560 bytes peak RSS and 113 captured stdout bytes. The parent used
a monotonic clock, per-child `wait4` usage and the stdout file length. This
sample includes process startup and test output.
