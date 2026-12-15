# Evaluate Framework results and benchmarks

This guide states how to compare Framework measurements and how to read an evaluation claim. It covers approved
local workloads only: owned synthetic fixtures, the checked-in corpus controls and the fixture-free
[benchmark regression mode](../benchmarks.md#e20-compute-and-performance-regression-policy). It does not
cover external targets, discovery of unknown vulnerabilities or any statement about a program TokenScope has not run.

## What an evaluation can claim

| Claim type | Supported by | Not supported |
|---|---|---|
| A property held, was violated or was inapplicable | The saved scoped evidence for the named property version and run. [PROPERTY-1](../specifications/property-evidence.md) | A safety score, or coverage of properties no one declared |
| A scoped compatibility result | A PROFILE-1 declaration, its [issuer policy profile](../specifications/compatibility-profile.md#issuer-policy-profiles-x27) and matching evidence | Certification, a Solana standard or behavior outside the declared scope |
| Extension behavior | A [supported-extensions row](../supported-extensions.md#extension-inventory-x25) and the test it cites, for the pinned identity | Behavior of another ELF, extension or combination |
| Performance | Receipts that pass the [comparability rules](../benchmarks.md#v22-comparability-of-benchmark-receipts) | Speed on another host, or any figure from a single run |
| Reproducibility | Equal canonical bytes from the same control on the declared runtimes. [Determinism controls](../toolchain.md#e11-deterministic-evidence-controls) | Equality across untested hosts or revisions |

Keep these states separate in every report: held, violated, inapplicable, missing, unknown, untested, unsupported
and inconclusive. Do not merge them into one pass or fail. Say what was not measured.

## Compare only equivalent workloads

Two measurements compare when they share the following. If any item differs, report the pair as incomparable and
stop.

1. **Workload identity.** The same named workload, inputs, seed and sample counts. A scenario is identified by its
   saved bytes or digest, not by its label.
2. **Runner identity.** The same OS, architecture, CPU model and logical CPU count. Do not compare a laptop with a
   shared VM or a hosted runner.
3. **Runtime identity.** The same rustc, build profile, `Cargo.lock` digest, Token-2022 ELF hash and fixture hashes.
4. **Correctness first.** Each timed workload passes its functional check before timing. A faster result that
   fails its check is a failure.
5. **Repeated samples.** Several rounds, a stated statistic and a recorded noise estimate. A single timing carries no
   conclusion.

Compute units are exact for a pinned runtime. Compare them for equality. Timings need tolerance and noise handling.
Use the E20 policy values and do not invent new thresholds per change.

## Procedure

1. Record the runner and runtime identity before measuring.
2. Run the correctness controls: the corpus controls and the targeted tests for the area you changed.
3. Take a baseline with at least three independent processes. Keep the exact CU values and the range of central timings.
4. Make the change. Rerun on the same runner and build profile.
5. Compare with the harness verdict: unchanged, within tolerance, regressed, inconclusive or incomparable.
6. Report the identities, sample counts, noise and the verdict. State the workloads and runners left unmeasured.

```sh
# Fixture-free regression workloads and baseline lines
cargo run --release -p tokenscope-core --example bench -- --regression

# Compare a later run with a saved baseline on the same runner
TOKENSCOPE_BENCH_BASELINE=baseline.txt \
  cargo run --release -p tokenscope-core --example bench -- --regression
```

The full historical benchmark needs the SBF fixtures from `scripts/build-programs.sh`. It is a description of one
host, not a regression gate.

## Interpreting results

* A regression verdict names a workload on a runner. It does not locate the cause. Bisect with the same procedure.
* An inconclusive result due to noise needs a quieter rerun. Do not lower the noise limit or widen the tolerance
  to obtain a verdict.
* An incomparable result needs a fresh baseline on the new runner. Never convert between runners.
* A resource figure from [OBSERVATION-1](../benchmarks.md#observation-1-v1-resource-measurements) states its collection
  boundary. Do not treat it as an enforced limit. Master owns limits.
* A held property, a verified profile or a supported extension row describes the evaluated scope only. Do not
  describe it as universal security assurance, and do not describe an absence of findings as a proof of absence.

## Limits

The evaluation covers owned local fixtures and controls. It does not assess external targets, and it does not
discover vulnerabilities autonomously. Coverage and denominators are not established unless a record says so. No
measured coverage figure is implied by this guide.
