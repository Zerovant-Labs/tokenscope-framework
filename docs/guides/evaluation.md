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

## Accuracy evaluation of the divergence detector (Q24)

Dataset: [`fixtures/evaluation/labels.json`](../../fixtures/evaluation/labels.json), `q24-escrow-conformance` revision 1,
SHA-256 `453e2efa7079c64416575579658b9e2df6296110271259adaac22f7a2e26e187`. It is an owned, synthetic control corpus
with no third-party or consented data. Each item stores its full scenario, the escrow it runs on, a label and a rationale.

**Detector under evaluation.** A *divergence*: the real Mollusk escrow run differs from the independent
`TokenReferenceModel` in any step's success or rejection status, any step's resulting snapshot, the initial snapshot or
the atomic rollback of a failed step. A divergence predicts `deviates`. No divergence predicts `conforms`. The test is
`q24_labeled_control_dataset_measures_the_divergence_detector` in
[`reference_differential.rs`](../../crates/tokenscope-adapter/tests/reference_differential.rs).

**Labels.** 36 scenarios run on both owned escrows, giving 72 items. An item is `deviates` only when it runs the vulnerable
escrow and contains a deposit that should succeed on a mint whose fee for that amount is above zero, because that escrow
credits the nominal amount instead of the amount received. Every other item is `conforms`, including all 36 corrected-escrow
items. The rule and the scenario construction set the labels. No detector output set them.

**Scope.** The two demo escrows, one mint per scenario, a transfer fee of 0 to 100%, and the Pausable, default-frozen,
PermanentDelegate and TransferHook extensions, CPI Guard, freeze and thaw, delegates, and the five rejected-action kinds.
Nothing else is covered.

### Measured result

Date 2026-12-15, macOS arm64, the pinned Token-2022 ELF.

| | Labeled deviates | Labeled conforms | Total |
|---|---:|---:|---:|
| Predicted deviates | 17 (true positive) | 0 (false positive) | 17 |
| Predicted conforms | 0 (false negative) | 55 (true negative) | 55 |
| Denominator | 17 | 55 | 72 |

| Rate | Observed | 95% Wilson interval |
|---|---|---|
| Sensitivity (true positives of labeled deviates) | 17 of 17 | 0.816 to 1.000 |
| Specificity (true negatives of labeled conforms) | 55 of 55 | 0.935 to 1.000 |
| False-positive rate | 0 of 55 | 0.000 to 0.065 |
| False-negative rate | 0 of 17 | 0.000 to 0.184 |

Zero observed errors do not make the error rate zero. With these denominators, the rates could still be as high as
6.5% and 18.4%.

**Controls.** Flipping every label turns all 72 items into errors, so the evaluation can fail. A reference check of the
Wilson implementation passes on 0/55, 17/17 and 0/0.

### Classification limits

* The labels and the model both come from the same written specification, and one author labeled the items. This measures
  agreement with the specification and is not independent adjudication of correctness.
* Only one deviation class (nominal crediting under a fee) exists in the positives. The result says nothing about
  other defect classes, other programs or target-agnostic generic checks.
* Items are fixed and small. They are not a random sample of programs or scenarios, so the intervals describe these 72 items
  only. They do not describe accuracy in general.
* The evaluation measures the divergence detector. It does not measure invariant findings (`INV-*`) or the report's finding
  classification. The adapter test crate has no dependency on the invariant registry, and adding one is outside this task's
  file claim. Finding-level accuracy is unmeasured by this Q24 measurement; it is measured separately in
  [finding and report accuracy](#finding-and-report-accuracy-q24-and-v20).
* The corrected escrow is labeled `conforms` everywhere. A true defect in it on these scenarios would appear as a false
  positive, so a zero count is evidence only for the listed scenarios.

## Acceptance of the Q24 dataset (V20)

Date 2026-12-15. Accepted object: dataset `q24-escrow-conformance` revision 1, SHA-256
`453e2efa7079c64416575579658b9e2df6296110271259adaac22f7a2e26e187`, at Q24 checkpoint `0b7470b`. The measured result,
denominators and intervals above cite this same file and revision. A changed byte makes a new revision that needs its own
measurement.

Independent checks of the labels, run with a separate script that reads only the JSON and does not run any detector:

| Check | Result |
|---|---|
| Items, unique IDs | 72, all unique, in 36 scenario pairs |
| Counts by flavor and label | corrected conforms 36, vulnerable conforms 19, vulnerable deviates 17 |
| Paired scenarios identical apart from the target | 36 of 36 |
| Each scenario targets the escrow named by its flavor | 72 of 72 |
| Each `deviates` item runs the vulnerable escrow with a deposit and a fee mint with a nonzero cap | 17 of 17. No rule violation |
| Each corrected item is `conforms` | 36 of 36 |
| Hard negatives: vulnerable items with a fee mint and a deposit that the scenario blocks (insufficient balance, pause, default freeze, frozen source, hook mint, CPI Guard) | 6, all labeled `conforms` |

Error classification used by the evaluation: a **false positive** is an item labeled `conforms` where the detector reports a
divergence. A **false negative** is an item labeled `deviates` with no divergence. Setup or run failures abort the test
and are not counted as either. The measured result has 0 false positives of 55 and 0 false negatives of 17, with the
intervals shown above.

Not accepted by this verification: any statement about invariant findings, other defect classes, other programs or
real-world prevalence. Whether the blocked deposits really are rejected is not read from labels. The detector's agreement
on those 6 hard negatives is one of the measured results. The accepted claim is limited to "on these 72 owned controls the
divergence detector made no error, with the stated uncertainty".

Rerun: `cargo test -p tokenscope-adapter --test reference_differential q24`. The repository lead decides acceptance. M04 was
not executed. The lead decides whether the new fixture counts as a composed input.

## Finding and report accuracy (Q24 and V20)

Date 2026-12-17, macOS arm64, Rust 1.99.0, the pinned Token-2022 ELF and built escrow fixtures. The divergence result
above is unchanged and is a separate layer: a divergence from the reference model is not the same claim as an invariant
violation. The evaluation is the `finding_accuracy` module in
[`acceptance.rs`](../../crates/tokenscope-core/tests/acceptance.rs). It runs the real engine with the 13-invariant
extended registry and builds the real report.

### Expected outcomes

[`derive_findings_labels.py`](../../fixtures/evaluation/derive_findings_labels.py) writes
[`findings-labels.tsv`](../../fixtures/evaluation/findings-labels.tsv): for every step of the 72 Q24 items, whether it
succeeds and whether each invariant is held, violated or inapplicable, then the expected findings, their state deltas,
the run outcome and the number of expected rejections. The script implements the rules in
[invariants.md](../invariants.md) and each scenario's construction. It reads the scenarios, not the Q24 labels, the
engine or any output. [`invariant-cases.tsv`](../../fixtures/evaluation/invariant-cases.tsv) holds 52 hand-written
single-step cases, two violated, one held and one inapplicable for each invariant.

Both sets were committed (`8e377af`, as JSON) before the engine was first compared with them. They were later rewritten
as TSV, checked field by field against that commit, so the Rust test needs no new dependency. No label, expectation or
invariant was changed after the first run.

The labels are not independent adjudication. One author wrote them from the same specification the invariants
implement, and had read the registry and finding-construction code, including which state fields a finding carries.

### Results

A positive is a `violated` verdict or a reported finding. Intervals are 95% Wilson.

| Layer | Unit and denominator | TP | FP | FN | TN | Sensitivity | Specificity |
|---|---|---:|---:|---:|---:|---|---|
| Invariant verdicts | 126 steps x 13 = 1,638 | 48 | 0 | 0 | 1,590 | 0.926 to 1.000 | 0.998 to 1.000 |
| Reported findings | 72 items x 13 = 936 | 43 | 0 | 0 | 893 | 0.918 to 1.000 | 0.996 to 1.000 |
| Synthetic cases | 52 cases | 26 | 0 | 0 | 26 | 0.871 to 1.000 | 0.871 to 1.000 |

Verdict classes agree on all 1,638 step verdicts (352 held, 48 violated, 1,238 inapplicable), so of the 400 applicable
verdicts none is wrong. Most negatives are inapplicable steps, which makes the pooled specificity easy to overstate.

Required-property evidence was declared for every invariant at every step and at one position past the end. The
recorded ledger and the counts published by the report's property catalog match: 352 held, 48 violated, 1,238
inapplicable and 936 missing.

The report was scored separately for each escrow target:

| Report item | Agreement |
|---|---|
| Run outcome | 72 of 72 (38 pass, 20 invariant violation, 14 execution failure) |
| Findings in the JSON report | 43 of 43, none extra |
| State deltas of each finding (labels, before and after values) | 43 of 43 exact |
| Expected-rejection counts | 72 of 72 |
| Finding IDs present in text, Markdown and SARIF | All. SARIF result count equals the finding count |
| JUnit failures | Equal the violating runs |

### Per invariant

Step verdicts on the real engine. A violated count of zero means the real-engine sensitivity is **unmeasured**.

| Invariant | Held | Violated | Inapplicable | Sensitivity on real runs | Synthetic violated cases detected |
|---|---:|---:|---:|---|---|
| ACCT | 30 | 18 | 78 | 18 of 18 | 2 of 2 |
| SOLV | 70 | 22 | 34 | 22 of 22 | 2 of 2 |
| ZERO | 48 | 4 | 74 | 4 of 4 | 2 of 2 |
| CUST | 84 | 2 | 40 | 2 of 2 | 2 of 2 |
| DILUT | 6 | 2 | 118 | 2 of 2 | 2 of 2 |
| ATOM | 34 | 0 | 92 | Unmeasured | 2 of 2 |
| CONS | 48 | 0 | 78 | Unmeasured | 2 of 2 |
| AUTH | 18 | 0 | 108 | Unmeasured | 2 of 2 |
| SYMM | 4 | 0 | 122 | Unmeasured | 2 of 2 |
| PAUSE | 2 | 0 | 124 | Unmeasured | 2 of 2 |
| FREEZE | 4 | 0 | 122 | Unmeasured | 2 of 2 |
| CPI | 2 | 0 | 124 | Unmeasured | 2 of 2 |
| HOOK | 2 | 0 | 124 | Unmeasured | 2 of 2 |

With two positives, a sensitivity of 2 of 2 has a 95% interval of 0.342 to 1.000.

### Negative controls

The test fails the scoring deliberately: an evaluator that never reports `INV-ACCT-001` yields two false negatives; one
that always reports it yields two false positives; an altered delta is counted as wrong evidence; a dropped finding is a
false negative and an invented one a false positive.

### Limits

* The data is synthetic and the items are not independent: 36 scenarios run on two escrows, and 13 invariants share each
  step. The intervals describe these cases and are narrower than independent observations would justify.
* Agreement shows the implementation matches this reading of the specification. It cannot show the specification is
  right.
* On the two demo escrows, real-engine detection is measured only for ACCT, SOLV, ZERO, CUST and DILUT. The
  [faulty-escrow layer](#real-engine-positives-from-faulty-escrows-q24-and-v20) adds real defective programs for every
  invariant except ATOM, with the small samples stated there.
* Only the escrow observation model is covered. Generic targets, batch checks, AutoScan, the opt-in LIFE, GOV, RECON and
  PRIV invariants, severity, finding prose, the redacted report and programs other than the two demo escrows are not.
* The counts were measured on one host (macOS arm64). Linux execution is observed but not measured: the CI `framework` job runs
  `cargo test --locked --workspace` on ubuntu-24.04, and in the run for PR #42 (GitHub Actions run 50224441060, Rust 1.99.0,
  2026-12-18) the three `finding_accuracy` tests and both Q24 divergence tests passed. That log shows pass or fail only, not the
  counts, so the counts in this guide remain macOS arm64 measurements. Configured coverage is not execution: on PR #41 the
  `framework` job was skipped, and a docs-only change skips it again.

Reproduced 2026-12-18 on the same host and toolchain (macOS arm64, Rust 1.99.0): the divergence test (17/0/0/55) and the three
`finding_accuracy` tests gave identical counts, and regenerating the expectations left `findings-labels.tsv` unchanged. Only these
targeted tests were run, not the full suite.

## Real-engine positives from faulty escrows (Q24 and V20)

Date 2026-12-18, macOS arm64, Rust 1.99.0. The two demo escrows have one defect, nominal crediting, so eight invariants
had no real-engine violation. This layer runs real defective programs through the same engine, extended registry and
report generator. It is a separate layer from the 72-item results above and does not change them.

**Programs.** [`programs/demo-escrow-faults`](../../programs/demo-escrow-faults) is the corrected escrow plus one defect
per build. They are test-only, never registered as targets and pinned in [`fixtures/SHA256SUMS`](../../fixtures/SHA256SUMS).
The six existing ELF hashes are unchanged. The test stages each faulty ELF under the vulnerable escrow's file name in a
private directory, so the adapter and the target list are untouched.

| Build | Defect | Violated invariants expected |
|---|---|---|
| `fault-unbacked` | Deposit records the amount and never moves the tokens | ACCT, SOLV, CONS, ZERO, and PAUSE, FREEZE, CPI or HOOK where the deposit should have been blocked |
| `fault-open-withdraw` | Withdraw does not check the depositor | AUTH, CUST |
| `fault-partial-clear` | Withdraw pays the whole record and clears half of it | SOLV, DILUT, SYMM |
| `fault-unbacked-withdraw` | Withdraw clears the record and pays nothing | ZERO, and PAUSE where the withdrawal should have been blocked |
| `fault-reinit` | An initialized escrow can be initialized again | AUTH |

**Expectations.** [`fault-scenarios.json`](../../fixtures/evaluation/fault-scenarios.json) holds 21 scenarios.
`derive_findings_labels.py --faults` writes [`fault-labels.tsv`](../../fixtures/evaluation/fault-labels.tsv). The same
author wrote them from the same specification, and the first 15 were committed (`47e219b`) and the last 6 (`ba32d21`) before the engine first ran on a
faulty program. No expectation was changed after the first run, and the first run had no disagreement. Rerun:
`cargo test -p tokenscope-core --test acceptance q24_faulty -- --nocapture`, with the fixtures built.

### Results

| Layer | Unit and denominator | TP | FP | FN | TN | Sensitivity | Specificity |
|---|---|---:|---:|---:|---:|---|---|
| Invariant verdicts | 39 steps x 13 = 507 | 52 | 0 | 0 | 455 | 0.931 to 1.000 | 0.992 to 1.000 |
| Reported findings | 21 items x 13 = 273 | 52 | 0 | 0 | 221 | 0.931 to 1.000 | 0.983 to 1.000 |

Verdict classes agree on all 507 step verdicts (104 held, 52 violated, 351 inapplicable). Report outcomes agree on 21 of 21
(17 invariant violation, 4 pass), expected-rejection counts on 21 of 21 and the state deltas of all 52 findings exactly.

| Invariant | Violated steps | Sensitivity on real runs | 95% Wilson |
|---|---:|---|---|
| ACCT | 7 | 7 of 7 | 0.646 to 1.000 |
| SOLV | 11 | 11 of 11 | 0.741 to 1.000 |
| CONS | 7 | 7 of 7 | 0.646 to 1.000 |
| ZERO | 9 | 9 of 9 | 0.701 to 1.000 |
| DILUT | 4 | 4 of 4 | 0.510 to 1.000 |
| SYMM | 3 | 3 of 3 | 0.439 to 1.000 |
| AUTH | 4 | 4 of 4 | 0.510 to 1.000 |
| CUST | 2 | 2 of 2 | 0.342 to 1.000 |
| PAUSE | 2 | 2 of 2 | 0.342 to 1.000 |
| FREEZE | 1 | 1 of 1 | 0.207 to 1.000 |
| CPI | 1 | 1 of 1 | 0.207 to 1.000 |
| HOOK | 1 | 1 of 1 | 0.207 to 1.000 |
| ATOM | 0 | Unmeasured | |

Control: every item expected to violate was rerun on the corrected escrow, and none reproduced the expected set of
findings, so the faulty programs are what the evaluation detects.

### Combined real-engine coverage

Counting the 72 demo-escrow items and these 15 items, 12 of 13 invariants have a real violated step. The smallest
samples are one violated step each for FREEZE, CPI and HOOK, and two for PAUSE and CUST. ATOM has none, and it is
structurally unmeasurable in this execution model, not merely unsampled.

### Limits

* The data is synthetic and tiny. One violated step gives an interval of 0.207 to 1.000, which does not support a
  claim of high sensitivity. The numbers show the detectors fire on these defects.
* ATOM is unmeasured on real runs and cannot be measured this way. The SVM rolls back a failed instruction, so no program
  can make a failed step change state. Its predicate is tested only on the hand-built cases above.
* PAUSE, FREEZE, CPI and HOOK are enforced by Token-2022, so only a defect that skips the token program can violate them.
  PAUSE now has two such defects (deposit and withdraw), and AUTH two (open withdraw and re-initialization). FREEZE, CPI and
  HOOK still rest on the unbacked deposit alone, and all of these defects are variations of one idea. None of this supports
  a claim of statistical independence or of accuracy beyond these programs.
* The three faulty ELF hashes first pinned in #44 changed when the two new builds were added, because the source lines moved.
  They are test-only and the manifest was updated in the same change.
* The faulty programs and the expectations share one author and one specification. Agreement shows consistency with
  this reading, not that the specification is right.
* Only the escrow observation model and the 15 listed scenarios are covered. Linux results are observed only as pass or
  fail in CI, not as counts.

Rerun: `cargo test -p tokenscope-core --test acceptance finding_accuracy -- --nocapture` with built fixtures, and
`python3 -I fixtures/evaluation/derive_findings_labels.py` to regenerate the expectations.

## Strategy comparison and coverage-informed selection (Q25, Q16)

> Implements **REPLACEMENT PROPOSALS** adopted by the owner's delegate (Q25 low to medium confidence, Q16 low to
> medium). The original briefs were not found. Results are scoped to the owned fixtures named below.

### Q25: seeded, guided and stateful strategies

`crates/tokenscope-core/tests/strategy_comparison.rs` runs each existing generator with an equal budget (24 scenarios
per seed, seeds 1, 2 and 3, 72 per strategy) against the vulnerable escrow and, for the false-positive check, the
corrected escrow. A scenario's label comes from the dataset rule in `fixtures/evaluation/labels.json`, evaluated with the
independent reference model, not from the detector. The test first checks that this rule reproduces all 72 dataset
labels. The recorded table is `fixtures/evaluation/strategy-comparison.tsv`, and a changed result fails the test.

| Strategy | Distinct | Labeled deviating | Detected | Detected but not labeled | First detection (index) | Invariants with a verdict |
|---|---|---|---|---|---|---|
| seeded | 72 | 51 | 51 | 0 | 0 | 8 |
| guided | 72 | 7 | 7 | 0 | 12 | 13 |
| stateful | 72 | 18 | 18 | 0 | 2 | 11 |

Reading: every labeled deviation was detected and nothing unlabeled was flagged, on the vulnerable escrow and on the
corrected one, for all three strategies. The strategies differ in what they reach. The seeded generator produces the most
deviating scenarios, because fee-bearing deposits are common in it. The guided generator reaches the most invariants
(13), because it selects for new dimension cells instead of for deviations. This does not rank the strategies for finding
unknown defects: the labeled defect is one construction, the sample is three seeds, and the guided strategy's low count
is the cost of de-duplicating cells. Rerun: `TOKENSCOPE_UPDATE_STRATEGY_TABLE=1 cargo test -p tokenscope-core --test strategy_comparison`
rewrites the table and a change is a new measurement.

### Q16: coverage-informed selection

Coverage is a harness-level observation and the engine does not carry it (Q15 decision), so
`q16_*` in `crates/tokenscope-executor/tests/ext_memo_transfer.rs` (feature `sbf-coverage`, needs
`scripts/build-programs.sh`) drives a coverage-collecting harness directly. It ranks 15 fixed memo inputs to the bundled SPL
Memo program by new executed instruction locations.

* Greedy selection of 4 inputs covers 1,670 locations, the first 4 in generation order cover 1,261, and all 15 cover 1,674.
* Unavailable coverage (a harness without collection), truncated coverage (a limit hit), or any one such candidate keeps the
  generation order and reports `GenerationOrder { unusable }`. Complete and partial evidence is never mixed in one ranking.

Scope: one program ELF and fixed inputs. It says nothing about the escrows or hook, selects nothing in the engine, and
changes no default. It measures location coverage only, not defect detection.
