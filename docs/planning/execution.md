# tokenscope-framework execution plan

Planning revision `TS-R2-7CB93BB6-P01` · 104 owned IDs · 25 proposed batches. [Verified source tree](https://github.com/Zerovant-Labs/tokenscope-framework/tree/e3e7ebfea92b641f6022a867dc7e0bd819cb0a27).

Own model, observations, contracts, fixtures and reports across the nine Framework crates. Inspect `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs` and `crates/tokenscope-adapter/src/generic_checks.rs` for the distinct campaign and batch semantics. Publish approved saved examples and artifact checksums for consumers. Master alone changes product FORMAT and deployment.

Use the repository planning index for the authoritative master register and operator runbook. Each card has one writer. The lead dispatches at most two first-level component workers across the entire project. Within a repository serialize active write claims. Batch numbers identify packets; prerequisites and owner decisions control release of each card.

## Interfaces and acceptance

**ARTIFACT-1 · Persisted campaigns, traces, findings, reports and corpus cases** (Existing schema_version 1). Readers check the artifact kind and its schema_version before interpreting the payload. A campaign contains target, seed and ordered RunRecord entries. A run may lack its trace on setup error. Report.runs contains summaries. Absent optional provenance or applicability remains unknown. Campaign and report IDs retain their existing meaning.

**PROPERTY-1 · Property evidence** (Proposed v1 under A02/Q04/Q06/Q23). Identify the producer namespace (campaign registry or batch check), property ID and version, scope, observation reference, expected outcome, recorded outcome and applicability reason. Keep required, observed, held, violated, inapplicable and missing evidence distinguishable. Existing has_applicable_verdicts is optional: true records at least one applicable verdict, false records none, absent records unknown history. Only required-property records can establish completeness.

**VIEW-1 · Saved evidence projection and sample pack** (Proposed v1 under Q22/A04/Q21/F01). Use distinct campaign, report and batch input kinds and reference original IDs. Encode exact integer quantities as base-10 strings in the display projection, including values above 2^53−1, with sign, units and scale where applicable. Preserve legacy raw input. Distinguish observed, absent, redacted and unavailable. Generic screens read StepObservation/raw fields. Import performs validation and rendering only. F01 supplies checksummed legacy, missing, exact-amount, campaign, report and batch examples.

**PROFILE-1 · Scoped compatibility profile** (Proposed v1 under A03/Q23/X25/X26/X27). Key by profile ID/version, target/binary identity, runtime, declared issuer policy, required properties, scope, exclusions and validity. Dispositions are verified, restricted, unsupported, untested, inconclusive or failed. SC01 observations do not certify behavior. Accept X28 only against the accepted profile and property catalog.

**PROVENANCE-1 · Evidence identity and comparison** (Proposed v1 under E14/E15/F02). Tie saved observations to target/config/ELF/lock, producer revision, runtime identity, profile <ID,version> and limits. Compare only compatible saved inputs. Report mismatches and unknown identity before interpreting differences. E15 carries checksums and redaction state. F02 comparison cannot trigger replay.

**OBSERVATION-1 · Observed coverage and resource measurements** (Proposed v1 under Q14/E17). Bind observed locations to binary/runtime and include truncation and unavailable flags. No denominator is established. Resource fields include units and collection scope. Master determines external limits and enforcement.

**COMPOSE-1 · Rust component and fixture composition** (Existing components.toml manifest_version 1). Master and Scan consume one canonical Framework URL and full revision. Master pins Scan separately. Fixture revision equals Framework revision. Verify composed product lock, fixture manifest hashes and offline embedded UI digest. Every completed adoption has its own receipt.

Use HANDOFF-1 for each producer receipt: qualified producer and consumer IDs, old and accepted revision, interface version, changed semantics, approved sample digest, verification URL, limits, compatibility/rollback, and reviewer. Each downstream card below lists its exact prerequisites. Review-only items receive no implementation assignment.

## Execution packets

### framework-01 · Property contract decision

Assigned writer: **framework-contracts**. Queue: A02. Accept and release each deliverable independently.

#### A02 · Versioned property evidence contract

P0 · architecture · framework-contracts. Original checklist assessment: PENDING / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `docs/specifications/property-evidence.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-adapter/src/generic_checks.rs`

**Accept when** Framework owns stable property identity, applicability, expected behavior, observation and verdict semantics. Distinguish existing batch CheckSpec/CheckFinding from campaign InvariantRegistry. Preserve legacy schema v1 and explicit missing/unknown states. Use reviewed local controls; no automatic equivalence.

**Handoff** PROPERTY-1 → `tokenscope:M02`, `tokenscope:D13`, `tokenscope-framework:A03`, `tokenscope-framework:E14`, `tokenscope-framework:Q04`, `tokenscope-framework:Q06`, `tokenscope-framework:Q10`, `tokenscope-framework:Q22`, `tokenscope-framework:D05`.

### framework-02 · Required properties and redaction

Assigned writer: **framework-contracts**. Queue: Q04 → Q22. Accept and release each deliverable independently.

#### Q04 · Required-property completeness

P0 · delivery · framework-contracts. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A02`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-core/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-core/tests/acceptance.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-report/src/lib.rs`

**Accept when** Current boolean proves at least one applicable verdict, not all required checks. Define per-property assurance status and evidence.

**Handoff** PROPERTY-1 → `tokenscope-framework:A04`, `tokenscope-framework:Q05`, `tokenscope-framework:Q06`, `tokenscope-framework:Q23`, `tokenscope-framework:S02`, `tokenscope-framework:S06`, `tokenscope-framework:S08`.

#### Q22 · Optional evidence redaction

P0 · delivery · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A02`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`, `docs/specifications/evidence-redaction.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Protect customer data, internal paths and sensitive logs; preserve integrity and distinguish redacted from missing.

**Handoff** VIEW-1 → `tokenscope:O05`, `tokenscope:V19`, `tokenscope-framework:A04`, `tokenscope-framework:E15`, `tokenscope-web:WEB12`, `tokenscope-web:O15`.

### framework-03 · Display projection and samples

Assigned writer: **framework-contracts**. Queue: A04 → Q21 → F01. Accept and release each deliverable independently.

#### A04 · Shared evidence projection

P0 · architecture · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:Q04`, `tokenscope-framework:Q22`

**Write claim** `crates/tokenscope-model/src/lib.rs`, `crates/tokenscope-model/src/evidence_view.rs` (proposed), `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Framework owns lossless presentation contract for Campaign, Report, traces and generic observations; unknown != zero, exact integer representation, redaction and explicit scope. Scan owns its distinct ScanReport. Master/Web consume rather than recompute; imported data is not executable.

**Handoff** VIEW-1 → `tokenscope:M02`, `tokenscope-framework:E15`, `tokenscope-framework:Q21`, `tokenscope-framework:F01`, `tokenscope-framework:F02`.

#### Q21 · Report consistency across all interfaces

P0 · delivery · framework-contracts. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A04`

**Write claim** `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Shared backend interpretation; render unsupported, untested, rejected, failed, held, and unavailable distinctly.

**Handoff** VIEW-1 → `tokenscope:M01`, `tokenscope:V08`, `tokenscope-framework:F01`, `tokenscope-web:WEB07`, `tokenscope-web:WEB08`, `tokenscope-web:WEB09`.

#### F01 · Versioned evidence sample pack

P0 · delivery · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A04`, `tokenscope-framework:Q21`

**Write claim** `fixtures/saved-evidence/manifest.json` (proposed), `fixtures/saved-evidence/campaign-v1.json` (proposed), `fixtures/saved-evidence/report-v1.json` (proposed), `fixtures/saved-evidence/batch-v1.json` (proposed), `fixtures/saved-evidence/legacy.json` (proposed), `fixtures/saved-evidence/missing.json` (proposed), `fixtures/saved-evidence/exact-amounts.json` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Framework publishes reviewed synthetic or owned saved campaign/batch/report examples, legacy and missing-evidence states, schema version and digests. Consumers use those examples without modifying producer fixtures or executing tests on import.

**Handoff** VIEW-1 → `tokenscope:M01`, `tokenscope:TUI10`, `tokenscope-web:WEB05`, `tokenscope-web:WEB06`, `tokenscope-web:WEB13`.

### framework-04 · Compatibility profile and catalog

Assigned writer: **framework-contracts**. Queue: A03 → Q23 → D03 → D05. Accept and release each deliverable independently.

#### A03 · Compatibility profile specification

P0 · architecture · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A02`

**Write claim** `docs/specifications/compatibility-profile.md` (proposed), `crates/tokenscope-model/src/lib.rs`, `crates/tokenscope-model/src/compatibility_profile.rs` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Framework owns canonical versioned profile schema and scoped dispositions verified/restricted/unsupported/untested/inconclusive/failed. Profile records runtime, declared policy, required properties, exclusions and expiry. Scan supplies observed metadata; not an official Solana standard.

**Handoff** PROFILE-1 → `tokenscope:D13`, `tokenscope-framework:Q23`, `tokenscope-framework:X27`, `tokenscope-framework:D03`.

#### Q23 · Per-property evidence catalog

P1 · delivery · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:Q04`, `tokenscope-framework:A03`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`

**Accept when** Required/observed/held/violated/inapplicable/missing counts with reasons and profile version; no misleading safety score.

**Handoff** PROPERTY-1 → `tokenscope:TUI06`, `tokenscope:O04`, `tokenscope-framework:Q24`, `tokenscope-framework:D05`, `tokenscope-scan:X28`, `tokenscope-web:WEB10`.

#### D03 · Compatibility standard

P0 · documentation · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A03`

**Write claim** `docs/specifications/compatibility-profile.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Proposed `docs/specifications/compatibility-profile.md`; stable version and migration guidance.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### D05 · Property/evidence reference

P0 · documentation · framework-contracts. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A02`, `tokenscope-framework:Q23`

**Write claim** `docs/invariants.md`, `docs/specifications/property-evidence.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Extend `docs/invariants.md` and `FORMAT.md` with required/observed/missing states and versioning.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-05 · Reporting policy and batch semantics

Assigned writer: **framework-reporting**. Queue: Q05 → Q06. Accept and release each deliverable independently.

#### Q05 · Strict reporting/CI policy

P0 · delivery · framework-reporting. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:Q04`

**Write claim** `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** JUnit currently represents a Pass with no applicable checks as a passing testcase with detail. Add an opt-in strict policy with explicit inconclusive results and backwards-compatible default.

**Handoff** PROPERTY-1 → `tokenscope:S15`, `tokenscope:V08`.

#### Q06 · Batch/campaign property consistency

P0 · delivery · framework-reporting. Original checklist assessment: NOT INTEGRATED / WAIT.

**Prerequisites** `tokenscope-framework:A02`, `tokenscope-framework:Q04`

**Write claim** `crates/tokenscope-adapter/src/generic_checks.rs`, `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-adapter/tests/generic_sbf.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`

**Accept when** Batch `CheckSpec` and Rust campaign registry are separate. Design a shared validated property identity and evidence contract; do not silently equate them. See A02 in Framework.

**Handoff** PROPERTY-1 → `tokenscope-framework:Q24`.

### framework-06 · Provenance and replay identity

Assigned writer: **framework-provenance**. Queue: E14 → Q12. Accept and release each deliverable independently.

#### E14 · Full provenance

P1 · delivery · framework-provenance. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A02`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-adapter/src/lib.rs`, `crates/tokenscope-core/tests/build_provenance.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** ELF/config/lock hashes exist; extend manifest to producer version, runtime feature set, property profile, limits and platform. Mark missing data.

**Handoff** PROVENANCE-1 → `tokenscope:R15`, `tokenscope-framework:E17`, `tokenscope-framework:Q12`, `tokenscope-framework:Q14`, `tokenscope-framework:F02`.

#### Q12 · Stronger replay identity

P1 · delivery · framework-provenance. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E14`

**Write claim** `crates/tokenscope-core/src/lib.rs`, `crates/tokenscope-core/src/corpus.rs`, `crates/tokenscope-core/tests/replay_shrink.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** On saved control evidence distinguish recurrence of a property ID from equality of scope, provenance and measured values.

**Handoff** PROVENANCE-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-07 · Portable evidence and saved comparison

Assigned writer: **framework-contracts**. Queue: E15 → F02. Accept and release each deliverable independently.

#### E15 · Portable snapshot/evidence package

P1 · delivery · framework-contracts. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A04`, `tokenscope-framework:Q22`

**Write claim** `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`, `docs/specifications/portable-evidence.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Package trusted inputs and checksums with explicit redaction and access policy; validate archive before use.

**Handoff** PROVENANCE-1 → `tokenscope-framework:E18`, `tokenscope-web:WEB12`.

#### F02 · Canonical saved-evidence comparison contract

P1 · delivery · framework-contracts. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A04`, `tokenscope-framework:E14`

**Write claim** `crates/tokenscope-model/src/evidence_view.rs` (proposed), `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-report/src/tests.rs`, `docs/specifications/saved-comparison.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Framework defines comparison eligibility and display-safe differences for saved evidence; scope, profile, runtime identity and unknowns explicit. No automatic replay.

**Handoff** PROVENANCE-1 → `tokenscope:TUI14`, `tokenscope-web:WEB14`.

### framework-08 · Resource observations and first-party reliability

Assigned writer: **framework-runtime**. Queue: E17 → S14. Accept and release each deliverable independently.

#### E17 · Resource-accounting contract

P0 · delivery · framework-runtime. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E14`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-core/src/lib.rs`, `docs/benchmarks.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Specify measured CPU, memory, wall time and output in the evidence contract with units, collection point and unavailable states. Master O11 owns external enforcement.

**Handoff** OBSERVATION-1 → `tokenscope:O11`, `tokenscope-framework:E20`, `tokenscope-framework:S14`.

#### S14 · Test-tool hardening service assurance

P0 · delivery · framework-runtime. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:Q17`, `tokenscope-framework:E17`

**Write claim** `crates/tokenscope-model/tests/malformed.rs`, `crates/tokenscope-fuzz-harness/tests/targets.rs`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify parsers, malformed input handling, resource limits, artifact integrity and isolated operation.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-09 · Dependency governance

Assigned writer: **framework-dependencies**. Queue: R10 → R12 → R13. Accept and release each deliverable independently.

#### R10 · Dalek and crypto-bigint upstream remediation

P1 · delivery · framework-dependencies. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope:R09`

**Write claim** `Cargo.lock`, `docs/dependency-review.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Re-evaluate the two upstream dependencies against the pinned stable host graph. Record compatible candidate versions and advisory applicability, or a dated residual-risk disposition if no compatible fix exists.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### R12 · Detached fuzz and Anchor dependency policy

P1 · delivery · framework-dependencies. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:R11`

**Write claim** `.github/workflows/ci.yml`, `docs/dependency-review.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Inventory supported detached Cargo locks, including fuzz and the Anchor example. Give each a scoped review disposition and link the relevant check. Preserve verified share-ledger coverage.

**Handoff** COMPOSE-1 → `tokenscope:O21`, `tokenscope-framework:Q18`.

#### R13 · Unmaintained dependencies and toolchain warnings

P1 · delivery · framework-dependencies. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope:R09`

**Write claim** `docs/dependency-review.md` (proposed), `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** List the four permitted host warnings with their source, scope, owner and review trigger. Distinguish installer warnings from dependencies shipped in the product.

**Handoff** COMPOSE-1 → `tokenscope:O21`.

### framework-10 · Determinism and runtime matrix

Assigned writer: **framework-runtime**. Queue: E11 → V14 → E12 → E13. Accept and release each deliverable independently.

#### E11 · Cross-platform determinism

P1 · delivery · framework-runtime. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:E08`

**Write claim** `crates/tokenscope-core/tests/acceptance.rs`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Compare serialized evidence for the same approved inputs and runtime identity on supported hosts. Explain any legitimate differences before claiming parity.

**Handoff** HANDOFF-1 → `tokenscope-framework:E12`, `tokenscope-framework:V14`.

#### V14 · Cross-platform evidence reproducibility

P1 · verification · framework-runtime. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:E11`

**Write claim** `crates/tokenscope-core/tests/acceptance.rs`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Same approved inputs and runtime identity, compare outputs or document known differences.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### E12 · Runtime-version matrix

P2 · delivery · framework-runtime. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:E11`

**Write claim** `docs/toolchain.md`, `.github/workflows/ci.yml`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Publish a runtime-by-control matrix keyed by exact runtime identity, expected result and observed result. Mark unmeasured combinations explicitly.

**Handoff** HANDOFF-1 → `tokenscope-framework:E13`, `tokenscope-framework:E18`, `tokenscope-framework:S13`, `tokenscope-framework:V15`.

#### E13 · Validator fidelity

P2 · delivery · framework-runtime. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E12`

**Write claim** `crates/tokenscope-core/tests/acceptance.rs`, `docs/architecture.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Document observable differences between the pinned instruction model and an owned local validator control, including signature, fee and blockhash limitations.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-11 · Observed instruction coverage

Assigned writer: **framework-observations**. Queue: Q14. Accept and release each deliverable independently.

#### Q14 · Coverage reporting

P2 · delivery · framework-observations. Original checklist assessment: NOT INTEGRATED / WAIT.

**Prerequisites** `tokenscope-framework:Q13`, `tokenscope-framework:E14`

**Write claim** `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-executor/src/harness.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-executor/tests/ext_memo_transfer.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Carry observed instruction locations, truncation state and binary identity from owned controls to the report. A missing observation stays unavailable.

**Handoff** OBSERVATION-1 → `tokenscope:TUI15`, `tokenscope-framework:Q15`, `tokenscope-web:WEB15`.

### framework-12 · Performance methodology

Assigned writer: **framework-benchmarks**. Queue: E20 → V22 → D11. Accept and release each deliverable independently.

#### E20 · Compute/performance regression policy

P2 · delivery · framework-benchmarks. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E17`

**Write claim** `crates/tokenscope-core/examples/bench.rs`, `docs/benchmarks.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Existing CU traces and local benchmark; establish stable runner baselines, documented thresholds and noise handling.

**Handoff** OBSERVATION-1 → `tokenscope-framework:V22`, `tokenscope-framework:D11`.

#### V22 · Comparable performance benchmarks

P2 · verification · framework-benchmarks. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:E20`

**Write claim** `docs/benchmarks.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Accept E20’s benchmark receipts only when workload, hardware, runtime, repeated samples and correctness checks are comparable.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### D11 · Benchmark and evaluation methodology

P2 · documentation · framework-benchmarks. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E20`

**Write claim** `docs/benchmarks.md`, `docs/guides/evaluation.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** `docs/benchmarks.md`, proposed evaluation guide; compare only reproducible equivalent workloads.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-13 · First-party tooling reliability

Assigned writer: **framework-tooling**. Queue: Q18 → V12 → V13. Accept and release each deliverable independently.

#### Q18 · Sustained sanitizer verification

P1 · delivery · framework-tooling. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:Q17`, `tokenscope-framework:R12`

**Write claim** `scripts/fuzz.sh`, `fuzz/README.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Record the compatible sanitizer, compiler, target, bounded run and result on first-party parser/model inputs. Treat unsupported configurations as unverified.

**Handoff** HANDOFF-1 → `tokenscope-framework:V13`.

#### V12 · Sustained first-party fuzzing

P1 · verification · framework-tooling. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:Q17`

**Write claim** `fuzz/README.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Record the existing first-party wrapper set, approved input corpus, bounded duration, configuration and deterministic regression follow-up for a reliability run.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### V13 · Compatible sanitizer run

P1 · verification · framework-tooling. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:Q18`

**Write claim** `fuzz/README.md`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Existing stable fuzz results omit ASan; verify supported setup and dependency policy before sustained run.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-14 · Reference model and relationships

Assigned writer: **framework-properties**. Queue: Q10 → Q19. Accept and release each deliverable independently.

#### Q10 · Generic state models

P2 · delivery · framework-properties. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:A02`, `tokenscope-framework:Q07`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Describe the supported generic model and validate declared state transitions against positive and negative owned controls. Record unsupported transitions explicitly.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### Q19 · Metamorphic/reference-model relationships

P2 · delivery · framework-properties. Original checklist assessment: UNTOUCHED / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:Q07`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Add domain-appropriate equivalence and reconciliation checks on owned test models; require positive and negative controls.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-15 · Labeled evidence accuracy

Assigned writer: **framework-properties**. Queue: Q24 → V20. Accept and release each deliverable independently.

#### Q24 · Accuracy evaluation

P1 · delivery · framework-properties. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:Q23`, `tokenscope-framework:Q06`

**Write claim** `fixtures/evaluation/labels.json` (proposed), `docs/guides/evaluation.md` (proposed), `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Labeled, consented or synthetic control corpus; report scope, measured false positives/negatives and uncertainty.

**Handoff** PROPERTY-1 → `tokenscope-framework:V20`.

#### V20 · Report accuracy dataset

P1 · verification · framework-properties. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:Q24`

**Write claim** `docs/guides/evaluation.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Accept Q24’s labeled dataset, scope and error classification with denominators and uncertainty. Cite the same dataset and revision.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-16 · Extension inventory and support matrix

Assigned writer: **framework-compatibility**. Queue: X25 → X26 → D10. Accept and release each deliverable independently.

#### X25 · Remaining/newer extension inventory

P1 · delivery · framework-compatibility. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `docs/supported-extensions.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Publish an extension inventory keyed to the pinned program identity with separate unsupported, prohibited and untested dispositions and source references.

**Handoff** PROFILE-1 → `tokenscope-framework:X26`, `tokenscope-framework:D10`.

#### X26 · Extension composition matrix

P0 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:X25`

**Write claim** `crates/tokenscope-executor/tests/ext_compat.rs`, `docs/supported-extensions.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Record a disposition per tested extension combination with the control, pinned identity and evidence reference. Keep untested combinations explicit.

**Handoff** PROFILE-1 → `tokenscope:S07`, `tokenscope:TUI05`, `tokenscope:O24`, `tokenscope-framework:S01`, `tokenscope-framework:V15`, `tokenscope-framework:D10`, `tokenscope-web:WEB10`.

#### D10 · Versioned feature/extension support

P1 · documentation · framework-compatibility. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:X25`, `tokenscope-framework:X26`

**Write claim** `docs/supported-extensions.md`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** `docs/supported-extensions.md`, `docs/toolchain.md`; runtime/OS/feature scope and dated evidence.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-17 · Issuer policy profiles

Assigned writer: **framework-compatibility**. Queue: X27. Accept and release each deliverable independently.

#### X27 · Versioned issuer policy profiles

P1 · delivery · framework-compatibility. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-framework:A03`

**Write claim** `crates/tokenscope-model/src/compatibility_profile.rs` (proposed), `docs/specifications/compatibility-profile.md` (proposed)

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Explicit declared policies, prerequisites, assessment scope, required checks and supported versions.

**Handoff** PROFILE-1 → `tokenscope-framework:S01`, `tokenscope-framework:S06`, `tokenscope-scan:X28`.

### framework-18 · Freeze, default state and pause

Assigned writer: **framework-compatibility**. Queue: X03 → X04 → X05. Accept and release each deliverable independently.

#### X03 · Freeze/thaw lifecycle

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_default_state.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify declared freeze authority, freeze and thaw transitions on owned controls. Record both an allowed transition and an expected denial with the resulting account state.

**Handoff** HANDOFF-1 → `tokenscope-framework:X04`.

#### X04 · DefaultAccountState

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:X03`

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_default_state.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify frozen-default initialization, authority updates and thaw on the documented compositions. Record each supported composition and its expected outcome.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X05 · Pausable

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_pausable.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify pause-authority changes and the allowed/rejected transfer, mint and burn operations on approved fixtures.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-19 · Transfer-hook compatibility

Assigned writer: **framework-compatibility**. Queue: X06. Accept and release each deliverable independently.

#### X06 · TransferHook

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/hook.rs`, `crates/tokenscope-executor/tests/ext_transfer_hook.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify the declared supported account-resolution layouts with approved hook inputs. Record rollback and the limits of the account-resolution evidence.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-20 · Account lifecycle controls

Assigned writer: **framework-compatibility**. Queue: X15 → X16 → X17 → X18. Accept and release each deliverable independently.

#### X15 · NonTransferable

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify the declared non-transferable lifecycle against an owned mint. Record permitted initialization and expected transfer rejection.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X16 · ImmutableOwner

P2 · delivery · framework-compatibility. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** For the pinned implementation, record how immutable ownership affects attempted owner changes. Include a mutable control or explicitly document why the policy cannot be exercised.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X17 · MintCloseAuthority

P2 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Exercise the supported close-authority lifecycle on synthetic state. Record authorization and balance preconditions, expected denial and successful closure.

**Handoff** HANDOFF-1 → `tokenscope-framework:X18`.

#### X18 · Account closure/reallocation

P1 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:X17`

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Reconcile account and balance changes before and after approved close/reallocation cases, including an expected rollback.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-21 · Display amounts and metadata semantics

Assigned writer: **framework-compatibility**. Queue: X19 → X20 → X21 → X22. Accept and release each deliverable independently.

#### X19 · InterestBearingConfig

P2 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Compare time-dependent displayed amounts to raw quantities for named interest-bearing configurations and timestamps. Record implementation support or explicit exclusions.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X20 · ScaledUiAmount

P2 · delivery · framework-compatibility. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Verify raw-to-display conversions at declared scale changes, including rounding boundaries. Retain raw integer values in evidence.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X21 · Full TokenMetadata

P2 · delivery · framework-compatibility. Original checklist assessment: UNTOUCHED / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:X12`

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_pointers.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Check declared metadata contents and update authority independently of the metadata pointer. Record supported update and expected denial.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### X22 · Full TokenGroup / TokenGroupMember

P2 · delivery · framework-compatibility. Original checklist assessment: UNTOUCHED / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:X13`, `tokenscope-framework:X14`

**Write claim** `crates/tokenscope-executor/src/extensions.rs`, `crates/tokenscope-executor/tests/ext_pointers.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Check group records and membership separately from pointer resolution. Record accepted transitions, expected denials and unsupported cases.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-22 · Matrix verification

Assigned writer: **framework-compatibility**. Queue: V15. Accept and release each deliverable independently.

#### V15 · Supported runtime/extension matrix

P1 · verification · framework-compatibility. Original checklist assessment: VERIFY / WAIT.

**Prerequisites** `tokenscope-framework:X26`, `tokenscope-framework:E12`

**Write claim** `docs/supported-extensions.md`, `docs/toolchain.md`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Evidence per exact version and combination; official constraints and expected rejection tracked.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-23 · Lifecycle and role evidence

Assigned writer: **framework-properties**. Queue: S01 → S06. Accept and release each deliverable independently.

#### S01 · Token lifecycle assurance

P1 · delivery · framework-properties. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:X26`, `tokenscope-framework:X27`

**Write claim** `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-invariants/src/tests.rs`, `crates/tokenscope-executor/tests/ext_compat.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`

**Accept when** Expand mint, supply, account, closure, authority and configuration lifecycle verification beyond current fixtures.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### S06 · Governance/authorization assurance

P1 · delivery · framework-properties. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:Q04`, `tokenscope-framework:X27`

**Write claim** `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-invariants/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`

**Accept when** Declared role boundaries, required approvals, ownership, administrative transitions and issuer policy conformity.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-24 · Accounting models and controls

Assigned writer: **framework-properties**. Queue: S02 → S04 → S03 → S05. Accept and release each deliverable independently.

#### S02 · Financial reconciliation

P1 · delivery · framework-properties. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:Q04`, `tokenscope-framework:Q07`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-invariants/src/lib.rs`, `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`

**Accept when** Domain-specific asset/liability, fee, reserves and settlement accounting. Existing escrow and synthetic ledger are foundations.

**Handoff** HANDOFF-1 → `tokenscope-framework:S03`, `tokenscope-framework:S05`.

#### S04 · Numerical consistency

P1 · delivery · framework-properties. Original checklist assessment: PARTIAL / READY FOR ASSIGNMENT.

**Prerequisites** `tokenscope-framework:Q07`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Domain-specific rounding, conversions, precision and unit consistency.

**Handoff** HANDOFF-1 → `tokenscope-framework:S05`.

#### S03 · Share and redemption accounting

P1 · delivery · framework-properties. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:S02`, `tokenscope:R17`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-invariants/src/tests.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Synthetic counter control is not production share/vault certification; customer-defined economic model and controls.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

#### S05 · Multi-asset/collateral accounting

P2 · delivery · framework-properties. Original checklist assessment: UNTOUCHED / WAIT.

**Prerequisites** `tokenscope-framework:S02`, `tokenscope-framework:S04`

**Write claim** `crates/tokenscope-model/src/reference.rs`, `crates/tokenscope-adapter/tests/reference_differential.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Independent declared accounting models; reconciliation evidence across supported assets and collateral positions.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### framework-25 · Transaction consistency

Assigned writer: **framework-runtime**. Queue: S08. Accept and release each deliverable independently.

#### S08 · Transaction consistency and recovery

P1 · delivery · framework-runtime. Original checklist assessment: PARTIAL / WAIT.

**Prerequisites** `tokenscope-framework:E04`, `tokenscope-framework:Q04`

**Write claim** `crates/tokenscope-executor/src/harness.rs`, `crates/tokenscope-core/tests/acceptance.rs`

**Read interfaces** `crates/tokenscope-model/src/campaign.rs`, `crates/tokenscope-model/src/trace.rs`, `crates/tokenscope-report/src/lib.rs`, `crates/tokenscope-invariants/src/lib.rs`

**Accept when** Expand bounded legitimate multi-program workflows, rollback and recovery control evidence.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

## Separate gates and evidence records

- **R08 · Compatible JSON dependency remediation** (P0, accepted evidence; checklist DONE). Reuse the merged compatible dependency fix and lockfile evidence. Future graph changes require product adoption via M04. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **R11 · Share-ledger hosted dependency audit** (P0, accepted evidence; checklist DONE). Reuse Framework main CI 49263376311, which explicitly audits the share-ledger lockfile. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:R12`. Write claim: none.

- **A07 · Reserved item for owner review** (P3, deferred research; checklist PENDING). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Downstream: `tokenscope-framework:Q16`, `tokenscope-framework:Q25`, `tokenscope-framework:X23`, `tokenscope-framework:S12`, `tokenscope-framework:S13`. Write claim: none.

- **E01 · Real SBF / pinned Token-2022** (P0, accepted evidence; checklist DONE). Mollusk harness and bundled real ELF; document exact runtime identity. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E02 · Generic and custom adapters** (P0, accepted evidence; checklist DONE). `TargetAdapter`, `Engine::register_target`, `register_sbf_target`; no engine rewrite. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E03 · Action/observation separation** (P0, accepted evidence; checklist DONE). `Action::Generic`, `ObservationModel::Generic`, `StepObservation`; avoid treating escrow placeholders as generic truth. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E04 · Multi-instruction atomic execution** (P0, accepted evidence; checklist DONE). Existing transaction methods and rollback tests; preserve. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:S08`. Write claim: none.

- **E05 · Raw state snapshots and session restore** (P1, accepted evidence; checklist DONE). Existing local session support; not a remote persistent service. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E06 · Value/state/privilege observations** (P0, accepted evidence; checklist DONE). Typed observations, optional separately registered privilege invariant. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E07 · Invocation and compute evidence** (P1, accepted evidence; checklist DONE). Observed invocation depth and compute units, not a whole-program call graph. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **E08 · Deterministic campaigns** (P0, accepted evidence; checklist DONE). Seed, stable order, content IDs; maintain same-input evidence. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:E11`. Write claim: none.

- **E09 · Bounded parallel local execution** (P1, accepted evidence; checklist DONE). `Engine::run_campaign_parallel`; byte-identical serial/parallel artifacts in tests. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope:E10`. Write claim: none.

- **E18 · Reserved item for owner review** (P3, deferred research; checklist UNTOUCHED). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:E12`, `tokenscope-framework:E15`. Write claim: none.

- **Q01 · Built-in invariant registry** (P0, accepted evidence; checklist DONE). 6 core + 7 extended; `tokenscope-invariants/src/lib.rs`. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q02 · Custom Rust invariant registration** (P0, accepted evidence; checklist DONE). Used by share-ledger test; retain separate optional privilege registration. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q03 · Generic applicability** (P0, accepted evidence; checklist DONE). `Invariant::is_applicable`, `has_applicable_verdicts`; distinguish not applicable and missing evidence. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q07 · Token reference model** (P1, accepted evidence; checklist DONE). `tokenscope-model/src/reference.rs`; expanded differential tests. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:Q10`, `tokenscope-framework:Q19`, `tokenscope-framework:S02`, `tokenscope-framework:S04`. Write claim: none.

- **Q08 · Real-SVM differential checks** (P1, accepted evidence; checklist DONE). `tokenscope-adapter/tests/reference_differential.rs`; preserve model/observed-state independence. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q09 · Seeded generation and guided input dimensions** (P1, accepted evidence; checklist DONE). `tokenscope-scenarios/src/{lib.rs,guided.rs,dimensions.rs,stateful.rs}`. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q11 · Corpus lifecycle and deterministic minimization** (P0, accepted evidence; checklist DONE). `tokenscope-core/src/corpus.rs`, `tokenscope-shrinker/src/lib.rs`; same invariant predicate. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **Q13 · SBF instruction observation** (P2, accepted evidence; checklist DONE). Feature-gated `Harness::new_with_sbf_coverage`, `sbf_coverage`; hosted memo test passed. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:Q14`. Write claim: none.

- **Q15 · Reserved item for owner review** (P3, deferred research; checklist VERIFY). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:Q14`. Downstream: `tokenscope-framework:Q16`. Write claim: none.

- **Q16 · Reserved item for owner review** (P3, deferred research; checklist PENDING). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:A07`, `tokenscope-framework:Q15`. Write claim: none.

- **Q17 · Host fuzz wrappers** (P1, accepted evidence; checklist DONE). Eight targets documented in `fuzz/README.md`; parser, model, shrinker, invariant, replay checks. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:Q18`, `tokenscope-framework:S14`, `tokenscope-framework:V12`. Write claim: none.

- **Q20 · JSON/text/Markdown/JUnit/SARIF** (P0, accepted evidence; checklist DONE). `tokenscope-report/src/lib.rs` produces artifacts; not all exposed on web. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope:TUI08`. Write claim: none.

- **Q25 · Reserved item for owner review** (P3, deferred research; checklist UNTOUCHED). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:A07`. Write claim: none.

- **X01 · TransferFeeConfig** (P0, accepted evidence; checklist DONE). Fee arithmetic, schedule delay, authority, withheld handling; `transfer_fee.rs`. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X02 · Withheld fee operations** (P0, accepted evidence; checklist DONE). Harvest/withdraw/conservation and authority tests; broaden authorized integration evidence. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X07 · CPI Guard** (P1, accepted evidence; checklist DONE). Direct, escrow and forwarder fixture evidence; scope to tested configurations. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X08 · MemoTransfer** (P1, accepted evidence; checklist DONE). Ordering, rejection, rollback and Memo v1/v2. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X09 · Standard delegates** (P1, accepted evidence; checklist DONE). Approval, allowance, revocation and spending; expand declared policy coverage. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X10 · PermanentDelegate** (P1, accepted evidence; checklist DONE). Transfer/burn and fixture custody semantics; document expected issuer policy. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X11 · Multisig** (P1, accepted evidence; checklist DONE). Thresholds, initialization and fee governance; broaden legitimate authority combinations. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **X12 · MetadataPointer** (P2, accepted evidence; checklist DONE). Pointer initialization/update/authority; not full metadata semantics. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:X21`. Write claim: none.

- **X13 · GroupPointer** (P2, accepted evidence; checklist DONE). Pointer lifecycle only. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:X22`. Write claim: none.

- **X14 · GroupMemberPointer** (P2, accepted evidence; checklist DONE). Pointer lifecycle only. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Downstream: `tokenscope-framework:X22`. Write claim: none.

- **X23 · Reserved item for owner review** (P3, deferred research; checklist UNTOUCHED). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:A07`. Downstream: `tokenscope-framework:X24`, `tokenscope-framework:S12`. Write claim: none.

- **X24 · Reserved item for owner review** (P3, deferred research; checklist UNTOUCHED). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:X23`. Write claim: none.

- **S12 · Reserved item for owner review** (P3, deferred research; checklist UNTOUCHED). Retain the ID, priority and prerequisites. A separate owner decision is required before a worker can receive a research brief. Prerequisites: `tokenscope-framework:A07`, `tokenscope-framework:X23`. Write claim: none.

- **S13 · Reserved item awaiting owner review** (P2, research-dependent hold; checklist PARTIAL). Wait on deferred A07 and the accepted E12 matrix. Owner review is required before this ID can receive a research assignment. Prerequisites: `tokenscope-framework:A07`, `tokenscope-framework:E12`. Write claim: none.

- **V02 · Feature-specific SBF observation** (P0, accepted evidence; checklist DONE). Nine test executions passed; `ext_memo_transfer.rs`; preserve explicit feature job. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **V06 · Deterministic serial/parallel results** (P0, accepted evidence; checklist DONE). `tokenscope-core/tests/acceptance.rs`, share-ledger acceptance. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **V07 · SVM differential reference model** (P1, accepted evidence; checklist DONE). `tokenscope-adapter/tests/reference_differential.rs`; current local domain scope. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.

- **V10 · Hosted share-ledger dependency audit** (P0, accepted evidence; checklist DONE). Reference the R11 Framework CI receipt for the share-ledger lockfile. This verification ID has no separate implementation. [Accepted evidence](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311). Write claim: none.
