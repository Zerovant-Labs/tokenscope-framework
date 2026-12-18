# Replacement proposals for reserved Framework items

> **Every section below is a REPLACEMENT PROPOSAL, not a recovered requirement.**
> The original briefs for these IDs were not found. Nothing here states what the
> owner originally intended, and nothing here claims a historical requirement was
> met. All nine items stay **deferred research** until the owner accepts or rejects
> a proposal. This document adds no milestone or acceptance criterion to the task
> registry or to [the execution plan](../planning/execution.md).

Date: 2026-12-18. Scope: A07, E18, Q15, Q16, Q25, X23, X24, S12, S13.

## 1. Recovery search

Searched: Framework git history (all branches, commit messages and `-S` pickaxe on
the placeholder text), every `*.md`, `*.rs`, `*.toml`, `*.yml`, `*.json` and `*.sh`
file, and the distributed plan in `docs/planning/`. The master repository's
`docs/planning/repositories/tokenscope-framework.md` is outside this repository; the
requesting session reported it holds only the same placeholders.

The distributed plan was added in `6e52c45`. No earlier commit mentions any of these
IDs. The only text found is the placeholder line and the graph edges below.

| ID | Original requirement text | What exists |
| --- | --- | --- |
| A07 | Not found | Placeholder (P3, PENDING). No prerequisites listed. Downstream: Q16, Q25, X23, S12, S13 |
| E18 | Not found | Placeholder (P3, UNTOUCHED). Prerequisites E12, E15. Receives PROVENANCE-1 (from E15) and HANDOFF-1 (from E12) |
| Q15 | Not found | Placeholder (P3, VERIFY). Prerequisite Q14. Receives OBSERVATION-1 (from Q14). Downstream Q16 |
| Q16 | Not found | Placeholder (P3, PENDING). Prerequisites A07, Q15 |
| Q25 | Not found | Placeholder (P3, UNTOUCHED). Prerequisite A07 |
| X23 | Not found | Placeholder (P3, UNTOUCHED). Prerequisite A07. Downstream X24, S12 |
| X24 | Not found | Placeholder (P3, UNTOUCHED). Prerequisite X23 |
| S12 | Not found | Placeholder (P3, UNTOUCHED). Prerequisites A07, X23 |
| S13 | Not found | Placeholder (P2, PARTIAL, research-dependent hold). Prerequisites A07, E12. Receives HANDOFF-1 (from E12) |

The `VERIFY` mark on Q15 and `PARTIAL` mark on S13 are the only status hints; they
do not say what was verified or what is partial.

## 2. How the proposals were inferred

* **ID series.** In this plan, A = architecture/contract, Q = quality and
  verification, X = extension coverage, S = assurance, E = execution/evidence.
* **Graph position.** Which delivered work each item follows and which handoff it receives.
* **Repository gaps.** The unsupported and untested rows already published in
  [supported-extensions.md](../supported-extensions.md) (confidential extensions,
  `PermissionedBurn`, unmeasured runtime pairs) and the `unavailable` states in
  the coverage and resource contracts.

These are guesses. Each section states a confidence and the strongest alternative
reading. Where the guess is weak the right answer may be "reject this proposal".

Dependency order is preserved: A07 → {Q25, X23}; X23 → {X24, S12}; Q15 → Q16
(also after A07); A07 and E12 → S13; E12 and E15 → E18.

None of the nine is small enough, or clearly enough inside the existing
architecture, to implement without first fixing its objective. **Nothing was
implemented.** Each deliverable below is a plan or a document.

## 3. Proposals

### A07 · REPLACEMENT PROPOSAL: support-boundary and evidence-class decision record

* **Inferred objective** (confidence: medium). A P3 architecture item with no
  prerequisites whose downstream spans quality (Q16, Q25), extensions (X23) and
  assurance (S12, S13) is most plausibly a cross-cutting decision those items share.
  The repository already treats this implicitly: the inventory separates supported,
  unsupported, prohibited, untested and inconclusive, and the plan repeatedly says to
  mark unmeasured combinations. This proposal makes it explicit.
* **Alternative reading.** A07 could be a specific technical spike unrelated to evidence vocabulary.
* **Research questions.** Which evidence classes does the framework use today, and are
  they used consistently across the inventory, runtime matrix, coverage and resource
  contracts? What must be true before an unexercised capability may enter the support matrix?
  How are claims worded when the pinned ELF and the newer interface disagree?
* **Method.** Inventory every existing disposition word in `docs/` and in the evidence
  types (`Evidence::Missing`, `Unknown`, `Unavailable`, `Inapplicable`). Map them onto
  one table. Identify conflicts. No new runtime measurements.
* **Deliverable.** A decision record in `docs/specifications/` defining the evidence
  classes and the entry criteria for a new row in the support matrix. Documentation only.
* **Proposed acceptance (not registered).** Each existing disposition maps to exactly one
  class; the record names every conflict found and how each is resolved; no existing
  claim changes strength.

### Q15 · REPLACEMENT PROPOSAL: end-to-end verification of carried coverage observations

* **Inferred objective** (confidence: medium). Checklist `VERIFY`, prerequisite Q14, receives
  OBSERVATION-1: verify that observed instruction coverage survives from owned controls to
  every report surface without being invented, truncated silently or dropped.
* **Alternative reading.** Verification of the feature-gated SBF coverage build itself.
* **Research questions.** For each OBSERVATION-1 field (locations, truncation state, binary
  identity), does every surface show observed, truncated and unavailable distinctly?
  What does a report show when the binary identity differs from the one the coverage
  was taken on?
* **Method.** Build a matrix of control × surface (JSON, text, Markdown, JUnit, SARIF,
  saved campaign) from the existing `ext_memo_transfer` control. Add negative controls:
  truncated, absent and mismatched-binary coverage.
* **Deliverable.** A verification note and a focused test set; implementation only if a
  surface fails the matrix.
* **Proposed acceptance (not registered).** Every cell is observed-correct or explicitly
  unavailable; no surface reports coverage for a mismatched binary.

### Q16 · REPLACEMENT PROPOSAL: coverage-informed scenario selection experiment

* **Inferred objective** (confidence: low to medium). Follows A07 and Q15, in the quality
  series after seeded generation (Q09) and coverage: study whether observed coverage can
  guide which seeded scenarios are kept, without breaking determinism.
* **Alternative reading.** Coverage-guided fuzzing at the byte level (the fuzz wrappers are host-only).
* **Research questions.** Does coverage-based ranking find the labeled faults in
  `fixtures/evaluation` sooner than seed order? Is the ordering deterministic for equal inputs?
  What happens where coverage is unavailable?
* **Method.** Offline experiment on owned fixtures only. Compare seed-order and coverage-ranked
  campaigns on faults found per scenario run. No change to default behavior.
* **Deliverable.** Experiment design and measured result, recorded as limited to the owned fixtures.
* **Proposed acceptance (not registered).** Both orderings are reproducible; the result states its
  fixture scope; unavailable coverage falls back to seed order and says so.

### Q25 · REPLACEMENT PROPOSAL: detection-effectiveness comparison of scenario strategies

* **Inferred objective** (confidence: **low**). Depends only on A07; the Q series is
  quality. The repository has labeled accuracy sets (Q24) and several generation
  strategies (seeded, guided, stateful) but no comparison of how much each finds.
* **Alternatives.** A metamorphic-relation catalog extension (builds on Q19); or something unrelated.
  The owner should pick, or reject.
* **Research questions.** Which strategy detects which labeled faults, at what execution cost?
* **Method.** Run each strategy against the labeled faulty escrows with fixed seeds and budgets.
* **Deliverable.** A reproducible comparison table in `docs/`, stating fixture scope.
* **Proposed acceptance (not registered).** Same seeds give the same table; no claim extends
  beyond the labeled fixtures.

### X23 · REPLACEMENT PROPOSAL: confidential-transfer configuration observability

* **Inferred objective** (confidence: low to medium). The X series follows X22 (TokenGroup).
  The inventory lists the confidential extensions as unsupported or untested, with two
  probes only (`ConfidentialTransferMint` accepted by itself with no behavior observed;
  combined with transfer fees it is rejected). A07 gates it, which fits an evidence-class
  question: amounts are encrypted, so existing amount invariants cannot apply.
* **Alternative reading.** Any other newer extension not yet inventoried.
* **Research questions.** Which `ConfidentialTransferMint` and account configuration fields are
  observable without zero-knowledge proofs? Which existing invariants become `Inapplicable`
  and why, with a recorded reason?
* **Method.** Probe on the pinned ELF only, in the same style as the existing X26 probes.
  Decode configuration (authority, auto-approve, auditor key presence). No proof generation.
* **Deliverable.** Inventory rows with evidence class, probe tests, and the exact reasons existing
  invariants do not apply.
* **Proposed acceptance (not registered).** Only configuration is claimed; no transfer behavior
  is claimed; every excluded invariant has a recorded reason.

### X24 · REPLACEMENT PROPOSAL: confidential fee, mint-burn and permissioned-burn dispositions

* **Inferred objective** (confidence: low). Follows X23. The inventory lists
  `ConfidentialTransferFeeConfig`, `ConfidentialMintBurn` and `PermissionedBurn`; two have
  interface-only prohibition rules and `PermissionedBurn` failed to initialize with
  `InvalidInstruction` (12).
* **Alternative reading.** A different extension family.
* **Research questions.** For each, does the pinned runtime match the interface rule for the
  combinations the rules forbid? What is the exact disposition for the pinned identity?
* **Method.** Initializer probes on the pinned ELF in valid and invalid combinations.
* **Deliverable.** Dispositions with evidence references in the composition matrix.
* **Proposed acceptance (not registered).** Each combination is observed, rejected-by-runtime or
  explicitly untested; interface-only rules stay labeled interface-only.

### S12 · REPLACEMENT PROPOSAL: assurance wording for unobservable-amount tokens

* **Inferred objective** (confidence: low). An assurance item after A07 and X23: what the
  framework may truthfully say about a program that handles tokens whose amounts it cannot decode.
* **Alternative reading.** Any assurance item that needs confidential-extension findings.
* **Research questions.** What can a campaign assert about such a token? What must reports say instead of `held`?
* **Method.** Apply the A07 classes to the X23 findings; draft report text and review it against
  the existing `not applicable` and `unavailable` semantics.
* **Deliverable.** A short assurance specification and tests that such steps never read as held.
* **Proposed acceptance (not registered).** An unobservable-amount step is never reported as a held
  check; the specification names what is and is not asserted.

### S13 · REPLACEMENT PROPOSAL: runtime-keyed assurance statements

* **Inferred objective** (confidence: medium). P2 and the only item here that receives the E12
  handoff along with A07: tie each assurance statement to the exact runtime identity it was
  measured on, so a statement is never read as holding on other runtimes.
* **Alternative reading.** A per-runtime regression gate rather than a wording change.
* **Research questions.** How does a report state which runtime identity an assurance
  applies to? How are unmeasured runtime pairs shown (the E12 matrix already says "Unmeasured")?
* **Method.** Extend the reading of the E12 matrix into assurance statements. Measuring other
  runtime versions needs those runtimes and is outside this proposal.
* **Deliverable.** A specification of the statement scope, and a report-level check that a
  statement without a runtime identity is shown as unscoped.
* **Proposed acceptance (not registered).** Every statement names its runtime identity or is shown as
  unscoped; unmeasured pairs are shown unmeasured.

### E18 · REPLACEMENT PROPOSAL: cross-runtime import check for portable evidence

* **Inferred objective** (confidence: low to medium). It follows E15 (portable evidence package) via
  PROVENANCE-1 and E12 (runtime matrix) via HANDOFF-1: what happens when a portable package
  captured on one runtime or host is imported where another runtime is pinned.
* **Alternative reading.** Provenance extensions beyond E14, or overlap with F02 saved-evidence comparison.
* **Research questions.** Which identity fields must match for evidence to be comparable?
  How does the importer say "different runtime" and what may it still show?
* **Method.** Build synthetic package pairs with differing runtime identity and check the importer
  and comparison output. Reuse the existing identity-mismatch controls; no new hosts.
* **Deliverable.** Test matrix and documentation, plus a change only where an importer hides a mismatch.
* **Proposed acceptance (not registered).** A runtime mismatch is always visible and never produces
  a parity claim.

## 4. What the owner can decide

For each proposal: accept as written, accept with a changed objective, or reject. An
accepted proposal still needs a normal assignment through the plan's own process. Until then
each item remains deferred research and no ID here is complete.
