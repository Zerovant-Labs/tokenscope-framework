# Q15 finding: the proposal's premise does not hold

> **REPLACEMENT PROPOSAL, adopted by the owner's delegate: Q15 stopped.** The original
> Q15 brief was not found. The adopted proposal (confidence **medium**; alternative
> reading: verification of the feature-gated SBF coverage build itself) assumed observed
> coverage is carried from owned controls to every report surface and asked for a
> control-by-surface verification matrix. This note records why that matrix cannot be
> built honestly. No test was written to fit it, and Q15 is not complete.

## Evidence

* **No producer attaches coverage to a trace.** `trace.instruction_coverage` is assigned
  only inside a report unit test. `SbfCoverage::to_observation` exists in the executor
  behind the `sbf-coverage` feature and is exercised only by `ext_memo_transfer`; nothing
  in the engine, adapters or core calls it.
* **Only one surface carries it.** `RunSummary.instruction_coverage` appears in the JSON
  report and in saved trace JSON. The text, Markdown, JUnit, SARIF, view and redacted
  renderers do not mention it.
* **The two halves are tested apart.** The executor test proves the conversion and the
  report test proves the JSON carry, using a hand-built record. No test runs a real
  execution into a report.

## Consequence

A control-by-surface matrix would be one real column (JSON, synthetic input) and several
empty ones. Filling the empty cells with "unavailable" would describe a missing wire, not
an observed absence.

## Decision

The owner's delegate chose option 2 below on 2026-12-18. Coverage stays a harness-level
observation and is not wired into the engine. The plain statement is in
[Instruction coverage in reports](../architecture.md#instruction-coverage-in-reports).
Q15 is still not complete.

**Q16 stays waiting.** Its adopted-proposal premise needs coverage carried through the
engine, which this decision rules out. It would need a new decision before it can start.

## Options that were put to the owner

1. Wire coverage from the harness into a campaign trace behind the existing feature, then
   verify it end to end. This is new behavior in the engine and adapters.
2. Keep coverage a harness-level observation and say so in the report documentation.
3. Retire Q15 as written.

Q16 depends on Q15 and stays waiting.
