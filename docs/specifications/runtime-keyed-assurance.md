# Runtime-keyed assurance statements

> **Status: implements a REPLACEMENT PROPOSAL adopted by the owner's delegate (S13).**
> The original S13 brief was not found. This follows the proposal in
> [replacement-proposals.md](../research/replacement-proposals.md#s13--replacement-proposal-runtime-keyed-assurance-statements):
> confidence **medium**; the alternative reading is a per-runtime regression gate rather
> than a wording and scoping change. It is not a recovered requirement and does not mark
> S13 complete. It builds on the class definitions in [evidence-classes.md](evidence-classes.md)
> and on the runtime matrix in [toolchain.md](../toolchain.md#e12-runtime-control-matrix).
> Master's dispositions record E12 as completed and accepted by the owner, so the
> prerequisite is met. This repository holds no acceptance record of its own.

## Rule

An assurance statement about a run holds for the runtime it was measured on and for no
other. A statement is **scoped** when the run records both:

* the runtime name and immutable version (`ExecutionEnvironment.runtime`, observed), and
* the SHA-256 of the dependency lock it was built with (`ExecutionProvenance`).

Otherwise it is **unscoped**, and says why. Unscoped never means another runtime would
behave the same, and a scoped statement never extends to an unmeasured runtime. The E12
matrix lists unmeasured combinations as unmeasured; that stays the answer for them.

## What already enforces this

PROFILE-1 assessments already key to the runtime: an unavailable runtime gives scope
`Unavailable` and a different one gives `Mismatched`, and both yield an `Inconclusive`
disposition (see `compatibility_profile.rs` tests). Nothing here changes that.

## What this adds

`tokenscope_report::assurance_scope(&RunRecord) -> AssuranceScope` covers plain campaign
runs, which have no profile. It is derived on read, adds no field to any saved format
and changes no existing output.

| Result | Reason |
| --- | --- |
| `Scoped` | Runtime observed and lock recorded as a 64-character digest |
| `Unscoped(NoTrace)` | The run failed setup and executed nothing |
| `Unscoped(NoEnvironment)` | The trace records no environment (an older producer) |
| `Unscoped(RuntimeNotObserved)` | Runtime is unknown, unavailable, missing or redacted |
| `Unscoped(LockNotRecorded)` | Runtime observed, lock absent, `unavailable` or malformed |

The saved fixtures `campaign-v1.json` and `legacy.json` carry no environment and are
therefore unscoped. That is a property of those fixtures, not a defect in them.

## Output formats are unchanged

`assurance_scope` is a library function. No rendered format emits its result: the JSON
report, saved campaign and trace JSON, text, Markdown, JUnit, SARIF, view and redacted
outputs are byte-for-byte as before. The owner's delegate decided on 2026-12-18 to keep
them that way.

## Not covered


Measuring other runtime
versions needs those runtimes and is outside this specification.
