# Cross-runtime import check

> **Status: implements a REPLACEMENT PROPOSAL adopted by the owner's delegate (E18).**
> The original E18 brief was not found. This follows the proposal in
> [replacement-proposals.md](../research/replacement-proposals.md#e18--replacement-proposal-cross-runtime-import-check-for-portable-evidence):
> confidence **low to medium**; the alternative readings are provenance extensions beyond
> E14, or overlap with the F02 saved-evidence comparison. It is not a recovered
> requirement, claims no historical requirement was met, and does not mark E18 complete.

## Question

When evidence captured on one runtime is read where another is pinned, does the importer
or comparison hide the difference, or let it read as parity?

## Result: no mismatch was hidden

The premise that an importer might hide a mismatch did not hold. The existing
[saved comparison](saved-comparison.md) already compares the runtime. No importer or
comparison code was changed. This revision adds the regression matrix that pins the
behavior, in `crates/tokenscope-report/src/tests.rs` (`cross_runtime_import`).

| Varied alone | Comparison field | Eligibility | Values compared |
| --- | --- | --- | --- |
| Runtime name | `runtime` | Incompatible | None |
| Runtime version | `runtime` | Incompatible | None |
| Runtime features | `runtime` | Incompatible | None |
| Dependency lock | `runtime_lock` | Incompatible | None |
| Host OS | `platform` | Incompatible | None |
| Host architecture | `platform` | Incompatible | None |
| Compute limit | `limits` | Incompatible | None |
| Runtime recorded as unknown, unavailable, missing or redacted, on either side | `runtime` | Not eligible | None |
| Provenance (lock) absent on one side | `runtime_lock` | Not eligible | None |
| Two members of one portable package, runtimes differing | `runtime` | Incompatible | None |

Identical identity is Eligible. The package case confirms that reading members from a
package does not weaken the check, because comparison works on each member's original bytes.

## What this does not show

* Eligible means the recorded identity matches, not that behavior is the same elsewhere.
* The fixtures are synthetic. No second real runtime was measured.
* Redacted reports and legacy summaries still lack the context for numeric comparison, as
  [saved-comparison.md](saved-comparison.md) states.
