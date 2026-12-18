# Support-boundary and evidence classes

> **Status: implements a REPLACEMENT PROPOSAL adopted by the owner's delegate (A07).**
> The original A07 brief was not found. This record follows the proposal in
> [replacement-proposals.md](../research/replacement-proposals.md#a07--replacement-proposal-support-boundary-and-evidence-class-decision-record):
> confidence **medium**; the alternative reading is that A07 was a specific technical
> spike unrelated to evidence vocabulary. It is not a recovered requirement, claims no
> historical requirement was met, and does not mark A07 complete. It changes no
> existing claim, field or wire name.

## Purpose

The framework already uses many words for "what is known". This record puts them in
one table, names the conflicts, and states what must hold before a row joins a support
matrix. It is documentation only.

## Evidence classes

| Class | Meaning | Counts as evidence of behavior |
| --- | --- | --- |
| Observed | A recorded value, verdict or measurement exists | Yes |
| Excluded | Inapplicable with a recorded reason, and the declaration allows exclusion | Accounts for a position, not a held result |
| Absent | The source establishes the detail does not exist | No |
| Missing | A required record is demonstrably not there | No |
| Unavailable | The source cannot carry usable detail | No |
| Unknown | The source does not resolve the value | No |
| Redacted | Detail was deliberately withheld | No |
| Unsupported | No claim is made. The runtime may still process the input | No |
| Prohibited | The interface source or an observed runtime rejection forbids it | Only if observed |
| Untested | In scope, with no observation recorded | No |
| Inconclusive | Observations exist but do not settle behavior, or sources disagree | No |
| Out of scope | Deliberately outside the stated identity | No |

Only **Observed** (held or violated) and **Excluded** (with its reason) contribute to a
completeness count. Every other class is a gap and is reported as one.

## Where each existing vocabulary lands

| Existing term | Source | Class |
| --- | --- | --- |
| `Evidence::Observed`, `Absent`, `Missing`, `Unknown`, `Redacted`, `Unavailable` | `evidence_view.rs` | Same names |
| `RequiredPropertyOutcome::Held`, `Violated` | `trace.rs` | Observed |
| `RequiredPropertyOutcome::Inapplicable` with reason, exclusions allowed | `trace.rs` | Excluded |
| `Inapplicable` without a reason, or exclusions not allowed | `trace.rs` | Gap. See `PositionDiagnostic` codes `inapplicable_without_reason` and `inapplicable_not_allowed` |
| `RequiredPropertyOutcome::Missing`, `Unknown` | `trace.rs` | Missing, Unknown |
| `IdentityMatch::Equal`, `Different` | `trace.rs` | Observed |
| `IdentityMatch::Unavailable` | `trace.rs` | Unavailable, Unknown, Missing or Redacted. See conflict 1 |
| `ScopeCheck::Matched`, `Mismatched` | `compatibility_profile.rs` | Observed |
| `ScopeCheck::Absent`, `Missing`, `Unknown`, `Redacted`, `Unavailable` | `compatibility_profile.rs` | Same names |
| `CompatibilityDisposition::Verified`, `Restricted`, `Failed` | `compatibility_profile.rs` | Observed |
| `CompatibilityDisposition::Unsupported`, `Untested`, `Inconclusive` | `compatibility_profile.rs` | Same names, see conflict 2 |
| Inventory `Supported`, `Unsupported`, `Prohibited`, `Untested`, `Inconclusive` | `supported-extensions.md` | Observed, and the same names |
| Matrix `Measured`, `Unsupported`, `Not measured` | `supported-extensions.md` | Observed, Unsupported, Untested |
| `Out of scope` in the D10 table | `supported-extensions.md` | Out of scope |
| `unmeasured` in the E12 matrix | `toolchain.md` | Untested |

## Conflicts found

None is resolved by changing a claim. Each is resolved by wording rule.

1. **`IdentityMatch::Unavailable` collapses four classes.** A missing, unknown, redacted
   or unavailable value all read as `Unavailable`. Rule: read it as "not established" and
   take the precise class from the `Evidence` of the compared field.
2. **"Unsupported" has two strengths.** In PROFILE-1 it means a producer *explicitly
   reported* the scoped operation unsupported. In the support matrix it means *no support
   is claimed*, which includes never having looked. Rule: a matrix row says which one.
3. **"Untested", "Not measured" and "unmeasured" name one state** in three documents.
   Rule: prefer **Untested** in new text; leave existing text as it is.
4. **"Out of scope" has no PROFILE-1 disposition.** It exists only in the D10 table.
   Rule: it stays a documentation class and is never converted into a profile disposition.
5. **"Missing" has two readings in the property catalog**: no step at the position or no
   verdict for an existing step. The catalog's `absence_reason` and the
   `observation_missing` / `evaluation_missing` diagnostic codes already separate them.

## Entry criteria for a new support-matrix row

A row may be added only when all of these are recorded:

1. The exact identity: ELF digest, interface version, engine, compiler and host.
2. The class, from the table above, and for Unsupported which strength (conflict 2).
3. For **Observed**: the named test or run, and that it passed on the hosts listed.
4. For **Prohibited**: whether the rule is interface-only or observed on the runtime.
5. For **Inconclusive**: which sources disagree.
6. What the row does *not* claim. A row never extends to another identity.

When the pinned ELF and a newer interface disagree, the pinned ELF's behavior applies to
the pinned identity only and the row is Inconclusive until an observation settles it.

## Not covered

No new runtime measurement was made. No existing row changed strength. Renaming wire
values is out of scope; the names above already exist.
