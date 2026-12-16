# Declaration identity v1

A required-property ledger can name the exact declaration it was recorded under
and say whether the run's program and build matched it. Planning revision:
`TS-R2-7CB93BB6-P01`. This answers items A and C of the Framework amendment in
the product's `required-property-evidence-integration.md` (at `82f20ae`). Item B
is a [proposal](#proposed-pre-execution-check) and is not implemented.

## Recorded fields

Both are optional additions to `required_property_evidence` in schema v1.

| Field | Meaning |
| --- | --- |
| `declaration_sha256` | SHA-256 of the exact bytes passed to `CompatibilityProfile::from_json` |
| `identity` | `bound`, `mismatched` or `unestablished` |

The Framework computes the digest while reading the bytes, and
`PropertyRequirements::from_profile` carries it into each ledger. There is no
setter. A declaration built in code, deserialized without `from_json`, produced
by `IssuerPolicyProfile::bind`, or changed after reading has no digest, and
records neither field.

`identity` compares the trace's recorded provenance with the declaration's
`target.program_id`, `target.elf_sha256` and `runtime.dependency_lock_sha256`:

- `mismatched`: either digest differs, or other programs were recorded and the
  declared one was not.
- `unestablished`: nothing differs, and a digest needed for the comparison was
  not recorded. A lock recorded as `unavailable` is the usual cause.
- `bound`: both matched.

The comparison happens after the run. It does not stop or change execution.

## Declaration match

`RequiredPropertyEvidence::declaration_match` compares a ledger with a
declaration the reader holds: `matching`, `mismatched`, or `unavailable` when
either side has no digest.

## What accepts the evidence

A ledger that names a declaration and is not `bound` is not accepted.

| Reader | Effect |
| --- | --- |
| `is_complete`, `is_satisfied` | Incomplete, and never satisfied. A recorded violation still reads as violated |
| Property catalog | `properties` unavailable, gap `identity_mismatched` or `identity_unestablished` |
| Strict JUnit | A passing run is `inconclusive` |
| Profile assessment | With a declaration read from bytes, only a `bound` ledger with the same digest counts. A ledger with a digest does not count for a declaration without one |
| VIEW-1 | Exposes both fields. `complete` is false and `satisfied` is not true |
| Saved comparison | Different digests are `incompatible`. One missing digest, or an unbound side, is `unavailable` |

## Redaction

Neither field is exported in the redacted report: the digest identifies a
private declaration. A ledger that is not bound exports no required positions,
and its details read `unavailable`.

## Historical artifacts

A ledger with neither field reads and serializes as before and gains neither.
It makes no identity claim, so declaration-free readers, including strict JUnit,
treat it as they did. A declaration-bound assessment does not count it.

## Compatibility

- A profile assessment with a declaration read by `from_json` now returns
  `inconclusive` for ledgers recorded without a digest, including ones it
  previously reported `verified` or `restricted`. Record again to bind them.
- `CompatibilityProfile` has a new `source` field, and the ledger, catalog and
  view structs have new fields. Code that builds them with struct literals must
  add the fields. `CatalogEvidenceGap` has two new variants.
- Earlier Framework revisions accept the new ledger fields, ignore them and drop
  them on rewrite. A consumer on an earlier pin accepts a mismatched ledger.

## Limits of integrity verification

- Nothing is signed. Anyone who can write a saved file can change its verdicts,
  digest and identity together, or remove both fields so it reads as historical.
- `observation_sha256` covers the observations and provenance, not the ledger.
- The declaration digest shows which bytes were named. It does not show who
  reviewed them or that they were reviewed.
- Identity covers the declared program and the dependency lock. It does not
  cover other loaded programs such as a transfer hook, the runtime name or
  version, or the issuer policy. The lock digest is what the host application
  supplied through `set_runtime_dependency_lock_sha256`.

To detect alteration, keep the SHA-256 of the whole saved file somewhere its
writer cannot reach, or use a portable evidence package and hold its digest.

## Samples

[`fixtures/declaration-identity`](../../fixtures/declaration-identity/SHA256SUMS)
is synthetic and submitted for review. Each campaign is the saved
`campaign-v1.json` observations re-evaluated by the recording code under a
synthetic declaration and lock; nothing was executed to produce it. A test
reproduces them byte for byte.

| Case | Campaign | Declaration | Match, identity, assessment |
| --- | --- | --- | --- |
| Matching | `campaign-bound-v1.json` | `declaration-v1.json` | matching, bound, verified |
| Mismatched declaration | `campaign-bound-v1.json` | `declaration-edited-v1.json` (same version) | mismatched, bound, inconclusive |
| Mismatched program | `campaign-mismatched-v1.json` | `declaration-other-binary-v1.json` | matching, mismatched, inconclusive |
| Unbound | `campaign-unbound-v1.json` | `declaration-v1.json` | matching, unestablished, inconclusive |
| Historical | `../saved-evidence/campaign-v1.json` | `declaration-v1.json` | unavailable, none, inconclusive |

The assessment column takes runtime and issuer policy as observed.

## Proposed pre-execution check

For separate review. Not implemented, and no file below is changed for it.

**Gap.** `identity` is written after the run, so a mismatched program still
executes. The amendment asks for a refusal before any instruction, for the whole
campaign, with the compared bytes being the executed bytes.

**Design.**

1. `TargetAdapter` gains a method with a default of "cannot pin". The escrow
   adapter implements it: read each program once, and return their digests with
   an adapter that executes those buffers instead of reading the files again.
2. `Engine` gains `run_campaign_checked`, returning
   `Result<Campaign, IdentityRefusal>`. It pins once, compares the program and
   lock with the requirements, and returns `Err` on a mismatch before running
   any scenario. Unestablished identity runs and is recorded as such. An adapter
   that cannot pin is unestablished.
3. Existing `run_*` methods keep their behavior.

| File | Change |
| --- | --- |
| `crates/tokenscope-adapter/src/lib.rs` | Pinning method on `TargetAdapter` |
| `crates/tokenscope-adapter/src/escrow.rs` | Pin and execute the same buffers |
| `crates/tokenscope-core/src/lib.rs` | `run_campaign_checked` and the refusal type |
| `crates/tokenscope-core/tests/declaration_identity.rs` | Mismatched program and lock execute nothing; serial and parallel agree |
| `docs/specifications/declaration-identity.md` | Contract |

**To decide.** Whether spec-driven SBF targets are in scope; they need
`generic_sbf.rs` too and are left out above. Whether a declaration should name
companion programs such as the transfer hook, which PROFILE-1 cannot express.

## Consumer handoff

For Master. No consumer code or pin changes here.

1. Read the declaration with `from_json` from the file's bytes, for recording
   and for assessment. Set the dependency lock digest before running.
2. The product's own completeness report reads the property catalog, so an
   unbound ledger already shows as unavailable there. Show the gap.
3. A claim about a specific declaration must also require `matching`. The
   catalog carries `declaration_sha256` for that; counts alone do not check it.
4. Recording that refuses before execution waits for the proposal above.
