# Declaration identity v1

Planning revision `TS-R2-7CB93BB6-P01`. This contract covers the identity fields,
saved samples, report-time validation and [checked campaign execution](#checked-campaign-execution)
for the `demo-escrow-vulnerable` and `demo-escrow-corrected` controls in the
[Master amendment](https://github.com/Zerovant-Labs/tokenscope/blob/673539e63caa2317249222de6d79664cb801a22a/docs/decisions/required-property-evidence-integration.md#required-framework-amendment-dependency-request).

## Fields and source compatibility

| Schema v1 location | Additive fields |
| --- | --- |
| ARTIFACT-1 trace `required_property_evidence` | `declaration_sha256`, `identity` |
| PROPERTY-1 `campaign_property_catalog.runs[]` | `declaration_sha256`, `identity`; `evidence_gap` can be `identity_mismatched` or `identity_unestablished` |
| VIEW-1 `execution.required_properties.value` | `declaration_sha256`, `identity`, with the same existing completeness and satisfaction fields |

`CompatibilityProfile::from_json` hashes the exact UTF-8 input bytes, including
whitespace and the final newline. `PropertyRequirements::from_profile` carries
that lowercase SHA-256 into ledgers for the declared target, observation model
and scenario IDs. `CompatibilityProfile::declaration_sha256` returns no digest
for values built in code, deserialized directly, produced by
`IssuerPolicyProfile::bind`, or whose current content differs from what was read.
Unchecked execution with a declaration without a digest records neither field.
Checked execution marks a resulting in-scope ledger `unestablished` and leaves
the declaration digest absent.

Rust struct literals must supply `CompatibilityProfile::source` with
`Default::default()` and initialize the two optional fields on
`RequiredPropertyEvidence`, `PropertyCatalogRun` and `RequiredPropertiesView`.
Exhaustive matches on `CatalogEvidenceGap` must handle the two new variants.
`source` is excluded from JSON and value equality. The corrective revision
adds data-only methods on `ExecutionTrace` and uses the schema-v1 fields above.

## Identity and evidence

**Declaration bytes.** `RequiredPropertyEvidence::declaration_match` returns
`Matching` for equal digests, `Mismatched` for different digests and
`Unavailable` if either digest is absent or malformed. Equal profile IDs and
versions do not establish a match.

**Recorded program and build.** The built-in escrow trace identifies its primary
program through one nonempty `accounts[]` entry labeled `program`. The check
compares that ID, the ELF digest for that ID in `provenance.program_elf_sha256`
and `provenance.runtime_dependency_lock_sha256` with the declaration. A loaded
Token-2022 program or transfer hook cannot stand in for the primary program.

| `identity` | Interpretation |
| --- | --- |
| `bound` | The primary program ID, ELF digest and build-lock digest all match. |
| `mismatched` | A recorded primary program ID or a valid digest differs. A known mismatch takes precedence over missing information. |
| `unestablished` | Required identity is absent, ambiguous or malformed, or the trace is outside the supported built-in controls. A missing primary digest stays unestablished even if a companion's digest was recorded. |

**Observed evidence.** Use `Campaign::assess_compatibility_profile` with the
saved campaign, the exact declaration, independently observed context and an
explicit assessment time. It checks the stored digest and binding, recomputes
program and lock identity from the trace, and checks scenario configuration,
model, profile version, observation digest, property identities, step positions,
exclusion policy and validity. Every declared scenario needs a matching run and
at least one applicable held verdict. Required positions must have affirmative
verdicts or a permitted, reasoned exclusion. Unresolved evidence in an in-scope
run keeps the scope incomplete, and a supported required violation fails it.
Runtime name and version, issuer policy and scope remain separate observed
context. The low-level `CompatibilityProfile::assess` expects evidence already
vetted by its producer.

**Campaign disposition.** Master owns acceptance. It requires satisfied declared
scope and rejects unexpected execution failure, setup error or recorded
violation in any run, including undeclared runs, or a missing declared scenario.
The recorded scenario outcome and expected rejection semantics stay intact.
Framework's scoped result describes the required properties and can be
`verified` or `restricted` while Master rejects the campaign.

| Reader without declaration bytes | Behavior |
| --- | --- |
| Ledger `permits_acceptance`, `is_complete`, `is_satisfied` | Check stored fields in isolation. Ineligible evidence cannot be complete or satisfied. A recorded violation stays visible as violated. |
| Property catalog and strict JUnit | The catalog also requires supporting primary-program and lock provenance for a `bound` claim. Unbound results have unavailable properties and an identity gap. Strict JUnit renders an affected passing run as inconclusive. |
| VIEW-1 | Retains observed positions and the binding state. Unbound evidence has `complete: false` and never has `satisfied: true`. |
| Saved and replay comparisons | Different known declaration digests are incompatible. Missing, stale or unbound evidence on either side makes comparison of declaration-bound property evidence unavailable. |
| Redacted report | Omits both declaration fields. Unbound evidence contributes no required positions and its details are unavailable. |

A standalone catalog, VIEW-1 projection or JUnit result describes the recorded
claim. For acceptance against a supplied declaration, revalidate against the
source trace. In particular, a saved `bound` claim from PR #30 can name a
companion as the target. Its correction requires comparing the actual declaration
with the primary program in the saved trace.

## Historical behavior and integrity

A schema-v1 ledger with neither field keeps its original serialization, catalog,
VIEW-1, redaction and declaration-free JUnit interpretation. Historical evidence
does not acquire a digest or bind to a supplied declaration. Requirements
constructed without an exact byte source retain their prior scoped assessment
behavior on unchecked execution. Earlier Framework revisions can read the
additive JSON and can lose the new fields on rewrite. Declaration-bound acceptance
requires a reader that validates these fields. Rollback can use the original saved artifacts
with their historical interpretation.

The trace's `observation_sha256` covers the observation payload and provenance.
It excludes the ledger. The recorded lock digest comes from the host via
`set_runtime_dependency_lock_sha256`. Binding covers the declared primary ELF
and host lock digest. It provides no attestation of companion ELFs, runtime
name or version, issuer policy, or author review. To detect saved-file changes,
retain an independently trusted whole-file or portable-package digest.

## Reviewed synthetic samples

The existing samples were reviewed against their expected identity and evidence
outcomes. They reproduce byte for byte from saved synthetic observations through
the recording code. Their [SHA-256 manifest](../../fixtures/declaration-identity/SHA256SUMS)
covers all seven files, including the historical input. Paths below are relative
to `fixtures/declaration-identity/`.

| Case | Campaign | Declaration | Digest match / identity / scoped assessment |
| --- | --- | --- | --- |
| Matching | `campaign-bound-v1.json` | `declaration-v1.json` | matching / bound / verified |
| Edited declaration, same version | `campaign-bound-v1.json` | `declaration-edited-v1.json` | mismatched / bound to original / inconclusive |
| Mismatched ELF | `campaign-mismatched-v1.json` | `declaration-other-binary-v1.json` | matching / mismatched / inconclusive |
| Unestablished lock | `campaign-unbound-v1.json` | `declaration-v1.json` | matching / unestablished / inconclusive |
| Historical ledger | `../saved-evidence/campaign-v1.json` | `declaration-v1.json` | unavailable / absent / inconclusive |

Assessment uses the sample's synthetic target, runtime, issuer policy and scope
as observed, at Unix time `2`. The bound passing sample is eligible for Master's
proposed acceptance rule. The live tests exercise both built-in controls and
check refusal on the checked path and recorded mismatched evidence on the
unchecked path.

<!-- Retain the anchor from the approved proposal. -->
<a id="pre-execution-blocker"></a>

## Checked campaign execution

`EscrowAdapter::prepare_campaign` validates every scenario and its target.
It reads the primary ELF once, reads the hook ELF once when any scenario requests
`TransferHook`, and captures the host's effective dependency lock digest. The
returned `PreparedEscrow` implements `TargetAdapter` using those immutable buffers.
Trace provenance uses the hash of the owned primary buffer, the captured lock and
the hash of any hook buffer used by the harness. Source-file replacement or
deletion after preparation cannot change the loaded bytes or their provenance.

```rust
// tokenscope_adapter::EscrowAdapter
pub fn prepare_campaign(&self, scenarios: &[Scenario]) -> Result<PreparedEscrow, ExecError>;

// tokenscope_adapter::PreparedEscrow
pub fn primary_program_id(&self) -> String;
pub fn primary_elf_sha256(&self) -> &str;
pub fn runtime_dependency_lock_sha256(&self) -> Option<&str>;

// tokenscope_core::Engine
pub fn run_campaign_checked(
    &self,
    target: &str,
    seed: u64,
    scenarios: &[Scenario],
    jobs: NonZeroUsize,
    cancelled: &AtomicBool,
) -> Result<Option<Campaign>, CheckedCampaignError>;

// tokenscope_invariants::PropertyRequirements
pub fn declared_identity(&self) -> Option<(&ProfileTarget, &str)>;
```

Set the host's lock digest via `set_runtime_dependency_lock_sha256` and attach
`PropertyRequirements::from_profile` from a `CompatibilityProfile::from_json`
using the original declaration bytes. Then call `Engine::run_campaign_checked`.
The engine selects the built-in adapter, prepares the entire scenario set and
checks `target_id`, `program_id`, `elf_sha256` and `dependency_lock_sha256` before
setup or worker dispatch. A known difference returns
`CheckedCampaignError::IdentityMismatch { field, expected, actual }`. Invalid
scenarios and unreadable required binaries return `Preparation(ExecError)`.
Other campaign targets return `UnsupportedTarget(String)`.

`Ok(Some(campaign))` carries ordered results with the existing worker bound.
Use `NonZeroUsize::MIN` for serial execution. A cancelled run returns `Ok(None)`.
In-flight scenarios finish, and cancelled campaigns produce no partial artifact.
Missing lock identity can run and records `unestablished` for in-scope evidence.
An independently known mismatch still refuses execution. The check covers all
supplied scenarios, including ones outside the declared property scope. Use
`Campaign::assess_compatibility_profile` afterward for scoped satisfaction and
apply the all-run outcome gate separately for overall disposition.

The checked interface covers the two built-in escrow adapters. Custom registration
and generic SBF use the existing unchecked entry points. Hook bytes are
prepared for execution and provenance. Declaration binding covers the
primary escrow program and the host-registered lock. Preparation snapshots readable
bytes. ELF loading and runtime setup use the existing harness. The checked data
path uses ARTIFACT-1, PROPERTY-1, PROFILE-1 and VIEW-1 schema v1 and the existing
identity states.

### HANDOFF-1 for checked execution

Producer base `2f14789c5fb161cd155032805d57f07c7d0a1b3b` (Framework PR #31 merge).
The checked Framework PR carries the revision and verification receipts. This is
a new component revision.

| Consumer | Adoption |
| --- | --- |
| Master V08 and Draft PR #50 | Call `Engine::run_campaign_checked` for both owned controls. Handle typed refusal and cancellation before recording an artifact. Preserve the original declaration bytes, revalidate saved evidence with the Framework assessment, and apply the separate campaign disposition gate. |
| Scan compatibility adoption | Reuse the Framework-written campaign and exact declaration for the Framework assessment. Use the checked Framework entry point for any live recording of these built-in controls. Generic targets and in-memory policy bindings supply no declaration-bound evidence. |

For rollback, retain the original declaration bytes and saved schema-v1 artifacts.
Return the adopting integration to Framework `2f14789c5fb161cd155032805d57f07c7d0a1b3b`
and disable checked declaration recording until the checked API is available
again. Keep the existing assessment for saved evidence. The immutable Master
M04-3 pin is independent of this revision.


## HANDOFF-1 consumer amendments

Producer `tokenscope-framework` for Master PR #50. Base revision
`21328294d12a1fac1f94fc9278cd446b7bd79ca0` (Framework PR #30 merge).
The corrective PR records the immutable tested revision, its Framework CI
and the reviewer disposition. The interface is Declaration identity v1 using
ARTIFACT-1, PROPERTY-1, PROFILE-1 and VIEW-1 schema v1.

| Consumer | Required amendment before adoption |
| --- | --- |
| Master · `tokenscope:V08` | Preserve and hash original declaration bytes, set the effective lock digest and use the full saved-campaign assessment. Report declaration identity, declared scope and campaign disposition separately. Apply the all-run outcome gate and keep the legacy report default. Adopt the checked owned-control interface before enabling checked recording. Update FORMAT and the V08 record through the separate adoption process. |
| Scan · `tokenscope-scan:X28` | Preserve the observed target, program, runtime and lock as observations. An `IssuerPolicyProfile::bind` result is an in-memory declaration and carries no exact-byte identity. Use the accepted Framework assessment and matching saved declaration and campaign for any declaration-bound result. Metadata matches and generic or batch controls supply no campaign binding. |
| Web · `tokenscope-web:WEB10`, `tokenscope-web:WEB12` | Read the optional ledger, catalog and VIEW-1 fields and both identity gaps. Show original outcomes, missing identity and the Framework assessment independently. A declaration-specific positive result requires the Framework-validated source and exact declaration digest and at least one held verdict in each declared scenario. Preserve historical and redacted display and gate scoped comparisons on compatible identity. |
