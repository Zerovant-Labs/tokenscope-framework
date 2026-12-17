# PROPERTY-1 v1 · Property evidence

Framework owns the meaning of a property evaluation. This decision defines the logical record consumers may exchange once they have accepted the A02 handoff. ARTIFACT-1 continues to use schema_version 1. PROPERTY-1 describes evidence that can be supported by an artifact and its producer. It introduces no required JSON fields in existing artifacts.

## Identity and scope

Identify a property by the tuple **(producer namespace, property ID, definition version)**. The namespaces are `campaign_registry` and `batch_check`. Preserve the exact case-sensitive `InvariantDef.id` or `CheckSpec.id`. The version identifies an immutable definition within that namespace, including its preconditions, expected behavior and evaluation rules. For configurable registries and batch specs, bind the version to the issuing catalog or spec and its revision so independent authors can reuse a local ID without colliding. A changed predicate, selector, measurement rule or applicability policy needs a distinct definition version. A label, severity or source location cannot identify the definition.

A producer must resolve the tuple to exactly one definition before a consumer uses it for assurance. Preserve a legacy ID with unknown version when the source cannot establish the binding. Neither the artifact schema number nor the PROPERTY-1 contract version supplies a missing definition version. Matching IDs, titles, measured values or outcomes across namespaces establish no equivalence.

| Logical field | Meaning |
| --- | --- |
| Property identity | The namespace, ID and version above, with a reference to the definition. |
| Scope | Target and evidence source, run or batch identity, observation model where relevant, and the step or range covered. For a campaign identify the campaign, ordered run position and scenario ID. For a batch bind the saved input and result to the call position. Include the profile and requirement scope when claiming completeness. |
| Requirement | Required, optional or unknown for that scope. Cite the versioned declaration that made a property required and the evaluation positions it covers. Catalog membership alone leaves requirement unknown. |
| Expected behavior | State the precondition and predicate from the definition, including operands, units, sign, comparison and expected execution status as applicable. A corpus expectation describes the anticipated run outcome separately. |
| Observation reference | Identify the saved artifact by kind and immutable revision or digest, then locate the step and relevant fields or finding. Keep source IDs and exact measured values. Identify absent, unavailable or deliberately redacted detail explicitly. |
| Applicability and reason | Applicable, inapplicable or unknown, plus the producer-supported reason, such as a matched selector, unmet precondition or unavailable trace. If only the verdict survives, retain any implied applicability and mark the detailed reason unknown. |
| Recorded outcome | Held, violated, inapplicable, missing or unknown, with the supporting evaluation or diagnostic. Record observation availability independently. An observed step alone establishes no verdict. |

## Reading the two producers

**Campaign registry.** The registered definition evaluates a step in its trace context. The applicable catalog describes trace-level eligibility. A step can still receive `Verdict::NotApplicable`. Use the evaluation's zero-based position in `trace.steps`, even if the step's own index differs. Escrow checks can refer to before/after snapshots. Generic checks use the generic observation model and its recorded fields. For example, the escrow definition of `INV-ACCT-001` compares the increase in escrow credit with the increase in vault amount on a successful deposit. Carry `Held` or `Violated { observed }` as the verdict for that step. Carry `NotApplicable` as inapplicable. A saved violation finding can support its own scoped violation. The in-memory evaluation list is richer than the saved list of findings. [Registry and verdicts](../../crates/tokenscope-invariants/src/lib.rs) · [Trace and observation types](../../crates/tokenscope-model/src/trace.rs)

**Batch checks.** Resolve a finding's `rule_id` against the originating `CheckSpec` and its `step_index` against the paired call and observation. An omitted selector matches every paired step. A named selector matches the call's exact `fn_name`. An evidenced selector mismatch is inapplicable. An unpaired call has missing observation evidence. A failed `must_succeed` requirement ends evaluation of that step's check with a finding. A quantity comparison needs both operands. Preserve the evaluator's signed measurements and effective operator (le, ge, otherwise equality). An absent matching flow yields zero for delta only. Missing before/after measurements can produce a “cannot evaluate” finding. Preserve that diagnostic and mark the comparison outcome unknown. A demonstrated status failure or false comparison supports violated. An empty finding list cannot distinguish a successful evaluation, a skipped check or an absent operand. A held claim requires affirmative evaluation evidence for the applicable expectation. [Batch definitions and evaluator](../../crates/tokenscope-adapter/src/generic_checks.rs)

## Reading legacy artifacts and assessing completeness

Select the reader by artifact kind and supported schema version. Preserve campaign, scenario and finding IDs and the report's campaign reference. A campaign stores ordered run records. A setup error can leave the trace absent. A report's run summary can carry finding IDs, provenance and the applicability flag, with observations reachable only through available source evidence. Retain unknown provenance and unavailable observation details. Preserve the original run classification, including execution failures and expected rejections. [Campaign](../../crates/tokenscope-model/src/campaign.rs) · [Report construction](../../crates/tokenscope-report/src/lib.rs)

| Saved evidence | Permitted conclusion |
| --- | --- |
| `has_applicable_verdicts: true` | At least one held or violated evaluation occurred. Which properties were covered remains unknown from this flag alone. |
| `has_applicable_verdicts: false` | Zero applicable verdicts were recorded. The flag supplies no individual applicability reasons. |
| Flag absent or null | Applicability history is unknown. Keep that state through report projection. |
| Expected record or trace demonstrably absent | Mark evidence missing for the affected scope. Applicability stays unknown unless separately evidenced. |
| Detail intentionally redacted | Preserve the redaction state and any independently supported verdict and reference. If the remaining evidence cannot support the claim, mark it unknown. |

For completeness, start with an explicit versioned set of required properties and scopes. Match each required evaluation position to its own property identity, scope and recorded evidence. Report missing records, unknown versions and unresolved evaluations individually. A required inapplicable position can be accounted for as excluded only if its requirement policy allows that exclusion and the reason is evidenced. It contributes no applicable verdict. A violated requirement can have complete evidence and still fails its expectation. Claim satisfaction only when all required applicable positions have supported held verdicts and every exclusion is justified. State separately when there were zero applicable positions. Without a declared required set, completeness is unknown. A run pass, aggregate flag, finding count or collection of optional observations cannot supply the denominator.

## Reasons for inapplicability

A built-in campaign definition records, in the existing `reason` field of an inapplicable position, the precondition it found unmet while reaching the verdict. Examples are `the step did not fail` and `the step action is not a deposit`. The text is a diagnostic. Consumers test for its presence and display it, and must not branch on its wording.

The reason is absent when the evaluator cannot establish the exclusion: a step observation or raw account state that it needs was not captured, a transfer hook counter appears on one side only, or a quantity is negative. Such a position keeps its `inapplicable` verdict and stays incomplete. Held, violated, missing and unknown positions carry no exclusion reason. A custom invariant supplies its own reason through `inapplicability_reason`, and the default is none.

A definition the observation model does not implement, such as `INV-CONS-001` on a generic trace, is unsupported and records no reason, so it can never count as excluded. In the generic model a flow that no observation recorded is not evidence that the quantity does not exist: a missing vault, liability or share pair records no reason.

An excluded position is not a held verdict. Catalog counts keep `held` and `excluded` apart, and a property with no applicable position is never reported as satisfied, although a ledger or profile can be complete when another property held.

A generic verdict reads what was captured. `INV-AUTH-001` can report `held` for a rejected step whose observation and raw state were not captured, and `INV-ATOM-001` can report it from raw state alone. The built-in generic adapter captures both. A consumer of traces from another producer must check that they are present.

A reason never grants permission. The declaration's `allow_inapplicable` still decides whether the position is excluded. Saved ledgers are not rewritten and readers do not derive reasons, so an inapplicable position recorded without one stays incomplete. Producing reasons for an existing program requires a new run.

## Campaign property catalog

A ledger may also name its declaration bytes and record whether program and build identity matched them. A ledger that names a declaration without being bound to it has no accepted properties. [Declaration identity](declaration-identity.md)

Q23 derives a standalone `campaign_property_catalog` with `schema_version: 1` from a saved campaign. The catalog retains the original target, campaign and scenario IDs, ordered run position and finding references. Its `source_campaign_sha256` hashes the canonical typed campaign JSON without a trailing newline. Each scoped run references the versioned declaration and the observation digest from Q04. The catalog reader checks its own kind and version. Existing campaign and report artifacts keep their ARTIFACT-1 schemas.

| Count per property and run | Meaning |
| --- | --- |
| `required` | Distinct positions declared for the exact property identity. |
| `observed` | Required positions with a saved source step, independently of the verdict. |
| `held`, `violated` | Required positions with affirmative applicable verdicts. |
| `inapplicable` | Required positions with a recorded inapplicable verdict. |
| `excluded` | Inapplicable positions with an evidenced reason and permission to exclude them. |
| `missing` | Required positions lacking a step or an evaluation. The catalog records which is missing. |
| `unknown` | Required positions whose saved evidence does not resolve a verdict, such as a legacy definition version. |

The five outcome buckets `held`, `violated`, `inapplicable`, `missing` and `unknown` account for the required positions. A captured step with a missing evaluation contributes to both `observed` and `missing`. Exclusions are a subset of inapplicability. A complete property has `held + violated + excluded = required` for a nonempty declaration. These counts keep complete evidence, satisfaction and zero applicable verdicts distinct. A safety score is outside the contract.

A trace without a declaration carries unknown required-property history. A setup error can have an absent trace. A missing trace on an executed run and a stale observation digest have separate diagnostics. Malformed or ambiguous ledgers are unavailable. Finding-only artifacts retain their saved finding IDs, classification and unversioned invariant IDs. They supply no step numerator or denominator. Preserve Q22 redaction as reported. A redacted source can retain scoped outcome metadata while withholding the declaration and reasons needed to determine completeness.

Use `Campaign::property_evidence_catalog` or `tokenscope_report::render_property_catalog_json` for full-detail saved campaign evidence. The catalog can contain private provenance and evaluator diagnostics. `render_profile_assessment_json` attaches a PROFILE-1 disposition to the same catalog after checking scope, provenance and completeness. VIEW-1 continues to present the original saved artifacts without replaying them. [PROFILE-1 matching and migration](compatibility-profile.md) · [Redaction contract](evidence-redaction.md) · [VIEW-1 sample pack](../../fixtures/saved-evidence/manifest.json)

## Master documentation handoff

Master owns the product `FORMAT.md`. D05 hands off the following changes to the Master documentation owner for the next applicable composition review.

- In **Execution trace**, describe the optional Q04 `required_property_evidence` record, its versioned declaration, zero-based trace positions and observation digest. An absent declaration leaves required history unknown. Retain the existing meaning of `has_applicable_verdicts`.
- In **Campaign** and **Report**, distinguish required, observed, held, violated, inapplicable, excluded, missing and unknown. Clarify that saved summaries and legacy findings retain their original meanings and that required completeness is scoped independently of a run classification.
- Reference the separate `campaign_property_catalog` v1 output and the PROFILE-1 assessment when documenting their product entry points. Keep format kind/version, original source references, full-detail diagnostic handling and VIEW-1 redaction states visible. Retain the original ARTIFACT-1 schema-v1 readers for historical artifacts.

The Framework repository lead records review of this handoff. Master records adoption and rollback using HANDOFF-1 and M04 when the composed input changes. [Product FORMAT.md](https://github.com/Zerovant-Labs/tokenscope/blob/main/FORMAT.md)

## Local controls and limits

These checked-in schema-v1 corpus inputs pair the same scenario parameters with different targets. The expectation is safe to inspect directly. Neither file contains a trace or per-step evaluation. A consumer reading only these bytes can report the expected outcome and must leave the observed verdict unknown.

| Corpus input | Expected outcome and violated IDs | SHA-256 of file bytes |
| --- | --- | --- |
| [Corrected](../../fixtures/corpus/rc_887f80cfe420065b.json) | `pass`, empty violated list | `c09e8d127b9dc6cfad66224b9d4d351a8f1fd98d7dd9dae97fe3601d2b7f1366` |
| [Vulnerable](../../fixtures/corpus/rc_57eb493188fffb5c.json) | `invariant_violation`, `INV-ACCT-001`, `INV-SOLV-001` | `73f8e4788034a92016da6aa4353268b98811b98bf4f97ce4488368cf1ac30109` |

Q04 owns recording required-property evidence. Q22 owns its redaction rules. Consumers can roll back interpretation to their existing ARTIFACT-1 reader using the original saved bytes. This decision requires neither replay nor a data migration.
