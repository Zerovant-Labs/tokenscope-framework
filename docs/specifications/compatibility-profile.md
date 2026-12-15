# PROFILE-1 v1 · Scoped compatibility profiles

Framework owns the profile declaration and the disposition of a scoped assessment. The profile describes the behavior to evaluate for a particular target, program binary, runtime and issuer policy. Scan supplies observations about targets. The profile is a TokenScope contract and carries no Solana standards or certification authority.

## Declaration

A standalone JSON declaration has `kind: "compatibility_profile"` and `schema_version: 1`. The `profile.id` and `profile.version` identify an immutable declaration. This version is independent of the artifact schema and the PROPERTY-1 definition versions.

| Field | Meaning |
| --- | --- |
| `target` | Framework `target_id`, `program_id` used in provenance, and `elf_sha256` of that binary. |
| `runtime` | Runtime `name`, immutable version or revision, and `dependency_lock_sha256`. |
| `issuer_policy` | Versioned `declaration` with a SHA-256 reference to the declared issuer policy bytes. The issuer supplies the policy. |
| `scope` | `campaign` with one observation model and explicit scenario IDs, or `batch` with the SHA-256 of its saved input spec. Campaign scenario IDs form a set. |
| `required_properties` | Exact PROPERTY-1 identity and distinct zero-based positions per scoped scenario trace or batch. The positions refer to source arrays. |
| `exclusions` | Explicit out-of-scope subjects with reasons. A restriction applies to the stated subject. |
| `validity` | Unix seconds with an inclusive `not_before` and exclusive `expires_at`. |

Digests use 64 lowercase hexadecimal digits. Campaign requirements use the `campaign_registry` namespace. Batch requirements use `batch_check`. `allow_inapplicable` permits exclusion of a required position only when the evaluator supplies an evidenced reason. A named scope exclusion cannot excuse a missing required verdict.

## Scoped dispositions

Assessments match the observed target and binary, runtime, issuer policy, and observation scope to the declaration at an explicit assessment time. Captured context remains independent of the declaration. Keep missing, unknown, redacted and unavailable context distinguishable when reporting mismatches.

| Disposition | Required evidence within matched, current scope |
| --- | --- |
| `verified` | All required positions are accounted for and at least one applicable verdict held. |
| `restricted` | The same affirmative evidence, qualified by explicit profile exclusions. |
| `unsupported` | The producer explicitly records lack of support for the scoped operation. |
| `untested` | The producer explicitly records that the scope has yet to be assessed. |
| `inconclusive` | Evidence or identity is unresolved, the declaration is outside its validity window, or there were zero applicable required verdicts. |
| `failed` | A supported required position was violated. |

The assessment retains the producer's evidence state separately from the disposition. A legacy run outcome, the any-applicable flag, or a scanner metadata match alone supplies no required-property coverage. Matching any assessment to its evidence requires the versioned declaration, the saved source references and the scoped property results. [PROPERTY-1 evidence semantics](property-evidence.md) · [VIEW-1 source and availability types](../../crates/tokenscope-model/src/evidence_view.rs)

## Adoption and migration

1. Read the declaration using `CompatibilityProfile::from_json`. Resolve the profile ID and version from the accepted producer record. Bind the target program binary, runtime and issuer policy using independent observations.
2. For campaign producers, `PropertyRequirements::from_profile` selects the declaration's scenarios, observation model and required positions. Store the resulting Q04 evidence with the trace as usual. Configuration supplies the requirement scope. The trace's content and provenance supply the observed scope.
3. Derive the Q23 catalog from the saved campaign. For a campaign assessment, Framework checks the saved scenario fingerprint, observed program ELF, runtime lock and exact declared requirements for each in-scope run. Independent context supplies runtime naming/version and issuer-policy identity. A missing run or an unexpected execution failure prevents an affirmative result. A supported required violation can establish failure even when other evidence is incomplete.
4. Share the assessment with the exact declaration and the saved source reference. Use the catalog's per-run property identities and trace positions to inspect the supporting evidence. Report the restrictions alongside a restricted result.

| Change | Migration |
| --- | --- |
| Scope, exclusion, required position, validity, runtime, binary or issuer policy changes | Issue a new immutable profile revision. Assess again against that revision and preserve the old declaration and its prior evidence for historical reads. |
| A property's predicate, preconditions or evaluation policy changes | Use a new PROPERTY-1 definition version and update the consuming profile revision. |
| A breaking change to the profile JSON shape or field meanings | Introduce a new PROFILE-1 schema version and keep the version-1 interpretation available to version-1 consumers. |
| Existing schema-v1 campaign or report lacks a profile or runtime fingerprint | Retain the original bytes and its unknown or unavailable fields. Use the original artifact reader or VIEW-1 while collecting any missing evidence for a fresh assessment. |

Rollback consists of restoring the original declaration, source artifact references and reader. A current assessment also requires that the restored declaration remain within its validity interval and that the new observations match its scope. Published catalog references apply to their recorded source, including its effective adapter configuration when recorded. Batch declarations are part of the schema. The Q23 assessment adapter reads campaign evidence, with batch evaluation and Scan adoption following their respective handoffs.

## Synthetic declaration

This example exercises the schema and version checks. Its identifiers and digests are synthetic.

```json
{
  "kind": "compatibility_profile",
  "schema_version": 1,
  "profile": {"id": "synthetic-custody", "version": "1"},
  "target": {
    "target_id": "synthetic-target",
    "program_id": "synthetic-program",
    "elf_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "runtime": {
    "name": "synthetic-runtime",
    "version": "1",
    "dependency_lock_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "issuer_policy": {
    "declaration": {"id": "synthetic-issuer", "version": "1"},
    "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  },
  "scope": {
    "kind": "campaign",
    "observation_model": "generic",
    "scenario_ids": ["sc_0123456789abcdef"]
  },
  "exclusions": [
    {"subject": "batch transfers", "reason": "This scope covers single transfers."}
  ],
  "validity": {"not_before": 1700000000, "expires_at": 1900000000},
  "required_properties": [
    {
      "property": {
        "producer_namespace": "campaign_registry",
        "property_id": "INV-CUST-001",
        "definition_version": "synthetic-catalog/1"
      },
      "positions": [0],
      "allow_inapplicable": false
    }
  ]
}
```
