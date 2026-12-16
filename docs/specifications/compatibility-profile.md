# PROFILE-1 v1 · Scoped compatibility profiles

Framework owns the profile declaration and the disposition of a scoped assessment. The profile describes the behavior to evaluate for a particular target, program binary, runtime and issuer policy. Scan supplies observations about targets. The profile is a TokenScope contract and carries no Solana standards or certification authority.

## Declaration

A declaration read from bytes accepts only evidence recorded under those bytes with matching program and build identity. [Declaration identity](declaration-identity.md)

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

## Issuer policy profiles (X27)

An issuer policy profile is a declarative template that sits below a PROFILE-1 declaration. The issuer supplies the
policy. Framework defines the shape, validates the declaration and binds it to a PROFILE-1 declaration. The profile
never decides a disposition and carries no certification authority. PROFILE-1 v1 stays unchanged.

### Contract

`kind: "issuer_policy_profile"` with `schema_version: 1` (`ISSUER_POLICY_VERSION`). The kind and version are read
before the payload, and unknown fields are rejected. The `profile.id` and `profile.version` identify an immutable
declaration, independent of the schema version, PROFILE-1 and PROPERTY-1.

| Field | Meaning |
| --- | --- |
| `issuer_policy` | The issuer's declaration ID, version and SHA-256 of the exact policy bytes. The same type as PROFILE-1. |
| `declared_extensions` | Distinct stances, `required`, `permitted` or `prohibited`, for names in `DECLARABLE_EXTENSIONS`. Those are the 28 `ExtensionType` names in the [pinned inventory](../supported-extensions.md#extension-inventory-x25). Naming an extension does not claim it is supported. |
| `unlisted_extensions` | `prohibited` or `out_of_scope` for extensions the policy does not name. |
| `prerequisites` | Distinct conditions, each stated so an independent party can verify it, to check before an assessment applies. |
| `supported_versions` | Program ELF SHA-256 digests and runtime names with versions for which the policy is declared. |
| `assessment_scope` | A PROFILE-1 campaign or batch scope. |
| `required_checks` | PROPERTY-1 identities (namespace, ID, definition version) and distinct zero-based positions, in the namespace that matches the scope. |
| `exclusions`, `validity` | Same meaning as PROFILE-1. Validity is an inclusive `not_before` and an exclusive `expires_at`. |

Validation also rejects a policy that requires both members of an extension pair the pinned runtime rejects
(`InterestBearingConfig` with `ScaledUiAmount`). Other pairs are not checked. The
[composition matrix](../supported-extensions.md#composition-matrix-x26) records the observed pairs.

`IssuerPolicyProfile::bind(profile, target, runtime)` creates the PROFILE-1 declaration for one target and runtime.
It fails unless the binary digest and the runtime name and version appear in `supported_versions`. The caller supplies
the new immutable PROFILE-1 identity. Scope, exclusions, validity, policy reference and required checks copy over
unchanged.

### Changes and migration

A change to a stance, prerequisite, supported version, scope, check or validity period needs a new profile version.
Keep earlier versions for historical reads and assess again against the new bound declaration. A breaking change to
the JSON shape needs a new schema version, and version-1 readers keep their interpretation. The reader for
`compatibility_profile` v1 rejects this kind, and the reader for this kind rejects PROFILE-1 documents.

## Synthetic issuer policy profile

All identifiers and digests are synthetic. The `specification_sample_is_a_valid_issuer_policy_profile` unit test reads this block
from this file, so the sample cannot drift from the validator.

```json
{
  "kind": "issuer_policy_profile",
  "schema_version": 1,
  "profile": {"id": "synthetic-issuer-policy", "version": "1"},
  "issuer_policy": {
    "declaration": {"id": "synthetic-issuer", "version": "1"},
    "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  },
  "declared_extensions": [
    {"extension": "TransferFeeConfig", "stance": "required"},
    {"extension": "Pausable", "stance": "permitted"},
    {"extension": "PermanentDelegate", "stance": "prohibited"}
  ],
  "unlisted_extensions": "prohibited",
  "prerequisites": [
    {"id": "elf-identity", "statement": "The assessed program binary hash is among the supported versions."}
  ],
  "supported_versions": {
    "program_elf_sha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
    "runtimes": [{"name": "synthetic-runtime", "versions": ["1"]}]
  },
  "assessment_scope": {
    "kind": "campaign",
    "observation_model": "generic",
    "scenario_ids": ["sc_0123456789abcdef"]
  },
  "exclusions": [
    {"subject": "batch transfers", "reason": "This scope covers single transfers."}
  ],
  "validity": {"not_before": 1700000000, "expires_at": 1900000000},
  "required_checks": [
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

### Limitations

* The profile records an issuer's declaration. A held required check shows that the saved scenarios passed within the
  declared scope. It is not an assessment of the issuer's real deployment or a statement of universal security.
* Extension stances are not evaluated by this module. The checks listed in `required_checks` decide the outcome.
  A `required` stance with no matching check is an unevidenced declaration.
* Stance names are validated against the pinned 28-name list only. A newer interface needs a new schema or list revision.
* `bind` verifies the binary and runtime lists. It does not read the ELF or prove the observed identity. PROFILE-1
  assessment compares that identity.
* The pair check covers one runtime-rejected pair. Combination behavior beyond the observed matrix is untested.
* Only the campaign assessment path has an adapter. Batch scopes validate but have no evaluator.

### Handoff to `tokenscope-scan:X28`

PROFILE-1 → `tokenscope-framework:S01`, `tokenscope-framework:S06`, `tokenscope-scan:X28`.

1. Consume `tokenscope_model::compatibility_profile::{IssuerPolicyProfile, ISSUER_POLICY_VERSION}` at the Framework
   revision recorded in the HANDOFF-1 receipt. Read with `IssuerPolicyProfile::from_json`. Reject any other kind or version.
2. Call `bind` with Scan's observed `ProfileTarget` and `ProfileRuntime` and a new immutable `VersionedId`. A failure
   means the binary or runtime is unsupported for that policy.
3. Assess the bound `CompatibilityProfile` by the PROFILE-1 path above, with Scan's `ObservedProfileContext` and the
   Q23 required-property summary. Scan supplies observed metadata only. Disposition and reason come from
   `CompatibilityProfile::assess`.
4. Accept X28 results only against the accepted policy profile version, the PROFILE-1 declaration produced by `bind`
   and the PROPERTY-1 catalog named by `required_checks`.
5. Sample: the synthetic block above. It is the only approved sample for X28 until Framework publishes a corpus.
   Its SHA-256 over the JSON text between the fences, without the final newline, is
   `7bd654edd59c15a8359a772e5d0116dadf549e8fe878ecd0918a9b4be9e7c8e6`.
