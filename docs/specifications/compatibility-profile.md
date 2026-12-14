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
