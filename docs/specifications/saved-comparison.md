# PROVENANCE-1 v1 · Saved evidence comparison

`tokenscope_report::compare_saved_evidence` reads two saved sources by their declared VIEW-1 kinds, validates their artifact versions, and emits a comparison with exact source SHA-256 references. The reader operates on loaded bytes. An execution or replay requires its own explicit operation.

## Eligibility

- Campaigns must agree on the target, seed, ordered scenario scope and trace linkage. Standalone traces compare their recorded scenario and observation scopes. A missing run or trace remains missing.
- Each paired trace must agree on target, scenario configuration, loaded ELF set, adapter configuration, producer and revision, runtime version, features and lock, host platform, limits and profile. Profile identity includes the versioned declaration and corresponding required property/step scope. Explicit absence can establish the same unconfigured scope. Unknown or unavailable context cannot establish equality.
- A known mismatch makes the pair incompatible. Redacted reports retain their redaction state. Legacy summaries, batch outputs and redacted reports currently lack the complete campaign/trace context needed for numeric comparison. Their source references and blocking states are still returned.

## Differences

Eligible sources expose changes in run outcomes, recorded applicability, scoped property states and selected VIEW-1 measurements. Values use the original before/after representation and exact decimal quantities. Generic flow measurements pair only by matching unambiguous flow identity. Escrow measurements use the escrow observation contract. Output uses structural keys and source positions so diagnostics, log content and reproduction text stay in the saved sources.

A comparison with no display differences reports equality only for the displayed fields in the eligible scope. The comparison carries explicit identity issues before measurement interpretation. It does not imply behavioral certification or portability to another runtime. Keep the original ARTIFACT-1 bytes for rollback and historical viewing. [Portable source packages](portable-evidence.md) · [Compatibility scope](compatibility-profile.md)
