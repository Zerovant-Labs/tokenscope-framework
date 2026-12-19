# Cross-runtime evidence comparison

`tokenscope_model::runtime_comparison` compares the outcome one case produced on two runtimes, using the
[runtime identity](runtime-identity.md). It compares recorded evidence and does not run another runtime.

| Relation of the two identities | Result | Outcome comparison |
|---|---|---|
| Name, version, features and a recorded lock all equal | `same_runtime` | Reported: equal or different |
| Only features differ (name, version and a recorded lock equal) | `controlled_difference`, with the differing `name=value` features | Reported for exactly that difference, on this case only |
| Name, version or lock differs, or a lock is unrecorded on either side | `incomparable`, with the fields | **None**. Equal outcomes on different runtimes are never reported as parity |

## Controlled feature-set difference

`Harness::svm_feature_identity()` lists the SVM feature set in effect (50 `name=value` entries for the pinned
`solana-svm-feature-set` 4.3.2) for use as the identity's features.
`crates/tokenscope-executor/tests/runtime_feature_difference.rs` toggles one feature,
`relax_post_exec_min_balance_check`, on the pinned Mollusk 0.16.2. A system transfer into an account that stays below
the rent-exempt minimum is accepted with the default feature set and rejected with the feature off, and the comparison
reports a `controlled_difference` naming `relax_post_exec_min_balance_check=false` and `=true` with outcomes not equal.
A different runtime version with equal outcomes is `incomparable`.

## Negative findings

* Toggling each of the 50 features alone changed neither the result nor the compute units of a Token-2022 `MintTo`.
  That workload shows no feature-set sensitivity, so it is not evidence about any other workload.
* Mollusk builds its program cache from the feature set at construction, so a later toggle reaches only the checks the
  runtime reads at execution time (the rent transition check is one). A toggle after construction is not the same as a
  runtime built with that feature set.

## Not proven, and an external dependency

* **Historical runtimes are not compared.** Only one runtime graph is built and measured. A real historical comparison
  needs older Mollusk or program-runtime builds, which is a dependency and lock change recorded here as an external
  dependency and not made. The comparison accepts any identity pair, so recorded evidence from such a build can be
  compared when it exists.
* The E12 matrix still lists other Mollusk, compiler and feature-set revisions as unmeasured.
