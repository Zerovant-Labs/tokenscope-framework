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

* **One historical runtime is compared, on one fixture.** `runtimes/mollusk-0.13` is an isolated workspace (its own
  `Cargo.lock`, not a member of the product workspace, nothing in the product lock changed) that builds Mollusk 0.13.4
  and runs the owned share-ledger fixture. `crates/tokenscope-adapter/tests/runtime_comparison_real.rs` (ignored by
  default, it builds that workspace) runs five cases on both runtimes and relates them. Every case is `incomparable`
  (version and lock differ). The outcomes and compute units observed on the two runtimes were equal on all ten
  fixture/case pairs, and that is recorded as an observation on these cases only, never as parity. The evidence, with
  versions, lock digests, fixture digests and the runner binary digest, is
  `fixtures/runtime-comparison/share-ledger-mollusk-0.16.2-vs-0.13.4.json`. Other workloads, other runtimes and
  Token-2022 on 0.13.4 are not compared.
* The E12 matrix still lists other Mollusk, compiler and feature-set revisions as unmeasured.
