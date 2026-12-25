# Changes

Notes for consumers of the Framework crates. Earlier changes are in the Git history.

## Unreleased

- Add `tokenscope_adapter::r3::native`: decode a serialized legacy or v0 transaction and compare it
  with a declared signing intent. [Guide](docs/r3/f12.md)
- Add `tokenscope_invariants::r3::composition`: CPI, reload, settlement and lifecycle checks of observed
  steps against a declared plan. [Guide](docs/r3/f11.md)
- Add pack reports (`tokenscope_report::r3::pack_report`): PACK-1 results by pack version, fixture,
  model and limits, in JSON and Markdown, behind the `packs` feature of `tokenscope-report`.
  [Guide](docs/r3/f25.md)
- Add `tokenscope_executor::r3::transactions`: the accounts, signing roles, lookup sources and balance
  changes of one executed transaction. [Guide](docs/r3/f06.md)
- Add the EXEC-1 and PROGRESS-1 contracts: `tokenscope_model::r3`, their JSON Schemas in
  `contracts/r3` and fixtures in `fixtures/r3`. The v1 formats, runtime keys and APIs are unchanged.
  [Guide](docs/r3/f01.md)
- Add `tokenscope_executor::r3::mollusk`: an EXEC-1 backend on Mollusk 0.16.2 with checked fixtures,
  snapshots and an enforced compute limit. [Guide](docs/r3/f02.md)
- Add assessment v2 (`tokenscope_report::r3::assessment_v2`) and a PROGRESS-1 emitter
  (`tokenscope_executor::r3::progress`). v1 reports are unchanged. [Guide](docs/r3/f03.md)
- Add the PROPERTY-1 contract and `tokenscope_adapter::r3::properties`. v1 checks and formats are
  unchanged. [Guide](docs/r3/f08.md)
- Add the CAMPAIGN-1 contract and reproducible campaign case generation
  (`tokenscope_scenarios::r3::campaign_v1`). Cases whose preconditions do not hold are recorded and
  not dispatched. Existing commands are unchanged. [Guide](docs/r3/f14.md)
- Add `tokenscope_executor::r3::litesvm`: an EXEC-1 backend for full transactions on LiteSVM 0.15.2.
  The worker is the isolated workspace `runtimes/litesvm`. [Guide](docs/r3/f04.md)
- Add the TOKEN-1 contract and `tokenscope_executor::r3::token_inventory`: pinned extension
  inventory, legacy lifecycle evidence and compatibility disposition. PROFILE-1 is unchanged.
  [Guide](docs/r3/f19.md)
- Add `tokenscope_invariants::r3::accounts`, behind the new `r3` feature: declared account and
  authority contracts with PROPERTY-1 verdicts. v1 invariants are unchanged.
  [Guide](docs/r3/f09.md)
- Add the PACK-1 contract and `tokenscope_adapter::r3::pack_registry` with the owned escrow pack.
  Existing commands and formats are unchanged. [Guide](docs/r3/f24.md)
- Add `tokenscope_core::r3::feedback`: campaign rounds that select on observed instruction locations,
  and a bounded content-addressed corpus. `tokenscope-scenarios` is now a dependency of
  `tokenscope-core`. Existing commands are unchanged. [Guide](docs/r3/f15.md)
- Add `tokenscope_core::r3::checkpoint`: a resumable campaign directory over isolated workers, with
  bounded retries and recorded losses. [Guide](docs/r3/f16.md)
- Add `tokenscope_shrinker::r3::semantic_replay` (feature `semantic-replay`): finding fingerprints and
  minimized regressions with a control. `shrink` is unchanged. [Guide](docs/r3/f17.md)
- Add `tokenscope_adapter::r3::onboarding`: property assessment of a TARGET-1 manifest, with the
  properties that need an undeclared name listed as omitted. [Guide](docs/r3/f13.md)
- Add `tokenscope_invariants::r3::accounting`: bounds, denominator, unit, rounding, fee,
  conservation, solvency and share checks against an independent integer ledger. v1 invariants are
  unchanged. [Guide](docs/r3/f10.md)
