# Stateful research platform: what exists and what was added

This is additive to the engine. It states which pieces exist, which were added, and what is not claimed.

| Piece | Where | Status |
|---|---|---|
| Multi-program campaigns | `tokenscope_core::research::run_targets` | Added. One campaign per target, run in sorted order, so plan order does not change the result. A target listed twice is refused. Cancellation discards everything |
| Deterministic saved environments | `SvmSnapshot::digest()`, `account_count()`, with `snapshot_state` and `restore_state` | Digest added. It covers the clock and every account in address order. Equal environments have equal digests, restoring brings the digest back, and the clock is part of it |
| Differential reference controls | `reference_differential.rs` (Q10, Q19, S02, S04, S05) | Existing. Not changed |
| Stateful sequence minimization | `Engine::minimize` with `generate_stateful` | Existing, now covered. A stateful sequence with a violation minimizes to a shorter sequence that real execution confirms still violates the same invariant, and the result repeats |
| Cross-program invariant | `research::cross_program_conservation` | Added. Per asset, balance and fee flows across all accounts, whichever program owns them, net to zero. No flows, or an unobservable amount ([S12](unobservable-amounts.md)), is `Unavailable`, never `Held`. It is a function over a step's flows. It is not registered as a built-in invariant |
| Corpus replay and portability | `research::CorpusBundle`, `workers::sync_corpus` | Added. A bundle is cases sorted by ID, identical duplicates collapsed, different cases under one ID refused, and a SHA-256 over their canonical text. A changed case is detected by the digest or by its content-derived ID |
| Coverage-informed exploration | `tokenscope_scenarios::exploration::select` | Added. Observed coverage (`ObservedCoverage`) and input dimensions (`Coverage`) are separate types and are never summed. A selection ranks on observed gain, with dimension gain as the tie-break, only when every candidate has complete observed coverage. Otherwise it ranks on dimensions alone and says `DimensionsOnly` |

## Not claimed

* Observed coverage comes from a coverage-collecting harness ([Q15](../research/q15-coverage-premise-finding.md)).
  This module takes observations as input. Wiring a harness into an engine campaign is not done, and no campaign today
  produces them.
* The selection is greedy on gain. It is not shown to find defects faster, and Q25 does not rank strategies.
* `cross_program_conservation` does not know about mints and burns. Apply it to steps that only move existing tokens.
* Multi-program campaigns run each target separately. A single scenario that spans several programs still uses the
  generic SBF batch and transaction support that already exists.
