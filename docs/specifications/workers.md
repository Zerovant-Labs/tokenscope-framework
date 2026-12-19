# Workers: partitioning, recovery, deduplication, synchronization and compute budgets

`tokenscope_core::workers`, additive. `Engine::run_campaign_parallel` is unchanged.

| Function | Behavior |
|---|---|
| `partition(items, workers)` | Worker `w` of `n` takes indices `w, w+n, ...`. Deterministic, each index once, at most 16 workers and never more than the items |
| `run_isolated(engine, scenarios, jobs, cancelled, max_attempts)` | Runs on up to `jobs` threads. A panic in one scenario is caught, retried up to `max_attempts` (at most 3) and then recorded as `Interrupted` with its reason. Other scenarios are unaffected. Cancellation stops new work, and finished runs are kept. Slots come back in scenario order, and the result is the same for any worker count |
| `IsolatedCampaign::into_campaign` | A campaign only when every scenario completed. A partial result is never returned as a complete campaign |
| `deduplicate_findings(runs)` | Groups findings by target, invariant, class, what was expected and the sorted names of the changed state. Nothing is removed. It reports one representative per group and the repeats |
| `sync_corpus(sets)` | Union of scenario sets by content-derived ID, sorted by ID. The same for any input order or grouping |
| `compare_compute(baseline, current, budget)` | Per scenario, compares total compute units against a percentage increase and an optional absolute cap. The baseline is comparable only with the same scenarios and an identical, fully recorded runtime identity (see [runtime comparison](runtime-comparison.md)). Otherwise the answer is `Incomparable`, never a pass |

## What thread isolation does not cover

These workers share a process. A caught panic is recovered. An abort, stack overflow, memory exhaustion or a runaway
loop is not, and ends or stalls the process. A per-scenario time limit is not provided. Process-level isolation with
evidence preservation is the subject of the [E19 research specification](../research/e19-isolated-worker-recovery.md),
which is not implemented.

## Measurement

No benchmark or speedup is claimed. The tests check determinism, equality of results across worker counts, recovery,
cancellation, grouping, ordering and budget arithmetic on a saved trace behind a fault-injecting adapter and on the
owned vulnerable escrow.
