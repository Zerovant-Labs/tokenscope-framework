# Isolated local worker processes

`tokenscope_core::isolated` runs each scenario in its own child process (`tokenscope-worker`, built from
`tokenscope-core`). Additive: `workers::run_isolated` (threads) is unchanged. JSON view `tokenscope.worker-run` v1.

| Need | Behavior |
|---|---|
| Workers | `WorkerLimits::max_workers`, clamped to 1..=16 |
| Per-scenario deadline | `scenario_timeout`, enforced by the parent, which kills the worker's process group. Result: `Interrupted(timed_out)` |
| Cancellation | the `AtomicBool` stops new starts and kills children in flight (`cancelled`). Unstarted scenarios are `not_started` |
| Crash recovery | a crash (`signaled`), non-zero exit (`exited`, with a stderr tail) or failed start is retried up to `max_attempts` (1..=3). A deadline, oversized or unreadable result is deterministic and is not retried |
| Evidence preservation | completed runs are kept as the worker produced them. With a journal directory each is written (temp file, then rename) as it completes, and a later call with the same journal skips them (`resumed`), whether the earlier run was cancelled, interrupted or its parent died |
| Result bound | `max_result_bytes` on stdout, else `result_too_large` |

A worker that cannot be started is `start_failed`, never a pass. The JSON states `"memory_limit": "not enforced"`:
memory and CPU per child are not limited, and this is crash isolation between local processes of one user, not a
security sandbox. Slots are in scenario order, and the completed set does not depend on the worker count.

## Measured

Vulnerable escrow, 24 real scenarios, debug build of the worker, 8-core Darwin arm64, best of 3 wall times
(`cargo test -p tokenscope-core --test isolated scaling -- --ignored --nocapture`):

| Workers | Wall | Speedup |
|---|---|---|
| 1 | 1760 ms | 1.00x |
| 2 | 979 ms | 1.80x |
| 4 | 489 ms | 3.60x |

One host, one workload, one build: not a claim about other hosts. Fault tests (`tests/isolated.rs`) schedule an abort,
a deadline overrun, a non-zero exit and an oversized result in advance. The interrupted set equals the schedule for 1, 2
and 4 workers, and every other run equals the undisturbed in-process run byte for byte.

This is not E19: that research specification still depends on O22 and is not marked done.

## Observed coverage helper

`tokenscope_core::observed::observing_engine(target, program_dir, limit)` (feature `sbf-coverage`) returns an engine
whose runs of one built-in escrow target carry `instruction_coverage`. It errors for any other target.
