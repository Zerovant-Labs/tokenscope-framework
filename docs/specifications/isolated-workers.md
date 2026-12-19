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

A worker that cannot be started is `start_failed`, never a pass. This is crash isolation between local processes of one
user, not a security sandbox.

## Resource limits per worker

`ProcessRunner::resources` (`ResourceLimits { memory_bytes, cpu_seconds, max_processes }`, all `None` by default) are
applied by the shell's `ulimit` (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NPROC`) before the worker starts, with no unsafe code
and no new dependency. The shell reports each limit and the document records it per limit under `limits.enforcement`:
`enforced` (set and read back equal), `unsupported` (the shell has no such limit), `failed` (the platform refused) or
`unreported`. Nothing requested is `not enforced`. `RLIMIT_NPROC` counts all of the user's processes, so a low value can
block unrelated processes. No cgroups are used. On the Darwin arm64 development host the CPU limit is `enforced` (a
busy worker is ended by the OS) and the address-space limit is `failed`. Linux was not measured here.

### Mandatory and optional limits, and the memory watchdog

`ResourceLimits.required` (`RequiredLimits { memory, cpu, processes }`) marks limits as mandatory. Before any worker
starts, the runner probes the platform. A mandatory limit that is not `enforced` or `enforced_by_watchdog` (or has no
value) refuses the whole run: every slot is `not_started` and the document's `refused` says why. An optional limit is
reported `enforced`, `enforced_by_watchdog`, `unsupported` or `failed`.

Where `ulimit -v` cannot limit memory (macOS refuses it), a watchdog polls the worker's resident set size
(`ps -o rss= -p PID`, every 50 ms) and kills its process group when it exceeds the limit. The slot is `interrupted` with
`memory_exceeded` and the limit is reported `enforced_by_watchdog`. It measures resident memory, not address space, only
the worker process and not its descendants, and a spike shorter than the poll can be missed. On Windows every limit is
`unsupported` and a mandatory one refuses the run. **Not implemented:** Linux cgroup v2. It could not be verified on the
development host, so it is neither claimed nor attempted; Linux uses `ulimit` (and the watchdog if `ulimit -v` fails).

## The saved document

`WorkerRun::parse(text)` reads a saved `tokenscope.worker-run` v1 document (rejecting another schema or version, counts
that do not match the slots, or an oversized input, with a reason) and `to_json()` and `render()` give the JSON and text
views. `IsolatedRun::to_document()` produces it. Fields added since the first release (`memory_limit_bytes`,
`cpu_limit_seconds`, `max_processes`, `enforcement`) are optional, so older documents still read. Slots are in scenario order, and the completed set does not depend on the worker count.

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

## E19 preparation that does not need O22

[E19](../research/e19-isolated-worker-recovery.md) is not done and still depends on O22. What can be built without it is
built: `ScenarioWorker` (the runner interface of that specification), `FaultSchedule` and `ScheduledFaults` (failures
decided in advance, per scenario, around any worker), `check_schedule` (the interrupted set equals the schedule, each
scheduled failure is the scheduled one, every other run equals its undisturbed run byte for byte) and
`run_isolated_with`. The check holds for 1, 2 and 4 workers on the owned escrow. The experiment's evidence criteria that
need O22 are not claimed.

## Checked runs

`run_isolated_processes_checked(engine, runner, target, scenarios, limits, cancel, journal)` verifies the engine's
declared identity against the bytes that would execute (`Engine::verify_declared_identity`) and refuses a mismatch before
any worker starts. Limit: property-requirement evidence is computed by the engine that runs a scenario and requirements
are not serializable, so worker-produced runs do not carry it. The identity gate applies, the per-run evidence does not.

## Observed coverage helper

`tokenscope_core::observed::observing_engine(target, program_dir, limit)` (feature `sbf-coverage`) returns an engine
whose runs of one built-in escrow target carry `instruction_coverage`. It errors for any other target.
