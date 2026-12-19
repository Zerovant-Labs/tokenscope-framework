# E19 research specification: deterministic isolated-worker recovery and evidence preservation

> **Status: research specification and interfaces only. Not implemented, not complete.** E19 depends on O22, which is
> not defined in this repository, so this document does not assume what O22 provides. It states what E19 would need to
> show and the interface it would implement, under bounded synthetic workloads. Nothing here is a claim that it works.

## Question

When a worker that runs scenarios dies in a way a thread cannot survive (abort, stack overflow, memory exhaustion,
a stuck loop), can the campaign recover deterministically, preserve every completed run's evidence, and report exactly
what was lost?

## Starting point

[`workers::run_isolated`](../specifications/workers.md) recovers from a panic inside a thread, keeps completed runs and
records interrupted scenarios. It cannot survive the failures above, because they end the whole process.

## Requirements to establish

1. **Isolation.** A scenario runs in a worker whose death does not end the parent. The worker boundary carries a scenario
   in and a run record out and shares no mutable state.
2. **Evidence preservation.** Every run record completed before the failure is in the parent's result, byte-identical to
   what an undisturbed run would have produced. A run in flight at the failure is recorded as interrupted with the cause
   the parent can establish (exit status, signal, time limit), never as a pass.
3. **Determinism.** For a fixed scenario list, partitioning and retry policy, and a fixed fault schedule, the result
   (including which scenarios are interrupted) is identical across repeated runs and worker counts.
4. **Bounds.** Worker count, per-scenario time and memory limits, retry count and the size of what a worker may send
   back are all finite and declared.
5. **Honest failure.** A worker that cannot be started, or a limit that cannot be enforced on the host, is reported as
   unavailable, never as success.

## Interface sketch (not implemented)

```rust
pub struct WorkerLimits { pub max_workers: usize, pub scenario_timeout: Duration, pub max_result_bytes: usize, pub max_attempts: u8 }

pub enum WorkerFailure { Exited(i32), Signaled(i32), TimedOut, ResultTooLarge, StartFailed(String) }

pub trait IsolatedRunner {
    /// Runs one scenario in a worker the parent can lose without being lost itself.
    fn run(&self, scenario: &Scenario, limits: &WorkerLimits) -> Result<RunRecord, WorkerFailure>;
}

/// Same slots and ordering as `workers::IsolatedCampaign`, with the failure cause on an interrupted slot.
pub fn run_with_runner(runner: &dyn IsolatedRunner, scenarios: &[Scenario], limits: &WorkerLimits, cancelled: &AtomicBool) -> IsolatedCampaign;
```

## Bounded synthetic workloads for the experiment

* A saved trace behind a worker that exits, aborts, sleeps past its limit or writes an oversized result at a scheduled
  scenario index, and otherwise returns the trace.
* The owned vulnerable and corrected escrows, with the same schedule.
* Fault schedules chosen in advance, so the expected interrupted set is known before the run.

## What would count as evidence

For each schedule: the interrupted set equals the scheduled set, every other run equals the undisturbed run byte for
byte, results are equal across worker counts and repetitions, and a limit the host cannot enforce is reported as
unavailable. A negative result (for example, a host that cannot bound memory) is recorded as such and stops that part.

## Open dependencies

* O22: unspecified here. E19 stays dependent on it and is not marked done.
* Process spawning and limits are host-specific. The measured hosts today are Darwin arm64 and Ubuntu x86-64.
* A worker binary would be a new build product, which is a product-build decision outside this repository.
