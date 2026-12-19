//! Isolated local worker processes: each scenario runs in its own child process under a deadline,
//! so an abort, a signal, a runaway loop or an oversized result ends that child and nothing else.
//!
//! * **Deadlines.** `WorkerLimits::scenario_timeout` is enforced by the parent, which kills the
//!   child. A timed-out scenario is `Interrupted(TimedOut)`, never a pass.
//! * **Cancellation.** Setting the flag stops new starts and kills children in flight. Their
//!   scenarios are `Interrupted(Cancelled)` (in flight) or `NotStarted`.
//! * **Recovery.** A crash, a non-zero exit or a failed start is retried up to `max_attempts`
//!   (deadlines, oversized and unreadable results are deterministic, so they are not retried).
//! * **Evidence preservation.** Every completed run is kept exactly as the worker produced it, in
//!   the result and, with a journal directory, on disk the moment it completes. A later call with
//!   the same journal skips scenarios already completed (resume), whether the earlier run was
//!   cancelled, interrupted or its parent died.
//! * **Determinism.** Slots are in scenario order and a completed run equals the run an undisturbed
//!   worker produces, so the completed set does not depend on the worker count.
//!
//! Limits not enforced: memory and CPU per child are not limited here (no portable way), and the
//! document says so. The worker is a local child process of the same user: this is crash isolation,
//! not a security sandbox.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokenscope_model::RunRecord;
use tokenscope_model::Scenario;
use tokenscope_model::surface::{SURFACE_VERSION, envelope, printable};

use crate::{Engine, MAX_CAMPAIGN_JOBS};

/// Schema identifier of [`IsolatedRun::to_json`].
pub const WORKER_RUN_SCHEMA: &str = "tokenscope.worker-run";

/// One request to a worker process: the scenario and how to build its engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    /// The scenario to run.
    pub scenario: Scenario,
    /// Directory of built programs, or the default lookup.
    #[serde(default)]
    pub program_dir: Option<PathBuf>,
    /// Use the extended invariant set.
    #[serde(default)]
    pub extended_invariants: bool,
}

impl WorkerRequest {
    /// The engine this request describes.
    pub fn engine(&self) -> Engine {
        match (&self.program_dir, self.extended_invariants) {
            (None, false) => Engine::new(),
            (None, true) => Engine::with_extended_invariants(),
            (Some(dir), false) => Engine::with_program_dir(dir),
            (Some(dir), true) => Engine::with_program_dir_and_invariants(
                dir,
                tokenscope_invariants::InvariantRegistry::with_extended_invariants(),
            ),
        }
    }
}

/// Declared bounds of an isolated run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerLimits {
    /// Concurrent child processes, clamped to `1..=MAX_CAMPAIGN_JOBS`.
    pub max_workers: usize,
    /// Wall-clock deadline for one scenario in one attempt.
    pub scenario_timeout: Duration,
    /// Largest accepted result on stdout.
    pub max_result_bytes: usize,
    /// Attempts per scenario for recoverable failures, clamped to `1..=3`.
    pub max_attempts: u8,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            max_workers: 1,
            scenario_timeout: Duration::from_secs(60),
            max_result_bytes: 16 * 1024 * 1024,
            max_attempts: 2,
        }
    }
}

/// Why a worker did not return a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkerFailure {
    /// The child exited with a non-zero status.
    Exited {
        /// Exit code.
        code: i32,
        /// Last bytes of stderr, lossily decoded.
        stderr_tail: String,
    },
    /// The child was ended by a signal (Unix).
    Signaled {
        /// Signal number.
        signal: i32,
    },
    /// The deadline passed and the parent killed the child.
    TimedOut,
    /// Cancellation killed the child.
    Cancelled,
    /// The result exceeded `max_result_bytes`.
    ResultTooLarge,
    /// The child could not be started.
    StartFailed {
        /// The operating system's reason.
        reason: String,
    },
    /// The child exited 0 but its output is not a run record.
    BadResult {
        /// Why.
        reason: String,
    },
}

impl WorkerFailure {
    fn label(&self) -> &'static str {
        match self {
            Self::Exited { .. } => "exited",
            Self::Signaled { .. } => "signaled",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::ResultTooLarge => "result_too_large",
            Self::StartFailed { .. } => "start_failed",
            Self::BadResult { .. } => "bad_result",
        }
    }

    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Exited { .. } | Self::Signaled { .. } | Self::StartFailed { .. }
        )
    }
}

/// Starts worker processes. `args` follow the program, so a wrapper can be named too.
#[derive(Debug, Clone)]
pub struct ProcessRunner {
    /// The worker executable (`tokenscope-worker`, or a wrapper around it).
    pub program: PathBuf,
    /// Arguments placed before the request is written to stdin.
    pub args: Vec<String>,
    /// Directory of built programs passed to every worker.
    pub program_dir: Option<PathBuf>,
    /// Use the extended invariant set in every worker.
    pub extended_invariants: bool,
}

impl ProcessRunner {
    /// A runner for `program` with no arguments and the default engine.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            program_dir: None,
            extended_invariants: false,
        }
    }

    /// Run one scenario in one child process, under `limits`, watching `cancelled`.
    pub fn run(
        &self,
        scenario: &Scenario,
        limits: &WorkerLimits,
        cancelled: &AtomicBool,
    ) -> Result<RunRecord, WorkerFailure> {
        let request = serde_json::to_vec(&WorkerRequest {
            scenario: scenario.clone(),
            program_dir: self.program_dir.clone(),
            extended_invariants: self.extended_invariants,
        })
        .map_err(|e| WorkerFailure::StartFailed {
            reason: e.to_string(),
        })?;
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Its own process group, so a kill reaches the worker's descendants too.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command.spawn().map_err(|e| WorkerFailure::StartFailed {
            reason: e.to_string(),
        })?;
        // The request is written from a thread so a child that never reads cannot block the parent.
        let mut stdin = child.stdin.take();
        let writer = thread::spawn(move || {
            if let Some(stdin) = stdin.as_mut() {
                let _ = stdin.write_all(&request);
            }
        });
        let cap = limits.max_result_bytes;
        let mut out = child.stdout.take();
        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(out) = out.as_mut() {
                // One byte past the cap is enough to know the result is too large.
                let _ = out.take(cap as u64 + 1).read_to_end(&mut bytes);
                if bytes.len() > cap {
                    let _ = tx.send(());
                }
                // Drain the rest so a verbose child is not blocked on a full pipe before the kill.
            }
            bytes
        });
        let mut err = child.stderr.take();
        let stderr_reader = thread::spawn(move || {
            let mut tail = Vec::new();
            if let Some(err) = err.as_mut() {
                let _ = err.take(64 * 1024).read_to_end(&mut tail);
            }
            tail
        });

        let started = Instant::now();
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(e) => {
                    break Err(WorkerFailure::StartFailed {
                        reason: e.to_string(),
                    });
                }
            }
            let failure = if cancelled.load(Ordering::Relaxed) {
                Some(WorkerFailure::Cancelled)
            } else if rx.try_recv().is_ok() {
                Some(WorkerFailure::ResultTooLarge)
            } else if started.elapsed() >= limits.scenario_timeout {
                Some(WorkerFailure::TimedOut)
            } else {
                None
            };
            if let Some(failure) = failure {
                kill_group(&mut child);
                let _ = child.wait();
                // The reader threads end when the pipes close. They are not joined: a descendant
                // that escaped the group and kept a pipe open must not hold the parent.
                return Err(failure);
            }
            thread::sleep(Duration::from_millis(5));
        };
        let _ = writer.join();
        let bytes = reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        let status = outcome?;
        if bytes.len() > cap {
            return Err(WorkerFailure::ResultTooLarge);
        }
        if !status.success() {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    return Err(WorkerFailure::Signaled { signal });
                }
            }
            let tail = &stderr[stderr.len().saturating_sub(2048)..];
            return Err(WorkerFailure::Exited {
                code: status.code().unwrap_or(-1),
                stderr_tail: String::from_utf8_lossy(tail).into_owned(),
            });
        }
        serde_json::from_slice::<RunRecord>(&bytes).map_err(|e| WorkerFailure::BadResult {
            reason: e.to_string(),
        })
    }
}

/// Kill the child and, on Unix, its whole process group (best effort, through `kill(1)`, because
/// this crate forbids unsafe code).
fn kill_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

/// How one scenario ended.
#[derive(Debug, Clone, PartialEq)]
pub enum ProcessSlot {
    /// The worker returned a run. `attempts` includes retries. `resumed` runs were read from the
    /// journal, not executed in this call.
    Completed {
        /// The run record, as the worker produced it.
        run: Box<RunRecord>,
        /// Attempts used (0 when resumed from the journal).
        attempts: u8,
        /// Read from the journal.
        resumed: bool,
    },
    /// The worker failed on every attempt, or was killed.
    Interrupted {
        /// The scenario that was running.
        scenario_id: String,
        /// Attempts used.
        attempts: u8,
        /// The cause the parent established.
        failure: WorkerFailure,
    },
    /// Cancellation was observed before this scenario started.
    NotStarted {
        /// The scenario that did not run.
        scenario_id: String,
    },
}

/// The result of an isolated run, slots in scenario order.
#[derive(Debug, Clone, PartialEq)]
pub struct IsolatedRun {
    /// One slot per scenario.
    pub slots: Vec<ProcessSlot>,
    /// Whether cancellation was set when the run ended.
    pub cancelled: bool,
    /// The limits the run used.
    pub limits: WorkerLimits,
}

impl IsolatedRun {
    /// Completed runs, in scenario order.
    pub fn completed(&self) -> impl Iterator<Item = &RunRecord> {
        self.slots.iter().filter_map(|s| match s {
            ProcessSlot::Completed { run, .. } => Some(run.as_ref()),
            _ => None,
        })
    }

    /// Scenario IDs interrupted or not started.
    pub fn incomplete(&self) -> Vec<&str> {
        self.slots
            .iter()
            .filter_map(|s| match s {
                ProcessSlot::Interrupted { scenario_id, .. }
                | ProcessSlot::NotStarted { scenario_id } => Some(scenario_id.as_str()),
                ProcessSlot::Completed { .. } => None,
            })
            .collect()
    }

    /// JSON view (`tokenscope.worker-run`, version 1). Completed runs are listed by scenario and
    /// outcome, not embedded: the journal holds the full records.
    pub fn to_json(&self) -> String {
        let slots: Vec<_> = self
            .slots
            .iter()
            .map(|slot| match slot {
                ProcessSlot::Completed {
                    run,
                    attempts,
                    resumed,
                } => json!({
                    "scenario_id": run.scenario_id,
                    "status": "completed",
                    "outcome": run.outcome,
                    "attempts": attempts,
                    "resumed": resumed,
                }),
                ProcessSlot::Interrupted {
                    scenario_id,
                    attempts,
                    failure,
                } => json!({
                    "scenario_id": scenario_id,
                    "status": "interrupted",
                    "attempts": attempts,
                    "failure": failure,
                }),
                ProcessSlot::NotStarted { scenario_id } => json!({
                    "scenario_id": scenario_id,
                    "status": "not_started",
                }),
            })
            .collect();
        envelope(
            WORKER_RUN_SCHEMA,
            SURFACE_VERSION,
            json!({
                "scenarios": self.slots.len(),
                "completed": self.completed().count(),
                "incomplete": self.incomplete().len(),
                "cancelled": self.cancelled,
                "limits": {
                    "max_workers": self.limits.max_workers,
                    "scenario_timeout_ms": self.limits.scenario_timeout.as_millis() as u64,
                    "max_result_bytes": self.limits.max_result_bytes,
                    "max_attempts": self.limits.max_attempts,
                    "memory_limit": "not enforced",
                },
                "slots": slots,
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let mut out = format!(
            "Isolated run: {} of {} scenarios completed{}\n",
            self.completed().count(),
            self.slots.len(),
            if self.cancelled { ", cancelled" } else { "" }
        );
        for slot in &self.slots {
            match slot {
                ProcessSlot::Completed { run, resumed, .. } => {
                    out.push_str(&format!(
                        "  {} completed{}\n",
                        printable(&run.scenario_id),
                        if *resumed { " (resumed)" } else { "" }
                    ));
                }
                ProcessSlot::Interrupted {
                    scenario_id,
                    failure,
                    attempts,
                } => {
                    out.push_str(&format!(
                        "  {} interrupted: {} after {attempts} attempt(s)\n",
                        printable(scenario_id),
                        failure.label()
                    ));
                }
                ProcessSlot::NotStarted { scenario_id } => {
                    out.push_str(&format!("  {} not started\n", printable(scenario_id)));
                }
            }
        }
        out
    }
}

fn journal_path(dir: &Path, scenario_id: &str) -> PathBuf {
    dir.join(format!("{scenario_id}.run.json"))
}

fn read_journal(dir: &Path, scenario_id: &str) -> Option<RunRecord> {
    let bytes = std::fs::read(journal_path(dir, scenario_id)).ok()?;
    let run: RunRecord = serde_json::from_slice(&bytes).ok()?;
    (run.scenario_id == scenario_id).then_some(run)
}

/// Write the run next to its final name first, so a crash never leaves a half-written record.
fn write_journal(dir: &Path, run: &RunRecord) {
    let tmp = dir.join(format!("{}.tmp", run.scenario_id));
    let done = journal_path(dir, &run.scenario_id);
    if let Ok(bytes) = serde_json::to_vec(run)
        && std::fs::write(&tmp, bytes).is_ok()
    {
        let _ = std::fs::rename(&tmp, done);
    }
}

/// Run `scenarios` in child processes. With `journal`, completed runs are written there as they
/// finish and runs already there are reused (resume). Slots are in scenario order.
pub fn run_isolated_processes(
    runner: &ProcessRunner,
    scenarios: &[Scenario],
    limits: WorkerLimits,
    cancelled: &AtomicBool,
    journal: Option<&Path>,
) -> IsolatedRun {
    let limits = WorkerLimits {
        max_workers: limits.max_workers.clamp(1, MAX_CAMPAIGN_JOBS),
        max_attempts: limits.max_attempts.clamp(1, 3),
        ..limits
    };
    if let Some(dir) = journal {
        let _ = std::fs::create_dir_all(dir);
    }
    let slots: Vec<Mutex<Option<ProcessSlot>>> =
        scenarios.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(scenario) = scenarios.get(index) else {
                return;
            };
            if cancelled.load(Ordering::Relaxed) {
                return;
            }
            let id = scenario.id();
            let slot = if let Some(run) = journal.and_then(|dir| read_journal(dir, &id)) {
                ProcessSlot::Completed {
                    run: Box::new(run),
                    attempts: 0,
                    resumed: true,
                }
            } else {
                let mut attempts = 0u8;
                loop {
                    attempts += 1;
                    match runner.run(scenario, &limits, cancelled) {
                        Ok(run) => {
                            if let Some(dir) = journal {
                                write_journal(dir, &run);
                            }
                            break ProcessSlot::Completed {
                                run: Box::new(run),
                                attempts,
                                resumed: false,
                            };
                        }
                        Err(failure) if failure.retryable() && attempts < limits.max_attempts => {}
                        Err(failure) => {
                            break ProcessSlot::Interrupted {
                                scenario_id: id,
                                attempts,
                                failure,
                            };
                        }
                    }
                }
            };
            if let Ok(mut guard) = slots[index].lock() {
                *guard = Some(slot);
            }
        }
    };
    let workers = limits.max_workers.min(scenarios.len().max(1));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(work);
        }
    });
    IsolatedRun {
        slots: slots
            .into_iter()
            .enumerate()
            .map(|(i, slot)| {
                slot.into_inner()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| ProcessSlot::NotStarted {
                        scenario_id: scenarios[i].id(),
                    })
            })
            .collect(),
        cancelled: cancelled.load(Ordering::Relaxed),
        limits,
    }
}
