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
use tokenscope_invariants::PropertyRequirements;
use tokenscope_model::Scenario;
use tokenscope_model::surface::{SURFACE_VERSION, printable};
use tokenscope_model::{RequiredPropertyEvidence, RunRecord};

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
    /// Required-property declaration the worker's engine evaluates, so its run carries the
    /// evidence.
    #[serde(default)]
    pub property_requirements: Option<PropertyRequirements>,
}

impl WorkerRequest {
    /// The engine this request describes.
    pub fn engine(&self) -> Engine {
        let engine = self.base_engine();
        match &self.property_requirements {
            Some(requirements) => engine.with_property_requirements(requirements.clone()),
            None => engine,
        }
    }

    fn base_engine(&self) -> Engine {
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
    /// The memory watchdog saw the worker's resident set over the limit and killed its process
    /// group. Only used where the operating system could not enforce the limit itself.
    MemoryExceeded {
        /// The resident set size observed, in bytes.
        rss_bytes: u64,
        /// The limit, in bytes.
        limit_bytes: u64,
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
            Self::MemoryExceeded { .. } => "memory_exceeded",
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
    /// Operating-system limits for every worker.
    pub resources: ResourceLimits,
    /// Required-property declaration sent to every worker with its scenario.
    pub property_requirements: Option<PropertyRequirements>,
    enforcement: std::sync::Arc<Mutex<std::collections::BTreeMap<String, String>>>,
    probed: std::sync::Arc<std::sync::OnceLock<Probe>>,
    /// Directory to use as the delegated cgroup v2 parent. `None` on Linux looks up the process's
    /// own cgroup; elsewhere cgroups are not attempted. A path here is used as given (tests pass a
    /// fake directory).
    pub cgroup_parent: Option<PathBuf>,
}

/// What the platform can do for the requested limits, found once.
#[derive(Debug)]
struct Probe {
    statuses: std::collections::BTreeMap<String, String>,
    cgroup: Option<crate::cgroup::DelegatedCgroup>,
    /// Why cgroups were not used, when they were not.
    cgroup_note: Option<String>,
}

/// Per-worker operating-system resource limits, applied with the shell's `ulimit` (which sets
/// `RLIMIT_AS`, `RLIMIT_CPU` and `RLIMIT_NPROC`) before the worker starts. `None` means not requested.
///
/// `RLIMIT_NPROC` counts every process of the user, not only the worker's, so a low value can stop
/// unrelated processes from starting: use it with care. Whether each limit took effect is reported
/// per limit ([`LimitStatus`]); nothing is assumed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Address-space limit in bytes (`RLIMIT_AS`, `ulimit -v`).
    pub memory_bytes: Option<u64>,
    /// CPU-time limit in seconds (`RLIMIT_CPU`, `ulimit -t`). A worker over it is ended by the OS.
    pub cpu_seconds: Option<u64>,
    /// Process-count limit (`RLIMIT_NPROC`, `ulimit -u`).
    pub max_processes: Option<u64>,
    /// Which requested limits are mandatory. A mandatory limit that cannot be established
    /// (reported neither `enforced` nor `enforced_by_watchdog` before any worker starts) refuses
    /// the whole run. An optional limit is only reported.
    #[serde(default)]
    pub required: RequiredLimits,
}

/// Which limits are mandatory (see [`ResourceLimits::required`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredLimits {
    /// The memory limit is mandatory.
    #[serde(default)]
    pub memory: bool,
    /// The CPU-time limit is mandatory.
    #[serde(default)]
    pub cpu: bool,
    /// The process-count limit is mandatory.
    #[serde(default)]
    pub processes: bool,
    /// Mandatory limits that may be satisfied by an approximate enforcement (the memory
    /// watchdog). Default none: a mandatory limit met only by the watchdog is refused.
    #[serde(default)]
    pub allow_approximate: ApproximateLimits,
}

/// Which mandatory limits accept approximate enforcement (see [`RequiredLimits`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproximateLimits {
    /// A mandatory memory limit may be met by the watchdog.
    #[serde(default)]
    pub memory: bool,
    /// A mandatory CPU limit may be met approximately (no approximate CPU mechanism exists).
    #[serde(default)]
    pub cpu: bool,
    /// A mandatory process limit may be met approximately (no approximate mechanism exists).
    #[serde(default)]
    pub processes: bool,
}

impl ResourceLimits {
    fn any(&self) -> bool {
        self.memory_bytes.is_some() || self.cpu_seconds.is_some() || self.max_processes.is_some()
    }
}

/// What happened to one requested limit.
pub struct LimitStatus;

impl LimitStatus {
    /// The limit was set and read back equal inside the worker's shell.
    pub const ENFORCED: &'static str = "enforced";
    /// The platform's shell has no such limit.
    pub const UNSUPPORTED: &'static str = "unsupported";
    /// The platform refused to set it, or it did not read back.
    pub const FAILED: &'static str = "failed";
    /// Enforced by a child cgroup v2 of the worker: `memory.max` (hard) or `pids.max`.
    pub const ENFORCED_BY_CGROUP: &'static str = "enforced_by_cgroup";
    /// The OS could not enforce it, so the parent polls the worker's resident set size (`ps`) and
    /// kills its process group when over the limit. Polled, so a short spike can be missed, and
    /// only the worker process itself is measured, not its descendants.
    pub const ENFORCED_BY_WATCHDOG: &'static str = "enforced_by_watchdog";
    /// Requested, but no worker reported (none finished starting).
    pub const UNREPORTED: &'static str = "unreported";
    /// Not requested.
    pub const NOT_REQUESTED: &'static str = "not enforced";
}

/// Something that runs one scenario in isolation. [`ProcessRunner`] is the real one;
/// [`ScheduledFaults`] wraps any worker with failures decided in advance.
pub trait ScenarioWorker: Sync {
    /// Run one scenario under `limits`, watching `cancelled`.
    fn run_scenario(
        &self,
        scenario: &Scenario,
        limits: &WorkerLimits,
        cancelled: &AtomicBool,
    ) -> Result<RunRecord, WorkerFailure>;

    /// The resource limits this worker was asked to apply.
    fn resource_limits(&self) -> ResourceLimits {
        ResourceLimits::default()
    }

    /// The required-property declaration the workers evaluate, if any.
    fn property_requirements(&self) -> Option<PropertyRequirements> {
        None
    }

    /// Per limit (`memory`, `cpu`, `processes`), what the workers reported ([`LimitStatus`]).
    fn limit_enforcement(&self) -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }

    /// Why cgroups were not used, when they were not.
    fn cgroup_note(&self) -> Option<String> {
        None
    }

    /// Establish the requested limits before any worker starts. `Err` names a mandatory limit
    /// that cannot be established, and the run is refused.
    fn establish_limits(&self) -> Result<(), String> {
        Ok(())
    }
}

impl ScenarioWorker for ProcessRunner {
    fn run_scenario(
        &self,
        scenario: &Scenario,
        limits: &WorkerLimits,
        cancelled: &AtomicBool,
    ) -> Result<RunRecord, WorkerFailure> {
        self.run(scenario, limits, cancelled)
    }

    fn resource_limits(&self) -> ResourceLimits {
        self.resources
    }

    fn cgroup_note(&self) -> Option<String> {
        ProcessRunner::cgroup_note(self)
    }

    fn establish_limits(&self) -> Result<(), String> {
        let probed = self.probe_limits();
        let r = &self.resources;
        for (name, requested, required) in [
            ("memory", r.memory_bytes.is_some(), r.required.memory),
            ("cpu", r.cpu_seconds.is_some(), r.required.cpu),
            ("processes", r.max_processes.is_some(), r.required.processes),
        ] {
            if required && !requested {
                return Err(format!("{name} limit is mandatory but no value was given"));
            }
            if requested && required {
                let status = probed.get(name).map(String::as_str).unwrap_or("unreported");
                let approximate_ok = match name {
                    "memory" => r.required.allow_approximate.memory,
                    "cpu" => r.required.allow_approximate.cpu,
                    _ => r.required.allow_approximate.processes,
                };
                match status {
                    LimitStatus::ENFORCED | LimitStatus::ENFORCED_BY_CGROUP => {}
                    LimitStatus::ENFORCED_BY_WATCHDOG if approximate_ok => {}
                    LimitStatus::ENFORCED_BY_WATCHDOG => {
                        return Err(format!(
                            "mandatory {name} limit is met only by the approximate watchdog, \
                             and approximate enforcement was not allowed"
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "mandatory {name} limit cannot be established on this platform ({status})"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn property_requirements(&self) -> Option<PropertyRequirements> {
        self.property_requirements.clone()
    }

    fn limit_enforcement(&self) -> std::collections::BTreeMap<String, String> {
        self.enforcement
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl ProcessRunner {
    /// A runner for `program` with no arguments and the default engine.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            program_dir: None,
            extended_invariants: false,
            resources: ResourceLimits::default(),
            property_requirements: None,
            enforcement: Default::default(),
            probed: Default::default(),
            cgroup_parent: None,
        }
    }

    fn cgroup_candidate(&self) -> Option<PathBuf> {
        if let Some(path) = &self.cgroup_parent {
            return Some(path.clone());
        }
        #[cfg(target_os = "linux")]
        {
            let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
            return crate::cgroup::DelegatedCgroup::locate(
                &text,
                Path::new(crate::cgroup::CGROUP_MOUNT),
            );
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Why cgroups were not used for this runner, if the probe found a reason.
    pub fn cgroup_note(&self) -> Option<String> {
        self.probe().cgroup_note.clone()
    }

    /// What this platform can do for each requested limit, found once by starting the shell with
    /// the limits and a no-op program. Memory the OS cannot limit falls back to the watchdog when
    /// `ps` can read a resident set size. The first answer is kept for the runner's life, so
    /// change `resources` only before the first run.
    fn probe_limits(&self) -> std::collections::BTreeMap<String, String> {
        self.probe().statuses.clone()
    }

    fn probe(&self) -> &Probe {
        self.probed.get_or_init(|| {
            let mut out = std::collections::BTreeMap::new();
            let r = &self.resources;
            let requested = [
                ("memory", r.memory_bytes.is_some()),
                ("cpu", r.cpu_seconds.is_some()),
                ("processes", r.max_processes.is_some()),
            ];
            // A delegated cgroup is preferred for memory and process count.
            let mut cgroup = None;
            let mut cgroup_note = None;
            if r.memory_bytes.is_some() || r.max_processes.is_some() {
                match self.cgroup_candidate() {
                    None => {
                        cgroup_note = Some("no cgroup v2 on this platform".to_string());
                    }
                    Some(dir) => match crate::cgroup::DelegatedCgroup::detect(&dir) {
                        Err(why) => cgroup_note = Some(why),
                        Ok(found) => match found.create_worker(r.memory_bytes, r.max_processes) {
                            Ok(_probe) => {
                                for (name, asked) in [
                                    ("memory", r.memory_bytes.is_some()),
                                    ("processes", r.max_processes.is_some()),
                                ] {
                                    if asked {
                                        out.insert(
                                            name.into(),
                                            LimitStatus::ENFORCED_BY_CGROUP.into(),
                                        );
                                    }
                                }
                                cgroup = Some(found);
                            }
                            Err(why) => cgroup_note = Some(why),
                        },
                    },
                }
            }
            #[cfg(unix)]
            {
                let mut command = Command::new("sh");
                command
                    .arg("-c")
                    .arg(LIMIT_SCRIPT)
                    .arg("tokenscope-worker-limits")
                    .arg("true")
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());
                if let (Some(bytes), None) = (r.memory_bytes, out.get("memory")) {
                    command.env("TS_MEM_KIB", bytes.div_ceil(1024).to_string());
                }
                if let Some(seconds) = r.cpu_seconds {
                    command.env("TS_CPU_SEC", seconds.to_string());
                }
                if let (Some(n), None) = (r.max_processes, out.get("processes")) {
                    command.env("TS_NPROC", n.to_string());
                }
                if let Ok(done) = command.output() {
                    for line in String::from_utf8_lossy(&done.stderr).lines() {
                        if let Some((name, status)) = line
                            .strip_prefix("tokenscope-limit:")
                            .and_then(|l| l.split_once('='))
                        {
                            out.insert(name.to_string(), status.to_string());
                        }
                    }
                }
                if r.memory_bytes.is_some()
                    && !matches!(
                        out.get("memory").map(String::as_str),
                        Some(LimitStatus::ENFORCED | LimitStatus::ENFORCED_BY_CGROUP)
                    )
                    && rss_bytes(std::process::id()).is_some()
                {
                    out.insert("memory".into(), LimitStatus::ENFORCED_BY_WATCHDOG.into());
                }
            }
            for (name, asked) in requested {
                if asked {
                    // Windows and anything the probe could not reach: stated, not assumed.
                    #[cfg(not(unix))]
                    out.insert(name.into(), LimitStatus::UNSUPPORTED.into());
                    out.entry(name.into())
                        .or_insert_with(|| LimitStatus::UNREPORTED.into());
                }
            }
            if let Ok(mut seen) = self.enforcement.lock() {
                for (name, status) in &out {
                    seen.insert(name.clone(), status.clone());
                }
            }
            Probe {
                statuses: out,
                cgroup,
                cgroup_note,
            }
        })
    }

    fn memory_watchdog(&self) -> Option<u64> {
        let limit = self.resources.memory_bytes?;
        (self.probe_limits().get("memory").map(String::as_str)
            == Some(LimitStatus::ENFORCED_BY_WATCHDOG))
        .then_some(limit)
    }

    /// Keep the limit reports the worker's shell wrote, and return stderr without them.
    fn record_enforcement(&self, stderr: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(stderr);
        let mut rest = String::new();
        for line in text.lines() {
            match line.strip_prefix("tokenscope-limit:") {
                Some(report) => {
                    if let (Some((name, status)), Ok(mut seen)) =
                        (report.split_once('='), self.enforcement.lock())
                    {
                        let watchdog = name == "memory"
                            && seen.get("memory").map(String::as_str)
                                == Some(LimitStatus::ENFORCED_BY_WATCHDOG);
                        if !watchdog {
                            seen.insert(name.to_string(), status.to_string());
                        }
                    }
                }
                None => {
                    rest.push_str(line);
                    rest.push('\n');
                }
            }
        }
        rest.into_bytes()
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
            property_requirements: self.property_requirements.clone(),
        })
        .map_err(|e| WorkerFailure::StartFailed {
            reason: e.to_string(),
        })?;
        let mut command;
        // A child cgroup for this worker when the probe found delegated cgroups (removed on drop).
        let worker_cgroup = self.probe().cgroup.as_ref().and_then(|parent| {
            let via = |name: &str| {
                self.probe().statuses.get(name).map(String::as_str)
                    == Some(LimitStatus::ENFORCED_BY_CGROUP)
            };
            parent
                .create_worker(
                    self.resources.memory_bytes.filter(|_| via("memory")),
                    self.resources.max_processes.filter(|_| via("processes")),
                )
                .ok()
        });
        #[cfg(unix)]
        {
            if self.resources.any() {
                // The shell applies the limits, reports each one on stderr, then execs the worker.
                command = Command::new("sh");
                command
                    .arg("-c")
                    .arg(LIMIT_SCRIPT)
                    .arg("tokenscope-worker-limits")
                    .arg(&self.program)
                    .args(&self.args);
                let status = |name: &str| self.probe().statuses.get(name).map(String::as_str);
                let memory_cg = status("memory") == Some(LimitStatus::ENFORCED_BY_CGROUP);
                let pids_cg = status("processes") == Some(LimitStatus::ENFORCED_BY_CGROUP);
                if let Some(cg) = &worker_cgroup {
                    command.env("TS_CGROUP", cg.dir());
                    if memory_cg {
                        command.env("TS_CG_MEM", "1");
                    }
                    if pids_cg {
                        command.env("TS_CG_PIDS", "1");
                    }
                }
                // A limit the cgroup carries is not also set with ulimit.
                let carried = |cg: bool| cg && worker_cgroup.is_some();
                if let Some(bytes) = self.resources.memory_bytes
                    && !carried(memory_cg)
                {
                    command.env("TS_MEM_KIB", bytes.div_ceil(1024).to_string());
                }
                if let Some(seconds) = self.resources.cpu_seconds {
                    command.env("TS_CPU_SEC", seconds.to_string());
                }
                if let Some(n) = self.resources.max_processes
                    && !carried(pids_cg)
                {
                    command.env("TS_NPROC", n.to_string());
                }
            } else {
                command = Command::new(&self.program);
                command.args(&self.args);
            }
        }
        #[cfg(not(unix))]
        {
            command = Command::new(&self.program);
            command.args(&self.args);
        }
        command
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
        let watchdog = self.memory_watchdog();
        let mut last_poll = Instant::now();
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
            let mut over = None;
            if let Some(limit) = watchdog
                && last_poll.elapsed() >= Duration::from_millis(50)
            {
                last_poll = Instant::now();
                if let Some(rss) = rss_bytes(child.id())
                    && rss > limit
                {
                    over = Some(WorkerFailure::MemoryExceeded {
                        rss_bytes: rss,
                        limit_bytes: limit,
                    });
                }
            }
            let failure = if cancelled.load(Ordering::Relaxed) {
                Some(WorkerFailure::Cancelled)
            } else if over.is_some() {
                over
            } else if rx.try_recv().is_ok() {
                Some(WorkerFailure::ResultTooLarge)
            } else if started.elapsed() >= limits.scenario_timeout {
                Some(WorkerFailure::TimedOut)
            } else {
                None
            };
            if let Some(failure) = failure {
                kill_group(&mut child);
                if let Some(cg) = &worker_cgroup {
                    cg.kill();
                }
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
        let stderr = self.record_enforcement(&stderr);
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

#[cfg(unix)]
const LIMIT_SCRIPT: &str = r#"
report() { printf 'tokenscope-limit:%s=%s\n' "$1" "$2" >&2; }
apply() {
  [ -z "$3" ] && return 0
  if ! ( ulimit "$2" ) >/dev/null 2>&1; then report "$1" unsupported; return 0; fi
  if ulimit "$2" "$3" 2>/dev/null && [ "$(ulimit "$2")" = "$3" ]; then report "$1" enforced; else report "$1" failed; fi
}
if [ -n "$TS_CGROUP" ]; then
  if echo $$ > "$TS_CGROUP/cgroup.procs" 2>/dev/null; then s=enforced_by_cgroup; else s=failed; fi
  [ -n "$TS_CG_MEM" ] && report memory $s
  [ -n "$TS_CG_PIDS" ] && report processes $s
fi
apply memory -v "$TS_MEM_KIB"
apply cpu -t "$TS_CPU_SEC"
apply processes -u "$TS_NPROC"
exec "$@"
"#;

/// The resident set size of process `pid` in bytes, from `ps -o rss=` (kibibytes). `None` when
/// `ps` is missing, the process is gone, or the output is not a number.
fn rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(unix)]
    {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        Some(kib * 1024)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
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
#[derive(Debug, Clone)]
pub struct IsolatedRun {
    /// One slot per scenario.
    pub slots: Vec<ProcessSlot>,
    /// Whether cancellation was set when the run ended.
    pub cancelled: bool,
    /// The limits the run used.
    pub limits: WorkerLimits,
    /// The operating-system limits that were requested.
    pub resources: ResourceLimits,
    /// The required-property declaration the workers evaluated, if any.
    pub requirements: Option<PropertyRequirements>,
    /// Why the run was refused before any worker started (a mandatory limit could not be
    /// established). Every slot is then `NotStarted`.
    pub refused: Option<String>,
    /// Why cgroups were not used, if limits a cgroup could carry were requested.
    pub cgroup_note: Option<String>,
    /// Per limit, what the workers reported (see [`LimitStatus`]). Empty when none was requested.
    pub enforcement: std::collections::BTreeMap<String, String>,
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

    /// The saved-document form of this run.
    pub fn to_document(&self) -> WorkerRun {
        WorkerRun::from(self)
    }

    /// JSON view (`tokenscope.worker-run`, version 1). Completed runs are listed by scenario and
    /// outcome, not embedded: the journal holds the full records.
    pub fn to_json(&self) -> String {
        self.to_document().to_json()
    }

    /// Text view.
    pub fn render(&self) -> String {
        self.to_document().render()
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
    run_isolated_with(runner, scenarios, limits, cancelled, journal)
}

/// [`run_isolated_processes`] over any [`ScenarioWorker`].
pub fn run_isolated_with<W: ScenarioWorker>(
    runner: &W,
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
    if let Err(reason) = runner.establish_limits() {
        // Refused before any worker starts: every scenario is not started, and the run says why.
        return IsolatedRun {
            slots: scenarios
                .iter()
                .map(|s| ProcessSlot::NotStarted {
                    scenario_id: s.id(),
                })
                .collect(),
            cancelled: cancelled.load(Ordering::Relaxed),
            limits,
            resources: runner.resource_limits(),
            requirements: runner.property_requirements(),
            enforcement: runner.limit_enforcement(),
            refused: Some(reason),
            cgroup_note: runner.cgroup_note(),
        };
    }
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
                    match runner.run_scenario(scenario, &limits, cancelled) {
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
        resources: runner.resource_limits(),
        requirements: runner.property_requirements(),
        enforcement: runner.limit_enforcement(),
        refused: None,
        cgroup_note: runner.cgroup_note(),
    }
}

// ---- the saved worker-run document ----------------------------------------------------------

/// Limits recorded in a worker-run document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRunLimits {
    /// Concurrent worker processes.
    pub max_workers: usize,
    /// Per-scenario deadline in milliseconds.
    pub scenario_timeout_ms: u64,
    /// Largest accepted result in bytes.
    pub max_result_bytes: usize,
    /// Attempts per scenario.
    pub max_attempts: u8,
    /// What happened to the memory limit: `enforced`, `unsupported`, `failed`, `unreported`, or
    /// `not enforced` when none was requested.
    pub memory_limit: String,
    /// Requested address-space limit in bytes, absent when not requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    /// Requested CPU-time limit in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit_seconds: Option<u64>,
    /// Requested process-count limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
    /// Per requested limit (`memory`, `cpu`, `processes`): `enforced`, `unsupported`, `failed` or
    /// `unreported`. Empty when nothing was requested. Absent in older documents.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub enforcement: std::collections::BTreeMap<String, String>,
    /// The limits that were mandatory (`memory`, `cpu`, `processes`). Absent when none were.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// Mandatory limits that accepted approximate enforcement. Absent when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_approximate: Vec<String>,
    /// For each mandatory limit, the status that satisfied it (`enforced`, `enforced_by_cgroup`,
    /// `enforced_by_watchdog` only when approximate was allowed). Absent when none were mandatory.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub satisfied_by: std::collections::BTreeMap<String, String>,
    /// Why cgroups were not used, when limits were requested that a cgroup could have carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_note: Option<String>,
}

/// One scenario of a saved worker run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorkerRunSlot {
    /// The worker returned a run.
    Completed {
        /// Scenario ID.
        scenario_id: String,
        /// Run classification.
        outcome: tokenscope_model::OutcomeClass,
        /// Attempts used (0 when resumed).
        attempts: u8,
        /// Read from the journal instead of executed.
        resumed: bool,
        /// The worker's required-property evidence: applicability, observed verdicts per
        /// required position, exclusions and the declaration binding. Absent when no declaration
        /// was sent or the run produced none (see `property_evidence`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required_property_evidence: Option<RequiredPropertyEvidence>,
        /// `evaluated`, `not_in_scope` (the declaration does not name this scenario),
        /// `unavailable` (the run produced no trace) or absent when no declaration was sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        property_evidence: Option<String>,
    },
    /// The worker failed on every attempt or was killed.
    Interrupted {
        /// Scenario ID.
        scenario_id: String,
        /// Attempts used.
        attempts: u8,
        /// The cause the parent established.
        failure: WorkerFailure,
        /// `not_evaluated_interrupted` when a declaration was sent, otherwise absent. The
        /// required properties for this scenario have no evidence: it is incomplete, not held.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        property_evidence: Option<String>,
    },
    /// Cancellation arrived before this scenario started.
    NotStarted {
        /// Scenario ID.
        scenario_id: String,
        /// `not_evaluated_not_started` when a declaration was sent, otherwise absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        property_evidence: Option<String>,
    },
}

/// The declaration a saved worker run evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRunRequirements {
    /// Declaration profile ID.
    pub profile_id: String,
    /// Declaration profile version.
    pub profile_version: String,
    /// Target the declaration applies to.
    pub target: String,
    /// Required properties as `property_id@definition_version`, with positions, sorted.
    pub properties: Vec<String>,
}

/// A saved `tokenscope.worker-run` document (version 1): readable, checkable and renderable
/// without the full run records, which live in the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRun {
    /// Always [`WORKER_RUN_SCHEMA`].
    pub schema: String,
    /// Always 1.
    pub schema_version: u32,
    /// Scenarios planned.
    pub scenarios: u64,
    /// Scenarios completed.
    pub completed: u64,
    /// Scenarios interrupted or not started.
    pub incomplete: u64,
    /// Whether cancellation was set at the end.
    pub cancelled: bool,
    /// The limits used.
    pub limits: WorkerRunLimits,
    /// The required-property declaration the workers evaluated. Absent when none was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property_requirements: Option<WorkerRunRequirements>,
    /// Why the run was refused before any worker started. Absent when it was not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// One entry per scenario, in order.
    pub slots: Vec<WorkerRunSlot>,
}

fn enforcement_of(run: &IsolatedRun, name: &str, requested: bool) -> String {
    match (requested, run.enforcement.get(name)) {
        (false, _) => LimitStatus::NOT_REQUESTED.into(),
        (true, Some(status)) => status.clone(),
        (true, None) => LimitStatus::UNREPORTED.into(),
    }
}

impl From<&IsolatedRun> for WorkerRun {
    fn from(run: &IsolatedRun) -> Self {
        let declared = run.requirements.as_ref();
        let slots: Vec<WorkerRunSlot> = run
            .slots
            .iter()
            .map(|slot| match slot {
                ProcessSlot::Completed {
                    run: record,
                    attempts,
                    resumed,
                } => {
                    let evidence = record
                        .trace
                        .as_ref()
                        .and_then(|t| t.required_property_evidence.clone());
                    let state = declared.map(|d| {
                        if evidence.is_some() {
                            "evaluated"
                        } else if !d.covers_scenario(&record.scenario_id) {
                            "not_in_scope"
                        } else {
                            "unavailable"
                        }
                        .to_string()
                    });
                    WorkerRunSlot::Completed {
                        scenario_id: record.scenario_id.clone(),
                        outcome: record.outcome,
                        attempts: *attempts,
                        resumed: *resumed,
                        required_property_evidence: evidence,
                        property_evidence: state,
                    }
                }
                ProcessSlot::Interrupted {
                    scenario_id,
                    attempts,
                    failure,
                } => WorkerRunSlot::Interrupted {
                    scenario_id: scenario_id.clone(),
                    attempts: *attempts,
                    failure: failure.clone(),
                    property_evidence: declared.map(|_| "not_evaluated_interrupted".to_string()),
                },
                ProcessSlot::NotStarted { scenario_id } => WorkerRunSlot::NotStarted {
                    scenario_id: scenario_id.clone(),
                    property_evidence: declared.map(|_| "not_evaluated_not_started".to_string()),
                },
            })
            .collect();
        let completed = slots
            .iter()
            .filter(|s| matches!(s, WorkerRunSlot::Completed { .. }))
            .count() as u64;
        Self {
            schema: WORKER_RUN_SCHEMA.into(),
            schema_version: SURFACE_VERSION,
            scenarios: slots.len() as u64,
            completed,
            incomplete: slots.len() as u64 - completed,
            cancelled: run.cancelled,
            limits: WorkerRunLimits {
                max_workers: run.limits.max_workers,
                scenario_timeout_ms: run.limits.scenario_timeout.as_millis() as u64,
                max_result_bytes: run.limits.max_result_bytes,
                max_attempts: run.limits.max_attempts,
                memory_limit: if run.resources.memory_bytes.is_some() {
                    enforcement_of(run, "memory", run.resources.memory_bytes.is_some())
                } else {
                    LimitStatus::NOT_REQUESTED.into()
                },
                memory_limit_bytes: run.resources.memory_bytes,
                cpu_limit_seconds: run.resources.cpu_seconds,
                max_processes: run.resources.max_processes,
                enforcement: [
                    ("memory", run.resources.memory_bytes.is_some()),
                    ("cpu", run.resources.cpu_seconds.is_some()),
                    ("processes", run.resources.max_processes.is_some()),
                ]
                .into_iter()
                .filter(|(_, requested)| *requested)
                .map(|(name, requested)| (name.to_string(), enforcement_of(run, name, requested)))
                .collect(),
                required: [
                    ("memory", run.resources.required.memory),
                    ("cpu", run.resources.required.cpu),
                    ("processes", run.resources.required.processes),
                ]
                .into_iter()
                .filter(|(_, r)| *r)
                .map(|(n, _)| n.to_string())
                .collect(),
                allow_approximate: [
                    ("memory", run.resources.required.allow_approximate.memory),
                    ("cpu", run.resources.required.allow_approximate.cpu),
                    (
                        "processes",
                        run.resources.required.allow_approximate.processes,
                    ),
                ]
                .into_iter()
                .filter(|(_, r)| *r)
                .map(|(n, _)| n.to_string())
                .collect(),
                satisfied_by: [
                    ("memory", run.resources.required.memory),
                    ("cpu", run.resources.required.cpu),
                    ("processes", run.resources.required.processes),
                ]
                .into_iter()
                .filter(|(_, r)| *r)
                .filter_map(|(n, _)| {
                    run.enforcement
                        .get(n)
                        .map(|status| (n.to_string(), status.clone()))
                })
                .collect(),
                cgroup_note: run.cgroup_note.clone(),
            },
            refused: run.refused.clone(),
            property_requirements: declared.map(|d| {
                let (profile_id, profile_version) = d.profile();
                let mut properties: Vec<String> = d
                    .properties()
                    .iter()
                    .map(|p| {
                        format!(
                            "{}@{} positions {:?}{}",
                            p.property_id,
                            p.definition_version,
                            p.step_positions,
                            if p.allow_inapplicable {
                                " (inapplicable allowed)"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                properties.sort();
                WorkerRunRequirements {
                    profile_id: profile_id.to_string(),
                    profile_version: profile_version.to_string(),
                    target: d.target().to_string(),
                    properties,
                }
            }),
            slots,
        }
    }
}

impl WorkerRun {
    /// Read a saved document. Rejects a wrong schema or version, counts that do not match the
    /// slots, and an oversized input, with a reason.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() as u64 > crate::MAX_DOCUMENT_BYTES {
            return Err("the document exceeds the size limit".into());
        }
        let run: Self = serde_json::from_str(text).map_err(|e| format!("not a worker run: {e}"))?;
        if run.schema != WORKER_RUN_SCHEMA {
            return Err(format!(
                "schema `{}` is not `{WORKER_RUN_SCHEMA}`",
                run.schema
            ));
        }
        if run.schema_version != SURFACE_VERSION {
            return Err(format!(
                "unsupported worker-run version {}",
                run.schema_version
            ));
        }
        let done = run
            .slots
            .iter()
            .filter(|s| matches!(s, WorkerRunSlot::Completed { .. }))
            .count() as u64;
        if run.scenarios != run.slots.len() as u64
            || run.completed != done
            || run.incomplete != run.scenarios - done
        {
            return Err("the counts do not match the slots".into());
        }
        Ok(run)
    }

    /// JSON view.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a worker run serializes")
    }

    /// Text view.
    pub fn render(&self) -> String {
        let mut out = format!(
            "Isolated run: {} of {} scenarios completed{}\n  limits: {} workers, {} ms per scenario, {} attempts, memory {}\n",
            self.completed,
            self.scenarios,
            if self.cancelled { ", cancelled" } else { "" },
            self.limits.max_workers,
            self.limits.scenario_timeout_ms,
            self.limits.max_attempts,
            printable(&self.limits.memory_limit),
        );
        if let Some(reason) = &self.refused {
            out.push_str(&format!(
                "  REFUSED before any worker started: {}\n",
                printable(reason)
            ));
        }
        for (name, status) in &self.limits.enforcement {
            out.push_str(&format!(
                "  limit {}: {}\n",
                printable(name),
                printable(status)
            ));
        }
        for slot in &self.slots {
            match slot {
                WorkerRunSlot::Completed {
                    scenario_id,
                    resumed,
                    property_evidence,
                    ..
                } => {
                    out.push_str(&format!(
                        "  {} completed{}{}\n",
                        printable(scenario_id),
                        if *resumed { " (resumed)" } else { "" },
                        property_evidence
                            .as_ref()
                            .map(|e| format!(", property evidence {e}"))
                            .unwrap_or_default()
                    ));
                }
                WorkerRunSlot::Interrupted {
                    scenario_id,
                    failure,
                    attempts,
                    property_evidence,
                } => {
                    out.push_str(&format!(
                        "  {} interrupted: {} after {attempts} attempt(s){}\n",
                        printable(scenario_id),
                        failure.label(),
                        property_evidence
                            .as_ref()
                            .map(|e| format!(", property evidence {e}"))
                            .unwrap_or_default()
                    ));
                }
                WorkerRunSlot::NotStarted { scenario_id, .. } => {
                    out.push_str(&format!("  {} not started\n", printable(scenario_id)));
                }
            }
        }
        out
    }
}

// ---- scheduled faults (E19 preparation that needs no O22) -----------------------------------

/// Failures decided before a run, by scenario ID. A scheduled scenario fails with exactly its
/// scheduled failure on every attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultSchedule {
    faults: std::collections::BTreeMap<String, WorkerFailure>,
}

impl FaultSchedule {
    /// An empty schedule.
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedule `failure` for `scenario`.
    pub fn fail(mut self, scenario: &Scenario, failure: WorkerFailure) -> Self {
        self.faults.insert(scenario.id(), failure);
        self
    }

    /// The scheduled scenario IDs, sorted.
    pub fn scheduled(&self) -> Vec<&str> {
        self.faults.keys().map(String::as_str).collect()
    }
}

/// A worker that fails the scheduled scenarios and delegates every other to `inner`.
pub struct ScheduledFaults<'a, W: ScenarioWorker> {
    /// The worker that runs unscheduled scenarios.
    pub inner: &'a W,
    /// The schedule.
    pub schedule: FaultSchedule,
}

impl<W: ScenarioWorker> ScenarioWorker for ScheduledFaults<'_, W> {
    fn run_scenario(
        &self,
        scenario: &Scenario,
        limits: &WorkerLimits,
        cancelled: &AtomicBool,
    ) -> Result<RunRecord, WorkerFailure> {
        match self.schedule.faults.get(&scenario.id()) {
            Some(failure) => Err(failure.clone()),
            None => self.inner.run_scenario(scenario, limits, cancelled),
        }
    }
}

/// How a run compares with its schedule and with an undisturbed run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleCheck {
    /// Scheduled but not interrupted, sorted.
    pub missing_interruptions: Vec<String>,
    /// Interrupted or not started although not scheduled, sorted.
    pub unexpected_incomplete: Vec<String>,
    /// Scheduled scenarios interrupted with a different failure than scheduled, sorted.
    pub wrong_failure: Vec<String>,
    /// Completed runs that differ from the undisturbed run, sorted.
    pub differs_from_undisturbed: Vec<String>,
}

impl ScheduleCheck {
    /// The interrupted set equals the schedule and every other run equals its undisturbed run.
    pub fn holds(&self) -> bool {
        self.missing_interruptions.is_empty()
            && self.unexpected_incomplete.is_empty()
            && self.wrong_failure.is_empty()
            && self.differs_from_undisturbed.is_empty()
    }
}

/// Compare `run` with `schedule`. `undisturbed` returns the run an undisturbed execution produces
/// for a scenario (for example `|s| engine.run_scenario(s)`), compared as serialized bytes.
pub fn check_schedule(
    run: &IsolatedRun,
    scenarios: &[Scenario],
    schedule: &FaultSchedule,
    undisturbed: impl Fn(&Scenario) -> RunRecord,
) -> ScheduleCheck {
    let mut check = ScheduleCheck {
        missing_interruptions: Vec::new(),
        unexpected_incomplete: Vec::new(),
        wrong_failure: Vec::new(),
        differs_from_undisturbed: Vec::new(),
    };
    for (scenario, slot) in scenarios.iter().zip(&run.slots) {
        let id = scenario.id();
        let scheduled = schedule.faults.get(&id);
        match (slot, scheduled) {
            (ProcessSlot::Completed { .. }, Some(_)) => check.missing_interruptions.push(id),
            (ProcessSlot::Completed { run, .. }, None) => {
                if serde_json::to_string(run.as_ref()).ok()
                    != serde_json::to_string(&undisturbed(scenario)).ok()
                {
                    check.differs_from_undisturbed.push(id);
                }
            }
            (ProcessSlot::Interrupted { failure, .. }, Some(expected)) => {
                if failure != expected {
                    check.wrong_failure.push(id);
                }
            }
            (_, None) => check.unexpected_incomplete.push(id),
            (ProcessSlot::NotStarted { .. }, Some(_)) => check.missing_interruptions.push(id),
        }
    }
    for list in [
        &mut check.missing_interruptions,
        &mut check.unexpected_incomplete,
        &mut check.wrong_failure,
        &mut check.differs_from_undisturbed,
    ] {
        list.sort();
    }
    check
}

// ---- a declared (checked) run over worker processes -----------------------------------------

/// Verify the declared identity of `engine`'s requirements against the bytes that would execute,
/// then run `scenarios` in worker processes. A mismatch refuses the run before any worker starts.
/// Cancellation before the check returns `Ok(None)`.
///
/// Limit: property-requirement evidence is computed by the engine that runs a scenario, and
/// requirements are not serializable, so runs produced by worker processes do not carry it. The
/// identity gate applies; the per-run requirement evidence does not.
pub fn run_isolated_processes_checked(
    engine: &Engine,
    runner: &ProcessRunner,
    target: &str,
    scenarios: &[Scenario],
    limits: WorkerLimits,
    cancelled: &AtomicBool,
    journal: Option<&Path>,
) -> Result<Option<IsolatedRun>, crate::CheckedCampaignError> {
    if cancelled.load(Ordering::Relaxed) {
        return Ok(None);
    }
    engine.verify_declared_identity(target, scenarios)?;
    Ok(Some(run_isolated_processes(
        runner, scenarios, limits, cancelled, journal,
    )))
}
