//! The full-transaction profile: LiteSVM in a separate worker process behind [`ExecutionBackend`].
//!
//! The worker is the isolated `runtimes/litesvm` workspace. This crate does not link it. One session
//! is one process, in its own process group. The two sides exchange EXEC-1 envelopes, each after a
//! big-endian `u32` byte length. Artifacts go through a private directory that exists only while a
//! session opens. No signing secret crosses the boundary.
//!
//! Everything the worker sends is untrusted: it is bounded before it is stored, validated, and bound
//! to the measured runtime, the fixture and the request. A worker that crashes, stalls or breaks the
//! protocol ends its session, and the call returns an error and never an observation.

use std::{
    collections::HashMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, Sender, channel, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        ContractError, Digest, Id, Key32, SafeText,
        execution_v2::{
            BackendCapabilities, BackendError, ExecutionBackend, ExecutionControl,
            ExecutionEnvelope, ExecutionLimits, ExecutionObservation, ExecutionRecord,
            ExecutionRequest, ExecutionStage, FixtureManifest, MAX_ENVELOPE_BYTES, OutcomeKind,
            Producer, RuntimeIdentityV2, SessionId, SetupError, SnapshotRef, SnapshotScope,
        },
        progress::ProgressSink,
    },
};

use super::mollusk::FixtureBlobs;

/// Time for a worker to start or to open a session, when the limits set no startup deadline.
const STARTUP: Duration = Duration::from_secs(10);
/// Time for a worker to stop after its input closes, before its process group is killed.
const STOP: Duration = Duration::from_secs(2);
/// How often a wait checks cancellation and memory.
const POLL: Duration = Duration::from_millis(50);

/// Changes to the mainnet feature set that LiteSVM ships. The worker refuses an unknown feature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureProfile {
    /// Features to activate.
    pub activate: Vec<Key32>,
    /// Features to deactivate.
    pub deactivate: Vec<Key32>,
}

impl FeatureProfile {
    fn args(&self) -> Vec<String> {
        let change = |flag: &str, id: &Key32| [flag.to_string(), id.to_string()];
        let activate = self.activate.iter().flat_map(|id| change("--activate", id));
        let deactivate = self
            .deactivate
            .iter()
            .flat_map(|id| change("--deactivate", id));
        activate.chain(deactivate).collect()
    }
}

/// The one blockhash that a session accepts. It is the same in every session.
pub fn recent_blockhash() -> Key32 {
    Key32::from_bytes(Sha256::digest(expired_blockhash().to_bytes()).into())
}

/// The blockhash before [`recent_blockhash`]. It is expired in every session.
pub fn expired_blockhash() -> Key32 {
    Key32::from_bytes(Sha256::digest(b"genesis").into())
}

struct Session {
    worker: Worker,
    fixture_sha256: Digest,
    limits: ExecutionLimits,
    current: SnapshotRef,
}

/// LiteSVM sessions, one worker process each. See the module documentation for the boundary.
pub struct LiteSvmBackend {
    program: PathBuf,
    /// Options after `serve INPUT_DIR`.
    args: Vec<String>,
    /// Time for the worker to answer a start, when the limits set no startup deadline.
    startup: Duration,
    /// What a snapshot of this worker restores.
    scope: SnapshotScope,
    identity: RuntimeIdentityV2,
    capabilities: BackendCapabilities,
    blobs: FixtureBlobs,
    sessions: HashMap<SessionId, Session>,
    opened: u64,
}

fn error(outcome: OutcomeKind, code: &str, reason: &str) -> BackendError {
    BackendError {
        outcome,
        stage: ExecutionStage::Setup,
        code: Id::try_from(code).expect("codes are visible ASCII"),
        reason: SafeText::sanitize(reason),
    }
}

fn setup(code: &str, reason: &str) -> BackendError {
    error(OutcomeKind::SetupError, code, reason)
}

/// The worker is gone or cannot be trusted, so its session ends.
fn interrupted(code: &str, reason: &str) -> BackendError {
    error(OutcomeKind::Interrupted, code, reason)
}

fn cancelled() -> BackendError {
    error(
        OutcomeKind::Cancelled,
        "cancelled",
        "the case was cancelled and has no result",
    )
}

fn timed_out() -> BackendError {
    interrupted("timeout", "the worker did not answer before the deadline")
}

fn protocol(reason: &str) -> BackendError {
    interrupted("worker_protocol", reason)
}

fn refused(e: ContractError) -> BackendError {
    let outcome = match e {
        ContractError::Unsupported { .. } => OutcomeKind::Unsupported,
        _ => OutcomeKind::SetupError,
    };
    error(outcome, e.code(), &e.to_string())
}

impl LiteSvmBackend {
    /// Measure the runtime of a worker binary and keep the artifacts that fixtures may refer to.
    /// Build the binary with `cargo build --release --locked` in `runtimes/litesvm`.
    pub fn new(
        program: &Path,
        blobs: FixtureBlobs,
        profile: FeatureProfile,
    ) -> Result<Self, BackendError> {
        let args = profile.args();
        Self::start(program, blobs, args, STARTUP, SnapshotScope::Session)
    }

    /// [`Self::new`] for any worker that speaks this protocol.
    pub(super) fn start(
        program: &Path,
        blobs: FixtureBlobs,
        args: Vec<String>,
        startup: Duration,
        scope: SnapshotScope,
    ) -> Result<Self, BackendError> {
        let bytes = std::fs::read(program)
            .map_err(|_| setup("worker_not_found", "the worker binary cannot be read"))?;
        let mut worker = Worker::start(program, Path::new("/"), &args, None)?;
        let (identity, capabilities) = worker.handshake(startup)?;
        if identity.worker_sha256 != Evidence::observed(Digest::of_bytes(&bytes)) {
            return Err(protocol("the worker reports the digest of another binary"));
        }
        Ok(Self {
            program: program.to_path_buf(),
            args,
            startup,
            scope,
            identity,
            capabilities,
            blobs,
            sessions: HashMap::new(),
            opened: 0,
        })
    }

    /// The address of the test key that the worker signs with for `key_ref`. The key is derived from
    /// the reference, which is public, so use it for local test accounts only.
    pub fn signer_address(&self, key_ref: &Id) -> Result<Key32, BackendError> {
        let args = ["address".to_string(), key_ref.to_string()];
        let mut worker = Worker::spawn(&self.program, &args, None)?;
        let answer = worker.receive(STARTUP, &|| false)?;
        Key32::try_from(answer).map_err(|_| protocol("the worker did not answer with an address"))
    }

    /// Process ID of the worker of an open session.
    pub fn worker_pid(&self, session: SessionId) -> Option<u32> {
        Some(self.sessions.get(&session)?.worker.child.id())
    }

    fn session(&mut self, id: SessionId) -> Result<&mut Session, BackendError> {
        self.sessions
            .get_mut(&id)
            .ok_or_else(|| setup("unknown_session", "the session is not open"))
    }

    /// Send the bytes of a fixture through a private directory and wait for its starting state.
    fn open(
        &self,
        fixture: &FixtureManifest,
        limits: &ExecutionLimits,
    ) -> Result<(Worker, SnapshotRef), BackendError> {
        let inputs = PrivateDir::new()?;
        let programs = fixture
            .programs
            .iter()
            .map(|p| (&p.blob, &p.executable_sha256));
        let accounts = fixture
            .accounts
            .iter()
            .filter_map(|a| Some((a.blob.as_ref()?, &a.data_sha256)));
        for (blob, sha256) in programs.chain(accounts) {
            let bytes = self.blobs.get(blob).ok_or_else(|| {
                setup("missing_blob", "an artifact of the fixture is not present")
            })?;
            if Digest::of_bytes(bytes) != *sha256 {
                return Err(setup(
                    "artifact_mismatch",
                    "an artifact differs from its declared digest",
                ));
            }
            std::fs::write(inputs.0.join(sha256.as_str()), bytes)
                .map_err(|_| setup("private_directory", "an artifact cannot be written"))?;
        }
        let mut worker = Worker::start(&self.program, &inputs.0, &self.args, Some(limits))?;
        if worker.handshake(startup(limits, self.startup))?
            != (self.identity.clone(), self.capabilities.clone())
        {
            return Err(setup(
                "runtime_mismatch",
                "the worker is not the one that the backend measured",
            ));
        }
        worker.send(ExecutionRecord::Limits(limits.clone()))?;
        worker.send(ExecutionRecord::Fixture(fixture.clone()))?;
        let start = worker.snapshot(startup(limits, self.startup), &|| false)??;
        self.bound(&start, &fixture.digest())?;
        Ok((worker, start))
    }

    /// Check that a snapshot from the worker belongs to this runtime and fixture.
    fn bound(&self, snapshot: &SnapshotRef, fixture_sha256: &Digest) -> Result<(), BackendError> {
        let bound = snapshot.runtime_sha256 == self.identity.digest()
            && snapshot.fixture_sha256 == *fixture_sha256
            && snapshot.scope == self.scope;
        bound
            .then_some(())
            .ok_or_else(|| protocol("the snapshot belongs to another runtime or fixture"))
    }

    /// Ask the worker to keep the current state or to return to a kept one.
    fn exchange_snapshot(
        &mut self,
        id: SessionId,
        snapshot: &SnapshotRef,
    ) -> Result<(), BackendError> {
        let default = self.startup;
        let session = self.session(id)?;
        let limit = startup(&session.limits, default);
        let sent = session
            .worker
            .send(ExecutionRecord::Snapshot(snapshot.clone()));
        let answer = sent.and_then(|()| session.worker.snapshot(limit, &|| false));
        let answer = match answer {
            Ok(Ok(answer)) if answer != *snapshot => {
                Err(protocol("the worker is in another state than requested"))
            }
            other => other,
        };
        match answer {
            Ok(answer) => {
                session.current = answer?;
                Ok(())
            }
            Err(fatal) => {
                self.close(id);
                Err(fatal)
            }
        }
    }

    /// Run an admitted request. The outer error ends the session. The inner one does not.
    fn run(
        &mut self,
        id: SessionId,
        request: &ExecutionRequest,
        remaining: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Result<ExecutionObservation, BackendError>, BackendError> {
        let started = Instant::now();
        let session = self.session(id)?;
        session
            .worker
            .send(ExecutionRecord::Request(Box::new(request.clone())))?;
        let observation = match session.worker.record(remaining, cancel)? {
            Ok(ExecutionRecord::Observation(observation)) => *observation,
            Err(refusal) => return Ok(Err(refusal)),
            Ok(_) => return Err(protocol("the worker did not answer with an observation")),
        };
        // `observation.validate` ran when the envelope was parsed.
        if observation.case_id != request.case_id
            || observation.request_sha256 != Evidence::observed(request.digest())
            || observation.runtime_sha256 != request.runtime_sha256
        {
            return Err(protocol("the observation belongs to another request"));
        }
        let left = remaining.saturating_sub(started.elapsed());
        let after = session.worker.snapshot(left, cancel)??;
        let fixture_sha256 = session.fixture_sha256.clone();
        self.bound(&after, &fixture_sha256)?;
        self.session(id)?.current = after;
        Ok(Ok(observation))
    }
}

fn startup(limits: &ExecutionLimits, default: Duration) -> Duration {
    limits
        .startup_timeout_ms
        .map_or(default, |ms| Duration::from_millis(ms.into()))
}

impl ExecutionBackend for LiteSvmBackend {
    fn identity(&self) -> &RuntimeIdentityV2 {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.clone()
    }

    fn prepare(
        &mut self,
        fixture: &FixtureManifest,
        limits: &ExecutionLimits,
    ) -> Result<SessionId, SetupError> {
        fixture.validate().map_err(refused)?;
        limits.validate().map_err(refused)?;
        if self.sessions.len() >= usize::from(limits.max_workers) {
            return Err(setup(
                "too_many_workers",
                "every worker that the limits allow has an open session",
            ));
        }
        let (worker, current) = self.open(fixture, limits)?;
        self.opened += 1;
        let id = SessionId(self.opened);
        let session = Session {
            worker,
            fixture_sha256: fixture.digest(),
            limits: limits.clone(),
            current,
        };
        self.sessions.insert(id, session);
        Ok(id)
    }

    fn snapshot(&mut self, session: SessionId) -> Result<SnapshotRef, SetupError> {
        let current = self.session(session)?.current.clone();
        self.exchange_snapshot(session, &current)?;
        Ok(current)
    }

    fn restore(&mut self, session: SessionId, snapshot: &SnapshotRef) -> Result<(), SetupError> {
        if snapshot.runtime_sha256 != self.identity.digest() {
            return Err(refused(ContractError::RuntimeMismatch));
        }
        if snapshot.fixture_sha256 != self.session(session)?.fixture_sha256 {
            return Err(setup(
                "fixture_mismatch",
                "the snapshot belongs to another fixture",
            ));
        }
        self.exchange_snapshot(session, snapshot)
    }

    fn execute(
        &mut self,
        session: SessionId,
        request: &ExecutionRequest,
        control: &dyn ExecutionControl,
        // One case has no lifecycle of its own. The caller that owns the operation reports progress.
        _progress: &dyn ProgressSink,
    ) -> Result<ExecutionObservation, BackendError> {
        request
            .admit(&self.identity, &self.capabilities)
            .map_err(refused)?;
        let limit = self.session(session)?.limits.case_timeout_ms;
        if control.cancellation_requested() {
            return Err(cancelled());
        }
        let remaining = control.remaining_ms().min(limit.into());
        if remaining == 0 {
            return Err(timed_out());
        }
        let cancel = || control.cancellation_requested();
        let result = self.run(session, request, Duration::from_millis(remaining), &cancel);
        result.unwrap_or_else(|fatal| {
            self.close(session);
            Err(BackendError {
                stage: ExecutionStage::Execution,
                ..fatal
            })
        })
    }

    fn close(&mut self, session: SessionId) {
        self.sessions.remove(&session); // Dropping the worker stops it.
    }
}

/// A new directory that only this user can open. It is removed on drop.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self, BackendError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "tokenscope-litesvm-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // This fails when the path exists, so a directory of someone else is never used.
        builder
            .create(&path)
            .map_err(|_| setup("private_directory", "the directory cannot be created"))?;
        Ok(Self(path))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One child process and the two threads that own its pipes.
struct Worker {
    child: Child,
    /// Closing this closes the worker's input, which asks it to stop.
    input: Option<Sender<Vec<u8>>>,
    frames: Receiver<Result<Vec<u8>, BackendError>>,
    memory_bytes: u64,
}

impl Worker {
    fn start(
        program: &Path,
        inputs: &Path,
        options: &[String],
        limits: Option<&ExecutionLimits>,
    ) -> Result<Self, BackendError> {
        let inputs = inputs
            .to_str()
            .ok_or_else(|| setup("private_directory", "the path is not UTF-8"))?;
        let mut args = vec!["serve".to_string(), inputs.to_string()];
        args.extend_from_slice(options);
        Self::spawn(program, &args, limits)
    }

    fn spawn(
        program: &Path,
        args: &[String],
        limits: Option<&ExecutionLimits>,
    ) -> Result<Self, BackendError> {
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Its own process group, so a kill reaches the descendants of the worker too.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command
            .spawn()
            .map_err(|_| setup("worker_not_started", "the worker binary cannot be started"))?;

        // Both pipes have a thread, so a worker that does not read or write cannot block the caller.
        let mut stdin = child.stdin.take().expect("the input is piped");
        let (input, frames_in) = channel::<Vec<u8>>();
        thread::spawn(move || {
            for frame in frames_in {
                if stdin.write_all(&frame).is_err() {
                    break;
                }
            }
        });
        let mut stdout = child.stdout.take().expect("the output is piped");
        let max = limits.map_or(MAX_ENVELOPE_BYTES, |l| l.max_response_bytes as usize);
        let (frames_out, frames) = sync_channel(2);
        thread::spawn(move || {
            while let Some(frame) = read_frame(&mut stdout, max) {
                let last = frame.is_err();
                if frames_out.send(frame).is_err() || last {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            input: Some(input),
            frames,
            memory_bytes: limits.map_or(1 << 30, |l| l.worker_memory_bytes.0),
        })
    }

    fn send(&mut self, record: ExecutionRecord) -> Result<(), BackendError> {
        let producer = Producer {
            name: Id::try_from("tokenscope-executor").expect("valid"),
            version: Id::try_from(env!("CARGO_PKG_VERSION")).expect("valid"),
            revision: Evidence::Unknown,
        };
        let body = ExecutionEnvelope::new(producer, record).to_json();
        if body.len() > MAX_ENVELOPE_BYTES {
            return Err(setup(
                "record_too_large",
                "the record is larger than one envelope",
            ));
        }
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(body.as_bytes());
        // A closed channel means that the worker is gone. The next wait reports it.
        if let Some(input) = &self.input {
            let _ = input.send(frame);
        }
        Ok(())
    }

    /// Wait for one frame. An error means that the worker must be stopped.
    fn receive(
        &mut self,
        limit: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<String, BackendError> {
        let started = Instant::now();
        loop {
            let left = limit.saturating_sub(started.elapsed());
            match self.frames.recv_timeout(left.min(POLL)) {
                Ok(frame) => {
                    return String::from_utf8(frame?)
                        .map_err(|_| protocol("the worker sent bytes that are not UTF-8"));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(interrupted(
                        "worker_exited",
                        "the worker ended without an answer",
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if cancel() {
                return Err(cancelled());
            }
            if started.elapsed() >= limit {
                return Err(timed_out());
            }
            // shortcut: resident memory is polled, so a short peak can pass. Give the worker a
            // cgroup, as `tokenscope-core` does, when the limit must be a hard one.
            if resident_bytes(self.child.id()).is_some_and(|used| used > self.memory_bytes) {
                return Err(interrupted(
                    "memory_limit",
                    "the worker is over its memory limit",
                ));
            }
        }
    }

    /// Wait for one record. The inner error is a refusal by the worker, which stays usable.
    fn record(
        &mut self,
        limit: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Result<ExecutionRecord, BackendError>, BackendError> {
        let text = self.receive(limit, cancel)?;
        let envelope = ExecutionEnvelope::from_json(&text)
            .map_err(|e| protocol(&format!("the worker sent an invalid envelope: {e}")))?;
        match envelope.body {
            ExecutionRecord::Failure(failure) => match failure.outcome {
                OutcomeKind::Unsupported | OutcomeKind::SetupError => Ok(Err(failure)),
                _ => Err(failure),
            },
            record => Ok(Ok(record)),
        }
    }

    fn snapshot(
        &mut self,
        limit: Duration,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Result<SnapshotRef, BackendError>, BackendError> {
        Ok(match self.record(limit, cancel)? {
            Ok(ExecutionRecord::Snapshot(snapshot)) => Ok(snapshot),
            Ok(_) => return Err(protocol("the worker did not answer with a snapshot")),
            Err(refusal) => Err(refusal),
        })
    }

    fn handshake(
        &mut self,
        limit: Duration,
    ) -> Result<(RuntimeIdentityV2, BackendCapabilities), BackendError> {
        match self.record(limit, &|| false)?? {
            ExecutionRecord::Handshake {
                identity,
                capabilities,
            } => Ok((*identity, capabilities)),
            _ => Err(protocol("the worker did not start with a handshake")),
        }
    }
}

impl Drop for Worker {
    /// Close the input, give the worker two seconds to exit, then kill its process group.
    fn drop(&mut self) {
        self.input = None;
        let asked = Instant::now();
        while asked.elapsed() < STOP {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        // This crate has no unsafe code, so `kill` signals the group. The child is not reaped yet,
        // so its process ID still names this group.
        #[cfg(unix)]
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", self.child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read one frame of at most `max` bytes. `None` means that the worker closed its output.
fn read_frame(output: &mut impl Read, max: usize) -> Option<Result<Vec<u8>, BackendError>> {
    let mut length = [0u8; 4];
    output.read_exact(&mut length).ok()?;
    let length = u32::from_be_bytes(length) as usize;
    if length > max {
        return Some(Err(interrupted(
            "response_too_large",
            "the worker announced a response over the limit",
        )));
    }
    let mut body = vec![0; length];
    output.read_exact(&mut body).ok()?;
    Some(Ok(body))
}

/// Resident memory of a process, from `ps`. `None` when it cannot be read.
fn resident_bytes(pid: u32) -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let kib: u64 = String::from_utf8(output.stdout).ok()?.trim().parse().ok()?;
    Some(kib * 1024)
}
