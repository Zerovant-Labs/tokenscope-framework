//! The fast profile: [`Harness`] behind the EXEC-1 [`ExecutionBackend`] contract.
//!
//! A session starts from exactly the accounts and programs of a [`FixtureManifest`]. Every artifact
//! is checked against its declared digest before anything executes. The backend enforces the compute
//! limit and the clock. It does not check signatures, blockhashes or fees, and says so in its
//! capabilities and in every observation.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    panic::{AssertUnwindSafe, catch_unwind},
    time::Instant,
};

use mollusk_svm::program::loader_keys::{LOADER_V1, LOADER_V2, LOADER_V3, NATIVE_LOADER};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use solana_svm_log_collector::LogCollector;
use tokenscope_model::{
    ObservedProgramInvocation,
    evidence_view::Evidence,
    invocation_graph::InvocationGraph,
    r3::{
        ContractError, DecimalI128, DecimalU64, Digest, Id, Key32, SafeText,
        execution_v2::{
            AccountObservation, AccountState, BackendCapabilities, BackendError, Capability,
            CapabilityId, CapabilityStatus, ExecutionBackend, ExecutionControl, ExecutionLimits,
            ExecutionObservation, ExecutionRequest, ExecutionStage, FixtureAccount, FixtureClock,
            FixtureManifest, FixtureProgram, Outcome, OutcomeKind, ProgramIdentity,
            RuntimeIdentityV2, SessionId, SetupError, SnapshotRef, SnapshotScope, StageResult,
            TransactionInput,
        },
        progress::ProgressSink,
    },
    runtime_identity::RuntimeIdentity,
};

use crate::{Harness, SvmSnapshot};

/// Artifact bytes by the scoped reference that a [`FixtureManifest`] uses for them.
pub type FixtureBlobs = BTreeMap<Id, Vec<u8>>;

/// What every observation of this backend leaves open.
const NOT_CHECKED: &str = "Signatures, blockhashes and fees are not checked. The memory limit is not enforced in process.";

struct Session {
    harness: Harness,
    fixture_sha256: Digest,
    clock: Option<FixtureClock>,
    missing: HashSet<Pubkey>,
    /// Built-ins, loaded programs and sysvars. The runtime supplies them, not the fixture.
    supplied: HashSet<Pubkey>,
    limits: ExecutionLimits,
    snapshots: HashMap<Digest, SvmSnapshot>,
}

/// In-process Mollusk sessions. See the module documentation for what it enforces.
pub struct MolluskBackend {
    identity: RuntimeIdentityV2,
    supplied: HashSet<Pubkey>,
    blobs: FixtureBlobs,
    sessions: HashMap<SessionId, Session>,
    opened: u64,
}

impl MolluskBackend {
    /// Measure the runtime and keep the artifacts that fixtures may refer to. `lock_sha256` is the
    /// digest of the lock file this build was resolved from. Without it the identity never
    /// establishes equality with another one.
    pub fn new(blobs: FixtureBlobs, lock_sha256: Option<&str>) -> Result<Self, ContractError> {
        let fresh = Harness::new();
        Ok(Self {
            identity: measure(&fresh, lock_sha256)?,
            supplied: supplied(&fresh),
            blobs,
            sessions: HashMap::new(),
            opened: 0,
        })
    }

    fn session(&mut self, id: SessionId) -> Result<&mut Session, BackendError> {
        self.sessions
            .get_mut(&id)
            .ok_or_else(|| setup("unknown_session", "the session is not open"))
    }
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

fn refused(e: ContractError) -> BackendError {
    let outcome = match e {
        ContractError::Unsupported { .. } => OutcomeKind::Unsupported,
        _ => OutcomeKind::SetupError,
    };
    error(outcome, e.code(), &e.to_string())
}

fn pubkey(key: &Key32) -> Pubkey {
    Pubkey::new_from_array(key.to_bytes())
}

fn key(address: &Pubkey) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

fn host_triple() -> Evidence<Id> {
    let triple = if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        "x86_64-unknown-linux-gnu"
    } else {
        return Evidence::Unavailable;
    };
    Evidence::optional(Id::try_from(triple).ok(), Evidence::Unavailable)
}

fn measure(
    harness: &Harness,
    lock_sha256: Option<&str>,
) -> Result<RuntimeIdentityV2, ContractError> {
    let features = harness.svm_feature_identity();
    let features: Vec<&str> = features.iter().map(String::as_str).collect();
    let runtime = RuntimeIdentity::new("mollusk-svm", "0.16.2", &features, lock_sha256)
        .map_err(|e| ContractError::Malformed(format!("runtime identity: {e:?}")))?;

    let mollusk = &harness.context().mollusk;
    let (mut builtins, mut programs) = (Vec::new(), Vec::new());
    for (address, account) in harness.context().account_store.borrow().iter() {
        if !account.executable {
            continue;
        }
        let elf = mollusk.program_cache.get_program_elf_bytes(address);
        let program = ProgramIdentity {
            address: key(address),
            executable_sha256: Evidence::optional(
                elf.map(|elf| Digest::of_bytes(&elf)),
                Evidence::Unavailable,
            ),
        };
        if account.owner == NATIVE_LOADER {
            builtins.push(program);
        } else {
            programs.push(program);
        }
    }
    builtins.sort_by(|a, b| a.address.cmp(&b.address));
    programs.sort_by(|a, b| a.address.cmp(&b.address));

    let budget = format!("{:?}", mollusk.compute_budget);
    let sysvars = mollusk.sysvars.get_all_keyed_sysvar_accounts();
    let mut config: Vec<&[u8]> = vec![budget.as_bytes()];
    for (address, account) in &sysvars {
        config.extend([address.as_ref(), account.data.as_slice()]);
    }
    Ok(RuntimeIdentityV2 {
        backend: Evidence::observed(Id::try_from("tokenscope-mollusk")?),
        backend_version: Evidence::observed(Id::try_from(env!("CARGO_PKG_VERSION"))?),
        host_triple: host_triple(),
        worker_sha256: Evidence::Absent,
        // The feature set has names and no on-chain IDs. The v1 identity lists every one.
        active_features: Evidence::Unavailable,
        builtins: Evidence::observed(builtins),
        programs: Evidence::observed(programs),
        config_sha256: Evidence::observed(Digest::framed(&config)),
        ..RuntimeIdentityV2::from_v1(runtime)
    })
}

/// The addresses that a fresh harness supplies: built-ins, bundled programs and sysvars.
fn supplied(fresh: &Harness) -> HashSet<Pubkey> {
    let sysvars = fresh
        .context()
        .mollusk
        .sysvars
        .get_all_keyed_sysvar_accounts();
    let store = fresh.context().account_store.borrow();
    let programs = store.iter().filter(|(_, account)| account.executable);
    programs
        .map(|(address, _)| *address)
        .chain(sysvars.into_iter().map(|(address, _)| address))
        .collect()
}

fn apply_clock(harness: &mut Harness, clock: &FixtureClock) -> Result<(), BackendError> {
    let unix_timestamp = i64::try_from(clock.unix_timestamp.0)
        .map_err(|_| setup("invalid_clock", "the unix timestamp is out of range"))?;
    let mollusk = harness.mollusk_mut();
    mollusk.warp_to_slot(clock.slot.0);
    mollusk.sysvars.clock.epoch = clock.epoch.0;
    mollusk.sysvars.clock.unix_timestamp = unix_timestamp;
    Ok(())
}

/// Describe the state of a harness as a fixture, with the bytes it refers to. Pass every program the
/// harness loaded beyond the bundled Token-2022.
pub fn capture_fixture(
    harness: &Harness,
    programs: &[(Pubkey, &[u8])],
) -> Result<(FixtureManifest, FixtureBlobs), ContractError> {
    let mut blobs = FixtureBlobs::new();
    let mut keep = |bytes: &[u8]| -> Result<(Id, Digest), ContractError> {
        let digest = Digest::of_bytes(bytes);
        let id = Id::try_from(format!("sha256:{digest}"))?;
        blobs.insert(id.clone(), bytes.to_vec());
        Ok((id, digest))
    };
    let mut supplied = supplied(&Harness::new());
    supplied.extend(programs.iter().map(|(address, _)| *address));
    let programs = programs
        .iter()
        .map(|(address, elf)| {
            let (blob, executable_sha256) = keep(elf)?;
            Ok(FixtureProgram {
                address: key(address),
                loader: key(&LOADER_V3),
                executable_sha256,
                blob,
            })
        })
        .collect::<Result<_, ContractError>>()?;
    let mut accounts = Vec::new();
    for (address, account) in harness.context().account_store.borrow().iter() {
        if supplied.contains(address) || account.lamports == 0 {
            continue;
        }
        let (blob, data_sha256) = if account.data.is_empty() {
            (None, Digest::of_bytes(&[]))
        } else {
            let (blob, digest) = keep(&account.data)?;
            (Some(blob), digest)
        };
        accounts.push(FixtureAccount {
            address: key(address),
            owner: key(&account.owner),
            lamports: DecimalU64(account.lamports),
            rent_epoch: DecimalU64(account.rent_epoch),
            executable: account.executable,
            data_len: account.data.len() as u32, // Solana limits an account to 10 MiB
            data_sha256,
            blob,
        });
    }
    accounts.sort_by(|a, b| a.address.cmp(&b.address));
    let clock = &harness.context().mollusk.sysvars.clock;
    let fixture = FixtureManifest {
        programs,
        accounts,
        clock: Evidence::observed(FixtureClock {
            slot: DecimalU64(clock.slot),
            epoch: DecimalU64(clock.epoch),
            unix_timestamp: DecimalI128(clock.unix_timestamp.into()),
        }),
        sysvars: Evidence::Unknown,
        slot: Evidence::Absent,
        commitment: Evidence::Absent,
        missing: Vec::new(),
    };
    fixture.validate()?;
    Ok((fixture, blobs))
}

/// Program invocations in Agave runtime log lines, in order. `label` names a program address.
pub fn program_invocations(
    logs: &[String],
    label: impl Fn(&str) -> String,
) -> Vec<ObservedProgramInvocation> {
    let mut invocations: Vec<ObservedProgramInvocation> = Vec::new();
    let mut stack: Vec<(String, usize)> = Vec::new();
    for line in logs {
        let Some(rest) = line.strip_prefix("Program ") else {
            continue;
        };
        if let Some((pid, tail)) = rest.split_once(" invoke [")
            && !pid.contains(' ')
            && let Some(depth_str) = tail.strip_suffix(']')
            && let Ok(depth) = depth_str.parse::<u32>()
        {
            let idx = invocations.len();
            invocations.push(ObservedProgramInvocation {
                program_id: pid.to_string(),
                program_label: label(pid),
                depth,
                succeeded: false,
            });
            stack.push((pid.to_string(), idx));
            continue;
        }
        if let Some(pid) = rest.strip_suffix(" success")
            && !pid.contains(' ')
        {
            if let Some(pos) = stack.iter().rposition(|(p, _)| p == pid) {
                let (_, idx) = stack.remove(pos);
                invocations[idx].succeeded = true;
            }
            continue;
        }
        if let Some((pid, _)) = rest
            .split_once(" failed:")
            .or_else(|| rest.split_once(" failed "))
            && !pid.contains(' ')
            && let Some(pos) = stack.iter().rposition(|(p, _)| p == pid)
        {
            let (_, idx) = stack.remove(pos);
            invocations[idx].succeeded = false;
        }
    }
    invocations
}

impl Session {
    fn open(
        fixture: &FixtureManifest,
        limits: &ExecutionLimits,
        blobs: &FixtureBlobs,
        supplied: &HashSet<Pubkey>,
    ) -> Result<Self, SetupError> {
        fixture.validate().map_err(refused)?;
        limits.validate().map_err(refused)?;
        if fixture.accounts.len() + fixture.programs.len() > usize::from(limits.max_accounts) {
            return Err(setup(
                "too_many_accounts",
                "the fixture is over the account limit",
            ));
        }
        let artifact = |blob: &Id, sha256: &Digest| {
            let bytes = blobs.get(blob).ok_or_else(|| {
                setup("missing_blob", "an artifact of the fixture is not present")
            })?;
            if Digest::of_bytes(bytes) != *sha256 {
                return Err(setup(
                    "artifact_mismatch",
                    "an artifact differs from its declared digest",
                ));
            }
            Ok(bytes)
        };

        let mut harness = Harness::new();
        // The fixture declares every account, so drop the payer that the harness funds itself.
        harness.context().account_store.borrow_mut().clear();
        for program in &fixture.programs {
            let elf = artifact(&program.blob, &program.executable_sha256)?;
            let (address, loader) = (pubkey(&program.address), pubkey(&program.loader));
            if ![LOADER_V1, LOADER_V2, LOADER_V3].contains(&loader) {
                return Err(error(
                    OutcomeKind::Unsupported,
                    "unsupported_loader",
                    "a program is not owned by BPF loader 1, 2 or 3",
                ));
            }
            let mollusk = harness.mollusk_mut();
            let cache = &mollusk.program_cache;
            if cache.load_program(&address).is_some()
                && cache.get_program_elf_bytes(&address).is_none()
            {
                return Err(setup("reserved_address", "a program replaces a built-in"));
            }
            // Mollusk panics on an executable that does not verify.
            catch_unwind(AssertUnwindSafe(|| {
                mollusk.add_program_with_loader_and_elf(&address, &loader, elf);
            }))
            .map_err(|_| setup("invalid_executable", "the runtime cannot load a program"))?;
        }

        if let Some(clock) = fixture.clock.value() {
            apply_clock(&mut harness, clock)?;
        }
        if let Some(declared) = fixture.sysvars.value() {
            let effective = harness
                .context()
                .mollusk
                .sysvars
                .get_all_keyed_sysvar_accounts();
            let matches = declared.iter().all(|sysvar| {
                effective.iter().any(|(address, account)| {
                    key(address) == sysvar.address
                        && Digest::of_bytes(&account.data) == sysvar.data_sha256
                })
            });
            if !matches {
                return Err(error(
                    OutcomeKind::Unsupported,
                    "sysvar_mismatch",
                    "a declared sysvar differs from the runtime's and cannot be set",
                ));
            }
        }

        let mut supplied = supplied.clone();
        supplied.extend(fixture.programs.iter().map(|p| pubkey(&p.address)));
        for account in &fixture.accounts {
            let address = pubkey(&account.address);
            if supplied.contains(&address) {
                return Err(setup(
                    "reserved_address",
                    "an account replaces a sysvar or a program",
                ));
            }
            if account.lamports.0 == 0 {
                return Err(setup(
                    "invalid_account",
                    "an account without lamports does not exist",
                ));
            }
            let data = match &account.blob {
                Some(blob) => artifact(blob, &account.data_sha256)?.clone(),
                None => Vec::new(),
            };
            if data.len() != account.data_len as usize {
                return Err(setup(
                    "artifact_mismatch",
                    "account data differs from its declared length",
                ));
            }
            harness.context().account_store.borrow_mut().insert(
                address,
                Account {
                    lamports: account.lamports.0,
                    data,
                    owner: pubkey(&account.owner),
                    executable: account.executable,
                    rent_epoch: account.rent_epoch.0,
                },
            );
        }
        Ok(Self {
            harness,
            fixture_sha256: fixture.digest(),
            clock: fixture.clock.value().cloned(),
            missing: fixture.missing.iter().map(|m| pubkey(&m.address)).collect(),
            supplied,
            limits: limits.clone(),
            snapshots: HashMap::new(),
        })
    }

    /// The request as runtime instructions, or why this session cannot execute it.
    fn build(&self, request: &ExecutionRequest) -> Result<Vec<Instruction>, BackendError> {
        if request.fixture_sha256 != self.fixture_sha256 {
            return Err(setup(
                "fixture_mismatch",
                "the request names another fixture",
            ));
        }
        if request.compute_unit_limit > self.limits.compute_unit_ceiling {
            return Err(setup(
                "compute_limit",
                "the request is over the compute ceiling of the session",
            ));
        }
        let TransactionInput::Declared { instructions } = &request.transaction else {
            return Err(error(
                OutcomeKind::Unsupported,
                "serialized_transaction",
                "this backend executes declared instructions only",
            ));
        };
        let instructions: Vec<Instruction> = instructions
            .iter()
            .map(|spec| Instruction {
                program_id: pubkey(&spec.program),
                accounts: spec
                    .accounts
                    .iter()
                    .map(|role| AccountMeta {
                        pubkey: pubkey(&role.address),
                        is_signer: role.signer,
                        is_writable: role.writable,
                    })
                    .collect(),
                data: spec.data_hex.to_bytes(),
            })
            .collect();
        let mut used: HashSet<Pubkey> = [pubkey(&request.payer)].into();
        for ix in &instructions {
            // Mollusk panics when a top-level program is not loaded.
            let cache = &self.harness.context().mollusk.program_cache;
            if cache.load_program(&ix.program_id).is_none() {
                return Err(setup(
                    "program_not_loaded",
                    "an instruction names a program that the fixture does not have",
                ));
            }
            used.insert(ix.program_id);
            used.extend(ix.accounts.iter().map(|meta| meta.pubkey));
        }
        if used.len() > usize::from(self.limits.max_accounts) {
            return Err(setup(
                "too_many_accounts",
                "the request is over the account limit",
            ));
        }
        if !used.is_disjoint(&self.missing) {
            return Err(setup(
                "missing_account",
                "the request uses an account that the fixture lists as missing",
            ));
        }
        Ok(instructions)
    }

    fn account(&self, address: &Pubkey) -> Evidence<AccountState> {
        if self.supplied.contains(address) {
            return Evidence::Unavailable;
        }
        let store = self.harness.context().account_store.borrow();
        Evidence::optional(
            store.get(address).map(|account| AccountState {
                owner: key(&account.owner),
                lamports: DecimalU64(account.lamports),
                executable: account.executable,
                rent_epoch: Evidence::observed(DecimalU64(account.rent_epoch)),
                data_len: account.data.len() as u32, // Solana limits an account to 10 MiB
                data_sha256: Digest::of_bytes(&account.data),
            }),
            Evidence::Absent,
        )
    }

    /// Take the lines logged since the last call, so that a long session does not accumulate them.
    fn take_logs(&self) -> Vec<String> {
        let taken = LogCollector::new_ref_with_limit(None);
        if let Some(logger) = &self.harness.context().mollusk.logger {
            std::mem::swap(&mut *logger.borrow_mut(), &mut *taken.borrow_mut());
        }
        taken.take().into_messages()
    }
}

impl ExecutionBackend for MolluskBackend {
    fn identity(&self) -> &RuntimeIdentityV2 {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        use CapabilityId::*;
        use CapabilityStatus::{Conditional, Supported, Unavailable};
        let entry = |id| {
            let (status, reason) = match id {
                ComputeLimit | ClockControl | SnapshotRestore => (Supported, ""),
                TransactionLegacy => (
                    Conditional,
                    "Declared instructions only. Serialized transactions are refused.",
                ),
                CpiDetail => (
                    Conditional,
                    "Read from runtime logs, without the accounts or data of nested calls.",
                ),
                TransactionV0 | LookupTables => {
                    (Unavailable, "Mollusk executes legacy messages only.")
                }
                Signing | SignatureVerification => {
                    (Unavailable, "Mollusk has no transaction signatures.")
                }
                BlockhashCheck | DurableNonce => {
                    (Unavailable, "Mollusk has no transaction lifetime check.")
                }
                Fees => (Unavailable, "Mollusk charges no transaction fee."),
                FeatureControl => (
                    Unavailable,
                    "Every session uses the measured feature set of the identity.",
                ),
                SysvarControl => (
                    Unavailable,
                    "Declared sysvars other than the clock are compared, not set.",
                ),
                CpiPrivileges => (
                    Unavailable,
                    "Runtime logs do not record the accounts of nested calls.",
                ),
                InstructionTracing => (
                    Unavailable,
                    "EXEC-1 observations have no instruction locations. Use Harness coverage.",
                ),
                ReferenceMode => (
                    Unavailable,
                    "Mollusk is a test runtime, not a reference validator.",
                ),
            };
            Capability {
                id,
                status,
                reason: (status != Supported).then(|| SafeText::sanitize(reason)),
            }
        };
        BackendCapabilities(CapabilityId::ALL.into_iter().map(entry).collect())
    }

    fn prepare(
        &mut self,
        fixture: &FixtureManifest,
        limits: &ExecutionLimits,
    ) -> Result<SessionId, SetupError> {
        let session = Session::open(fixture, limits, &self.blobs, &self.supplied)?;
        self.opened += 1;
        let id = SessionId(self.opened);
        self.sessions.insert(id, session);
        Ok(id)
    }

    fn snapshot(&mut self, session: SessionId) -> Result<SnapshotRef, SetupError> {
        let runtime_sha256 = self.identity.digest();
        let session = self.session(session)?;
        let state = session.harness.snapshot_state();
        let state_sha256 = Digest::try_from(state.digest()).map_err(refused)?;
        session.snapshots.insert(state_sha256.clone(), state);
        Ok(SnapshotRef {
            runtime_sha256,
            fixture_sha256: session.fixture_sha256.clone(),
            state_sha256,
            scope: SnapshotScope::Session,
        })
    }

    fn restore(&mut self, session: SessionId, snapshot: &SnapshotRef) -> Result<(), SetupError> {
        if snapshot.runtime_sha256 != self.identity.digest() {
            return Err(refused(ContractError::RuntimeMismatch));
        }
        let session = self.session(session)?;
        if snapshot.fixture_sha256 != session.fixture_sha256 {
            return Err(setup(
                "fixture_mismatch",
                "the snapshot belongs to another fixture",
            ));
        }
        let state = session
            .snapshots
            .get(&snapshot.state_sha256)
            .filter(|_| snapshot.scope == SnapshotScope::Session)
            .ok_or_else(|| {
                setup(
                    "unknown_snapshot",
                    "this session did not record the snapshot",
                )
            })?;
        session.harness.restore_state(state);
        // `restore_state` derives the epoch from the slot. The fixture may declare another one.
        if let Some(clock) = &session.clock {
            apply_clock(&mut session.harness, clock)?;
        }
        Ok(())
    }

    fn execute(
        &mut self,
        session: SessionId,
        request: &ExecutionRequest,
        control: &dyn ExecutionControl,
        // One case has no lifecycle of its own. The caller that owns the operation reports progress.
        _progress: &dyn ProgressSink,
    ) -> Result<ExecutionObservation, BackendError> {
        let capabilities = self.capabilities();
        let conditional = request
            .admit(&self.identity, &capabilities)
            .map_err(refused)?;
        let runtime_sha256 = self.identity.digest();
        let id = session;
        let session = self.session(id)?;
        let instructions = session.build(request)?;
        if control.cancellation_requested() {
            return Err(error(
                OutcomeKind::Cancelled,
                "cancelled",
                "cancelled before execution",
            ));
        }
        let deadline_ms = control
            .remaining_ms()
            .min(session.limits.case_timeout_ms.into());
        let timed_out = || {
            error(
                OutcomeKind::Interrupted,
                "timeout",
                "the case is over its deadline and changed no state",
            )
        };
        if deadline_ms == 0 {
            return Err(timed_out());
        }

        let mut touched: BTreeMap<Key32, Pubkey> = BTreeMap::new();
        for address in instructions
            .iter()
            .flat_map(|ix| ix.accounts.iter().map(|meta| meta.pubkey))
            .chain([pubkey(&request.payer)])
        {
            touched.insert(key(&address), address);
        }
        let before: Vec<Evidence<AccountState>> =
            touched.values().map(|a| session.account(a)).collect();
        let saved = session.harness.context().account_store.borrow().clone();

        session
            .harness
            .mollusk_mut()
            .compute_budget
            .compute_unit_limit = request.compute_unit_limit.0;
        let started = Instant::now();
        let payer = pubkey(&request.payer);
        let ran = catch_unwind(AssertUnwindSafe(|| {
            session
                .harness
                .context()
                .process_transaction_instructions(&instructions, Some(&payer))
        }));
        let Ok(result) = ran else {
            // The runtime state after a panic is unknown, so the session cannot continue.
            self.close(id);
            return Err(error(
                OutcomeKind::Interrupted,
                "runtime_panic",
                "the runtime stopped abnormally and the session is closed",
            ));
        };
        let logs = session.take_logs();
        {
            let mut store = session.harness.context().account_store.borrow_mut();
            // shortcut: Mollusk cannot be stopped mid-case, so a late result is discarded here. Run
            // the backend in an isolated worker when a case must be stopped at its deadline.
            if started.elapsed().as_millis() > u128::from(deadline_ms) {
                *store = saved;
                return Err(timed_out());
            }
            // Mollusk also stores the sysvars and programs it supplied, and keeps closed accounts.
            store.retain(|address, account| {
                account.lamports > 0 && !session.supplied.contains(address)
            });
        }

        let (stage, program, outcome) = if result.program_result.is_ok() {
            (
                ExecutionStage::Complete,
                StageResult::Succeeded,
                OutcomeKind::Executed,
            )
        } else {
            (
                ExecutionStage::Execution,
                StageResult::Failed {
                    error: SafeText::sanitize(&format!("{:?}", result.program_result)),
                },
                OutcomeKind::ExecutionFailed,
            )
        };
        let privileges: Vec<(Vec<String>, Vec<String>)> = instructions
            .iter()
            .map(|ix| {
                let with = |held: fn(&AccountMeta) -> bool| {
                    let metas = ix.accounts.iter().filter(|meta| held(meta));
                    metas.map(|meta| meta.pubkey.to_string()).collect()
                };
                (with(|m| m.is_signer), with(|m| m.is_writable))
            })
            .collect();
        let invocations = program_invocations(&logs, str::to_string);
        let mut limitations = vec![SafeText::sanitize(NOT_CHECKED)];
        limitations.extend(
            conditional
                .into_iter()
                .filter_map(|id| capabilities.get(id)?.reason.clone()),
        );
        let lines: Vec<&[u8]> = logs.iter().map(|line| line.as_bytes()).collect();
        let observation = ExecutionObservation {
            case_id: request.case_id.clone(),
            request_sha256: Evidence::observed(request.digest()),
            runtime_sha256,
            stage,
            validation: Evidence::Unavailable,
            program: Evidence::observed(program),
            accounts: Evidence::observed(
                touched
                    .into_iter()
                    .zip(before)
                    .map(|((key, address), before)| {
                        AccountObservation::new(key, before, session.account(&address))
                    })
                    .collect(),
            ),
            fee_lamports: Evidence::Unavailable,
            nonce: Evidence::Absent,
            compute_units: Evidence::observed(DecimalU64(result.compute_units_consumed)),
            invocations: Evidence::observed(InvocationGraph::from_invocations(
                &invocations,
                &privileges,
            )),
            logs_sha256: Evidence::observed(Digest::framed(&lines)),
            logs_truncated: Evidence::observed(false),
            outcome: Outcome::of(outcome),
            limitations,
        };
        observation.validate().map_err(refused)?;
        Ok(observation)
    }

    fn close(&mut self, session: SessionId) {
        self.sessions.remove(&session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declared_clock_survives_a_restore() {
        let clock = FixtureClock {
            slot: DecimalU64(1_000_000),
            epoch: DecimalU64(77), // not what the slot alone gives
            unix_timestamp: DecimalI128(1_700_000_000),
        };
        let (mut fixture, blobs) = capture_fixture(&Harness::new(), &[]).unwrap();
        fixture.clock = Evidence::observed(clock);
        let mut backend = MolluskBackend::new(blobs, None).unwrap();
        let id = backend
            .prepare(&fixture, &ExecutionLimits::local(1))
            .unwrap();
        let read = |backend: &MolluskBackend| {
            let clock = &backend.sessions[&id]
                .harness
                .context()
                .mollusk
                .sysvars
                .clock;
            (clock.slot, clock.epoch, clock.unix_timestamp)
        };
        assert_eq!(read(&backend), (1_000_000, 77, 1_700_000_000));
        let snapshot = backend.snapshot(id).unwrap();
        backend.restore(id, &snapshot).unwrap();
        assert_eq!(read(&backend), (1_000_000, 77, 1_700_000_000));

        fixture.clock = Evidence::observed(FixtureClock {
            slot: DecimalU64(1),
            epoch: DecimalU64(0),
            unix_timestamp: DecimalI128(i128::MAX),
        });
        let refused = backend.prepare(&fixture, &ExecutionLimits::local(1));
        assert_eq!(refused.unwrap_err().code.as_str(), "invalid_clock");
    }
}
