//! R3 F04: full transactions in the isolated LiteSVM worker, and what the boundary refuses.
//!
//! The tests build the worker from `runtimes/litesvm` with its own lock file.

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::{Duration, Instant},
};

use tokenscope_executor::r3::{
    litesvm::{FeatureProfile, LiteSvmBackend, expired_blockhash, recent_blockhash},
    mollusk::FixtureBlobs,
};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        DecimalI128, DecimalU64, Digest, HexBytes, Id, Key32, SafeText,
        execution_v2::*,
        progress::{ProgressSink, ProgressUpdate},
    },
};

const CEILING: u64 = 1_400_000;
const SOL: u64 = 1_000_000_000;
const SYSTEM: &str = "11111111111111111111111111111111";
const RENT: &str = "SysvarRent111111111111111111111111111111111";
const SYSVAR_OWNER: &str = "Sysvar1111111111111111111111111111111111111";
const LOOKUP_OWNER: &str = "AddressLookupTab1e1111111111111111111111111";
/// `deprecate_rent_exemption_threshold`, active on mainnet. It changes the rent sysvar.
const RENT_FEATURE: &str = "rent6iVy6PDoViPBeJ6k5EJQrkj62h7DPyLbWGHwjrC";

struct Control {
    cancel_after: Option<Instant>,
    remaining_ms: u64,
}

const GO: Control = Control {
    cancel_after: None,
    remaining_ms: u64::MAX,
};

impl ExecutionControl for Control {
    fn cancellation_requested(&self) -> bool {
        self.cancel_after.is_some_and(|at| Instant::now() >= at)
    }
    fn remaining_ms(&self) -> u64 {
        self.remaining_ms
    }
}

struct NoSink;

impl ProgressSink for NoSink {
    fn emit(&self, _: ProgressUpdate) {}
}

fn worker() -> &'static Path {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER.get_or_init(|| {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtimes/litesvm");
        let built = Command::new("cargo")
            .args(["build", "--locked", "--release", "--quiet"])
            .current_dir(&workspace)
            .status()
            .expect("cargo");
        assert!(built.success(), "the worker did not build with --locked");
        workspace.join("target/release/tokenscope-runtime-litesvm")
    })
}

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn key(text: &str) -> Key32 {
    Key32::try_from(text.to_string()).unwrap()
}

fn hex(data: &[u8]) -> HexBytes {
    let text: String = data.iter().map(|b| format!("{b:02x}")).collect();
    HexBytes::try_from(text).unwrap()
}

fn account(address: &Key32, owner: &str, lamports: u64, data: &[u8]) -> FixtureAccount {
    let data_sha256 = Digest::of_bytes(data);
    FixtureAccount {
        address: address.clone(),
        owner: key(owner),
        lamports: DecimalU64(lamports),
        rent_epoch: DecimalU64(u64::MAX),
        executable: false,
        data_len: data.len() as u32,
        blob: (!data.is_empty()).then(|| id(&format!("sha256:{data_sha256}"))),
        data_sha256,
    }
}

fn manifest(mut accounts: Vec<FixtureAccount>) -> FixtureManifest {
    accounts.sort_by(|a, b| a.address.cmp(&b.address));
    FixtureManifest {
        programs: vec![],
        accounts,
        clock: Evidence::Unknown,
        sysvars: Evidence::Unknown,
        slot: Evidence::Absent,
        commitment: Evidence::Absent,
        missing: vec![],
    }
}

fn blobs(data: &[&[u8]]) -> FixtureBlobs {
    data.iter()
        .map(|d| (id(&format!("sha256:{}", Digest::of_bytes(d))), d.to_vec()))
        .collect()
}

/// A payer and a recipient with test keys, both owned by the system program.
struct Case {
    backend: LiteSvmBackend,
    payer: Key32,
    recipient: Key32,
}

impl Case {
    fn new(data: &[&[u8]], profile: FeatureProfile) -> Self {
        let backend = LiteSvmBackend::new(worker(), blobs(data), profile).unwrap();
        let payer = backend.signer_address(&id("payer")).unwrap();
        let recipient = backend.signer_address(&id("recipient")).unwrap();
        Self {
            backend,
            payer,
            recipient,
        }
    }

    fn accounts(&self) -> Vec<FixtureAccount> {
        [&self.payer, &self.recipient]
            .map(|address| account(address, SYSTEM, SOL, &[]))
            .into()
    }

    fn open(&mut self, fixture: &FixtureManifest) -> SessionId {
        self.backend
            .prepare(fixture, &ExecutionLimits::local(CEILING))
            .unwrap()
    }

    fn transfer(&self, lamports: u64) -> InstructionSpec {
        let role = |address: &Key32, signer| AccountRole {
            address: address.clone(),
            signer,
            writable: true,
        };
        InstructionSpec {
            program: key(SYSTEM),
            accounts: vec![role(&self.payer, true), role(&self.recipient, false)],
            data_hex: transfer_data(lamports),
        }
    }

    fn request(
        &self,
        fixture: &FixtureManifest,
        instructions: Vec<InstructionSpec>,
    ) -> ExecutionRequest {
        let mut request = ExecutionRequest {
            case_id: id("case"),
            fixture_sha256: fixture.digest(),
            runtime_sha256: self.backend.identity().digest(),
            capabilities_sha256: self.backend.capabilities().digest(),
            version: TransactionVersion::Legacy,
            transaction: TransactionInput::Declared { instructions },
            payer: self.payer.clone(),
            signers: vec![SignerRef {
                address: self.payer.clone(),
                key_ref: id("payer"),
            }],
            lifetime: TransactionLifetime::RecentBlockhash {
                blockhash: recent_blockhash(),
            },
            lookup_tables: vec![],
            compute_unit_limit: DecimalU64(CEILING),
            required_capabilities: vec![],
        };
        require(&mut request, &[]);
        request
    }

    fn run(
        &mut self,
        session: SessionId,
        request: &ExecutionRequest,
    ) -> Result<ExecutionObservation, BackendError> {
        self.backend.execute(session, request, &GO, &NoSink)
    }
}

/// List the capabilities that the request uses, and `more`.
fn require(request: &mut ExecutionRequest, more: &[CapabilityId]) {
    let mut ids = vec![match request.version {
        TransactionVersion::Legacy => CapabilityId::TransactionLegacy,
        TransactionVersion::V0 => CapabilityId::TransactionV0,
    }];
    match request.lifetime {
        TransactionLifetime::NotEnforced => {}
        TransactionLifetime::RecentBlockhash { .. } => ids.push(CapabilityId::BlockhashCheck),
        TransactionLifetime::DurableNonce { .. } => ids.push(CapabilityId::DurableNonce),
    }
    if !request.lookup_tables.is_empty() {
        ids.push(CapabilityId::LookupTables);
    }
    ids.extend(more);
    ids.sort();
    ids.dedup();
    request.required_capabilities = ids;
}

fn transfer_data(lamports: u64) -> HexBytes {
    let mut data = vec![2, 0, 0, 0];
    data.extend_from_slice(&lamports.to_le_bytes());
    hex(&data)
}

fn delta(observation: &ExecutionObservation, address: &Key32) -> i128 {
    let accounts = observation.accounts.value().unwrap();
    let account = accounts.iter().find(|a| a.address == *address).unwrap();
    account.lamports_delta.value().unwrap().0
}

fn rejection(observation: &ExecutionObservation) -> String {
    assert_eq!(
        observation.outcome,
        Outcome::of(OutcomeKind::ValidationRejected)
    );
    assert_eq!(observation.program, Evidence::Absent);
    assert_eq!(observation.fee_lamports, Evidence::observed(DecimalU64(0)));
    let accounts = observation.accounts.value().unwrap();
    assert!(accounts.iter().all(|a| a.before == a.after));
    match observation.validation.value().unwrap() {
        StageResult::Failed { error } => error.to_string(),
        StageResult::Succeeded => panic!("validation succeeded"),
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, BackendError>) -> (OutcomeKind, String) {
    let error = result.unwrap_err();
    (error.outcome, error.code.to_string())
}

fn alive(pid: u32) -> bool {
    let probe = Command::new("ps")
        .args(["-o", "pid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    !probe.stdout.is_empty()
}

#[test]
fn an_owned_transfer_commits_and_repeats_after_a_restore() {
    let mut case = Case::new(&[], FeatureProfile::default());
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let start = case.backend.snapshot(session).unwrap();
    for version in [TransactionVersion::Legacy, TransactionVersion::V0] {
        let mut request = case.request(&fixture, vec![case.transfer(1_000_000)]);
        request.version = version;
        require(
            &mut request,
            &[CapabilityId::SignatureVerification, CapabilityId::Fees],
        );
        let first = case.run(session, &request).unwrap();
        assert_eq!(first.outcome, Outcome::of(OutcomeKind::Executed));
        assert_eq!(first.validation, Evidence::observed(StageResult::Succeeded));
        // One signature costs 5,000 lamports, measured from the payer and not only reported.
        assert_eq!(first.fee_lamports, Evidence::observed(DecimalU64(5_000)));
        assert_eq!(delta(&first, &case.payer), -1_005_000);
        assert_eq!(delta(&first, &case.recipient), 1_000_000);
        let graph = first.invocations.value().unwrap();
        assert_eq!(graph.nodes.len(), 1);
        assert_ne!(case.backend.snapshot(session).unwrap(), start);

        // The runtime remembers the transaction, so sending it again has no effect.
        let again = case.run(session, &request).unwrap();
        assert_eq!(rejection(&again), "AlreadyProcessed");

        case.backend.restore(session, &start).unwrap();
        assert_eq!(case.backend.snapshot(session).unwrap(), start);
        let second = case.run(session, &request).unwrap();
        assert_eq!(second.digest(), first.digest());
        let fresh = case.open(&fixture);
        assert_eq!(case.backend.snapshot(fresh).unwrap(), start);
        let third = case.run(fresh, &request).unwrap();
        assert_eq!(third.digest(), first.digest());
        case.backend.close(fresh);
        case.backend.close(fresh);
        assert_eq!(
            code(case.backend.snapshot(fresh)),
            (OutcomeKind::SetupError, "unknown_session".into())
        );
        case.backend.restore(session, &start).unwrap();
    }
}

#[test]
fn a_bad_signature_and_an_expired_blockhash_are_rejected_at_validation() {
    let mut case = Case::new(&[], FeatureProfile::default());
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let start = case.backend.snapshot(session).unwrap();

    // The same transfer as serialized bytes, with a signature of zeros.
    let mut bytes = vec![1];
    bytes.extend([0; 64]);
    bytes.extend([1, 0, 1, 3]);
    for address in [&case.payer, &case.recipient, &key(SYSTEM)] {
        bytes.extend(address.to_bytes());
    }
    bytes.extend(recent_blockhash().to_bytes());
    bytes.extend([1, 2, 2, 0, 1, 12]);
    bytes.extend(transfer_data(1_000).to_bytes());
    let mut forged = case.request(&fixture, vec![]);
    forged.transaction = TransactionInput::Serialized {
        transaction_hex: hex(&bytes),
    };
    forged.signers.clear();
    require(&mut forged, &[CapabilityId::SignatureVerification]);
    let observation = case.run(session, &forged).unwrap();
    assert_eq!(rejection(&observation), "SignatureFailure");

    let mut old = case.request(&fixture, vec![case.transfer(1_000)]);
    old.lifetime = TransactionLifetime::RecentBlockhash {
        blockhash: expired_blockhash(),
    };
    let observation = case.run(session, &old).unwrap();
    assert_eq!(rejection(&observation), "BlockhashNotFound");
    assert_eq!(case.backend.snapshot(session).unwrap(), start);

    // The key reference must produce the signer that the request names.
    let mut foreign = case.request(&fixture, vec![case.transfer(1_000)]);
    foreign.signers[0].key_ref = id("another");
    assert_eq!(
        code(case.run(session, &foreign)),
        (OutcomeKind::SetupError, "unknown_key".into())
    );
    // A refusal does not end the session.
    let control = case.request(&fixture, vec![case.transfer(1_000)]);
    let observation = case.run(session, &control).unwrap();
    assert_eq!(observation.outcome, Outcome::of(OutcomeKind::Executed));
}

#[test]
fn a_failed_instruction_rolls_back_and_the_payer_still_pays() {
    let mut case = Case::new(&[], FeatureProfile::default());
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let both = vec![case.transfer(1_000), case.transfer(10 * SOL)];
    let request = case.request(&fixture, both);
    let failed = case.run(session, &request).unwrap();
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    assert_eq!(delta(&failed, &case.payer), -5_000);
    assert_eq!(delta(&failed, &case.recipient), 0);

    // A transfer costs 150 compute units. One less is not enough.
    let mut exact = case.request(&fixture, vec![case.transfer(1_000)]);
    exact.compute_unit_limit = DecimalU64(150);
    require(&mut exact, &[CapabilityId::ComputeLimit]);
    let start = case.backend.snapshot(session).unwrap();
    let passed = case.run(session, &exact).unwrap();
    assert_eq!(passed.outcome, Outcome::of(OutcomeKind::Executed));
    assert_eq!(passed.compute_units, Evidence::observed(DecimalU64(150)));
    case.backend.restore(session, &start).unwrap();
    exact.compute_unit_limit = DecimalU64(149);
    let failed = case.run(session, &exact).unwrap();
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    exact.compute_unit_limit = DecimalU64(CEILING + 1);
    assert_eq!(
        code(case.run(session, &exact)),
        (OutcomeKind::SetupError, "compute_limit".into())
    );
}

#[test]
fn a_lookup_table_and_a_durable_nonce_are_applied() {
    // Lookup table state: 56 bytes of metadata, then the addresses. It is active and has no authority.
    let mut case = Case::new(&[], FeatureProfile::default());
    let mut table_data = vec![0u8; 56];
    table_data[0] = 1;
    table_data[4..12].fill(0xff);
    table_data.extend(case.recipient.to_bytes());
    // Nonce state: current version, initialized, authority, value and lamports per signature.
    let old_value = Key32::from_bytes([7; 32]);
    let mut nonce_data = vec![1, 0, 0, 0, 1, 0, 0, 0];
    nonce_data.extend(case.payer.to_bytes());
    nonce_data.extend(old_value.to_bytes());
    nonce_data.extend(5_000u64.to_le_bytes());
    case = Case::new(&[&table_data, &nonce_data], FeatureProfile::default());

    let table = Key32::from_bytes([3; 32]);
    let nonce = Key32::from_bytes([4; 32]);
    let mut accounts = case.accounts();
    accounts.push(account(&table, LOOKUP_OWNER, SOL, &table_data));
    accounts.push(account(&nonce, SYSTEM, SOL, &nonce_data));
    let fixture = manifest(accounts);
    let session = case.open(&fixture);

    let mut request = case.request(&fixture, vec![case.transfer(1_000)]);
    request.version = TransactionVersion::V0;
    request.lookup_tables = vec![table];
    require(&mut request, &[]);
    let looked_up = case.run(session, &request).unwrap();
    assert_eq!(looked_up.outcome, Outcome::of(OutcomeKind::Executed));
    assert_eq!(delta(&looked_up, &case.recipient), 1_000);
    request.lookup_tables = vec![Key32::from_bytes([5; 32])];
    assert_eq!(
        code(case.run(session, &request)),
        (OutcomeKind::SetupError, "missing_lookup_table".into())
    );

    let mut durable = case.request(&fixture, vec![case.transfer(1_000)]);
    durable.lifetime = TransactionLifetime::DurableNonce {
        account: nonce.clone(),
        authority: case.payer.clone(),
        value: old_value.clone(),
    };
    require(&mut durable, &[]);
    let start = case.backend.snapshot(session).unwrap();
    let advanced = case.run(session, &durable).unwrap();
    assert_eq!(advanced.outcome, Outcome::of(OutcomeKind::Executed));
    let seen = advanced.nonce.value().unwrap();
    assert_eq!((&seen.account, &seen.before), (&nonce, &old_value));
    assert_ne!(seen.after, old_value);
    // The value is used, so the same transaction is no longer valid.
    let replay = case.run(session, &durable).unwrap();
    assert_eq!(rejection(&replay), "BlockhashNotFound");

    // LiteSVM keeps the nonce of a failed transaction. The capability set states the difference.
    case.backend.restore(session, &start).unwrap();
    durable.transaction = TransactionInput::Declared {
        instructions: vec![case.transfer(10 * SOL)],
    };
    let failed = case.run(session, &durable).unwrap();
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    assert_eq!(failed.nonce.value().unwrap().after, old_value);
    let stated = "A failed transaction does not advance the nonce. On a cluster it does.";
    assert!(failed.limitations.contains(&SafeText::sanitize(stated)));
}

#[test]
fn one_changed_feature_is_measured_and_controls_are_explicit() {
    let mainnet = Case::new(&[], FeatureProfile::default());
    let changed = Case::new(
        &[],
        FeatureProfile {
            deactivate: vec![key(RENT_FEATURE)],
            ..Default::default()
        },
    );
    let features = |case: &Case| {
        let identity = case.backend.identity();
        identity.active_features.value().unwrap().clone()
    };
    let mut expected = features(&mainnet);
    assert!(expected.contains(&key(RENT_FEATURE)));
    expected.retain(|f| *f != key(RENT_FEATURE));
    assert_eq!(features(&changed), expected);
    // The rent sysvar follows the feature, so the effective configuration differs too.
    assert_ne!(
        mainnet.backend.identity().config_sha256,
        changed.backend.identity().config_sha256
    );
    assert_eq!(
        mainnet.backend.identity().worker_sha256,
        changed.backend.identity().worker_sha256
    );
    let builtins = mainnet.backend.identity().builtins.value().unwrap();
    assert!(builtins.iter().any(|b| b.address == key(SYSTEM)));

    let unknown = FeatureProfile {
        activate: vec![Key32::from_bytes([9; 32])],
        ..Default::default()
    };
    let refused = LiteSvmBackend::new(worker(), blobs(&[]), unknown);
    assert_eq!(
        code(refused.map(|_| ())),
        (OutcomeKind::Unsupported, "unknown_feature".into())
    );

    let capabilities = mainnet.backend.capabilities();
    let status = |id| capabilities.get(id).unwrap().status;
    for id in [CapabilityId::Fees, CapabilityId::FeatureControl] {
        assert_eq!(status(id), CapabilityStatus::Conditional);
        assert!(capabilities.get(id).unwrap().reason.is_some());
    }
    let mut mainnet = mainnet;
    let fixture = manifest(mainnet.accounts());
    let session = mainnet.open(&fixture);
    let mut request = mainnet.request(&fixture, vec![mainnet.transfer(1)]);
    require(&mut request, &[CapabilityId::ReferenceMode]);
    assert_eq!(
        code(mainnet.run(session, &request)).0,
        OutcomeKind::Unsupported
    );
    // A request for one profile is refused by the other.
    let mut changed = changed;
    let other = changed.open(&fixture);
    require(&mut request, &[]);
    assert_eq!(
        code(changed.run(other, &request)).0,
        OutcomeKind::SetupError
    );
    let foreign = mainnet.backend.snapshot(session).unwrap();
    assert_eq!(
        code(changed.backend.restore(other, &foreign)).0,
        OutcomeKind::SetupError
    );
}

#[test]
fn a_fixture_sets_the_clock_and_rent_and_changed_input_is_refused() {
    // Rent: 1 lamport per byte-year, threshold 1.0, no burn. An empty account then needs 128.
    let mut rent = 1u64.to_le_bytes().to_vec();
    rent.extend(1.0f64.to_le_bytes());
    rent.push(0);
    let mut case = Case::new(&[&rent], FeatureProfile::default());
    let new_account = Key32::from_bytes([8; 32]);
    let mut to_new = case.transfer(200);
    to_new.accounts[1].address = new_account.clone();

    // 200 lamports are below the default minimum, and above the one of the fixture.
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let request = case.request(&fixture, vec![to_new.clone()]);
    let failed = case.run(session, &request).unwrap();
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    let mut accounts = case.accounts();
    accounts.push(account(&key(RENT), SYSVAR_OWNER, 1, &rent));
    let mut fixture = manifest(accounts);
    fixture.clock = Evidence::observed(FixtureClock {
        slot: DecimalU64(500_000_000),
        epoch: DecimalU64(1_157),
        unix_timestamp: DecimalI128(1_800_000_000),
    });
    let session = case.open(&fixture);
    let request = case.request(&fixture, vec![to_new]);
    let created = case.run(session, &request).unwrap();
    assert_eq!(created.outcome, Outcome::of(OutcomeKind::Executed));
    assert_eq!(
        created
            .accounts
            .value()
            .unwrap()
            .iter()
            .find(|a| a.address == new_account)
            .unwrap()
            .before,
        Evidence::Absent
    );
    let state = |case: &mut Case, fixture: &FixtureManifest| {
        let session = case.open(fixture);
        let state = case.backend.snapshot(session).unwrap().state_sha256;
        case.backend.close(session);
        state
    };
    let first = state(&mut case, &fixture);
    let mut later = fixture.clone();
    later.clock = Evidence::observed(FixtureClock {
        slot: DecimalU64(500_000_001),
        epoch: DecimalU64(1_157),
        unix_timestamp: DecimalI128(1_800_000_000),
    });
    assert_ne!(state(&mut case, &later), first);

    let limits = ExecutionLimits::local(CEILING);
    let clock = key("SysvarC1ock11111111111111111111111111111111");
    let mut accounts = case.accounts();
    accounts.push(account(&clock, SYSVAR_OWNER, 1, &[]));
    assert_eq!(
        code(case.backend.prepare(&manifest(accounts), &limits)),
        (OutcomeKind::SetupError, "reserved_address".into())
    );
    let mut accounts = case.accounts();
    accounts.push(account(&key(RENT), SYSVAR_OWNER, 1, b"not in the blobs"));
    assert_eq!(
        code(case.backend.prepare(&manifest(accounts), &limits)),
        (OutcomeKind::SetupError, "missing_blob".into())
    );
    let elf = b"not an ELF";
    let mut case = Case::new(&[elf], FeatureProfile::default());
    let mut fixture = manifest(case.accounts());
    fixture.programs = vec![FixtureProgram {
        address: new_account,
        loader: key("BPFLoaderUpgradeab1e11111111111111111111111"),
        executable_sha256: Digest::of_bytes(elf),
        blob: id(&format!("sha256:{}", Digest::of_bytes(elf))),
    }];
    assert_eq!(
        code(case.backend.prepare(&fixture, &limits)),
        (OutcomeKind::SetupError, "invalid_executable".into())
    );
}

#[test]
fn a_program_of_the_fixture_runs_in_the_worker() {
    let elf = mollusk_svm_programs_memo::memo::ELF;
    let mut case = Case::new(&[elf], FeatureProfile::default());
    let memo = Key32::from_bytes(mollusk_svm_programs_memo::memo::ID.to_bytes());
    let mut fixture = manifest(case.accounts());
    let mut request = case.request(
        &fixture,
        vec![InstructionSpec {
            program: memo.clone(),
            accounts: vec![],
            data_hex: hex(b"hello"),
        }],
    );
    // Without the program, the runtime rejects the transaction.
    let session = case.open(&fixture);
    let missing = case.run(session, &request).unwrap();
    assert_eq!(rejection(&missing), "InvalidProgramForExecution");

    fixture.programs = vec![FixtureProgram {
        address: memo.clone(),
        loader: key("BPFLoaderUpgradeab1e11111111111111111111111"),
        executable_sha256: Digest::of_bytes(elf),
        blob: id(&format!("sha256:{}", Digest::of_bytes(elf))),
    }];
    request.fixture_sha256 = fixture.digest();
    let session = case.open(&fixture);
    let ran = case.run(session, &request).unwrap();
    assert_eq!(ran.outcome, Outcome::of(OutcomeKind::Executed));
    let graph = ran.invocations.value().unwrap();
    assert_eq!(graph.nodes[0].program_id, memo.to_string());
}

#[test]
fn a_killed_worker_gives_no_result_and_closing_leaves_no_process() {
    let mut case = Case::new(&[], FeatureProfile::default());
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let request = case.request(&fixture, vec![case.transfer(1_000)]);
    let pid = case.backend.worker_pid(session).unwrap();
    assert!(alive(pid));
    let killed = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    assert!(killed.unwrap().success());
    assert_eq!(
        code(case.run(session, &request)),
        (OutcomeKind::Interrupted, "worker_exited".into())
    );
    assert!(!alive(pid));
    assert_eq!(
        code(case.run(session, &request)),
        (OutcomeKind::SetupError, "unknown_session".into())
    );

    let session = case.open(&fixture);
    let pid = case.backend.worker_pid(session).unwrap();
    let cancel = Control {
        cancel_after: Some(Instant::now()),
        remaining_ms: 1_000,
    };
    let cancelled = case.backend.execute(session, &request, &cancel, &NoSink);
    assert_eq!(code(cancelled).0, OutcomeKind::Cancelled);
    // Nothing was sent, so the session is still usable.
    case.run(session, &request).unwrap();
    case.backend.close(session);
    assert!(!alive(pid));
}

/// A worker that answers with recorded frames and then does what `then` says.
#[cfg(unix)]
struct Scripted {
    case: Case,
    fixture: FixtureManifest,
    session: SessionId,
    directory: PathBuf,
}

#[cfg(unix)]
impl Scripted {
    fn new(name: &str, then: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("tokenscope-f04-{}-{name}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let script = format!(
            "#!/bin/sh\nPATH=/usr/bin:/bin\nif [ \"$1\" = address ]; then exec cat '{0}/address'; fi\ncat '{0}/handshake'\n[ \"$2\" = / ] && exec cat > /dev/null\ncat '{0}/snapshot'\n{then}\n",
            directory.display()
        );
        let program = directory.join("worker");
        std::fs::write(&program, &script).unwrap();
        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();

        let real = LiteSvmBackend::new(worker(), blobs(&[]), FeatureProfile::default()).unwrap();
        let mut identity = real.identity().clone();
        identity.worker_sha256 = Evidence::observed(Digest::of_bytes(script.as_bytes()));
        let producer = Producer {
            name: id("scripted"),
            version: id("0"),
            revision: Evidence::Unknown,
        };
        let frame = |text: String| {
            let mut frame = (text.len() as u32).to_be_bytes().to_vec();
            frame.extend(text.into_bytes());
            frame
        };
        let record = |body| frame(ExecutionEnvelope::new(producer.clone(), body).to_json());
        let payer = real.signer_address(&id("payer")).unwrap();
        let fixture = manifest(vec![account(&payer, SYSTEM, SOL, &[])]);
        let snapshot = SnapshotRef {
            runtime_sha256: identity.digest(),
            fixture_sha256: fixture.digest(),
            state_sha256: Digest::of_bytes(b"scripted"),
            scope: SnapshotScope::Session,
        };
        for (file, bytes) in [
            ("address", frame(payer.to_string())),
            (
                "handshake",
                record(ExecutionRecord::Handshake {
                    identity: Box::new(identity),
                    capabilities: real.capabilities(),
                }),
            ),
            ("snapshot", record(ExecutionRecord::Snapshot(snapshot))),
        ] {
            std::fs::write(directory.join(file), bytes).unwrap();
        }
        let backend = LiteSvmBackend::new(&program, blobs(&[]), FeatureProfile::default()).unwrap();
        let mut case = Case {
            backend,
            recipient: payer.clone(),
            payer,
        };
        let session = case.open(&fixture);
        Self {
            case,
            fixture,
            session,
            directory,
        }
    }

    fn run(&mut self, control: &Control) -> (OutcomeKind, String) {
        let request = self
            .case
            .request(&self.fixture, vec![self.case.transfer(1)]);
        let pid = self.case.backend.worker_pid(self.session).unwrap();
        let result = self
            .case
            .backend
            .execute(self.session, &request, control, &NoSink);
        assert!(!alive(pid), "the worker is still running");
        code(result)
    }
}

#[cfg(unix)]
impl Drop for Scripted {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[cfg(unix)]
#[test]
fn a_stalled_worker_and_its_children_are_killed() {
    // It ignores its closed input and has a child, so only a kill of the group ends both.
    let stall = "sleep 300 &\necho $! > \"${0%/*}/child\"\nwait";
    for (name, remaining_ms, cancel_after_ms, expected) in [
        ("timeout", 300, None, (OutcomeKind::Interrupted, "timeout")),
        (
            "cancel",
            u64::MAX,
            Some(300),
            (OutcomeKind::Cancelled, "cancelled"),
        ),
    ] {
        let mut stalled = Scripted::new(name, stall);
        let recorded = stalled.directory.join("child");
        let child: u32 = loop {
            let text = std::fs::read_to_string(&recorded).unwrap_or_default();
            if let Ok(pid) = text.trim().parse() {
                break pid;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(alive(child));
        let started = Instant::now();
        let control = Control {
            cancel_after: cancel_after_ms.map(|ms| started + Duration::from_millis(ms)),
            remaining_ms,
        };
        let (outcome, code) = stalled.run(&control);
        assert_eq!((outcome, code.as_str()), expected);
        assert!(started.elapsed() < Duration::from_secs(8));
        assert!(!alive(child), "a child of the worker is still running");
    }
}

#[cfg(unix)]
#[test]
fn output_that_breaks_the_protocol_is_never_a_result() {
    let read_one = "head -c 1 > /dev/null";
    for (name, then, expected) in [
        ("crash", format!("{read_one}\nexit 1"), "worker_exited"),
        (
            "partial",
            format!("{read_one}\nprintf '\\000\\000\\001\\000{{'"),
            "worker_exited",
        ),
        (
            "oversized",
            format!("{read_one}\nprintf '\\377\\377\\377\\377'\nexec cat > /dev/null"),
            "response_too_large",
        ),
        (
            "garbage",
            format!("{read_one}\nprintf '\\000\\000\\000\\002{{}}'\nexec cat > /dev/null"),
            "worker_protocol",
        ),
        (
            "wrong-record",
            format!("{read_one}\ncat \"${{0%/*}}/snapshot\"\nexec cat > /dev/null"),
            "worker_protocol",
        ),
    ] {
        let mut scripted = Scripted::new(name, &then);
        assert_eq!(
            scripted.run(&GO),
            (OutcomeKind::Interrupted, expected.to_string()),
            "{name}"
        );
    }
}
