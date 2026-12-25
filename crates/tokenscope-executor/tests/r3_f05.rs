//! R3 F05: the local Agave reference.
//!
//! The controls with a stand-in validator always run. The others need the pinned validators and are
//! ignored by default. Run them with `TOKENSCOPE_AGAVE_DIR=DIR cargo test ... -- --include-ignored`,
//! where `DIR/VERSION/solana-test-validator` is the binary. Where this crate pins no digest for the
//! version and host, `solana-test-validator.sha256` next to the binary holds the one to expect.

use std::{
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    thread::sleep,
    time::{Duration, Instant},
};

use tokenscope_executor::r3::{
    agave::{ReferenceBackend, ReferenceProfile, official_sha256, reference_backend},
    mollusk::FixtureBlobs,
};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        DecimalI128, DecimalU64, Digest, HexBytes, Id, Key32,
        execution_v2::{
            AccountRole, BackendError, CapabilityId, ExecutionBackend, ExecutionControl,
            ExecutionLimits, ExecutionObservation, ExecutionRequest, FixtureAccount, FixtureClock,
            FixtureManifest, FixtureProgram, InstructionSpec, OutcomeKind, SessionId, SignerRef,
            SnapshotScope, StageResult, TransactionInput, TransactionLifetime, TransactionVersion,
        },
        progress::{ProgressSink, ProgressUpdate},
    },
};

const CEILING: u64 = 1_400_000;
const SOL: u64 = 1_000_000_000;
const SYSTEM: &str = "11111111111111111111111111111111";
const LOOKUP_OWNER: &str = "AddressLookupTab1e1111111111111111111111111";
const LOADER_2: &str = "BPFLoader2111111111111111111111111111111111";
const LOADER_3: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const RENT_FEATURE: &str = "rent6iVy6PDoViPBeJ6k5EJQrkj62h7DPyLbWGHwjrC";
const VERSIONS: [&str; 2] = ["4.4.2", "4.5.1"];

struct Go;
impl ExecutionControl for Go {
    fn cancellation_requested(&self) -> bool {
        false
    }
    fn remaining_ms(&self) -> u64 {
        60_000
    }
}
struct NoSink;
impl ProgressSink for NoSink {
    fn emit(&self, _: ProgressUpdate) {}
}

fn worker() -> &'static Path {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER.get_or_init(|| {
        let workspace =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtimes/agave-reference");
        let built = Command::new("cargo")
            .args(["build", "--locked", "--release", "--quiet"])
            .current_dir(&workspace)
            .status()
            .expect("cargo");
        assert!(built.success(), "the worker did not build with --locked");
        workspace.join("target/release/tokenscope-runtime-agave-reference")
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

fn blob_id(data: &[u8]) -> Id {
    id(&format!("sha256:{}", Digest::of_bytes(data)))
}

fn blobs(data: &[&[u8]]) -> FixtureBlobs {
    data.iter().map(|d| (blob_id(d), d.to_vec())).collect()
}

fn account(address: &Key32, owner: &str, lamports: u64, data: &[u8]) -> FixtureAccount {
    FixtureAccount {
        address: address.clone(),
        owner: key(owner),
        lamports: DecimalU64(lamports),
        rent_epoch: DecimalU64(u64::MAX),
        executable: false,
        data_len: data.len() as u32,
        data_sha256: Digest::of_bytes(data),
        blob: (!data.is_empty()).then(|| blob_id(data)),
    }
}

fn manifest(mut accounts: Vec<FixtureAccount>) -> FixtureManifest {
    accounts.sort_by(|a, b| a.address.cmp(&b.address));
    FixtureManifest {
        programs: vec![],
        accounts,
        clock: Evidence::Unknown,
        sysvars: Evidence::Unknown,
        slot: Evidence::Unknown,
        commitment: Evidence::Unknown,
        missing: vec![],
    }
}

fn program(address: &Key32, loader: &str, elf: &[u8]) -> FixtureProgram {
    FixtureProgram {
        address: address.clone(),
        loader: key(loader),
        executable_sha256: Digest::of_bytes(elf),
        blob: blob_id(elf),
    }
}

fn code<T>(result: Result<T, BackendError>) -> (OutcomeKind, String) {
    let error = result.map(|_| ()).expect_err("refused");
    (error.outcome, error.code.to_string())
}

fn refusal(outcome: OutcomeKind, code: &str) -> (OutcomeKind, String) {
    (outcome, code.to_string())
}

/// A directory of this test, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tokenscope-f05-test-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// A stand-in validator: a shell script and its digest.
    fn script(&self, body: &str) -> ReferenceProfile {
        let path = self.0.join("validator");
        let text = format!("#!/bin/sh\n{body}\n");
        std::fs::write(&path, &text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        ReferenceProfile {
            startup_ms: 2_000,
            ..ReferenceProfile::new(path, Digest::of_bytes(text.as_bytes()))
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Cleanup runs in the watchdog, so it can end just after the call that caused it.
fn eventually(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        sleep(Duration::from_millis(20));
    }
}

fn refused_start(profile: &ReferenceProfile) -> (OutcomeKind, String) {
    code(reference_backend(worker(), blobs(&[]), profile))
}

#[test]
fn a_binary_that_differs_from_its_pin_is_refused() {
    let scratch = Scratch::new();
    let mut profile = scratch.script("exit 0");
    profile.validator_sha256 = Digest::of_bytes(b"another build");
    assert_eq!(
        refused_start(&profile),
        refusal(OutcomeKind::SetupError, "validator_mismatch")
    );
    profile.validator = scratch.0.join("absent");
    assert_eq!(
        refused_start(&profile),
        refusal(OutcomeKind::SetupError, "validator_not_found")
    );
}

#[test]
fn a_startup_timeout_and_an_early_exit_leave_no_owned_process() {
    for (body, expected) in [
        ("exec sleep 60", "startup_timeout"),
        ("exit 7", "validator_exited"),
    ] {
        let scratch = Scratch::new();
        let seen = scratch.0.join("seen");
        let profile = scratch.script(&format!("echo \"$$ $PWD\" > '{}'\n{body}", seen.display()));
        assert_eq!(
            refused_start(&profile),
            refusal(OutcomeKind::SetupError, expected)
        );
        let seen = std::fs::read_to_string(seen).unwrap();
        let (pid, directory) = seen.trim().split_once(' ').unwrap();
        eventually("the validator still runs", || !alive(pid.parse().unwrap()));
        eventually("the ledger directory remains", || {
            !Path::new(directory).exists()
        });
    }
}

#[test]
fn an_occupied_port_is_refused_and_its_owner_survives() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let scratch = Scratch::new();
    let mut profile = scratch.script("exec sleep 60");
    profile.rpc_port = Some(port);
    assert_eq!(
        refused_start(&profile),
        refusal(OutcomeKind::SetupError, "port_in_use")
    );
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    listener.accept().unwrap();
}

/// The pinned validator of a version. A missing one fails the test, it does not skip it.
fn pinned(version: &str) -> ReferenceProfile {
    let root = std::env::var_os("TOKENSCOPE_AGAVE_DIR").expect("set TOKENSCOPE_AGAVE_DIR");
    let directory = Path::new(&root).join(version);
    let host = match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => "aarch64-apple-darwin",
        ("x86_64", "linux") => "x86_64-unknown-linux-gnu",
        _ => "unpinned",
    };
    let sha256 = official_sha256(version, host).unwrap_or_else(|| {
        let text = std::fs::read_to_string(directory.join("solana-test-validator.sha256"))
            .expect("the digest of the source build");
        Digest::try_from(text.trim().to_string()).unwrap()
    });
    ReferenceProfile::new(directory.join("solana-test-validator"), sha256)
}

/// A payer and a recipient with test keys, both owned by the system program.
struct Case {
    backend: ReferenceBackend,
    payer: Key32,
    recipient: Key32,
}

impl Case {
    fn new(profile: &ReferenceProfile, data: &[&[u8]]) -> Self {
        let backend = reference_backend(worker(), blobs(data), profile).unwrap();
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
            .prepare(fixture, &ExecutionLimits::reference(CEILING))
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
            data_hex: hex(&[&[2, 0, 0, 0][..], &lamports.to_le_bytes()].concat()),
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
            lifetime: TransactionLifetime::NotEnforced,
            lookup_tables: vec![],
            compute_unit_limit: DecimalU64(CEILING),
            required_capabilities: vec![],
        };
        require(&mut request);
        request
    }

    fn run(
        &mut self,
        session: SessionId,
        request: &ExecutionRequest,
    ) -> Result<ExecutionObservation, BackendError> {
        self.backend.execute(session, request, &Go, &NoSink)
    }
}

/// List the capabilities that the request uses.
fn require(request: &mut ExecutionRequest) {
    let mut ids = vec![match request.version {
        TransactionVersion::Legacy => CapabilityId::TransactionLegacy,
        TransactionVersion::V0 => CapabilityId::TransactionV0,
    }];
    if !request.lookup_tables.is_empty() {
        ids.push(CapabilityId::LookupTables);
    }
    match request.lifetime {
        TransactionLifetime::NotEnforced => {}
        TransactionLifetime::RecentBlockhash { .. } => ids.push(CapabilityId::BlockhashCheck),
        TransactionLifetime::DurableNonce { .. } => ids.push(CapabilityId::DurableNonce),
    }
    ids.sort();
    request.required_capabilities = ids;
}

fn delta(observation: &ExecutionObservation, address: &Key32) -> i128 {
    let accounts = observation.accounts.value().unwrap();
    let found = accounts.iter().find(|a| a.address == *address).unwrap();
    let DecimalI128(delta) = *found.lamports_delta.value().unwrap();
    delta
}

fn fee(observation: &ExecutionObservation) -> u64 {
    observation.fee_lamports.value().unwrap().0
}

#[test]
#[ignore = "needs the pinned validators"]
fn every_genesis_of_both_versions_gives_the_same_transfer() {
    let mut runtimes = Vec::new();
    for version in VERSIONS {
        let mut case = Case::new(&pinned(version), &[]);
        let identity = case.backend.identity().clone();
        assert_eq!(identity.runtime.version, version);
        assert_eq!(identity.backend, Evidence::observed(id("agave-reference")));
        runtimes.push(identity.digest());

        let fixture = manifest(case.accounts());
        let request = case.request(&fixture, vec![case.transfer(1_000_000)]);
        let session = case.open(&fixture);
        let start = case.backend.snapshot(session).unwrap();
        assert_eq!(start.scope, SnapshotScope::FreshGenesis);

        let first = case.run(session, &request).unwrap();
        assert_eq!(first.outcome.kind, OutcomeKind::Executed);
        assert_eq!(fee(&first), 5_000);
        assert_eq!(delta(&first, &case.payer), -1_005_000);
        assert_eq!(delta(&first, &case.recipient), 1_000_000);

        // A second case in the same ledger is another transaction, with the same effect.
        let again = case.run(session, &request).unwrap();
        assert_eq!(delta(&again, &case.payer), -1_005_000);

        case.backend.restore(session, &start).unwrap();
        assert_eq!(
            case.run(session, &request).unwrap().digest(),
            first.digest()
        );
        let other = case.open(&fixture);
        assert_eq!(case.backend.snapshot(other).unwrap(), start);
        assert_eq!(case.run(other, &request).unwrap().digest(), first.digest());

        // Another state than the start cannot be restored.
        let moved = case.backend.snapshot(other).unwrap();
        case.run(other, &request).unwrap();
        assert_eq!(
            code(case.backend.restore(other, &moved)),
            refusal(OutcomeKind::Unsupported, "snapshot_restore")
        );
    }
    assert_ne!(
        runtimes[0], runtimes[1],
        "the two versions are two runtimes"
    );
}

#[test]
#[ignore = "needs the pinned validators"]
fn a_rollback_pays_the_fee_and_a_rejection_does_not() {
    for version in VERSIONS {
        let mut case = Case::new(&pinned(version), &[]);
        let fixture = manifest(case.accounts());
        let session = case.open(&fixture);

        let request = case.request(&fixture, vec![case.transfer(1), case.transfer(2 * SOL)]);
        let failed = case.run(session, &request).unwrap();
        assert_eq!(failed.outcome.kind, OutcomeKind::ExecutionFailed);
        assert_eq!(delta(&failed, &case.payer), -5_000);
        assert_eq!(delta(&failed, &case.recipient), 0);

        let mut old = case.request(&fixture, vec![case.transfer(1)]);
        old.lifetime = TransactionLifetime::RecentBlockhash {
            blockhash: Key32::from_bytes([7; 32]),
        };
        require(&mut old);
        let rejected = case.run(session, &old).unwrap();
        assert_eq!(rejected.outcome.kind, OutcomeKind::ValidationRejected);
        assert_eq!(fee(&rejected), 0);
        assert_eq!(delta(&rejected, &case.payer), 0);

        // One signature of zeros over a legacy message with no instruction.
        let mut bytes = vec![1];
        bytes.extend([0; 64]);
        bytes.extend([1, 0, 0, 1]);
        bytes.extend(case.payer.to_bytes());
        bytes.extend([7; 32]);
        bytes.push(0);
        let mut unsigned = case.request(&fixture, vec![]);
        unsigned.transaction = TransactionInput::Serialized {
            transaction_hex: hex(&bytes),
        };
        let rejected = case.run(session, &unsigned).unwrap();
        assert_eq!(rejected.outcome.kind, OutcomeKind::ValidationRejected);
        assert_eq!(
            rejected.validation.value(),
            Some(&StageResult::Failed {
                error: tokenscope_model::r3::SafeText::sanitize("\"SignatureFailure\""),
            })
        );
    }
}

#[test]
#[ignore = "needs the pinned validators"]
fn a_lookup_table_and_a_durable_nonce_are_applied() {
    for version in VERSIONS {
        let profile = pinned(version);
        let mut case = Case::new(&profile, &[]);
        let table = Key32::from_bytes([3; 32]);
        let nonce = Key32::from_bytes([4; 32]);
        let value = [5; 32];
        let mut table_data = vec![0; 56];
        table_data[0] = 1; // a lookup table
        table_data[4..12].copy_from_slice(&u64::MAX.to_le_bytes()); // not deactivated
        table_data.extend(case.recipient.to_bytes());
        let mut nonce_data = [1u32.to_le_bytes(), 1u32.to_le_bytes()].concat(); // current, initialized
        nonce_data.extend(case.payer.to_bytes());
        nonce_data.extend(value);
        nonce_data.extend(5_000u64.to_le_bytes());
        case.backend =
            reference_backend(worker(), blobs(&[&table_data, &nonce_data]), &profile).unwrap();

        let mut accounts = case.accounts();
        accounts.push(account(&table, LOOKUP_OWNER, SOL, &table_data));
        accounts.push(account(&nonce, SYSTEM, SOL, &nonce_data));
        let fixture = manifest(accounts);
        let session = case.open(&fixture);

        let mut with_table = case.request(&fixture, vec![case.transfer(1_000)]);
        with_table.version = TransactionVersion::V0;
        with_table.lookup_tables = vec![table];
        require(&mut with_table);
        let observed = case.run(session, &with_table).unwrap();
        assert_eq!(observed.outcome.kind, OutcomeKind::Executed);
        assert_eq!(delta(&observed, &case.recipient), 1_000);

        // A failed instruction keeps the advanced nonce and the fee, unlike LiteSVM.
        let mut durable = case.request(&fixture, vec![case.transfer(2 * SOL)]);
        durable.lifetime = TransactionLifetime::DurableNonce {
            account: nonce.clone(),
            authority: case.payer.clone(),
            value: Key32::from_bytes(value),
        };
        require(&mut durable);
        let failed = case.run(session, &durable).unwrap();
        assert_eq!(failed.outcome.kind, OutcomeKind::ExecutionFailed);
        assert_eq!(fee(&failed), 5_000);
        let advanced = failed.nonce.value().unwrap();
        assert_eq!(advanced.before, Key32::from_bytes(value));
        assert_ne!(advanced.after, advanced.before);

        let used = case.run(session, &durable).unwrap();
        assert_eq!(used.outcome.kind, OutcomeKind::ValidationRejected);
        assert_eq!(fee(&used), 0);
    }
}

#[test]
#[ignore = "needs the pinned validators"]
fn a_fixture_program_runs_and_unenforceable_controls_are_refused() {
    let elf = mollusk_svm_programs_memo::memo::ELF;
    for version in VERSIONS {
        let mut case = Case::new(&pinned(version), &[elf]);
        let old = Key32::from_bytes([8; 32]);
        let upgradeable = Key32::from_bytes([9; 32]);
        for (address, loader) in [(&old, LOADER_2), (&upgradeable, LOADER_3)] {
            let mut fixture = manifest(case.accounts());
            fixture.programs = vec![program(address, loader, elf)];
            let session = case.open(&fixture);
            let memo = InstructionSpec {
                program: address.clone(),
                accounts: vec![],
                data_hex: hex(b"reference"),
            };
            let request = case.request(&fixture, vec![memo]);
            let observed = case.run(session, &request).unwrap();
            assert_eq!(observed.outcome.kind, OutcomeKind::Executed, "{observed:?}");
            let graph = observed.invocations.value().unwrap();
            assert_eq!(graph.nodes.len(), 1);

            let mut limited = request.clone();
            limited.compute_unit_limit = DecimalU64(10);
            assert_eq!(
                code(case.run(session, &limited)),
                refusal(OutcomeKind::Unsupported, "compute_limit")
            );
            case.backend.close(session);
        }

        let limits = ExecutionLimits::reference(CEILING);
        let mut clocked = manifest(case.accounts());
        clocked.clock = Evidence::observed(FixtureClock {
            slot: DecimalU64(1),
            epoch: DecimalU64(0),
            unix_timestamp: DecimalI128(0),
        });
        assert_eq!(
            code(case.backend.prepare(&clocked, &limits)),
            refusal(OutcomeKind::Unsupported, "clock_control")
        );
        let mut accounts = case.accounts();
        accounts.push(account(&key(LOADER_2), SYSTEM, SOL, &[]));
        assert_eq!(
            code(case.backend.prepare(&manifest(accounts), &limits)),
            refusal(OutcomeKind::SetupError, "reserved_address")
        );
    }
}

#[test]
#[ignore = "needs the pinned validators"]
fn one_deactivated_feature_is_measured() {
    for version in VERSIONS {
        let mut profile = pinned(version);
        let default = Case::new(&profile, &[]);
        profile.deactivate = vec![key(RENT_FEATURE)];
        let changed = Case::new(&profile, &[]);
        let features = |case: &Case| {
            let identity = case.backend.identity();
            identity.active_features.value().unwrap().clone()
        };
        let mut expected = features(&default);
        assert!(expected.contains(&key(RENT_FEATURE)));
        expected.retain(|f| *f != key(RENT_FEATURE));
        assert_eq!(features(&changed), expected);

        profile.deactivate = vec![Key32::from_bytes([9; 32])];
        assert_eq!(
            refused_start(&profile),
            refusal(OutcomeKind::Unsupported, "unknown_feature")
        );
    }
}

/// Process IDs of the children of a process.
fn children(parent: u32) -> Vec<u32> {
    let output = Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,command="])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines()
        .filter(|line| line.contains("solana-test-validator"))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            (fields.next()?.parse() == Ok(parent) && fields.next() != Some("/bin/sh"))
                .then_some(pid)
        })
        .collect()
}

#[test]
#[ignore = "needs the pinned validators"]
fn closing_or_killing_reaps_only_the_owned_validator() {
    let mut profile = pinned(VERSIONS[0]);
    let mut foreign = Case::new(&profile, &[]);
    let fixture = manifest(foreign.accounts());
    let foreign_session = foreign.open(&fixture);
    let foreign_worker = foreign.backend.worker_pid(foreign_session).unwrap();
    let [foreign_validator] = children(foreign_worker)[..] else {
        panic!("one validator per session");
    };

    for kill_the_worker in [false, true] {
        let mut case = Case::new(&profile, &[]);
        let session = case.open(&fixture);
        let pid = case.backend.worker_pid(session).unwrap();
        let [validator] = children(pid)[..] else {
            panic!("one validator per session");
        };
        if kill_the_worker {
            Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status()
                .unwrap();
            let request = case.request(&fixture, vec![case.transfer(1)]);
            assert_eq!(
                code(case.run(session, &request)).0,
                OutcomeKind::Interrupted
            );
        } else {
            case.backend.close(session);
        }
        eventually("the owned validator still runs", || !alive(validator));
    }

    assert!(alive(foreign_validator));
    let request = foreign.request(&fixture, vec![foreign.transfer(1)]);
    let observed = foreign.run(foreign_session, &request).unwrap();
    assert_eq!(observed.outcome.kind, OutcomeKind::Executed);

    // A port that a running validator holds is refused, and the validator keeps it.
    let output = Command::new("lsof")
        .args(["-nP", "-a", "-iTCP", "-sTCP:LISTEN", "-Fn", "-p"])
        .arg(foreign_validator.to_string())
        .output()
        .unwrap();
    let ports = String::from_utf8(output.stdout).unwrap();
    let port: u16 = ports
        .lines()
        .filter_map(|l| l.rsplit_once(':')?.1.parse().ok())
        .min()
        .unwrap();
    profile.rpc_port = Some(port);
    assert_eq!(
        refused_start(&profile),
        refusal(OutcomeKind::SetupError, "port_in_use")
    );
    assert!(alive(foreign_validator));
}
