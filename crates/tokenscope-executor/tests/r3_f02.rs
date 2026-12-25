//! R3 F02: the demo escrow on the Mollusk backend, its snapshots and what the backend refuses.

mod common;

use common::fixture_bytes;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use tokenscope_executor::{
    Harness, derive_address,
    r3::mollusk::{FixtureBlobs, MolluskBackend, capture_fixture},
};
use tokenscope_model::{
    MintSpec, TransferFeeParams,
    evidence_view::Evidence,
    r3::{
        DecimalU64, Digest, HexBytes, Id, Key32,
        execution_v2::*,
        progress::{ProgressSink, ProgressUpdate},
    },
    trace::evidence_sha256,
};

const CEILING: u64 = 1_400_000;
const LOCK: &str = include_str!("../../../Cargo.lock");

struct Control {
    cancel: bool,
    remaining_ms: u64,
}

const GO: Control = Control {
    cancel: false,
    remaining_ms: u64::MAX,
};

impl ExecutionControl for Control {
    fn cancellation_requested(&self) -> bool {
        self.cancel
    }
    fn remaining_ms(&self) -> u64 {
        self.remaining_ms
    }
}

struct NoSink;

impl ProgressSink for NoSink {
    fn emit(&self, _: ProgressUpdate) {}
}

/// The corrected demo escrow on a 2% fee mint, set up by the existing harness.
struct Escrow {
    harness: Harness,
    program: Pubkey,
    elf: Vec<u8>,
    depositor: Pubkey,
    state: Pubkey,
    source: Pubkey,
    vault: Pubkey,
    destination: Pubkey,
    mint: Pubkey,
    authority: Pubkey,
}

impl Escrow {
    fn new() -> Self {
        let elf = fixture_bytes("demo_escrow_corrected.so");
        let program = derive_address("program/demo-escrow-corrected");
        let mut harness = Harness::new();
        harness.load_program(&program, &elf);
        let spec = MintSpec {
            decimals: 6,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 200,
                maximum_fee: u64::MAX,
            }),
        };
        let depositor = derive_address("depositor");
        let mint = harness.create_mint("mint", &spec).unwrap();
        let state = harness
            .create_owned_account("state", 105, &program)
            .unwrap();
        let (authority, _) = Pubkey::find_program_address(&[b"escrow", state.as_ref()], &program);
        let account = |label, owner| harness.create_token_account(label, &mint, owner).unwrap();
        let source = account("source", &depositor);
        let destination = account("destination", &depositor);
        let vault = account("vault", &authority);
        harness.mint_to(&mint, &source, 10_000).unwrap();
        harness
            .execute(&Instruction {
                program_id: program,
                accounts: vec![
                    AccountMeta::new(state, false),
                    AccountMeta::new_readonly(depositor, true),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new_readonly(vault, false),
                ],
                data: vec![0],
            })
            .unwrap();
        Self {
            harness,
            program,
            elf,
            depositor,
            state,
            source,
            vault,
            destination,
            mint,
            authority,
        }
    }

    fn fixture(&self) -> (FixtureManifest, FixtureBlobs) {
        capture_fixture(&self.harness, &[(self.program, &self.elf)]).unwrap()
    }

    fn deposit(&self, amount: u64) -> Instruction {
        let mut data = vec![1];
        data.extend_from_slice(&amount.to_le_bytes());
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(self.depositor, true),
                AccountMeta::new(self.source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(common::tok(), false),
            ],
            data,
        }
    }

    fn withdraw(&self, signer: Pubkey) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(signer, true),
                AccountMeta::new(self.vault, false),
                AccountMeta::new(self.destination, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(common::tok(), false),
                AccountMeta::new_readonly(self.authority, false),
            ],
            data: vec![2],
        }
    }
}

fn key(address: Pubkey) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn backend(blobs: FixtureBlobs) -> MolluskBackend {
    MolluskBackend::new(blobs, Some(&evidence_sha256(LOCK.as_bytes()))).unwrap()
}

fn request(
    backend: &MolluskBackend,
    fixture: &FixtureManifest,
    payer: Pubkey,
    instructions: &[Instruction],
) -> ExecutionRequest {
    let metas = || instructions.iter().flat_map(|ix| &ix.accounts);
    let mut signers: Vec<SignerRef> = metas()
        .filter(|meta| meta.is_signer)
        .map(|meta| meta.pubkey)
        .chain([payer])
        .map(|address| SignerRef {
            address: key(address),
            key_ref: id("fixture"),
        })
        .collect();
    signers.sort_by(|a, b| a.address.cmp(&b.address));
    signers.dedup();
    let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
    ExecutionRequest {
        case_id: id("case"),
        fixture_sha256: fixture.digest(),
        runtime_sha256: backend.identity().digest(),
        capabilities_sha256: backend.capabilities().digest(),
        version: TransactionVersion::Legacy,
        transaction: TransactionInput::Declared {
            instructions: instructions
                .iter()
                .map(|ix| InstructionSpec {
                    program: key(ix.program_id),
                    accounts: ix
                        .accounts
                        .iter()
                        .map(|meta| AccountRole {
                            address: key(meta.pubkey),
                            signer: meta.is_signer,
                            writable: meta.is_writable,
                        })
                        .collect(),
                    data_hex: HexBytes::try_from(hex(&ix.data)).unwrap(),
                })
                .collect(),
        },
        payer: key(payer),
        signers,
        lifetime: TransactionLifetime::NotEnforced,
        lookup_tables: vec![],
        compute_unit_limit: DecimalU64(CEILING),
        required_capabilities: vec![CapabilityId::TransactionLegacy],
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, BackendError>) -> (OutcomeKind, String) {
    let error = result.unwrap_err();
    (error.outcome, error.code.to_string())
}

fn setup_error(code: &str) -> (OutcomeKind, String) {
    (OutcomeKind::SetupError, code.into())
}

#[test]
fn the_escrow_control_matches_the_harness_and_repeats_after_a_restore() {
    let escrow = Escrow::new();
    let (fixture, blobs) = escrow.fixture();
    let mut backend = backend(blobs);
    let session = backend
        .prepare(&fixture, &ExecutionLimits::local(CEILING))
        .unwrap();
    let start = backend.snapshot(session).unwrap();
    let payer = escrow.harness.payer();
    let deposit = request(&backend, &fixture, payer, &[escrow.deposit(1_000)]);
    let first = backend.execute(session, &deposit, &GO, &NoSink).unwrap();
    let after = backend.snapshot(session).unwrap();
    assert_ne!(start.state_sha256, after.state_sha256);

    // The existing harness is the control for the result, the cost and every account.
    let expected = escrow
        .harness
        .execute_transaction_logged(&[escrow.deposit(1_000)]);
    assert_eq!(expected.error, None);
    assert_eq!(first.outcome, Outcome::of(OutcomeKind::Executed));
    assert_eq!(
        first.compute_units,
        Evidence::observed(DecimalU64(expected.compute_units))
    );
    let lines: Vec<&[u8]> = expected.logs.iter().map(|l| l.as_bytes()).collect();
    assert_eq!(
        first.logs_sha256,
        Evidence::observed(Digest::framed(&lines))
    );
    let accounts = first.accounts.value().unwrap();
    for address in [
        escrow.state,
        escrow.source,
        escrow.vault,
        escrow.mint,
        payer,
    ] {
        let raw = escrow.harness.raw_account(&address).unwrap();
        let seen = accounts.iter().find(|a| a.address == key(address)).unwrap();
        let state = seen.after.value().unwrap();
        assert_eq!(state.lamports.0, raw.lamports);
        assert_eq!(state.data_sha256, Digest::of_bytes(&raw.data));
    }
    // The runtime supplies the token program, so its account is not presented as observed.
    let token = accounts.iter().find(|a| a.address == key(common::tok()));
    assert_eq!(token.unwrap().before, Evidence::Unavailable);
    let graph = first.invocations.value().unwrap();
    assert!(graph.max_depth >= 2 && !graph.privilege_fully_observed());

    // A failed case reports its error and leaves the state as it was.
    let theft = request(
        &backend,
        &fixture,
        payer,
        &[
            escrow.deposit(10),
            escrow.withdraw(derive_address("attacker")),
        ],
    );
    let failed = backend.execute(session, &theft, &GO, &NoSink).unwrap();
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    let unchanged = failed.accounts.value().unwrap();
    assert!(unchanged.iter().all(|a| a.before == a.after));
    assert_eq!(backend.snapshot(session).unwrap(), after);

    // A restore, a new session and a new process-independent backend all repeat the first result.
    backend.restore(session, &start).unwrap();
    assert_eq!(backend.snapshot(session).unwrap(), start);
    let second = backend.execute(session, &deposit, &GO, &NoSink).unwrap();
    assert_eq!(second.digest(), first.digest());
    assert_eq!(backend.snapshot(session).unwrap(), after);
    let fresh = backend
        .prepare(&fixture, &ExecutionLimits::local(CEILING))
        .unwrap();
    assert_eq!(backend.snapshot(fresh).unwrap(), start);
    let third = backend.execute(fresh, &deposit, &GO, &NoSink).unwrap();
    assert_eq!(third.digest(), first.digest());

    // The two sessions are isolated, and closing is repeatable.
    backend.close(fresh);
    backend.close(fresh);
    assert_eq!(
        code(backend.snapshot(fresh)),
        setup_error("unknown_session")
    );
    backend.snapshot(session).unwrap();
}

#[test]
fn changed_artifacts_fail_before_execution() {
    let escrow = Escrow::new();
    let (fixture, blobs) = escrow.fixture();
    let limits = ExecutionLimits::local(CEILING);
    let elf_blob = fixture.programs[0].blob.clone();
    let data_blob = fixture
        .accounts
        .iter()
        .find_map(|a| a.blob.clone())
        .unwrap();
    let prepare = |fixture: &FixtureManifest, blobs: FixtureBlobs| {
        code(backend(blobs).prepare(fixture, &limits))
    };

    for blob in [&elf_blob, &data_blob] {
        let mut changed = blobs.clone();
        *changed.get_mut(blob).unwrap().last_mut().unwrap() ^= 1;
        assert_eq!(prepare(&fixture, changed), setup_error("artifact_mismatch"));
        let mut removed = blobs.clone();
        removed.remove(blob);
        assert_eq!(prepare(&fixture, removed), setup_error("missing_blob"));
    }

    // A digest that matches does not make the bytes a program.
    let mut broken = fixture.clone();
    let mut with_text = blobs.clone();
    with_text.insert(elf_blob, b"not an ELF".to_vec());
    broken.programs[0].executable_sha256 = Digest::of_bytes(b"not an ELF");
    assert_eq!(
        prepare(&broken, with_text),
        setup_error("invalid_executable")
    );

    let mut changed = fixture.clone();
    changed.programs[0].loader = key(derive_address("loader"));
    assert_eq!(
        prepare(&changed, blobs.clone()),
        (OutcomeKind::Unsupported, "unsupported_loader".into())
    );
    let mut changed = fixture.clone();
    changed.programs[0].address = key(solana_system_interface::program::ID);
    assert_eq!(
        prepare(&changed, blobs.clone()),
        setup_error("reserved_address")
    );
    let mut changed = fixture.clone();
    changed.accounts[0].address = key(common::tok());
    changed.accounts.sort_by(|a, b| a.address.cmp(&b.address));
    assert_eq!(
        prepare(&changed, blobs.clone()),
        setup_error("reserved_address")
    );
    let mut changed = fixture.clone();
    changed.accounts[0].lamports = DecimalU64(0);
    assert_eq!(
        prepare(&changed, blobs.clone()),
        setup_error("invalid_account")
    );
    let mut changed = fixture.clone();
    changed.sysvars = Evidence::observed(vec![SysvarIdentity {
        address: key("SysvarRent111111111111111111111111111111111"
            .parse()
            .unwrap()),
        data_sha256: Digest::of_bytes(b"another rent"),
    }]);
    assert_eq!(
        prepare(&changed, blobs.clone()),
        (OutcomeKind::Unsupported, "sysvar_mismatch".into())
    );
    let few = ExecutionLimits {
        max_accounts: 2,
        ..limits.clone()
    };
    assert_eq!(
        code(backend(blobs).prepare(&fixture, &few)),
        setup_error("too_many_accounts")
    );
}

#[test]
fn foreign_snapshots_are_refused() {
    let escrow = Escrow::new();
    let (fixture, blobs) = escrow.fixture();
    let mut backend = backend(blobs);
    let limits = ExecutionLimits::local(CEILING);
    let session = backend.prepare(&fixture, &limits).unwrap();
    let own = backend.snapshot(session).unwrap();

    let mut richer = fixture.clone();
    richer.accounts[0].lamports.0 += 1;
    let other = backend.prepare(&richer, &limits).unwrap();
    let foreign = backend.snapshot(other).unwrap();
    assert_eq!(
        code(backend.restore(session, &foreign)),
        setup_error("fixture_mismatch")
    );
    let cases = [
        (
            SnapshotRef {
                runtime_sha256: Digest::of_bytes(b"another runtime"),
                ..own.clone()
            },
            "runtime_mismatch",
        ),
        (
            SnapshotRef {
                state_sha256: foreign.state_sha256,
                ..own.clone()
            },
            "unknown_snapshot",
        ),
        (
            SnapshotRef {
                scope: SnapshotScope::FreshGenesis,
                ..own.clone()
            },
            "unknown_snapshot",
        ),
    ];
    for (snapshot, expected) in cases {
        assert_eq!(
            code(backend.restore(session, &snapshot)),
            setup_error(expected)
        );
    }
    assert_eq!(backend.snapshot(session).unwrap(), own);
}

#[test]
fn requests_that_cannot_be_honored_change_nothing() {
    let escrow = Escrow::new();
    let (mut fixture, blobs) = escrow.fixture();
    let absent = derive_address("not captured");
    fixture.missing.push(MissingAccount {
        address: key(absent),
        reason: tokenscope_model::r3::SafeText::sanitize("not captured"),
    });
    let mut backend = backend(blobs);
    let session = backend
        .prepare(&fixture, &ExecutionLimits::local(CEILING))
        .unwrap();
    let start = backend.snapshot(session).unwrap();
    let payer = escrow.harness.payer();
    let good = request(&backend, &fixture, payer, &[escrow.deposit(1_000)]);
    let change = |edit: fn(&mut ExecutionRequest)| {
        let mut changed = good.clone();
        edit(&mut changed);
        changed
    };
    let mut uses_missing = escrow.deposit(1);
    uses_missing
        .accounts
        .push(AccountMeta::new_readonly(absent, false));
    let mut not_loaded = escrow.deposit(1);
    not_loaded.program_id = derive_address("no program");

    let unsupported = |code: &str| (OutcomeKind::Unsupported, code.to_string());
    let cases = [
        (
            change(|r| r.compute_unit_limit = DecimalU64(CEILING + 1)),
            setup_error("compute_limit"),
        ),
        (
            change(|r| r.fixture_sha256 = Digest::of_bytes(b"another fixture")),
            setup_error("fixture_mismatch"),
        ),
        (
            change(|r| r.runtime_sha256 = Digest::of_bytes(b"another runtime")),
            setup_error("runtime_mismatch"),
        ),
        (
            change(|r| r.capabilities_sha256 = Digest::of_bytes(b"another set")),
            setup_error("capability_mismatch"),
        ),
        (
            change(|r| {
                r.version = TransactionVersion::V0;
                r.required_capabilities = vec![CapabilityId::TransactionV0];
            }),
            unsupported("unsupported_capability"),
        ),
        (
            change(|r| {
                r.lifetime = TransactionLifetime::RecentBlockhash {
                    blockhash: r.payer.clone(),
                };
                r.required_capabilities.push(CapabilityId::BlockhashCheck);
            }),
            unsupported("unsupported_capability"),
        ),
        (
            change(|r| {
                r.transaction = TransactionInput::Serialized {
                    transaction_hex: HexBytes::try_from("00").unwrap(),
                }
            }),
            unsupported("serialized_transaction"),
        ),
        (
            request(&backend, &fixture, payer, &[uses_missing]),
            setup_error("missing_account"),
        ),
        (
            request(&backend, &fixture, payer, &[not_loaded]),
            setup_error("program_not_loaded"),
        ),
    ];
    for (request, expected) in cases {
        assert_eq!(
            code(backend.execute(session, &request, &GO, &NoSink)),
            expected
        );
    }
    for (control, expected) in [
        (
            Control { cancel: true, ..GO },
            (OutcomeKind::Cancelled, "cancelled"),
        ),
        (
            Control {
                remaining_ms: 0,
                ..GO
            },
            (OutcomeKind::Interrupted, "timeout"),
        ),
    ] {
        let (outcome, name) = code(backend.execute(session, &good, &control, &NoSink));
        assert_eq!((outcome, name.as_str()), expected);
    }
    assert_eq!(backend.snapshot(session).unwrap(), start);

    // The compute limit of the request is what the runtime enforces, and only for that request.
    let starved = change(|r| r.compute_unit_limit = DecimalU64(1_000));
    let observation = backend.execute(session, &starved, &GO, &NoSink).unwrap();
    assert_eq!(
        observation.outcome,
        Outcome::of(OutcomeKind::ExecutionFailed)
    );
    assert_eq!(
        observation.compute_units,
        Evidence::observed(DecimalU64(1_000))
    );
    let observation = backend.execute(session, &good, &GO, &NoSink).unwrap();
    assert_eq!(observation.outcome, Outcome::of(OutcomeKind::Executed));

    // A transaction over the runtime's own limits fails as a case and rolls back.
    let before = backend.snapshot(session).unwrap();
    let many = request(&backend, &fixture, payer, &vec![escrow.deposit(1); 100]);
    let observation = backend.execute(session, &many, &GO, &NoSink).unwrap();
    let Some(StageResult::Failed { error }) = observation.program.value() else {
        panic!("{:?}", observation.outcome);
    };
    assert!(error.as_str().contains("MaxInstructionTraceLengthExceeded"));
    assert_eq!(backend.snapshot(session).unwrap(), before);
}

#[test]
fn the_handshake_states_what_is_measured_and_enforced() {
    let backend = backend(FixtureBlobs::new());
    let identity = backend.identity().clone();
    let programs = identity.programs.value().unwrap();
    assert_eq!(programs.len(), 1);
    assert_eq!(programs[0].address, key(common::tok()));
    assert_eq!(
        programs[0].executable_sha256.value().unwrap().as_str(),
        tokenscope_executor::token_2022_elf_sha256()
    );
    assert!(!identity.builtins.value().unwrap().is_empty());
    assert_eq!(
        MolluskBackend::new(FixtureBlobs::new(), identity.runtime.lock_sha256.as_deref())
            .unwrap()
            .identity(),
        &identity
    );

    let status = |id| backend.capabilities().get(id).unwrap().status;
    assert_eq!(
        status(CapabilityId::ComputeLimit),
        CapabilityStatus::Supported
    );
    assert_eq!(
        status(CapabilityId::SnapshotRestore),
        CapabilityStatus::Supported
    );
    assert_eq!(
        status(CapabilityId::SignatureVerification),
        CapabilityStatus::Unavailable
    );
    let handshake = ExecutionEnvelope::new(
        Producer {
            name: id("tokenscope-executor"),
            version: id("test"),
            revision: Evidence::Unknown,
        },
        ExecutionRecord::Handshake {
            identity: Box::new(identity),
            capabilities: backend.capabilities(),
        },
    );
    let read = ExecutionEnvelope::from_json(&handshake.to_json()).unwrap();
    assert_eq!(read, handshake);
}
