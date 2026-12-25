//! R3 F06: the effects of one transaction, recorded from real LiteSVM executions.
//!
//! The tests build the worker from `runtimes/litesvm` with its own lock file.

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

use solana_message::{Address, VersionedMessage, v0};
use solana_pubkey::Pubkey;
use solana_transaction::versioned::VersionedTransaction;
use tokenscope_executor::r3::{
    litesvm::{FeatureProfile, LiteSvmBackend, recent_blockhash},
    mollusk::FixtureBlobs,
    transactions::{KeySource, TransactionEffects, record},
};
use tokenscope_model::{
    evidence_view::Evidence,
    invocation_graph::PrivilegeEvidence,
    r3::{
        ContractError, DecimalI128, DecimalU64, Digest, HexBytes, Id, Key32,
        execution_v2::*,
        progress::{ProgressSink, ProgressUpdate},
    },
};

const SOL: u64 = 1_000_000_000;
const FEE: u64 = 5_000;
/// Rent-exempt minimum of the 165 bytes of a token account on mainnet.
const TOKEN_ACCOUNT_RENT: u64 = 2_039_280;
const SYSTEM: &str = "11111111111111111111111111111111";
const LOADER: &str = "BPFLoader2111111111111111111111111111111111";
const LOOKUP_OWNER: &str = "AddressLookupTab1e1111111111111111111111111";

struct Go;

impl ExecutionControl for Go {
    fn cancellation_requested(&self) -> bool {
        false
    }
    fn remaining_ms(&self) -> u64 {
        u64::MAX
    }
}

impl ProgressSink for Go {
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

fn pubkey(key: &Key32) -> Pubkey {
    Pubkey::new_from_array(key.to_bytes())
}

fn hex(data: &[u8]) -> HexBytes {
    let text: String = data.iter().map(|b| format!("{b:02x}")).collect();
    HexBytes::try_from(text).unwrap()
}

fn blob(data: &[u8]) -> Id {
    id(&format!("sha256:{}", Digest::of_bytes(data)))
}

fn account(address: &Key32, owner: &str, lamports: u64, data: &[u8]) -> FixtureAccount {
    FixtureAccount {
        address: address.clone(),
        owner: key(owner),
        lamports: DecimalU64(lamports),
        rent_epoch: DecimalU64(u64::MAX),
        executable: false,
        data_len: data.len() as u32,
        blob: (!data.is_empty()).then(|| blob(data)),
        data_sha256: Digest::of_bytes(data),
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

fn role(address: &Key32, signer: bool, writable: bool) -> AccountRole {
    AccountRole {
        address: address.clone(),
        signer,
        writable,
    }
}

/// A backend, the artifacts of its fixtures, and the addresses of two test keys.
struct Case {
    backend: LiteSvmBackend,
    blobs: FixtureBlobs,
    payer: Key32,
    recipient: Key32,
}

impl Case {
    fn new(data: &[&[u8]]) -> Self {
        let blobs: FixtureBlobs = data.iter().map(|d| (blob(d), d.to_vec())).collect();
        let backend =
            LiteSvmBackend::new(worker(), blobs.clone(), FeatureProfile::default()).unwrap();
        let payer = backend.signer_address(&id("payer")).unwrap();
        let recipient = backend.signer_address(&id("recipient")).unwrap();
        Self {
            backend,
            blobs,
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
            .prepare(fixture, &ExecutionLimits::local(1_400_000))
            .unwrap()
    }

    fn transfer(&self, lamports: u64) -> InstructionSpec {
        let mut data = vec![2, 0, 0, 0];
        data.extend(lamports.to_le_bytes());
        InstructionSpec {
            program: key(SYSTEM),
            accounts: vec![
                role(&self.payer, true, true),
                role(&self.recipient, false, true),
            ],
            data_hex: hex(&data),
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
            compute_unit_limit: DecimalU64(1_400_000),
            required_capabilities: vec![],
        };
        require(&mut request);
        request
    }

    /// Execute and record.
    fn run(
        &mut self,
        session: SessionId,
        fixture: &FixtureManifest,
        request: &ExecutionRequest,
    ) -> (ExecutionObservation, TransactionEffects) {
        let observation = self.backend.execute(session, request, &Go, &Go).unwrap();
        let effects = record(fixture, &self.blobs, request, &observation).unwrap();
        assert_eq!(effects.observation_sha256, observation.digest());
        (observation, effects)
    }
}

/// List the capabilities that the request uses.
fn require(request: &mut ExecutionRequest) {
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
    ids.sort();
    request.required_capabilities = ids;
}

/// Address, signer, writable and balance change of each account, in message order.
fn roles(effects: &TransactionEffects) -> Vec<(Key32, bool, bool, i128)> {
    effects
        .accounts
        .iter()
        .map(|a| {
            let state = a.state.as_ref().unwrap();
            let delta = state.lamports_delta.value().unwrap().0;
            (state.address.clone(), a.signer, a.writable, delta)
        })
        .collect()
}

fn other(lamports: i128) -> Evidence<DecimalI128> {
    Evidence::observed(DecimalI128(lamports))
}

fn fee(observation: &ExecutionObservation) -> u64 {
    observation.fee_lamports.value().unwrap().0
}

#[test]
fn transfers_record_roles_fee_rollback_and_rejection() {
    let mut case = Case::new(&[]);
    let fixture = manifest(case.accounts());
    let session = case.open(&fixture);
    let (payer, recipient) = (case.payer.clone(), case.recipient.clone());

    for version in [TransactionVersion::Legacy, TransactionVersion::V0] {
        let mut single = case.request(&fixture, vec![case.transfer(1_000)]);
        single.version = version;
        require(&mut single);
        let (observation, effects) = case.run(session, &fixture, &single);
        assert_eq!(observation.outcome, Outcome::of(OutcomeKind::Executed));
        assert_eq!(fee(&observation), FEE);
        assert_eq!(effects.payer_other_lamports, other(-1_000));
        assert_eq!(effects.failed_instruction, None);
        assert_eq!(
            roles(&effects),
            [
                (payer.clone(), true, true, -6_000),
                (recipient.clone(), false, true, 1_000),
                (key(SYSTEM), false, false, 0),
            ]
        );
        assert!(
            effects
                .accounts
                .iter()
                .all(|a| a.source == KeySource::Message)
        );
        assert_eq!(effects.instructions.len(), 1);
        assert_eq!(effects.instructions[0].program, 2);
        assert_eq!(effects.instructions[0].accounts, [0, 1]);
    }

    // Two instructions in one transaction. The second fails, so the first is rolled back and only the
    // fee stays. It starts where the transactions before it ended.
    let both = vec![case.transfer(2_000), case.transfer(10 * SOL)];
    let request = case.request(&fixture, both);
    let (failed, effects) = case.run(session, &fixture, &request);
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    assert_eq!(effects.failed_instruction, Some(1));
    assert_eq!(effects.instructions.len(), 2);
    assert_eq!(fee(&failed), FEE);
    assert_eq!(effects.payer_other_lamports, other(0));
    assert_eq!(roles(&effects)[1], (recipient.clone(), false, true, 0));
    let before = &effects.accounts[1].state.as_ref().unwrap().before;
    assert_eq!(before.value().unwrap().lamports, DecimalU64(SOL + 2_000));

    // A rejected signature: the roles are recorded, and nothing is paid or changed.
    let mut bytes = vec![1];
    bytes.extend([0; 64]);
    bytes.extend([1, 0, 1, 3]);
    for address in [&payer, &recipient, &key(SYSTEM)] {
        bytes.extend(address.to_bytes());
    }
    bytes.extend(recent_blockhash().to_bytes());
    bytes.extend([1, 2, 2, 0, 1, 12, 2, 0, 0, 0]);
    bytes.extend(1_000u64.to_le_bytes());
    let mut forged = case.request(&fixture, vec![]);
    forged.transaction = TransactionInput::Serialized {
        transaction_hex: hex(&bytes),
    };
    forged.signers.clear();
    require(&mut forged);
    let (rejected, effects) = case.run(session, &fixture, &forged);
    assert_eq!(
        rejected.outcome,
        Outcome::of(OutcomeKind::ValidationRejected)
    );
    assert_eq!(fee(&rejected), 0);
    assert_eq!(effects.payer_other_lamports, other(0));
    assert_eq!(effects.failed_instruction, None);
    assert_eq!(roles(&effects)[0], (payer.clone(), true, true, 0));

    // An observation explains only its own request and fixture.
    let another = case.request(&fixture, vec![case.transfer(7)]);
    let mismatch = |fixture, request| {
        let error = record(fixture, &case.blobs, request, &rejected).unwrap_err();
        assert!(matches!(
            error,
            ContractError::Invalid {
                field: "observation",
                ..
            }
        ));
    };
    mismatch(&fixture, &another);
    mismatch(&manifest(vec![]), &forged);

    // Every account that ran or was listed must be in the observation.
    let mut short = rejected.clone();
    let Evidence::Observed { value } = &mut short.accounts else {
        panic!("no accounts");
    };
    value.pop();
    let error = record(&fixture, &case.blobs, &forged, &short).unwrap_err();
    assert!(matches!(
        error,
        ContractError::Invalid {
            field: "accounts",
            ..
        }
    ));
}

#[test]
fn lookup_entries_and_a_durable_nonce_are_attributed() {
    let probe = Case::new(&[]);
    // Lookup table state: 56 bytes of metadata, then the addresses. It is active.
    let mut table_data = vec![0u8; 56];
    table_data[0] = 1;
    table_data[4..12].fill(0xff);
    table_data.extend(probe.recipient.to_bytes());
    // Nonce state: current version, initialized, authority, value and lamports per signature.
    let old_value = Key32::from_bytes([7; 32]);
    let mut nonce_data = vec![1, 0, 0, 0, 1, 0, 0, 0];
    nonce_data.extend(probe.payer.to_bytes());
    nonce_data.extend(old_value.to_bytes());
    nonce_data.extend(FEE.to_le_bytes());
    let mut case = Case::new(&[&table_data, &nonce_data]);

    let table = Key32::from_bytes([3; 32]);
    let nonce = Key32::from_bytes([4; 32]);
    let mut accounts = case.accounts();
    accounts.push(account(&table, LOOKUP_OWNER, SOL, &table_data));
    accounts.push(account(&nonce, SYSTEM, SOL, &nonce_data));
    let fixture = manifest(accounts);
    let session = case.open(&fixture);

    let mut request = case.request(&fixture, vec![case.transfer(1_000)]);
    request.version = TransactionVersion::V0;
    request.lookup_tables = vec![table.clone()];
    require(&mut request);
    let (_, effects) = case.run(session, &fixture, &request);
    // The looked-up account comes after the listed ones.
    let found = &effects.accounts[2];
    assert_eq!(
        found.source,
        KeySource::LookupTable {
            table: table.clone(),
            index: 0
        }
    );
    assert_eq!((found.signer, found.writable), (false, true));
    assert_eq!(
        roles(&effects)[2],
        (case.recipient.clone(), false, true, 1_000)
    );
    assert_eq!(effects.instructions[0].accounts, [0, 2]);

    // Serialized bytes that name a table which does not exist. The entry stays unresolved.
    let absent = Address::new_from_array([5; 32]);
    let mut message = v0::Message::try_compile(
        &pubkey(&case.payer),
        &[solana_system_interface::instruction::transfer(
            &pubkey(&case.payer),
            &pubkey(&case.recipient),
            1,
        )],
        &[],
        recent_blockhash().to_bytes().into(),
    )
    .unwrap();
    message
        .address_table_lookups
        .push(v0::MessageAddressTableLookup {
            account_key: absent,
            writable_indexes: vec![0],
            readonly_indexes: vec![],
        });
    let bytes = wincode::serialize(&VersionedTransaction {
        signatures: vec![Default::default()],
        message: VersionedMessage::V0(message),
    })
    .unwrap();
    let mut missing = request.clone();
    missing.transaction = TransactionInput::Serialized {
        transaction_hex: hex(&bytes),
    };
    missing.signers.clear();
    missing.lookup_tables = vec![Key32::from_bytes(absent.to_bytes())];
    require(&mut missing);
    let (rejected, effects) = case.run(session, &fixture, &missing);
    let Some(StageResult::Failed { error }) = rejected.validation.value() else {
        panic!("validation succeeded");
    };
    assert_eq!(error.to_string(), "AddressLookupTableNotFound");
    assert_eq!(fee(&rejected), 0);
    assert_eq!(effects.accounts.last().unwrap().state, None);

    let mut durable = case.request(&fixture, vec![case.transfer(1_000)]);
    durable.lifetime = TransactionLifetime::DurableNonce {
        account: nonce.clone(),
        authority: case.payer.clone(),
        value: old_value.clone(),
    };
    require(&mut durable);
    let start = case.backend.snapshot(session).unwrap();
    let (advanced, effects) = case.run(session, &fixture, &durable);
    assert_eq!(advanced.outcome, Outcome::of(OutcomeKind::Executed));
    assert_ne!(advanced.nonce.value().unwrap().after, old_value);
    assert_eq!(fee(&advanced), FEE);
    // The advance instruction is first, and it writes the nonce account.
    assert_eq!(effects.instructions.len(), 2);
    let used = &effects.accounts[effects.instructions[0].accounts[0]];
    assert_eq!(used.state.as_ref().unwrap().address, nonce);
    assert!(used.writable);
    let state = used.state.as_ref().unwrap();
    assert_ne!(state.before, state.after);

    // The value is used, so the same transaction is stale.
    let (stale, effects) = case.run(session, &fixture, &durable);
    assert_eq!(stale.outcome, Outcome::of(OutcomeKind::ValidationRejected));
    assert_eq!(fee(&stale), 0);
    assert_eq!(effects.payer_other_lamports, other(0));
    let seen = stale.nonce.value().unwrap();
    assert_eq!(seen.before, seen.after);

    // A failed second declared instruction is the third of the message.
    case.backend.restore(session, &start).unwrap();
    durable.transaction = TransactionInput::Declared {
        instructions: vec![case.transfer(1_000), case.transfer(10 * SOL)],
    };
    let (failed, effects) = case.run(session, &fixture, &durable);
    assert_eq!(effects.failed_instruction, Some(2));
    assert_eq!(fee(&failed), FEE);
    assert_eq!(effects.payer_other_lamports, other(0));
}

#[test]
fn nested_calls_and_a_rent_deposit_are_recorded() {
    use mollusk_svm_programs_token::{associated_token, token};

    // A mint: 82 bytes, initialized, without authorities.
    let mut mint_data = vec![0u8; 82];
    mint_data[45] = 1;
    let mut case = Case::new(&[token::ELF, associated_token::ELF, &mint_data]);
    let token_program = Key32::from_bytes(token::ID.to_bytes());
    let ata_program = Key32::from_bytes(associated_token::ID.to_bytes());
    let mint = Key32::from_bytes([6; 32]);
    let wallet = case.recipient.clone();
    let (ata, _) = Pubkey::find_program_address(
        &[&wallet.to_bytes(), token::ID.as_ref(), &mint.to_bytes()],
        &associated_token::ID,
    );
    let ata = Key32::from_bytes(ata.to_bytes());
    let create = InstructionSpec {
        program: ata_program.clone(),
        accounts: vec![
            role(&case.payer, true, true),
            role(&ata, false, true),
            role(&wallet, false, false),
            role(&mint, false, false),
            role(&key(SYSTEM), false, false),
            role(&token_program, false, false),
        ],
        data_hex: hex(&[]),
    };
    let fixture_with = |payer_lamports| {
        let mut accounts = case.accounts();
        accounts[0].lamports = DecimalU64(payer_lamports);
        accounts.push(account(&mint, &token_program.to_string(), SOL, &mint_data));
        let mut fixture = manifest(accounts);
        fixture.programs = [
            (&token_program, token::ELF),
            (&ata_program, associated_token::ELF),
        ]
        .map(|(address, elf)| FixtureProgram {
            address: address.clone(),
            loader: key(LOADER),
            executable_sha256: Digest::of_bytes(elf),
            blob: blob(elf),
        })
        .into();
        fixture
    };
    // The second payer stays rent exempt after the fee and cannot pay the deposit.
    let (funded, poor) = (fixture_with(SOL), fixture_with(1_000_000));

    let session = case.open(&funded);
    let request = case.request(&funded, vec![create.clone()]);
    let (created, effects) = case.run(session, &funded, &request);
    assert_eq!(created.outcome, Outcome::of(OutcomeKind::Executed));
    assert_eq!(fee(&created), FEE);
    assert_eq!(
        effects.payer_other_lamports,
        other(-i128::from(TOKEN_ACCOUNT_RENT))
    );
    let new = effects
        .accounts
        .iter()
        .find(|a| a.state.as_ref().unwrap().address == ata)
        .unwrap();
    assert!(new.writable && !new.signer);
    let state = new.state.as_ref().unwrap();
    assert_eq!(state.before, Evidence::Absent);
    let after = state.after.value().unwrap();
    assert_eq!(after.owner, token_program);
    assert_eq!(after.data_len, 165);
    assert_eq!(after.lamports, DecimalU64(TOKEN_ACCOUNT_RENT));
    // The mint and both called programs are granted no writing.
    let writable: Vec<_> = roles(&effects).into_iter().filter(|r| r.2).collect();
    assert_eq!(writable.len(), 2);

    // Nested calls are seen. Their privileges are not, and nothing is assumed about them.
    let graph = created.invocations.value().unwrap();
    assert!(graph.nodes.iter().any(|n| n.depth == 2));
    for node in &graph.nodes {
        let observed = matches!(node.privilege, PrivilegeEvidence::Observed { .. });
        assert_eq!(observed, node.depth == 1);
    }

    let session = case.open(&poor);
    let request = case.request(&poor, vec![create]);
    let (failed, effects) = case.run(session, &poor, &request);
    assert_eq!(failed.outcome, Outcome::of(OutcomeKind::ExecutionFailed));
    assert_eq!(effects.failed_instruction, Some(0));
    assert_eq!(fee(&failed), FEE);
    assert_eq!(effects.payer_other_lamports, other(0));
}
