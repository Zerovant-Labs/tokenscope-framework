//! R3 F12: native programs and SDK workflows. The transactions are built by the SDK interface
//! crates, decoded from their bytes and compared with a declared intent. Nothing leaves the machine.
//!
//! The simulation builds the worker from `runtimes/litesvm` with its own lock file.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

use solana_compute_budget_interface::ComputeBudgetInstruction as Budget;
use solana_instruction::{AccountMeta, Instruction};
use solana_loader_v3_interface::instruction as loader;
use solana_message::{Address, AddressLookupTableAccount, Hash, Message, VersionedMessage, v0};
use solana_pubkey::Pubkey;
use solana_stake_interface::{
    instruction as stake,
    state::{Authorized, Lockup, StakeAuthorize},
};
use solana_system_interface::instruction as system;
use solana_transaction::versioned::VersionedTransaction;
use spl_associated_token_account_interface::instruction as token_account;
use tokenscope_adapter::r3::native::*;
use tokenscope_executor::r3::{
    litesvm::{FeatureProfile, LiteSvmBackend, recent_blockhash},
    mollusk::FixtureBlobs,
    transactions::record,
};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        DecimalU64, Digest, HexBytes, Id, Key32,
        execution_v2::*,
        progress::{ProgressSink, ProgressUpdate},
    },
};

const SYSTEM: &str = "11111111111111111111111111111111";

fn pubkey(n: u8) -> Pubkey {
    Pubkey::new_from_array([n; 32])
}

fn k(key: &Pubkey) -> Key32 {
    Key32::from_bytes(key.to_bytes())
}

fn action(program: &str, name: &str, accounts: &[(&str, Pubkey)], args: &[(&str, &str)]) -> Action {
    Action {
        program: program.into(),
        name: name.into(),
        accounts: accounts
            .iter()
            .map(|(r, a)| (r.to_string(), k(a)))
            .collect(),
        args: args
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
    }
}

/// The unsigned bytes that a wallet would be asked to sign.
fn bytes(message: VersionedMessage) -> Vec<u8> {
    let signatures = usize::from(message.header().num_required_signatures);
    wincode::serialize(&VersionedTransaction {
        signatures: vec![Default::default(); signatures],
        message,
    })
    .unwrap()
}

fn legacy(payer: &Pubkey, instructions: &[Instruction]) -> Vec<u8> {
    bytes(VersionedMessage::Legacy(Message::new(
        instructions,
        Some(payer),
    )))
}

fn versioned(
    payer: &Pubkey,
    instructions: &[Instruction],
    tables: &[AddressLookupTableAccount],
) -> Vec<u8> {
    let message = v0::Message::try_compile(payer, instructions, tables, Hash::default()).unwrap();
    bytes(VersionedMessage::V0(message))
}

fn no_tables() -> BTreeMap<Key32, Vec<Key32>> {
    BTreeMap::new()
}

/// Every supported instruction, as its SDK builder makes it and as it must decode.
fn controls() -> Vec<(Instruction, Action)> {
    let [a, b, c, d, e] = [1, 2, 3, 4, 5].map(pubkey);
    let [ka, kb, kc] = [a, b, c].map(|x| x.to_string());
    let sysvar = |text: &str| Address::from_str_const(text);
    let clock = sysvar("SysvarC1ock11111111111111111111111111111111");
    let rent = sysvar("SysvarRent111111111111111111111111111111111");
    let blockhashes = sysvar("SysvarRecentB1ockHashes11111111111111111111");
    let history = sysvar("SysvarStakeHistory1111111111111111111111111");
    let config = sysvar("StakeConfig11111111111111111111111111111111");
    let token_program = sysvar("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    let system_program = sysvar(SYSTEM);
    let program_data = Pubkey::find_program_address(
        &[b.as_ref()],
        &sysvar("BPFLoaderUpgradeab1e11111111111111111111111"),
    )
    .0;
    let ata = Pubkey::find_program_address(
        &[b.as_ref(), token_program.as_ref(), c.as_ref()],
        &sysvar("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"),
    )
    .0;
    let initialize = stake::initialize(
        &b,
        &Authorized {
            staker: a,
            withdrawer: c,
        },
        &Lockup {
            unix_timestamp: -1,
            epoch: 9,
            custodian: b,
        },
    );
    let ata_roles = [
        ("funder", a),
        ("token_account", ata),
        ("wallet", b),
        ("mint", c),
        ("system_program", system_program),
        ("token_program", token_program),
    ];
    vec![
        (
            system::transfer(&a, &b, 5),
            action(
                "system",
                "transfer",
                &[("from", a), ("to", b)],
                &[("lamports", "5")],
            ),
        ),
        (
            system::create_account(&a, &b, 5, 7, &c),
            action(
                "system",
                "create_account",
                &[("funder", a), ("account", b)],
                &[("lamports", "5"), ("space", "7"), ("owner", &kc)],
            ),
        ),
        (
            system::assign(&a, &c),
            action("system", "assign", &[("account", a)], &[("owner", &kc)]),
        ),
        (
            system::allocate(&a, 7),
            action("system", "allocate", &[("account", a)], &[("space", "7")]),
        ),
        (
            system::advance_nonce_account(&b, &a),
            action(
                "system",
                "advance_nonce",
                &[
                    ("nonce", b),
                    ("recent_blockhashes_sysvar", blockhashes),
                    ("authority", a),
                ],
                &[],
            ),
        ),
        (
            system::withdraw_nonce_account(&b, &a, &c, 5),
            action(
                "system",
                "withdraw_nonce",
                &[
                    ("nonce", b),
                    ("recipient", c),
                    ("recent_blockhashes_sysvar", blockhashes),
                    ("rent_sysvar", rent),
                    ("authority", a),
                ],
                &[("lamports", "5")],
            ),
        ),
        (
            system::create_nonce_account(&a, &b, &c, 5).remove(1),
            action(
                "system",
                "initialize_nonce",
                &[
                    ("nonce", b),
                    ("recent_blockhashes_sysvar", blockhashes),
                    ("rent_sysvar", rent),
                ],
                &[("authority", &kc)],
            ),
        ),
        (
            system::authorize_nonce_account(&b, &a, &c),
            action(
                "system",
                "authorize_nonce",
                &[("nonce", b), ("authority", a)],
                &[("new_authority", &kc)],
            ),
        ),
        (
            initialize,
            action(
                "stake",
                "initialize",
                &[("stake", b), ("rent_sysvar", rent)],
                &[
                    ("staker", &ka),
                    ("withdrawer", &kc),
                    ("lockup_unix_timestamp", "-1"),
                    ("lockup_epoch", "9"),
                    ("lockup_custodian", &kb),
                ],
            ),
        ),
        (
            stake::authorize(&b, &a, &c, StakeAuthorize::Withdrawer, None),
            action(
                "stake",
                "authorize",
                &[("stake", b), ("clock_sysvar", clock), ("authority", a)],
                &[("new_authority", &kc), ("kind", "withdrawer")],
            ),
        ),
        (
            stake::delegate_stake(&b, &a, &c),
            action(
                "stake",
                "delegate",
                &[
                    ("stake", b),
                    ("vote", c),
                    ("clock_sysvar", clock),
                    ("stake_history_sysvar", history),
                    ("stake_config", config),
                    ("authority", a),
                ],
                &[],
            ),
        ),
        (
            stake::split(&b, &a, 5, &c).pop().unwrap(),
            action(
                "stake",
                "split",
                &[("stake", b), ("new_stake", c), ("authority", a)],
                &[("lamports", "5")],
            ),
        ),
        (
            stake::withdraw(&b, &a, &c, 5, Some(&d)),
            action(
                "stake",
                "withdraw",
                &[
                    ("stake", b),
                    ("recipient", c),
                    ("clock_sysvar", clock),
                    ("stake_history_sysvar", history),
                    ("authority", a),
                    ("custodian", d),
                ],
                &[("lamports", "5")],
            ),
        ),
        (
            stake::deactivate_stake(&b, &a),
            action(
                "stake",
                "deactivate",
                &[("stake", b), ("clock_sysvar", clock), ("authority", a)],
                &[],
            ),
        ),
        (
            loader::upgrade(&b, &c, &a, &d),
            action(
                "loader_v3",
                "upgrade",
                &[
                    ("program_data", program_data),
                    ("program", b),
                    ("buffer", c),
                    ("spill", d),
                    ("rent_sysvar", rent),
                    ("clock_sysvar", clock),
                    ("authority", a),
                ],
                &[],
            ),
        ),
        (
            loader::set_upgrade_authority(&b, &a, None),
            action(
                "loader_v3",
                "set_authority",
                &[("account", program_data), ("authority", a)],
                &[],
            ),
        ),
        (
            loader::set_upgrade_authority_checked(&b, &a, &e),
            action(
                "loader_v3",
                "set_authority_checked",
                &[
                    ("account", program_data),
                    ("authority", a),
                    ("new_authority", e),
                ],
                &[],
            ),
        ),
        (
            loader::close_any(&c, &d, Some(&a), Some(&b)),
            action(
                "loader_v3",
                "close",
                &[
                    ("account", c),
                    ("recipient", d),
                    ("authority", a),
                    ("program", b),
                ],
                &[],
            ),
        ),
        (
            Budget::request_heap_frame(65_536),
            action(
                "compute_budget",
                "request_heap_frame",
                &[],
                &[("bytes", "65536")],
            ),
        ),
        (
            Budget::set_compute_unit_limit(9),
            action(
                "compute_budget",
                "set_compute_unit_limit",
                &[],
                &[("units", "9")],
            ),
        ),
        (
            Budget::set_compute_unit_price(9),
            action(
                "compute_budget",
                "set_compute_unit_price",
                &[],
                &[("micro_lamports", "9")],
            ),
        ),
        (
            Budget::set_loaded_accounts_data_size_limit(9),
            action(
                "compute_budget",
                "set_loaded_accounts_data_size_limit",
                &[],
                &[("bytes", "9")],
            ),
        ),
        (
            spl_memo_interface::instruction::build_memo(
                &spl_memo_interface::v3::id(),
                b"order 7",
                &[&a],
            ),
            action("memo", "memo", &[("signer", a)], &[("text", "order 7")]),
        ),
        (
            token_account::create_associated_token_account(&a, &b, &c, &token_program),
            action("associated_token", "create", &ata_roles, &[]),
        ),
        (
            token_account::create_associated_token_account_idempotent(&a, &b, &c, &token_program),
            action("associated_token", "create_idempotent", &ata_roles, &[]),
        ),
    ]
}

#[test]
fn native_controls_round_trip_and_refuse_what_they_cannot_read() {
    let payer = pubkey(1);
    for (instruction, expected) in controls() {
        for (version, transaction) in [
            (
                TransactionVersion::Legacy,
                legacy(&payer, std::slice::from_ref(&instruction)),
            ),
            (
                TransactionVersion::V0,
                versioned(&payer, std::slice::from_ref(&instruction), &[]),
            ),
        ] {
            let decoded = decode(&transaction, &no_tables()).unwrap();
            assert_eq!(decoded.omissions, [], "{expected:?}");
            assert_eq!(decoded.observed.actions, std::slice::from_ref(&expected));
            assert_eq!(decoded.observed.version, version);
            assert_eq!(decoded.transaction_sha256, Digest::of_bytes(&transaction));
        }

        // Negative controls: a byte too many, and one account too many.
        let mut longer = instruction.clone();
        longer.data.push(0);
        let mut wider = instruction.clone();
        wider
            .accounts
            .push(AccountMeta::new_readonly(pubkey(9), false));
        for (changed, what) in [(longer, "data"), (wider, "accounts")] {
            // A memo takes any text and any number of signers.
            if expected.program == "memo" {
                continue;
            }
            let decoded = decode(&legacy(&payer, &[changed]), &no_tables()).unwrap();
            // An optional role can take the extra account. It is then visible in the action.
            assert!(
                decoded.observed.actions != std::slice::from_ref(&expected),
                "{what}: {expected:?}"
            );
        }
    }
}

#[test]
fn undecoded_instructions_are_omissions_with_a_reason() {
    let payer = pubkey(1);
    let program = |address: &str, data: &[u8]| Instruction {
        program_id: Address::from_str_const(address),
        accounts: vec![],
        data: data.to_vec(),
    };
    let cases = [
        (
            program("LoaderV411111111111111111111111111111111111", &[]),
            "loader-v4 is not qualified",
        ),
        (program(&pubkey(7).to_string(), &[1]), "unsupported program"),
        (
            loader::write(&pubkey(2), &payer, 0, vec![1]),
            "unsupported loader-v3 instruction",
        ),
        (
            program(SYSTEM, &[3, 0, 0, 0]),
            "unsupported system instruction",
        ),
        (program(SYSTEM, &[2, 0, 0, 0, 5]), "truncated data"),
        (program(SYSTEM, &[1, 0, 0, 0]), "truncated data"),
    ];
    for (instruction, reason) in cases {
        let decoded = decode(&legacy(&payer, &[instruction]), &no_tables()).unwrap();
        assert_eq!(decoded.omissions.len(), 1, "{reason}");
        assert_eq!(decoded.omissions[0].reason, reason);
        assert_eq!(decoded.observed.actions, []);
    }
}

/// A user transfers, and a sponsor pays the fee.
fn sponsored() -> (SigningIntent, Vec<Instruction>) {
    let [sponsor, user, shop] = [1, 2, 3].map(pubkey);
    let instructions = vec![
        Budget::set_compute_unit_limit(100_000),
        system::transfer(&user, &shop, 1_000),
    ];
    let intent = SigningIntent {
        version: TransactionVersion::Legacy,
        fee_payer: k(&sponsor),
        signers: BTreeSet::from([k(&sponsor), k(&user)]),
        writable: BTreeSet::from([k(&sponsor), k(&user), k(&shop)]),
        lookup_tables: BTreeSet::new(),
        actions: vec![
            action(
                "compute_budget",
                "set_compute_unit_limit",
                &[],
                &[("units", "100000")],
            ),
            action(
                "system",
                "transfer",
                &[("from", user), ("to", shop)],
                &[("lamports", "1000")],
            ),
        ],
    };
    (intent, instructions)
}

#[test]
fn a_review_compares_every_facet_of_the_declared_intent() {
    let [sponsor, user, other] = [1, 2, 4].map(pubkey);
    let (intent, instructions) = sponsored();
    let check = |payer: &Pubkey, instructions: &[Instruction]| {
        review(intent.clone(), &legacy(payer, instructions), &no_tables()).unwrap()
    };
    let matching = check(&sponsor, &instructions);
    assert_eq!(matching.mismatches, []);
    assert_eq!(matching.verdict(), Verdict::Matches);

    // The user pays instead of the sponsor.
    let unsponsored = check(&user, &instructions);
    assert_eq!(unsponsored.decoded.observed.fee_payer, k(&user));
    assert!(unsponsored.mismatches.contains(&Facet::FeePayer));
    assert_eq!(unsponsored.verdict(), Verdict::Mismatch);

    // An instruction takes money from the sponsor.
    let mut drain = instructions.clone();
    drain.push(system::transfer(&sponsor, &other, 1));
    assert_eq!(
        check(&sponsor, &drain).mismatches,
        [Facet::Writable, Facet::Actions]
    );

    let changed = |edit: fn(&mut Instruction)| {
        let mut list = instructions.clone();
        edit(&mut list[1]);
        check(&sponsor, &list).mismatches
    };
    // Another amount.
    assert_eq!(changed(|ix| ix.data[4] = 0), [Facet::Actions]);
    // An account that signs, or is written, without being declared.
    assert_eq!(
        changed(|ix| ix.accounts.push(AccountMeta::new_readonly(pubkey(4), true))),
        [Facet::Signers, Facet::Actions]
    );
    assert_eq!(
        changed(|ix| ix.accounts.push(AccountMeta::new(pubkey(4), false))),
        [Facet::Writable, Facet::Actions]
    );
    let other_version = review(
        intent.clone(),
        &versioned(&sponsor, &instructions, &[]),
        &no_tables(),
    )
    .unwrap();
    assert_eq!(other_version.mismatches, [Facet::Version]);

    // An unknown instruction is never a match, even when everything else is as declared.
    let mut unknown = instructions.clone();
    unknown.push(Instruction {
        program_id: other,
        accounts: vec![],
        data: vec![],
    });
    let incomplete = check(&sponsor, &unknown);
    assert_eq!(incomplete.mismatches, []);
    assert_eq!(incomplete.verdict(), Verdict::Incomplete);

    // The record keeps what was declared and seen, and an intent is read back as written.
    let json = serde_json::to_value(&incomplete).unwrap();
    assert_eq!(json["decoded"]["omissions"][0]["instruction"], 2);
    let declared: SigningIntent = serde_json::from_value(json["declared"].clone()).unwrap();
    assert_eq!(declared, intent);
}

#[test]
fn lookups_resolve_from_the_given_tables_only() {
    let [sponsor, user, shop, table, other] = [1, 2, 3, 8, 4].map(pubkey);
    let (mut intent, instructions) = sponsored();
    intent.version = TransactionVersion::V0;
    intent.lookup_tables = BTreeSet::from([k(&table)]);
    let transaction = versioned(
        &sponsor,
        &instructions,
        &[AddressLookupTableAccount {
            key: table,
            addresses: vec![shop],
        }],
    );
    let tables =
        |entries: &[Pubkey]| BTreeMap::from([(k(&table), entries.iter().map(k).collect())]);

    let matching = review(intent.clone(), &transaction, &tables(&[shop])).unwrap();
    assert_eq!(matching.verdict(), Verdict::Matches);
    assert_eq!(matching.decoded.observed.signers.len(), 2);

    // The table holds another address than the one declared.
    let replaced = review(intent.clone(), &transaction, &tables(&[other])).unwrap();
    assert_eq!(replaced.mismatches, [Facet::Writable, Facet::Actions]);

    intent.lookup_tables.clear();
    let undeclared = review(intent, &transaction, &tables(&[shop])).unwrap();
    assert_eq!(undeclared.mismatches, [Facet::LookupTables]);

    let error = |tables| decode(&transaction, &tables).unwrap_err().to_string();
    assert!(error(no_tables()).contains("a table is missing"));
    assert!(error(tables(&[])).contains("out of range"));
    // A table that resolves to an account that the message already lists.
    assert!(error(tables(&[user])).contains("loaded twice"));
}

#[test]
fn bytes_that_are_not_one_transaction_are_errors() {
    let (_, instructions) = sponsored();
    let good = legacy(&pubkey(1), &instructions);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut unsigned = good.clone();
    unsigned[0] = 0;
    for bad in [
        &[][..],
        &good[..good.len() - 1],
        &trailing,
        &unsigned,
        &[0; 1233],
    ] {
        assert!(decode(bad, &no_tables()).is_err(), "{bad:?}");
    }
}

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

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn hex(data: &[u8]) -> HexBytes {
    let text: String = data.iter().map(|b| format!("{b:02x}")).collect();
    HexBytes::try_from(text).unwrap()
}

#[test]
fn the_reviewed_workflow_runs_locally_with_test_keys() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtimes/litesvm");
    let built = Command::new("cargo")
        .args(["build", "--locked", "--release", "--quiet"])
        .current_dir(&workspace)
        .status()
        .expect("cargo");
    assert!(built.success(), "the worker did not build with --locked");
    let worker = workspace.join("target/release/tokenscope-runtime-litesvm");
    let mut backend =
        LiteSvmBackend::new(&worker, FixtureBlobs::new(), FeatureProfile::default()).unwrap();

    // Test keys stand for the wallets. The backend derives them from their names.
    let [sponsor, user, shop] =
        ["sponsor", "user", "shop"].map(|name| backend.signer_address(&id(name)).unwrap());
    let address = |key: &Key32| Pubkey::new_from_array(key.to_bytes());
    let mut accounts: Vec<FixtureAccount> = [&sponsor, &user, &shop]
        .map(|address| FixtureAccount {
            address: address.clone(),
            owner: Key32::try_from(SYSTEM.to_string()).unwrap(),
            lamports: DecimalU64(1_000_000_000),
            rent_epoch: DecimalU64(u64::MAX),
            executable: false,
            data_len: 0,
            blob: None,
            data_sha256: Digest::of_bytes(&[]),
        })
        .into();
    accounts.sort_by(|a, b| a.address.cmp(&b.address));
    let fixture = FixtureManifest {
        programs: vec![],
        accounts,
        clock: Evidence::Unknown,
        sysvars: Evidence::Unknown,
        slot: Evidence::Absent,
        commitment: Evidence::Absent,
        missing: vec![],
    };
    let session = backend
        .prepare(&fixture, &ExecutionLimits::local(1_400_000))
        .unwrap();

    let instructions = [
        Budget::set_compute_unit_limit(100_000),
        system::transfer(&address(&user), &address(&shop), 1_000),
    ];
    let reviewed = bytes(VersionedMessage::Legacy(Message::new_with_blockhash(
        &instructions,
        Some(&address(&sponsor)),
        &Hash::new_from_array(recent_blockhash().to_bytes()),
    )));
    let seen = decode(&reviewed, &no_tables()).unwrap().observed;

    let mut request = ExecutionRequest {
        case_id: id("case"),
        fixture_sha256: fixture.digest(),
        runtime_sha256: backend.identity().digest(),
        capabilities_sha256: backend.capabilities().digest(),
        version: TransactionVersion::Legacy,
        transaction: TransactionInput::Declared {
            instructions: instructions
                .iter()
                .map(|ix| InstructionSpec {
                    program: k(&ix.program_id),
                    accounts: ix
                        .accounts
                        .iter()
                        .map(|meta| AccountRole {
                            address: k(&meta.pubkey),
                            signer: meta.is_signer,
                            writable: meta.is_writable,
                        })
                        .collect(),
                    data_hex: hex(&ix.data),
                })
                .collect(),
        },
        payer: sponsor.clone(),
        signers: vec![
            SignerRef {
                address: sponsor.clone(),
                key_ref: id("sponsor"),
            },
            SignerRef {
                address: user.clone(),
                key_ref: id("user"),
            },
        ],
        lifetime: TransactionLifetime::RecentBlockhash {
            blockhash: recent_blockhash(),
        },
        lookup_tables: vec![],
        compute_unit_limit: DecimalU64(100_000),
        required_capabilities: vec![
            CapabilityId::TransactionLegacy,
            CapabilityId::BlockhashCheck,
        ],
    };
    request.signers.sort_by(|a, b| a.address.cmp(&b.address));

    let observation = backend.execute(session, &request, &Go, &Go).unwrap();
    assert_eq!(observation.outcome.kind, OutcomeKind::Executed);
    let effects = record(&fixture, &FixtureBlobs::new(), &request, &observation).unwrap();
    let ran = |wanted: fn(&tokenscope_executor::r3::transactions::AccountEffect) -> bool| {
        effects
            .accounts
            .iter()
            .filter(|a| wanted(a))
            .map(|a| a.state.as_ref().unwrap().address.clone())
            .collect::<BTreeSet<_>>()
    };
    // What ran grants what was reviewed, and the sponsor paid the fee and nothing else.
    assert_eq!(ran(|a| a.signer), seen.signers);
    assert_eq!(ran(|a| a.writable), seen.writable);
    assert_eq!(
        effects.accounts[0].state.as_ref().unwrap().address,
        seen.fee_payer
    );
    assert_eq!(effects.payer_other_lamports.value().unwrap().0, 0);

    // Negative control: the reviewed bytes carry no signature, so they are refused as they are.
    request.transaction = TransactionInput::Serialized {
        transaction_hex: hex(&reviewed),
    };
    let refused = backend.execute(session, &request, &Go, &Go).unwrap();
    assert_eq!(refused.outcome.kind, OutcomeKind::ValidationRejected);
}
