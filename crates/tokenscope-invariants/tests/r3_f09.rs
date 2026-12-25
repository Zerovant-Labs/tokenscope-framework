//! F09 account and authority contracts on the owned escrow and the real Token-2022 program.
//! Needs the SBF fixtures of `scripts/build-programs.sh`.

use std::collections::BTreeMap;

use solana_instruction::{AccountMeta, Instruction};
use spl_token_2022_interface::instruction::{self as token_ix, AuthorityType};
use tokenscope_adapter::default_program_dir;
use tokenscope_adapter::r3::properties::{
    AssessmentContext, EvidenceScope, ObservedState, ReasonCode, Value, Verdict,
};
use tokenscope_executor::{Harness, derive_address};
use tokenscope_invariants::r3::accounts::*;
use tokenscope_model::MintSpec;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::OutcomeKind;
use tokenscope_model::r3::{DecimalI128, Digest, HexBytes, Id, Key32, SafeText};

use solana_pubkey::Pubkey;

const STATE_LEN: u32 = 105;

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn key(address: &Pubkey) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

fn hex(text: &str) -> HexBytes {
    HexBytes::try_from(text).unwrap()
}

fn context(step: &str, outcome: OutcomeKind) -> AssessmentContext {
    AssessmentContext {
        scope: EvidenceScope {
            target_sha256: Digest::of_bytes(b"demo-escrow"),
            adapter: id("f09-test"),
            adapter_version: id("1"),
            runtime_sha256: Evidence::Unknown,
            fixture_sha256: Evidence::Unknown,
            observation_sha256: Evidence::Unknown,
        },
        step: Some(step.into()),
        capabilities: None,
        outcome: Evidence::observed(outcome),
        failure: None,
        state: ObservedState::default(),
        limitations: Vec::new(),
    }
}

/// Execute one instruction and keep what the contracts need. `labels` follow its accounts.
fn run(
    h: &Harness,
    step: &str,
    ix: &Instruction,
    labels: &[&str],
) -> (AssessmentContext, Accounts) {
    assert_eq!(ix.accounts.len(), labels.len());
    let snapshot = |address: &Pubkey| match h.context().account_store.borrow().get(address) {
        Some(a) if a.lamports > 0 || !a.data.is_empty() => Evidence::observed(AccountImage {
            owner: key(&a.owner),
            lamports: a.lamports,
            executable: a.executable,
            data: a.data.clone(),
        }),
        _ => Evidence::Absent,
    };
    let before: Vec<_> = ix.accounts.iter().map(|m| snapshot(&m.pubkey)).collect();
    let outcome = match h.execute_logged(ix).error {
        None => OutcomeKind::Executed,
        Some(_) => OutcomeKind::ExecutionFailed,
    };
    let accounts = ix
        .accounts
        .iter()
        .zip(labels)
        .zip(before)
        .map(|((meta, label), before)| {
            let facts = AccountFacts {
                address: key(&meta.pubkey),
                signer: Evidence::observed(meta.is_signer),
                writable: Evidence::observed(meta.is_writable),
                before,
                after: snapshot(&meta.pubkey),
            };
            (id(label), facts)
        })
        .collect();
    (context(step, outcome), accounts)
}

struct Escrow {
    h: Harness,
    program: Pubkey,
    state: Pubkey,
    depositor: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    vault: Pubkey,
    destination: Pubkey,
    pda: Pubkey,
}

impl Escrow {
    fn new(flavor: &str) -> Self {
        let mut h = Harness::new();
        let program = derive_address("program/escrow");
        let path = default_program_dir().join(format!("demo_escrow_{flavor}.so"));
        let elf = std::fs::read(&path).expect("run scripts/build-programs.sh");
        h.load_program(&program, &elf);
        let spec = MintSpec {
            decimals: 6,
            transfer_fee: None,
        };
        let mint = h.create_mint("f09", &spec).unwrap();
        let state = h
            .create_owned_account("state", STATE_LEN as usize, &program)
            .unwrap();
        let depositor = derive_address("depositor");
        let pda = Pubkey::find_program_address(&[b"escrow", state.as_ref()], &program).0;
        let vault = h.create_token_account("vault", &mint, &pda).unwrap();
        let source = h.create_token_account("source", &mint, &depositor).unwrap();
        let destination = h
            .create_token_account("destination", &mint, &depositor)
            .unwrap();
        h.mint_to(&mint, &source, 10_000).unwrap();
        Self {
            h,
            program,
            state,
            depositor,
            mint,
            source,
            vault,
            destination,
            pda,
        }
    }

    fn init(&self) -> (AssessmentContext, Accounts) {
        let ix = Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(self.depositor, true),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(self.vault, false),
            ],
            data: vec![0],
        };
        run(
            &self.h,
            "init",
            &ix,
            &["state", "depositor", "mint", "vault"],
        )
    }

    fn deposit(&self) -> (AssessmentContext, Accounts) {
        let mut data = vec![1];
        data.extend(1_000u64.to_le_bytes());
        let ix = Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(self.depositor, true),
                AccountMeta::new(self.source, false),
                AccountMeta::new(self.vault, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(spl_token_2022_interface::id(), false),
            ],
            data,
        };
        let labels = ["state", "depositor", "source", "vault", "mint", "token"];
        run(&self.h, "deposit", &ix, &labels)
    }

    fn withdraw(&self, signed: bool, destination: Pubkey) -> (AssessmentContext, Accounts) {
        let ix = Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(self.depositor, signed),
                AccountMeta::new(self.vault, false),
                AccountMeta::new(destination, false),
                AccountMeta::new_readonly(self.mint, false),
                AccountMeta::new_readonly(spl_token_2022_interface::id(), false),
                AccountMeta::new_readonly(self.pda, false),
            ],
            data: vec![2],
        };
        let labels = [
            "state",
            "depositor",
            "vault",
            "destination",
            "mint",
            "token",
            "authority",
        ];
        run(&self.h, "withdraw", &ix, &labels)
    }

    fn pda_ref(&self) -> KeyRef {
        KeyRef::Pda {
            program: key(&self.program),
            seeds: vec![
                Seed::Bytes {
                    hex: hex("657363726f77"),
                },
                Seed::Account {
                    account: id("state"),
                },
            ],
        }
    }

    /// The declared contract of the owned escrow.
    fn contract(&self) -> AccountContract {
        use Expectation as E;
        let account = |label: &str| id(label);
        let at = |label: &str| KeyRef::Account { account: id(label) };
        let stored = |label: &str, offset| KeyRef::Stored {
            slot: slot(label, offset, None),
        };
        let rule = |facet, step: &str, expect| rule("escrow", facet, Some(step), expect);
        AccountContract {
            rules: vec![
                rule(
                    Facet::Signer,
                    "withdraw",
                    E::Signer {
                        account: account("depositor"),
                    },
                ),
                rule(
                    Facet::Owner,
                    "withdraw",
                    E::Owner {
                        account: account("state"),
                        owner: key(&self.program),
                    },
                ),
                rule(
                    Facet::Flags,
                    "withdraw",
                    E::Flags {
                        account: account("state"),
                        writable: true,
                        executable: false,
                    },
                ),
                rule(
                    Facet::Pda,
                    "withdraw",
                    E::Same {
                        left: at("authority"),
                        right: self.pda_ref(),
                    },
                ),
                rule(
                    Facet::Relationships,
                    "withdraw",
                    E::Same {
                        left: stored("state", 65),
                        right: at("vault"),
                    },
                ),
                rule(
                    Facet::Type,
                    "withdraw",
                    E::Type {
                        account: account("state"),
                        discriminator: hex("01"),
                        data_len: STATE_LEN,
                    },
                ),
                rule(
                    Facet::Duplicates,
                    "withdraw",
                    E::Distinct {
                        accounts: vec![account("state"), account("vault"), account("destination")],
                    },
                ),
                rule(
                    Facet::Init,
                    "init",
                    E::Init {
                        account: account("state"),
                        discriminator: hex("01"),
                    },
                ),
                rule(
                    Facet::Realloc,
                    "withdraw",
                    E::Realloc {
                        account: account("state"),
                        min: STATE_LEN,
                        max: STATE_LEN,
                    },
                ),
                rule(
                    Facet::Withdraw,
                    "withdraw",
                    E::Approval {
                        members: vec![stored("state", 1)],
                        threshold: 1,
                    },
                ),
                rule(
                    Facet::Custody,
                    "withdraw",
                    E::Same {
                        left: stored("vault", 32),
                        right: self.pda_ref(),
                    },
                ),
            ],
        }
    }
}

fn slot(label: &str, offset: u32, option_tag: Option<u32>) -> Slot {
    Slot {
        account: id(label),
        offset,
        option_tag,
    }
}

fn rule(name: &str, facet: Facet, step: Option<&str>, expect: Expectation) -> Rule {
    Rule {
        name: id(name),
        facet,
        step: step.map(|s| SafeText::try_from(s).unwrap()),
        expect,
    }
}

fn single(facet: Facet, expect: Expectation) -> AccountContract {
    AccountContract {
        rules: vec![rule("t", facet, None, expect)],
    }
}

fn verdicts(
    contract: &AccountContract,
    (context, accounts): (AssessmentContext, Accounts),
) -> BTreeMap<Facet, Verdict> {
    let report = contract.assess(context, &accounts).unwrap();
    contract
        .rules
        .iter()
        .map(|r| {
            let property = format!("{}.{}", r.facet.requirement(), r.name);
            let found = report
                .properties
                .results
                .iter()
                .find(|p| p.property.id.as_str() == property)
                .unwrap();
            (r.facet, found.verdict.clone())
        })
        .collect()
}

fn verdict(contract: &AccountContract, case: (AssessmentContext, Accounts)) -> Verdict {
    verdicts(contract, case).into_values().next().unwrap()
}

fn violated(verdict: &Verdict) -> bool {
    matches!(verdict, Verdict::Violated { .. })
}

/// Facets whose rule is not about the step of the case are left out.
fn decided(all: &BTreeMap<Facet, Verdict>) -> Vec<(Facet, bool)> {
    all.iter()
        .filter(|(_, v)| v.is_decided())
        .map(|(f, v)| (*f, *v == Verdict::Held))
        .collect()
}

#[test]
fn the_owned_escrow_holds_its_declared_contract() {
    let e = Escrow::new("corrected");
    let contract = e.contract();
    assert_eq!(
        decided(&verdicts(&contract, e.init())),
        [(Facet::Init, true)]
    );
    assert_eq!(decided(&verdicts(&contract, e.deposit())), []);

    let (context, accounts) = e.withdraw(true, e.destination);
    let report = contract.assess(context.clone(), &accounts).unwrap();
    assert_eq!(
        report.omitted,
        [
            Facet::Close,
            Facet::Admin,
            Facet::Delegate,
            Facet::Rotation,
            Facet::Upgrade
        ]
    );
    // Every verdict keeps the values it read, and the same evidence gives the same report.
    assert!(report.properties.results.iter().all(|r| {
        !r.verdict.is_decided() || r.reads.iter().all(|read| read.value.value().is_some())
    }));
    assert_eq!(report, contract.assess(context.clone(), &accounts).unwrap());
    let found = decided(&verdicts(&contract, (context, accounts)));
    assert_eq!(found.len(), 10, "{found:?}");
    assert!(found.iter().all(|(_, held)| *held), "{found:?}");
}

#[test]
fn missing_roles_bytes_and_executions_never_pass() {
    let e = Escrow::new("corrected");
    let contract = e.contract();
    e.init();
    e.deposit();
    let (ctx, accounts) = e.withdraw(true, e.destination);
    let with = |change: fn(&mut AccountFacts)| {
        let mut accounts = accounts.clone();
        accounts.values_mut().for_each(change);
        verdicts(&contract, (ctx.clone(), accounts))
    };

    let no_roles = with(|a| a.signer = Evidence::Missing);
    for facet in [Facet::Signer, Facet::Withdraw] {
        assert!(
            matches!(no_roles[&facet], Verdict::MissingEvidence { .. }),
            "{facet:?}"
        );
    }
    let no_bytes = with(|a| a.before = Evidence::Missing);
    for facet in [
        Facet::Owner,
        Facet::Relationships,
        Facet::Type,
        Facet::Withdraw,
        Facet::Custody,
    ] {
        assert!(
            matches!(no_bytes[&facet], Verdict::MissingEvidence { .. }),
            "{facet:?}"
        );
    }

    // Bytes that are not the observed ones decide nothing.
    let mut bound = ctx.clone();
    bound.state.set(
        "account.state.data_sha256.before",
        Evidence::observed(Value::Digest {
            value: Digest::of_bytes(b"other"),
        }),
    );
    let other = verdicts(&contract, (bound, accounts.clone()));
    assert!(matches!(
        other[&Facet::Withdraw],
        Verdict::MissingEvidence { .. }
    ));

    let unsupported = (context("withdraw", OutcomeKind::Unsupported), accounts);
    assert!(
        verdicts(&contract, unsupported)
            .values()
            .all(|v| matches!(v, Verdict::Unsupported { .. }))
    );
}

#[test]
fn escrow_role_and_lifecycle_defects_violate_their_properties() {
    // Real defect: any account may withdraw.
    let open = Escrow::new("fault_open_withdraw");
    open.init();
    open.deposit();
    let found = verdicts(&open.contract(), open.withdraw(false, open.destination));
    assert!(violated(&found[&Facet::Signer]), "{found:?}");
    assert!(violated(&found[&Facet::Withdraw]), "{found:?}");
    assert_eq!(found[&Facet::Custody], Verdict::Held);

    // The corrected escrow rejects the same transaction, which proves nothing about the rule.
    let fixed = Escrow::new("corrected");
    fixed.init();
    fixed.deposit();
    let found = verdicts(&fixed.contract(), fixed.withdraw(false, fixed.destination));
    assert!(matches!(
        &found[&Facet::Withdraw],
        Verdict::NotApplicable { reason } if reason.code == ReasonCode::TransactionRejected
    ));

    // Real defect: an initialized escrow can be initialized again.
    let again = Escrow::new("fault_reinit");
    let contract = again.contract();
    assert_eq!(
        verdicts(&contract, again.init())[&Facet::Init],
        Verdict::Held
    );
    assert!(violated(&verdicts(&contract, again.init())[&Facet::Init]));

    // Real gap of the demo escrow: it accepts its own vault as the withdrawal destination.
    fixed.withdraw(true, fixed.destination);
    fixed.deposit();
    let found = verdicts(&fixed.contract(), fixed.withdraw(true, fixed.vault));
    assert!(violated(&found[&Facet::Duplicates]), "{found:?}");
}

#[test]
fn a_contract_that_the_trace_does_not_meet_is_violated() {
    use Expectation as E;
    let e = Escrow::new("corrected");
    e.init();
    e.deposit();
    let case = e.withdraw(true, e.destination);
    let state = id("state");
    for (facet, expect) in [
        (
            Facet::Owner,
            E::Owner {
                account: state.clone(),
                owner: key(&e.mint),
            },
        ),
        (
            Facet::Flags,
            E::Flags {
                account: state.clone(),
                writable: false,
                executable: false,
            },
        ),
        (
            Facet::Pda,
            E::Same {
                left: KeyRef::Account {
                    account: id("depositor"),
                },
                right: e.pda_ref(),
            },
        ),
        (
            Facet::Type,
            E::Type {
                account: state.clone(),
                discriminator: hex("02"),
                data_len: STATE_LEN,
            },
        ),
        (
            Facet::Realloc,
            E::Realloc {
                account: state,
                min: 0,
                max: STATE_LEN - 1,
            },
        ),
    ] {
        let found = verdict(&single(facet, expect), case.clone());
        assert!(violated(&found), "{facet:?} {found:?}");
    }
}

#[test]
fn token_authorities_close_and_multisig_approvals_on_the_real_program() {
    use Expectation as E;
    let e = Escrow::new("corrected");
    let token = spl_token_2022_interface::id();
    let payer = e.h.payer();
    let next = derive_address("next-admin");
    let mint_authority = slot("mint", 4, Some(0));

    let admin = single(
        Facet::Admin,
        E::Approval {
            members: vec![KeyRef::Stored {
                slot: mint_authority.clone(),
            }],
            threshold: 1,
        },
    );
    let ix = token_ix::mint_to(&token, &e.mint, &e.source, &payer, &[], 1).unwrap();
    let case = run(&e.h, "mint", &ix, &["mint", "source", "admin"]);
    assert_eq!(verdict(&admin, case), Verdict::Held);

    // Delegation: the delegate spends.
    let delegate = derive_address("delegate");
    let ix = token_ix::approve(&token, &e.source, &delegate, &e.depositor, &[], 100).unwrap();
    e.h.execute(&ix).unwrap();
    let delegated = single(
        Facet::Delegate,
        E::Approval {
            members: vec![KeyRef::Stored {
                slot: slot("source", 76, Some(72)),
            }],
            threshold: 1,
        },
    );
    let ix =
        e.h.transfer_checked_ix(&e.source, &e.mint, &e.destination, &delegate, 5, 6)
            .unwrap();
    let labels = ["source", "mint", "destination", "authority"];
    let case = run(&e.h, "spend", &ix, &labels);
    assert_eq!(verdict(&delegated, case), Verdict::Held);
    // The owner is not the delegate.
    let ix =
        e.h.transfer_checked_ix(&e.source, &e.mint, &e.destination, &e.depositor, 5, 6)
            .unwrap();
    let case = run(&e.h, "spend", &ix, &labels);
    assert!(violated(&verdict(&delegated, case)));

    // Rotation: valid when the previous authority signs and the successor is the declared one.
    let rotation = |to: Pubkey| {
        single(
            Facet::Rotation,
            E::Rotation {
                slot: mint_authority.clone(),
                to: Some(key(&to)),
            },
        )
    };
    let ix = token_ix::set_authority(
        &token,
        &e.mint,
        Some(&next),
        AuthorityType::MintTokens,
        &payer,
        &[],
    )
    .unwrap();
    let case = run(&e.h, "rotate", &ix, &["mint", "admin"]);
    assert_eq!(verdict(&rotation(next), case.clone()), Verdict::Held);
    assert!(violated(&verdict(&rotation(payer), case.clone())));
    let mut unsigned = case;
    let admin_facts = unsigned.1.get_mut(&id("admin")).unwrap();
    admin_facts.signer = Evidence::observed(false);
    assert!(violated(&verdict(&rotation(next), unsigned)));
    // Nothing rotates in a transfer.
    let ix =
        e.h.transfer_checked_ix(&e.source, &e.mint, &e.destination, &e.depositor, 1, 6)
            .unwrap();
    let case = run(&e.h, "spend", &ix, &labels);
    assert!(matches!(
        verdict(&rotation(next), case),
        Verdict::NotApplicable { .. }
    ));

    // Multisig approvals: 2 of 3 signers move tokens.
    let members = [1, 2, 3].map(|i| derive_address(&format!("member/{i}")));
    let refs: Vec<&Pubkey> = members.iter().collect();
    let multisig = e.h.create_multisig("f09", &refs, 2).unwrap();
    let held =
        e.h.create_token_account("multisig-vault", &e.mint, &multisig)
            .unwrap();
    let ix =
        token_ix::transfer_checked(&token, &e.source, &e.mint, &held, &e.depositor, &[], 10, 6)
            .unwrap();
    e.h.execute(&ix).unwrap();
    let approval = |threshold| {
        single(
            Facet::Custody,
            E::Approval {
                members: [3, 35, 67]
                    .map(|offset| KeyRef::Stored {
                        slot: slot("multisig", offset, None),
                    })
                    .to_vec(),
                threshold,
            },
        )
    };
    let ix = e
        .h
        .transfer_checked_multisig_ix(&held, &e.mint, &e.destination, &multisig, &refs[..2], 1, 6)
        .unwrap();
    let labels = ["held", "mint", "destination", "multisig", "one", "two"];
    let case = run(&e.h, "multisig", &ix, &labels);
    assert_eq!(verdict(&approval(2), case.clone()), Verdict::Held);
    assert!(violated(&verdict(&approval(3), case)));

    // Close: the account is gone afterwards.
    let empty =
        e.h.create_token_account("empty", &e.mint, &e.depositor)
            .unwrap();
    let close = single(
        Facet::Close,
        E::Close {
            account: id("empty"),
        },
    );
    let ix = token_ix::close_account(&token, &empty, &e.depositor, &e.depositor, &[]).unwrap();
    // The depositor is both destination and owner.
    let case = run(&e.h, "close", &ix, &["empty", "rent", "owner"]);
    assert_eq!(verdict(&close, case.clone()), Verdict::Held);
    let mut bound = case;
    bound.0.state.set(
        "account.empty.lamports.after",
        Evidence::observed(Value::Integer {
            value: DecimalI128(1),
            unit: id("lamports"),
        }),
    );
    assert!(matches!(
        verdict(&close, bound),
        Verdict::MissingEvidence { .. }
    ));
    let ix = token_ix::revoke(&token, &e.source, &e.depositor, &[]).unwrap();
    let mut case = run(&e.h, "revoke", &ix, &["empty", "owner"]);
    case.0.step = Some("close".into());
    assert!(violated(&verdict(&close, case)));
}

#[test]
fn upgrade_authority_is_read_from_program_data_and_a_revoked_one_approves_nothing() {
    // Declared loader-v3 ProgramData bytes: variant, slot, option tag, authority.
    let admin = derive_address("upgrade-admin");
    let case = |tag: u8| {
        let mut data = vec![3, 0, 0, 0];
        data.extend(0u64.to_le_bytes());
        data.push(tag);
        data.extend(admin.to_bytes());
        let image = Evidence::observed(AccountImage {
            owner: key(&derive_address("loader")),
            lamports: 1,
            executable: false,
            data,
        });
        let facts = |address, signer, image: &Evidence<AccountImage>| AccountFacts {
            address: key(&address),
            signer: Evidence::observed(signer),
            writable: Evidence::observed(true),
            before: image.clone(),
            after: image.clone(),
        };
        let accounts = Accounts::from([
            (
                id("programdata"),
                facts(derive_address("programdata"), false, &image),
            ),
            (id("admin"), facts(admin, true, &Evidence::Absent)),
        ]);
        (context("upgrade", OutcomeKind::Executed), accounts)
    };
    let contract = single(
        Facet::Upgrade,
        Expectation::Approval {
            members: vec![KeyRef::Stored {
                slot: slot("programdata", 13, Some(12)),
            }],
            threshold: 1,
        },
    );
    assert_eq!(verdict(&contract, case(1)), Verdict::Held);
    // The old key bytes stay behind a cleared tag.
    assert!(violated(&verdict(&contract, case(0))));
}

#[test]
fn a_rule_that_would_pass_without_checking_is_refused() {
    let depositor = || KeyRef::Account {
        account: id("depositor"),
    };
    for (facet, expect) in [
        (
            Facet::Withdraw,
            Expectation::Approval {
                members: vec![depositor()],
                threshold: 0,
            },
        ),
        (
            Facet::Duplicates,
            Expectation::Distinct {
                accounts: vec![id("state")],
            },
        ),
        (
            Facet::Init,
            Expectation::Init {
                account: id("state"),
                discriminator: hex("00"),
            },
        ),
        (
            Facet::Upgrade,
            Expectation::Signer {
                account: id("depositor"),
            },
        ),
        (
            Facet::Pda,
            Expectation::Same {
                left: depositor(),
                right: KeyRef::Account {
                    account: id("state"),
                },
            },
        ),
        (
            Facet::Admin,
            Expectation::Same {
                left: depositor(),
                right: depositor(),
            },
        ),
    ] {
        let refused =
            single(facet, expect).assess(context("any", OutcomeKind::Executed), &Accounts::new());
        assert!(refused.is_err(), "{facet:?}");
    }
    // A contract is a strict document.
    let e = Escrow::new("corrected");
    let text = serde_json::to_string(&e.contract()).unwrap();
    assert_eq!(
        serde_json::from_str::<AccountContract>(&text).unwrap(),
        e.contract()
    );
    let extra = text.replacen('{', "{\"note\":1,", 1);
    assert!(serde_json::from_str::<AccountContract>(&extra).is_err());
}
