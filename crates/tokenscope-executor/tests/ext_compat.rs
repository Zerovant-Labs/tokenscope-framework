//! Extension compatibility, initialization order and configuration failures, observed on the real
//! Token-2022 program. Where the runtime differs from the documentation the test asserts the
//! runtime and says so.

mod common;

use common::*;
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::{ExtensionType, pausable},
    instruction as ti,
};
use tokenscope_executor::{Harness, MintExt, MintPlan, derive_address};

fn sorted(mut v: Vec<ExtensionType>) -> Vec<u16> {
    let mut n: Vec<u16> = v.drain(..).map(u16::from).collect();
    n.sort_unstable();
    n
}

#[test]
fn valid_combinations_initialize_and_report_exactly_their_extensions() {
    let delegate = derive_address("issuer");
    let hook = derive_address("hook-program");
    let combos: Vec<Vec<MintExt>> = vec![
        vec![
            MintExt::TransferFee {
                basis_points: 100,
                maximum_fee: 50,
            },
            MintExt::Pausable,
        ],
        vec![
            MintExt::TransferFee {
                basis_points: 100,
                maximum_fee: 50,
            },
            MintExt::DefaultAccountState { frozen: true },
        ],
        vec![
            MintExt::TransferHook { program_id: hook },
            MintExt::PermanentDelegate { delegate },
        ],
        vec![
            MintExt::Pausable,
            MintExt::MintCloseAuthority,
            MintExt::InterestBearing { rate: 50 },
        ],
        vec![
            MintExt::ScaledUiAmount {
                multiplier_milli: 1500,
            },
            MintExt::TransferFee {
                basis_points: 5,
                maximum_fee: 5,
            },
        ],
        vec![
            MintExt::TransferFee {
                basis_points: 100,
                maximum_fee: 50,
            },
            MintExt::TransferHook { program_id: hook },
            MintExt::DefaultAccountState { frozen: false },
            MintExt::Pausable,
            MintExt::PermanentDelegate { delegate },
        ],
    ];
    for (i, exts) in combos.into_iter().enumerate() {
        let h = Harness::new();
        let want: Vec<ExtensionType> = exts.iter().map(MintExt::extension_type).collect();
        let mint = h
            .create_mint_ext(&format!("c{i}"), &MintPlan::new(6, exts))
            .unwrap_or_else(|e| panic!("combo {i}: {e}"));
        assert_eq!(
            sorted(h.mint_extension_types(&mint).unwrap()),
            sorted(want),
            "combo {i}"
        );
    }
}

#[test]
fn scaled_ui_amount_with_interest_bearing_is_rejected_by_the_runtime() {
    let h = Harness::new();
    let plan = MintPlan::new(
        6,
        vec![
            MintExt::ScaledUiAmount {
                multiplier_milli: 2000,
            },
            MintExt::InterestBearing { rate: 100 },
        ],
    );
    let err = h.create_mint_ext("bad", &plan).unwrap_err().to_string();
    assert!(err.contains(&format!("Custom({INVALID_COMBO})")), "{err}");
    // State integrity: the failed InitializeMint2 left no usable mint behind.
    let mint = derive_address("mint/bad");
    assert!(
        h.mint_supply(&mint).is_err(),
        "mint must remain uninitialized"
    );
    // Each extension alone is fine.
    assert!(
        h.create_mint_ext(
            "s",
            &MintPlan::new(
                6,
                vec![MintExt::ScaledUiAmount {
                    multiplier_milli: 2000
                }]
            )
        )
        .is_ok()
    );
    assert!(
        h.create_mint_ext(
            "i",
            &MintPlan::new(6, vec![MintExt::InterestBearing { rate: 100 }])
        )
        .is_ok()
    );
}

#[test]
fn non_transferable_with_transfer_fee_is_accepted_contrary_to_the_docs_example() {
    // The Solana docs use NonTransferable + TransferFeeConfig as an example of an incompatible
    // pair. The interface crate's combination check (extension/mod.rs) only rejects
    // confidential-transfer combinations and ScaledUiAmount + InterestBearingConfig, and the
    // bundled program accepts this pair. Transfers are still blocked by NonTransferable.
    let e = env(&MintPlan::new(
        6,
        vec![
            MintExt::NonTransferable,
            MintExt::TransferFee {
                basis_points: 100,
                maximum_fee: 10,
            },
        ],
    ));
    e.h.mint_to(&e.mint, &e.a, 10).unwrap();
    let rep = e.transfer(&e.a, &e.b, &e.alice, 1);
    assert_eq!(code(&rep), Some(NON_TRANSFERABLE), "{rep:?}");
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (10, 0));
}

#[test]
fn extension_initializers_must_run_before_initialize_mint() {
    let h = Harness::new();
    let plan = MintPlan::new(6, vec![MintExt::Pausable]);
    let (mint, mut ixs) = h.mint_init_instructions("order", &plan).unwrap();
    let init_mint = ixs.pop().unwrap();
    let pause_init = ixs.pop().unwrap();
    let create = ixs.pop().unwrap();
    assert_eq!(h.execute_logged(&create).error, None);
    // Wrong order: InitializeMint2 on an account sized for an uninitialized extension fails.
    let wrong = h.execute_logged(&init_mint);
    assert_eq!(
        wrong.error.as_deref(),
        Some("Failure(InvalidAccountData)"),
        "{wrong:?}"
    );
    assert!(
        h.mint_supply(&mint).is_err(),
        "mint still uninitialized after the rejected step"
    );
    // Correct order on the same account succeeds.
    assert_eq!(h.execute_logged(&pause_init).error, None);
    assert_eq!(h.execute_logged(&init_mint).error, None);
    assert_eq!(h.mint_paused(&mint).unwrap(), Some(false));
}

#[test]
fn duplicate_extension_initialization_before_initialize_mint_is_accepted() {
    // Observed: re-running an extension initializer before InitializeMint succeeds (it rewrites
    // the extension state). Recorded so integrations do not assume a "duplicate" error.
    let h = Harness::new();
    let (_, ixs) = h
        .mint_init_instructions("dup", &MintPlan::new(6, vec![MintExt::Pausable]))
        .unwrap();
    assert_eq!(h.execute_logged(&ixs[0]).error, None);
    assert_eq!(h.execute_logged(&ixs[1]).error, None);
    assert_eq!(h.execute_logged(&ixs[1]).error, None);
}

#[test]
fn undersized_mint_cannot_hold_an_extension() {
    let h = Harness::new();
    let small = h.create_owned_account("small", 82, &tok()).unwrap();
    let rep =
        h.execute_logged(&pausable::instruction::initialize(&tok(), &small, &h.payer()).unwrap());
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(InvalidAccountData)"),
        "{rep:?}"
    );
}

#[test]
fn token_account_without_required_account_extension_space_is_rejected() {
    let h = Harness::new();
    let mint = h
        .create_mint_ext(
            "m",
            &MintPlan::new(
                6,
                vec![MintExt::TransferFee {
                    basis_points: 1,
                    maximum_fee: 1,
                }],
            ),
        )
        .unwrap();
    let base_only = h.create_owned_account("base", 165, &tok()).unwrap();
    let rep = h.execute_logged(
        &ti::initialize_account3(&tok(), &base_only, &mint, &derive_address("alice")).unwrap(),
    );
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(InvalidAccountData)"),
        "{rep:?}"
    );
    // The harness sizes accounts from the mint's extensions, so the same mint works through it.
    assert!(
        h.create_token_account("ok", &mint, &derive_address("alice"))
            .is_ok()
    );
}

#[test]
fn harness_derives_every_required_account_extension_from_the_mint() {
    let hook = derive_address("hook-program");
    let e = env(&MintPlan::new(
        6,
        vec![
            MintExt::TransferFee {
                basis_points: 1,
                maximum_fee: 1,
            },
            MintExt::TransferHook { program_id: hook },
            MintExt::Pausable,
            MintExt::NonTransferable,
        ],
    ));
    let have = sorted(e.h.token_account_extension_types(&e.a).unwrap());
    let want = sorted(vec![
        ExtensionType::TransferFeeAmount,
        ExtensionType::TransferHookAccount,
        ExtensionType::PausableAccount,
        ExtensionType::NonTransferableAccount,
        // Observed: NonTransferable mints also force ImmutableOwner on their token accounts.
        ExtensionType::ImmutableOwner,
    ]);
    assert_eq!(have, want);
}

#[test]
fn mint_close_authority_can_close_only_an_empty_mint() {
    let h = Harness::new();
    let mint = h
        .create_mint_ext("m", &MintPlan::new(6, vec![MintExt::MintCloseAuthority]))
        .unwrap();
    let dest: Pubkey = derive_address("dest");
    let close = ti::close_account(&tok(), &mint, &dest, &h.payer(), &[]).unwrap();
    assert_eq!(h.execute_logged(&close).error, None, "empty mint closes");

    let m2 = h
        .create_mint_ext("m2", &MintPlan::new(6, vec![MintExt::MintCloseAuthority]))
        .unwrap();
    let acct = h
        .create_token_account("a", &m2, &derive_address("alice"))
        .unwrap();
    h.mint_to(&m2, &acct, 1).unwrap();
    let close2 = ti::close_account(&tok(), &m2, &dest, &h.payer(), &[]).unwrap();
    assert!(
        h.execute_logged(&close2).error.is_some(),
        "mint with supply must not close"
    );
    assert_eq!(h.mint_supply(&m2).unwrap(), 1);
}

#[test]
fn round3_extensions_compose_pointers_fees_memo_and_cpi_guard() {
    let mut h = Harness::new();
    h.load_memo_programs();
    let elf = fixture_bytes("demo_forwarder.so");
    let fwd = h.install_demo_forwarder(&elf);

    let payer = h.payer();
    let mint_addr = derive_address("mint/r3-compose");
    let group_addr = derive_address("group/r3-compose");
    let member_addr = derive_address("member/r3-compose");
    let meta_v2 = derive_address("meta/r3-compose-v2");
    let plan = MintPlan::new(
        6,
        vec![
            MintExt::TransferFee {
                basis_points: 200,
                maximum_fee: 5_000,
            },
            MintExt::Pausable,
            MintExt::MetadataPointer {
                authority: Some(payer),
                metadata_address: Some(mint_addr),
            },
            MintExt::GroupPointer {
                authority: Some(payer),
                group_address: Some(group_addr),
            },
            MintExt::GroupMemberPointer {
                authority: Some(payer),
                member_address: Some(member_addr),
            },
        ],
    );
    let mint = h.create_mint_ext("r3-compose", &plan).unwrap();
    assert_eq!(mint, mint_addr);

    let alice = derive_address("alice");
    let bob = derive_address("bob");
    let carol = derive_address("carol");
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    for ix in h.cpi_guard_instructions(&src, &alice, true).unwrap() {
        h.execute(&ix).unwrap();
    }
    for ix in h.memo_transfer_instructions(&dst, &bob, true).unwrap() {
        h.execute(&ix).unwrap();
    }

    h.execute(
        &h.update_metadata_pointer_ix(&mint, &payer, Some(meta_v2))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(h.mint_fee_params(&mint, 0).unwrap(), Some((200, 5_000)));
    assert_eq!(h.mint_supply(&mint).unwrap(), 10_000);

    h.execute(&ti::approve(&tok(), &src, &carol, &alice, &[], 2_000).unwrap())
        .unwrap();

    let cpi_xfer = tokenscope_executor::forward_instruction(
        &fwd,
        &h.transfer_checked_ix(&src, &mint, &dst, &carol, 1_000, 6)
            .unwrap(),
    );

    let no_memo = h.execute_logged(&cpi_xfer);
    assert_eq!(
        code(&no_memo),
        Some(spl_token_2022_interface::error::TokenError::NoMemo as u32),
        "{no_memo:?}"
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 10_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 0);

    let memo_ix = solana_instruction::Instruction {
        program_id: mollusk_svm_programs_memo::memo::ID,
        accounts: vec![],
        data: b"r3-compose".to_vec(),
    };
    let top_memo_with_cpi = h.execute_transaction_logged(&[memo_ix.clone(), cpi_xfer]);
    let no_memo_code = format!(
        "Custom({})",
        spl_token_2022_interface::error::TokenError::NoMemo as u32
    );
    assert!(
        top_memo_with_cpi
            .error
            .as_deref()
            .unwrap_or("")
            .contains(&no_memo_code),
        "top-level memo (stack height 1) does not satisfy CPI transfer (stack height 2): {top_memo_with_cpi:?}"
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 10_000);
    assert_eq!(h.token_account(&src).unwrap().delegated_amount, 2_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 0);

    let top_level_xfer = h
        .transfer_checked_ix(&src, &mint, &dst, &carol, 1_000, 6)
        .unwrap();
    h.execute_transaction(&[memo_ix, top_level_xfer]).unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 9_000);
    assert_eq!(h.token_account(&src).unwrap().delegated_amount, 1_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 980);
    assert_eq!(h.token_account(&dst).unwrap().withheld, Some(20));

    let dst_cpi = h.create_token_account("dst_cpi", &mint, &bob).unwrap();
    let cpi_xfer_plain = tokenscope_executor::forward_instruction(
        &fwd,
        &h.transfer_checked_ix(&src, &mint, &dst_cpi, &carol, 1_000, 6)
            .unwrap(),
    );
    h.execute(&cpi_xfer_plain).unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 8_000);
    assert_eq!(h.token_account(&src).unwrap().delegated_amount, 0);
    assert_eq!(h.token_account(&dst_cpi).unwrap().amount, 980);
    assert_eq!(h.token_account(&dst_cpi).unwrap().withheld, Some(20));

    h.execute(
        &h.harvest_withheld_to_mint_ix(&mint, &[&dst, &dst_cpi])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(h.mint_withheld(&mint).unwrap(), Some(40));
    assert_eq!(h.mint_supply(&mint).unwrap(), 10_000);
}

// ---- X26 composition matrix --------------------------------------------------------------
//
// Every pair of the twelve builder-backed mint extensions is created on the pinned runtime
// and the outcome is compared with the interface rule. The control is the one pair the
// runtime is known to reject (`ScaledUiAmount` + `InterestBearingConfig`). Triples and larger
// combinations beyond the explicit tests above are untested.

fn matrix_members() -> Vec<(&'static str, MintExt)> {
    let key = derive_address("matrix-key");
    vec![
        (
            "TransferFeeConfig",
            MintExt::TransferFee {
                basis_points: 100,
                maximum_fee: 50,
            },
        ),
        (
            "TransferHook",
            MintExt::TransferHook {
                program_id: derive_address("matrix-hook"),
            },
        ),
        (
            "DefaultAccountState",
            MintExt::DefaultAccountState { frozen: false },
        ),
        ("Pausable", MintExt::Pausable),
        (
            "PermanentDelegate",
            MintExt::PermanentDelegate { delegate: key },
        ),
        ("NonTransferable", MintExt::NonTransferable),
        ("MintCloseAuthority", MintExt::MintCloseAuthority),
        (
            "InterestBearingConfig",
            MintExt::InterestBearing { rate: 50 },
        ),
        (
            "ScaledUiAmount",
            MintExt::ScaledUiAmount {
                multiplier_milli: 1500,
            },
        ),
        (
            "MetadataPointer",
            MintExt::MetadataPointer {
                authority: Some(key),
                metadata_address: Some(key),
            },
        ),
        (
            "GroupPointer",
            MintExt::GroupPointer {
                authority: Some(key),
                group_address: Some(key),
            },
        ),
        (
            "GroupMemberPointer",
            MintExt::GroupMemberPointer {
                authority: Some(key),
                member_address: Some(key),
            },
        ),
    ]
}

#[test]
fn x26_pairwise_matrix_matches_the_interface_rule_on_the_pinned_runtime() {
    let members = matrix_members();
    let mut accepted = 0;
    let mut rejected = Vec::new();
    for i in 0..members.len() {
        for j in (i + 1)..members.len() {
            let (a, ea) = &members[i];
            let (b, eb) = &members[j];
            let types = vec![ea.extension_type(), eb.extension_type()];
            let rule_ok =
                ExtensionType::check_for_invalid_mint_extension_combinations(&types).is_ok();
            let h = Harness::new();
            let result = h.create_mint_ext(
                &format!("x26-{i}-{j}"),
                &MintPlan::new(6, vec![ea.clone(), eb.clone()]),
            );
            match result {
                Ok(mint) => {
                    assert!(
                        rule_ok,
                        "{a}+{b}: runtime accepted a pair the interface forbids"
                    );
                    assert_eq!(
                        sorted(h.mint_extension_types(&mint).unwrap()),
                        sorted(types),
                        "{a}+{b}"
                    );
                    accepted += 1;
                }
                Err(e) => {
                    assert!(!rule_ok, "{a}+{b}: runtime rejected a permitted pair: {e}");
                    assert!(
                        e.to_string().contains(&format!("Custom({INVALID_COMBO})")),
                        "{a}+{b}: {e}"
                    );
                    rejected.push(format!("{a}+{b}"));
                }
            }
        }
    }
    assert_eq!(accepted, 65);
    assert_eq!(
        rejected,
        vec!["InterestBearingConfig+ScaledUiAmount".to_string()]
    );
}

/// Create `types` on a fresh mint, run the extension initializers, then `InitializeMint2`.
/// Returns the first failing step's error and whether it was an initializer or the mint.
fn raw_mint(
    label: &str,
    types: &[ExtensionType],
    inits: &dyn Fn(&Pubkey, &Pubkey) -> Vec<solana_instruction::Instruction>,
) -> Result<(), (&'static str, Option<u32>)> {
    let tok = tok();
    let h = Harness::new();
    let mint = derive_address(&format!("probe/{label}"));
    let payer = h.payer();
    let space =
        ExtensionType::try_calculate_account_len::<spl_token_2022_interface::state::Mint>(types)
            .unwrap();
    let create = solana_system_interface::instruction::create_account(
        &payer,
        &mint,
        h.rent_exempt_balance(space),
        space as u64,
        &tok,
    );
    assert!(h.execute_logged(&create).error.is_none());
    for ix in inits(&mint, &payer) {
        let rep = h.execute_logged(&ix);
        if rep.error.is_some() {
            return Err(("initializer", code(&rep)));
        }
    }
    let init = spl_token_2022_interface::instruction::initialize_mint2(
        &tok,
        &mint,
        &payer,
        Some(&payer),
        6,
    )
    .unwrap();
    let rep = h.execute_logged(&init);
    if rep.error.is_some() {
        return Err(("initialize_mint2", code(&rep)));
    }
    Ok(())
}

/// Extensions without a harness builder: record how the pinned ELF handles their
/// initializers and the interface's confidential combination rules. These are probes.
/// They establish neither support nor post-initialization behavior.
#[test]
fn x26_probes_without_builders_on_the_pinned_runtime() {
    use spl_token_2022_interface::{
        error::TokenError,
        extension::{confidential_transfer, permissioned_burn, transfer_fee},
    };
    let tok = tok();
    let ctm = |mint: &Pubkey, payer: &Pubkey| {
        confidential_transfer::instruction::initialize_mint(&tok, mint, Some(*payer), true, None)
            .unwrap()
    };

    // The interface defines PermissionedBurn. The pinned ELF does not recognize its initializer.
    let err = raw_mint(
        "permissioned-burn",
        &[ExtensionType::PermissionedBurn],
        &|m, p| vec![permissioned_burn::instruction::initialize(&tok, m, p).unwrap()],
    )
    .unwrap_err();
    assert_eq!(
        err,
        ("initializer", Some(TokenError::InvalidInstruction as u32))
    );

    // ConfidentialTransferMint alone initializes. Nothing after initialization is observed.
    raw_mint(
        "ctm-alone",
        &[ExtensionType::ConfidentialTransferMint],
        &|m, p| vec![ctm(m, p)],
    )
    .unwrap();

    // Interface rule: TransferFeeConfig with ConfidentialTransferMint needs the confidential fee config.
    let err = raw_mint(
        "ctm-with-fee",
        &[
            ExtensionType::TransferFeeConfig,
            ExtensionType::ConfidentialTransferMint,
        ],
        &|m, p| {
            vec![
                transfer_fee::instruction::initialize_transfer_fee_config(
                    &tok,
                    m,
                    Some(p),
                    Some(p),
                    100,
                    50,
                )
                .unwrap(),
                ctm(m, p),
            ]
        },
    )
    .unwrap_err();
    assert_eq!(err, ("initialize_mint2", Some(INVALID_COMBO)));

    // Interface 3.1.2 requires ConfidentialMintBurn here. The pinned ELF accepts the mint
    // without it, so interface and runtime disagree. Recorded as inconclusive, not prohibited.
    raw_mint(
        "ctm-with-non-transferable",
        &[
            ExtensionType::NonTransferable,
            ExtensionType::ConfidentialTransferMint,
        ],
        &|m, p| {
            vec![
                ti::initialize_non_transferable_mint(&tok, m).unwrap(),
                ctm(m, p),
            ]
        },
    )
    .unwrap();
    assert!(
        ExtensionType::check_for_invalid_mint_extension_combinations(&[
            ExtensionType::NonTransferable,
            ExtensionType::ConfidentialTransferMint,
        ])
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------------
// framework-20: account lifecycle controls (X15 to X18). Every fixture is synthetic and every
// expectation was observed on the pinned Token-2022 ELF.
// ---------------------------------------------------------------------------------------------

fn plain_plan() -> MintPlan {
    MintPlan::new(6, vec![])
}

use spl_token_2022_interface::{
    error::TokenError, instruction::AuthorityType, state::Account as TokenAccount,
};

const IMMUTABLE_OWNER: u32 = TokenError::ImmutableOwner as u32;

// ---- X15 NonTransferable -----------------------------------------------------------------------

#[test]
fn x15_non_transferable_mint_permits_initialization_and_minting_but_rejects_transfer() {
    let e = env(&MintPlan::new(6, vec![MintExt::NonTransferable]));
    assert_eq!(
        sorted(e.h.mint_extension_types(&e.mint).unwrap()),
        sorted(vec![ExtensionType::NonTransferable])
    );
    // Permitted: minting to an owner's account and holding the balance.
    e.h.mint_to(&e.mint, &e.a, 10).unwrap();
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (10, 0));
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 10);

    // Expected denial: TransferChecked, with exact account bytes unchanged afterwards.
    let a_before = e.h.raw_account(&e.a).unwrap();
    let b_before = e.h.raw_account(&e.b).unwrap();
    let rep = e.transfer(&e.a, &e.b, &e.alice, 1);
    assert_eq!(code(&rep), Some(NON_TRANSFERABLE), "{rep:?}");
    assert_eq!(e.h.raw_account(&e.a).unwrap(), a_before);
    assert_eq!(e.h.raw_account(&e.b).unwrap(), b_before);
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 10);

    // The denial does not depend on the amount: zero and the whole balance are both rejected.
    for amount in [0, 10] {
        let rep = e.transfer(&e.a, &e.b, &e.alice, amount);
        assert_eq!(
            code(&rep),
            Some(NON_TRANSFERABLE),
            "amount {amount}: {rep:?}"
        );
    }
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (10, 0));
}

#[test]
fn x15_non_transferable_balances_can_still_be_burned_and_the_control_mint_transfers() {
    let e = env(&MintPlan::new(6, vec![MintExt::NonTransferable]));
    e.h.mint_to(&e.mint, &e.a, 10).unwrap();
    // Observed: burning is not blocked by NonTransferable.
    let burn = ti::burn_checked(&tok(), &e.a, &e.mint, &e.alice, &[], 4, 6).unwrap();
    assert_eq!(e.h.execute_logged(&burn).error, None);
    assert_eq!(e.amount(&e.a), 6);
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 6);

    // Control: the same sequence on a mint without the extension transfers normally.
    let c = env(&plain_plan());
    c.h.mint_to(&c.mint, &c.a, 10).unwrap();
    let rep = c.transfer(&c.a, &c.b, &c.alice, 3);
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!((c.amount(&c.a), c.amount(&c.b)), (7, 3));
}

#[test]
fn x15_non_transferable_cannot_be_added_after_the_mint_is_initialized() {
    let h = Harness::new();
    let mint = h.create_mint_ext("m", &plain_plan()).unwrap();
    let rep = h.execute_logged(&ti::initialize_non_transferable_mint(&tok(), &mint).unwrap());
    assert!(
        rep.error.is_some(),
        "late initialization must fail: {rep:?}"
    );
    assert!(h.mint_extension_types(&mint).unwrap().is_empty());
}

// ---- X16 ImmutableOwner ------------------------------------------------------------------------

/// A token account for `mint` owned by `owner`, optionally with `ImmutableOwner` initialized
/// before `InitializeAccount3`, which is the order the runtime requires.
fn account_with_owner_policy(
    h: &Harness,
    label: &str,
    mint: &Pubkey,
    owner: &Pubkey,
    immutable: bool,
) -> Pubkey {
    let types: Vec<ExtensionType> = if immutable {
        vec![ExtensionType::ImmutableOwner]
    } else {
        vec![]
    };
    let space = ExtensionType::try_calculate_account_len::<TokenAccount>(&types).unwrap();
    let address = h.create_owned_account(label, space, &tok()).unwrap();
    if immutable {
        let ix = ti::initialize_immutable_owner(&tok(), &address).unwrap();
        assert_eq!(h.execute_logged(&ix).error, None);
    }
    let ix = ti::initialize_account3(&tok(), &address, mint, owner).unwrap();
    assert_eq!(h.execute_logged(&ix).error, None);
    address
}

#[test]
fn x16_immutable_owner_rejects_owner_change_and_the_mutable_control_accepts_it() {
    let h = Harness::new();
    let mint = h.create_mint_ext("m", &plain_plan()).unwrap();
    let (alice, carol) = (derive_address("alice"), derive_address("carol"));
    let fixed = account_with_owner_policy(&h, "fixed", &mint, &alice, true);
    let mutable = account_with_owner_policy(&h, "mutable", &mint, &alice, false);
    assert_eq!(
        h.token_account_extension_types(&fixed).unwrap(),
        vec![ExtensionType::ImmutableOwner]
    );
    assert!(
        h.token_account_extension_types(&mutable)
            .unwrap()
            .is_empty()
    );

    let change = |account: &Pubkey, from: &Pubkey, to: &Pubkey| {
        ti::set_authority(
            &tok(),
            account,
            Some(to),
            AuthorityType::AccountOwner,
            from,
            &[],
        )
        .unwrap()
    };

    // Expected denial on the immutable account, with the account bytes unchanged.
    let before = h.raw_account(&fixed).unwrap();
    let rep = h.execute_logged(&change(&fixed, &alice, &carol));
    assert_eq!(code(&rep), Some(IMMUTABLE_OWNER), "{rep:?}");
    assert_eq!(h.raw_account(&fixed).unwrap(), before);
    assert_eq!(h.token_account(&fixed).unwrap().owner, alice);

    // Control: the identical instruction on the mutable account succeeds and the owner changes.
    let rep = h.execute_logged(&change(&mutable, &alice, &carol));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(h.token_account(&mutable).unwrap().owner, carol);
    // The previous owner no longer has authority over the mutable account.
    let rep = h.execute_logged(&change(&mutable, &alice, &alice));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
}

#[test]
fn x16_immutable_owner_does_not_block_other_authority_changes_and_cannot_be_added_late() {
    let h = Harness::new();
    let mint = h.create_mint_ext("m", &plain_plan()).unwrap();
    let (alice, dave) = (derive_address("alice"), derive_address("dave"));
    let fixed = account_with_owner_policy(&h, "fixed", &mint, &alice, true);
    // The account close authority remains settable on an immutable-owner account.
    let rep = h.execute_logged(
        &ti::set_authority(
            &tok(),
            &fixed,
            Some(&dave),
            AuthorityType::CloseAccount,
            &alice,
            &[],
        )
        .unwrap(),
    );
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(h.token_account(&fixed).unwrap().owner, alice);

    // A plain account cannot gain ImmutableOwner after InitializeAccount3.
    let plain = account_with_owner_policy(&h, "plain", &mint, &alice, false);
    let rep = h.execute_logged(&ti::initialize_immutable_owner(&tok(), &plain).unwrap());
    assert!(
        rep.error.is_some(),
        "late ImmutableOwner must fail: {rep:?}"
    );
    assert!(h.token_account_extension_types(&plain).unwrap().is_empty());
}

#[test]
fn x16_accounts_of_a_non_transferable_mint_carry_immutable_owner_and_reject_owner_change() {
    let e = env(&MintPlan::new(6, vec![MintExt::NonTransferable]));
    let rep = e.h.execute_logged(
        &ti::set_authority(
            &tok(),
            &e.a,
            Some(&e.bob),
            AuthorityType::AccountOwner,
            &e.alice,
            &[],
        )
        .unwrap(),
    );
    assert_eq!(code(&rep), Some(IMMUTABLE_OWNER), "{rep:?}");
    assert_eq!(e.h.token_account(&e.a).unwrap().owner, e.alice);
}

// ---- X17 MintCloseAuthority --------------------------------------------------------------------

use solana_instruction::Instruction;

const MINT_HAS_SUPPLY: u32 = TokenError::MintHasSupply as u32;

fn close_mint_ix(mint: &Pubkey, dest: &Pubkey, authority: &Pubkey) -> Instruction {
    ti::close_account(&tok(), mint, dest, authority, &[]).unwrap()
}

#[test]
fn x17_close_authority_lifecycle_denials_balance_precondition_and_successful_closure() {
    let h = Harness::new();
    let (dest, alice, mallory) = (
        derive_address("dest"),
        derive_address("alice"),
        derive_address("mallory"),
    );
    let mint = h
        .create_mint_ext("m", &MintPlan::new(6, vec![MintExt::MintCloseAuthority]))
        .unwrap();
    assert_eq!(
        h.mint_close_authority(&mint).unwrap(),
        Some(Some(h.payer()))
    );
    let account = h.create_token_account("a", &mint, &alice).unwrap();
    h.mint_to(&mint, &account, 5).unwrap();

    // Balance precondition: supply above zero denies closure even for the right authority.
    let mint_before = h.raw_account(&mint).unwrap();
    let rep = h.execute_logged(&close_mint_ix(&mint, &dest, &h.payer()));
    assert_eq!(code(&rep), Some(MINT_HAS_SUPPLY), "{rep:?}");
    assert_eq!(h.raw_account(&mint).unwrap(), mint_before);
    assert_eq!(h.lamports_of(&dest), None);

    // Burn the whole supply (exact quantity 5).
    let burn = ti::burn_checked(&tok(), &account, &mint, &alice, &[], 5, 6).unwrap();
    assert_eq!(h.execute_logged(&burn).error, None);
    assert_eq!(h.mint_supply(&mint).unwrap(), 0);

    // Authorization: a different key is denied.
    // An unsigned correct authority is denied too.
    let drained = h.raw_account(&mint).unwrap();
    let rep = h.execute_logged(&close_mint_ix(&mint, &dest, &mallory));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    let mut unsigned = close_mint_ix(&mint, &dest, &h.payer());
    unsigned.accounts[2].is_signer = false;
    let rep = h.execute_logged(&unsigned);
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(MissingRequiredSignature)"),
        "{rep:?}"
    );
    assert_eq!(h.raw_account(&mint).unwrap(), drained);

    // Successful closure: the whole rent balance moves to the destination, exactly.
    let mint_lamports = h.lamports_of(&mint).unwrap();
    let rep = h.execute_logged(&close_mint_ix(&mint, &dest, &h.payer()));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(h.lamports_of(&mint), None);
    assert_eq!(h.lamports_of(&dest), Some(mint_lamports));
    assert!(
        h.mint_supply(&mint).is_err(),
        "closed mint no longer decodes"
    );
}

#[test]
fn x17_close_authority_rotation_and_clearing_and_the_no_extension_control() {
    let h = Harness::new();
    let (dest, carol) = (derive_address("dest"), derive_address("carol"));
    let mint = h
        .create_mint_ext("m", &MintPlan::new(6, vec![MintExt::MintCloseAuthority]))
        .unwrap();
    let rotate = |from: &Pubkey, to: Option<&Pubkey>| {
        ti::set_authority(&tok(), &mint, to, AuthorityType::CloseMint, from, &[]).unwrap()
    };
    // Rotate to carol: the previous authority is denied and carol is accepted.
    assert_eq!(
        h.execute_logged(&rotate(&h.payer(), Some(&carol))).error,
        None
    );
    assert_eq!(h.mint_close_authority(&mint).unwrap(), Some(Some(carol)));
    let rep = h.execute_logged(&close_mint_ix(&mint, &dest, &h.payer()));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert!(h.lamports_of(&mint).is_some());

    // Clearing the authority makes the mint permanently unclosable.
    assert_eq!(h.execute_logged(&rotate(&carol, None)).error, None);
    assert_eq!(h.mint_close_authority(&mint).unwrap(), Some(None));
    for who in [carol, h.payer()] {
        let rep = h.execute_logged(&close_mint_ix(&mint, &dest, &who));
        assert!(
            rep.error.is_some(),
            "cleared authority must not close: {rep:?}"
        );
    }
    assert!(h.lamports_of(&mint).is_some());

    // Control: a mint without the extension cannot be closed even when empty.
    let plain = h.create_mint_ext("plain", &plain_plan()).unwrap();
    assert_eq!(h.mint_close_authority(&plain).unwrap(), None);
    let rep = h.execute_logged(&close_mint_ix(&plain, &dest, &h.payer()));
    assert!(rep.error.is_some(), "no extension, no closure: {rep:?}");
    assert!(h.lamports_of(&plain).is_some());
}

// ---- X18 Account closure and reallocation ------------------------------------------------------

const NON_NATIVE_HAS_BALANCE: u32 = TokenError::NonNativeHasBalance as u32;
const WITHHELD_FEES: u32 = TokenError::AccountHasWithheldTransferFees as u32;

/// Lamports of every tracked address (`None` = absent), in order.
fn lamport_view(h: &Harness, tracked: &[Pubkey]) -> Vec<Option<u64>> {
    tracked.iter().map(|a| h.lamports_of(a)).collect()
}

fn lamport_total(view: &[Option<u64>]) -> u64 {
    view.iter().map(|l| l.unwrap_or(0)).sum()
}

#[test]
fn x18_closing_a_token_account_conserves_lamports_and_requires_a_zero_balance() {
    let e = env(&plain_plan());
    let dest = derive_address("dest");
    let tracked = [e.a, e.b, dest];
    e.h.mint_to(&e.mint, &e.a, 7).unwrap();

    // Rollback: a funded account refuses to close and nothing changes.
    let before = lamport_view(&e.h, &tracked);
    let a_bytes = e.h.raw_account(&e.a).unwrap();
    let close =
        |acct: &Pubkey, auth: &Pubkey| ti::close_account(&tok(), acct, &dest, auth, &[]).unwrap();
    let rep = e.h.execute_logged(&close(&e.a, &e.alice));
    assert_eq!(code(&rep), Some(NON_NATIVE_HAS_BALANCE), "{rep:?}");
    assert_eq!(lamport_view(&e.h, &tracked), before);
    assert_eq!(e.h.raw_account(&e.a).unwrap(), a_bytes);
    assert_eq!((e.amount(&e.a), e.h.mint_supply(&e.mint).unwrap()), (7, 7));

    // Authorization: someone other than the owner is denied on the empty account.
    let rep = e.h.execute_logged(&close(&e.b, &e.alice));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(lamport_view(&e.h, &tracked), before);

    // Closure of an empty account moves exactly its lamports and conserves the total.
    let b_lamports = before[1].unwrap();
    let rep = e.h.execute_logged(&close(&e.b, &e.bob));
    assert_eq!(rep.error, None, "{rep:?}");
    let after = lamport_view(&e.h, &tracked);
    assert_eq!(after, vec![before[0], None, Some(b_lamports)]);
    assert_eq!(lamport_total(&after), lamport_total(&before));
    // Token quantities are untouched by closing an empty account.
    assert_eq!((e.amount(&e.a), e.h.mint_supply(&e.mint).unwrap()), (7, 7));
}

#[test]
fn x18_a_close_authority_replaces_the_owner_for_closing_that_account() {
    let e = env(&plain_plan());
    let (dest, dave) = (derive_address("dest"), derive_address("dave"));
    let set = ti::set_authority(
        &tok(),
        &e.b,
        Some(&dave),
        AuthorityType::CloseAccount,
        &e.bob,
        &[],
    )
    .unwrap();
    assert_eq!(e.h.execute_logged(&set).error, None);
    let close = |auth: &Pubkey| ti::close_account(&tok(), &e.b, &dest, auth, &[]).unwrap();
    // Observed: once a close authority is set, the owner can no longer close the account.
    let rep = e.h.execute_logged(&close(&e.bob));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    let lamports = e.h.lamports_of(&e.b).unwrap();
    assert_eq!(e.h.execute_logged(&close(&dave)).error, None);
    assert_eq!(e.h.lamports_of(&e.b), None);
    assert_eq!(e.h.lamports_of(&dest), Some(lamports));
}

#[test]
fn x18_withheld_transfer_fees_block_closure_until_harvested() {
    let e = env(&MintPlan::new(
        6,
        vec![MintExt::TransferFee {
            basis_points: 1000,
            maximum_fee: 1000,
        }],
    ));
    let dest = derive_address("dest");
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();
    let ix =
        e.h.transfer_checked_with_fee_ix(&e.a, &e.mint, &e.b, &e.alice, 100, 6, 10)
            .unwrap();
    assert_eq!(e.h.execute_logged(&ix).error, None);
    // 10 percent of 100 is withheld on the destination account; 90 arrives.
    let view = e.h.token_account(&e.b).unwrap();
    assert_eq!((view.amount, view.withheld), (90, Some(10)));
    // Empty the account so only the withheld fee stands in the way of closing it.
    let burn = ti::burn_checked(&tok(), &e.b, &e.mint, &e.bob, &[], 90, 6).unwrap();
    assert_eq!(e.h.execute_logged(&burn).error, None);

    let tracked = [e.b, dest];
    let before = lamport_view(&e.h, &tracked);
    let close = ti::close_account(&tok(), &e.b, &dest, &e.bob, &[]).unwrap();
    let rep = e.h.execute_logged(&close);
    assert_eq!(code(&rep), Some(WITHHELD_FEES), "{rep:?}");
    assert_eq!(lamport_view(&e.h, &tracked), before);
    assert_eq!(e.h.token_account(&e.b).unwrap().withheld, Some(10));

    // Harvest moves the exact 10 to the mint, after which the account closes.
    let harvest = e.h.harvest_withheld_to_mint_ix(&e.mint, &[&e.b]).unwrap();
    assert_eq!(e.h.execute_logged(&harvest).error, None);
    assert_eq!(e.h.mint_withheld(&e.mint).unwrap(), Some(10));
    let lamports = e.h.lamports_of(&e.b).unwrap();
    assert_eq!(e.h.execute_logged(&close).error, None);
    assert_eq!(e.h.lamports_of(&e.b), None);
    assert_eq!(e.h.lamports_of(&dest), Some(lamports));
    // Supply is 100 minted - 90 burned = 10, all of it withheld on the mint.
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 10);
}

#[test]
fn x18_reallocation_grows_exactly_the_requested_extension_and_keeps_balances() {
    let e = env(&plain_plan());
    e.h.mint_to(&e.mint, &e.a, 12).unwrap();
    let tracked = [e.a, e.h.payer()];
    let before_len = e.h.raw_account(&e.a).unwrap().data.len();
    let before = lamport_view(&e.h, &tracked);
    let realloc = ti::reallocate(
        &tok(),
        &e.a,
        &e.h.payer(),
        &e.alice,
        &[],
        &[ExtensionType::MemoTransfer],
    )
    .unwrap();
    let rep = e.h.execute_logged(&realloc);
    assert_eq!(rep.error, None, "{rep:?}");
    let after = lamport_view(&e.h, &tracked);
    let want_len =
        ExtensionType::try_calculate_account_len::<TokenAccount>(&[ExtensionType::MemoTransfer])
            .unwrap();
    let grown = e.h.raw_account(&e.a).unwrap();
    assert_eq!((before_len, grown.data.len()), (165, want_len));
    // Observed: Reallocate only grows the space. The extension stays uninitialized until enabled.
    assert!(e.h.token_account_extension_types(&e.a).unwrap().is_empty());
    assert_eq!(e.h.token_memo_transfer(&e.a).unwrap(), None);
    // The payer funds exactly the rent difference and the total is conserved.
    let rent_delta = e.h.rent_exempt_balance(want_len) - e.h.rent_exempt_balance(before_len);
    assert_eq!(after[0].unwrap() - before[0].unwrap(), rent_delta);
    assert_eq!(before[1].unwrap() - after[1].unwrap(), rent_delta);
    assert_eq!(lamport_total(&after), lamport_total(&before));
    // Token quantities are unchanged and the new space accepts the extension it was sized for.
    assert_eq!(
        (e.amount(&e.a), e.h.mint_supply(&e.mint).unwrap()),
        (12, 12)
    );
    let enable = spl_token_2022_interface::extension::memo_transfer::instruction::enable_required_transfer_memos(
        &tok(),
        &e.a,
        &e.alice,
        &[],
    )
    .unwrap();
    assert_eq!(e.h.execute_logged(&enable).error, None);
    assert_eq!(e.h.token_memo_transfer(&e.a).unwrap(), Some(true));
    assert_eq!(e.h.raw_account(&e.a).unwrap().data.len(), want_len);
}

#[test]
fn x18_reallocation_denials_and_a_rolled_back_transaction_leave_state_unchanged() {
    let e = env(&plain_plan());
    e.h.mint_to(&e.mint, &e.a, 12).unwrap();
    let tracked = [e.a, e.h.payer()];
    let before_bytes = e.h.raw_account(&e.a).unwrap();
    let before = lamport_view(&e.h, &tracked);
    let realloc = |owner: &Pubkey, types: &[ExtensionType]| {
        ti::reallocate(&tok(), &e.a, &e.h.payer(), owner, &[], types).unwrap()
    };

    // Not the owner: denied.
    let rep =
        e.h.execute_logged(&realloc(&e.bob, &[ExtensionType::MemoTransfer]));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    // A mint-only extension cannot be allocated on a token account.
    let rep =
        e.h.execute_logged(&realloc(&e.alice, &[ExtensionType::MintCloseAuthority]));
    assert!(rep.error.is_some(), "mint extension on account: {rep:?}");
    assert_eq!(e.h.raw_account(&e.a).unwrap(), before_bytes);
    assert_eq!(lamport_view(&e.h, &tracked), before);

    // Atomic rollback: a valid reallocation followed by a failing transfer undoes both.
    let overdraw =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &e.alice, 13, 6)
            .unwrap();
    let rep = e
        .h
        .execute_transaction_logged(&[realloc(&e.alice, &[ExtensionType::MemoTransfer]), overdraw]);
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!(e.h.raw_account(&e.a).unwrap(), before_bytes);
    assert_eq!(lamport_view(&e.h, &tracked), before);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (12, 0));
}

// ---------------------------------------------------------------------------------------------
// framework-21: display amounts (X19 and X20). Raw integer quantities are the evidence. The
// display strings are what the pinned runtime returns from AmountToUiAmount at a stated clock.
// ---------------------------------------------------------------------------------------------

/// `SECONDS_PER_YEAR` in the interface crate: 365.24 days of 86 400 seconds.
const SECONDS_PER_YEAR: i64 = 31_556_736;

/// Put the SVM clock at exactly `unix_timestamp`. `Harness::advance_clock` warps the slot, and the
/// Mollusk warp resets the clock to its default before the seconds are added, so the seconds it is
/// given are an absolute timestamp and not a delta. The helper checks the result.
fn set_clock(h: &mut Harness, unix_timestamp: i64) {
    let slot = h.context().mollusk.sysvars.clock.slot;
    h.advance_clock(slot + 1, unix_timestamp);
    assert_eq!(
        h.context().mollusk.sysvars.clock.unix_timestamp,
        unix_timestamp
    );
}

// ---- X19 InterestBearingConfig -----------------------------------------------------------------

fn interest_env(rate: i16) -> Env {
    env(&MintPlan::new(6, vec![MintExt::InterestBearing { rate }]))
}

#[test]
fn x19_interest_display_amounts_follow_the_clock_while_raw_quantities_stay_exact() {
    let mut e = interest_env(500);
    e.h.mint_to(&e.mint, &e.a, 1_000_000).unwrap();
    let start = e.h.mint_interest_config(&e.mint).unwrap().unwrap();
    assert_eq!(start.current_rate, 500);
    // Observed: initialization stores the initial rate as the pre-update average.
    assert_eq!(start.pre_update_average_rate, 500);
    assert_eq!(start.rate_authority, Some(e.h.payer()));
    let t0 = start.initialization_timestamp;
    assert_eq!(start.last_update_timestamp, t0);

    // (seconds after initialization, expected display of raw 1_000_000 at 6 decimals).
    // exp(0.05 * years): 1, e^0.05, e^0.10 and half a year e^0.025.
    let cases: [(i64, &str); 4] = [
        (0, "1"),
        (SECONDS_PER_YEAR / 2, "1.025315"),
        (SECONDS_PER_YEAR, "1.051271"),
        (2 * SECONDS_PER_YEAR, "1.105171"),
    ];
    for (at, want) in cases {
        set_clock(&mut e.h, t0 + at);
        let got = e.h.runtime_ui_amount(&e.mint, 1_000_000).unwrap();
        assert_eq!(got, want, "runtime display at +{at}s");
        // The interface crate agrees with the runtime at the same timestamp.
        assert_eq!(
            e.h.interface_ui_amount(&e.mint, 1_000_000, 6, t0 + at)
                .unwrap()
                .as_deref(),
            Some(want),
            "interface display at +{at}s"
        );
        // Raw balance and supply never move with time.
        assert_eq!(
            (e.amount(&e.a), e.h.mint_supply(&e.mint).unwrap()),
            (1_000_000, 1_000_000)
        );
    }
}

#[test]
fn x19_rate_update_blends_the_previous_average_and_only_the_rate_authority_may_update() {
    let mut e = interest_env(500);
    let t0 =
        e.h.mint_interest_config(&e.mint)
            .unwrap()
            .unwrap()
            .initialization_timestamp;
    set_clock(&mut e.h, t0 + SECONDS_PER_YEAR);

    // Expected denial: a key that is not the rate authority.
    let bad = spl_token_2022_interface::extension::interest_bearing_mint::instruction::update_rate(
        &tok(),
        &e.mint,
        &e.bob,
        &[],
        1000,
    )
    .unwrap();
    let rep = e.h.execute_logged(&bad);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(
        e.h.mint_interest_config(&e.mint)
            .unwrap()
            .unwrap()
            .current_rate,
        500
    );

    // Authorized update at +1 year: the average of the first year is stored as 500 bps.
    let good =
        spl_token_2022_interface::extension::interest_bearing_mint::instruction::update_rate(
            &tok(),
            &e.mint,
            &e.h.payer(),
            &[],
            1000,
        )
        .unwrap();
    assert_eq!(e.h.execute_logged(&good).error, None);
    let cfg = e.h.mint_interest_config(&e.mint).unwrap().unwrap();
    assert_eq!(
        (
            cfg.pre_update_average_rate,
            cfg.current_rate,
            cfg.last_update_timestamp
        ),
        (500, 1000, t0 + SECONDS_PER_YEAR)
    );
    // One more year at 1000 bps: exp(0.05) * exp(0.10) = exp(0.15).
    set_clock(&mut e.h, t0 + 2 * SECONDS_PER_YEAR);
    assert_eq!(
        e.h.runtime_ui_amount(&e.mint, 1_000_000).unwrap(),
        "1.161834"
    );
}

#[test]
fn x19_negative_rate_and_the_precision_limit_of_large_raw_amounts() {
    let mut e = interest_env(-500);
    let t0 =
        e.h.mint_interest_config(&e.mint)
            .unwrap()
            .unwrap()
            .initialization_timestamp;
    set_clock(&mut e.h, t0 + SECONDS_PER_YEAR);
    // exp(-0.05) = 0.951229...
    assert_eq!(
        e.h.runtime_ui_amount(&e.mint, 1_000_000).unwrap(),
        "0.951229"
    );

    // Exclusion: the display is computed in f64. A raw amount above 2^53 cannot be shown exactly,
    // while the raw integer stays exact in the account. 2^53 + 1 is the first such value.
    let big: u64 = (1u64 << 53) + 1;
    e.h.mint_to(&e.mint, &e.a, big).unwrap();
    assert_eq!(e.amount(&e.a), big);
    let ui = e.h.runtime_ui_amount(&e.mint, big).unwrap();
    let exact_without_interest = "9007199254.740993";
    assert_ne!(ui, exact_without_interest);
    assert_eq!(
        e.h.interface_ui_amount(&e.mint, big, 6, t0 + SECONDS_PER_YEAR)
            .unwrap()
            .as_deref(),
        Some(ui.as_str())
    );
}

// ---- X20 ScaledUiAmount ------------------------------------------------------------------------

use spl_token_2022_interface::extension::scaled_ui_amount::instruction as scaled_ix;

fn scaled_env(multiplier_milli: u32) -> Env {
    env(&MintPlan::new(
        6,
        vec![MintExt::ScaledUiAmount { multiplier_milli }],
    ))
}

#[test]
fn x20_raw_to_display_conversion_truncates_toward_zero_at_each_rounding_boundary() {
    // Multiplier 1.5 at 6 decimals: display = trunc(raw * 1.5) / 10^6.
    let e = scaled_env(1500);
    let cfg = e.h.mint_scaled_ui_config(&e.mint).unwrap().unwrap();
    assert_eq!((cfg.multiplier, cfg.new_multiplier), (1.5, 1.5));
    assert_eq!(cfg.authority, Some(e.h.payer()));
    let cases: [(u64, &str); 8] = [
        (0, "0"),
        (1, "0.000001"),       // 1.5 truncates to 1
        (2, "0.000003"),       // exactly 3
        (3, "0.000004"),       // 4.5 truncates to 4, not 5
        (5, "0.000007"),       // 7.5 truncates to 7
        (333_333, "0.499999"), // 499_999.5 truncates to 499_999
        (1_000_000, "1.5"),
        (u64::from(u32::MAX), "6442.450942"), // 4_294_967_295 * 1.5 = 6_442_450_942.5
    ];
    for (raw, want) in cases {
        assert_eq!(
            e.h.runtime_ui_amount(&e.mint, raw).unwrap(),
            want,
            "raw {raw}"
        );
        assert_eq!(
            e.h.interface_ui_amount(&e.mint, raw, 6, 0)
                .unwrap()
                .as_deref(),
            Some(want),
            "interface, raw {raw}"
        );
    }
    // Below one raw unit the display is zero: multiplier 0.999 turns raw 1 into 0.
    let low = scaled_env(999);
    assert_eq!(low.h.runtime_ui_amount(&low.mint, 1).unwrap(), "0");
    assert_eq!(
        low.h.runtime_ui_amount(&low.mint, 1000).unwrap(),
        "0.000999"
    );
}

#[test]
fn x20_reverse_conversion_is_not_an_inverse_and_raw_transfers_ignore_the_multiplier() {
    let e = scaled_env(1500);
    // raw 3 displays as 0.000004; converting that display back yields trunc(4 / 1.5) = 2.
    assert_eq!(e.h.runtime_ui_amount(&e.mint, 3).unwrap(), "0.000004");
    assert_eq!(e.h.runtime_raw_amount(&e.mint, "0.000004").unwrap(), 2);
    assert_eq!(e.h.runtime_raw_amount(&e.mint, "1.5").unwrap(), 1_000_000);

    // Instructions take raw amounts: transferring raw 1_000_000 moves exactly 1_000_000.
    e.h.mint_to(&e.mint, &e.a, 2_000_000).unwrap();
    assert_eq!(e.transfer(&e.a, &e.b, &e.alice, 1_000_000).error, None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (1_000_000, 1_000_000));
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 2_000_000);
}

#[test]
fn x20_scale_change_applies_at_its_effective_timestamp_and_raw_values_stay_unchanged() {
    let mut e = scaled_env(1500);
    e.h.mint_to(&e.mint, &e.a, 1_000_001).unwrap();
    let effective = 1_000;
    let update =
        scaled_ix::update_multiplier(&tok(), &e.mint, &e.h.payer(), &[], 2.25, effective).unwrap();
    assert_eq!(e.h.execute_logged(&update).error, None);
    let cfg = e.h.mint_scaled_ui_config(&e.mint).unwrap().unwrap();
    assert_eq!(
        (
            cfg.multiplier,
            cfg.new_multiplier,
            cfg.new_multiplier_effective_timestamp
        ),
        (1.5, 2.25, effective)
    );
    // (clock, expected display of raw 1_000_001): 1_000_001 * 1.5 = 1_500_001.5 -> 1.500001,
    // 1_000_001 * 2.25 = 2_250_002.25 -> 2.250002. The new value is inclusive at the boundary.
    for (clock, want) in [
        (0, "1.500001"),
        (effective - 1, "1.500001"),
        (effective, "2.250002"),
        (effective + 1, "2.250002"),
    ] {
        set_clock(&mut e.h, clock);
        assert_eq!(
            e.h.runtime_ui_amount(&e.mint, 1_000_001).unwrap(),
            want,
            "clock {clock}"
        );
        assert_eq!(
            e.h.interface_ui_amount(&e.mint, 1_000_001, 6, clock)
                .unwrap()
                .as_deref(),
            Some(want)
        );
        assert_eq!(
            (e.amount(&e.a), e.h.mint_supply(&e.mint).unwrap()),
            (1_000_001, 1_000_001)
        );
    }
}

#[test]
fn x20_multiplier_update_denials_and_invalid_initial_multipliers() {
    let e = scaled_env(1500);
    // Expected denial: a key that is not the multiplier authority.
    let bad = scaled_ix::update_multiplier(&tok(), &e.mint, &e.bob, &[], 3.0, 10).unwrap();
    let rep = e.h.execute_logged(&bad);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(
        e.h.mint_scaled_ui_config(&e.mint)
            .unwrap()
            .unwrap()
            .new_multiplier,
        1.5
    );
    // An unsigned correct authority is denied.
    let mut unsigned =
        scaled_ix::update_multiplier(&tok(), &e.mint, &e.h.payer(), &[], 3.0, 10).unwrap();
    unsigned.accounts[1].is_signer = false;
    let rep = e.h.execute_logged(&unsigned);
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(MissingRequiredSignature)"),
        "{rep:?}"
    );

    // A zero multiplier is not accepted at initialization or at update.
    let h = Harness::new();
    let zero = h.create_mint_ext(
        "zero",
        &MintPlan::new(
            6,
            vec![MintExt::ScaledUiAmount {
                multiplier_milli: 0,
            }],
        ),
    );
    assert!(
        zero.is_err(),
        "zero multiplier must be rejected at initialization"
    );
    let zero_update =
        scaled_ix::update_multiplier(&tok(), &e.mint, &e.h.payer(), &[], 0.0, 10).unwrap();
    let rep = e.h.execute_logged(&zero_update);
    assert!(rep.error.is_some(), "zero multiplier update: {rep:?}");
    assert_eq!(
        e.h.mint_scaled_ui_config(&e.mint)
            .unwrap()
            .unwrap()
            .new_multiplier,
        1.5
    );
}

// ---------------------------------------------------------------------------------------------
// framework-23 S01: token lifecycle against an independent integer model. The model below knows
// nothing about Token-2022. It predicts balances, supply, freeze state, closure and which steps
// are denied. After every step the decoded chain state must equal it exactly. Scope: one plain
// mint with a freeze authority, owned synthetic accounts, the harness payer as every authority.
// ---------------------------------------------------------------------------------------------

use std::collections::BTreeMap;

const FIXED_SUPPLY: u32 = TokenError::FixedSupply as u32;

#[derive(Default)]
struct LifeModel {
    balances: BTreeMap<&'static str, u64>,
    frozen: BTreeMap<&'static str, bool>,
    supply: u64,
    mint_authority_live: bool,
    freeze_authority_live: bool,
}

impl LifeModel {
    fn open(&mut self, name: &'static str) {
        self.balances.insert(name, 0);
        self.frozen.insert(name, false);
    }
    /// `Ok` when the step is permitted. `Err(label)` names the model's reason for denial.
    fn mint(&mut self, to: &'static str, n: u64) -> Result<(), &'static str> {
        if !self.mint_authority_live {
            return Err("fixed supply");
        }
        if self.frozen[to] {
            return Err("frozen");
        }
        *self.balances.get_mut(to).unwrap() += n;
        self.supply += n;
        Ok(())
    }
    fn transfer(
        &mut self,
        from: &'static str,
        to: &'static str,
        n: u64,
    ) -> Result<(), &'static str> {
        if self.frozen[from] || self.frozen[to] {
            return Err("frozen");
        }
        if self.balances[from] < n {
            return Err("insufficient");
        }
        *self.balances.get_mut(from).unwrap() -= n;
        *self.balances.get_mut(to).unwrap() += n;
        Ok(())
    }
    fn burn(&mut self, from: &'static str, n: u64) -> Result<(), &'static str> {
        if self.frozen[from] {
            return Err("frozen");
        }
        if self.balances[from] < n {
            return Err("insufficient");
        }
        *self.balances.get_mut(from).unwrap() -= n;
        self.supply -= n;
        Ok(())
    }
    fn freeze(&mut self, who: &'static str, on: bool) -> Result<(), &'static str> {
        if !self.freeze_authority_live {
            return Err("no freeze authority");
        }
        self.frozen.insert(who, on);
        Ok(())
    }
    fn close(&mut self, who: &'static str) -> Result<(), &'static str> {
        if self.balances[who] != 0 {
            return Err("has balance");
        }
        self.balances.remove(who);
        self.frozen.remove(who);
        Ok(())
    }
}

#[test]
fn s01_lifecycle_on_the_runtime_equals_an_independent_integer_model_at_every_step() {
    let h = Harness::new();
    let mint = h.create_mint_ext("life", &plain_plan()).unwrap();
    let owners: BTreeMap<&'static str, Pubkey> = [("a", "alice"), ("b", "bob"), ("c", "carol")]
        .into_iter()
        .map(|(k, who)| (k, derive_address(who)))
        .collect();
    let accounts: BTreeMap<&'static str, Pubkey> = owners
        .iter()
        .map(|(k, owner)| (*k, h.create_token_account(k, &mint, owner).unwrap()))
        .collect();
    let mut m = LifeModel {
        mint_authority_live: true,
        freeze_authority_live: true,
        ..LifeModel::default()
    };
    for name in ["a", "b", "c"] {
        m.open(name);
    }

    // Equality of every observable quantity between model and chain.
    let reconcile = |m: &LifeModel, label: &str| {
        for name in ["a", "b", "c"] {
            let at = accounts[name];
            match m.balances.get(name) {
                Some(&want) => {
                    let view = h.token_account(&at).unwrap();
                    assert_eq!(view.amount, want, "{label}: balance of {name}");
                    assert_eq!(view.frozen, m.frozen[name], "{label}: frozen {name}");
                }
                None => assert_eq!(h.lamports_of(&at), None, "{label}: {name} must be closed"),
            }
        }
        assert_eq!(h.mint_supply(&mint).unwrap(), m.supply, "{label}: supply");
        // Supply equals the open balances plus nothing hidden: the model closes only empty accounts.
        assert_eq!(
            m.balances.values().sum::<u64>(),
            m.supply,
            "{label}: model sum"
        );
    };
    // Run one chain instruction and require it to agree with the model's verdict.
    let run = |ix: Instruction, verdict: Result<(), &'static str>, label: &str| {
        let rep = h.execute_logged(&ix);
        assert_eq!(
            rep.error.is_none(),
            verdict.is_ok(),
            "{label}: {rep:?} vs {verdict:?}"
        );
        rep
    };

    reconcile(&m, "created");
    let pay = h.payer();
    let ok = |label: &str, r: Result<(), &'static str>| assert_eq!(r, Ok(()), "{label}");

    // Mint, transfer, burn.
    run(
        ti::mint_to(&tok(), &mint, &accounts["a"], &pay, &[], 1_000).unwrap(),
        m.mint("a", 1_000),
        "mint a",
    );
    reconcile(&m, "minted");
    let r = m.transfer("a", "b", 400);
    run(
        h.transfer_checked_ix(&accounts["a"], &mint, &accounts["b"], &owners["a"], 400, 6)
            .unwrap(),
        r,
        "a->b",
    );
    reconcile(&m, "transferred");
    let r = m.burn("b", 150);
    run(
        ti::burn_checked(&tok(), &accounts["b"], &mint, &owners["b"], &[], 150, 6).unwrap(),
        r,
        "burn b",
    );
    reconcile(&m, "burned");

    // Expected denial: overdraw leaves the model and chain unchanged.
    let r = m.transfer("c", "a", 1);
    assert_eq!(r, Err("insufficient"));
    let rep = run(
        h.transfer_checked_ix(&accounts["c"], &mint, &accounts["a"], &owners["c"], 1, 6)
            .unwrap(),
        r,
        "overdraw",
    );
    assert_eq!(code(&rep), Some(INSUFFICIENT));
    reconcile(&m, "overdraw denied");

    // Freeze: a frozen holder can neither send nor receive nor be minted to. Thaw restores.
    ok("freeze", m.freeze("b", true));
    run(
        h.freeze_ix(&accounts["b"], &mint, true).unwrap(),
        Ok(()),
        "freeze b",
    );
    reconcile(&m, "frozen");
    for (label, r, ix) in [
        (
            "send",
            m.transfer("b", "a", 1),
            h.transfer_checked_ix(&accounts["b"], &mint, &accounts["a"], &owners["b"], 1, 6)
                .unwrap(),
        ),
        (
            "receive",
            m.transfer("a", "b", 1),
            h.transfer_checked_ix(&accounts["a"], &mint, &accounts["b"], &owners["a"], 1, 6)
                .unwrap(),
        ),
        (
            "mint",
            m.mint("b", 1),
            ti::mint_to(&tok(), &mint, &accounts["b"], &pay, &[], 1).unwrap(),
        ),
    ] {
        assert_eq!(r, Err("frozen"), "{label}");
        let rep = run(ix, r, label);
        assert_eq!(code(&rep), Some(FROZEN), "{label}: {rep:?}");
    }
    reconcile(&m, "frozen denials");
    ok("thaw", m.freeze("b", false));
    run(
        h.freeze_ix(&accounts["b"], &mint, false).unwrap(),
        Ok(()),
        "thaw b",
    );
    let r = m.transfer("b", "c", 250);
    run(
        h.transfer_checked_ix(&accounts["b"], &mint, &accounts["c"], &owners["b"], 250, 6)
            .unwrap(),
        r,
        "b->c",
    );
    reconcile(&m, "thawed and moved");

    // Closure: a funded account cannot close, an emptied one can, and supply is unaffected.
    let dest = derive_address("dest");
    let close = |who: &'static str| {
        ti::close_account(&tok(), &accounts[who], &dest, &owners[who], &[]).unwrap()
    };
    let r = m.close("c");
    assert_eq!(r, Err("has balance"));
    run(close("c"), r, "close funded");
    reconcile(&m, "close denied");
    let r = m.burn("c", 250);
    run(
        ti::burn_checked(&tok(), &accounts["c"], &mint, &owners["c"], &[], 250, 6).unwrap(),
        r,
        "burn c",
    );
    let r = m.close("c");
    let lamports = h.lamports_of(&accounts["c"]).unwrap();
    run(close("c"), r, "close empty");
    assert_eq!(h.lamports_of(&dest), Some(lamports));
    reconcile(&m, "closed");

    // Authority lifecycle: renouncing the mint authority fixes the supply.
    let renounce =
        ti::set_authority(&tok(), &mint, None, AuthorityType::MintTokens, &pay, &[]).unwrap();
    run(renounce, Ok(()), "renounce mint authority");
    m.mint_authority_live = false;
    let r = m.mint("a", 1);
    assert_eq!(r, Err("fixed supply"));
    let rep = run(
        ti::mint_to(&tok(), &mint, &accounts["a"], &pay, &[], 1).unwrap(),
        r,
        "mint after renounce",
    );
    assert_eq!(code(&rep), Some(FIXED_SUPPLY), "{rep:?}");
    reconcile(&m, "fixed supply");
    // Renouncing the freeze authority removes the ability to freeze.
    let renounce =
        ti::set_authority(&tok(), &mint, None, AuthorityType::FreezeAccount, &pay, &[]).unwrap();
    run(renounce, Ok(()), "renounce freeze authority");
    m.freeze_authority_live = false;
    let r = m.freeze("a", true);
    assert_eq!(r, Err("no freeze authority"));
    let rep = run(
        h.freeze_ix(&accounts["a"], &mint, true).unwrap(),
        r,
        "freeze after renounce",
    );
    assert_eq!(code(&rep), Some(CANNOT_FREEZE), "{rep:?}");
    reconcile(&m, "end");
    // Final exact figures: 1_000 minted, 150 + 250 burned.
    assert_eq!(m.supply, 600);
    assert_eq!(h.mint_supply(&mint).unwrap(), 600);
}
