//! Confidential-transfer extensions on the pinned Token-2022 ELF: configuration observability
//! (X23) and the dispositions of related extensions (X24).
//!
//! These tests decode plain configuration only. They generate no proof, hold no ElGamal or AES
//! key and recover no confidential amount. A passing probe records what the pinned runtime did
//! for the stated initializers. It is not support for confidential transfers.

mod common;

use common::*;
use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::{ExtensionType, confidential_transfer, transfer_fee},
    state::Mint,
};
use tokenscope_executor::{
    Harness, MintExt, MintPlan, confidential_account_view, confidential_mint_view, derive_address,
};

fn raw_mint(
    label: &str,
    types: &[ExtensionType],
    inits: &dyn Fn(&Pubkey, &Pubkey) -> Vec<Instruction>,
) -> Result<(), (&'static str, Option<u32>)> {
    let tok = tok();
    let h = Harness::new();
    let mint = derive_address(&format!("probe/{label}"));
    let payer = h.payer();
    let space = ExtensionType::try_calculate_account_len::<Mint>(types).unwrap();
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

// ---- X23: configuration observability -------------------------------------------------------

fn ctm_plan(auto_approve_new_accounts: bool) -> MintPlan {
    MintPlan::new(
        6,
        vec![MintExt::ConfidentialTransferMint {
            auto_approve_new_accounts,
        }],
    )
}

#[test]
fn x23_mint_configuration_is_decoded_and_an_unconfigured_mint_reads_absent() {
    for auto_approve in [true, false] {
        let e = env(&ctm_plan(auto_approve));
        let view = e.h.mint_confidential_transfer(&e.mint).unwrap().unwrap();
        assert_eq!(view.authority, Some(e.h.payer()));
        assert_eq!(view.auto_approve_new_accounts, auto_approve);
        assert!(!view.auditor_elgamal_pubkey_set);
        assert_eq!(
            e.h.mint_extension_types(&e.mint).unwrap(),
            vec![ExtensionType::ConfidentialTransferMint]
        );
    }
    let plain = env(&MintPlan::new(6, vec![]));
    assert_eq!(
        plain.h.mint_confidential_transfer(&plain.mint).unwrap(),
        None
    );
}

#[test]
fn x23_public_balances_keep_working_and_a_plain_account_has_no_confidential_state() {
    let e = env(&ctm_plan(true));
    e.h.mint_to(&e.mint, &e.a, 10).unwrap();
    let rep = e.transfer(&e.a, &e.b, &e.alice, 4);
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (6, 4));
    // Observed: an account on a confidential mint is not itself configured for confidential use.
    assert_eq!(e.h.account_confidential_transfer(&e.a).unwrap(), None);
}

/// Observed on the pinned ELF: `Reallocate` for `ConfidentialTransferAccount` reserves zeroed
/// space but does not list the extension. Listing it needs `ConfigureAccount`, which requires a
/// zero-knowledge proof. This framework generates none, so a runtime-produced account carrying the
/// extension is out of reach.
#[test]
fn x23_reallocation_reserves_space_but_does_not_make_the_account_confidential() {
    let e = env(&ctm_plan(true));
    e.h.mint_to(&e.mint, &e.a, 12).unwrap();
    let before = e.h.raw_account(&e.a).unwrap().data.len();
    let realloc = spl_token_2022_interface::instruction::reallocate(
        &tok(),
        &e.a,
        &e.h.payer(),
        &e.alice,
        &[],
        &[ExtensionType::ConfidentialTransferAccount],
    )
    .unwrap();
    let rep = e.h.execute_logged(&realloc);
    assert_eq!(rep.error, None, "{rep:?}");
    assert!(e.h.raw_account(&e.a).unwrap().data.len() > before);
    assert_eq!(e.h.token_account_extension_types(&e.a).unwrap(), vec![]);
    assert_eq!(e.h.account_confidential_transfer(&e.a).unwrap(), None);
    assert_eq!(e.amount(&e.a), 12);
}

/// SYNTHETIC fixture: account bytes assembled with the interface's own types, not produced by the
/// runtime. They test the decoder only and say nothing about runtime behavior.
fn synthetic_confidential_account(e: &Env) -> Pubkey {
    use spl_token_2022_interface::extension::{BaseStateWithExtensionsMut, StateWithExtensionsMut};
    let mut data = vec![
        0u8;
        ExtensionType::try_calculate_account_len::<
            spl_token_2022_interface::state::Account,
        >(&[ExtensionType::ConfidentialTransferAccount])
        .unwrap()
    ];
    let plain = e.h.raw_account(&e.a).unwrap().data;
    data[..plain.len()].copy_from_slice(&plain);
    data[165] = spl_token_2022_interface::extension::AccountType::Account as u8;
    let mut state =
        StateWithExtensionsMut::<spl_token_2022_interface::state::Account>::unpack(&mut data)
            .unwrap();
    let config = state
        .init_extension::<confidential_transfer::ConfidentialTransferAccount>(true)
        .unwrap();
    config.approved = true.into();
    config.allow_confidential_credits = true.into();
    config.pending_balance_credit_counter = 2.into();
    config.maximum_pending_balance_credit_counter = 65_536.into();
    let address = derive_address("synthetic-confidential-account");
    e.h.set_account(&address, &tok(), &data, None, false);
    address
}

#[test]
fn x23_a_synthetic_confidential_account_decodes_public_configuration_only() {
    let e = env(&ctm_plan(true));
    e.h.mint_to(&e.mint, &e.a, 12).unwrap();
    let address = synthetic_confidential_account(&e);
    let view =
        e.h.account_confidential_transfer(&address)
            .unwrap()
            .unwrap();
    assert!(view.approved && view.allow_confidential_credits);
    assert!(!view.allow_non_confidential_credits && !view.elgamal_pubkey_set);
    assert_eq!(
        (
            view.pending_balance_credit_counter,
            view.maximum_pending_balance_credit_counter
        ),
        (2, 65_536)
    );
    // The public amount is still readable. It is only the public part of the balance.
    assert_eq!(e.amount(&address), 12);
}

#[test]
fn x23_undecodable_data_is_an_error_never_an_absent_extension() {
    let e = env(&ctm_plan(true));
    let mint = e.h.raw_account(&e.mint).unwrap().data;
    let account = e.h.raw_account(&e.a).unwrap().data;
    assert!(confidential_mint_view(&mint[..40]).is_err());
    assert!(confidential_account_view(&account[..100]).is_err());
    // Cross-reading: a mint is not a token account and the reverse.
    assert!(confidential_account_view(&mint).is_err());
    assert!(confidential_mint_view(&account).is_err());
}

// ---- X24: dispositions of related extensions ----------------------------------------------

#[test]
fn x24_interface_only_confidential_rules_match_the_pinned_runtime_on_this_identity() {
    use ExtensionType as E;
    use spl_token_2022_interface::extension::{
        confidential_mint_burn, confidential_transfer_fee, permissioned_burn,
    };
    let tok = tok();
    let ctm = |m: &Pubkey, p: &Pubkey| {
        confidential_transfer::instruction::initialize_mint(&tok, m, Some(*p), true, None).unwrap()
    };
    let fee = |m: &Pubkey, p: &Pubkey| {
        transfer_fee::instruction::initialize_transfer_fee_config(
            &tok,
            m,
            Some(p),
            Some(p),
            100,
            50,
        )
        .unwrap()
    };
    // Placeholder (all-zero) ElGamal key and ciphertext. They are not keys and prove nothing.
    let cfee = |m: &Pubkey, p: &Pubkey| {
        confidential_transfer_fee::instruction::initialize_confidential_transfer_fee_config(
            &tok,
            m,
            Some(*p),
            &Default::default(),
        )
        .unwrap()
    };
    let cmb = |m: &Pubkey, _p: &Pubkey| {
        confidential_mint_burn::instruction::initialize_mint(
            &tok,
            m,
            &Default::default(),
            &Default::default(),
        )
        .unwrap()
    };
    let permissioned =
        |m: &Pubkey, p: &Pubkey| permissioned_burn::instruction::initialize(&tok, m, p).unwrap();
    type Init<'a> = Box<dyn Fn(&Pubkey, &Pubkey) -> Vec<Instruction> + 'a>;
    let non_transferable = |m: &Pubkey| {
        spl_token_2022_interface::instruction::initialize_non_transferable_mint(&tok, m).unwrap()
    };
    // (label, types, initializers, runtime result, whether interface 3.1.2 allows the set)
    type Case<'a> = (
        &'a str,
        Vec<E>,
        Init<'a>,
        Result<(), (&'a str, Option<u32>)>,
        bool,
    );
    let cases: Vec<Case> = vec![
        (
            "fee + ctm + confidential fee",
            vec![
                E::TransferFeeConfig,
                E::ConfidentialTransferMint,
                E::ConfidentialTransferFeeConfig,
            ],
            Box::new(|m, p| vec![fee(m, p), ctm(m, p), cfee(m, p)]),
            Ok(()),
            true,
        ),
        (
            "confidential fee alone",
            vec![E::ConfidentialTransferFeeConfig],
            Box::new(|m, p| vec![cfee(m, p)]),
            Err(("initialize_mint2", Some(INVALID_COMBO))),
            false,
        ),
        (
            "confidential fee with fee, no ctm",
            vec![E::TransferFeeConfig, E::ConfidentialTransferFeeConfig],
            Box::new(|m, p| vec![fee(m, p), cfee(m, p)]),
            Err(("initialize_mint2", Some(INVALID_COMBO))),
            false,
        ),
        (
            "confidential fee with ctm, no fee",
            vec![
                E::ConfidentialTransferMint,
                E::ConfidentialTransferFeeConfig,
            ],
            Box::new(|m, p| vec![ctm(m, p), cfee(m, p)]),
            Err(("initialize_mint2", Some(INVALID_COMBO))),
            false,
        ),
        (
            "mint-burn alone",
            vec![E::ConfidentialMintBurn],
            Box::new(|m, p| vec![cmb(m, p)]),
            Err(("initialize_mint2", Some(INVALID_COMBO))),
            false,
        ),
        (
            "mint-burn with ctm",
            vec![E::ConfidentialTransferMint, E::ConfidentialMintBurn],
            Box::new(|m, p| vec![ctm(m, p), cmb(m, p)]),
            Ok(()),
            true,
        ),
        (
            "non-transferable + ctm + mint-burn",
            vec![
                E::NonTransferable,
                E::ConfidentialTransferMint,
                E::ConfidentialMintBurn,
            ],
            Box::new(|m, p| vec![non_transferable(m), ctm(m, p), cmb(m, p)]),
            Ok(()),
            true,
        ),
        (
            "permissioned burn alone",
            vec![E::PermissionedBurn],
            Box::new(|m, p| vec![permissioned(m, p)]),
            Err((
                "initializer",
                Some(spl_token_2022_interface::error::TokenError::InvalidInstruction as u32),
            )),
            true,
        ),
    ];
    for (label, types, inits, runtime, interface_allows) in cases {
        assert_eq!(raw_mint(label, &types, &*inits), runtime, "{label}");
        assert_eq!(
            E::check_for_invalid_mint_extension_combinations(&types).is_ok(),
            interface_allows,
            "{label}: interface"
        );
    }
}
