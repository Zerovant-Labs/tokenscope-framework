//! CPI Guard on the CPI path using the demo forwarder program (`programs/demo-forwarder`).
//!
//! Solana Token-2022 specification for CPI Guard:
//! * Top-level (stack height 1) operations are unaffected.
//! * In CPI (stack height > 1), owner-signed operations that move funds, burn, approve delegates,
//!   close accounts to third parties, or change authorities are strictly blocked.
//! * Disabling CPI Guard from within CPI is forbidden (`CpiGuardSettingsLocked`).
//! * Delegate transfers via CPI are explicitly allowed and decrement the delegate allowance.

mod common;

use common::*;
use solana_instruction::{AccountMeta, Instruction};
use spl_token_2022_interface::{
    error::TokenError,
    extension::{ExtensionType, StateWithExtensions, cpi_guard},
    instruction::{self as ti, AuthorityType},
    state::Account as SplAccount,
};
use tokenscope_executor::{ExecReport, MintPlan, derive_address, forward_instruction};

fn forwarder_elf() -> Vec<u8> {
    let dir = std::env::var("TOKENSCOPE_PROGRAM_DIR").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/sbf-programs").into()
    });
    std::fs::read(format!("{dir}/demo_forwarder.so"))
        .unwrap_or_else(|e| panic!("{dir}/demo_forwarder.so: {e} (run scripts/build-programs.sh)"))
}

fn setup_guarded() -> (Env, solana_pubkey::Pubkey) {
    let mut e = env(&MintPlan::new(6, vec![]));
    let elf = forwarder_elf();
    let fwd = e.h.install_demo_forwarder(&elf);

    // Fund alice's account.
    e.h.mint_to(&e.mint, &e.a, 1_000).unwrap();

    // Enable CPI Guard on alice's account.
    for ix in e.h.cpi_guard_instructions(&e.a, &e.alice, true).unwrap() {
        let rep = e.h.execute_logged(&ix);
        assert!(rep.error.is_none(), "enable cpi guard: {:?}", rep.error);
    }
    assert_eq!(e.h.token_cpi_guard(&e.a).unwrap(), Some(true));

    (e, fwd)
}

fn exec_forwarded(
    e: &Env,
    fwd: &solana_pubkey::Pubkey,
    target_ix: &solana_instruction::Instruction,
) -> ExecReport {
    let forward_ix = forward_instruction(fwd, target_ix);
    e.h.execute_logged(&forward_ix)
}

#[test]
fn cpi_transfer_blocked_when_cpi_guard_is_enabled() {
    let (e, fwd) = setup_guarded();

    // Owner Alice attempts transfer from a to b via CPI forwarder.
    let transfer_ix =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &e.alice, 100, 6)
            .unwrap();
    let rep = exec_forwarded(&e, &fwd, &transfer_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardTransferBlocked as u32),
        "owner CPI transfer must fail with error 42: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard is enabled"),
        "must log CPI Guard restriction"
    );
    assert_eq!(e.amount(&e.a), 1_000, "balance must be untouched");
    assert_eq!(e.amount(&e.b), 0, "destination balance must be untouched");
}

#[test]
fn cpi_burn_blocked_when_cpi_guard_is_enabled() {
    let (e, fwd) = setup_guarded();

    // Owner Alice attempts burn via CPI forwarder.
    let burn_ix = ti::burn_checked(&tok(), &e.a, &e.mint, &e.alice, &[], 50, 6).unwrap();
    let rep = exec_forwarded(&e, &fwd, &burn_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardBurnBlocked as u32),
        "owner CPI burn must fail with error 43: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard is enabled"),
        "must log CPI Guard restriction"
    );
    assert_eq!(e.amount(&e.a), 1_000, "balance must be untouched");
    assert_eq!(
        e.h.mint_supply(&e.mint).unwrap(),
        1_000,
        "mint supply must be untouched"
    );
}

#[test]
fn cpi_approve_blocked_when_cpi_guard_is_enabled() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    // Owner Alice attempts to approve delegate Carol via CPI forwarder.
    let approve_ix = ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 200).unwrap();
    let rep = exec_forwarded(&e, &fwd, &approve_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardApproveBlocked as u32),
        "owner CPI approve must fail with error 45: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard is enabled"),
        "must log CPI Guard restriction"
    );
    assert_eq!(
        e.h.token_account(&e.a).unwrap().delegate,
        None,
        "delegate must not be set"
    );
}

#[test]
fn cpi_close_account_blocked_when_cpi_guard_is_enabled() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    // Create an empty account with CPI Guard enabled.
    let empty_acct =
        e.h.create_token_account("empty", &e.mint, &e.alice)
            .unwrap();
    for ix in
        e.h.cpi_guard_instructions(&empty_acct, &e.alice, true)
            .unwrap()
    {
        e.h.execute(&ix).unwrap();
    }

    // Owner Alice attempts to close account directing lamports to Carol (not owner) via CPI.
    let close_ix = ti::close_account(&tok(), &empty_acct, &carol, &e.alice, &[]).unwrap();
    let rep = exec_forwarded(&e, &fwd, &close_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardCloseAccountBlocked as u32),
        "owner CPI close account to third party must fail with error 44: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard is enabled"),
        "must log CPI Guard restriction"
    );
    assert!(
        e.h.token_account(&empty_acct).is_ok(),
        "account must remain open"
    );
}

#[test]
fn cpi_set_authority_blocked_when_cpi_guard_is_enabled() {
    let (e, fwd) = setup_guarded();
    let mallory = derive_address("mallory");

    // Owner Alice attempts to change owner to Mallory via CPI forwarder.
    let set_auth_ix = ti::set_authority(
        &tok(),
        &e.a,
        Some(&mallory),
        AuthorityType::AccountOwner,
        &e.alice,
        &[],
    )
    .unwrap();
    let rep = exec_forwarded(&e, &fwd, &set_auth_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardSetAuthorityBlocked as u32),
        "owner CPI set authority must fail with error 46: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard is enabled"),
        "must log CPI Guard restriction"
    );
    assert_eq!(
        e.h.token_account(&e.a).unwrap().owner,
        e.alice,
        "owner must remain unchanged"
    );
}

#[test]
fn cpi_disabling_guard_via_cpi_is_locked() {
    let (e, fwd) = setup_guarded();

    // Owner Alice attempts to disable CPI Guard from within CPI.
    let disable_ix =
        cpi_guard::instruction::disable_cpi_guard(&tok(), &e.a, &e.alice, &[]).unwrap();
    let rep = exec_forwarded(&e, &fwd, &disable_ix);

    assert_eq!(
        code(&rep),
        Some(TokenError::CpiGuardSettingsLocked as u32),
        "disabling CPI Guard via CPI must fail with error 41: {rep:?}"
    );
    assert!(
        log_contains(&rep, "CPI Guard status cannot be changed in CPI"),
        "must log settings locked message"
    );
    assert_eq!(
        e.h.token_cpi_guard(&e.a).unwrap(),
        Some(true),
        "guard must remain enabled"
    );
}

#[test]
fn delegate_cpi_transfer_is_allowed_under_cpi_guard() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    // Top-level approval: Owner Alice approves delegate Carol for 200 tokens.
    let approve_rep =
        e.h.execute_logged(&ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 200).unwrap());
    assert!(
        approve_rep.error.is_none(),
        "top-level approve must succeed"
    );

    // Delegate Carol transfers 150 tokens via CPI forwarder.
    let transfer_ix =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &carol, 150, 6)
            .unwrap();
    let rep = exec_forwarded(&e, &fwd, &transfer_ix);

    assert!(
        rep.error.is_none(),
        "delegate CPI transfer must succeed under CPI Guard: {:?}",
        rep.error
    );
    assert_eq!(e.amount(&e.a), 850, "source balance must decrease by 150");
    assert_eq!(
        e.amount(&e.b),
        150,
        "destination balance must increase by 150"
    );
    assert_eq!(
        e.h.token_account(&e.a).unwrap().delegated_amount,
        50,
        "delegate allowance must decrease by 150 to 50"
    );
}

#[test]
fn cpi_transfer_succeeds_when_cpi_guard_is_disabled() {
    let (e, fwd) = setup_guarded();

    // Top-level disable CPI Guard.
    for ix in e.h.cpi_guard_instructions(&e.a, &e.alice, false).unwrap() {
        e.h.execute(&ix).unwrap();
    }
    assert_eq!(e.h.token_cpi_guard(&e.a).unwrap(), Some(false));

    // Owner Alice transfers via CPI forwarder.
    let transfer_ix =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &e.alice, 100, 6)
            .unwrap();
    let rep = exec_forwarded(&e, &fwd, &transfer_ix);

    assert!(
        rep.error.is_none(),
        "owner CPI transfer must succeed when CPI Guard is disabled: {:?}",
        rep.error
    );
    assert_eq!(e.amount(&e.a), 900);
    assert_eq!(e.amount(&e.b), 100);
}

#[test]
fn delegate_cpi_burn_is_allowed_and_over_allowance_cpi_fails() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    let approve_rep =
        e.h.execute_logged(&ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 200).unwrap());
    assert!(approve_rep.error.is_none(), "{approve_rep:?}");

    let burn_ix = ti::burn_checked(&tok(), &e.a, &e.mint, &carol, &[], 120, 6).unwrap();
    let rep = exec_forwarded(&e, &fwd, &burn_ix);
    assert!(
        rep.error.is_none(),
        "delegate CPI burn must succeed under CPI Guard: {:?}",
        rep.error
    );
    assert_eq!(e.amount(&e.a), 880);
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 880);
    assert_eq!(e.h.token_account(&e.a).unwrap().delegated_amount, 80);

    let tracked = [("a", e.a), ("b", e.b), ("mint", e.mint)];
    let snap_before = e.h.raw_snapshot(&tracked);

    let over_transfer =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &carol, 81, 6)
            .unwrap();
    let rep_xfer = exec_forwarded(&e, &fwd, &over_transfer);
    assert_eq!(
        code(&rep_xfer),
        Some(INSUFFICIENT),
        "delegate CPI transfer exceeding allowance must fail with InsufficientFunds: {rep_xfer:?}"
    );
    assert_eq!(e.h.raw_snapshot(&tracked), snap_before);

    let over_burn = ti::burn_checked(&tok(), &e.a, &e.mint, &carol, &[], 81, 6).unwrap();
    let rep_burn = exec_forwarded(&e, &fwd, &over_burn);
    assert_eq!(
        code(&rep_burn),
        Some(INSUFFICIENT),
        "delegate CPI burn exceeding allowance must fail with InsufficientFunds: {rep_burn:?}"
    );
    assert_eq!(e.h.raw_snapshot(&tracked), snap_before);
}

#[test]
fn cpi_approve_checked_is_blocked_and_enable_guard_in_cpi_is_locked() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    let approve_checked_ix =
        ti::approve_checked(&tok(), &e.a, &e.mint, &carol, &e.alice, &[], 200, 6).unwrap();
    let rep_approve = exec_forwarded(&e, &fwd, &approve_checked_ix);
    assert_eq!(
        code(&rep_approve),
        Some(TokenError::CpiGuardApproveBlocked as u32),
        "owner CPI approve_checked must fail with error 45: {rep_approve:?}"
    );
    assert_eq!(e.h.token_account(&e.a).unwrap().delegate, None);

    for ix in e.h.cpi_guard_instructions(&e.a, &e.alice, false).unwrap() {
        e.h.execute(&ix).unwrap();
    }
    assert_eq!(e.h.token_cpi_guard(&e.a).unwrap(), Some(false));

    let enable_a = cpi_guard::instruction::enable_cpi_guard(&tok(), &e.a, &e.alice, &[]).unwrap();
    let rep_enable_a = exec_forwarded(&e, &fwd, &enable_a);
    assert_eq!(
        code(&rep_enable_a),
        Some(TokenError::CpiGuardSettingsLocked as u32),
        "enabling CPI Guard via CPI on disabled account must fail with error 41: {rep_enable_a:?}"
    );
    assert_eq!(e.h.token_cpi_guard(&e.a).unwrap(), Some(false));

    let realloc_b = ti::reallocate(
        &tok(),
        &e.b,
        &e.h.payer(),
        &e.bob,
        &[],
        &[ExtensionType::CpiGuard],
    )
    .unwrap();
    e.h.execute(&realloc_b).unwrap();
    assert_eq!(e.h.token_cpi_guard(&e.b).unwrap(), None);

    let enable_b = cpi_guard::instruction::enable_cpi_guard(&tok(), &e.b, &e.bob, &[]).unwrap();
    let rep_enable_b = exec_forwarded(&e, &fwd, &enable_b);
    assert_eq!(
        code(&rep_enable_b),
        Some(TokenError::CpiGuardSettingsLocked as u32),
        "enabling CPI Guard via CPI on freshly reallocated account must fail with error 41: {rep_enable_b:?}"
    );
    assert_eq!(e.h.token_cpi_guard(&e.b).unwrap(), None);
}

#[test]
fn cpi_close_account_allows_owner_destination_and_set_authority_allows_close_authority_removal() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    let acct =
        e.h.create_token_account("closeable", &e.mint, &e.alice)
            .unwrap();
    for ix in e.h.cpi_guard_instructions(&acct, &e.alice, true).unwrap() {
        e.h.execute(&ix).unwrap();
    }

    let cpi_set_close = ti::set_authority(
        &tok(),
        &acct,
        Some(&carol),
        AuthorityType::CloseAccount,
        &e.alice,
        &[],
    )
    .unwrap();
    let rep_set_close = exec_forwarded(&e, &fwd, &cpi_set_close);
    assert_eq!(
        code(&rep_set_close),
        Some(TokenError::CpiGuardSetAuthorityBlocked as u32),
        "setting CloseAccount authority via CPI must fail with error 46: {rep_set_close:?}"
    );

    let top_set_close = ti::set_authority(
        &tok(),
        &acct,
        Some(&carol),
        AuthorityType::CloseAccount,
        &e.alice,
        &[],
    )
    .unwrap();
    e.h.execute(&top_set_close).unwrap();
    let acct_before = e.h.inspect_account(&acct).unwrap();
    let unpacked = StateWithExtensions::<SplAccount>::unpack(&acct_before.data).unwrap();
    assert_eq!(Option::from(unpacked.base.close_authority), Some(carol));

    let cpi_clear_close = ti::set_authority(
        &tok(),
        &acct,
        None,
        AuthorityType::CloseAccount,
        &carol,
        &[],
    )
    .unwrap();
    let rep_clear = exec_forwarded(&e, &fwd, &cpi_clear_close);
    assert!(
        rep_clear.error.is_none(),
        "removing CloseAccount authority to None via CPI must succeed under CPI Guard: {:?}",
        rep_clear.error
    );
    let acct_after = e.h.inspect_account(&acct).unwrap();
    let unpacked_after = StateWithExtensions::<SplAccount>::unpack(&acct_after.data).unwrap();
    assert!(unpacked_after.base.close_authority.is_none());

    e.h.execute(&top_set_close).unwrap();

    let close_to_carol = ti::close_account(&tok(), &acct, &carol, &carol, &[]).unwrap();
    let rep_close_carol = exec_forwarded(&e, &fwd, &close_to_carol);
    assert_eq!(
        code(&rep_close_carol),
        Some(TokenError::CpiGuardCloseAccountBlocked as u32),
        "closing guarded account via CPI to non-owner must fail with error 44: {rep_close_carol:?}"
    );
    assert!(e.h.token_account(&acct).is_ok());

    let alice_lamports_before = e.h.inspect_account(&e.alice).map_or(0, |a| a.lamports);
    let acct_lamports = e.h.inspect_account(&acct).unwrap().lamports;
    let close_to_owner = ti::close_account(&tok(), &acct, &e.alice, &carol, &[]).unwrap();
    let rep_close_owner = exec_forwarded(&e, &fwd, &close_to_owner);
    assert!(
        rep_close_owner.error.is_none(),
        "closing guarded account via CPI returning lamports to owner must succeed: {:?}",
        rep_close_owner.error
    );
    assert!(e.h.token_account(&acct).is_err());
    assert_eq!(
        e.h.inspect_account(&e.alice).unwrap().lamports,
        alice_lamports_before + acct_lamports
    );
}

#[test]
fn forwarder_enforces_account_bounds_and_privilege_passthrough() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    let empty_ix = Instruction {
        program_id: fwd,
        accounts: vec![],
        data: vec![],
    };
    let rep_empty = e.h.execute_logged(&empty_ix);
    assert!(
        rep_empty
            .error
            .as_deref()
            .unwrap_or("")
            .contains("NotEnoughAccountKeys"),
        "forwarder with 0 accounts must fail with NotEnoughAccountKeys: {:?}",
        rep_empty.error
    );

    let too_many_ix = Instruction {
        program_id: fwd,
        accounts: (0..34)
            .map(|i| AccountMeta::new_readonly(derive_address(&format!("k{i}")), false))
            .collect(),
        data: vec![],
    };
    let rep_too_many = e.h.execute_logged(&too_many_ix);
    assert!(
        rep_too_many
            .error
            .as_deref()
            .unwrap_or("")
            .contains("InvalidArgument"),
        "forwarder with >32 forwarded accounts must fail with InvalidArgument: {:?}",
        rep_too_many.error
    );

    e.h.execute(&ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 200).unwrap())
        .unwrap();
    let tracked = [("a", e.a), ("b", e.b), ("mint", e.mint)];
    let snap_before = e.h.raw_snapshot(&tracked);

    let transfer_ix =
        e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &carol, 50, 6)
            .unwrap();

    let mut no_signer = forward_instruction(&fwd, &transfer_ix);
    for meta in &mut no_signer.accounts {
        if meta.pubkey == carol {
            meta.is_signer = false;
        }
    }
    let rep_no_signer = e.h.execute_logged(&no_signer);
    assert!(
        rep_no_signer
            .error
            .as_deref()
            .unwrap_or("")
            .contains("MissingRequiredSignature"),
        "demoting signer privilege must fail across CPI: {:?}",
        rep_no_signer.error
    );
    assert_eq!(e.h.raw_snapshot(&tracked), snap_before);

    let mut ro_src = forward_instruction(&fwd, &transfer_ix);
    for meta in &mut ro_src.accounts {
        if meta.pubkey == e.a {
            meta.is_writable = false;
        }
    }
    let rep_ro_src = e.h.execute_logged(&ro_src);
    assert!(
        rep_ro_src.error.is_some(),
        "demoting source writable privilege must fail across CPI"
    );
    assert_eq!(e.h.raw_snapshot(&tracked), snap_before);

    let mut ro_dst = forward_instruction(&fwd, &transfer_ix);
    for meta in &mut ro_dst.accounts {
        if meta.pubkey == e.b {
            meta.is_writable = false;
        }
    }
    let rep_ro_dst = e.h.execute_logged(&ro_dst);
    assert!(
        rep_ro_dst.error.is_some(),
        "demoting destination writable privilege must fail across CPI"
    );
    assert_eq!(e.h.raw_snapshot(&tracked), snap_before);
}

#[test]
fn multi_instruction_cpi_guard_failure_rolls_back_earlier_cpi_transfer_atomically() {
    let (e, fwd) = setup_guarded();
    let carol = derive_address("carol");

    e.h.execute(&ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 200).unwrap())
        .unwrap();
    let tracked = [
        ("payer", e.h.payer()),
        ("a", e.a),
        ("b", e.b),
        ("mint", e.mint),
    ];
    let snap_before = e.h.raw_snapshot(&tracked);

    let ok_cpi = forward_instruction(
        &fwd,
        &e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &carol, 100, 6)
            .unwrap(),
    );
    let blocked_cpi = forward_instruction(
        &fwd,
        &e.h.transfer_checked_ix(&e.a, &e.mint, &e.b, &e.alice, 50, 6)
            .unwrap(),
    );
    let rep = e.h.execute_transaction_logged(&[ok_cpi, blocked_cpi]);

    let blocked_code = format!("Custom({})", TokenError::CpiGuardTransferBlocked as u32);
    assert!(
        rep.error.as_deref().unwrap_or("").contains(&blocked_code),
        "second CPI transfer must fail with {blocked_code}: {rep:?}"
    );
    assert_eq!(e.amount(&e.a), 1_000);
    assert_eq!(e.amount(&e.b), 0);
    assert_eq!(e.h.token_account(&e.a).unwrap().delegated_amount, 200);
    assert_eq!(
        e.h.raw_snapshot(&tracked),
        snap_before,
        "failed multi-instruction CPI transaction must roll back earlier delegate CPI transfer byte-for-byte"
    );
}
