//! `DefaultAccountState` against the real Token-2022 program.

mod common;

use common::*;
use spl_token_2022_interface::{
    extension::default_account_state, instruction as ti, state::AccountState,
};
use tokenscope_executor::{MintExt, MintPlan};

fn frozen_plan() -> MintPlan {
    MintPlan::new(6, vec![MintExt::DefaultAccountState { frozen: true }])
}

#[test]
fn frozen_default_creates_frozen_accounts_and_blocks_minting_atomically() {
    let e = env(&frozen_plan());
    assert!(e.h.token_account(&e.a).unwrap().frozen && e.h.token_account(&e.b).unwrap().frozen);
    let p = e.h.payer();
    let rep =
        e.h.execute_logged(&ti::mint_to(&tok(), &e.mint, &e.a, &p, &[], 5).unwrap());
    assert_eq!(code(&rep), Some(FROZEN), "{rep:?}");
    assert_eq!(e.amount(&e.a), 0, "failed mint persisted nothing");
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), 0);
}

#[test]
fn initialized_default_is_the_control_and_creates_usable_accounts() {
    let e = env(&MintPlan::new(
        6,
        vec![MintExt::DefaultAccountState { frozen: false }],
    ));
    assert!(!e.h.token_account(&e.a).unwrap().frozen);
    e.h.mint_to(&e.mint, &e.a, 5).unwrap();
}

#[test]
fn only_the_freeze_authority_can_thaw() {
    let e = env(&frozen_plan());
    let by_owner =
        e.h.execute_logged(&ti::thaw_account(&tok(), &e.a, &e.mint, &e.alice, &[]).unwrap());
    assert_eq!(
        code(&by_owner),
        Some(OWNER_MISMATCH),
        "the account owner is not the freeze authority"
    );
    assert!(
        e.h.token_account(&e.a).unwrap().frozen,
        "still frozen after the rejected thaw"
    );
    e.h.execute(&e.h.freeze_ix(&e.a, &e.mint, false).unwrap())
        .unwrap();
    assert!(!e.h.token_account(&e.a).unwrap().frozen);
}

#[test]
fn transfers_need_both_accounts_thawed_and_failures_change_nothing() {
    let e = env(&frozen_plan());
    let thaw = |acct| {
        e.h.execute(&e.h.freeze_ix(acct, &e.mint, false).unwrap())
            .unwrap()
    };
    thaw(&e.a);
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();

    // Destination still frozen: rejected, nothing moves.
    let before = (
        e.amount(&e.a),
        e.amount(&e.b),
        e.h.mint_supply(&e.mint).unwrap(),
    );
    let rep = e.transfer(&e.a, &e.b, &e.alice, 10);
    assert_eq!(code(&rep), Some(FROZEN), "{rep:?}");
    assert!(log_contains(&rep, "frozen"));
    assert_eq!(
        before,
        (
            e.amount(&e.a),
            e.amount(&e.b),
            e.h.mint_supply(&e.mint).unwrap()
        )
    );
    assert!(e.h.token_account(&e.b).unwrap().frozen && !e.h.token_account(&e.a).unwrap().frozen);

    thaw(&e.b);
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 10)), None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (90, 10));
}

#[test]
fn updating_the_default_only_affects_accounts_created_afterwards() {
    let e = env(&frozen_plan());
    let p = e.h.payer();
    let update = default_account_state::instruction::update_default_account_state(
        &tok(),
        &e.mint,
        &p,
        &[],
        &AccountState::Initialized,
    )
    .unwrap();
    let rep = e.h.execute_logged(&update);
    assert_eq!(rep.error, None, "{rep:?}");
    let carol = tokenscope_executor::derive_address("carol");
    let c = e.h.create_token_account("c", &e.mint, &carol).unwrap();
    assert!(
        !e.h.token_account(&c).unwrap().frozen,
        "new account follows the updated default"
    );
    assert!(
        e.h.token_account(&e.a).unwrap().frozen,
        "existing accounts keep their state"
    );
}

#[test]
fn frozen_default_requires_a_freeze_authority() {
    let mut plan = frozen_plan();
    plan.freeze_authority = false;
    let err = tokenscope_executor::Harness::new()
        .create_mint_ext("m", &plan)
        .unwrap_err()
        .to_string();
    assert!(err.contains(&format!("Custom({CANNOT_FREEZE})")), "{err}");
}

// ---- X03 freeze and thaw lifecycle ------------------------------------------------------------

use solana_pubkey::Pubkey;
use spl_token_2022_interface::instruction::AuthorityType;
use tokenscope_executor::{ExecReport, derive_address};

fn freeze_by(e: &Env, account: &Pubkey, signer: &Pubkey) -> ExecReport {
    e.h.execute_logged(&ti::freeze_account(&tok(), account, &e.mint, signer, &[]).unwrap())
}

fn thaw_by(e: &Env, account: &Pubkey, signer: &Pubkey) -> ExecReport {
    e.h.execute_logged(&ti::thaw_account(&tok(), account, &e.mint, signer, &[]).unwrap())
}

fn set_freeze_authority(e: &Env, current: &Pubkey, new: Option<&Pubkey>) -> ExecReport {
    e.h.execute_logged(
        &ti::set_authority(
            &tok(),
            &e.mint,
            new,
            AuthorityType::FreezeAccount,
            current,
            &[],
        )
        .unwrap(),
    )
}

fn plain_env() -> Env {
    let e = env(&MintPlan::new(6, vec![]));
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();
    e
}

#[test]
fn x03_the_declared_freeze_authority_freezes_and_thaws_with_the_resulting_state() {
    let e = plain_env();
    let p = e.h.payer();
    assert_eq!(e.h.mint_freeze_authority(&e.mint).unwrap(), Some(p));

    // Allowed: the declared authority freezes. The account is frozen and cannot send or receive.
    assert_eq!(freeze_by(&e, &e.a, &p).error, None);
    assert!(e.h.token_account(&e.a).unwrap().frozen);
    let sent = e.transfer(&e.a, &e.b, &e.alice, 10);
    assert_eq!(code(&sent), Some(FROZEN), "{sent:?}");
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (100, 0));

    // Allowed: the same authority thaws. Transfers work again.
    assert_eq!(thaw_by(&e, &e.a, &p).error, None);
    assert!(!e.h.token_account(&e.a).unwrap().frozen);
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 10)), None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (90, 10));
}

#[test]
fn x03_a_signer_who_is_not_the_freeze_authority_is_denied_and_nothing_changes() {
    let e = plain_env();
    let p = e.h.payer();
    for stranger in [e.alice, e.bob] {
        let rep = freeze_by(&e, &e.a, &stranger);
        assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
        assert!(!e.h.token_account(&e.a).unwrap().frozen);
    }
    // Denied thaw leaves the frozen account frozen.
    freeze_by(&e, &e.b, &p);
    let rep = thaw_by(&e, &e.b, &e.bob);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert!(e.h.token_account(&e.b).unwrap().frozen);
    assert_eq!(e.amount(&e.a), 100);
}

#[test]
fn x03_freeze_authority_rotation_and_renunciation_move_the_power() {
    let e = plain_env();
    let (p, carol) = (e.h.payer(), derive_address("carol"));

    // Rotation: the old authority loses the power, the new one holds it.
    assert_eq!(set_freeze_authority(&e, &p, Some(&carol)).error, None);
    assert_eq!(e.h.mint_freeze_authority(&e.mint).unwrap(), Some(carol));
    assert_eq!(code(&freeze_by(&e, &e.a, &p)), Some(OWNER_MISMATCH));
    assert!(!e.h.token_account(&e.a).unwrap().frozen);
    assert_eq!(freeze_by(&e, &e.a, &carol).error, None);
    assert!(e.h.token_account(&e.a).unwrap().frozen);
    // A stranger cannot rotate it.
    let rep = set_freeze_authority(&e, &e.alice, Some(&e.alice));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(e.h.mint_freeze_authority(&e.mint).unwrap(), Some(carol));

    // Observed: after renunciation the runtime reports `MintCannotFreeze` (16), not
    // `NoAuthorityExists`. Renunciation is permanent: no one can thaw the account that is still frozen.
    assert_eq!(set_freeze_authority(&e, &carol, None).error, None);
    assert_eq!(e.h.mint_freeze_authority(&e.mint).unwrap(), None);
    for signer in [carol, p] {
        let rep = thaw_by(&e, &e.a, &signer);
        assert_eq!(code(&rep), Some(CANNOT_FREEZE), "{rep:?}");
    }
    assert!(e.h.token_account(&e.a).unwrap().frozen, "stays frozen");
    let rep = freeze_by(&e, &e.b, &carol);
    assert_eq!(code(&rep), Some(CANNOT_FREEZE), "{rep:?}");
}

#[test]
fn x03_a_mint_created_without_a_freeze_authority_cannot_freeze() {
    let mut plan = MintPlan::new(6, vec![]);
    plan.freeze_authority = false;
    let e = env(&plan);
    assert_eq!(e.h.mint_freeze_authority(&e.mint).unwrap(), None);
    let rep = freeze_by(&e, &e.a, &e.h.payer());
    assert_eq!(code(&rep), Some(CANNOT_FREEZE), "{rep:?}");
    assert!(!e.h.token_account(&e.a).unwrap().frozen);
}

// ---- X04 DefaultAccountState compositions and authority updates -----------------------------

fn update_default_by(e: &Env, state: &AccountState, signer: &Pubkey) -> ExecReport {
    e.h.execute_logged(
        &default_account_state::instruction::update_default_account_state(
            &tok(),
            &e.mint,
            signer,
            &[],
            state,
        )
        .unwrap(),
    )
}

#[test]
fn x04_initialization_records_the_declared_default_and_accounts_follow_it() {
    for (frozen, state) in [
        (true, AccountState::Frozen),
        (false, AccountState::Initialized),
    ] {
        let e = env(&MintPlan::new(
            6,
            vec![MintExt::DefaultAccountState { frozen }],
        ));
        assert_eq!(
            e.h.mint_default_account_state(&e.mint).unwrap(),
            Some(state)
        );
        assert_eq!(e.h.token_account(&e.a).unwrap().frozen, frozen);
        assert_eq!(e.h.token_account(&e.b).unwrap().frozen, frozen);
    }
    // Control: a mint without the extension reports none and creates usable accounts.
    let plain = env(&MintPlan::new(6, vec![]));
    assert_eq!(
        plain.h.mint_default_account_state(&plain.mint).unwrap(),
        None
    );
    assert!(!plain.h.token_account(&plain.a).unwrap().frozen);
}

#[test]
fn x04_default_updates_follow_the_freeze_authority_through_rotation_and_renunciation() {
    let e = env(&frozen_plan());
    let (p, carol) = (e.h.payer(), derive_address("carol"));

    // Denied: a stranger cannot change the default, which stays frozen.
    let rep = update_default_by(&e, &AccountState::Initialized, &e.alice);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(
        e.h.mint_default_account_state(&e.mint).unwrap(),
        Some(AccountState::Frozen)
    );

    // Rotation moves the power over the default along with the freeze authority.
    assert_eq!(set_freeze_authority(&e, &p, Some(&carol)).error, None);
    let rep = update_default_by(&e, &AccountState::Initialized, &p);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "old authority: {rep:?}");
    assert_eq!(
        update_default_by(&e, &AccountState::Initialized, &carol).error,
        None
    );
    assert_eq!(
        e.h.mint_default_account_state(&e.mint).unwrap(),
        Some(AccountState::Initialized)
    );
    assert_eq!(
        update_default_by(&e, &AccountState::Frozen, &carol).error,
        None
    );

    // Existing accounts keep their state and the new authority thaws them.
    assert!(e.h.token_account(&e.a).unwrap().frozen);
    assert_eq!(thaw_by(&e, &e.a, &carol).error, None);
    assert!(!e.h.token_account(&e.a).unwrap().frozen);

    // Renunciation freezes the configuration: the default can no longer change.
    assert_eq!(set_freeze_authority(&e, &carol, None).error, None);
    let rep = update_default_by(&e, &AccountState::Initialized, &carol);
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!(
        e.h.mint_default_account_state(&e.mint).unwrap(),
        Some(AccountState::Frozen)
    );
    // Observed: a fresh account is still created frozen, and no one can thaw it.
    let dave = derive_address("dave");
    let d = e.h.create_token_account("d", &e.mint, &dave).unwrap();
    assert!(e.h.token_account(&d).unwrap().frozen);
    assert_eq!(code(&thaw_by(&e, &d, &carol)), Some(CANNOT_FREEZE));
}

#[test]
fn x04_an_uninitialized_default_is_rejected_and_changes_nothing() {
    let e = env(&frozen_plan());
    let rep = update_default_by(&e, &AccountState::Uninitialized, &e.h.payer());
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!(
        e.h.mint_default_account_state(&e.mint).unwrap(),
        Some(AccountState::Frozen)
    );
}

#[test]
fn x04_frozen_default_composes_with_transfer_fees_after_thaw() {
    let e = env(&MintPlan::new(
        6,
        vec![
            MintExt::DefaultAccountState { frozen: true },
            MintExt::TransferFee {
                basis_points: 200,
                maximum_fee: u64::MAX,
            },
        ],
    ));
    let p = e.h.payer();
    assert_eq!(thaw_by(&e, &e.a, &p).error, None);
    e.h.mint_to(&e.mint, &e.a, 1_000).unwrap();
    // The destination is still frozen: rejected, nothing moves and no fee is withheld.
    let rep = e.transfer(&e.a, &e.b, &e.alice, 500);
    assert_eq!(code(&rep), Some(FROZEN), "{rep:?}");
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (1_000, 0));
    assert_eq!(e.h.token_account(&e.b).unwrap().withheld, Some(0));
    assert_eq!(thaw_by(&e, &e.b, &p).error, None);
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 500)), None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (500, 490));
    assert_eq!(e.h.token_account(&e.b).unwrap().withheld, Some(10));
}

#[test]
fn x04_frozen_default_composes_with_pausable_and_both_gates_apply() {
    let e = env(&MintPlan::new(
        6,
        vec![
            MintExt::DefaultAccountState { frozen: true },
            MintExt::Pausable,
        ],
    ));
    let p = e.h.payer();
    for account in [e.a, e.b] {
        assert_eq!(thaw_by(&e, &account, &p).error, None);
    }
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();
    e.h.execute(
        &spl_token_2022_interface::extension::pausable::instruction::pause(
            &tok(),
            &e.mint,
            &p,
            &[],
        )
        .unwrap(),
    )
    .unwrap();
    // Thawed but paused: rejected for the pause, and thawing is still allowed while paused.
    let rep = e.transfer(&e.a, &e.b, &e.alice, 10);
    assert_eq!(code(&rep), Some(PAUSED), "{rep:?}");
    assert_eq!(freeze_by(&e, &e.b, &p).error, None);
    assert_eq!(thaw_by(&e, &e.b, &p).error, None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (100, 0));
}
