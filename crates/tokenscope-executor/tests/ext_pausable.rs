//! `Pausable` against the real Token-2022 program.

mod common;

use common::*;
use spl_token_2022_interface::{extension::pausable, instruction as ti};
use tokenscope_executor::{MintExt, MintPlan};

fn setup() -> Env {
    let e = env(&MintPlan::new(6, vec![MintExt::Pausable]));
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();
    e
}

fn pause(e: &Env, authority: &solana_pubkey::Pubkey) -> tokenscope_executor::ExecReport {
    e.h.execute_logged(&pausable::instruction::pause(&tok(), &e.mint, authority, &[]).unwrap())
}

fn resume(e: &Env, authority: &solana_pubkey::Pubkey) -> tokenscope_executor::ExecReport {
    e.h.execute_logged(&pausable::instruction::resume(&tok(), &e.mint, authority, &[]).unwrap())
}

#[test]
fn paused_mint_blocks_transfer_mint_and_burn_atomically() {
    let e = setup();
    let p = e.h.payer();
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(false));
    assert_eq!(pause(&e, &p).error, None);
    assert_eq!(
        e.h.mint_paused(&e.mint).unwrap(),
        Some(true),
        "flag decoded from mint data"
    );

    let state = |e: &Env| {
        (
            e.amount(&e.a),
            e.amount(&e.b),
            e.h.mint_supply(&e.mint).unwrap(),
        )
    };
    let before = state(&e);
    let t = e.transfer(&e.a, &e.b, &e.alice, 10);
    let m =
        e.h.execute_logged(&ti::mint_to(&tok(), &e.mint, &e.a, &p, &[], 1).unwrap());
    let b =
        e.h.execute_logged(&ti::burn(&tok(), &e.a, &e.mint, &e.alice, &[], 1).unwrap());
    for (name, rep) in [("transfer", &t), ("mint", &m), ("burn", &b)] {
        assert_eq!(code(rep), Some(PAUSED), "{name}: {rep:?}");
        assert!(log_contains(rep, "paused"), "{name}");
    }
    assert_eq!(
        before,
        state(&e),
        "no partial state change from any rejected operation"
    );
}

#[test]
fn resume_restores_operations() {
    let e = setup();
    let p = e.h.payer();
    pause(&e, &p);
    assert_eq!(resume(&e, &p).error, None);
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(false));
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 10)), None);
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (90, 10));
}

#[test]
fn only_the_pause_authority_can_pause_or_resume() {
    let e = setup();
    let p = e.h.payer();
    let rep = pause(&e, &e.alice);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(
        e.h.mint_paused(&e.mint).unwrap(),
        Some(false),
        "unauthorized pause changed nothing"
    );
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 1)), None);

    pause(&e, &p);
    let rep = resume(&e, &e.bob);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(
        e.h.mint_paused(&e.mint).unwrap(),
        Some(true),
        "unauthorized resume changed nothing"
    );
}

#[test]
fn pausing_is_idempotent_and_only_gates_value_movement() {
    // Observed behavior: pausing twice succeeds; approve and freeze are not gated by the pause.
    let e = setup();
    let p = e.h.payer();
    assert_eq!(pause(&e, &p).error, None);
    assert_eq!(pause(&e, &p).error, None);
    let carol = tokenscope_executor::derive_address("carol");
    let approve =
        e.h.execute_logged(&ti::approve(&tok(), &e.a, &carol, &e.alice, &[], 5).unwrap());
    assert_eq!(approve.error, None, "{approve:?}");
    assert_eq!(
        e.h.execute_logged(&e.h.freeze_ix(&e.b, &e.mint, true).unwrap())
            .error,
        None
    );
}

#[test]
fn pause_with_transfer_fees_keeps_withheld_fees_untouched() {
    let e = env(&MintPlan::new(
        6,
        vec![
            MintExt::Pausable,
            MintExt::TransferFee {
                basis_points: 200,
                maximum_fee: u64::MAX,
            },
        ],
    ));
    e.h.mint_to(&e.mint, &e.a, 1_000).unwrap();
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 500)), None);
    let withheld_before = e.h.token_account(&e.b).unwrap().withheld;
    assert_eq!(withheld_before, Some(10));
    pause(&e, &e.h.payer());
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 100)), Some(PAUSED));
    assert_eq!(e.h.token_account(&e.b).unwrap().withheld, withheld_before);
    assert_eq!(e.amount(&e.b), 490);
}

// ---- X05 pause-authority changes and operation gating ---------------------------------------

use spl_token_2022_interface::instruction::AuthorityType;
use tokenscope_executor::derive_address;

fn set_pause_authority(
    e: &Env,
    current: &solana_pubkey::Pubkey,
    new: Option<&solana_pubkey::Pubkey>,
) -> tokenscope_executor::ExecReport {
    e.h.execute_logged(
        &ti::set_authority(&tok(), &e.mint, new, AuthorityType::Pause, current, &[]).unwrap(),
    )
}

fn operations(e: &Env) -> [(&'static str, tokenscope_executor::ExecReport); 3] {
    let p = e.h.payer();
    [
        ("transfer", e.transfer(&e.a, &e.b, &e.alice, 1)),
        (
            "mint",
            e.h.execute_logged(&ti::mint_to(&tok(), &e.mint, &e.a, &p, &[], 1).unwrap()),
        ),
        (
            "burn",
            e.h.execute_logged(&ti::burn(&tok(), &e.a, &e.mint, &e.alice, &[], 1).unwrap()),
        ),
    ]
}

#[test]
fn x05_the_declared_pause_authority_is_decoded_and_gates_each_operation() {
    let e = setup();
    let p = e.h.payer();
    assert_eq!(e.h.mint_pause_authority(&e.mint).unwrap(), Some(Some(p)));
    // Control: a mint without the extension reports no pause configuration.
    let plain = env(&MintPlan::new(6, vec![]));
    assert_eq!(plain.h.mint_pause_authority(&plain.mint).unwrap(), None);

    // Allowed before the pause: all three operations succeed.
    for (name, rep) in operations(&e) {
        assert_eq!(rep.error, None, "{name}: {rep:?}");
    }
    let supply = e.h.mint_supply(&e.mint).unwrap();
    // After the pause: all three are rejected and the supply is unchanged.
    pause(&e, &p);
    for (name, rep) in operations(&e) {
        assert_eq!(code(&rep), Some(PAUSED), "{name}: {rep:?}");
    }
    assert_eq!(e.h.mint_supply(&e.mint).unwrap(), supply);
}

#[test]
fn x05_pause_authority_rotation_moves_the_power() {
    let e = setup();
    let (p, carol) = (e.h.payer(), derive_address("carol"));
    // A stranger cannot rotate it.
    let rep = set_pause_authority(&e, &e.alice, Some(&e.alice));
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "{rep:?}");
    assert_eq!(e.h.mint_pause_authority(&e.mint).unwrap(), Some(Some(p)));

    assert_eq!(set_pause_authority(&e, &p, Some(&carol)).error, None);
    assert_eq!(
        e.h.mint_pause_authority(&e.mint).unwrap(),
        Some(Some(carol))
    );
    let rep = pause(&e, &p);
    assert_eq!(code(&rep), Some(OWNER_MISMATCH), "old authority: {rep:?}");
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(false));
    assert_eq!(pause(&e, &carol).error, None);
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(true));
    // The old authority cannot resume either, and the new one can.
    assert_eq!(code(&resume(&e, &p)), Some(OWNER_MISMATCH));
    assert_eq!(resume(&e, &carol).error, None);
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 1)), None);
}

#[test]
fn x05_renouncing_the_pause_authority_freezes_the_current_state() {
    let e = setup();
    let p = e.h.payer();
    // Renounced while running: the mint can never be paused again.
    assert_eq!(set_pause_authority(&e, &p, None).error, None);
    assert_eq!(e.h.mint_pause_authority(&e.mint).unwrap(), Some(None));
    let rep = pause(&e, &p);
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(false));
    assert_eq!(code(&e.transfer(&e.a, &e.b, &e.alice, 1)), None);

    // Renounced while paused: permanently paused. Every operation stays rejected.
    let e = setup();
    pause(&e, &p);
    assert_eq!(set_pause_authority(&e, &p, None).error, None);
    let rep = resume(&e, &p);
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!(e.h.mint_paused(&e.mint).unwrap(), Some(true));
    for (name, rep) in operations(&e) {
        assert_eq!(code(&rep), Some(PAUSED), "{name}: {rep:?}");
    }
}

#[test]
fn x05_closing_an_empty_account_is_not_gated_by_the_pause() {
    // Observed: the pause gates transfer, mint and burn. Closing an empty account still works.
    let e = setup();
    pause(&e, &e.h.payer());
    let owner = derive_address("empty-owner");
    let c = e.h.create_token_account("c", &e.mint, &owner).unwrap();
    let rep =
        e.h.execute_logged(&ti::close_account(&tok(), &c, &owner, &owner, &[]).unwrap());
    assert_eq!(rep.error, None, "{rep:?}");
}
