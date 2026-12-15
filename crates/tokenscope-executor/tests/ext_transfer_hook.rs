//! Transfer hooks against the real Token-2022 program and the demo hook program
//! (`programs/demo-hook`, built by `scripts/build-programs.sh`).
//!
//! Hook semantics checked against the Solana docs ("Transfer Hook Integration Guide"): a hook is not
//! optional at the account level; every transfer needs the hook program, the `ExtraAccountMetaList`
//! PDA and the extra accounts; missing accounts fail on-chain with no fallback; the token program
//! sets `TransferHookAccount.transferring` only during its CPI so direct `Execute` calls are
//! rejected by a well-written hook.

mod common;

use common::*;
use solana_instruction::{AccountMeta, Instruction};
use spl_token_2022_interface::{extension::pausable, instruction as ti};
use tokenscope_executor::{
    ExecReport, HookFixture, MintExt, MintPlan, demo_hook_program_id, derive_address,
};

const HOOK_REJECTED: u32 = 100;
const HOOK_NOT_TRANSFERRING: u32 = 101;
/// Observed code when an extra account required by the validation list is absent or replaced
/// (an account-resolution error from the interface crates; the runtime logs "Error: Unknown").
const ACCOUNT_RESOLUTION: u32 = 0xa261_c2c0;

struct Hooked {
    e: Env,
    hook: HookFixture,
}

fn hooked(extra: Vec<MintExt>) -> Hooked {
    let mut exts = vec![MintExt::TransferHook {
        program_id: demo_hook_program_id(),
    }];
    exts.extend(extra);
    let mut e = env(&MintPlan::new(6, exts));
    e.h.mint_to(&e.mint, &e.a, 1_000).unwrap();
    let hook =
        e.h.install_demo_hook(&fixture_bytes("demo_hook.so"), &e.mint)
            .unwrap();
    Hooked { e, hook }
}

impl Hooked {
    /// A transfer carrying the listed extra accounts (0 = counter, 1 = validation PDA, 2 = program).
    fn transfer(&self, amount: u64, keep: &[usize]) -> ExecReport {
        let mut ix = self
            .e
            .h
            .transfer_checked_ix(&self.e.a, &self.e.mint, &self.e.b, &self.e.alice, amount, 6)
            .unwrap();
        let extras = self.e.h.resolve_hook_extra_accounts(&self.hook).unwrap();
        ix.accounts.extend(keep.iter().map(|&i| extras[i].clone()));
        self.e.h.execute_logged(&ix)
    }

    fn state(&self) -> (u64, u64, u64) {
        (
            self.e.amount(&self.e.a),
            self.e.amount(&self.e.b),
            self.e.h.hook_counter(&self.hook).unwrap().invocations,
        )
    }
}

#[test]
fn transfer_with_all_required_accounts_invokes_the_hook() {
    let t = hooked(vec![]);
    assert_eq!(t.transfer(10, &[0, 1, 2]).error, None);
    let c = t.e.h.hook_counter(&t.hook).unwrap();
    assert_eq!((c.invocations, c.last_amount, c.reject), (1, 10, false));
    assert_eq!((t.e.amount(&t.e.a), t.e.amount(&t.e.b)), (990, 10));
    assert_eq!(t.transfer(25, &[0, 1, 2]).error, None);
    assert_eq!(t.state(), (965, 35, 2));
}

#[test]
fn the_hook_is_not_optional_a_plain_transfer_fails() {
    let t = hooked(vec![]);
    let before = t.state();
    let rep = t.transfer(10, &[]);
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(NotEnoughAccountKeys)"),
        "{rep:?}"
    );
    assert_eq!(before, t.state(), "no fallback transfer happened");
}

#[test]
fn missing_or_substituted_extra_accounts_fail_atomically() {
    let t = hooked(vec![]);
    let before = t.state();

    let no_counter = t.transfer(10, &[1, 2]);
    assert_eq!(
        code(&no_counter),
        Some(ACCOUNT_RESOLUTION),
        "{no_counter:?}"
    );
    let no_validation = t.transfer(10, &[0, 2]);
    assert_eq!(
        no_validation.error.as_deref(),
        Some("Failure(NotEnoughAccountKeys)"),
        "{no_validation:?}"
    );
    let no_program = t.transfer(10, &[0, 1]);
    assert_eq!(
        no_program.error.as_deref(),
        Some("Failure(NotEnoughAccountKeys)"),
        "{no_program:?}"
    );

    // A same-shaped decoy counter owned by the hook program is not the account the list requires.
    let decoy =
        t.e.h
            .create_owned_account("decoy", 17, &demo_hook_program_id())
            .unwrap();
    let mut ix =
        t.e.h
            .transfer_checked_ix(&t.e.a, &t.e.mint, &t.e.b, &t.e.alice, 10, 6)
            .unwrap();
    let extras = t.e.h.hook_extra_accounts(&t.hook);
    ix.accounts.extend([
        AccountMeta::new(decoy, false),
        extras[1].clone(),
        extras[2].clone(),
    ]);
    let rep = t.e.h.execute_logged(&ix);
    assert_eq!(code(&rep), Some(ACCOUNT_RESOLUTION), "{rep:?}");

    assert_eq!(
        before,
        t.state(),
        "every rejected transfer left balances and the counter unchanged"
    );
}

#[test]
fn hook_rejection_fails_the_transfer_atomically() {
    let t = hooked(vec![]);
    assert_eq!(t.transfer(10, &[0, 1, 2]).error, None);
    t.e.h.set_hook_reject(&t.hook, true).unwrap();
    let before = t.state();
    let rep = t.transfer(10, &[0, 1, 2]);
    assert_eq!(code(&rep), Some(HOOK_REJECTED), "{rep:?}");
    assert_eq!(
        before,
        t.state(),
        "balances and counter unchanged after the hook rejected"
    );
    t.e.h.set_hook_reject(&t.hook, false).unwrap();
    assert_eq!(
        t.transfer(10, &[0, 1, 2]).error,
        None,
        "works again once the hook accepts"
    );
    assert_eq!(t.state(), (980, 20, 2));
}

#[test]
fn direct_execute_outside_a_transfer_is_rejected_by_the_hook() {
    let t = hooked(vec![]);
    let rep = t.e.h.execute_logged(
        &t.e.h
            .direct_execute_ix(&t.hook, &t.e.a, &t.e.mint, &t.e.b, &t.e.alice, 5),
    );
    assert_eq!(code(&rep), Some(HOOK_NOT_TRANSFERRING), "{rep:?}");
    assert_eq!(t.e.h.hook_counter(&t.hook).unwrap().invocations, 0);
}

#[test]
fn hook_combined_with_transfer_fee_charges_the_fee_and_invokes_the_hook() {
    let t = hooked(vec![MintExt::TransferFee {
        basis_points: 200,
        maximum_fee: u64::MAX,
    }]);
    assert_eq!(t.transfer(500, &[0, 1, 2]).error, None);
    assert_eq!((t.e.amount(&t.e.a), t.e.amount(&t.e.b)), (500, 490));
    assert_eq!(t.e.h.token_account(&t.e.b).unwrap().withheld, Some(10));
    assert_eq!(
        t.e.h.hook_counter(&t.hook).unwrap().last_amount,
        500,
        "the hook sees the nominal amount"
    );
}

#[test]
fn pause_blocks_the_transfer_before_the_hook_runs_and_mint_to_never_invokes_it() {
    let t = hooked(vec![MintExt::Pausable]);
    let p = t.e.h.payer();
    t.e.h
        .execute(&pausable::instruction::pause(&tok(), &t.e.mint, &p, &[]).unwrap())
        .unwrap();
    let before = t.state();
    let rep = t.transfer(10, &[0, 1, 2]);
    assert_eq!(code(&rep), Some(PAUSED), "{rep:?}");
    assert_eq!(before, t.state(), "hook was not invoked and nothing moved");

    t.e.h
        .execute(&pausable::instruction::resume(&tok(), &t.e.mint, &p, &[]).unwrap())
        .unwrap();
    t.e.h
        .execute(&ti::mint_to(&tok(), &t.e.mint, &t.e.a, &p, &[], 1).unwrap())
        .unwrap();
    assert_eq!(
        t.e.h.hook_counter(&t.hook).unwrap().invocations,
        0,
        "minting does not call the hook"
    );
}

#[test]
fn hook_program_that_is_not_installed_fails_the_transfer() {
    let e = env(&MintPlan::new(
        6,
        vec![MintExt::TransferHook {
            program_id: derive_address("not-loaded"),
        }],
    ));
    e.h.mint_to(&e.mint, &e.a, 100).unwrap();
    let rep = e.transfer(&e.a, &e.b, &e.alice, 10);
    assert!(rep.error.is_some(), "{rep:?}");
    assert_eq!((e.amount(&e.a), e.amount(&e.b)), (100, 0));
}

#[test]
fn authorized_list_update_changes_resolved_counter_and_rejects_stale_accounts() {
    let t = hooked(vec![]);
    let new_counter =
        t.e.h
            .create_owned_account("replacement-counter", 17, &t.hook.program_id)
            .unwrap();
    let stale = t.e.h.hook_extra_accounts(&t.hook);
    let mut data = vec![157, 105, 42, 146, 102, 85, 241, 174];
    data.extend_from_slice(&[1, 0, 0, 0, 0]);
    data.extend_from_slice(new_counter.as_ref());
    data.extend_from_slice(&[0, 1]);
    let update = |authority| Instruction {
        program_id: t.hook.program_id,
        accounts: vec![
            AccountMeta::new(t.hook.validation, false),
            AccountMeta::new_readonly(t.e.mint, false),
            AccountMeta::new_readonly(authority, true),
        ],
        data: data.clone(),
    };
    let original_validation = t.e.h.raw_account(&t.hook.validation).unwrap().data;
    assert_eq!(
        t.e.h.execute_logged(&update(t.e.alice)).error.as_deref(),
        Some("Failure(MissingRequiredSignature)"),
    );
    assert_eq!(
        t.e.h.raw_account(&t.hook.validation).unwrap().data,
        original_validation
    );
    t.e.h.execute(&update(t.e.h.payer())).unwrap();

    let resolved = t.e.h.resolve_hook_extra_accounts(&t.hook).unwrap();
    assert_eq!(resolved[0], AccountMeta::new(new_counter, false));
    let transfer = |extras: Vec<AccountMeta>| {
        let mut ix =
            t.e.h
                .transfer_checked_ix(&t.e.a, &t.e.mint, &t.e.b, &t.e.alice, 10, 6)
                .unwrap();
        ix.accounts.extend(extras);
        t.e.h.execute_logged(&ix)
    };
    let before = t.state();
    assert_eq!(code(&transfer(stale)), Some(ACCOUNT_RESOLUTION));
    assert_eq!(t.state(), before);
    assert!(transfer(resolved).error.is_none());
    assert_eq!(t.e.amount(&t.e.b), 10);
    let new_fixture = HookFixture {
        counter: new_counter,
        ..t.hook
    };
    assert_eq!(t.e.h.hook_counter(&new_fixture).unwrap().invocations, 1);
    assert_eq!(t.e.h.hook_counter(&t.hook).unwrap().invocations, 0);
}

#[test]
fn updated_list_resolves_literal_seed_pda_in_the_runtime() {
    let t = hooked(vec![]);
    let seed = b"pda-counter";
    let (counter, _) = solana_pubkey::Pubkey::find_program_address(&[seed], &t.hook.program_id);
    t.e.h
        .create_owned_account_at(&counter, 17, &t.hook.program_id)
        .unwrap();
    let mut data = vec![157, 105, 42, 146, 102, 85, 241, 174];
    data.extend_from_slice(&[1, 0, 0, 0, 1]);
    let mut config = [0u8; 32];
    config[0] = 1;
    config[1] = seed.len() as u8;
    config[2..2 + seed.len()].copy_from_slice(seed);
    data.extend_from_slice(&config);
    data.extend_from_slice(&[0, 1]);
    let mut update = Instruction {
        program_id: t.hook.program_id,
        accounts: vec![
            AccountMeta::new(t.hook.validation, false),
            AccountMeta::new_readonly(t.e.mint, false),
            AccountMeta::new_readonly(t.e.h.payer(), true),
        ],
        data,
    };

    let original_validation = t.e.h.raw_account(&t.hook.validation).unwrap().data;
    update.data[14] = 31;
    assert!(t.e.h.execute(&update).is_err());
    assert_eq!(
        t.e.h.raw_account(&t.hook.validation).unwrap().data,
        original_validation
    );
    update.data[14] = seed.len() as u8;
    t.e.h.execute(&update).unwrap();

    assert_eq!(
        t.e.h.resolve_hook_extra_accounts(&t.hook).unwrap()[0],
        AccountMeta::new(counter, false),
    );
    assert_eq!(t.transfer(15, &[0, 1, 2]).error, None);
    let new_fixture = HookFixture { counter, ..t.hook };
    assert_eq!(t.e.h.hook_counter(&new_fixture).unwrap().last_amount, 15);
}

// ---- X06 declared account-resolution layouts ------------------------------------------------
//
// Supported by the fixture and evidenced in the runtime: (1) one writable static counter and
// (2) one writable counter that is a hook-program PDA from a single literal seed. Every other
// layout is classified unsupported and is not resolved. The hook is the checked-in demo hook.

use tokenscope_executor::HookAccountLayout;

const UPDATE_DISCRIMINATOR: [u8; 8] = [157, 105, 42, 146, 102, 85, 241, 174];

/// Switch the validation list to a literal-seed PDA counter and return the counter address.
fn use_literal_seed_layout(t: &Hooked, seed: &[u8]) -> solana_pubkey::Pubkey {
    let (counter, _) = solana_pubkey::Pubkey::find_program_address(&[seed], &t.hook.program_id);
    t.e.h
        .create_owned_account_at(&counter, 17, &t.hook.program_id)
        .unwrap();
    let mut data = UPDATE_DISCRIMINATOR.to_vec();
    data.extend_from_slice(&[1, 0, 0, 0, 1]);
    let mut config = [0u8; 32];
    config[0] = 1;
    config[1] = seed.len() as u8;
    config[2..2 + seed.len()].copy_from_slice(seed);
    data.extend_from_slice(&config);
    data.extend_from_slice(&[0, 1]);
    t.e.h
        .execute(&Instruction {
            program_id: t.hook.program_id,
            accounts: vec![
                AccountMeta::new(t.hook.validation, false),
                AccountMeta::new_readonly(t.e.mint, false),
                AccountMeta::new_readonly(t.e.h.payer(), true),
            ],
            data,
        })
        .unwrap();
    counter
}

/// Exercise one supported layout: transfers invoke the hook and accumulate, and a hook
/// rejection rolls back balances and the counter, after which the next transfer works.
fn exercise_layout(t: &Hooked, counter_fixture: &HookFixture) {
    let counter = |t: &Hooked| t.e.h.hook_counter(counter_fixture).unwrap();
    assert_eq!(t.transfer(10, &[0, 1, 2]).error, None);
    assert_eq!(t.transfer(25, &[0, 1, 2]).error, None);
    assert_eq!((counter(t).invocations, counter(t).last_amount), (2, 25));
    let balances = (t.e.amount(&t.e.a), t.e.amount(&t.e.b));

    t.e.h.set_hook_reject(counter_fixture, true).unwrap();
    let before = (balances, counter(t).invocations);
    let rep = t.transfer(7, &[0, 1, 2]);
    assert_eq!(code(&rep), Some(HOOK_REJECTED), "{rep:?}");
    assert_eq!(
        (
            (t.e.amount(&t.e.a), t.e.amount(&t.e.b)),
            counter(t).invocations
        ),
        before,
        "rollback leaves balances and counter unchanged"
    );
    t.e.h.set_hook_reject(counter_fixture, false).unwrap();
    assert_eq!(t.transfer(7, &[0, 1, 2]).error, None);
    assert_eq!(counter(t).invocations, 3);
    assert_eq!(t.e.amount(&t.e.b), 42);
}

#[test]
fn x06_static_counter_layout_resolves_accumulates_and_rolls_back() {
    let t = hooked(vec![]);
    assert_eq!(
        t.e.h.hook_account_layout(&t.hook).unwrap(),
        HookAccountLayout::StaticAddress {
            address: t.hook.counter
        }
    );
    exercise_layout(&t, &t.hook);
}

#[test]
fn x06_literal_seed_pda_layout_resolves_accumulates_and_rolls_back() {
    let t = hooked(vec![]);
    let counter = use_literal_seed_layout(&t, b"pda-counter");
    assert_eq!(
        t.e.h.hook_account_layout(&t.hook).unwrap(),
        HookAccountLayout::LiteralSeedPda { seed_len: 11 }
    );
    let fixture = HookFixture { counter, ..t.hook };
    exercise_layout(&t, &fixture);
    // The original static counter was never invoked after the switch.
    assert_eq!(t.e.h.hook_counter(&t.hook).unwrap().invocations, 0);
}

#[test]
fn x06_other_layouts_are_unsupported_and_a_transfer_against_them_changes_nothing() {
    let t = hooked(vec![]);
    let original = t.e.h.raw_account(&t.hook.validation).unwrap().data;
    let entry = |disc: u8, config: [u8; 32], flags: [u8; 2]| {
        let mut data = original.clone();
        data[16] = disc;
        data[17..49].copy_from_slice(&config);
        data[49..].copy_from_slice(&flags);
        data
    };
    let seed_config = |tag: u8| {
        let mut config = [0u8; 32];
        config[0] = tag;
        config[1] = 4;
        config
    };
    let variants = [
        ("instruction-data seed", entry(1, seed_config(2), [0, 1])),
        ("account-key seed", entry(1, seed_config(3), [0, 1])),
        ("account-data seed", entry(1, seed_config(4), [0, 1])),
        ("external-program PDA", entry(128, seed_config(1), [0, 1])),
        ("unknown discriminator", entry(7, [0; 32], [0, 1])),
        ("read-only counter", entry(0, [9; 32], [0, 0])),
        ("signer counter", entry(0, [9; 32], [1, 1])),
    ];
    let state = || t.state();
    let before = state();
    for (name, data) in variants {
        t.e.h
            .set_account(&t.hook.validation, &t.hook.program_id, &data, None, false);
        let layout = t.e.h.hook_account_layout(&t.hook).unwrap();
        assert!(
            matches!(layout, HookAccountLayout::Unsupported { .. }),
            "{name}: {layout:?}"
        );
        assert!(
            t.e.h.resolve_hook_extra_accounts(&t.hook).is_err(),
            "{name}: the fixture must not resolve it"
        );
        // Carrying the fixture's original accounts does not satisfy the list.
        let mut ix =
            t.e.h
                .transfer_checked_ix(&t.e.a, &t.e.mint, &t.e.b, &t.e.alice, 5, 6)
                .unwrap();
        ix.accounts.extend(t.e.h.hook_extra_accounts(&t.hook));
        let rep = t.e.h.execute_logged(&ix);
        assert!(rep.error.is_some(), "{name}: {rep:?}");
        assert_eq!(state(), before, "{name}: rejected transfer changed state");
    }

    // A malformed list (wrong length) is an error, not an unsupported layout.
    t.e.h.set_account(
        &t.hook.validation,
        &t.hook.program_id,
        &original[..20],
        None,
        false,
    );
    assert!(t.e.h.hook_account_layout(&t.hook).is_err());

    // Control: restoring the supported list makes the same transfer succeed.
    t.e.h.set_account(
        &t.hook.validation,
        &t.hook.program_id,
        &original,
        None,
        false,
    );
    assert!(matches!(
        t.e.h.hook_account_layout(&t.hook).unwrap(),
        HookAccountLayout::StaticAddress { .. }
    ));
    assert_eq!(t.transfer(5, &[0, 1, 2]).error, None);
}
