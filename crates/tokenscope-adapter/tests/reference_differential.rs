//! Differential testing between the independent TokenReferenceModel and real Mollusk SVM execution.
//!
//! Asserts that state transitions predicted by the pure reference model agree with decoded
//! on-chain account data on real Solana VM execution.

use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    error::TokenError,
    instruction::{self as token_ix, AuthorityType},
};
use tokenscope_adapter::{EscrowAdapter, EscrowFlavor, default_program_dir};
use tokenscope_executor::{Harness, derive_address};
use tokenscope_model::{
    Action, MintExtension, MintSpec, ReferenceAuthorityKind, ReferenceError, Scenario, StepStatus,
    TokenReferenceModel, TransferFeeParams,
};

#[test]
fn differential_test_corrected_escrow_matches_reference_model() {
    let scenario = Scenario {
        schema_version: 1,
        name: "diff-corrected-test".into(),
        seed: 42,
        target: "demo-escrow-corrected".into(),
        mint: MintSpec {
            decimals: 2,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 250, // 2.5% fee
                maximum_fee: 100,
            }),
        },
        initial_balance: 10_000,
        extensions: vec![],
        actions: vec![
            Action::Deposit { amount: 1_000 },
            Action::Deposit { amount: 2_000 },
            Action::Withdraw,
        ],
    };

    let adapter = EscrowAdapter::new(EscrowFlavor::Corrected);
    let trace = adapter.run(&scenario).expect("run should succeed");

    let mut model = TokenReferenceModel::from_scenario(&scenario);

    assert_eq!(trace.steps.len(), 3);
    for step in &trace.steps {
        assert_eq!(step.status, StepStatus::Ok);
        let ref_snap = model
            .step(step.action, true)
            .expect("reference model step should succeed");

        assert_eq!(
            step.after.depositor_balance, ref_snap.depositor_balance,
            "depositor balance mismatch"
        );
        assert_eq!(
            step.after.vault_amount, ref_snap.vault_amount,
            "vault amount mismatch"
        );
        assert_eq!(
            step.after.vault_withheld, ref_snap.vault_withheld,
            "vault withheld fee mismatch"
        );
        assert_eq!(
            step.after.escrow_recorded, ref_snap.escrow_recorded,
            "escrow recorded balance mismatch"
        );
        assert_eq!(
            step.after.destination_balance, ref_snap.destination_balance,
            "destination balance mismatch"
        );
    }
}

#[test]
fn differential_test_vulnerable_escrow_diverges_from_reference_model() {
    let scenario = Scenario {
        schema_version: 1,
        name: "diff-vulnerable-test".into(),
        seed: 42,
        target: "demo-escrow-vulnerable".into(),
        mint: MintSpec {
            decimals: 2,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 250, // 2.5% fee
                maximum_fee: 100,
            }),
        },
        initial_balance: 10_000,
        extensions: vec![],
        actions: vec![Action::Deposit { amount: 1_000 }],
    };

    let adapter = EscrowAdapter::new(EscrowFlavor::Vulnerable);
    let trace = adapter.run(&scenario).expect("run should succeed");

    let mut model = TokenReferenceModel::from_scenario(&scenario);
    let ref_snap = model
        .step(Action::Deposit { amount: 1_000 }, true) // true = reference expected
        .expect("reference model step should succeed");

    let step = &trace.steps[0];
    assert_eq!(step.status, StepStatus::Ok);

    // Physical balances match the reference model
    assert_eq!(step.after.depositor_balance, ref_snap.depositor_balance);
    assert_eq!(step.after.vault_amount, ref_snap.vault_amount);
    assert_eq!(step.after.vault_withheld, ref_snap.vault_withheld);

    // BUT the recorded liability diverges: vulnerable recorded 1000, reference says 975
    assert_ne!(step.after.escrow_recorded, ref_snap.escrow_recorded);
    assert_eq!(step.after.escrow_recorded, 1_000);
    assert_eq!(ref_snap.escrow_recorded, 975);
}

#[test]
fn differential_test_freeze_and_atomicity_match_svm() {
    let scenario = Scenario {
        schema_version: 1,
        name: "diff-freeze-atomicity".into(),
        seed: 7,
        target: "demo-escrow-corrected".into(),
        mint: MintSpec {
            decimals: 0,
            transfer_fee: None,
        },
        initial_balance: 5_000,
        extensions: vec![],
        actions: vec![
            Action::FreezeDepositor,
            Action::Deposit { amount: 500 }, // should fail because frozen
            Action::ThawDepositor,
            Action::Deposit { amount: 500 }, // should succeed now
        ],
    };

    let adapter = EscrowAdapter::new(EscrowFlavor::Corrected);
    let trace = adapter.run(&scenario).expect("run should succeed");

    let mut model = TokenReferenceModel::from_scenario(&scenario);

    // Step 0: Freeze
    assert_eq!(trace.steps[0].status, StepStatus::Ok);
    let snap0 = model.step(trace.steps[0].action, true).unwrap();
    assert_eq!(
        trace.steps[0].after.depositor_frozen,
        snap0.depositor_frozen
    );
    assert!(snap0.depositor_frozen);

    // Step 1: Deposit while frozen -> failed on SVM
    assert!(matches!(trace.steps[1].status, StepStatus::Failed { .. }));
    let res = model.step(trace.steps[1].action, true);
    assert!(res.is_err());
    // Failure leaves state unchanged (atomic rollback)
    assert_eq!(trace.steps[1].after, trace.steps[1].before);
    assert_eq!(model.snapshot(), snap0);

    // Step 2: Thaw
    assert_eq!(trace.steps[2].status, StepStatus::Ok);
    let snap2 = model.step(trace.steps[2].action, true).unwrap();
    assert_eq!(
        trace.steps[2].after.depositor_frozen,
        snap2.depositor_frozen
    );
    assert!(!snap2.depositor_frozen);

    // Step 3: Deposit succeeds
    assert_eq!(trace.steps[3].status, StepStatus::Ok);
    let snap3 = model.step(trace.steps[3].action, true).unwrap();
    assert_eq!(trace.steps[3].after.vault_amount, snap3.vault_amount);
    assert_eq!(snap3.vault_amount, 500);
}

fn scenario_template(
    name: &str,
    mint: MintSpec,
    initial_balance: u64,
    extensions: Vec<MintExtension>,
    actions: Vec<Action>,
) -> Scenario {
    Scenario {
        schema_version: 1,
        name: name.into(),
        seed: 77,
        target: "demo-escrow-corrected".into(),
        mint,
        initial_balance,
        extensions,
        actions,
    }
}

fn assert_scenario_matches_reference(scenario: &Scenario, expected_ok: &[bool]) {
    let trace = EscrowAdapter::new(EscrowFlavor::Corrected)
        .run(scenario)
        .expect("scenario run should succeed");
    let mut model = TokenReferenceModel::from_scenario(scenario);

    assert_eq!(
        trace.initial,
        model.snapshot(),
        "initial snapshot mismatch for {}",
        scenario.name
    );
    assert_eq!(
        trace.steps.len(),
        expected_ok.len(),
        "step count mismatch for {}",
        scenario.name
    );

    for (step, &want_ok) in trace.steps.iter().zip(expected_ok.iter()) {
        let svm_ok = matches!(step.status, StepStatus::Ok);
        let ref_res = model.step(step.action, true);
        assert_eq!(
            svm_ok, want_ok,
            "{} step {} ({:?}) SVM status mismatch: {:?}",
            scenario.name, step.index, step.action, step.status
        );
        assert_eq!(
            ref_res.is_ok(),
            want_ok,
            "{} step {} ({:?}) reference status mismatch: {:?}",
            scenario.name,
            step.index,
            step.action,
            ref_res
        );
        assert_eq!(
            step.after,
            model.snapshot(),
            "{} step {} ({:?}) full snapshot mismatch",
            scenario.name,
            step.index,
            step.action
        );
        if !want_ok {
            assert_eq!(
                step.after, step.before,
                "{} step {} ({:?}) failed SVM step must roll back atomically",
                scenario.name, step.index, step.action
            );
        }
    }
}

#[test]
fn differential_fee_rounding_boundaries_and_two_epoch_schedule() {
    let mut h = Harness::new();
    let alice = derive_address("diff-fee-alice");
    let bob = derive_address("diff-fee-bob");

    // 1 bp fee with maximum_fee cap = 50 exercises 0, 1 @ 1 bp ceiling, exact divisor, and cap.
    let spec_1bp = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 1,
            maximum_fee: 50,
        }),
    };
    let mint = h.create_mint("diff-fee-1bp", &spec_1bp).unwrap();
    let src = h
        .create_token_account("diff-fee-1bp-src", &mint, &alice)
        .unwrap();
    let dst = h
        .create_token_account("diff-fee-1bp-dst", &mint, &bob)
        .unwrap();
    h.mint_to(&mint, &src, 2_000_000).unwrap();

    let mut model = TokenReferenceModel::from_scenario(&scenario_template(
        "diff-fee-1bp",
        spec_1bp,
        2_000_000,
        vec![],
        vec![],
    ));

    for (amount, expected_fee) in [
        (0u64, 0u64),
        (1, 1),
        (10_000, 1),
        (10_001, 2),
        (1_000_000, 50),
    ] {
        let before = h.token_account(&dst).unwrap();
        h.execute(
            &h.transfer_checked_ix(&src, &mint, &dst, &alice, amount, 6)
                .unwrap(),
        )
        .unwrap();
        let after = h.token_account(&dst).unwrap();
        let svm_net = after.amount - before.amount;
        let svm_fee = after.withheld.unwrap() - before.withheld.unwrap();
        let ref_fee = model.calculate_fee(amount);
        assert_eq!(ref_fee, expected_fee, "unexpected fee for amount {amount}");
        assert_eq!(svm_fee, ref_fee, "SVM/ref fee mismatch for amount {amount}");
        assert_eq!(
            svm_net,
            amount - ref_fee,
            "SVM/ref net mismatch for amount {amount}"
        );
    }

    // 10_000 bp (100% fee) with cap = 500.
    let spec_100pct = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 10_000,
            maximum_fee: 500,
        }),
    };
    let mint_full = h.create_mint("diff-fee-100pct", &spec_100pct).unwrap();
    let src_full = h
        .create_token_account("diff-fee-100pct-src", &mint_full, &alice)
        .unwrap();
    let dst_full = h
        .create_token_account("diff-fee-100pct-dst", &mint_full, &bob)
        .unwrap();
    h.mint_to(&mint_full, &src_full, 10_000).unwrap();
    let model_full = TokenReferenceModel::from_scenario(&scenario_template(
        "diff-fee-100pct",
        spec_100pct,
        10_000,
        vec![],
        vec![],
    ));

    for (amount, expected_fee) in [(0u64, 0u64), (1, 1), (250, 250), (1_000, 500)] {
        let before = h.token_account(&dst_full).unwrap();
        h.execute(
            &h.transfer_checked_ix(&src_full, &mint_full, &dst_full, &alice, amount, 6)
                .unwrap(),
        )
        .unwrap();
        let after = h.token_account(&dst_full).unwrap();
        let svm_fee = after.withheld.unwrap() - before.withheld.unwrap();
        let svm_net = after.amount - before.amount;
        let ref_fee = model_full.calculate_fee(amount);
        assert_eq!(ref_fee, expected_fee);
        assert_eq!(svm_fee, ref_fee);
        assert_eq!(svm_net, amount - ref_fee);
    }

    // 10_001 bp rejection: TokenError::TransferFeeExceedsMaximum (Custom(30)) vs reference model.
    assert_eq!(TokenError::TransferFeeExceedsMaximum as u32, 30);
    let rep_over = h.execute_logged(
        &h.set_transfer_fee_ix(&mint, &h.payer(), 10_001, 500)
            .unwrap(),
    );
    assert!(
        rep_over
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(30)"),
        "10_001 bps must fail with Custom(30): {:?}",
        rep_over.error
    );
    assert_eq!(
        model.set_transfer_fee("payer", 10_001, 500),
        Err(ReferenceError::TransferFeeExceedsMaximum {
            basis_points: 10_001
        })
    );

    // Valid SetTransferFee (500 bps, max 1_000) activates exactly 2 epochs later.
    h.execute(
        &h.set_transfer_fee_ix(&mint, &h.payer(), 500, 1_000)
            .unwrap(),
    )
    .unwrap();
    model.set_transfer_fee("payer", 500, 1_000).unwrap();

    for (epoch, expected_fee) in [(0u64, 1u64), (1, 1), (2, 500)] {
        h.warp_to_epoch(epoch);
        model.warp_to_epoch(epoch);
        let before = h.token_account(&dst).unwrap();
        h.execute(
            &h.transfer_checked_ix(&src, &mint, &dst, &alice, 10_000, 6)
                .unwrap(),
        )
        .unwrap();
        let after = h.token_account(&dst).unwrap();
        let svm_fee = after.withheld.unwrap() - before.withheld.unwrap();
        let svm_net = after.amount - before.amount;
        let ref_fee = model.calculate_fee(10_000);
        assert_eq!(ref_fee, expected_fee, "epoch {epoch} expected fee");
        assert_eq!(svm_fee, ref_fee, "epoch {epoch} SVM/ref fee mismatch");
        assert_eq!(
            svm_net,
            10_000 - ref_fee,
            "epoch {epoch} SVM/ref net mismatch"
        );
    }
}

#[test]
fn differential_withheld_fees_harvest_withdraw_and_supply_conservation() {
    let elf = std::fs::read(default_program_dir().join("demo_escrow_corrected.so"))
        .expect("demo_escrow_corrected.so must be built");
    let mut h = Harness::new();
    let program_id = derive_address("diff-withheld/program");
    h.load_program(&program_id, &elf);

    let token_program = spl_token_2022_interface::id();
    let initial_balance = 20_000u64;
    let spec = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 250, // 2.5%
            maximum_fee: 10_000,
        }),
    };
    let mut model = TokenReferenceModel::from_scenario(&scenario_template(
        "diff-withheld",
        spec,
        initial_balance,
        vec![],
        vec![],
    ));

    let mint = h.create_mint("diff-withheld-mint", &spec).unwrap();
    let state = h
        .create_owned_account("diff-withheld-state", 105, &program_id)
        .unwrap();
    let (authority, _bump) =
        Pubkey::find_program_address(&[b"escrow", state.as_ref()], &program_id);
    let depositor = derive_address("diff-withheld-depositor");
    let delegate = derive_address("diff-withheld-delegate");
    let attacker = derive_address("diff-withheld-attacker");
    let fee_owner = derive_address("diff-withheld-fee-owner");

    let source = h
        .create_token_account("diff-withheld-src", &mint, &depositor)
        .unwrap();
    let destination = h
        .create_token_account("diff-withheld-dst", &mint, &depositor)
        .unwrap();
    let delegate_dst = h
        .create_token_account("diff-withheld-del-dst", &mint, &delegate)
        .unwrap();
    let vault = h
        .create_token_account("diff-withheld-vault", &mint, &authority)
        .unwrap();
    let fee_recipient = h
        .create_token_account("diff-withheld-recipient", &mint, &fee_owner)
        .unwrap();
    h.mint_to(&mint, &source, initial_balance).unwrap();

    // Initialize escrow.
    h.execute(&Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(state, false),
            AccountMeta::new_readonly(depositor, true),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(vault, false),
        ],
        data: vec![0],
    })
    .unwrap();

    let deposit_ix = |amount: u64| {
        let mut data = vec![1];
        data.extend_from_slice(&amount.to_le_bytes());
        Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(depositor, true),
                AccountMeta::new(source, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(token_program, false),
            ],
            data,
        }
    };
    let withdraw_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(state, false),
            AccountMeta::new_readonly(depositor, true),
            AccountMeta::new(vault, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new_readonly(authority, false),
        ],
        data: vec![2],
    };

    let assert_parity = |label: &str, h: &Harness, model: &TokenReferenceModel| {
        let src_v = h.token_account(&source).unwrap();
        let vault_v = h.token_account(&vault).unwrap();
        let dst_v = h.token_account(&destination).unwrap();
        let del_v = h.token_account(&delegate_dst).unwrap();
        let fee_v = h.token_account(&fee_recipient).unwrap();
        let mint_w = h.mint_withheld(&mint).unwrap();
        let snap = model.snapshot();

        assert_eq!(src_v.amount, snap.depositor_balance, "{label}: depositor");
        assert_eq!(vault_v.amount, snap.vault_amount, "{label}: vault amount");
        assert_eq!(
            vault_v.withheld, snap.vault_withheld,
            "{label}: vault withheld"
        );
        assert_eq!(
            dst_v.amount, snap.destination_balance,
            "{label}: destination"
        );
        assert_eq!(
            del_v.amount,
            model.delegate_destination_balance(),
            "{label}: delegate destination"
        );
        assert_eq!(mint_w, model.mint_withheld(), "{label}: mint withheld");
        assert_eq!(
            fee_v.amount,
            model.fee_recipient_balance(),
            "{label}: fee recipient"
        );

        let svm_total = src_v.amount
            + vault_v.amount
            + dst_v.amount
            + del_v.amount
            + fee_v.amount
            + vault_v.withheld.unwrap_or(0)
            + dst_v.withheld.unwrap_or(0)
            + del_v.withheld.unwrap_or(0)
            + mint_w.unwrap_or(0);
        assert_eq!(svm_total, initial_balance, "{label}: SVM conservation");
        assert_eq!(
            model.total_accounted_supply(),
            initial_balance,
            "{label}: reference conservation"
        );
    };

    assert_parity("initial", &h, &model);

    // Deposit 4_000 (fee = 100, net = 3_900).
    h.execute(&deposit_ix(4_000)).unwrap();
    model.step(Action::Deposit { amount: 4_000 }, true).unwrap();
    assert_parity("after deposit 1", &h, &model);

    // Withdraw 3_900 (fee = ceil(3_900 * 250 / 10_000) = 98, net = 3_802).
    h.execute(&withdraw_ix).unwrap();
    model.step(Action::Withdraw, true).unwrap();
    assert_parity("after withdraw", &h, &model);

    // Second deposit 2_000 (fee = 50, net = 1_950) + delegate transfer 1_000 (fee = 25, net = 975).
    h.execute(&deposit_ix(2_000)).unwrap();
    model.step(Action::Deposit { amount: 2_000 }, true).unwrap();
    h.execute(
        &token_ix::approve(&token_program, &source, &delegate, &depositor, &[], 1_000).unwrap(),
    )
    .unwrap();
    model
        .step(Action::ApproveDelegate { amount: 1_000 }, true)
        .unwrap();
    h.execute(
        &h.transfer_checked_ix(&source, &mint, &delegate_dst, &delegate, 1_000, 6)
            .unwrap(),
    )
    .unwrap();
    model
        .step(Action::DelegateTransfer { amount: 1_000 }, true)
        .unwrap();
    assert_parity("after deposit 2 and delegate transfer", &h, &model);

    // Freeze the vault and harvest withheld fees across all recipient accounts (including frozen vault).
    h.execute(&h.freeze_ix(&vault, &mint, true).unwrap())
        .unwrap();
    model.freeze_account_by("payer", true, true).unwrap();
    h.execute(
        &h.harvest_withheld_to_mint_ix(&mint, &[&vault, &destination, &delegate_dst])
            .unwrap(),
    )
    .unwrap();
    let harvested = model.harvest_withheld_to_mint().unwrap();
    assert_eq!(harvested, 100 + 98 + 50 + 25);
    assert_eq!(h.token_account(&destination).unwrap().withheld, Some(0));
    assert_eq!(h.token_account(&delegate_dst).unwrap().withheld, Some(0));
    assert_parity("after harvest with frozen vault", &h, &model);

    // Unauthorized withdraw from mint fails on both SVM and reference model.
    let rep_unauth = h.execute_logged(
        &h.withdraw_withheld_from_mint_ix(&mint, &fee_recipient, &attacker)
            .unwrap(),
    );
    assert!(
        rep_unauth
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(4)"),
        "unauthorized withdraw must fail with Custom(4): {:?}",
        rep_unauth.error
    );
    assert_eq!(
        model.withdraw_withheld_from_mint("attacker"),
        Err(ReferenceError::Unauthorized)
    );
    assert_parity("after unauthorized withdraw", &h, &model);

    // Authorized withdraw moves all 273 withheld tokens into fee_recipient.
    h.execute(
        &h.withdraw_withheld_from_mint_ix(&mint, &fee_recipient, &h.payer())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(model.withdraw_withheld_from_mint("payer"), Ok(273));
    assert_parity("after authorized withdraw", &h, &model);
}

#[test]
fn differential_authority_rotation_renunciation_and_cpi_guard_owner_lock() {
    let h = Harness::new();
    let token = spl_token_2022_interface::id();
    let depositor = derive_address("diff-auth-depositor");
    let attacker = derive_address("diff-auth-attacker");
    let new_admin = derive_address("diff-auth-new-admin");
    let new_owner = derive_address("diff-auth-new-owner");

    let spec = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 200,
            maximum_fee: 5_000,
        }),
    };
    let mint = h.create_mint("diff-auth-mint", &spec).unwrap();
    let source = h
        .create_token_account("diff-auth-src", &mint, &depositor)
        .unwrap();
    let treasury = h
        .create_token_account("diff-auth-treasury", &mint, &new_admin)
        .unwrap();
    h.mint_to(&mint, &source, 10_000).unwrap();

    let mut model = TokenReferenceModel::from_scenario(&scenario_template(
        "diff-auth",
        spec,
        10_000,
        vec![],
        vec![],
    ));

    // TransferFeeConfig and WithheldWithdraw: unauthorized rotation -> authorized rotation ->
    // old authority rejected -> new authority succeeds -> renunciation -> NoAuthorityExists.
    for (svm_kind, ref_kind) in [
        (
            AuthorityType::TransferFeeConfig,
            ReferenceAuthorityKind::TransferFeeConfig,
        ),
        (
            AuthorityType::WithheldWithdraw,
            ReferenceAuthorityKind::WithheldWithdraw,
        ),
    ] {
        let rep_bad = h.execute_logged(
            &token_ix::set_authority(
                &token,
                &mint,
                Some(&attacker),
                svm_kind.clone(),
                &attacker,
                &[],
            )
            .unwrap(),
        );
        assert!(
            rep_bad.error.as_deref().unwrap_or("").contains("Custom(4)"),
            "unauthorized rotation must fail with Custom(4): {:?}",
            rep_bad.error
        );
        assert_eq!(
            model.set_authority(ref_kind, "attacker", Some("attacker")),
            Err(ReferenceError::Unauthorized)
        );

        h.execute(
            &token_ix::set_authority(&token, &mint, Some(&new_admin), svm_kind, &h.payer(), &[])
                .unwrap(),
        )
        .unwrap();
        model
            .set_authority(ref_kind, "payer", Some("new_admin"))
            .unwrap();
    }

    // Old authority fails on SetTransferFee and WithdrawWithheld; new authority succeeds.
    let rep_old_fee = h.execute_logged(
        &h.set_transfer_fee_ix(&mint, &h.payer(), 400, 5_000)
            .unwrap(),
    );
    assert!(
        rep_old_fee
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(4)")
    );
    assert_eq!(
        model.set_transfer_fee("payer", 400, 5_000),
        Err(ReferenceError::Unauthorized)
    );
    h.execute(
        &h.set_transfer_fee_ix(&mint, &new_admin, 400, 5_000)
            .unwrap(),
    )
    .unwrap();
    model.set_transfer_fee("new_admin", 400, 5_000).unwrap();

    let rep_old_withdraw = h.execute_logged(
        &h.withdraw_withheld_from_mint_ix(&mint, &treasury, &h.payer())
            .unwrap(),
    );
    assert!(
        rep_old_withdraw
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(4)")
    );
    assert_eq!(
        model.withdraw_withheld_from_mint("payer"),
        Err(ReferenceError::Unauthorized)
    );
    h.execute(
        &h.withdraw_withheld_from_mint_ix(&mint, &treasury, &new_admin)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(model.withdraw_withheld_from_mint("new_admin"), Ok(0));

    // Renounce both authorities -> TokenError::NoAuthorityExists (Custom(29)) vs NoAuthorityExists.
    assert_eq!(TokenError::NoAuthorityExists as u32, 29);
    for (svm_kind, ref_kind) in [
        (
            AuthorityType::TransferFeeConfig,
            ReferenceAuthorityKind::TransferFeeConfig,
        ),
        (
            AuthorityType::WithheldWithdraw,
            ReferenceAuthorityKind::WithheldWithdraw,
        ),
    ] {
        h.execute(
            &token_ix::set_authority(&token, &mint, None, svm_kind, &new_admin, &[]).unwrap(),
        )
        .unwrap();
        model.set_authority(ref_kind, "new_admin", None).unwrap();
    }

    let rep_no_fee = h.execute_logged(
        &h.set_transfer_fee_ix(&mint, &new_admin, 300, 5_000)
            .unwrap(),
    );
    assert!(
        rep_no_fee
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(29)"),
        "renounced TransferFeeConfig must fail with Custom(29): {:?}",
        rep_no_fee.error
    );
    assert_eq!(
        model.set_transfer_fee("new_admin", 300, 5_000),
        Err(ReferenceError::NoAuthorityExists)
    );

    let rep_no_withdraw = h.execute_logged(
        &h.withdraw_withheld_from_mint_ix(&mint, &treasury, &new_admin)
            .unwrap(),
    );
    assert!(
        rep_no_withdraw
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(29)"),
        "renounced WithheldWithdraw must fail with Custom(29): {:?}",
        rep_no_withdraw.error
    );
    assert_eq!(
        model.withdraw_withheld_from_mint("new_admin"),
        Err(ReferenceError::NoAuthorityExists)
    );

    // AccountOwner change under CPI Guard: blocked with Custom(47) vs CpiGuardBlocked, then
    // succeeds once CPI Guard is disabled.
    assert_eq!(TokenError::CpiGuardOwnerChangeBlocked as u32, 47);
    for ix in h.cpi_guard_instructions(&source, &depositor, true).unwrap() {
        h.execute(&ix).unwrap();
    }
    model.step(Action::EnableCpiGuard, true).unwrap();

    let change_owner = token_ix::set_authority(
        &token,
        &source,
        Some(&new_owner),
        AuthorityType::AccountOwner,
        &depositor,
        &[],
    )
    .unwrap();
    let rep_locked = h.execute_logged(&change_owner);
    assert!(
        rep_locked
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(47)"),
        "AccountOwner change under CPI Guard must fail with Custom(47): {:?}",
        rep_locked.error
    );
    assert_eq!(h.token_account(&source).unwrap().owner, depositor);
    assert_eq!(
        model.set_authority(
            ReferenceAuthorityKind::SourceOwner,
            "depositor",
            Some("new_owner"),
        ),
        Err(ReferenceError::CpiGuardBlocked)
    );

    for ix in h
        .cpi_guard_instructions(&source, &depositor, false)
        .unwrap()
    {
        h.execute(&ix).unwrap();
    }
    model.step(Action::DisableCpiGuard, true).unwrap();

    h.execute(&change_owner).unwrap();
    assert_eq!(h.token_account(&source).unwrap().owner, new_owner);
    model
        .set_authority(
            ReferenceAuthorityKind::SourceOwner,
            "depositor",
            Some("new_owner"),
        )
        .unwrap();

    // Former owner can no longer rotate ownership.
    let rep_stale_owner = h.execute_logged(&change_owner);
    assert!(
        rep_stale_owner
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Custom(4)")
    );
    assert_eq!(
        model.set_authority(
            ReferenceAuthorityKind::SourceOwner,
            "depositor",
            Some("attacker"),
        ),
        Err(ReferenceError::Unauthorized)
    );
}

#[test]
fn differential_default_frozen_pausable_cpi_guard_and_delegate_transitions() {
    let fee_mint = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 200,
            maximum_fee: 1_000,
        }),
    };
    let plain_mint = MintSpec {
        decimals: 6,
        transfer_fee: None,
    };

    // 1. DefaultAccountState { frozen: true }: vault starts frozen, depositor starts thawed.
    // Deposit blocked -> ThawVault -> Deposit ok -> FreezeDepositor -> Deposit blocked -> Withdraw ok.
    let default_frozen = scenario_template(
        "diff-default-frozen",
        fee_mint,
        5_000,
        vec![MintExtension::DefaultAccountState { frozen: true }],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::ThawVault,
            Action::Deposit { amount: 1_000 },
            Action::FreezeDepositor,
            Action::Deposit { amount: 500 },
            Action::Withdraw,
        ],
    );
    assert_scenario_matches_reference(&default_frozen, &[false, true, true, true, false, true]);

    // 2a. Pausable: Pause blocks Deposit/Withdraw while allowing ApproveDelegate/FreezeDepositor;
    // Resume restores transfers.
    let pausable = scenario_template(
        "diff-pausable",
        plain_mint,
        5_000,
        vec![MintExtension::Pausable],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::Pause,
            Action::Deposit { amount: 500 },
            Action::Withdraw,
            Action::ApproveDelegate { amount: 300 },
            Action::FreezeDepositor,
            Action::ThawDepositor,
            Action::Resume,
            Action::Deposit { amount: 500 },
            Action::Withdraw,
        ],
    );
    assert_scenario_matches_reference(
        &pausable,
        &[true, true, false, false, true, true, true, true, true, true],
    );

    // 2b. Pause / Resume without Pausable extension fail atomically.
    let pause_no_ext = scenario_template(
        "diff-pause-no-ext",
        plain_mint,
        1_000,
        vec![],
        vec![
            Action::Pause,
            Action::Resume,
            Action::Deposit { amount: 250 },
        ],
    );
    assert_scenario_matches_reference(&pause_no_ext, &[false, false, true]);

    // 3. CpiGuard: DisableCpiGuard before EnableCpiGuard fails; EnableCpiGuard blocks Deposit
    // while allowing direct DelegateTransfer; DisableCpiGuard restores Deposit.
    let cpi_guard = scenario_template(
        "diff-cpi-guard",
        fee_mint,
        5_000,
        vec![],
        vec![
            Action::DisableCpiGuard,
            Action::ApproveDelegate { amount: 1_000 },
            Action::EnableCpiGuard,
            Action::Deposit { amount: 500 },
            Action::DelegateTransfer { amount: 400 },
            Action::DisableCpiGuard,
            Action::Deposit { amount: 500 },
        ],
    );
    assert_scenario_matches_reference(&cpi_guard, &[false, true, true, false, true, true, true]);

    // 4a. PermanentDelegateDrain without PermanentDelegate extension fails.
    let drain_no_ext = scenario_template(
        "diff-drain-no-ext",
        fee_mint,
        5_000,
        vec![],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::PermanentDelegateDrain { amount: 100 },
        ],
    );
    assert_scenario_matches_reference(&drain_no_ext, &[true, false]);

    // 4b. PermanentDelegateDrain with extension: fails on over-drain (no clamping), succeeds
    // within vault balance without mutating vault_withheld, and causes later Withdraw to fail.
    let drain_with_ext = scenario_template(
        "diff-drain-with-ext",
        fee_mint,
        5_000,
        vec![MintExtension::PermanentDelegate],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::PermanentDelegateDrain { amount: 981 },
            Action::PermanentDelegateDrain { amount: 500 },
            Action::Withdraw,
        ],
    );
    assert_scenario_matches_reference(&drain_with_ext, &[true, false, true, false]);
}

// ---- Q10 declared transitions and Q19 relationships -----------------------------------------
//
// The comparator reports differences instead of asserting, so a control can prove that a
// deliberately wrong program or model is detected.

use tokenscope_model::{Mismatch, Snapshot, TransitionSupport};

fn fee_mint(basis_points: u16, maximum_fee: u64) -> MintSpec {
    MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points,
            maximum_fee,
        }),
    }
}

fn plain_mint() -> MintSpec {
    MintSpec {
        decimals: 6,
        transfer_fee: None,
    }
}

fn run_flavor(flavor: EscrowFlavor, scenario: &Scenario) -> tokenscope_model::ExecutionTrace {
    let mut scenario = scenario.clone();
    scenario.target = match flavor {
        EscrowFlavor::Corrected => "demo-escrow-corrected",
        EscrowFlavor::Vulnerable => "demo-escrow-vulnerable",
    }
    .into();
    EscrowAdapter::new(flavor)
        .run(&scenario)
        .expect("scenario run should succeed")
}

/// Differences between the SVM run and the model, per step. `model_corrected` selects which
/// escrow's crediting rule the model predicts.
fn divergences(flavor: EscrowFlavor, scenario: &Scenario, model_corrected: bool) -> Vec<String> {
    let trace = run_flavor(flavor, scenario);
    let mut model = TokenReferenceModel::from_scenario(scenario);
    let mut out = vec![];
    if trace.initial != model.snapshot() {
        out.push("initial snapshot".to_string());
    }
    for step in &trace.steps {
        let svm_ok = matches!(step.status, StepStatus::Ok);
        let result = model.step(step.action, model_corrected);
        if svm_ok != result.is_ok() {
            out.push(format!("step {} status", step.index));
        }
        if step.after != model.snapshot() {
            out.push(format!("step {} snapshot", step.index));
        }
        if !svm_ok && step.after != step.before {
            out.push(format!("step {} rollback", step.index));
        }
    }
    out
}

fn final_snapshot(flavor: EscrowFlavor, scenario: &Scenario) -> Snapshot {
    let trace = run_flavor(flavor, scenario);
    trace.steps.last().map_or(trace.initial, |step| step.after)
}

fn final_model(scenario: &Scenario) -> Snapshot {
    let mut model = TokenReferenceModel::from_scenario(scenario);
    for action in &scenario.actions {
        let _ = model.step(*action, true);
    }
    model.snapshot()
}

fn with_actions(base: &Scenario, name: &str, actions: Vec<Action>) -> Scenario {
    Scenario {
        name: name.into(),
        actions,
        ..base.clone()
    }
}

#[test]
fn q10_declared_transitions_are_validated_with_positive_and_negative_controls() {
    // Positive controls: modeled and rejection-only transitions agree with the real program.
    let rejection_only = scenario_template(
        "q10-rejections",
        fee_mint(200, 1_000),
        5_000,
        vec![],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::UnauthorizedWithdraw,
            Action::MismatchedDeposit {
                mismatch: Mismatch::WrongMint,
                amount: 100,
            },
            Action::MismatchedDeposit {
                mismatch: Mismatch::WrongVault,
                amount: 100,
            },
            Action::MismatchedDeposit {
                mismatch: Mismatch::WrongTokenProgram,
                amount: 100,
            },
            Action::MismatchedWithdraw {
                mismatch: Mismatch::WrongMint,
            },
            Action::MismatchedWithdraw {
                mismatch: Mismatch::WrongVault,
            },
            Action::MismatchedWithdraw {
                mismatch: Mismatch::WrongTokenProgram,
            },
            Action::MismatchedWithdraw {
                mismatch: Mismatch::WrongAuthority,
            },
            Action::ReinitEscrow,
            Action::Withdraw,
        ],
    );
    let mut expected = vec![true];
    expected.extend([false; 9]);
    expected.push(true);
    assert_scenario_matches_reference(&rejection_only, &expected);
    let model = TokenReferenceModel::from_scenario(&rejection_only);
    for action in &rejection_only.actions[1..10] {
        assert!(
            matches!(
                model.transition_support(action),
                TransitionSupport::RejectionOnly(_)
            ),
            "{action:?}"
        );
    }

    // Transfer-hook mint: transfers into the escrow are declared rejection-only and the
    // real program rejects them without changing state.
    let hook = scenario_template(
        "q10-hook",
        plain_mint(),
        1_000,
        vec![MintExtension::TransferHook],
        vec![Action::Deposit { amount: 100 }, Action::Withdraw],
    );
    assert_scenario_matches_reference(&hook, &[false, false]);
    let hook_model = TokenReferenceModel::from_scenario(&hook);
    assert!(matches!(
        hook_model.transition_support(&Action::Deposit { amount: 1 }),
        TransitionSupport::RejectionOnly(_)
    ));

    // Unsupported transitions are explicit and never claimed.
    assert!(matches!(
        hook_model.transition_support(&Action::generic(0)),
        TransitionSupport::Unsupported(_)
    ));

    // A positive scenario has no divergence from the corrected program.
    let positive = scenario_template(
        "q10-positive",
        fee_mint(250, 1_000),
        10_000,
        vec![MintExtension::Pausable],
        vec![
            Action::Deposit { amount: 2_000 },
            Action::Pause,
            Action::Deposit { amount: 10 },
            Action::Resume,
            Action::Withdraw,
        ],
    );
    assert!(divergences(EscrowFlavor::Corrected, &positive, true).is_empty());

    // Negative controls: a wrong program and a wrong model are each detected.
    let fee_deposit = scenario_template(
        "q10-negative",
        fee_mint(250, 1_000),
        10_000,
        vec![],
        vec![Action::Deposit { amount: 2_000 }, Action::Withdraw],
    );
    let wrong_program = divergences(EscrowFlavor::Vulnerable, &fee_deposit, true);
    assert!(!wrong_program.is_empty(), "vulnerable escrow must diverge");
    let wrong_model = divergences(EscrowFlavor::Corrected, &fee_deposit, false);
    assert!(
        !wrong_model.is_empty(),
        "a model with the wrong rule must diverge"
    );
}

#[test]
fn q19_failed_actions_do_not_change_the_final_state() {
    let base = scenario_template(
        "q19-base",
        fee_mint(250, 1_000),
        10_000,
        vec![],
        vec![Action::Deposit { amount: 1_000 }, Action::Withdraw],
    );
    let noisy = with_actions(
        &base,
        "q19-noisy",
        vec![
            Action::UnauthorizedWithdraw,
            Action::Deposit { amount: 1_000 },
            Action::MismatchedDeposit {
                mismatch: Mismatch::WrongMint,
                amount: 5,
            },
            Action::ReinitEscrow,
            Action::Withdraw,
            Action::Deposit { amount: 50_000 }, // exceeds the depositor balance
        ],
    );
    let want = final_snapshot(EscrowFlavor::Corrected, &base);
    assert_eq!(final_snapshot(EscrowFlavor::Corrected, &noisy), want);
    assert_eq!(final_model(&base), want);
    assert_eq!(final_model(&noisy), want);

    // Negative control: a successful extra action is not equivalent, and the relation sees it.
    let extra = with_actions(
        &base,
        "q19-extra",
        vec![
            Action::Deposit { amount: 1_000 },
            Action::FreezeDepositor,
            Action::Withdraw,
        ],
    );
    assert_ne!(final_snapshot(EscrowFlavor::Corrected, &extra), want);
}

#[test]
fn q19_split_deposits_are_equivalent_without_fees_and_never_cheaper_with_them() {
    let split = |mint: MintSpec, parts: &[u64]| {
        let actions = parts
            .iter()
            .map(|amount| Action::Deposit { amount: *amount })
            .collect();
        scenario_template("q19-split", mint, 100_000, vec![], actions)
    };
    // No fee: one deposit and its parts reach the same final state.
    let whole = split(plain_mint(), &[700]);
    let parts = split(plain_mint(), &[300, 400]);
    assert_eq!(
        final_snapshot(EscrowFlavor::Corrected, &whole),
        final_snapshot(EscrowFlavor::Corrected, &parts)
    );
    assert_eq!(final_model(&whole), final_model(&parts));

    // With a ceiling fee, splitting never delivers more than a single deposit.
    for (a, b) in [(1u64, 1u64), (3, 4), (399, 1), (400, 400), (10_000, 3)] {
        let whole = split(fee_mint(250, u64::MAX), &[a + b]);
        let parts = split(fee_mint(250, u64::MAX), &[a, b]);
        let vault = |s: Snapshot| s.vault_amount;
        let svm_whole = vault(final_snapshot(EscrowFlavor::Corrected, &whole));
        let svm_parts = vault(final_snapshot(EscrowFlavor::Corrected, &parts));
        assert!(
            svm_whole >= svm_parts,
            "({a},{b}): {svm_whole} < {svm_parts}"
        );
        assert_eq!(svm_whole, vault(final_model(&whole)));
        assert_eq!(svm_parts, vault(final_model(&parts)));
    }
    // The inequality is strict where rounding applies: 1 + 1 at 250 bp delivers nothing.
    let tiny_parts = split(fee_mint(250, u64::MAX), &[1, 1]);
    let tiny_whole = split(fee_mint(250, u64::MAX), &[2]);
    assert_eq!(final_model(&tiny_parts).vault_amount, 0);
    assert_eq!(final_model(&tiny_whole).vault_amount, 1);

    // Negative control: a floor-rounding rule is superadditive and violates the relation.
    let holds = |fee: &dyn Fn(u64) -> u64| {
        [(1u64, 1u64), (3, 4), (399, 1)]
            .iter()
            .all(|(a, b)| (a + b) - fee(a + b) >= (a - fee(*a)) + (b - fee(*b)))
    };
    let ceil = |x: u64| (x * 250).div_ceil(10_000);
    let floor = |x: u64| x * 250 / 10_000;
    assert!(holds(&ceil));
    assert!(
        !holds(&floor),
        "the relation must reject a floor-rounded fee"
    );
}

#[test]
fn q19_reconciliation_conserves_supply_and_detects_corruption() {
    let scenario = scenario_template(
        "q19-reconcile",
        fee_mint(250, 40),
        20_000,
        vec![MintExtension::Pausable, MintExtension::PermanentDelegate],
        vec![
            Action::Deposit { amount: 1_000 },
            Action::ApproveDelegate { amount: 500 },
            Action::DelegateTransfer { amount: 300 },
            Action::Pause,
            Action::Deposit { amount: 10 },
            Action::Resume,
            Action::PermanentDelegateDrain { amount: 200 },
            Action::Withdraw,
        ],
    );
    let mut model = TokenReferenceModel::from_scenario(&scenario);
    assert_eq!(model.total_accounted_supply(), model.total_supply());
    for action in &scenario.actions {
        let _ = model.step(*action, true);
        assert_eq!(
            model.total_accounted_supply(),
            model.total_supply(),
            "{action:?}"
        );
    }
    assert!(divergences(EscrowFlavor::Corrected, &scenario, true).is_empty());

    // Negative control: a tampered balance breaks reconciliation.
    let mut corrupted = model.clone();
    corrupted.snapshot.vault_amount += 1;
    assert_ne!(corrupted.total_accounted_supply(), corrupted.total_supply());

    // The corrected escrow's recorded credit reconciles with the vault. The vulnerable
    // escrow records the nominal amount and cannot reconcile under a fee.
    let deposit = scenario_template(
        "q19-credit",
        fee_mint(250, u64::MAX),
        10_000,
        vec![],
        vec![Action::Deposit { amount: 2_000 }],
    );
    let corrected = final_snapshot(EscrowFlavor::Corrected, &deposit);
    assert_eq!(corrected.escrow_recorded, corrected.vault_amount);
    let vulnerable = final_snapshot(EscrowFlavor::Vulnerable, &deposit);
    assert!(vulnerable.escrow_recorded > vulnerable.vault_amount);
}

#[test]
fn q19_pause_then_resume_restores_the_initial_state() {
    let scenario = scenario_template(
        "q19-pause",
        fee_mint(100, 1_000),
        5_000,
        vec![MintExtension::Pausable],
        vec![Action::Pause, Action::Resume],
    );
    let trace = run_flavor(EscrowFlavor::Corrected, &scenario);
    assert_eq!(trace.steps.last().unwrap().after, trace.initial);
    assert_eq!(final_model(&scenario), trace.initial);
    // Negative control: pausing alone is observably different.
    let only_pause = with_actions(&scenario, "q19-pause-only", vec![Action::Pause]);
    assert_ne!(
        final_snapshot(EscrowFlavor::Corrected, &only_pause),
        trace.initial
    );
}

// ---- Q24 labeled accuracy evaluation ---------------------------------------------------------
//
// Detector under evaluation: a divergence between a real escrow run and the independent
// reference model. Labels are in `fixtures/evaluation/labels.json` (owned, synthetic) and come
// from a construction rule, not from running this detector.

#[derive(Debug, Default, PartialEq, Eq)]
struct Confusion {
    tp: u32,
    fp: u32,
    fn_: u32,
    tn: u32,
}

/// Wilson score interval for `successes` of `n` at 95%. `None` when `n` is zero.
fn wilson_95(successes: u32, n: u32) -> Option<(f64, f64)> {
    if n == 0 {
        return None;
    }
    let (p, n, z) = (
        f64::from(successes) / f64::from(n),
        f64::from(n),
        1.959_964_f64,
    );
    let denominator = 1.0 + z * z / n;
    let centre = (p + z * z / (2.0 * n)) / denominator;
    let half = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / denominator;
    Some((centre - half, centre + half))
}

fn evaluate_labels(flip: bool) -> (Confusion, Vec<String>) {
    let dataset: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/evaluation/labels.json")).unwrap();
    assert_eq!(dataset["dataset"], "q24-escrow-conformance");
    assert_eq!(dataset["revision"], 1);
    let mut confusion = Confusion::default();
    let mut errors = vec![];
    for item in dataset["items"].as_array().unwrap() {
        let id = item["id"].as_str().unwrap().to_string();
        let flavor = match item["flavor"].as_str().unwrap() {
            "corrected" => EscrowFlavor::Corrected,
            "vulnerable" => EscrowFlavor::Vulnerable,
            other => panic!("unknown flavor {other}"),
        };
        let scenario: Scenario = serde_json::from_value(item["scenario"].clone()).unwrap();
        let labeled_deviates = (item["label"] == "deviates") != flip;
        let predicted_deviates = !divergences(flavor, &scenario, true).is_empty();
        match (labeled_deviates, predicted_deviates) {
            (true, true) => confusion.tp += 1,
            (false, true) => {
                confusion.fp += 1;
                errors.push(format!("false positive: {id}"));
            }
            (true, false) => {
                confusion.fn_ += 1;
                errors.push(format!("false negative: {id}"));
            }
            (false, false) => confusion.tn += 1,
        }
    }
    (confusion, errors)
}

#[test]
fn q24_labeled_control_dataset_measures_the_divergence_detector() {
    let (confusion, errors) = evaluate_labels(false);
    eprintln!("Q24 confusion: {confusion:?} errors: {errors:?}");
    // Denominators: 72 labeled items, 17 labeled deviates, 55 labeled conforms.
    assert_eq!(confusion.tp + confusion.fn_, 17);
    assert_eq!(confusion.tn + confusion.fp, 55);
    assert_eq!(
        confusion,
        Confusion {
            tp: 17,
            fp: 0,
            fn_: 0,
            tn: 55
        },
        "{errors:?}"
    );
    // Uncertainty: zero observed errors still leaves a nonzero upper bound.
    let (low, high) = wilson_95(confusion.tn, confusion.tn + confusion.fp).unwrap();
    assert!(
        (low - 0.9349).abs() < 0.001 && (high - 1.0).abs() < 1e-9,
        "{low} {high}"
    );
    let (low_fn, _) = wilson_95(confusion.tp, confusion.tp + confusion.fn_).unwrap();
    assert!((low_fn - 0.8157).abs() < 0.001, "{low_fn}");

    // Negative control: flipped labels make every item an error, so the evaluation can fail.
    let (flipped, flipped_errors) = evaluate_labels(true);
    assert_eq!(flipped.tp + flipped.tn, 0);
    assert_eq!(flipped_errors.len(), 72);
}

#[test]
fn q24_wilson_interval_matches_reference_values() {
    let (low, high) = wilson_95(0, 55).unwrap();
    assert!(
        low.abs() < 1e-9 && (high - 0.0651).abs() < 0.001,
        "{low} {high}"
    );
    let (low, high) = wilson_95(17, 17).unwrap();
    assert!(
        (low - 0.8157).abs() < 0.001 && (high - 1.0).abs() < 1e-9,
        "{low} {high}"
    );
    assert!(wilson_95(0, 0).is_none());
}

// ---------------------------------------------------------------------------------------------
// framework-24 S02: financial reconciliation. The independent `ReserveLedger` predicts vault
// assets, withheld token fees and every liability. A real Token-2022 mint with a transfer fee
// supplies the observed vault. Synthetic economic model: the vault credits what it receives,
// charges 30 bps (rounded up) on withdrawal and keeps that fee as protocol revenue. This is a
// synthetic accounting check, not a certification of any production protocol.
// ---------------------------------------------------------------------------------------------

use tokenscope_model::accounting::{ReserveLedger, transfer_fee};

const TOKEN_FEE_BPS: u16 = 250;
const TOKEN_FEE_MAX: u64 = 10_000;

fn token_fee(gross: u64) -> u64 {
    transfer_fee(gross, TOKEN_FEE_BPS, TOKEN_FEE_MAX)
}

#[test]
fn s02_reserve_ledger_reconciles_with_real_vault_balances_and_withheld_fees() {
    let h = Harness::new();
    let mint = h
        .create_mint("s02-mint", &fee_mint(TOKEN_FEE_BPS, TOKEN_FEE_MAX))
        .unwrap();
    let vault_owner = derive_address("s02-vault-owner");
    let vault = h
        .create_token_account("s02-vault", &mint, &vault_owner)
        .unwrap();
    let alice_owner = derive_address("s02-alice");
    let bob_owner = derive_address("s02-bob");
    let fees_owner = derive_address("s02-fees");
    let alice = h
        .create_token_account("s02-alice-acct", &mint, &alice_owner)
        .unwrap();
    let bob = h
        .create_token_account("s02-bob-acct", &mint, &bob_owner)
        .unwrap();
    let fees = h
        .create_token_account("s02-fees-acct", &mint, &fees_owner)
        .unwrap();
    h.mint_to(&mint, &alice, 100_000).unwrap();
    h.mint_to(&mint, &bob, 50_000).unwrap();
    let supply = 150_000u64;

    // Send `gross` with the exact fee the model computes. Returns the amount received.
    let send = |from: &Pubkey, to: &Pubkey, auth: &Pubkey, gross: u64| -> u64 {
        let fee = token_fee(gross);
        let ix = h
            .transfer_checked_with_fee_ix(from, &mint, to, auth, gross, 6, fee)
            .unwrap();
        assert_eq!(h.execute_logged(&ix).error, None, "send {gross}");
        gross - fee
    };
    let mut ledger = ReserveLedger::new(30).unwrap();
    let mut vault_fees_in = 0u64;
    let check = |ledger: &ReserveLedger, vault_fees_in: u64, label: &str| {
        let v = h.token_account(&vault).unwrap();
        let r = ledger.reconcile_against(u128::from(v.amount));
        assert_eq!(
            r,
            ledger.reconcile(),
            "{label}: ledger assets equal the vault balance"
        );
        assert_eq!(
            v.withheld,
            Some(vault_fees_in),
            "{label}: withheld on the vault"
        );
        assert!(r.surplus >= 0, "{label}: solvent");
    };

    // Deposits: 10_000 sent delivers 9_750 (250 bps = 250), 777 delivers 757 (ceil(19.425) = 20).
    let got = send(&alice, &vault, &alice_owner, 10_000);
    assert_eq!(got, 9_750);
    vault_fees_in += token_fee(10_000);
    ledger.deposit("alice", u128::from(got)).unwrap();
    let got = send(&bob, &vault, &bob_owner, 777);
    assert_eq!(got, 757);
    vault_fees_in += token_fee(777);
    ledger.deposit("bob", u128::from(got)).unwrap();
    check(&ledger, vault_fees_in, "deposits");

    // Withdrawal of 5_000 liability: 15 protocol fee stays, 4_985 leaves the vault.
    let (payout, protocol_fee) = ledger.withdraw("alice", 5_000).unwrap();
    assert_eq!((payout, protocol_fee), (4_985, 15));
    let received = send(&vault, &alice, &vault_owner, u64::try_from(payout).unwrap());
    assert_eq!(received, 4_985 - token_fee(4_985));
    check(&ledger, vault_fees_in, "withdrawal");

    // Settlement moves liability only. The chain is untouched.
    let before = h.token_account(&vault).unwrap();
    ledger.settle("alice", "bob", 1_000).unwrap();
    assert_eq!(h.token_account(&vault).unwrap(), before);
    check(&ledger, vault_fees_in, "settlement");

    // Fee collection pays 15 out of the vault to the protocol account.
    ledger.collect_fees(15).unwrap();
    send(&vault, &fees, &vault_owner, 15);
    check(&ledger, vault_fees_in, "fee collection");

    // An unsolicited donation raises surplus by exactly what arrived.
    let got = send(&bob, &vault, &bob_owner, 1_000);
    vault_fees_in += token_fee(1_000);
    ledger.donate(u128::from(got));
    check(&ledger, vault_fees_in, "donation");
    assert_eq!(ledger.reconcile().surplus, i128::from(got));

    // Expected denial: an overdraw is refused by the model and nothing moves on chain.
    let snapshot = h.token_account(&vault).unwrap();
    assert!(ledger.withdraw("bob", 1_000_000).is_err());
    assert_eq!(h.token_account(&vault).unwrap(), snapshot);

    // Control: a ledger that credited the nominal amount instead of what arrived is short by
    // exactly the withheld fee on its first deposit, and the comparison with the vault shows it.
    let mut naive = ReserveLedger::new(30).unwrap();
    naive.deposit("alice", 10_000).unwrap();
    let observed = 9_750u128;
    assert_eq!(naive.reconcile_against(observed).surplus, -250);

    // Token conservation: supply equals every balance plus every fee withheld inside an account.
    let held: u64 = [alice, bob, vault, fees]
        .iter()
        .map(|a| {
            let v = h.token_account(a).unwrap();
            v.amount + v.withheld.unwrap_or(0)
        })
        .sum();
    assert_eq!(held, supply, "no token left the observed accounts");
}

// ---------------------------------------------------------------------------------------------
// framework-24 S04: numerical consistency. Exact integer fee and display models against the
// pinned Token-2022 runtime. Rounding direction, caps, precision and units are asserted at their
// boundaries, and the one place the runtime's f64 display departs from exact arithmetic is
// recorded with its raw integer.
// ---------------------------------------------------------------------------------------------

use tokenscope_executor::{MintExt, MintPlan};
use tokenscope_model::accounting::{Rounding, convert_decimals, scaled_display};

#[test]
fn s04_transfer_fee_model_matches_the_runtime_fee_check_at_every_boundary() {
    let amounts: [u64; 12] = [
        0,
        1,
        99,
        100,
        101,
        9_999,
        10_000,
        10_001,
        777,
        1_000_000,
        u64::MAX / 4,
        u64::MAX / 2,
    ];
    for (bps, cap) in [
        (1u16, u64::MAX),
        (100, 5_000),
        (250, 10_000),
        (10_000, u64::MAX),
        (3, 1),
    ] {
        let h = Harness::new();
        let mint = h.create_mint("s04-fee", &fee_mint(bps, cap)).unwrap();
        let (a, b) = (derive_address("s04-a"), derive_address("s04-b"));
        let src = h.create_token_account("s04-src", &mint, &a).unwrap();
        let dst = h.create_token_account("s04-dst", &mint, &b).unwrap();
        h.mint_to(&mint, &src, u64::MAX).unwrap();
        let mut moved: u128 = 0;
        let mut withheld: u128 = 0;
        for amount in amounts {
            let fee = transfer_fee(amount, bps, cap);
            let ok = h
                .transfer_checked_with_fee_ix(&src, &mint, &dst, &a, amount, 6, fee)
                .unwrap();
            let before = h.token_account(&src).unwrap().amount;
            if amount > before {
                continue;
            }
            // The runtime rejects a fee one unit off in either direction with FeeMismatch. These
            // probes run first, while the balance still covers the amount.
            for wrong in [fee.checked_add(1), fee.checked_sub(1)]
                .into_iter()
                .flatten()
            {
                let bad = h
                    .transfer_checked_with_fee_ix(&src, &mint, &dst, &a, amount, 6, wrong)
                    .unwrap();
                let rep = h.execute_logged(&bad);
                assert_eq!(
                    rep.error.as_deref(),
                    Some(format!("Failure(Custom({}))", TokenError::FeeMismatch as u32).as_str()),
                    "bps {bps} cap {cap} amount {amount} wrong {wrong}: {rep:?}"
                );
            }
            // And it accepts exactly the modeled fee.
            assert_eq!(
                h.execute_logged(&ok).error,
                None,
                "bps {bps} cap {cap} amount {amount}"
            );
            moved += u128::from(amount - fee);
            withheld += u128::from(fee);
        }
        // Exact conservation of the delivered and withheld quantities.
        let d = h.token_account(&dst).unwrap();
        assert_eq!(u128::from(d.amount), moved, "bps {bps} cap {cap}");
        assert_eq!(
            u128::from(d.withheld.unwrap()),
            withheld,
            "bps {bps} cap {cap}"
        );
    }
}

#[test]
fn s04_scaled_display_matches_the_runtime_where_f64_is_exact_and_records_where_it_is_not() {
    for (num, den, milli) in [
        (3u128, 2u128, 1_500u32),
        (9, 4, 2_250),
        (999, 1_000, 999),
        (1, 1, 1_000),
    ] {
        let h = Harness::new();
        let mint = h
            .create_mint_ext(
                "s04-scaled",
                &MintPlan::new(
                    6,
                    vec![MintExt::ScaledUiAmount {
                        multiplier_milli: milli,
                    }],
                ),
            )
            .unwrap();
        for raw in [
            0u64,
            1,
            2,
            3,
            5,
            999,
            1_000,
            1_001,
            333_333,
            1_000_000,
            4_294_967_295,
            1 << 40,
        ] {
            let model = scaled_display(raw, num, den, 6).unwrap();
            assert_eq!(
                h.runtime_ui_amount(&mint, raw).unwrap(),
                model,
                "multiplier {milli}/1000, raw {raw}"
            );
        }
    }
    // Recorded precision limit: at u64::MAX the runtime's f64 display differs from the exact
    // integer result, while the raw integer stays exact. The exact result is the model's.
    let h = Harness::new();
    let mint = h
        .create_mint_ext(
            "s04-scaled-max",
            &MintPlan::new(
                6,
                vec![MintExt::ScaledUiAmount {
                    multiplier_milli: 1_500,
                }],
            ),
        )
        .unwrap();
    let exact = scaled_display(u64::MAX, 3, 2, 6).unwrap();
    assert_eq!(exact, "27670116110564.327422");
    let runtime = h.runtime_ui_amount(&mint, u64::MAX).unwrap();
    assert_ne!(
        runtime, exact,
        "the f64 display is not exact at u64::MAX: {runtime}"
    );
}

#[test]
fn s04_unit_conversion_is_consistent_between_model_and_runtime_decimals() {
    // The same economic amount at 6 and 9 decimals: 1.234567 units.
    let (six, nine) = (1_234_567u128, 1_234_567_000u128);
    assert_eq!(convert_decimals(six, 6, 9, Rounding::Down), Ok(nine));
    assert_eq!(convert_decimals(nine, 9, 6, Rounding::Down), Ok(six));
    // The runtime refuses a transfer stated in the wrong precision: decimals must match the mint.
    let h = Harness::new();
    let mint = h.create_mint("s04-units", &plain_mint()).unwrap();
    let (a, b) = (derive_address("s04-ua"), derive_address("s04-ub"));
    let src = h.create_token_account("s04-usrc", &mint, &a).unwrap();
    let dst = h.create_token_account("s04-udst", &mint, &b).unwrap();
    h.mint_to(&mint, &src, 5_000_000).unwrap();
    let transfer = |decimals: u8| {
        token_ix::transfer_checked(
            &spl_token_2022_interface::id(),
            &src,
            &mint,
            &dst,
            &a,
            &[],
            1_000,
            decimals,
        )
        .unwrap()
    };
    let rep = h.execute_logged(&transfer(9));
    assert_eq!(
        rep.error.as_deref(),
        Some(
            format!(
                "Failure(Custom({}))",
                TokenError::MintDecimalsMismatch as u32
            )
            .as_str()
        ),
        "{rep:?}"
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 5_000_000);
    assert_eq!(h.execute_logged(&transfer(6)).error, None);
    assert_eq!(h.token_account(&dst).unwrap().amount, 1_000);
}

// ---------------------------------------------------------------------------------------------
// framework-24 S05: multi-asset and collateral reconciliation. The independent `CollateralPool`
// predicts the cash of each asset's vault after every operation. Two real mints back it: AAA with
// a 100 bp transfer fee and BBB without one. Synthetic economic model: integer prices, no interest,
// whole-position health, one-asset liquidation with no close factor. This is a synthetic
// accounting check, not a certification of any production lending protocol.
// ---------------------------------------------------------------------------------------------

use tokenscope_model::accounting::{AssetParams, CollateralPool};

#[test]
fn s05_collateral_pool_reconciles_with_real_vaults_across_a_fee_bearing_and_a_plain_asset() {
    let h = Harness::new();
    let aaa = h.create_mint("s05-aaa", &fee_mint(100, u64::MAX)).unwrap();
    let bbb = h.create_mint("s05-bbb", &plain_mint()).unwrap();
    let pool_owner = derive_address("s05-pool");
    let vault_a = h
        .create_token_account("s05-vault-a", &aaa, &pool_owner)
        .unwrap();
    let vault_b = h
        .create_token_account("s05-vault-b", &bbb, &pool_owner)
        .unwrap();
    let (lender, borrower, liquidator) = (
        derive_address("s05-lender"),
        derive_address("s05-borrower"),
        derive_address("s05-liquidator"),
    );
    let lender_b = h
        .create_token_account("s05-lender-b", &bbb, &lender)
        .unwrap();
    let borrower_a = h
        .create_token_account("s05-borrower-a", &aaa, &borrower)
        .unwrap();
    let borrower_b = h
        .create_token_account("s05-borrower-b", &bbb, &borrower)
        .unwrap();
    let liquidator_a = h
        .create_token_account("s05-liquidator-a", &aaa, &liquidator)
        .unwrap();
    let liquidator_b = h
        .create_token_account("s05-liquidator-b", &bbb, &liquidator)
        .unwrap();
    h.mint_to(&bbb, &lender_b, 1_000_000).unwrap();
    h.mint_to(&aaa, &borrower_a, 10_000).unwrap();
    h.mint_to(&bbb, &liquidator_b, 100_000).unwrap();

    let params = |price, ltv, thr, bonus, fee| AssetParams {
        price,
        ltv_bps: ltv,
        liquidation_threshold_bps: thr,
        liquidation_bonus_bps: bonus,
        transfer_fee_bps: fee,
        transfer_fee_max: u64::MAX,
    };
    let mut pool = CollateralPool::new([
        ("AAA".to_string(), params(2, 7_500, 8_000, 500, 100)),
        ("BBB".to_string(), params(1, 5_000, 6_000, 800, 0)),
    ]);

    // Move `gross` on chain, paying the modeled fee for the asset.
    let send = |mint: &Pubkey, from: &Pubkey, to: &Pubkey, auth: &Pubkey, gross: u64, bps: u16| {
        let fee = transfer_fee(gross, bps, u64::MAX);
        let ix = h
            .transfer_checked_with_fee_ix(from, mint, to, auth, gross, 6, fee)
            .unwrap();
        assert_eq!(h.execute_logged(&ix).error, None, "send {gross}");
    };
    let mut aaa_fees_in = 0u64;
    // After every operation each vault equals the model's cash, and the pool reconciles.
    let check = |pool: &CollateralPool, aaa_fees_in: u64, label: &str| {
        assert_eq!(
            u128::from(h.token_account(&vault_a).unwrap().amount),
            pool.cash("AAA"),
            "{label}: AAA vault"
        );
        assert_eq!(
            u128::from(h.token_account(&vault_b).unwrap().amount),
            pool.cash("BBB"),
            "{label}: BBB vault"
        );
        assert_eq!(
            h.token_account(&vault_a).unwrap().withheld,
            Some(aaa_fees_in),
            "{label}"
        );
        for r in pool.reconcile() {
            assert_eq!(r.difference, 0, "{label}: {r:?}");
        }
    };

    // Lender supplies 1_000_000 BBB (no fee).
    pool.supply_liquidity("BBB", 1_000_000).unwrap();
    send(&bbb, &lender_b, &vault_b, &lender, 1_000_000, 0);
    check(&pool, aaa_fees_in, "supply");

    // Borrower posts 10_000 AAA. 100 is withheld and 9_900 is credited.
    assert_eq!(pool.deposit_collateral("p1", "AAA", 10_000), Ok(9_900));
    send(&aaa, &borrower_a, &vault_a, &borrower, 10_000, 100);
    aaa_fees_in += transfer_fee(10_000, 100, u64::MAX);
    assert_eq!(aaa_fees_in, 100);
    check(&pool, aaa_fees_in, "collateral");

    // Borrow at the exact limit. One unit more is refused by the model and never sent.
    assert_eq!(
        pool.borrow("p1", "BBB", 14_851),
        Err(tokenscope_model::accounting::AccountingError::Unhealthy)
    );
    check(&pool, aaa_fees_in, "denied borrow");
    pool.borrow("p1", "BBB", 14_850).unwrap();
    send(&bbb, &vault_b, &borrower_b, &pool_owner, 14_850, 0);
    check(&pool, aaa_fees_in, "borrow");

    // The collateral price falls and the position becomes liquidatable.
    pool.set_price("AAA", 1).unwrap();
    assert_eq!(pool.is_liquidatable("p1"), Ok(true));
    let (repaid, seized) = pool.liquidate("p1", "BBB", 5_000, "AAA").unwrap();
    assert_eq!((repaid, seized), (5_000, 5_250));
    send(&bbb, &liquidator_b, &vault_b, &liquidator, 5_000, 0);
    send(&aaa, &vault_a, &liquidator_a, &pool_owner, 5_250, 100);
    check(&pool, aaa_fees_in, "liquidation");
    assert_eq!(pool.debt_of("p1", "BBB"), 9_850);
    assert_eq!(pool.collateral_of("p1", "AAA"), 4_650);

    // Repay the rest and withdraw the remaining collateral.
    pool.repay("p1", "BBB", 9_850).unwrap();
    send(&bbb, &borrower_b, &vault_b, &borrower, 9_850, 0);
    check(&pool, aaa_fees_in, "repay");
    pool.withdraw_collateral("p1", "AAA", 4_650).unwrap();
    send(&aaa, &vault_a, &borrower_a, &pool_owner, 4_650, 100);
    check(&pool, aaa_fees_in, "withdraw");
    assert_eq!(h.token_account(&vault_a).unwrap().amount, 0);

    // Conservation per asset: supply equals balances plus fees withheld inside accounts.
    let total = |mint_accounts: &[Pubkey]| -> u64 {
        mint_accounts
            .iter()
            .map(|a| {
                let v = h.token_account(a).unwrap();
                v.amount + v.withheld.unwrap_or(0)
            })
            .sum()
    };
    assert_eq!(
        total(&[vault_a, borrower_a, liquidator_a]),
        10_000,
        "AAA supply"
    );
    assert_eq!(
        total(&[vault_b, lender_b, borrower_b, liquidator_b]),
        1_100_000,
        "BBB supply"
    );
}
