//! S03: economic assurance on approved SYNTHETIC models.
//!
//! Each topic has a controlled corrected implementation and a controlled faulty one, and the
//! declaration's checks must hold on the first and report a violation on the second. The
//! implementations are owned and synthetic: small Rust implementations here, and the owned
//! `demo-share-ledger` SBF program in both flavors. The sets are tiny. A result says the check
//! separates these controls, not how accurate the checks are on any other program or model.
//! No customer model is used, and a customer declaration stays blocked (last test).

use tokenscope_adapter::{GenericSbfAdapter, strict_config::parse_strict_config};
use tokenscope_model::accounting::{ReserveLedger, Rounding, ShareVault, mul_div, transfer_fee};
use tokenscope_model::economic::{
    AssetDeclaration, Assurance, CheckOutcome, EconomicModelDeclaration, FeeDeclaration,
    ModelOrigin, examples,
};

fn held(outcome: &CheckOutcome) -> bool {
    matches!(outcome, CheckOutcome::Held)
}

fn violated(outcome: &CheckOutcome) -> bool {
    matches!(outcome, CheckOutcome::Violated { .. })
}

// ---- share issuance and rounding ------------------------------------------------------------

/// The faulty issuance rounds the share count up, which favors the depositor.
fn faulty_issuance(vault: &ShareVault, assets: u128) -> u128 {
    let (shares, held_assets) = (vault.shares(), vault.assets());
    if shares == 0 || held_assets == 0 {
        return assets;
    }
    mul_div(assets, shares, held_assets, Rounding::Up).unwrap()
}

#[test]
fn share_issuance_rounding_separates_the_corrected_from_the_faulty_implementation() {
    let model = examples::share_vault();
    let mut corrected_held = 0;
    let mut faulty_violated = 0;
    let mut faulty_agrees_exactly = 0;
    for (seed_assets, donation, deposit) in [
        (1_000u128, 0u128, 333u128),
        (1_000, 7, 100),
        (10, 0, 3),
        (997, 13, 1),
    ] {
        let mut vault = ShareVault::new(0, 0);
        vault.deposit(seed_assets).unwrap();
        vault.donate(donation);
        let issued_corrected = vault.preview_deposit(deposit).unwrap();
        let issued_faulty = faulty_issuance(&vault, deposit);
        let (shares, assets) = (vault.shares(), vault.assets());
        corrected_held += usize::from(held(
            &model
                .check_ratio(deposit, shares, assets, Some(issued_corrected))
                .outcome,
        ));
        let check = model.check_ratio(deposit, shares, assets, Some(issued_faulty));
        if issued_faulty == issued_corrected {
            // An exact division cannot expose a rounding fault. Reported, not hidden.
            faulty_agrees_exactly += 1;
            assert!(held(&check.outcome));
        } else {
            faulty_violated += usize::from(violated(&check.outcome));
        }
    }
    assert_eq!(corrected_held, 4);
    assert!(faulty_violated >= 1 && faulty_violated + faulty_agrees_exactly == 4);
    // Without a rounding rule the check is unavailable, never held.
    let silent = EconomicModelDeclaration {
        rounding: None,
        ..examples::share_vault()
    };
    assert!(matches!(
        silent.check_ratio(1, 1, 1, Some(1)).outcome,
        CheckOutcome::Unavailable { .. }
    ));
}

// ---- redemption accounting, deposits and withdrawals, insolvency ----------------------------

#[test]
fn redemption_and_withdrawal_accounting_detects_over_payment_and_insolvency() {
    let model = examples::reserve_ledger(100);
    let mut ledger = ReserveLedger::new(100).unwrap();
    ledger.deposit("alice", 1_000).unwrap();
    ledger.deposit("bob", 500).unwrap();
    let (payout, _fee) = ledger.withdraw("alice", 400).unwrap();
    // Corrected: the vault holds exactly what the ledger says it must.
    let corrected_vault = 1_500 - payout;
    assert!(held(
        &model
            .check_accounting(Some(ledger.reconcile_against(corrected_vault)))
            .outcome
    ));

    // Faulty redemption pays one unit more than the ledger allows: the vault is short.
    let faulty_vault = corrected_vault - 1;
    let insolvent = ledger.reconcile_against(faulty_vault);
    assert_eq!(insolvent.surplus, -1);
    assert!(violated(&model.check_accounting(Some(insolvent)).outcome));

    // Insolvency by a larger amount is the same check at a different size.
    let drained = ledger.reconcile_against(0);
    assert!(drained.surplus < 0 && violated(&model.check_accounting(Some(drained)).outcome));

    // A donation raises a surplus that the declaration allows. Without that allowance it is a violation.
    let mut donated = ledger.clone();
    donated.donate(5);
    let surplus = donated.reconcile();
    assert!(held(&model.check_accounting(Some(surplus)).outcome));
    let strict = EconomicModelDeclaration {
        accounting: Some(tokenscope_model::economic::AccountingDeclaration {
            allow_surplus: false,
        }),
        ..examples::reserve_ledger(100)
    };
    assert!(violated(&strict.check_accounting(Some(surplus)).outcome));

    // Nothing observed: unavailable, not held.
    assert!(matches!(
        model.check_accounting(None).outcome,
        CheckOutcome::Unavailable { .. }
    ));
}

// ---- transfer fees --------------------------------------------------------------------------

#[test]
fn transfer_fee_crediting_the_nominal_amount_is_insolvent_and_the_fee_rule_catches_rounding() {
    let (bps, maximum) = (250u16, 10_000u64);
    let model = EconomicModelDeclaration {
        fee: Some(FeeDeclaration {
            basis_points: bps,
            maximum: u128::from(maximum),
            rounding: Rounding::Up,
        }),
        accounting: Some(tokenscope_model::economic::AccountingDeclaration {
            allow_surplus: false,
        }),
        ..examples::reserve_ledger(0)
    };
    let mut corrected_held = 0;
    let mut nominal_violated = 0;
    let mut round_down_violated = 0;
    for amount in [1_u64, 39, 40, 41, 1_000, 123_457, 10_000_000] {
        let fee = transfer_fee(amount, bps, maximum);
        let received = u128::from(amount - fee);
        // The runtime-equivalent fee agrees with the declaration (ceiling division, capped).
        corrected_held += usize::from(held(
            &model
                .check_fee(u128::from(amount), Some(u128::from(fee)))
                .outcome,
        ));
        // A fee rounded down is wrong exactly where the ceiling and the floor differ.
        let floor = (u128::from(amount) * u128::from(bps) / 10_000).min(u128::from(maximum));
        if floor != u128::from(fee) {
            round_down_violated += usize::from(violated(
                &model.check_fee(u128::from(amount), Some(floor)).outcome,
            ));
        }
        // Corrected escrow credits what arrived. The faulty escrow credits the nominal amount.
        let mut corrected = ReserveLedger::new(0).unwrap();
        corrected.deposit("a", received).unwrap();
        assert!(held(
            &model
                .check_accounting(Some(corrected.reconcile_against(received)))
                .outcome
        ));
        let mut faulty = ReserveLedger::new(0).unwrap();
        faulty.deposit("a", u128::from(amount)).unwrap();
        let reconciliation = faulty.reconcile_against(received);
        if fee > 0 {
            nominal_violated += usize::from(violated(
                &model.check_accounting(Some(reconciliation)).outcome,
            ));
        }
    }
    assert_eq!(corrected_held, 7);
    assert_eq!(nominal_violated, 7);
    assert!(
        round_down_violated >= 1,
        "the sample must include a boundary where floor and ceiling differ"
    );
}

// ---- multi-asset accounting -----------------------------------------------------------------

#[test]
fn multi_asset_accounting_detects_a_deposit_credited_to_the_wrong_asset() {
    let model = examples::reserve_ledger(0);
    let (mut a, mut b) = (
        ReserveLedger::new(0).unwrap(),
        ReserveLedger::new(0).unwrap(),
    );
    // Corrected: each deposit is booked against the asset that arrived.
    a.deposit("alice", 100).unwrap();
    b.deposit("alice", 40).unwrap();
    assert!(held(
        &model
            .check_accounting(Some(a.reconcile_against(100)))
            .outcome
    ));
    assert!(held(
        &model
            .check_accounting(Some(b.reconcile_against(40)))
            .outcome
    ));

    // Faulty: 40 of asset B arrived but the liability was booked on asset A.
    let (mut fa, fb) = (
        ReserveLedger::new(0).unwrap(),
        ReserveLedger::new(0).unwrap(),
    );
    fa.deposit("alice", 100).unwrap();
    fa.deposit("alice", 40).unwrap();
    let on_a = fa.reconcile_against(100);
    assert_eq!(on_a.surplus, -40);
    assert!(violated(&model.check_accounting(Some(on_a)).outcome));
    // Asset B holds 40 that nothing is owed against. The declaration allows a surplus, so this
    // side alone does not flag it. The asset that was over-credited is what exposes the fault.
    assert!(held(
        &model
            .check_accounting(Some(fb.reconcile_against(40)))
            .outcome
    ));
}

// ---- unauthorized balance change ------------------------------------------------------------

#[test]
fn an_unauthorized_balance_change_breaks_supply_conservation() {
    let model = examples::share_vault();
    // Corrected: shares change only by what is issued and redeemed.
    assert!(held(
        &model
            .check_supply(Some(1_000), 100, 40, Some(1_060))
            .outcome
    ));
    // Faulty: an account's shares are reduced by 25 with no redemption.
    assert!(violated(
        &model
            .check_supply(Some(1_000), 100, 40, Some(1_035))
            .outcome
    ));
    // Faulty: shares appear with no issuance.
    assert!(violated(
        &model.check_supply(Some(1_000), 0, 0, Some(1_010)).outcome
    ));
    // A missing observation is unavailable, never held.
    assert!(matches!(
        model.check_supply(Some(1_000), 0, 0, None).outcome,
        CheckOutcome::Unavailable { .. }
    ));
}

// ---- the owned share-ledger program, both flavors -------------------------------------------

fn run_share_ledger(flavor: &str) -> (u128, u128, u128, u128) {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read(root.join(format!("examples/generic-sbf/share-ledger-{flavor}.json")))
        .unwrap();
    let mut spec = parse_strict_config(&text).unwrap();
    spec.config.elf_path = root.join(format!("target/sbf-programs/demo_share_ledger_{flavor}.so"));
    let result = GenericSbfAdapter::new(spec).execute_batch().unwrap();
    let flow = |account: &str| {
        result
            .steps
            .iter()
            .flat_map(|step| &step.value_flows)
            .filter(|f| f.account == account)
            .fold((0i128, 0i128), |(first_before, last_after), f| {
                (
                    if first_before == 0 {
                        f.before
                    } else {
                        first_before
                    },
                    f.after.max(last_after),
                )
            })
    };
    let (issued_before, issued_after) = flow("issued_shares");
    let (reported_before, reported_after) = flow("reported_shares");
    (
        issued_before as u128,
        issued_after as u128,
        reported_before as u128,
        reported_after as u128,
    )
}

#[test]
fn the_owned_share_ledger_program_is_separated_by_the_supply_check() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root
        .join("target/sbf-programs/demo_share_ledger_faulty.so")
        .exists()
    {
        eprintln!("skipped: the SBF fixtures are not built");
        return;
    }
    let model = examples::share_vault();
    // The reported total must grow by exactly what was issued.
    let (issued_before, issued_after, reported_before, reported_after) =
        run_share_ledger("corrected");
    assert!(held(
        &model
            .check_supply(
                Some(reported_before),
                issued_after - issued_before,
                0,
                Some(reported_after)
            )
            .outcome
    ));
    let (issued_before, issued_after, reported_before, reported_after) = run_share_ledger("faulty");
    assert!(violated(
        &model
            .check_supply(
                Some(reported_before),
                issued_after - issued_before,
                0,
                Some(reported_after)
            )
            .outcome
    ));
}

// ---- what stays blocked ---------------------------------------------------------------------

#[test]
fn a_customer_attributed_declaration_stays_blocked_and_the_synthetic_ones_say_so() {
    let waiting = EconomicModelDeclaration::awaiting_customer_model("customer-x", "1");
    assert!(matches!(waiting.assurance(), Assurance::Blocked { .. }));
    for model in [examples::reserve_ledger(30), examples::share_vault()] {
        assert!(matches!(model.origin, ModelOrigin::Synthetic));
        assert_eq!(model.assurance(), Assurance::SyntheticControlOnly);
    }
    let _ = AssetDeclaration {
        asset: "USD".into(),
        decimals: 6,
    };
}
