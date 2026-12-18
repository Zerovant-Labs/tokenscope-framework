use tokenscope_model::{
    AccountRef, Action, ExecutionTrace, MintSpec, ObservedValueFlow, OutcomeClass, RawAccount,
    RawSnapshot, SCHEMA_VERSION, Scenario, Snapshot, StepObservation, StepRecord, StepStatus,
};

use crate::*;

fn snap(vault: u64, withheld: Option<u64>, recorded: u64, depositor: u64) -> Snapshot {
    Snapshot {
        vault_amount: vault,
        vault_withheld: withheld,
        escrow_recorded: recorded,
        depositor_balance: depositor,
        ..Snapshot::default()
    }
}

fn step(index: usize, action: Action, before: Snapshot, after: Snapshot, ok: bool) -> StepRecord {
    StepRecord {
        index,
        action,
        before,
        after,
        status: if ok {
            StepStatus::Ok
        } else {
            StepStatus::Failed { error: "e".into() }
        },
        logs: vec!["log".into()],
        compute_units: 1,
        raw_before: None,
        raw_after: None,
        observation: None,
    }
}

fn trace(steps: Vec<StepRecord>) -> ExecutionTrace {
    let accounts = ["escrow_state", "vault", "depositor_source"]
        .iter()
        .map(|l| AccountRef {
            label: (*l).into(),
            address: format!("addr-{l}"),
        })
        .collect();
    let mut t = ExecutionTrace::new(
        "sc_x".into(),
        "demo-escrow-vulnerable".into(),
        snap(0, Some(0), 0, 10_000),
        accounts,
    );
    t.steps = steps;
    t
}

fn scenario() -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: "s".into(),
        seed: 5,
        target: "demo-escrow-vulnerable".into(),
        mint: MintSpec {
            decimals: 6,
            transfer_fee: None,
        },
        initial_balance: 10_000,
        extensions: vec![],
        actions: vec![Action::Deposit { amount: 1_000 }],
    }
}

const DEP: Action = Action::Deposit { amount: 1_000 };

fn verdicts(t: &ExecutionTrace, id: &str) -> Vec<Verdict> {
    evaluate(t)
        .into_iter()
        .filter(|e| e.invariant_id == id)
        .map(|e| e.verdict)
        .collect()
}

/// Deposit of 1000 at 2%: vault gets 980, withheld 20, depositor -1000.
fn vulnerable_deposit() -> StepRecord {
    step(
        0,
        DEP,
        snap(0, Some(0), 0, 10_000),
        snap(980, Some(20), 1_000, 9_000),
        true,
    )
}

fn corrected_deposit() -> StepRecord {
    step(
        0,
        DEP,
        snap(0, Some(0), 0, 10_000),
        snap(980, Some(20), 980, 9_000),
        true,
    )
}

#[test]
fn acct_001_flags_vulnerable_and_passes_corrected() {
    assert!(matches!(
        verdicts(&trace(vec![vulnerable_deposit()]), "INV-ACCT-001")[0],
        Verdict::Violated { .. }
    ));
    assert_eq!(
        verdicts(&trace(vec![corrected_deposit()]), "INV-ACCT-001"),
        vec![Verdict::Held]
    );
}

#[test]
fn solv_001_detects_shortfall() {
    match &verdicts(&trace(vec![vulnerable_deposit()]), "INV-SOLV-001")[0] {
        Verdict::Violated { observed } => {
            assert!(observed.contains("shortfall of 20"), "{observed}")
        }
        v => panic!("expected violation, got {v:?}"),
    }
    assert_eq!(
        verdicts(&trace(vec![corrected_deposit()]), "INV-SOLV-001"),
        vec![Verdict::Held]
    );
}

#[test]
fn conservation_holds_for_both_flavors_because_the_fee_is_accounted_for() {
    for s in [vulnerable_deposit(), corrected_deposit()] {
        assert_eq!(
            verdicts(&trace(vec![s]), "INV-CONS-001"),
            vec![Verdict::Held]
        );
    }
}

#[test]
fn conservation_flags_missing_tokens() {
    let bad = step(
        0,
        DEP,
        snap(0, Some(0), 0, 10_000),
        snap(900, Some(20), 900, 9_000),
        true,
    );
    assert!(matches!(
        verdicts(&trace(vec![bad]), "INV-CONS-001")[0],
        Verdict::Violated { .. }
    ));
}

#[test]
fn no_fee_extension_counts_as_zero_withheld() {
    let s = step(
        0,
        DEP,
        snap(0, None, 0, 10_000),
        snap(1_000, None, 1_000, 9_000),
        true,
    );
    let t = trace(vec![s]);
    for id in ["INV-ACCT-001", "INV-SOLV-001", "INV-CONS-001"] {
        assert_eq!(verdicts(&t, id), vec![Verdict::Held], "{id}");
    }
}

#[test]
fn atomicity_applies_only_to_failed_steps() {
    let before = snap(980, Some(20), 1_000, 9_000);
    let clean = step(1, Action::Withdraw, before, before, false);
    assert_eq!(
        verdicts(&trace(vec![clean]), "INV-ATOM-001"),
        vec![Verdict::Held]
    );

    let partial = step(
        1,
        Action::Withdraw,
        before,
        snap(0, Some(20), 1_000, 9_000),
        false,
    );
    assert!(matches!(
        verdicts(&trace(vec![partial]), "INV-ATOM-001")[0],
        Verdict::Violated { .. }
    ));

    assert_eq!(
        verdicts(&trace(vec![vulnerable_deposit()]), "INV-ATOM-001"),
        vec![Verdict::NotApplicable]
    );
}

#[test]
fn failed_steps_are_not_applicable_to_accounting_invariants() {
    let b = snap(0, Some(0), 0, 10);
    let failed = step(0, DEP, b, b, false);
    let t = trace(vec![failed]);
    for id in ["INV-ACCT-001", "INV-SOLV-001", "INV-CONS-001"] {
        assert_eq!(verdicts(&t, id), vec![Verdict::NotApplicable], "{id}");
    }
}

#[test]
fn classification_separates_pass_execution_failure_and_violation() {
    let ok = trace(vec![corrected_deposit()]);
    assert_eq!(classify(&ok, &evaluate(&ok)), OutcomeClass::Pass);

    let b = snap(0, Some(0), 0, 10);
    let failed = trace(vec![step(0, DEP, b, b, false)]);
    assert_eq!(
        classify(&failed, &evaluate(&failed)),
        OutcomeClass::ExecutionFailure
    );

    let bad = trace(vec![vulnerable_deposit()]);
    assert_eq!(
        classify(&bad, &evaluate(&bad)),
        OutcomeClass::InvariantViolation
    );
}

#[test]
fn findings_carry_evidence_and_validate() {
    let t = trace(vec![vulnerable_deposit()]);
    let f = findings(&scenario(), &t, &evaluate(&t));
    let ids: Vec<_> = f.iter().map(|x| x.invariant_id.as_str()).collect();
    assert_eq!(ids, ["INV-ACCT-001", "INV-SOLV-001"]);
    for finding in &f {
        finding.validate().unwrap();
        assert_eq!(finding.class, OutcomeClass::InvariantViolation);
        assert_eq!(finding.seed, 5);
        assert_eq!(finding.logs, vec!["log".to_string()]);
        assert!(
            finding
                .severity_rationale
                .to_lowercase()
                .contains("exploitab")
        );
        let vault = finding
            .deltas
            .iter()
            .find(|d| d.label == "vault_amount")
            .unwrap();
        assert_eq!(
            (vault.before, vault.after, vault.account.as_str()),
            (0, 980, "addr-vault")
        );
    }
}

#[test]
fn one_finding_per_invariant_even_if_violated_repeatedly() {
    let second = step(
        1,
        DEP,
        snap(980, Some(20), 1_000, 9_000),
        snap(1_960, Some(40), 2_000, 8_000),
        true,
    );
    let t = trace(vec![vulnerable_deposit(), second]);
    let f = findings(&scenario(), &t, &evaluate(&t));
    assert_eq!(f.len(), 2);
    assert!(f[0].observed.starts_with("step 0"));
}

#[test]
fn catalog_ids_are_unique_and_documented() {
    let c = catalog();
    for (i, a) in c.iter().enumerate() {
        assert!(!a.preconditions.is_empty() && !a.exceptions.is_empty() && !a.expected.is_empty());
        assert!(c.iter().skip(i + 1).all(|b| b.id != a.id));
    }
}

fn unauthorized(status_ok: bool, before: Snapshot, after: Snapshot) -> StepRecord {
    step(1, Action::UnauthorizedWithdraw, before, after, status_ok)
}

#[test]
fn auth_001_holds_when_the_attack_is_rejected_without_state_change() {
    let b = snap(1_000, None, 1_000, 9_000);
    let t = trace(vec![unauthorized(false, b, b)]);
    assert_eq!(verdicts(&t, "INV-AUTH-001"), vec![Verdict::Held]);
    // A rejected, expected-to-fail attack is not an execution failure.
    assert_eq!(classify(&t, &evaluate(&t)), OutcomeClass::Pass);
}

#[test]
fn auth_001_flags_a_successful_unauthorized_withdrawal() {
    let before = snap(1_000, None, 1_000, 9_000);
    let mut after = snap(0, None, 0, 9_000);
    after.attacker_balance = 1_000;
    let t = trace(vec![unauthorized(true, before, after)]);
    match &verdicts(&t, "INV-AUTH-001")[0] {
        Verdict::Violated { observed } => assert!(
            observed.contains("attacker balance 0 -> 1000"),
            "{observed}"
        ),
        v => panic!("expected violation, got {v:?}"),
    }
    assert_eq!(
        classify(&t, &evaluate(&t)),
        OutcomeClass::InvariantViolation
    );
}

#[test]
fn auth_001_flags_a_rejection_that_still_changed_state() {
    let before = snap(1_000, None, 1_000, 9_000);
    let after = snap(1_000, None, 0, 9_000);
    let t = trace(vec![unauthorized(false, before, after)]);
    assert!(matches!(
        verdicts(&t, "INV-AUTH-001")[0],
        Verdict::Violated { .. }
    ));
}

#[test]
fn auth_001_is_not_applicable_to_other_actions() {
    assert_eq!(
        verdicts(&trace(vec![corrected_deposit()]), "INV-AUTH-001"),
        vec![Verdict::NotApplicable]
    );
}

#[test]
fn ordinary_failed_steps_still_classify_as_execution_failures() {
    let b = snap(0, None, 0, 10);
    let t = trace(vec![step(0, DEP, b, b, false)]);
    assert_eq!(classify(&t, &evaluate(&t)), OutcomeClass::ExecutionFailure);
}

fn step_of(action: Action, ok: bool, before: Snapshot, after: Snapshot) -> StepRecord {
    step(0, action, before, after, ok)
}

#[test]
fn cust_001_flags_a_vault_decrease_outside_withdraw() {
    let before = snap(1_000, None, 1_000, 9_000);
    let mut after = before;
    after.vault_amount = 400;
    after.issuer_balance = 600;
    let drain = step_of(
        Action::PermanentDelegateDrain { amount: 600 },
        true,
        before,
        after,
    );
    match &verdicts(&trace(vec![drain]), "INV-CUST-001")[0] {
        Verdict::Violated { observed } => assert!(observed.contains("1000 to 400"), "{observed}"),
        v => panic!("expected violation, got {v:?}"),
    }
}

#[test]
fn cust_001_excludes_withdraw_and_failed_steps_and_holds_for_growth() {
    let before = snap(1_000, None, 1_000, 9_000);
    let drained = snap(0, None, 0, 9_000);
    let w = step_of(Action::Withdraw, true, before, drained);
    assert_eq!(
        verdicts(&trace(vec![w]), "INV-CUST-001"),
        vec![Verdict::NotApplicable]
    );
    let failed = step_of(
        Action::PermanentDelegateDrain { amount: 5 },
        false,
        before,
        before,
    );
    assert_eq!(
        verdicts(&trace(vec![failed]), "INV-CUST-001"),
        vec![Verdict::NotApplicable]
    );
    assert_eq!(
        verdicts(&trace(vec![corrected_deposit()]), "INV-CUST-001"),
        vec![Verdict::Held]
    );
}

#[test]
fn auth_001_covers_every_must_reject_action() {
    use tokenscope_model::Mismatch;
    let b = snap(1_000, None, 1_000, 9_000);
    let must_reject = [
        Action::UnauthorizedWithdraw,
        Action::MismatchedDeposit {
            mismatch: Mismatch::WrongVault,
            amount: 5,
        },
        Action::MismatchedWithdraw {
            mismatch: Mismatch::WrongAuthority,
        },
        Action::ReinitEscrow,
    ];
    for a in must_reject {
        assert!(a.expects_rejection());
        let rejected = trace(vec![step_of(a, false, b, b)]);
        assert_eq!(
            verdicts(&rejected, "INV-AUTH-001"),
            vec![Verdict::Held],
            "{a:?}"
        );
        assert_eq!(
            classify(&rejected, &evaluate(&rejected)),
            OutcomeClass::Pass,
            "{a:?}"
        );
        let mut changed = b;
        changed.escrow_recorded = 0;
        let leaked = trace(vec![step_of(a, true, b, changed)]);
        assert!(
            matches!(
                verdicts(&leaked, "INV-AUTH-001")[0],
                Verdict::Violated { .. }
            ),
            "{a:?}"
        );
    }
    assert!(!Action::Deposit { amount: 1 }.expects_rejection());
}

#[test]
fn evaluations_use_step_position_not_the_self_reported_index() {
    // Regression found by fuzzing: a trace whose step `index` fields do not match their positions
    // used to make `findings` index out of bounds.
    let mut t = trace(vec![vulnerable_deposit(), vulnerable_deposit()]);
    t.steps[0].index = 99;
    t.steps[1].index = 7;
    let evals = evaluate(&t);
    let positions: std::collections::BTreeSet<_> = evals.iter().map(|e| e.step_index).collect();
    assert_eq!(positions, [0, 1].into_iter().collect());
    let f = findings(&scenario(), &t, &evals);
    assert_eq!(
        f.len(),
        2,
        "one finding per violated invariant, from the first violating step"
    );
    assert!(
        f.iter().all(|x| x.observed.starts_with("step 0")),
        "{:?}",
        f.iter().map(|x| &x.observed).collect::<Vec<_>>()
    );
}

#[test]
fn findings_ignore_evaluations_that_point_outside_the_trace() {
    let t = trace(vec![vulnerable_deposit()]);
    let mut evals = evaluate(&t);
    for e in &mut evals {
        e.step_index = 42;
    }
    assert!(findings(&scenario(), &t, &evals).is_empty());
}

#[test]
fn registry_default_matches_catalog_and_evaluates_identically() {
    let t = trace(vec![vulnerable_deposit()]);
    let reg = InvariantRegistry::default();
    assert_eq!(reg.len(), 6);
    assert_eq!(reg.catalog().as_slice(), catalog().as_slice());

    let evals_free = evaluate(&t);
    let evals_reg = reg.evaluate(&t);
    assert_eq!(evals_free, evals_reg);
}

#[test]
fn custom_invariant_can_be_registered_and_evaluated() {
    let custom_def = InvariantDef {
        id: "INV-CUSTOM-001",
        name: "Custom Test Invariant",
        description: "Checks that vault is never 42",
        preconditions: &[],
        expected: "vault != 42",
        exceptions: &[],
        level: InvariantLevel::Custom,
    };

    let mut reg = InvariantRegistry::empty();
    assert!(reg.is_empty());

    reg.register(FnInvariant::new(custom_def, |step| {
        if step.after.vault_amount == 42 {
            Verdict::Violated {
                observed: "vault reached 42".into(),
            }
        } else {
            Verdict::Held
        }
    }));

    assert_eq!(reg.len(), 1);

    let mut step_rec = vulnerable_deposit();
    step_rec.after.vault_amount = 42;
    let t = trace(vec![step_rec]);

    let evals = reg.evaluate(&t);
    assert_eq!(evals.len(), 1);
    assert_eq!(evals[0].invariant_id, "INV-CUSTOM-001");
    assert_eq!(
        evals[0].verdict,
        Verdict::Violated {
            observed: "vault reached 42".into()
        }
    );

    // Verify findings construction works for custom invariants without panic:
    // 1. Through the registry (resolves exact registered metadata)
    let f_reg = reg.findings(&scenario(), &t, &evals);
    assert_eq!(f_reg.len(), 1);
    assert_eq!(f_reg[0].invariant_id, "INV-CUSTOM-001");
    assert_eq!(f_reg[0].expected, "vault != 42 (Custom Test Invariant)");

    // 2. Through the standalone free function (graceful fallback)
    let f = findings(&scenario(), &t, &evals);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].invariant_id, "INV-CUSTOM-001");
    assert_eq!(f[0].expected, "custom invariant INV-CUSTOM-001");
}

#[test]
fn extended_catalog_has_thirteen_documented_unique_invariants() {
    let cat = extended_catalog();
    assert_eq!(cat.len(), 13);
    for (i, a) in cat.iter().enumerate() {
        assert!(!a.preconditions.is_empty() && !a.exceptions.is_empty() && !a.expected.is_empty());
        assert!(cat.iter().skip(i + 1).all(|b| b.id != a.id));
    }
}

#[test]
fn registry_with_extended_invariants_evaluates_all_thirteen() {
    let reg = InvariantRegistry::with_extended_invariants();
    assert_eq!(reg.len(), 13);
    assert_eq!(reg.catalog().as_slice(), extended_catalog().as_slice());

    let t = trace(vec![vulnerable_deposit()]);
    let evals = reg.evaluate(&t);
    assert_eq!(evals.len(), 13);
}

#[test]
fn zero_001_detects_non_zero_deposit_with_zero_credit_and_ignores_zero_amount() {
    let reg = InvariantRegistry::with_extended_invariants();
    let s = step(
        0,
        Action::Deposit { amount: 1_000 },
        snap(0, None, 0, 10_000),
        snap(1_000, None, 0, 9_000),
        true,
    );
    let evals = reg.evaluate(&trace(vec![s]));
    let zero_eval = evals
        .iter()
        .find(|e| e.invariant_id == "INV-ZERO-001")
        .unwrap();
    assert!(matches!(zero_eval.verdict, Verdict::Violated { .. }));

    let noop = step(
        0,
        Action::Deposit { amount: 0 },
        snap(0, None, 0, 10_000),
        snap(0, None, 0, 10_000),
        true,
    );
    let noop_eval = reg.evaluate(&trace(vec![noop]));
    let zero_noop = noop_eval
        .iter()
        .find(|e| e.invariant_id == "INV-ZERO-001")
        .unwrap();
    assert_eq!(zero_noop.verdict, Verdict::NotApplicable);
}

#[test]
fn dilut_001_detects_exchange_rate_drop() {
    let reg = InvariantRegistry::with_extended_invariants();
    let s = step(
        0,
        Action::Deposit { amount: 1_000 },
        snap(1_000, None, 1_000, 10_000),
        snap(1_000, None, 2_000, 9_000),
        true,
    );
    let evals = reg.evaluate(&trace(vec![s]));
    let dilut_eval = evals
        .iter()
        .find(|e| e.invariant_id == "INV-DILUT-001")
        .unwrap();
    assert!(matches!(dilut_eval.verdict, Verdict::Violated { .. }));
}

#[test]
fn symm_001_detects_asymmetric_vault_drain() {
    let reg = InvariantRegistry::with_extended_invariants();
    let s = step(
        0,
        Action::Withdraw,
        snap(2_000, None, 2_000, 0),
        snap(500, None, 1_500, 1_500),
        true,
    );
    let evals = reg.evaluate(&trace(vec![s]));
    let symm_eval = evals
        .iter()
        .find(|e| e.invariant_id == "INV-SYMM-001")
        .unwrap();
    assert!(matches!(symm_eval.verdict, Verdict::Violated { .. }));
}

#[test]
fn pause_001_enforces_pause_on_transfers_and_allows_admin_ops() {
    let reg = InvariantRegistry::with_extended_invariants();
    let mut paused = snap(0, None, 0, 10_000);
    paused.mint_paused = Some(true);

    // Rejected deposit while paused => Held
    let rejected = step(0, Action::Deposit { amount: 500 }, paused, paused, false);
    let e_ok = reg.evaluate(&trace(vec![rejected]));
    assert_eq!(
        e_ok.iter()
            .find(|e| e.invariant_id == "INV-PAUSE-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Allowed ApproveDelegate while paused => NotApplicable
    let mut after_approve = paused;
    after_approve.delegate_allowance = 300;
    let approve = step(
        0,
        Action::ApproveDelegate { amount: 300 },
        paused,
        after_approve,
        true,
    );
    let e_app = reg.evaluate(&trace(vec![approve]));
    assert_eq!(
        e_app
            .iter()
            .find(|e| e.invariant_id == "INV-PAUSE-001")
            .unwrap()
            .verdict,
        Verdict::NotApplicable
    );

    // Transfer succeeded while paused => Violated
    let mut after_bad = paused;
    after_bad.vault_amount = 500;
    after_bad.escrow_recorded = 500;
    after_bad.depositor_balance = 9_500;
    let bypass = step(0, Action::Deposit { amount: 500 }, paused, after_bad, true);
    let t_bad = trace(vec![bypass]);
    let e_bad = reg.evaluate(&t_bad);
    assert!(matches!(
        e_bad
            .iter()
            .find(|e| e.invariant_id == "INV-PAUSE-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
    let f = reg.findings(&scenario(), &t_bad, &e_bad);
    assert!(f.iter().any(|item| item.invariant_id == "INV-PAUSE-001"));
    assert_eq!(
        f.iter()
            .find(|item| item.invariant_id == "INV-PAUSE-001")
            .unwrap()
            .severity,
        Severity::High
    );
}

#[test]
fn freeze_001_enforces_frozen_source_and_vault_boundaries() {
    let reg = InvariantRegistry::with_extended_invariants();
    let mut frozen_src = snap(1_000, None, 1_000, 9_000);
    frozen_src.depositor_frozen = true;

    // Deposit from frozen source rejected => Held
    let dep_rej = step(
        0,
        Action::Deposit { amount: 100 },
        frozen_src,
        frozen_src,
        false,
    );
    assert_eq!(
        reg.evaluate(&trace(vec![dep_rej]))
            .iter()
            .find(|e| e.invariant_id == "INV-FREEZE-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Withdraw to separate withdraw_destination while only depositor_source is frozen => NotApplicable
    let mut after_wd = frozen_src;
    after_wd.vault_amount = 0;
    after_wd.escrow_recorded = 0;
    after_wd.destination_balance = 1_000;
    let wd_ok = step(0, Action::Withdraw, frozen_src, after_wd, true);
    assert_eq!(
        reg.evaluate(&trace(vec![wd_ok]))
            .iter()
            .find(|e| e.invariant_id == "INV-FREEZE-001")
            .unwrap()
            .verdict,
        Verdict::NotApplicable
    );

    // Withdraw from frozen vault succeeding => Violated
    let mut frozen_vault = snap(1_000, None, 1_000, 9_000);
    frozen_vault.vault_frozen = true;
    let mut drained = frozen_vault;
    drained.vault_amount = 0;
    drained.escrow_recorded = 0;
    drained.destination_balance = 1_000;
    let wd_bad = step(0, Action::Withdraw, frozen_vault, drained, true);
    assert!(matches!(
        reg.evaluate(&trace(vec![wd_bad]))
            .iter()
            .find(|e| e.invariant_id == "INV-FREEZE-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
}

#[test]
fn cpi_001_blocks_owner_cpi_deposit_and_allows_delegate_transfer() {
    let reg = InvariantRegistry::with_extended_invariants();
    let mut guarded = snap(0, None, 0, 10_000);
    guarded.source_cpi_guard = true;
    guarded.delegate_allowance = 300;

    // Rejected owner CPI deposit => Held
    let rej = step(0, Action::Deposit { amount: 500 }, guarded, guarded, false);
    assert_eq!(
        reg.evaluate(&trace(vec![rej]))
            .iter()
            .find(|e| e.invariant_id == "INV-CPI-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Succeeded delegate transfer under CPI guard => NotApplicable (allowed)
    let mut after_del = guarded;
    after_del.depositor_balance = 9_800;
    after_del.delegate_allowance = 100;
    let del_ok = step(
        0,
        Action::DelegateTransfer { amount: 200 },
        guarded,
        after_del,
        true,
    );
    assert_eq!(
        reg.evaluate(&trace(vec![del_ok]))
            .iter()
            .find(|e| e.invariant_id == "INV-CPI-001")
            .unwrap()
            .verdict,
        Verdict::NotApplicable
    );

    // Succeeded owner CPI deposit => Violated
    let mut after_bad = guarded;
    after_bad.vault_amount = 500;
    after_bad.escrow_recorded = 500;
    after_bad.depositor_balance = 9_500;
    let bad = step(0, Action::Deposit { amount: 500 }, guarded, after_bad, true);
    assert!(matches!(
        reg.evaluate(&trace(vec![bad]))
            .iter()
            .find(|e| e.invariant_id == "INV-CPI-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
}

#[test]
fn hook_001_requires_hook_invocation_on_transfer_and_no_change_on_failure() {
    let reg = InvariantRegistry::with_extended_invariants();
    let mut before = snap(0, None, 0, 10_000);
    before.hook_invocations = Some(0);

    // Failed deposit on TransferHook mint leaves counter unchanged => Held
    let failed = step(0, Action::Deposit { amount: 500 }, before, before, false);
    assert_eq!(
        reg.evaluate(&trace(vec![failed]))
            .iter()
            .find(|e| e.invariant_id == "INV-HOOK-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Succeeded deposit invoking hook => Held
    let mut ok_after = snap(500, None, 500, 9_500);
    ok_after.hook_invocations = Some(1);
    let ok = step(0, Action::Deposit { amount: 500 }, before, ok_after, true);
    assert_eq!(
        reg.evaluate(&trace(vec![ok]))
            .iter()
            .find(|e| e.invariant_id == "INV-HOOK-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Succeeded deposit bypassing hook (counter stayed 0) => Violated
    let mut bypass_after = snap(500, None, 500, 9_500);
    bypass_after.hook_invocations = Some(0);
    let bypass = step(
        0,
        Action::Deposit { amount: 500 },
        before,
        bypass_after,
        true,
    );
    assert!(matches!(
        reg.evaluate(&trace(vec![bypass]))
            .iter()
            .find(|e| e.invariant_id == "INV-HOOK-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
}

fn raw_snap(data_hex: &str, lamports: u64) -> RawSnapshot {
    RawSnapshot {
        accounts: vec![RawAccount {
            address: "StateAddr111111111111111111111111111111111".into(),
            owner: "ProgAddr1111111111111111111111111111111111".into(),
            lamports,
            executable: false,
            data_hex: data_hex.into(),
            data_len: data_hex.len() / 2,
        }],
        total_lamports: lamports,
    }
}

fn flow(
    asset: &str,
    account: &str,
    role: &str,
    kind: &str,
    before: i128,
    after: i128,
) -> ObservedValueFlow {
    ObservedValueFlow {
        asset: asset.into(),
        account: account.into(),
        role: role.into(),
        owner: String::new(),
        before,
        after,
        delta: after - before,
        kind: kind.into(),
    }
}

fn generic_step(
    index: usize,
    action: Action,
    ok: bool,
    raw_before: Option<RawSnapshot>,
    raw_after: Option<RawSnapshot>,
    observation: Option<StepObservation>,
) -> StepRecord {
    StepRecord {
        index,
        action,
        before: Snapshot::default(),
        after: Snapshot::default(),
        status: if ok {
            StepStatus::Ok
        } else {
            StepStatus::Failed {
                error: "err".into(),
            }
        },
        logs: vec!["generic log".into()],
        compute_units: 10,
        raw_before,
        raw_after,
        observation,
    }
}

fn generic_trace(steps: Vec<StepRecord>, accounts: Vec<AccountRef>) -> ExecutionTrace {
    let mut t = ExecutionTrace::new_generic(
        "sc_gen".into(),
        "generic-target".into(),
        raw_snap("00", 1_000),
        accounts,
    );
    t.steps = steps;
    t
}

#[test]
fn non_vault_generic_trace_excludes_escrow_and_vault_invariants() {
    let reg = InvariantRegistry::with_extended_invariants();
    let cloned = reg.clone();
    assert_eq!(cloned.len(), 13);

    let s = generic_step(
        0,
        Action::generic(0),
        true,
        Some(raw_snap("00", 1_000)),
        Some(raw_snap("01", 1_000)),
        Some(StepObservation::default()),
    );
    let t = generic_trace(vec![s], vec![]);

    let applicable_ids: Vec<&str> = reg
        .applicable_catalog(&t)
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(applicable_ids, vec!["INV-ATOM-001"]);

    let evals = reg.evaluate(&t);
    assert_eq!(evals.len(), 13);
    assert!(
        evals
            .iter()
            .all(|e| matches!(e.verdict, Verdict::NotApplicable))
    );
    assert!(!has_applicable_verdicts(&evals));
}

#[test]
fn generic_atom_001_catches_raw_mutation_on_failed_step() {
    let reg = InvariantRegistry::with_extended_invariants();
    let before = raw_snap("00", 1_000);
    let after_mutated = raw_snap("01", 1_000);

    let bad = generic_step(
        0,
        Action::generic(0),
        false,
        Some(before.clone()),
        Some(after_mutated),
        None,
    );
    let evals_bad = reg.evaluate(&generic_trace(vec![bad], vec![]));
    let atom_bad = evals_bad
        .iter()
        .find(|e| e.invariant_id == "INV-ATOM-001")
        .unwrap();
    assert!(matches!(atom_bad.verdict, Verdict::Violated { .. }));
    assert!(has_applicable_verdicts(&evals_bad));

    let clean = generic_step(
        0,
        Action::generic(0),
        false,
        Some(before.clone()),
        Some(before),
        Some(StepObservation::default()),
    );
    let evals_ok = reg.evaluate(&generic_trace(vec![clean], vec![]));
    let atom_ok = evals_ok
        .iter()
        .find(|e| e.invariant_id == "INV-ATOM-001")
        .unwrap();
    assert_eq!(atom_ok.verdict, Verdict::Held);
    assert!(has_applicable_verdicts(&evals_ok));
}

#[test]
fn generic_auth_001_catches_unexpected_ok_on_generic_rejected() {
    let reg = InvariantRegistry::with_extended_invariants();
    let raw = raw_snap("aa", 1_000);

    let unexpected_ok = generic_step(
        0,
        Action::generic_rejected(2),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(StepObservation {
            value_flows: vec![flow("MINT", "attacker_ata", "attacker", "balance", 0, 500)],
            ..StepObservation::default()
        }),
    );
    let t_bad = generic_trace(vec![unexpected_ok], vec![]);
    let evals_bad = reg.evaluate(&t_bad);
    let auth_bad = evals_bad
        .iter()
        .find(|e| e.invariant_id == "INV-AUTH-001")
        .unwrap();
    assert!(matches!(auth_bad.verdict, Verdict::Violated { .. }));

    let rejected_clean = generic_step(
        0,
        Action::generic_rejected(2),
        false,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation::default()),
    );
    let t_ok = generic_trace(vec![rejected_clean], vec![]);
    let evals_ok = reg.evaluate(&t_ok);
    let auth_ok = evals_ok
        .iter()
        .find(|e| e.invariant_id == "INV-AUTH-001")
        .unwrap();
    assert_eq!(auth_ok.verdict, Verdict::Held);
}

#[test]
fn generic_acct_001_and_solv_001_detect_fee_shortfall_and_resolve_finding_addresses() {
    let reg = InvariantRegistry::with_extended_invariants();
    let accounts = vec![
        AccountRef {
            label: "pool_vault".into(),
            address: "VaultPubkey1111111111111111111111111111111".into(),
        },
        AccountRef {
            label: "ledger_state".into(),
            address: "LedgerPubkey111111111111111111111111111111".into(),
        },
    ];

    let raw = raw_snap("00", 1_000);
    let vuln_obs = StepObservation {
        value_flows: vec![
            flow("TOKEN_A", "pool_vault", "vault", "balance", 0, 980),
            flow("TOKEN_A", "ledger_state", "state", "liability", 0, 1_000),
        ],
        ..StepObservation::default()
    };
    let vuln_step = generic_step(
        0,
        Action::generic_with_amount(0, 1_000),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(vuln_obs),
    );
    let t_vuln = generic_trace(vec![vuln_step], accounts.clone());
    let evals_vuln = reg.evaluate(&t_vuln);

    let acct_v = evals_vuln
        .iter()
        .find(|e| e.invariant_id == "INV-ACCT-001")
        .unwrap();
    let solv_v = evals_vuln
        .iter()
        .find(|e| e.invariant_id == "INV-SOLV-001")
        .unwrap();
    assert!(matches!(acct_v.verdict, Verdict::Violated { .. }));
    assert!(matches!(solv_v.verdict, Verdict::Violated { .. }));

    let mut sc = scenario();
    sc.target = "generic-target".into();
    sc.actions = vec![Action::generic_with_amount(0, 1_000)];
    let f = reg.findings(&sc, &t_vuln, &evals_vuln);
    let ids: Vec<&str> = f.iter().map(|x| x.invariant_id.as_str()).collect();
    assert_eq!(ids, vec!["INV-ACCT-001", "INV-SOLV-001"]);
    for finding in &f {
        finding.validate().unwrap();
        let vault_delta = finding
            .deltas
            .iter()
            .find(|d| d.label == "pool_vault:balance")
            .unwrap();
        assert_eq!(
            vault_delta.account,
            "VaultPubkey1111111111111111111111111111111"
        );
        assert_eq!((vault_delta.before, vault_delta.after), (0, 980));

        let liab_delta = finding
            .deltas
            .iter()
            .find(|d| d.label == "ledger_state:liability")
            .unwrap();
        assert_eq!(
            liab_delta.account,
            "LedgerPubkey111111111111111111111111111111"
        );
        assert_eq!((liab_delta.before, liab_delta.after), (0, 1_000));
    }

    let ok_obs = StepObservation {
        value_flows: vec![
            flow("TOKEN_A", "pool_vault", "vault", "balance", 0, 980),
            flow("TOKEN_A", "ledger_state", "state", "liability", 0, 980),
        ],
        ..StepObservation::default()
    };
    let ok_step = generic_step(
        0,
        Action::generic_with_amount(0, 1_000),
        true,
        Some(raw.clone()),
        Some(raw),
        Some(ok_obs),
    );
    let t_ok = generic_trace(vec![ok_step], accounts);
    let evals_ok = reg.evaluate(&t_ok);
    assert_eq!(
        evals_ok
            .iter()
            .find(|e| e.invariant_id == "INV-ACCT-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );
    assert_eq!(
        evals_ok
            .iter()
            .find(|e| e.invariant_id == "INV-SOLV-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );
}

#[test]
fn generic_dilut_001_zero_001_and_has_applicable_verdicts() {
    let reg = InvariantRegistry::with_extended_invariants();
    let raw = raw_snap("00", 1_000);

    // Dilution: vault stays 1000 while shares double 1000 -> 2000
    let diluted_step = generic_step(
        0,
        Action::generic_with_amount(1, 1_000),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(StepObservation {
            value_flows: vec![
                flow("TOKEN_A", "vault", "vault", "balance", 1_000, 1_000),
                flow("TOKEN_A", "pool_shares", "state", "shares", 1_000, 2_000),
            ],
            ..StepObservation::default()
        }),
    );
    let evals_dilut = reg.evaluate(&generic_trace(vec![diluted_step], vec![]));
    assert!(matches!(
        evals_dilut
            .iter()
            .find(|e| e.invariant_id == "INV-DILUT-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
    assert_eq!(
        evals_dilut
            .iter()
            .find(|e| e.invariant_id == "INV-ZERO-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );
    assert!(has_applicable_verdicts(&evals_dilut));

    // Non-diluting: 1000/1000 -> 2000/2000
    let fair_step = generic_step(
        0,
        Action::generic_with_amount(1, 1_000),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(StepObservation {
            value_flows: vec![
                flow("TOKEN_A", "vault", "vault", "balance", 1_000, 2_000),
                flow("TOKEN_A", "pool_shares", "state", "shares", 1_000, 2_000),
            ],
            ..StepObservation::default()
        }),
    );
    let evals_fair = reg.evaluate(&generic_trace(vec![fair_step], vec![]));
    assert_eq!(
        evals_fair
            .iter()
            .find(|e| e.invariant_id == "INV-DILUT-001")
            .unwrap()
            .verdict,
        Verdict::Held
    );

    // Zero truncation on non-zero amount: all balance/shares deltas == 0
    let zero_step = generic_step(
        0,
        Action::generic_with_amount(1, 100),
        true,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            value_flows: vec![flow("TOKEN_A", "vault", "vault", "balance", 1_000, 1_000)],
            ..StepObservation::default()
        }),
    );
    let evals_zero = reg.evaluate(&generic_trace(vec![zero_step], vec![]));
    assert!(matches!(
        evals_zero
            .iter()
            .find(|e| e.invariant_id == "INV-ZERO-001")
            .unwrap()
            .verdict,
        Verdict::Violated { .. }
    ));
    assert!(!has_applicable_verdicts(&[]));
}

#[test]
fn priv_001_enforces_readonly_and_attacker_authority_boundaries_on_generic_traces() {
    let mut reg = InvariantRegistry::empty();
    reg.register(privilege_invariant());

    let escrow_tr = trace(vec![vulnerable_deposit()]);
    assert!(reg.applicable_catalog(&escrow_tr).is_empty());
    assert_eq!(reg.evaluate(&escrow_tr)[0].verdict, Verdict::NotApplicable);

    let raw = raw_snap("00", 100);
    let admin_change = tokenscope_model::ObservedPrivilegeChange {
        subject: "mint.transfer_fee_config_authority".into(),
        action: "mint_authority_change".into(),
        actor: "payer".into(),
        actor_role: "admin".into(),
        target: "mint".into(),
        detail: "Some(A) -> Some(B)".into(),
    };
    let ok_admin = generic_step(
        0,
        Action::generic(0),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(StepObservation {
            privilege_changes: vec![admin_change],
            ..StepObservation::default()
        }),
    );
    let tr_admin = generic_trace(vec![ok_admin], vec![]);
    assert_eq!(reg.applicable_catalog(&tr_admin).len(), 1);
    assert_eq!(reg.evaluate(&tr_admin)[0].verdict, Verdict::Held);

    let attacker_hijack = tokenscope_model::ObservedPrivilegeChange {
        subject: "escrow_state@1".into(),
        action: "authority_change".into(),
        actor: "mallory".into(),
        actor_role: "attacker".into(),
        target: "escrow_state".into(),
        detail: "A -> M".into(),
    };
    let bad_hijack = generic_step(
        0,
        Action::generic(0),
        true,
        Some(raw.clone()),
        Some(raw.clone()),
        Some(StepObservation {
            privilege_changes: vec![attacker_hijack],
            ..StepObservation::default()
        }),
    );
    assert!(matches!(
        reg.evaluate(&generic_trace(vec![bad_hijack], vec![]))[0].verdict,
        Verdict::Violated { .. }
    ));

    let bad_readonly = generic_step(
        0,
        Action::generic(0),
        true,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            privilege_violations: vec!["readonly account `vault` mutated".into()],
            ..StepObservation::default()
        }),
    );
    assert!(matches!(
        reg.evaluate(&generic_trace(vec![bad_readonly], vec![]))[0].verdict,
        Verdict::Violated { .. }
    ));
}

mod property_catalog_tests {
    use super::*;
    use tokenscope_model::compatibility_profile::{
        CompatibilityDisposition, IssuerPolicyRef, ObservedProfileContext, PROFILE_VERSION,
        ProfileArtifactKind, ProfileEvidence, ProfileRequirement, ProfileRuntime, ProfileTarget,
        ProfileValidity, PropertyIdentity, PropertyProducer, VersionedId,
    };
    use tokenscope_model::evidence_view::Evidence;
    use tokenscope_model::trace::{CatalogEvidenceGap, CatalogPositionGap, PropertyApplicability};
    use tokenscope_model::{Campaign, RequiredPropertyOutcome, RunRecord};

    struct ScopedControl;

    impl Invariant for ScopedControl {
        fn def(&self) -> InvariantDef {
            ACCT_001
        }

        fn definition_version(&self, _: ObservationModel) -> Option<&'static str> {
            Some("synthetic/1")
        }

        fn evaluate(&self, step: &StepRecord) -> Verdict {
            if step.action == Action::Withdraw {
                Verdict::NotApplicable
            } else if step.after.escrow_recorded > step.after.vault_amount {
                Verdict::Violated {
                    observed: "synthetic credit exceeds vault".into(),
                }
            } else {
                Verdict::Held
            }
        }

        fn inapplicability_reason(
            &self,
            _: &ExecutionTrace,
            _: &StepRecord,
        ) -> Option<&'static str> {
            Some("withdrawal is outside this deposit check")
        }
    }

    #[test]
    fn catalog_counts_required_observations_and_verdicts_independently() {
        let scenario = scenario();
        let mut scope = trace(vec![
            corrected_deposit(),
            vulnerable_deposit(),
            step(
                72,
                Action::Withdraw,
                Snapshot::default(),
                Snapshot::default(),
                true,
            ),
            corrected_deposit(),
        ]);
        scope.scenario_id = scenario.id();
        let mut registry = InvariantRegistry::empty();
        registry.register(ScopedControl);
        registry.register(FnInvariant::new(SOLV_001, |_| Verdict::Held));
        let requirements = PropertyRequirements::new(
            "synthetic",
            "2",
            &scope.target,
            ObservationModel::Escrow,
            vec![
                RequiredProperty {
                    property_id: ACCT_001.id.into(),
                    definition_version: "synthetic/1".into(),
                    step_positions: vec![0, 1, 2, 3, 4],
                    allow_inapplicable: true,
                },
                RequiredProperty {
                    property_id: SOLV_001.id.into(),
                    definition_version: "synthetic/1".into(),
                    step_positions: vec![0],
                    allow_inapplicable: false,
                },
            ],
        )
        .unwrap();
        let evaluations = registry.evaluate_with_requirements(&mut scope, Some(&requirements));
        scope.has_applicable_verdicts = Some(has_applicable_verdicts(&evaluations));
        scope
            .required_property_evidence
            .as_mut()
            .unwrap()
            .properties[0]
            .positions[3]
            .outcome = RequiredPropertyOutcome::Missing;
        let run = RunRecord {
            scenario_id: scenario.id(),
            scenario,
            outcome: classify(&scope, &evaluations),
            setup_error: None,
            findings: vec![],
            trace: Some(scope),
        };
        let campaign = Campaign::new("demo-escrow-vulnerable".into(), 0, vec![run]);
        let run = &campaign.property_evidence_catalog().unwrap().runs[0];
        assert_eq!(run.run_position, 0);
        assert_eq!(run.profile.value().unwrap().version, "2");
        assert_eq!(run.has_applicable_verdicts, Evidence::observed(true));
        let entries = run.properties.value().unwrap();
        let entry = &entries[0];
        assert_eq!(entry.property.property_id, ACCT_001.id);
        assert_eq!(entry.counts.required, 5);
        assert_eq!(entry.counts.observed, 4);
        assert_eq!(entry.counts.held, 1);
        assert_eq!(entry.counts.violated, 1);
        assert_eq!(entry.counts.inapplicable, 1);
        assert_eq!(entry.counts.missing, 2);
        assert_eq!(entry.counts.excluded, 1);
        assert!(!entry.counts.is_complete());
        assert_eq!(entry.positions[2].step_index, 2);
        assert_eq!(
            entry.positions[2].applicability,
            PropertyApplicability::Inapplicable
        );
        assert!(
            matches!(&entry.positions[2].outcome, RequiredPropertyOutcome::Inapplicable { reason: Some(reason) }
            if reason == "withdrawal is outside this deposit check")
        );
        assert_eq!(
            entry.positions[3].absence_reason,
            Some(CatalogPositionGap::EvaluationMissing)
        );
        assert_eq!(
            entry.positions[4].absence_reason,
            Some(CatalogPositionGap::ObservationMissing)
        );
        assert_eq!(entries[1].counts.observed, 1);
        assert_eq!(entries[1].counts.unknown, 1);
        assert_eq!(entries[1].counts.held, 0);
    }

    fn control() -> (Campaign, CompatibilityProfile, ObservedProfileContext) {
        let saved = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");
        let mut campaign = Campaign::from_json(saved).unwrap();
        let trace = campaign.runs[0].trace.as_mut().unwrap();
        let provenance = trace.provenance.as_mut().unwrap();
        // Add a synthetic lock fingerprint so this owned control can exercise
        // matched and mismatched scoped identity without an external runtime.
        let runtime = ProfileRuntime {
            name: "synthetic-runtime".into(),
            version: "1".into(),
            dependency_lock_sha256: "1".repeat(64),
        };
        provenance.runtime_dependency_lock_sha256 = runtime.dependency_lock_sha256.clone();
        let program_id = "CZ1fLMupi9EtD8tJ7fCDn6W9A3VMe4ZWzyHXrrKbDFUZ".to_string();
        let target = ProfileTarget {
            target_id: trace.target.clone(),
            elf_sha256: provenance.program_elf_sha256[&program_id].clone(),
            program_id,
        };
        let digest = trace.observation_sha256();
        let evidence = trace.required_property_evidence.as_mut().unwrap();
        evidence.observation_sha256 = digest;
        let profile = CompatibilityProfile {
            source: Default::default(),
            kind: ProfileArtifactKind::CompatibilityProfile,
            schema_version: PROFILE_VERSION,
            profile: VersionedId {
                id: evidence.profile_id.clone(),
                version: evidence.profile_version.clone(),
            },
            target,
            runtime,
            issuer_policy: IssuerPolicyRef {
                declaration: VersionedId {
                    id: "synthetic-issuer".into(),
                    version: "1".into(),
                },
                sha256: "2".repeat(64),
            },
            scope: ProfileScope::Campaign {
                observation_model: trace.observation_model,
                scenario_ids: vec![trace.scenario_id.clone()],
            },
            exclusions: vec![],
            validity: ProfileValidity {
                not_before: 1,
                expires_at: 9,
            },
            required_properties: vec![ProfileRequirement {
                property: PropertyIdentity {
                    producer_namespace: PropertyProducer::CampaignRegistry,
                    property_id: evidence.properties[0].property_id.clone(),
                    definition_version: evidence.properties[0].definition_version.clone(),
                },
                positions: vec![0],
                allow_inapplicable: false,
            }],
        };
        let observed = ObservedProfileContext {
            target: Evidence::observed(profile.target.clone()),
            runtime: Evidence::observed(profile.runtime.clone()),
            issuer_policy: Evidence::observed(profile.issuer_policy.clone()),
            scope: Evidence::observed(profile.scope.clone()),
        };
        (campaign, profile, observed)
    }

    #[test]
    fn profile_conversion_only_records_declared_campaign_scenarios() {
        let (campaign, mut profile, _) = control();
        let mut trace = campaign.runs[0].trace.clone().unwrap();
        let registry = InvariantRegistry::default();
        let requirements = PropertyRequirements::from_profile(&profile).unwrap();
        registry.evaluate_with_requirements(&mut trace, Some(&requirements));
        assert_eq!(
            trace
                .required_property_evidence
                .as_ref()
                .unwrap()
                .profile_id,
            profile.profile.id
        );
        trace.scenario_id = "sc_other".into();
        registry.evaluate_with_requirements(&mut trace, Some(&requirements));
        assert!(trace.required_property_evidence.is_none());

        profile.scope = ProfileScope::Batch {
            spec_sha256: "3".repeat(64),
        };
        profile.required_properties[0].property.producer_namespace = PropertyProducer::BatchCheck;
        assert!(profile.validate().is_ok());
        assert!(PropertyRequirements::from_profile(&profile).is_err());
    }

    #[test]
    fn profile_assessment_checks_fingerprints_and_the_required_denominator() {
        let (mut campaign, mut profile, mut observed) = control();
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Verified
        );
        assert_eq!(
            assessment.catalog.source_campaign_sha256,
            campaign.redaction_source_sha256()
        );
        assert!(
            assessment.catalog.runs[0]
                .scenario_config_matches
                .value()
                .unwrap()
        );

        profile.required_properties[0].positions.push(1);
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
        profile.required_properties[0].positions.pop();
        let ProfileScope::Campaign { scenario_ids, .. } = &mut profile.scope else {
            unreachable!()
        };
        scenario_ids.push("sc_missing".into());
        observed.scope = Evidence::observed(profile.scope.clone());
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.evidence,
            Evidence::observed(ProfileEvidence::Incomplete)
        );
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );

        let ProfileScope::Campaign { scenario_ids, .. } = &mut profile.scope else {
            unreachable!()
        };
        scenario_ids.pop();
        observed.scope = Evidence::observed(profile.scope.clone());
        let trace = campaign.runs[0].trace.as_mut().unwrap();
        trace
            .provenance
            .as_mut()
            .unwrap()
            .runtime_dependency_lock_sha256 = "unavailable".into();
        let digest = trace.observation_sha256();
        trace
            .required_property_evidence
            .as_mut()
            .unwrap()
            .observation_sha256 = digest;
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(assessment.assessment.evidence, Evidence::Unavailable);
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
    }

    #[test]
    fn verified_coverage_distinguishes_violation_and_zero_applicability() {
        let (mut campaign, mut profile, observed) = control();
        let trace = campaign.runs[0].trace.as_mut().unwrap();
        trace
            .required_property_evidence
            .as_mut()
            .unwrap()
            .properties[0]
            .positions[0]
            .record_violation("synthetic required divergence");
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Failed
        );

        let property = &mut campaign.runs[0]
            .trace
            .as_mut()
            .unwrap()
            .required_property_evidence
            .as_mut()
            .unwrap()
            .properties[0];
        property.allow_inapplicable = true;
        property.positions[0].record_inapplicable(None);
        profile.required_properties[0].allow_inapplicable = true;
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.evidence,
            Evidence::observed(ProfileEvidence::Incomplete)
        );

        campaign.runs[0]
            .trace
            .as_mut()
            .unwrap()
            .required_property_evidence
            .as_mut()
            .unwrap()
            .properties[0]
            .positions[0]
            .record_inapplicable(Some("synthetic justified exclusion"));
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.assessment.evidence,
            Evidence::observed(ProfileEvidence::NoApplicableVerdicts)
        );
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
    }

    #[test]
    fn catalog_keeps_legacy_unknown_and_rejects_stale_or_duplicate_ledgers() {
        let legacy = include_str!("../../../fixtures/saved-evidence/legacy.json");
        let legacy = Campaign::from_json(legacy)
            .unwrap()
            .property_evidence_catalog()
            .unwrap();
        let run = &legacy.runs[0];
        assert_eq!(run.properties, Evidence::Unknown);
        assert_eq!(run.has_applicable_verdicts, Evidence::Unknown);
        assert_eq!(
            run.evidence_gap,
            Some(CatalogEvidenceGap::RequirementsUnrecorded)
        );
        let finding = legacy
            .runs
            .iter()
            .flat_map(|run| &run.findings)
            .next()
            .unwrap();
        assert_eq!(finding.definition_version, Evidence::Unknown);

        let (mut campaign, profile, observed) = control();
        let trace = campaign.runs[0].trace.as_mut().unwrap();
        trace.steps[0].logs.push("synthetic change".into());
        let catalog = campaign.property_evidence_catalog().unwrap();
        assert_eq!(
            catalog.runs[0].evidence_gap,
            Some(CatalogEvidenceGap::ObservationDigestMismatch)
        );
        assert_eq!(catalog.runs[0].properties, Evidence::Unavailable);

        let ledger = campaign.runs[0]
            .trace
            .as_mut()
            .unwrap()
            .required_property_evidence
            .as_mut()
            .unwrap();
        ledger.properties.push(ledger.properties[0].clone());
        let assessment = campaign
            .assess_compatibility_profile(&profile, &observed, 3)
            .unwrap();
        assert_eq!(
            assessment.catalog.runs[0].evidence_gap,
            Some(CatalogEvidenceGap::InvalidDeclaration)
        );
        assert_eq!(
            assessment.assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
    }
}

fn life_flow(
    asset: &str,
    account: &str,
    kind: &str,
    before: i128,
    after: i128,
) -> ObservedValueFlow {
    flow(asset, account, "holder", kind, before, after)
}

fn life_step(index: usize, ok: bool, flows: Vec<ObservedValueFlow>) -> StepRecord {
    let raw = raw_snap("00", 100);
    generic_step(
        index,
        Action::generic(0),
        ok,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            value_flows: flows,
            ..StepObservation::default()
        }),
    )
}

fn life_verdict(scope: &[&str], step: StepRecord) -> Verdict {
    let mut reg = InvariantRegistry::empty();
    reg.register(lifecycle_invariant(LifecycleScope::new(
        scope.iter().copied(),
    )));
    reg.evaluate(&generic_trace(vec![step], vec![]))[0]
        .verdict
        .clone()
}

#[test]
fn life_001_holds_for_mint_fee_transfer_and_burn_on_a_declared_asset() {
    let mint = life_step(
        0,
        true,
        vec![
            life_flow("USD", "alice", "balance", 0, 1_000),
            life_flow("USD", "mint", "supply", 0, 1_000),
        ],
    );
    assert_eq!(life_verdict(&["USD"], mint), Verdict::Held);
    // 100 moved with a 10 fee withheld: 90 arrives, supply is unchanged.
    let fee_transfer = life_step(
        1,
        true,
        vec![
            life_flow("USD", "alice", "balance", 1_000, 900),
            life_flow("USD", "bob", "balance", 0, 90),
            life_flow("USD", "bob", "fee", 0, 10),
            life_flow("USD", "mint", "supply", 1_000, 1_000),
        ],
    );
    assert_eq!(life_verdict(&["USD"], fee_transfer), Verdict::Held);
    let burn = life_step(
        2,
        true,
        vec![
            life_flow("USD", "bob", "balance", 90, 40),
            life_flow("USD", "mint", "supply", 1_000, 950),
        ],
    );
    assert_eq!(life_verdict(&["USD"], burn), Verdict::Held);
}

#[test]
fn life_001_detects_inflation_leaks_negative_quantities_and_failed_step_changes() {
    let inflate = life_step(
        0,
        true,
        vec![
            life_flow("USD", "alice", "balance", 0, 11),
            life_flow("USD", "mint", "supply", 0, 10),
        ],
    );
    assert!(matches!(
        life_verdict(&["USD"], inflate),
        Verdict::Violated { .. }
    ));
    // A transfer whose fee is not accounted for loses one unit.
    let leak = life_step(
        1,
        true,
        vec![
            life_flow("USD", "alice", "balance", 100, 0),
            life_flow("USD", "bob", "balance", 0, 99),
        ],
    );
    assert!(matches!(
        life_verdict(&["USD"], leak),
        Verdict::Violated { .. }
    ));
    let negative = life_step(2, true, vec![life_flow("USD", "alice", "balance", 1, -1)]);
    assert!(matches!(
        life_verdict(&["USD"], negative),
        Verdict::Violated { .. }
    ));
    let inconsistent = life_step(
        3,
        true,
        vec![ObservedValueFlow {
            delta: 5,
            ..life_flow("USD", "alice", "balance", 1, 2)
        }],
    );
    assert!(matches!(
        life_verdict(&["USD"], inconsistent),
        Verdict::Violated { .. }
    ));
    let failed_changed = life_step(4, false, vec![life_flow("USD", "alice", "balance", 5, 4)]);
    assert!(matches!(
        life_verdict(&["USD"], failed_changed),
        Verdict::Violated { .. }
    ));
    let failed_clean = life_step(5, false, vec![life_flow("USD", "alice", "balance", 5, 5)]);
    assert_eq!(life_verdict(&["USD"], failed_clean), Verdict::Held);
}

#[test]
fn life_001_is_not_applicable_outside_its_declared_scope() {
    let inflate = || {
        life_step(
            0,
            true,
            vec![
                life_flow("USD", "alice", "balance", 0, 11),
                life_flow("USD", "mint", "supply", 0, 10),
            ],
        )
    };
    // An asset the scenario did not declare complete is never judged, even when it would fail.
    assert_eq!(life_verdict(&["EUR"], inflate()), Verdict::NotApplicable);
    assert_eq!(life_verdict(&[], inflate()), Verdict::NotApplicable);
    // A step with no observation, and an escrow-model trace, are not applicable.
    let bare = generic_step(0, Action::generic(0), true, None, None, None);
    assert_eq!(life_verdict(&["USD"], bare), Verdict::NotApplicable);
    let mut reg = InvariantRegistry::empty();
    reg.register(lifecycle_invariant(LifecycleScope::new(["USD"])));
    let escrow = trace(vec![vulnerable_deposit()]);
    assert!(reg.applicable_catalog(&escrow).is_empty());
    assert_eq!(reg.evaluate(&escrow)[0].verdict, Verdict::NotApplicable);
    // Not part of the default or extended registries.
    assert_eq!(InvariantRegistry::default().len(), 6);
    assert_eq!(InvariantRegistry::with_extended_invariants().len(), 13);
}

// ---- S06 governance and issuer policy ------------------------------------------------------

fn change(
    action: &str,
    actor: &str,
    role: &str,
    target: &str,
    detail: &str,
) -> tokenscope_model::ObservedPrivilegeChange {
    tokenscope_model::ObservedPrivilegeChange {
        subject: format!("{target}.authority"),
        action: action.into(),
        actor: actor.into(),
        actor_role: role.into(),
        target: target.into(),
        detail: detail.into(),
    }
}

fn gov_step(
    action: Action,
    ok: bool,
    changes: Vec<tokenscope_model::ObservedPrivilegeChange>,
) -> StepRecord {
    let raw = raw_snap("00", 100);
    generic_step(
        0,
        action,
        ok,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            privilege_changes: changes,
            ..StepObservation::default()
        }),
    )
}

fn policy() -> GovernancePolicy {
    GovernancePolicy {
        id: "synthetic-governance".into(),
        version: "1".into(),
        rules: vec![
            RoleRule {
                action: "authority_change".into(),
                target: "mint".into(),
                allowed_roles: vec!["admin".into()],
                allowed_new_values: Some(vec!["Some(treasury)".into(), "None".into()]),
            },
            RoleRule {
                action: "token_owner_change".into(),
                target: "vault".into(),
                allowed_roles: vec!["admin".into(), "depositor".into()],
                allowed_new_values: None,
            },
        ],
        owners: BTreeMap::from([("mint".to_string(), "issuer".to_string())]),
        required_approvals: 1,
    }
}

fn gov_verdict(policy: GovernancePolicy, step: StepRecord) -> Verdict {
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(policy).unwrap());
    reg.evaluate(&generic_trace(vec![step], vec![]))[0]
        .verdict
        .clone()
}

#[test]
fn gov_001_holds_for_declared_role_owner_and_destination_transitions() {
    let ok = gov_step(
        Action::generic(0),
        true,
        vec![
            change(
                "authority_change",
                "issuer",
                "admin",
                "mint",
                "Some(issuer) -> Some(treasury)",
            ),
            change("token_owner_change", "bob", "depositor", "vault", "A -> B"),
        ],
    );
    assert_eq!(gov_verdict(policy(), ok), Verdict::Held);
    // A step with an observation and no transition conforms.
    assert_eq!(
        gov_verdict(policy(), gov_step(Action::generic(0), true, vec![])),
        Verdict::Held
    );
    // Clearing to None is a declared destination.
    let renounce = gov_step(
        Action::generic(0),
        true,
        vec![change(
            "authority_change",
            "issuer",
            "admin",
            "mint",
            "Some(treasury) -> None",
        )],
    );
    assert_eq!(gov_verdict(policy(), renounce), Verdict::Held);
}

#[test]
fn gov_001_rejects_wrong_roles_undeclared_transitions_owners_and_destinations() {
    let cases = [
        // role boundary
        change(
            "authority_change",
            "issuer",
            "depositor",
            "mint",
            "Some(issuer) -> None",
        ),
        // undeclared action and undeclared target
        change("delegate_change", "issuer", "admin", "mint", "A -> B"),
        change(
            "authority_change",
            "issuer",
            "admin",
            "escrow_state",
            "A -> B",
        ),
        // owner boundary: an admin who is not the declared owner of `mint`
        change(
            "authority_change",
            "carol",
            "admin",
            "mint",
            "Some(issuer) -> None",
        ),
        // destination boundary
        change(
            "authority_change",
            "issuer",
            "admin",
            "mint",
            "Some(issuer) -> Some(mallory)",
        ),
    ];
    for c in cases {
        let step = gov_step(Action::generic(0), true, vec![c.clone()]);
        assert!(
            matches!(gov_verdict(policy(), step), Verdict::Violated { .. }),
            "{c:?}"
        );
    }
}

#[test]
fn gov_001_requires_failed_and_expected_rejection_steps_to_change_nothing() {
    let c = change(
        "authority_change",
        "issuer",
        "admin",
        "mint",
        "Some(issuer) -> None",
    );
    let failed = gov_step(Action::generic(0), false, vec![c.clone()]);
    assert!(matches!(
        gov_verdict(policy(), failed),
        Verdict::Violated { .. }
    ));
    // An action the target must reject that succeeds and moves an authority is a violation.
    let accepted = gov_step(Action::UnauthorizedWithdraw, true, vec![c]);
    assert!(matches!(
        gov_verdict(policy(), accepted),
        Verdict::Violated { .. }
    ));
    let clean = gov_step(Action::UnauthorizedWithdraw, true, vec![]);
    assert_eq!(gov_verdict(policy(), clean), Verdict::Held);
    // No observation and an escrow trace are not applicable.
    let bare = generic_step(0, Action::generic(0), true, None, None, None);
    assert_eq!(gov_verdict(policy(), bare), Verdict::NotApplicable);
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(policy()).unwrap());
    assert_eq!(
        reg.evaluate(&trace(vec![vulnerable_deposit()]))[0].verdict,
        Verdict::NotApplicable
    );
}

#[test]
fn gov_001_refuses_policies_it_cannot_evaluate() {
    // A threshold above one is evaluated, not refused.
    let mut multi = policy();
    multi.required_approvals = 2;
    assert!(governance_invariant(multi).is_ok());
    let mut dup = policy();
    dup.rules.push(dup.rules[0].clone());
    assert!(matches!(
        governance_invariant(dup),
        Err(GovernanceError::DuplicateRule { .. })
    ));
    let mut empty = policy();
    empty.rules[0].allowed_roles.clear();
    assert!(matches!(
        governance_invariant(empty),
        Err(GovernanceError::EmptyRoles { .. })
    ));
    let mut anonymous = policy();
    anonymous.id.clear();
    assert!(matches!(
        governance_invariant(anonymous),
        Err(GovernanceError::MissingIdentity)
    ));
}

fn indexed_gov_step(
    index: usize,
    changes: Vec<tokenscope_model::ObservedPrivilegeChange>,
) -> StepRecord {
    let raw = raw_snap("00", 100);
    generic_step(
        index,
        Action::generic(0),
        true,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            privilege_changes: changes,
            ..StepObservation::default()
        }),
    )
}

fn approval(actor: &str, role: &str, detail: &str) -> tokenscope_model::ObservedPrivilegeChange {
    change("authority_change", actor, role, "mint", detail)
}

fn multi_policy(required: u8) -> GovernancePolicy {
    let mut p = policy();
    p.required_approvals = required;
    p.rules[0].allowed_roles = vec!["admin".into(), "signer".into()];
    p.rules.push(RoleRule {
        action: "delegate_change".into(),
        target: "mint".into(),
        allowed_roles: vec!["admin".into(), "signer".into()],
        allowed_new_values: None,
    });
    p
}

#[test]
fn gov_001_requires_the_threshold_of_distinct_authorized_approvers_including_the_owner() {
    let to = "Some(issuer) -> Some(treasury)";
    let two = |a: &str, b: &str| {
        gov_step(
            Action::generic(0),
            true,
            vec![approval(a, "admin", to), approval(b, "signer", to)],
        )
    };
    // The owner and one other distinct authorized approver meet a threshold of two.
    assert_eq!(
        gov_verdict(multi_policy(2), two("issuer", "carol")),
        Verdict::Held
    );
    // The same actor twice is one approval.
    let repeated = gov_step(
        Action::generic(0),
        true,
        vec![
            approval("issuer", "admin", to),
            approval("issuer", "admin", to),
        ],
    );
    // No approval record exists, so the missing second approver is unavailable evidence.
    assert_eq!(
        gov_verdict(multi_policy(2), repeated),
        Verdict::NotApplicable
    );
    // A single approver is short of two.
    let single = gov_step(
        Action::generic(0),
        true,
        vec![approval("issuer", "admin", to)],
    );
    assert_eq!(
        gov_verdict(multi_policy(2), single.clone()),
        Verdict::NotApplicable
    );
    // The same step conforms when the threshold is one.
    assert_eq!(gov_verdict(multi_policy(1), single), Verdict::Held);
    // Two approvers without the declared owner do not conform.
    assert!(matches!(
        gov_verdict(multi_policy(2), two("carol", "dave")),
        Verdict::Violated { .. }
    ));
    // An approver in a role the rule does not allow is a violation, not a partial approval.
    let bad_role = gov_step(
        Action::generic(0),
        true,
        vec![
            approval("issuer", "admin", to),
            approval("mallory", "depositor", to),
        ],
    );
    assert!(matches!(
        gov_verdict(multi_policy(2), bad_role),
        Verdict::Violated { .. }
    ));
    // Approvals for different new values do not pool.
    let split = gov_step(
        Action::generic(0),
        true,
        vec![
            approval("issuer", "admin", to),
            approval("carol", "signer", "Some(issuer) -> None"),
        ],
    );
    assert_eq!(gov_verdict(multi_policy(2), split), Verdict::NotApplicable);
    // Three required, two given.
    assert_eq!(
        gov_verdict(multi_policy(3), two("issuer", "carol")),
        Verdict::NotApplicable
    );
}

#[test]
fn gov_001_does_not_accumulate_approvals_across_steps() {
    let to = "Some(issuer) -> Some(treasury)";
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(multi_policy(2)).unwrap());
    let t = generic_trace(
        vec![
            indexed_gov_step(0, vec![approval("issuer", "admin", to)]),
            indexed_gov_step(1, vec![approval("carol", "signer", to)]),
        ],
        vec![],
    );
    // Executed changes carry no approval record, so neither step shows a missing approval.
    assert!(
        reg.evaluate(&t)
            .iter()
            .all(|r| r.verdict == Verdict::NotApplicable)
    );
}

fn consent(actor: &str, role: &str, proposed: &str) -> tokenscope_model::ObservedPrivilegeChange {
    change("approval", actor, role, "mint", proposed)
}

#[test]
fn gov_001_accumulates_explicit_approvals_across_steps_until_execution() {
    let proposal = "authority_change -> Some(treasury)";
    let exec = |actor: &str| approval(actor, "admin", "Some(issuer) -> Some(treasury)");
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(multi_policy(2)).unwrap());
    let held = |steps: Vec<StepRecord>| -> Vec<bool> {
        reg.evaluate(&generic_trace(steps, vec![]))
            .iter()
            .map(|r| matches!(r.verdict, Verdict::Held))
            .collect()
    };
    // The owner approves in step 0, a second signer in step 1, and the owner executes in step 2.
    let ok = vec![
        indexed_gov_step(0, vec![consent("issuer", "admin", proposal)]),
        indexed_gov_step(1, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(2, vec![exec("issuer")]),
    ];
    assert_eq!(held(ok), [true, true, true]);
    // One earlier approval plus the executing actor is two distinct approvers.
    let split = vec![
        indexed_gov_step(0, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(1, vec![exec("issuer")]),
    ];
    assert_eq!(held(split), [true, true]);
    // The executor is the only approver: short of two.
    let alone = vec![indexed_gov_step(0, vec![exec("issuer")])];
    assert_eq!(held(alone), [false]);
    // The same actor approving twice is one approver.
    let repeat = vec![
        indexed_gov_step(0, vec![consent("issuer", "admin", proposal)]),
        indexed_gov_step(1, vec![consent("issuer", "admin", proposal)]),
        indexed_gov_step(2, vec![exec("issuer")]),
    ];
    assert_eq!(held(repeat), [true, true, false]);
    // An approval for another new value does not count.
    let other = vec![
        indexed_gov_step(
            0,
            vec![consent("carol", "signer", "authority_change -> None")],
        ),
        indexed_gov_step(1, vec![exec("issuer")]),
    ];
    assert_eq!(held(other), [true, false]);
    // Approvals are spent by execution: a later execution needs fresh ones.
    let spent = vec![
        indexed_gov_step(0, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(1, vec![exec("issuer")]),
        indexed_gov_step(2, vec![exec("treasury")]),
    ];
    assert_eq!(held(spent), [true, true, false]);
    // An approval by a role the rule forbids, or for a value it forbids, is a violation.
    let bad = vec![
        indexed_gov_step(0, vec![consent("mallory", "depositor", proposal)]),
        indexed_gov_step(
            1,
            vec![consent(
                "carol",
                "signer",
                "authority_change -> Some(mallory)",
            )],
        ),
    ];
    assert_eq!(held(bad), [false, false]);
    // A rejected step that records an approval is a violation, and its approval does not count.
    let failed = generic_step(
        0,
        Action::generic(0),
        false,
        Some(raw_snap("00", 100)),
        Some(raw_snap("00", 100)),
        Some(StepObservation {
            privilege_changes: vec![consent("carol", "signer", proposal)],
            ..StepObservation::default()
        }),
    );
    assert_eq!(
        held(vec![failed, indexed_gov_step(1, vec![exec("issuer")])]),
        [false, false]
    );
    // Without the trace, only same-step approvals are visible.
    let step = indexed_gov_step(1, vec![exec("issuer")]);
    assert_eq!(gov_verdict(multi_policy(2), step), Verdict::NotApplicable);
}

#[test]
fn gov_001_reports_missing_approvals_only_where_the_observer_reports_approvals() {
    let to = "Some(issuer) -> Some(treasury)";
    let exec = |i| indexed_gov_step(i, vec![approval("issuer", "admin", to)]);
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(multi_policy(2)).unwrap());
    let verdicts = |steps: Vec<StepRecord>| -> Vec<Verdict> {
        reg.evaluate(&generic_trace(steps, vec![]))
            .into_iter()
            .map(|r| r.verdict)
            .collect()
    };
    // No approval record anywhere: absence of evidence, so not applicable, never held.
    assert_eq!(verdicts(vec![exec(0)]), [Verdict::NotApplicable]);
    // An approval for an unrelated transition shows the observer reports approvals, so an
    // under-approved execution is now a violation. The unrelated signer is never counted.
    let unrelated = indexed_gov_step(
        0,
        vec![consent("carol", "signer", "authority_change -> None")],
    );
    let v = verdicts(vec![unrelated, exec(1)]);
    assert_eq!(v[0], Verdict::Held);
    assert!(matches!(v[1], Verdict::Violated { .. }));
}

#[test]
fn gov_001_voids_pending_approvals_when_the_target_authority_changes() {
    let proposal = "authority_change -> Some(treasury)";
    let by_issuer = |i| {
        indexed_gov_step(
            i,
            vec![approval(
                "issuer",
                "admin",
                "Some(issuer) -> Some(treasury)",
            )],
        )
    };
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(multi_policy(2)).unwrap());
    let held = |steps: Vec<StepRecord>| -> Vec<bool> {
        reg.evaluate(&generic_trace(steps, vec![]))
            .iter()
            .map(|r| matches!(r.verdict, Verdict::Held))
            .collect()
    };
    // Control: the second signer's approval counts when nothing intervenes.
    let ok = vec![
        indexed_gov_step(0, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(1, vec![consent("dave", "signer", proposal)]),
        by_issuer(2),
    ];
    assert_eq!(held(ok), [true, true, true]);
    // An executed change to the same target in between voids the approvals given before it, even
    // though the intervening change is a different transition and moves no ownership.
    let voided = vec![
        indexed_gov_step(0, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(
            1,
            vec![
                change("delegate_change", "issuer", "admin", "mint", "A -> B"),
                change("delegate_change", "carol", "signer", "mint", "A -> B"),
            ],
        ),
        by_issuer(2),
    ];
    assert_eq!(held(voided), [true, true, false]);
    // A change to another target leaves them in force.
    let other_target = vec![
        indexed_gov_step(0, vec![consent("carol", "signer", proposal)]),
        indexed_gov_step(
            1,
            vec![
                change("token_owner_change", "bob", "depositor", "vault", "A -> B"),
                change("token_owner_change", "carol", "admin", "vault", "A -> B"),
            ],
        ),
        by_issuer(2),
    ];
    assert_eq!(held(other_target), [true, true, true]);
}

#[test]
fn gov_001_follows_ownership_transitions_across_steps() {
    let mut reg = InvariantRegistry::empty();
    reg.register(governance_invariant(policy()).unwrap());
    let verdicts = |steps: Vec<StepRecord>| -> Vec<bool> {
        reg.evaluate(&generic_trace(steps, vec![]))
            .iter()
            .map(|r| matches!(r.verdict, Verdict::Held))
            .collect()
    };
    let hand_over = |i| {
        indexed_gov_step(
            i,
            vec![approval(
                "issuer",
                "admin",
                "Some(issuer) -> Some(treasury)",
            )],
        )
    };
    // After the handover the new owner may act and the former owner may not.
    let by = |i, actor: &str| {
        indexed_gov_step(i, vec![approval(actor, "admin", "Some(treasury) -> None")])
    };
    assert_eq!(
        verdicts(vec![hand_over(0), by(1, "treasury")]),
        [true, true]
    );
    assert_eq!(verdicts(vec![hand_over(0), by(1, "issuer")]), [true, false]);
    // A handover by a non-owner is a violation and transfers nothing.
    let stolen = indexed_gov_step(
        0,
        vec![approval("carol", "admin", "Some(issuer) -> Some(treasury)")],
    );
    let later = indexed_gov_step(1, vec![approval("issuer", "admin", "Some(issuer) -> None")]);
    assert_eq!(verdicts(vec![stolen, later]), [false, true]);
    // After renouncing, no actor owns the target.
    let renounce = indexed_gov_step(0, vec![approval("issuer", "admin", "Some(issuer) -> None")]);
    assert_eq!(verdicts(vec![renounce, by(1, "issuer")]), [true, false]);
    // Targets the policy does not give an owner are unaffected: the vault has none.
    let vault = |i, actor: &str| {
        indexed_gov_step(
            i,
            vec![change(
                "token_owner_change",
                actor,
                "depositor",
                "vault",
                "A -> B",
            )],
        )
    };
    assert_eq!(verdicts(vec![vault(0, "x"), vault(1, "y")]), [true, true]);
}

fn sample_policy(unlisted: &str) -> tokenscope_model::compatibility_profile::IssuerPolicyProfile {
    let spec = include_str!("../../../docs/specifications/compatibility-profile.md");
    let json = spec
        .split("## Synthetic issuer policy profile")
        .nth(1)
        .and_then(|s| s.split("```json\n").nth(1))
        .and_then(|s| s.split("\n```").next())
        .expect("sample JSON")
        .replace(
            "\"unlisted_extensions\": \"prohibited\"",
            &format!("\"unlisted_extensions\": \"{unlisted}\""),
        );
    tokenscope_model::compatibility_profile::IssuerPolicyProfile::from_json(&json).unwrap()
}

#[test]
fn issuer_policy_conformance_checks_required_prohibited_and_unlisted_stances() {
    let policy = sample_policy("prohibited");
    // Required present, permitted present: conforms.
    assert!(issuer_policy_conformance(&policy, &["TransferFeeConfig", "Pausable"]).is_empty());
    let kinds = |observed: &[&str], p: &_| -> Vec<(String, ConformanceKind)> {
        issuer_policy_conformance(p, observed)
            .into_iter()
            .map(|c| (c.extension, c.kind))
            .collect()
    };
    assert_eq!(
        kinds(&["Pausable"], &policy),
        vec![("TransferFeeConfig".into(), ConformanceKind::RequiredMissing)]
    );
    assert_eq!(
        kinds(&["TransferFeeConfig", "PermanentDelegate"], &policy),
        vec![(
            "PermanentDelegate".into(),
            ConformanceKind::ProhibitedPresent
        )]
    );
    // An unnamed extension is prohibited under this policy. A name outside the pinned list is not judged.
    assert_eq!(
        kinds(
            &["TransferFeeConfig", "NonTransferable", "FutureExt"],
            &policy
        ),
        vec![
            ("FutureExt".into(), ConformanceKind::UnknownName),
            (
                "NonTransferable".into(),
                ConformanceKind::UnlistedProhibited
            ),
        ]
    );
    // Under an out-of-scope policy the same unnamed extension is reported, not a violation.
    let lenient = sample_policy("out_of_scope");
    let found = issuer_policy_conformance(&lenient, &["TransferFeeConfig", "NonTransferable"]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, ConformanceKind::UnlistedOutOfScope);
    assert!(found.iter().all(|c| !c.kind.is_violation()));
    assert!(ConformanceKind::RequiredMissing.is_violation());
}

// ---- S03 share and redemption accounting ---------------------------------------------------
//
// Traces below are generated from the synthetic `ShareVault` model with explicit assumptions
// (floor-rounded mint and redeem, no fees, no interest). They check the existing dilution and
// zero-flow invariants against that model. They are not a certification of any production
// share or vault program.

use tokenscope_model::accounting::ShareVault;

fn share_step(
    index: usize,
    amount: u64,
    ok: bool,
    (assets_before, assets_after): (u128, u128),
    (shares_before, shares_after): (u128, u128),
) -> StepRecord {
    let flows = vec![
        flow(
            "USD",
            "vault",
            "vault",
            "balance",
            assets_before as i128,
            assets_after as i128,
        ),
        flow(
            "USD",
            "supply",
            "shares",
            "shares",
            shares_before as i128,
            shares_after as i128,
        ),
    ];
    let raw = raw_snap("00", 100);
    generic_step(
        index,
        Action::generic_with_amount(0, amount),
        ok,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            value_flows: flows,
            ..StepObservation::default()
        }),
    )
}

fn share_verdicts(steps: Vec<StepRecord>) -> Vec<(&'static str, Verdict)> {
    let reg = InvariantRegistry::with_extended_invariants();
    reg.evaluate(&generic_trace(steps, vec![]))
        .into_iter()
        .filter(|e| matches!(e.invariant_id, "INV-DILUT-001" | "INV-ZERO-001"))
        .map(|e| (e.invariant_id, e.verdict))
        .collect()
}

fn verdict_of(all: &[(&'static str, Verdict)], id: &str, step: usize) -> Verdict {
    // The registry reports one entry per invariant per step in registration order.
    let per_step: Vec<&(&str, Verdict)> = all.iter().filter(|(i, _)| *i == id).collect();
    per_step[step].1.clone()
}

#[test]
fn s03_model_generated_deposit_donation_and_redeem_sequences_hold_dilution_and_zero_flow() {
    let mut v = ShareVault::new(0, 0);
    let mut steps = Vec::new();
    // Each tuple is (assets before, assets after), (shares before, shares after).
    let (a0, s0) = (v.assets(), v.shares());
    v.deposit(1_000).unwrap();
    steps.push(share_step(
        0,
        1_000,
        true,
        (a0, v.assets()),
        (s0, v.shares()),
    ));
    let (a0, s0) = (v.assets(), v.shares());
    v.donate(500);
    // A donation changes only assets. It is not a user step, so it is recorded as a transfer.
    steps.push(share_step(1, 500, true, (a0, v.assets()), (s0, v.shares())));
    let (a0, s0) = (v.assets(), v.shares());
    v.deposit(777).unwrap();
    steps.push(share_step(2, 777, true, (a0, v.assets()), (s0, v.shares())));
    let (a0, s0) = (v.assets(), v.shares());
    v.redeem(300).unwrap();
    steps.push(share_step(3, 300, true, (a0, v.assets()), (s0, v.shares())));
    let all = share_verdicts(steps);
    // The first deposit into an empty vault has no prior exchange rate to dilute.
    assert_eq!(verdict_of(&all, "INV-DILUT-001", 0), Verdict::NotApplicable);
    for step in 1..4 {
        assert_eq!(
            verdict_of(&all, "INV-DILUT-001", step),
            Verdict::Held,
            "dilution step {step}"
        );
    }
    for step in 0..4 {
        assert_eq!(
            verdict_of(&all, "INV-ZERO-001", step),
            Verdict::Held,
            "zero-flow step {step}"
        );
    }
}

#[test]
fn s03_over_minting_dilutes_existing_holders_and_a_zero_effect_deposit_is_flagged() {
    // Vault state 15 assets for 10 shares. The model mints floor(7 * 10 / 15) = 4 shares.
    let mut v = ShareVault::new(0, 0);
    v.deposit(10).unwrap();
    v.donate(5);
    let honest = v.preview_deposit(7).unwrap();
    assert_eq!(honest, 4);
    // A program that mints the ceiling (5) lowers the price for everyone: 22 * 10 < 15 * 15.
    let diluting = share_step(0, 7, true, (15, 22), (10, 10 + honest + 1));
    let all = share_verdicts(vec![diluting]);
    assert!(matches!(
        verdict_of(&all, "INV-DILUT-001", 0),
        Verdict::Violated { .. }
    ));
    // The honest mint at the same state holds.
    let honest_step = share_step(0, 7, true, (15, 22), (10, 10 + honest));
    assert_eq!(
        verdict_of(&share_verdicts(vec![honest_step]), "INV-DILUT-001", 0),
        Verdict::Held
    );
    // A deposit of 7 that moves nothing at all is flagged by the zero-flow check.
    let nothing = share_step(0, 7, true, (15, 15), (10, 10));
    assert!(matches!(
        verdict_of(&share_verdicts(vec![nothing]), "INV-ZERO-001", 0),
        Verdict::Violated { .. }
    ));
    // A rejected step is not judged.
    let failed = share_step(0, 7, false, (15, 15), (10, 10));
    let all = share_verdicts(vec![failed]);
    assert_eq!(verdict_of(&all, "INV-DILUT-001", 0), Verdict::NotApplicable);
}

#[test]
fn s03_donation_attack_victim_loss_is_a_model_finding_the_existing_invariants_do_not_see() {
    // Attacker: 1 share for 1 asset, then a 9_999 donation. The model refuses the victim's
    // 9_999 deposit because it would mint no shares.
    let mut v = ShareVault::new(0, 0);
    v.deposit(1).unwrap();
    v.donate(9_999);
    assert_eq!(
        v.clone().deposit(9_999),
        Err(tokenscope_model::accounting::AccountingError::ZeroShares)
    );
    // A program that accepts it anyway moves 9_999 into the vault and mints zero shares. The
    // exchange rate only rises, so dilution holds, and a flow exists, so the zero-flow check holds.
    let accepted = share_step(0, 9_999, true, (10_000, 19_999), (1, 1));
    let all = share_verdicts(vec![accepted]);
    assert_eq!(verdict_of(&all, "INV-DILUT-001", 0), Verdict::Held);
    assert_eq!(verdict_of(&all, "INV-ZERO-001", 0), Verdict::Held);
    // The victim's loss is exact in the model and is outside what these two invariants judge.
    // Customer-defined economic controls would need to assert shares minted > 0 per deposit.
}

/// The reason each built-in records for one position of a trace, in registration order.
fn exclusion(trace: &ExecutionTrace, id: &str, position: usize) -> (Verdict, Option<String>) {
    let registry = InvariantRegistry::with_extended_invariants();
    let version = match trace.observation_model {
        ObservationModel::Escrow => "tokenscope-framework/escrow/v1",
        ObservationModel::Generic => "tokenscope-framework/generic/v1",
    };
    let requirements = PropertyRequirements::new(
        "p",
        "1",
        &trace.target,
        trace.observation_model,
        vec![RequiredProperty {
            property_id: id.into(),
            definition_version: version.into(),
            step_positions: vec![position],
            allow_inapplicable: true,
        }],
    )
    .unwrap();
    let mut trace = trace.clone();
    let verdict = registry
        .evaluate_with_requirements(&mut trace, Some(&requirements))
        .into_iter()
        .find(|e| e.invariant_id == id && e.step_index == position)
        .unwrap()
        .verdict;
    let ledger = trace.required_property_evidence.unwrap();
    let reason = match &ledger.properties[0].positions[0].outcome {
        tokenscope_model::RequiredPropertyOutcome::Inapplicable { reason } => reason.clone(),
        _ => None,
    };
    (verdict, reason)
}

fn assert_excluded(trace: &ExecutionTrace, id: &str, reason: Option<&str>) {
    assert_eq!(
        exclusion(trace, id, 0),
        (Verdict::NotApplicable, reason.map(str::to_owned)),
        "{id}"
    );
}

#[test]
fn an_exclusion_without_the_needed_observation_records_no_reason() {
    // A successful generic deposit whose observation was not captured.
    let ok = generic_trace(
        vec![step(0, DEP, Snapshot::default(), Snapshot::default(), true)],
        vec![],
    );
    for id in [
        "INV-ACCT-001",
        "INV-SOLV-001",
        "INV-ZERO-001",
        "INV-DILUT-001",
    ] {
        assert_excluded(&ok, id, None);
    }
    // A failed step without raw account state cannot be judged for atomicity.
    let failed = generic_trace(
        vec![step(
            0,
            DEP,
            Snapshot::default(),
            Snapshot::default(),
            false,
        )],
        vec![],
    );
    assert_excluded(&failed, "INV-ATOM-001", None);

    // A hook counter on one side only is a gap.
    let before = Snapshot {
        hook_invocations: Some(1),
        ..Snapshot::default()
    };
    let gap = trace(vec![step(0, DEP, before, Snapshot::default(), true)]);
    assert_excluded(&gap, "INV-HOOK-001", None);
}

#[test]
fn an_established_exclusion_names_the_unmet_precondition() {
    let none = Snapshot::default;
    let failed = trace(vec![step(0, DEP, none(), none(), false)]);
    assert_excluded(&failed, "INV-ACCT-001", Some("the step did not succeed"));
    assert_excluded(
        &failed,
        "INV-HOOK-001",
        Some("the snapshots record no transfer hook invocation counter"),
    );
    assert_excluded(
        &failed,
        "INV-PAUSE-001",
        Some("the snapshot records no pause state for the mint"),
    );
    assert_excluded(
        &failed,
        "INV-CPI-001",
        Some("CPI Guard was not enabled on the source account"),
    );

    let generic = generic_trace(vec![step(0, DEP, none(), none(), true)], vec![]);
    assert_excluded(
        &generic,
        "INV-AUTH-001",
        Some("no step in this trace requires rejection"),
    );
}

#[test]
fn an_unsupported_generic_definition_is_never_a_justified_exclusion() {
    let generic = generic_trace(
        vec![step(0, DEP, Snapshot::default(), Snapshot::default(), true)],
        vec![],
    );
    for id in [
        "INV-CONS-001",
        "INV-CUST-001",
        "INV-SYMM-001",
        "INV-PAUSE-001",
        "INV-FREEZE-001",
        "INV-CPI-001",
        "INV-HOOK-001",
    ] {
        assert_excluded(&generic, id, None);
    }
}

#[test]
fn a_flow_the_observation_never_recorded_excludes_nothing() {
    // Observed, but only a vault balance: no liability or share claim was watched.
    let mut deposit = step(0, DEP, Snapshot::default(), Snapshot::default(), true);
    deposit.observation = Some(StepObservation {
        value_flows: vec![flow("USD", "vault", "vault", "balance", 0, 1_000)],
        ..StepObservation::default()
    });
    let vault_only = generic_trace(vec![deposit], vec![]);
    for id in ["INV-ACCT-001", "INV-SOLV-001", "INV-DILUT-001"] {
        assert_excluded(&vault_only, id, None);
    }
}

#[test]
fn a_recorded_value_can_establish_a_generic_exclusion() {
    let mut withdraw = step(
        0,
        Action::Withdraw,
        Snapshot::default(),
        Snapshot::default(),
        true,
    );
    withdraw.observation = Some(StepObservation {
        value_flows: vec![
            flow("USD", "vault", "vault", "balance", 1_000, 0),
            flow("USD", "owed", "user", "liability", 1_000, 0),
        ],
        ..StepObservation::default()
    });
    let observed = generic_trace(vec![withdraw], vec![]);
    assert_excluded(
        &observed,
        "INV-ACCT-001",
        Some("no step in this trace increases a liability paired with a vault balance"),
    );
    assert_excluded(
        &observed,
        "INV-ZERO-001",
        Some("no step in this trace has a non-zero amount"),
    );
}

#[test]
fn held_and_violated_positions_carry_no_reason() {
    for (deposit, held) in [(corrected_deposit(), true), (vulnerable_deposit(), false)] {
        let (verdict, reason) = exclusion(&trace(vec![deposit]), "INV-ACCT-001", 0);
        assert_eq!(verdict == Verdict::Held, held);
        assert_eq!(matches!(verdict, Verdict::Violated { .. }), !held);
        assert_eq!(reason, None);
    }
}

// ---- S12 unobservable token amounts (replacement proposal adopted by the owner's delegate) ------
//
// An account with a confidential balance has a total amount no check can observe. These tests use
// synthetic flows. They involve no proof, key or encrypted amount.

fn amount_step(vault_kind: &str, vault: (i128, i128), shares: (i128, i128)) -> StepRecord {
    let raw = raw_snap("00", 100);
    generic_step(
        0,
        Action::generic_with_amount(0, 7),
        true,
        Some(raw.clone()),
        Some(raw),
        Some(StepObservation {
            value_flows: vec![
                flow("USD", "vault", "vault", vault_kind, vault.0, vault.1),
                flow("USD", "supply", "shares", "shares", shares.0, shares.1),
            ],
            ..StepObservation::default()
        }),
    )
}

const AMOUNT_IDS: [&str; 7] = [
    "INV-ACCT-001",
    "INV-SOLV-001",
    "INV-CONS-001",
    "INV-CUST-001",
    "INV-ZERO-001",
    "INV-DILUT-001",
    "INV-SYMM-001",
];

#[test]
fn s12_an_unobservable_amount_is_never_held_and_the_observable_control_is() {
    let reg = InvariantRegistry::with_extended_invariants();
    let kind = tokenscope_model::UNOBSERVABLE_BALANCE_KIND;
    // Control: the same numbers with an observable vault produce real verdicts.
    let control = generic_trace(vec![amount_step("balance", (15, 22), (10, 14))], vec![]);
    let observable = reg.evaluate(&control);
    for id in ["INV-DILUT-001", "INV-ZERO-001"] {
        let verdict = &observable
            .iter()
            .find(|e| e.invariant_id == id)
            .unwrap()
            .verdict;
        assert_eq!(*verdict, Verdict::Held, "control {id}");
    }
    // Unobservable vault: no amount invariant gives an applicable verdict at all.
    let hidden = generic_trace(vec![amount_step(kind, (15, 22), (10, 14))], vec![]);
    for evaluation in reg.evaluate(&hidden) {
        if AMOUNT_IDS.contains(&evaluation.invariant_id) {
            assert_eq!(
                evaluation.verdict,
                Verdict::NotApplicable,
                "{} must not be held on an unobservable amount",
                evaluation.invariant_id
            );
        }
    }
    // A violation hidden behind an unobservable amount is also not reported as a violation:
    // the check cannot know, so it says so by being not applicable.
    let dilution = generic_trace(vec![amount_step(kind, (15, 22), (10, 15))], vec![]);
    let verdicts = reg.evaluate(&dilution);
    let dilut = verdicts
        .iter()
        .find(|e| e.invariant_id == "INV-DILUT-001")
        .unwrap();
    assert_eq!(dilut.verdict, Verdict::NotApplicable);
    assert!(!has_applicable_verdicts(
        &verdicts
            .into_iter()
            .filter(|e| AMOUNT_IDS.contains(&e.invariant_id))
            .collect::<Vec<_>>()
    ));
}

#[test]
fn s12_the_exclusion_records_why_and_does_not_count_as_a_held_requirement() {
    use tokenscope_model::RequiredPropertyOutcome;
    let reg = InvariantRegistry::with_extended_invariants();
    let mut trace = generic_trace(
        vec![amount_step(
            tokenscope_model::UNOBSERVABLE_BALANCE_KIND,
            (15, 22),
            (10, 14),
        )],
        vec![],
    );
    let requirements = PropertyRequirements::new(
        "s12",
        "1",
        "generic-target",
        ObservationModel::Generic,
        vec![RequiredProperty {
            property_id: "INV-DILUT-001".into(),
            definition_version: "tokenscope-framework/generic/v1".into(),
            step_positions: vec![0],
            allow_inapplicable: false,
        }],
    )
    .unwrap();
    reg.evaluate_with_requirements(&mut trace, Some(&requirements));
    let record = &trace.required_property_evidence.unwrap().properties[0];
    match &record.positions[0].outcome {
        RequiredPropertyOutcome::Inapplicable { reason } => {
            assert!(reason.as_deref().unwrap().contains("not observable"));
        }
        other => panic!("expected an inapplicable position, got {other:?}"),
    }
}

#[test]
fn s12_steps_without_the_unobservable_kind_are_unaffected() {
    let reg = InvariantRegistry::with_extended_invariants();
    let plain = generic_trace(vec![amount_step("balance", (15, 22), (10, 15))], vec![]);
    let dilut = reg
        .evaluate(&plain)
        .into_iter()
        .find(|e| e.invariant_id == "INV-DILUT-001")
        .unwrap();
    assert!(matches!(dilut.verdict, Verdict::Violated { .. }));
}
