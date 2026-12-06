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
