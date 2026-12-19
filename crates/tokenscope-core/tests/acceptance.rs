//! P0 acceptance tests: the same valid scenarios expose the vulnerable escrow's accounting bug
//! and pass against the corrected escrow, using real SVM execution and real Token-2022 state.

use tokenscope_core::{Engine, PropertyRequirements, RequiredProperty};
use tokenscope_invariants::{ACCT_001, Invariant, InvariantDef, InvariantRegistry, Verdict};
use tokenscope_model::{Action, ObservationModel, OutcomeClass, Scenario};
use tokenscope_scenarios::{builtin_suite, generate};

const VULN: &str = "demo-escrow-vulnerable";
const FIXED: &str = "demo-escrow-corrected";

fn by_name<'a>(c: &'a tokenscope_model::Campaign, name: &str) -> &'a tokenscope_model::RunRecord {
    c.runs
        .iter()
        .find(|r| r.scenario.name == name)
        .unwrap_or_else(|| panic!("no scenario {name}"))
}

#[test]
fn fee_scenario_fails_vulnerable_and_passes_corrected() {
    let engine = Engine::new();
    let v = engine.run_scenario(&builtin_suite(VULN)[1]);
    let c = engine.run_scenario(&builtin_suite(FIXED)[1]);
    assert_eq!(v.scenario.name, "fee-2pct-deposit");
    assert_eq!(v.outcome, OutcomeClass::InvariantViolation, "{v:#?}");
    let ids: Vec<_> = v.findings.iter().map(|f| f.invariant_id.as_str()).collect();
    assert_eq!(ids, ["INV-ACCT-001", "INV-SOLV-001"]);
    assert_eq!(c.outcome, OutcomeClass::Pass, "{c:#?}");
    assert!(c.findings.is_empty());
}

#[test]
fn builtin_suite_vulnerable_vs_corrected() {
    let engine = Engine::new();
    let v = engine.run_campaign(VULN, 0, &builtin_suite(VULN));
    let c = engine.run_campaign(FIXED, 0, &builtin_suite(FIXED));

    // Corrected escrow never violates an invariant and never fails setup.
    assert_eq!(
        c.totals().invariant_violations,
        0,
        "{:#?}",
        c.findings().collect::<Vec<_>>()
    );
    assert_eq!(c.totals().setup_errors, 0);

    // Vulnerable escrow: control passes; every fee scenario that moves tokens violates.
    assert_eq!(by_name(&v, "control-no-fee").outcome, OutcomeClass::Pass);
    for name in [
        "fee-2pct-deposit",
        "fee-2pct-deposit-withdraw",
        "fee-rounds-up-tiny-deposit",
        "fee-capped-by-maximum",
        "fee-100pct-consumes-deposit",
        "two-deposits-accumulate",
        "large-amount",
    ] {
        assert_eq!(
            by_name(&v, name).outcome,
            OutcomeClass::InvariantViolation,
            "{name}"
        );
        assert_eq!(
            by_name(&c, name).outcome,
            OutcomeClass::Pass,
            "corrected: {name}"
        );
    }
    // A zero-amount deposit has a zero fee, so it exposes nothing.
    assert_eq!(
        by_name(&v, "zero-amount-deposit").outcome,
        OutcomeClass::Pass
    );
    // Frozen source: the real Token-2022 rejects the deposit; that is an execution failure.
    for run in [&v, &c] {
        assert_eq!(
            by_name(run, "frozen-source-deposit-rejected").outcome,
            OutcomeClass::ExecutionFailure
        );
    }
    // After a thaw the fee bug is exposed again on the vulnerable flavor only.
    assert_eq!(
        by_name(&v, "freeze-thaw-then-deposit").outcome,
        OutcomeClass::InvariantViolation
    );
    assert_eq!(
        by_name(&c, "freeze-thaw-then-deposit").outcome,
        OutcomeClass::Pass
    );
    // Authorization holds on both flavors: the rejected attack is the desired behavior.
    for run in [&v, &c] {
        let r = by_name(run, "unauthorized-withdraw-rejected");
        assert_eq!(r.outcome, OutcomeClass::Pass);
        assert!(r.findings.iter().all(|f| f.invariant_id != "INV-AUTH-001"));
    }
    // Withdrawing with nothing recorded is a valid zero-amount transfer.
    assert_eq!(
        by_name(&v, "withdraw-with-nothing-recorded").outcome,
        OutcomeClass::Pass
    );
    // Rejected instructions are execution failures, not findings.
    for run in [&v, &c] {
        let r = by_name(run, "failure-insufficient-funds");
        assert_eq!(r.outcome, OutcomeClass::ExecutionFailure);
        assert!(r.findings.is_empty());
    }
    assert_eq!(v.totals().setup_errors, 0);
}

#[test]
fn locked_funds_after_vulnerable_deposit_are_visible_as_failed_withdraw() {
    let r = Engine::new().run_scenario(&builtin_suite(VULN)[2]);
    assert_eq!(r.scenario.name, "fee-2pct-deposit-withdraw");
    let trace = r.trace.unwrap();
    assert!(matches!(
        trace.steps[1].status,
        tokenscope_model::StepStatus::Failed { .. }
    ));
}

#[test]
fn setup_problems_are_never_reported_as_violations() {
    let engine = Engine::new();
    let mut s: Scenario = builtin_suite(VULN)[1].clone();
    s.target = "no-such-target".into();
    let r = engine.run_scenario(&s);
    assert_eq!(r.outcome, OutcomeClass::SetupError);
    assert!(r.findings.is_empty() && r.trace.is_none());

    let missing =
        Engine::with_program_dir("/nonexistent-dir").run_scenario(&builtin_suite(VULN)[1]);
    assert_eq!(missing.outcome, OutcomeClass::SetupError);
    assert!(missing.setup_error.unwrap().contains("build-programs.sh"));

    let mut invalid = builtin_suite(VULN)[1].clone();
    invalid.actions.clear();
    assert_eq!(
        engine.run_scenario(&invalid).outcome,
        OutcomeClass::SetupError
    );
}

#[test]
fn campaigns_are_deterministic() {
    let engine = Engine::new();
    let suite = builtin_suite(VULN);
    assert_eq!(
        engine.run_campaign(VULN, 0, &suite),
        engine.run_campaign(VULN, 0, &suite)
    );
}

#[test]
fn seeded_generation_runs_deterministically_and_corrected_never_violates() {
    let engine = Engine::new();
    let a = engine.run_campaign(VULN, 99, &generate(99, 25, VULN));
    let b = engine.run_campaign(VULN, 99, &generate(99, 25, VULN));
    assert_eq!(a, b);
    assert_eq!(a.totals().setup_errors, 0);
    let c = engine.run_campaign(FIXED, 99, &generate(99, 25, FIXED));
    assert_eq!(
        c.totals().invariant_violations,
        0,
        "{:#?}",
        c.findings().collect::<Vec<_>>()
    );
    // Any vulnerable finding must come from a scenario that actually deposits under a fee.
    for f in a.findings() {
        let fee = f.reproduction.scenario.mint.transfer_fee.is_some();
        let deposits = f
            .reproduction
            .scenario
            .actions
            .iter()
            .any(|x| matches!(x, Action::Deposit { amount } if *amount > 0));
        assert!(fee && deposits, "unexpected finding {f:#?}");
    }
}

struct MockVaultAdapter;

impl tokenscope_core::TargetAdapter for MockVaultAdapter {
    fn target_id(&self) -> &str {
        "custom-vault-target"
    }

    fn run(
        &self,
        scenario: &Scenario,
    ) -> Result<tokenscope_model::ExecutionTrace, tokenscope_executor::ExecError> {
        let snap_before = tokenscope_model::Snapshot {
            vault_amount: 500,
            escrow_recorded: 500,
            depositor_balance: 1000,
            ..tokenscope_model::Snapshot::default()
        };
        let snap_after = tokenscope_model::Snapshot {
            vault_amount: 1500,
            escrow_recorded: 1500,
            depositor_balance: 0,
            ..tokenscope_model::Snapshot::default()
        };
        let step = tokenscope_model::StepRecord {
            index: 42,
            action: scenario
                .actions
                .first()
                .cloned()
                .unwrap_or(Action::Deposit { amount: 1000 }),
            before: snap_before,
            after: snap_after,
            status: tokenscope_model::StepStatus::Ok,
            logs: vec!["Program log: Vault credited deposit".into()],
            compute_units: 450,
            raw_before: None,
            raw_after: None,
            observation: None,
        };
        let mut trace = tokenscope_model::ExecutionTrace::new(
            scenario.id(),
            self.target_id().into(),
            snap_before,
            vec![],
        );
        trace.steps.push(step);
        Ok(trace)
    }
}

const ESCROW_DEFINITION: &str = "tokenscope-framework/escrow/v1";

fn required_acct(positions: Vec<usize>) -> RequiredProperty {
    RequiredProperty {
        property_id: ACCT_001.id.into(),
        definition_version: ESCROW_DEFINITION.into(),
        step_positions: positions,
        allow_inapplicable: false,
    }
}

fn requirements(target: &str, properties: Vec<RequiredProperty>) -> PropertyRequirements {
    PropertyRequirements::new(
        "synthetic-requirements",
        "1",
        target,
        ObservationModel::Escrow,
        properties,
    )
    .unwrap()
}

#[test]
fn required_evidence_preserves_pass_with_partial_coverage_and_archived_unknown() {
    let adapter = MockVaultAdapter;
    let scenario = builtin_suite(FIXED).remove(0);
    let campaign = Engine::new()
        .with_property_requirements(requirements(
            "custom-vault-target",
            vec![required_acct(vec![0, 1])],
        ))
        .run_campaign_with_adapter("custom-vault-target", 0, &[scenario], &adapter);
    let bytes = campaign.to_json();
    let saved = tokenscope_model::Campaign::from_json(&bytes).unwrap();
    assert_eq!(campaign, saved);
    let run = &saved.runs[0];
    assert_eq!(run.outcome, OutcomeClass::Pass);
    let trace = run.trace.as_ref().unwrap();
    assert_eq!(trace.has_applicable_verdicts, Some(true));
    let evidence = trace.required_property_evidence.as_ref().unwrap();
    assert_eq!(evidence.observation_sha256, trace.observation_sha256());
    assert_eq!(evidence.profile_id, "synthetic-requirements");
    assert!(bytes.contains(r#""producer_namespace": "campaign_registry""#));
    assert!(!evidence.is_complete());
    assert_eq!(evidence.is_satisfied(), None);
    assert_eq!(evidence.applicable_positions(), 1);
    let property = &evidence.properties[0];
    assert_eq!(property.expected.as_deref(), Some(ACCT_001.expected));
    assert_eq!(property.positions[0].step_index, 0);
    assert_eq!(trace.steps[0].index, 42);
    assert_eq!(property.positions[0].status(), "held");
    assert_eq!(property.positions[1].status(), "missing");

    let archive = include_str!("../../../fuzz/corpus/parse_campaign/cp_4f9c4e631b104655.json");
    let archive = tokenscope_model::Campaign::from_json(archive).unwrap();
    let legacy_trace = archive.runs[0].trace.as_ref().unwrap();
    assert!(legacy_trace.required_property_evidence.is_none());
    assert_eq!(legacy_trace.has_applicable_verdicts, None);
}

#[test]
fn required_evidence_distinguishes_complete_held_and_complete_violated() {
    for (target, satisfied, outcome) in [
        (FIXED, true, OutcomeClass::Pass),
        (VULN, false, OutcomeClass::InvariantViolation),
    ] {
        let run = Engine::new()
            .with_property_requirements(requirements(target, vec![required_acct(vec![0])]))
            .run_scenario(&builtin_suite(target)[1]);
        assert_eq!(run.outcome, outcome);
        let trace = run.trace.unwrap();
        assert_eq!(trace.has_applicable_verdicts, Some(true));
        let evidence = trace.required_property_evidence.unwrap();
        assert!(evidence.is_complete());
        assert_eq!(evidence.is_satisfied(), Some(satisfied));
        assert_eq!(evidence.properties[0].is_satisfied(), Some(satisfied));
    }
}

struct UnexplainedProperty;

impl Invariant for UnexplainedProperty {
    fn def(&self) -> InvariantDef {
        ACCT_001
    }

    fn definition_version(&self, _: ObservationModel) -> Option<&'static str> {
        Some(ESCROW_DEFINITION)
    }

    fn evaluate(&self, _: &tokenscope_model::StepRecord) -> Verdict {
        Verdict::NotApplicable
    }
}

struct ExcludedProperty;

impl Invariant for ExcludedProperty {
    fn def(&self) -> InvariantDef {
        ACCT_001
    }

    fn definition_version(&self, _: ObservationModel) -> Option<&'static str> {
        Some(ESCROW_DEFINITION)
    }

    fn evaluate(&self, _: &tokenscope_model::StepRecord) -> Verdict {
        Verdict::NotApplicable
    }

    fn inapplicability_reason(
        &self,
        _: &tokenscope_model::ExecutionTrace,
        _: &tokenscope_model::StepRecord,
    ) -> Option<&'static str> {
        Some("synthetic control disables this check")
    }
}

#[test]
fn required_evidence_accounts_for_only_authorized_exclusions() {
    let scenario = builtin_suite(FIXED).remove(0);
    for allow_inapplicable in [false, true] {
        let mut registry = InvariantRegistry::empty();
        registry.register(ExcludedProperty);
        let mut property = required_acct(vec![0]);
        property.allow_inapplicable = allow_inapplicable;
        let engine = Engine::with_invariants(registry)
            .with_property_requirements(requirements("custom-vault-target", vec![property]));
        let trace = engine
            .run_scenario_with_adapter(&scenario, &MockVaultAdapter)
            .trace
            .unwrap();
        assert_eq!(trace.has_applicable_verdicts, Some(false));
        let evidence = trace.required_property_evidence.unwrap();
        assert_eq!(evidence.is_complete(), allow_inapplicable);
        assert_eq!(evidence.is_satisfied(), None);
        assert_eq!(evidence.applicable_positions(), 0);
        assert_eq!(evidence.properties[0].positions[0].status(), "inapplicable");
    }
    let mut property = required_acct(vec![0]);
    property.allow_inapplicable = true;
    let run = Engine::new()
        .with_property_requirements(requirements(FIXED, vec![property]))
        .run_scenario(
            &builtin_suite(FIXED)
                .into_iter()
                .find(|scenario| scenario.name == "withdraw-with-nothing-recorded")
                .unwrap(),
        );
    let evidence = run.trace.unwrap().required_property_evidence.unwrap();
    assert_eq!(
        evidence.properties[0].positions[0].outcome,
        tokenscope_model::RequiredPropertyOutcome::Inapplicable {
            reason: Some("the step action is not a deposit".into())
        }
    );
    // Accounted for, with no applicable check, so nothing is established as satisfied.
    assert!(evidence.is_complete());
    assert_eq!(evidence.is_satisfied(), None);

    // A producer that gives no reason stays incomplete even with permission to exclude.
    let mut registry = InvariantRegistry::empty();
    registry.register(UnexplainedProperty);
    let mut property = required_acct(vec![0]);
    property.allow_inapplicable = true;
    let evidence = Engine::with_invariants(registry)
        .with_property_requirements(requirements("custom-vault-target", vec![property]))
        .run_scenario_with_adapter(&scenario, &MockVaultAdapter)
        .trace
        .unwrap()
        .required_property_evidence
        .unwrap();
    assert_eq!(evidence.properties[0].positions[0].status(), "inapplicable");
    assert!(!evidence.is_complete());
}

#[test]
fn required_evidence_does_not_resolve_legacy_or_ambiguous_definitions() {
    let mut registry = InvariantRegistry::empty();
    registry.register(tokenscope_core::FnInvariant::new(ACCT_001, |_| {
        Verdict::Held
    }));
    let scenario = builtin_suite(FIXED).remove(0);
    let declaration = requirements("custom-vault-target", vec![required_acct(vec![0])]);
    for reason in ["definition_version_unknown", "definition_ambiguous"] {
        let trace = Engine::with_invariants(registry.clone())
            .with_property_requirements(declaration.clone())
            .run_scenario_with_adapter(&scenario, &MockVaultAdapter)
            .trace
            .unwrap();
        assert_eq!(trace.has_applicable_verdicts, Some(true));
        assert!(trace.to_json().contains(reason));
        let evidence = trace.required_property_evidence.unwrap();
        assert!(!evidence.is_complete());
        assert_eq!(evidence.is_satisfied(), None);
        assert_eq!(evidence.properties[0].positions[0].status(), "unknown");
        registry.register(ExcludedProperty);
    }

    let unmatched = Engine::new()
        .with_property_requirements(requirements(FIXED, vec![required_acct(vec![0])]))
        .run_scenario_with_adapter(&scenario, &MockVaultAdapter);
    assert!(
        unmatched
            .trace
            .unwrap()
            .required_property_evidence
            .is_none()
    );
    assert!(
        PropertyRequirements::new(
            "synthetic",
            "1",
            FIXED,
            ObservationModel::Escrow,
            vec![required_acct(vec![0, 0])],
        )
        .is_err()
    );
}

#[test]
fn second_target_adapter_can_be_executed_and_generates_valid_campaign() {
    let engine = Engine::new();
    let adapter = MockVaultAdapter;
    let s = builtin_suite(VULN)[0].clone();
    let r = engine.run_scenario_with_adapter(&s, &adapter);
    assert_eq!(r.outcome, OutcomeClass::Pass);
    assert!(r.trace.is_some());

    let c = engine.run_campaign_with_adapter("custom-vault-target", 42, &[s], &adapter);
    assert_eq!(c.runs.len(), 1);
    assert_eq!(c.totals().passed, 1);
    assert_eq!(c.totals().invariant_violations, 0);
}

#[test]
fn campaign_report_distinguishes_unchecked_success_from_held_and_missing_evidence() {
    use tokenscope_core::{InvariantRegistry, TargetAdapter};
    use tokenscope_model::Campaign;
    use tokenscope_report::{Report, render_json, render_junit, render_markdown, render_text};

    let adapter = MockVaultAdapter;
    let scenario = builtin_suite(VULN).remove(0);
    let unchecked = Engine::with_invariants(InvariantRegistry::empty())
        .run_scenario_with_adapter(&scenario, &adapter);
    let held = Engine::new().run_scenario_with_adapter(&scenario, &adapter);
    let mut archived = held.clone();
    archived.trace = Some(adapter.run(&scenario).unwrap());
    let campaign = Campaign::new(
        adapter.target_id().into(),
        0,
        vec![unchecked, held, archived],
    );
    assert_eq!(campaign.totals().passed, 3);

    let saved = Campaign::from_json(&campaign.to_json()).unwrap();
    let report = Report::from_json(&render_json(&saved)).unwrap();
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.runs[0].has_applicable_verdicts, Some(false));
    assert_eq!(report.runs[1].has_applicable_verdicts, Some(true));
    assert_eq!(report.runs[2].has_applicable_verdicts, None);
    assert_eq!(report.totals.passed, 3);

    for report in [
        render_text(&saved),
        render_markdown(&saved),
        render_junit(&saved),
    ] {
        assert!(
            report.contains("no applicable invariant checks"),
            "{report}"
        );
        assert!(
            report.contains("applicable invariant checks held"),
            "{report}"
        );
        assert!(
            report.contains("invariant applicability unavailable"),
            "{report}"
        );
    }
    assert!(render_junit(&saved).contains(r#"failures="0" errors="0" skipped="0""#));
}

#[test]
fn extended_invariants_evaluated_on_real_vulnerable_and_corrected_contracts() {
    use tokenscope_scenarios::{extension_suite, mint_profile_suite};

    let engine = Engine::with_extended_invariants();
    assert_eq!(engine.catalog().len(), 13);

    // 1. Real vulnerable contract breaches accounting & solvency invariants
    let v_run = engine.run_scenario(&builtin_suite(VULN)[1]); // fee-2pct-deposit
    let v_ids: Vec<_> = v_run
        .findings
        .iter()
        .map(|f| f.invariant_id.as_str())
        .collect();
    assert!(v_ids.contains(&"INV-ACCT-001"), "missing ACCT: {v_ids:?}");
    assert!(v_ids.contains(&"INV-SOLV-001"), "missing SOLV: {v_ids:?}");

    // 2. Corrected contract fee-2pct-deposit and deposit-withdraw pass all 13 invariants
    for idx in [1, 2] {
        let c_run = engine.run_scenario(&builtin_suite(FIXED)[idx]);
        assert_eq!(
            c_run.outcome,
            OutcomeClass::Pass,
            "corrected suite[{idx}] should pass extended invariants: {:#?}",
            c_run.findings
        );
    }

    // 3. Corrected contract passes core 6 invariants on 100%-fee scenario,
    //    but extended Engine catches INV-ZERO-001 truncation.
    let core_100 = Engine::new().run_scenario(&builtin_suite(FIXED)[5]);
    assert_eq!(core_100.outcome, OutcomeClass::Pass);
    let ext_100 = engine.run_scenario(&builtin_suite(FIXED)[5]);
    assert_eq!(ext_100.outcome, OutcomeClass::InvariantViolation);
    assert!(
        ext_100
            .findings
            .iter()
            .any(|f| f.invariant_id == "INV-ZERO-001"),
        "expected INV-ZERO-001 finding, got: {:#?}",
        ext_100.findings
    );

    // 4. Extension policy invariants (PAUSE/FREEZE/CPI/HOOK) never false-positive on extension suite
    let ext_camp = engine.run_campaign(FIXED, 0, &extension_suite(FIXED));
    assert_eq!(ext_camp.totals().setup_errors, 0);
    for run in &ext_camp.runs {
        for f in &run.findings {
            assert!(
                !matches!(
                    f.invariant_id.as_str(),
                    "INV-PAUSE-001" | "INV-FREEZE-001" | "INV-CPI-001" | "INV-HOOK-001"
                ),
                "unexpected policy false positive in {}: {:#?}",
                run.scenario.name,
                f
            );
        }
    }

    // 5. Combined mint profile suite executes cleanly with extended invariants
    let profiles = mint_profile_suite(FIXED);
    let prof_camp = engine.run_campaign(FIXED, 0, &profiles);
    assert_eq!(prof_camp.totals().setup_errors, 0);

    let rwa = by_name(&prof_camp, "profile-rwa-regulated-mint");
    assert_eq!(rwa.outcome, OutcomeClass::InvariantViolation);
    assert!(
        rwa.findings
            .iter()
            .any(|f| f.invariant_id == "INV-CUST-001")
    );
    assert!(
        !rwa.findings
            .iter()
            .any(|f| matches!(f.invariant_id.as_str(), "INV-PAUSE-001" | "INV-FREEZE-001"))
    );

    let cpi_pause = by_name(&prof_camp, "profile-cpi-guarded-pausable-fee");
    assert_eq!(
        cpi_pause.outcome,
        OutcomeClass::ExecutionFailure,
        "{:#?}",
        cpi_pause.findings
    );
    assert!(cpi_pause.findings.is_empty(), "{:#?}", cpi_pause.findings);

    let dust = by_name(&prof_camp, "profile-micro-fee-dust-truncation");
    assert_eq!(dust.outcome, OutcomeClass::InvariantViolation);
    assert!(
        dust.findings
            .iter()
            .any(|f| f.invariant_id == "INV-ZERO-001")
    );

    let freeze_wd = by_name(&prof_camp, "profile-freeze-source-allows-withdraw-dest");
    assert_eq!(
        freeze_wd.outcome,
        OutcomeClass::ExecutionFailure,
        "{:#?}",
        freeze_wd.findings
    );
    assert!(freeze_wd.findings.is_empty(), "{:#?}", freeze_wd.findings);
    let wd_trace = freeze_wd.trace.as_ref().expect("freeze withdraw trace");
    assert_eq!(wd_trace.steps[3].action, Action::Withdraw);
    assert_eq!(wd_trace.steps[3].status, tokenscope_model::StepStatus::Ok);
    assert!(wd_trace.steps[3].before.depositor_frozen);

    let hooked = by_name(&prof_camp, "profile-hooked-rwa-pause-freeze");
    assert_eq!(hooked.outcome, OutcomeClass::ExecutionFailure);
    assert!(hooked.findings.is_empty(), "{:#?}", hooked.findings);
}

struct HookFlagInvariant;

impl tokenscope_core::Invariant for HookFlagInvariant {
    fn def(&self) -> tokenscope_core::InvariantDef {
        tokenscope_core::InvariantDef {
            id: "INV-HOOK-FLAG-001",
            name: "Hook SetReject toggles raw account digest",
            description: "Successful SetReject steps mutate the hook counter account bytes.",
            preconditions: &["target is demo-hook-generic", "step succeeded"],
            expected: "raw_data_digest delta present on counter",
            exceptions: &[],
            level: tokenscope_invariants::InvariantLevel::Custom,
        }
    }

    fn is_applicable(&self, trace: &tokenscope_model::ExecutionTrace) -> bool {
        trace.target == "demo-hook-generic"
            && trace.observation_model == tokenscope_model::ObservationModel::Generic
    }

    fn evaluate(&self, step: &tokenscope_model::StepRecord) -> tokenscope_invariants::Verdict {
        if step.status != tokenscope_model::StepStatus::Ok {
            return tokenscope_invariants::Verdict::NotApplicable;
        }
        let mutated = step.observation.as_ref().is_some_and(|obs| {
            obs.state_deltas
                .iter()
                .any(|d| d.contract == "counter" && d.var_name == "raw_data_digest")
        });
        if mutated {
            tokenscope_invariants::Verdict::Held
        } else {
            tokenscope_invariants::Verdict::Violated {
                observed: "counter account raw_data_digest did not change".into(),
            }
        }
    }
}

fn demo_hook_generic_spec() -> tokenscope_core::GenericBatchSpec {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericBatchSpec, GenericSbfConfig, SbfAccountMetaSpec, SbfCallSpec,
        default_program_dir,
    };
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: "demo-hook-generic".into(),
            program_id: None,
            elf_path: default_program_dir().join("demo_hook.so"),
            extra_programs: vec![],
            mints: vec![],
            accounts: vec![AccountSetupSpec {
                label: "counter".into(),
                pubkey: None,
                role: "protocol".into(),
                kind: "program_owned".into(),
                mint: None,
                owner_label: Some("target".into()),
                associated: false,
                initial_amount: None,
                lamports: None,
                space: Some(17),
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            }],
            setup_calls: vec![],
        },
        scenario: None,
        calls: vec![
            SbfCallSpec {
                program_label: None,
                data_hex: "f001".into(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("admin".into()),
                fn_name: Some("set_reject_on".into()),
            },
            SbfCallSpec {
                program_label: None,
                data_hex: "f000".into(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("admin".into()),
                fn_name: Some("set_reject_off".into()),
            },
            SbfCallSpec {
                program_label: None,
                data_hex: String::new(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("attacker".into()),
                fn_name: Some("invalid_empty".into()),
            },
        ],
        checks: vec![],
    }
}

fn generic_escrow_spec(target_id: &str, elf_name: &str) -> tokenscope_core::GenericBatchSpec {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericBatchSpec, GenericSbfConfig, MintSetupSpec, SbfAccountMetaSpec,
        SbfCallSpec, SeedSpec, U64FieldSpec, default_program_dir,
    };
    let meta = |label: &str, is_signer: bool, is_writable: bool| SbfAccountMetaSpec {
        label: label.into(),
        pubkey: None,
        is_signer,
        is_writable,
    };
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: target_id.into(),
            program_id: None,
            elf_path: default_program_dir().join(elf_name),
            extra_programs: vec![],
            mints: vec![MintSetupSpec {
                label: "mint".into(),
                seed_label: None,
                decimals: 6,
                transfer_fee_bp: None,
                maximum_fee: None,
                pausable: false,
                default_frozen: None,
                freeze_authority: None,
                permanent_delegate: None,
                hook_program_label: None,
            }],
            accounts: vec![
                AccountSetupSpec {
                    label: "depositor".into(),
                    pubkey: None,
                    role: "depositor".into(),
                    kind: "system".into(),
                    mint: None,
                    owner_label: None,
                    associated: false,
                    initial_amount: None,
                    lamports: None,
                    space: None,
                    data_hex: None,
                    pda_seeds: vec![],
                    pda_program_label: None,
                    u64_fields: vec![],
                    authority_offsets: vec![],
                },
                AccountSetupSpec {
                    label: "escrow_state".into(),
                    pubkey: None,
                    role: "protocol".into(),
                    kind: "program_owned".into(),
                    mint: None,
                    owner_label: Some("target".into()),
                    associated: false,
                    initial_amount: None,
                    lamports: None,
                    space: Some(105),
                    data_hex: None,
                    pda_seeds: vec![],
                    pda_program_label: None,
                    u64_fields: vec![U64FieldSpec {
                        name: "escrow_recorded".into(),
                        offset: 97,
                        kind: "liability".into(),
                        asset: Some("mint".into()),
                    }],
                    authority_offsets: vec![1],
                },
                AccountSetupSpec {
                    label: "escrow_authority".into(),
                    pubkey: None,
                    role: "protocol".into(),
                    kind: "pda".into(),
                    mint: None,
                    owner_label: None,
                    associated: false,
                    initial_amount: None,
                    lamports: None,
                    space: None,
                    data_hex: None,
                    pda_seeds: vec![
                        SeedSpec::Utf8 {
                            value: "escrow".into(),
                        },
                        SeedSpec::Account {
                            label: "escrow_state".into(),
                        },
                    ],
                    pda_program_label: None,
                    u64_fields: vec![],
                    authority_offsets: vec![],
                },
                AccountSetupSpec {
                    label: "vault".into(),
                    pubkey: None,
                    role: "vault".into(),
                    kind: "token".into(),
                    mint: Some("mint".into()),
                    owner_label: Some("escrow_authority".into()),
                    associated: false,
                    initial_amount: Some(0),
                    lamports: None,
                    space: None,
                    data_hex: None,
                    pda_seeds: vec![],
                    pda_program_label: None,
                    u64_fields: vec![],
                    authority_offsets: vec![],
                },
                AccountSetupSpec {
                    label: "depositor_source".into(),
                    pubkey: None,
                    role: "depositor".into(),
                    kind: "token".into(),
                    mint: Some("mint".into()),
                    owner_label: Some("depositor".into()),
                    associated: false,
                    initial_amount: Some(10_000),
                    lamports: None,
                    space: None,
                    data_hex: None,
                    pda_seeds: vec![],
                    pda_program_label: None,
                    u64_fields: vec![],
                    authority_offsets: vec![],
                },
            ],
            setup_calls: vec![SbfCallSpec {
                program_label: None,
                data_hex: "00".into(),
                accounts: vec![
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("mint", false, false),
                    meta("vault", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("init".into()),
            }],
        },
        scenario: None,
        calls: vec![
            SbfCallSpec {
                program_label: None,
                data_hex: "01e803000000000000".into(),
                accounts: vec![
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("depositor_source", false, true),
                    meta("vault", false, true),
                    meta("mint", false, false),
                    meta("token2022", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("deposit".into()),
            },
            SbfCallSpec {
                program_label: None,
                data_hex: "02".into(),
                accounts: vec![
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("vault", false, true),
                    meta("depositor_source", false, true),
                    meta("mint", false, false),
                    meta("token2022", false, false),
                    meta("escrow_authority", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("withdraw".into()),
            },
        ],
        checks: vec![],
    }
}

#[test]
fn generic_non_escrow_sbf_target_enforces_applicability_and_custom_invariants() {
    let mut engine = Engine::with_extended_invariants();
    engine
        .register_sbf_target(demo_hook_generic_spec())
        .register_invariant(HookFlagInvariant);
    assert!(
        engine
            .known_targets()
            .iter()
            .any(|t| t == "demo-hook-generic")
    );

    let scenario = Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "hook-toggle-and-reject".into(),
        seed: 7,
        target: "demo-hook-generic".into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: None,
        },
        extensions: vec![],
        initial_balance: 0,
        actions: vec![
            Action::generic(0),
            Action::generic(1),
            Action::generic_rejected(2),
        ],
    };

    let run = engine.run_scenario(&scenario);
    assert_eq!(run.outcome, OutcomeClass::Pass, "{run:#?}");
    assert!(run.findings.is_empty(), "{:#?}", run.findings);

    let trace = run.trace.as_ref().expect("generic trace");
    assert_eq!(
        trace.observation_model,
        tokenscope_model::ObservationModel::Generic
    );
    let applicable_ids: Vec<&str> = engine
        .registry()
        .applicable_catalog(trace)
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert!(
        applicable_ids.contains(&"INV-ATOM-001"),
        "{applicable_ids:?}"
    );
    assert!(
        applicable_ids.contains(&"INV-AUTH-001"),
        "{applicable_ids:?}"
    );
    assert!(
        applicable_ids.contains(&"INV-HOOK-FLAG-001"),
        "{applicable_ids:?}"
    );
    for excluded in [
        "INV-ACCT-001",
        "INV-SOLV-001",
        "INV-CONS-001",
        "INV-CUST-001",
        "INV-PAUSE-001",
        "INV-FREEZE-001",
        "INV-CPI-001",
        "INV-HOOK-001",
    ] {
        assert!(
            !applicable_ids.contains(&excluded),
            "{excluded} must not apply to non-vault generic target: {applicable_ids:?}"
        );
    }

    let evals = engine.registry().evaluate(trace);
    assert!(tokenscope_core::has_applicable_verdicts(&evals));

    let campaign =
        tokenscope_model::Campaign::new(scenario.target.clone(), scenario.seed, vec![run]);
    let report = tokenscope_report::build_report(&campaign);
    assert_eq!(report.runs[0].has_applicable_verdicts, Some(true));
    assert_eq!(report.runs[0].expected_rejections, Some(1));
    assert!(tokenscope_report::render_text(&campaign).contains("expected rejections: 1"));

    let bad_slot = Scenario {
        actions: vec![Action::generic(42)],
        ..scenario
    };
    let err_run = engine.run_scenario(&bad_slot);
    assert_eq!(err_run.outcome, OutcomeClass::SetupError);
    assert!(err_run.findings.is_empty());
}

#[test]
fn generic_sbf_target_runs_campaign_replays_and_minimizes_through_engine() {
    let mut engine = Engine::new();
    engine
        .register_sbf_target(generic_escrow_spec(
            "generic-escrow-vulnerable",
            "demo_escrow_vulnerable.so",
        ))
        .register_sbf_target(generic_escrow_spec(
            "generic-escrow-corrected",
            "demo_escrow_corrected.so",
        ));

    let fee_scenario = |target: &str| Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "generic-2pct-noisy".into(),
        seed: 11,
        target: target.into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: Some(tokenscope_model::TransferFeeParams {
                basis_points: 200,
                maximum_fee: u64::MAX,
            }),
        },
        extensions: vec![],
        initial_balance: 10_000,
        actions: vec![
            Action::generic_with_amount(0, 500),
            Action::generic(1),
            Action::generic_with_amount(0, 1_000),
        ],
    };
    let control_scenario = |target: &str| Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "generic-plain-control".into(),
        seed: 12,
        target: target.into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: None,
        },
        extensions: vec![],
        initial_balance: 10_000,
        actions: vec![Action::generic_with_amount(0, 1_000)],
    };

    let vuln_camp = engine.run_campaign(
        "generic-escrow-vulnerable",
        11,
        &[
            fee_scenario("generic-escrow-vulnerable"),
            control_scenario("generic-escrow-vulnerable"),
        ],
    );
    assert_eq!(vuln_camp.runs[0].outcome, OutcomeClass::InvariantViolation);
    assert_eq!(vuln_camp.runs[1].outcome, OutcomeClass::Pass);
    let acct_finding = vuln_camp.runs[0]
        .findings
        .iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .expect("generic vulnerable must trigger INV-ACCT-001");
    assert!(
        vuln_camp.runs[0]
            .findings
            .iter()
            .any(|f| f.invariant_id == "INV-SOLV-001"),
        "generic vulnerable must trigger INV-SOLV-001"
    );
    assert!(
        acct_finding.deltas.iter().all(|d| d.account != "unknown"),
        "generic findings must carry resolved addresses: {:?}",
        acct_finding.deltas
    );

    let corr_camp = engine.run_campaign(
        "generic-escrow-corrected",
        11,
        &[
            fee_scenario("generic-escrow-corrected"),
            control_scenario("generic-escrow-corrected"),
        ],
    );
    assert_eq!(corr_camp.totals().invariant_violations, 0, "{corr_camp:#?}");
    assert_eq!(corr_camp.totals().passed, 2);

    let replay = engine.replay_finding(acct_finding);
    assert!(replay.reproduced);
    assert_eq!(replay.run, vuln_camp.runs[0]);

    let (minimized_finding, report) = engine
        .minimize(acct_finding, tokenscope_shrinker::ShrinkConfig::default())
        .expect("generic finding must minimize");
    let min_sc = minimized_finding
        .minimized
        .expect("minimized scenario present");
    assert_eq!(
        min_sc.actions.len(),
        1,
        "should shrink 3 steps to 1: {min_sc:?}"
    );
    assert!(
        min_sc.actions[0].amount().unwrap_or(u64::MAX) < 500,
        "should shrink amount below 500: {:?}",
        min_sc.actions[0]
    );
    assert!(report.accepted > 0);
}

#[test]
fn existing_escrow_scenario_and_finding_ids_are_preserved() {
    let engine = Engine::new();
    let sc = &builtin_suite(VULN)[1];
    assert_eq!(sc.id(), "sc_3573a0f4384e7945");
    let run = engine.run_scenario(sc);
    let acct = run
        .findings
        .iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .expect("INV-ACCT-001 finding");
    assert_eq!(acct.id, "fd_eb4facd442285199");
}

#[test]
fn parallel_campaign_preserves_serial_order_and_honors_cancellation() {
    use std::{num::NonZeroUsize, sync::atomic::AtomicBool};

    let engine = Engine::new();
    let mut scenarios = builtin_suite(FIXED);
    let mut unavailable = scenarios[0].clone();
    unavailable.target = "unregistered-test-target".into();
    scenarios.insert(1, unavailable);
    let expected = engine.run_campaign(FIXED, 7, &scenarios);
    let jobs = NonZeroUsize::new(3).unwrap();
    let output = engine
        .run_campaign_parallel(FIXED, 7, &scenarios, jobs, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(output, expected);
    assert_eq!(output.to_json(), expected.to_json());
    assert!(
        engine
            .run_campaign_parallel(FIXED, 7, &scenarios, jobs, &AtomicBool::new(true))
            .is_none()
    );
}

#[test]
fn campaign_cancellation_discards_partial_runs() {
    use std::{
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };
    use tokenscope_core::TargetAdapter;

    struct CancellingAdapter {
        cancelled: Arc<AtomicBool>,
        started: Arc<AtomicUsize>,
    }

    impl TargetAdapter for CancellingAdapter {
        fn target_id(&self) -> &str {
            MockVaultAdapter.target_id()
        }

        fn run(
            &self,
            scenario: &Scenario,
        ) -> Result<tokenscope_model::ExecutionTrace, tokenscope_executor::ExecError> {
            self.started.fetch_add(1, Ordering::Relaxed);
            self.cancelled.store(true, Ordering::Relaxed);
            MockVaultAdapter.run(scenario)
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let adapter = CancellingAdapter {
        cancelled: cancelled.clone(),
        started: started.clone(),
    };
    let target = adapter.target_id().to_string();
    let engine = Engine::new().with_target(adapter);
    let mut scenario = builtin_suite(FIXED).remove(0);
    scenario.target = target.clone();
    let scenarios = vec![scenario; 3];

    assert!(
        engine
            .run_campaign_parallel(&target, 1, &scenarios, NonZeroUsize::MIN, &cancelled)
            .is_none()
    );
    assert_eq!(started.load(Ordering::Relaxed), 1);
}

mod deterministic_evidence {
    use std::{collections::BTreeMap, fs, path::Path, process::Command};

    use tokenscope_core::Engine;
    use tokenscope_model::runtime_identity::{RuntimeExpectations, RuntimeIdentity, Verdict};
    use tokenscope_model::{Campaign, CorpusCase, Expectation, trace::evidence_sha256};

    const LOCK: &str = include_str!("../../../Cargo.lock");
    const CONTROLS: [(&str, &str); 2] = [
        (
            "corrected",
            include_str!("../../../fixtures/corpus/rc_887f80cfe420065b.json"),
        ),
        (
            "vulnerable",
            include_str!("../../../fixtures/corpus/rc_57eb493188fffb5c.json"),
        ),
    ];

    fn locked_version(crate_name: &str) -> &str {
        let mut versions = LOCK.split("[[package]]").filter_map(|package| {
            let mut lines = package.trim().lines();
            if lines.next()? != format!("name = \"{crate_name}\"") {
                return None;
            }
            lines
                .next()?
                .strip_prefix("version = \"")?
                .strip_suffix('"')
        });
        let version = versions
            .next()
            .expect("runtime crate must occur in the lock");
        assert!(
            versions.next().is_none(),
            "ambiguous runtime crate: {crate_name}"
        );
        version
    }

    fn compiler() -> String {
        let rustc = Command::new("rustc").arg("-vV").output().unwrap();
        assert!(rustc.status.success());
        String::from_utf8(rustc.stdout).unwrap()
    }

    fn normalized(mut campaign: Campaign) -> String {
        for run in &mut campaign.runs {
            if let Some(environment) = run
                .trace
                .as_mut()
                .and_then(|trace| trace.environment.as_mut())
            {
                environment.host_os.clear();
                environment.host_arch.clear();
            }
        }
        campaign.to_json()
    }

    #[test]
    fn e11_controls_serialize_repeatably() {
        let compiler = compiler();
        let mut identity = format!(
            "contract=1\nbuild_profile={}\nlock_sha256={}\n",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            evidence_sha256(LOCK.as_bytes())
        );
        for line in compiler
            .lines()
            .filter(|line| line.starts_with("release: ") || line.starts_with("commit-hash: "))
        {
            identity.push_str(line);
            identity.push('\n');
        }
        for name in [
            "mollusk-svm",
            "solana-program-runtime",
            "solana-svm-feature-set",
            "solana-sbpf",
        ] {
            identity.push_str(&format!("{name}={}\n", locked_version(name)));
        }
        let engine = Engine::new();
        let mut artifacts = BTreeMap::new();
        let mut results = String::new();
        for (name, saved) in CONTROLS {
            let control = CorpusCase::from_json(saved).unwrap();
            let first = engine.run_campaign(
                &control.scenario.target,
                control.scenario.seed,
                std::slice::from_ref(&control.scenario),
            );
            let second = engine.run_campaign(
                &control.scenario.target,
                control.scenario.seed,
                std::slice::from_ref(&control.scenario),
            );
            let observed = Expectation::from_run(&first.runs[0]);
            assert_eq!(observed, control.expect);
            // The outcome expected on THIS runtime, recorded for it and for no other.
            let features = [
                format!(
                    "solana-program-runtime@{}",
                    locked_version("solana-program-runtime")
                ),
                format!("solana-sbpf@{}", locked_version("solana-sbpf")),
                format!(
                    "solana-svm-feature-set@{}",
                    locked_version("solana-svm-feature-set")
                ),
            ];
            let runtime = RuntimeIdentity::new(
                "mollusk-svm",
                locked_version("mollusk-svm"),
                &features.iter().map(String::as_str).collect::<Vec<_>>(),
                Some(&evidence_sha256(LOCK.as_bytes())),
            )
            .unwrap();
            let recorded = RuntimeExpectations::from_json(include_str!(
                "../../../fixtures/runtime-expectations/pinned.json"
            ))
            .unwrap();
            assert_eq!(
                recorded.check(&runtime, name, &format!("{:?}", observed.outcome)),
                Verdict::Agrees,
                "{name}: record the outcome for this runtime in fixtures/runtime-expectations"
            );
            let raw = first.to_json();
            assert!(
                raw == second.to_json(),
                "{name}: same-host campaign bytes changed"
            );
            let provenance = first.runs[0]
                .trace
                .as_ref()
                .unwrap()
                .provenance
                .as_ref()
                .unwrap();
            assert!(!provenance.program_elf_sha256.is_empty());
            identity.push_str(&format!(
                "{name}.control={}\n{name}.scenario={}\n",
                evidence_sha256(saved.as_bytes()),
                first.runs[0].scenario_id
            ));
            for (program, digest) in &provenance.program_elf_sha256 {
                identity.push_str(&format!("{name}.elf.{program}={digest}\n"));
            }
            let canonical = normalized(first);
            results.push_str(&format!(
                "{name}\texpected={:?}\tobserved={:?}\tcanonical_sha256={}\n",
                control.expect.outcome,
                observed.outcome,
                evidence_sha256(canonical.as_bytes())
            ));
            artifacts.insert(format!("{name}.json"), raw);
            artifacts.insert(format!("{name}.canonical.json"), canonical);
        }

        if let Some(output) = std::env::var_os("TOKENSCOPE_CONTROL_DIR") {
            let output = Path::new(&output);
            fs::create_dir_all(output).unwrap();
            fs::write(output.join("identity.txt"), identity).unwrap();
            fs::write(output.join("platform.txt"), compiler).unwrap();
            fs::write(output.join("results.tsv"), results).unwrap();
            for (name, json) in artifacts {
                fs::write(output.join(name), json).unwrap();
            }
        }
    }
    fn capture_platform(directory: &Path) -> Result<(&'static str, &'static str), String> {
        let platform =
            fs::read_to_string(directory.join("platform.txt")).map_err(|e| e.to_string())?;
        match platform
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
        {
            Some("aarch64-apple-darwin") => Ok(("macos", "aarch64")),
            Some("x86_64-unknown-linux-gnu") => Ok(("linux", "x86_64")),
            _ => Err("no reviewed host identity in platform.txt".into()),
        }
    }

    fn verify_control_dirs(left: &Path, right: &Path) -> Result<(), String> {
        let read = |directory: &Path, name: &str| {
            fs::read_to_string(directory.join(name)).map_err(|e| format!("{name}: {e}"))
        };
        if read(left, "identity.txt")? != read(right, "identity.txt")? {
            return Err("compiler, runtime, control or loaded ELF identity mismatch".into());
        }
        let left_host = capture_platform(left)?;
        let right_host = capture_platform(right)?;
        for (name, _) in CONTROLS {
            let raw_name = format!("{name}.json");
            let normalized_name = format!("{name}.canonical.json");
            let mut raw_outputs = Vec::new();
            let mut canonical_outputs = Vec::new();
            for (directory, (os, arch)) in [(left, left_host), (right, right_host)] {
                let raw = read(directory, &raw_name)?;
                let campaign = Campaign::from_json(&raw).map_err(|e| e.to_string())?;
                if campaign.runs.is_empty()
                    || campaign.runs.iter().any(|run| {
                        run.trace
                            .as_ref()
                            .and_then(|trace| trace.environment.as_ref())
                            .is_none_or(|environment| {
                                environment.host_os != os || environment.host_arch != arch
                            })
                    })
                {
                    return Err(format!(
                        "{name}: raw environment does not match host receipt"
                    ));
                }
                let canonical = read(directory, &normalized_name)?;
                if normalized(campaign) != canonical {
                    return Err(format!(
                        "{name}: canonical evidence does not match raw evidence"
                    ));
                }
                raw_outputs.push(raw);
                canonical_outputs.push(canonical);
            }
            if canonical_outputs[0] != canonical_outputs[1] {
                return Err(format!(
                    "{name}: serialized evidence differs beyond the host fields"
                ));
            }
            if left_host == right_host && raw_outputs[0] != raw_outputs[1] {
                return Err(format!(
                    "{name}: raw bytes differ for the same host identity"
                ));
            }
        }
        if read(left, "results.tsv")? != read(right, "results.tsv")? {
            return Err("recorded outcome or comparison digest differs".into());
        }
        Ok(())
    }

    #[test]
    fn v14_verifies_saved_control_receipts() {
        if let Some(reference) = std::env::var_os("TOKENSCOPE_CONTROL_REFERENCE") {
            let current =
                std::env::var_os("TOKENSCOPE_CONTROL_DIR").expect("set TOKENSCOPE_CONTROL_DIR");
            verify_control_dirs(Path::new(&reference), Path::new(&current)).unwrap();
        }

        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        let raw = Campaign::from_json(include_str!(
            "../../../fixtures/saved-evidence/campaign-v1.json"
        ))
        .unwrap();
        for (directory, host, os, arch) in [
            (left.path(), "aarch64-apple-darwin", "macos", "aarch64"),
            (right.path(), "x86_64-unknown-linux-gnu", "linux", "x86_64"),
        ] {
            fs::write(directory.join("identity.txt"), "synthetic matching scope").unwrap();
            fs::write(directory.join("platform.txt"), format!("host: {host}\n")).unwrap();
            fs::write(directory.join("results.tsv"), "synthetic equal results").unwrap();
            let mut campaign = raw.clone();
            campaign.runs[0].trace.as_mut().unwrap().environment =
                Some(tokenscope_model::trace::ExecutionEnvironment {
                    schema_version: tokenscope_model::trace::PROVENANCE_VERSION,
                    adapter_name: "synthetic".into(),
                    adapter_version: "1".into(),
                    framework_version: "1".into(),
                    producer_revision: tokenscope_model::evidence_view::Evidence::Unknown,
                    runtime: tokenscope_model::evidence_view::Evidence::Unavailable,
                    host_os: os.into(),
                    host_arch: arch.into(),
                    max_scenario_actions: 64,
                    profile: tokenscope_model::evidence_view::Evidence::Unknown,
                    no_adapter_config: true,
                });
            for (name, _) in CONTROLS {
                fs::write(directory.join(format!("{name}.json")), campaign.to_json()).unwrap();
                fs::write(
                    directory.join(format!("{name}.canonical.json")),
                    normalized(campaign.clone()),
                )
                .unwrap();
            }
        }
        verify_control_dirs(left.path(), right.path()).unwrap();
        fs::write(right.path().join("identity.txt"), "different runtime").unwrap();
        assert!(
            verify_control_dirs(left.path(), right.path())
                .unwrap_err()
                .contains("identity mismatch")
        );
        fs::write(
            right.path().join("identity.txt"),
            "synthetic matching scope",
        )
        .unwrap();
        fs::write(right.path().join("corrected.canonical.json"), "{}").unwrap();
        assert!(
            verify_control_dirs(left.path(), right.path())
                .unwrap_err()
                .contains("does not match raw evidence")
        );
    }
}

#[test]
fn e13_instruction_and_validator_transfer_boundaries() {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericSbfConfig, GenericSbfSession, SbfAccountMetaSpec, SbfCallSpec,
        default_program_dir,
    };

    const PRINCIPAL: u64 = 1_000_000;
    let account = |label: &str| AccountSetupSpec {
        label: label.into(),
        pubkey: None,
        role: "user".into(),
        kind: "system".into(),
        mint: None,
        owner_label: None,
        associated: false,
        initial_amount: None,
        lamports: Some(10_000_000),
        space: None,
        data_hex: None,
        pda_seeds: vec![],
        pda_program_label: None,
        u64_fields: vec![],
        authority_offsets: vec![],
    };
    let mut session = GenericSbfSession::deploy(GenericSbfConfig {
        target_id: "owned-system-transfer-control".into(),
        program_id: None,
        elf_path: default_program_dir().join("demo_escrow_corrected.so"),
        extra_programs: vec![],
        mints: vec![],
        accounts: vec![account("sender"), account("recipient")],
        setup_calls: vec![],
    })
    .unwrap();
    let mut call = SbfCallSpec {
        program_label: Some("system".into()),
        // SystemInstruction::Transfer discriminant and little-endian lamports.
        data_hex: "0200000040420f0000000000".into(),
        accounts: vec![
            SbfAccountMetaSpec {
                label: "sender".into(),
                pubkey: None,
                is_signer: true,
                is_writable: true,
            },
            SbfAccountMetaSpec {
                label: "recipient".into(),
                pubkey: None,
                is_signer: false,
                is_writable: true,
            },
        ],
        caller_label: Some("sender".into()),
        caller_role: Some("user".into()),
        fn_name: Some("transfer".into()),
    };
    let accounts = session.resolved_accounts();
    let executed = session.call(&call).unwrap();
    assert_eq!(executed.status, "ok");
    let balance = |snapshot: &tokenscope_model::RawSnapshot, label: &str| {
        snapshot.by_address(&accounts[label]).unwrap().lamports
    };
    let sender_debit =
        balance(&executed.raw_before, "sender") - balance(&executed.raw_after, "sender");
    let recipient_credit =
        balance(&executed.raw_after, "recipient") - balance(&executed.raw_before, "recipient");
    assert_eq!((sender_debit, recipient_credit), (PRINCIPAL, PRINCIPAL));
    call.accounts[0].is_signer = false;
    let missing_signer = session.call(&call).unwrap();
    assert_eq!(missing_signer.status, "reverted");
    assert_eq!(missing_signer.raw_before, missing_signer.raw_after);

    if let Some(receipt) = std::env::var_os("TOKENSCOPE_VALIDATOR_CONTROL") {
        let evidence = std::fs::read_to_string(receipt).unwrap();
        let fields: std::collections::BTreeMap<_, _> = evidence
            .lines()
            .map(|line| {
                line.split_once('=')
                    .expect("validator receipt key and value")
            })
            .collect();
        assert!(fields["validator"].starts_with("solana-test-validator 3.1.11 "));
        let amount = |key| fields[key].parse::<u64>().unwrap();
        assert_eq!(amount("principal_lamports"), PRINCIPAL);
        assert_eq!(amount("recipient_credit"), recipient_credit);
        assert_eq!(amount("fee_lamports"), 5_000);
        assert_eq!(amount("payer_debit"), sender_debit + amount("fee_lamports"));
        assert_eq!(fields["invalid_signature"], "rejected");
        assert_eq!(fields["unknown_blockhash"], "BlockhashNotFound");
    }
}

// ---------------------------------------------------------------------------------------------
// framework-25 S08: transaction consistency and recovery. Bounded local workflows over the real
// Token-2022, SPL Memo and Associated Token Account programs in the Mollusk harness. Each
// transaction is atomic: a rejected one leaves every account's lamports, owner and bytes equal to
// the digest taken before it, and a later corrected transaction recovers. Scope: owned synthetic
// accounts and one local runtime. Not measured: validator behavior, transaction fees, cluster
// ordering, concurrent transactions, compute-budget exhaustion and fixture programs such as the
// transfer-hook demo, which need the SBF builds.
// ---------------------------------------------------------------------------------------------
mod s08_transaction_consistency {
    use tokenscope_executor::{Harness, derive_address};
    use tokenscope_model::{MintSpec, TransferFeeParams};

    // A transaction error names the failing instruction by position before the program error.
    const NO_MEMO_AT_0: &str = "Failure(0, Custom(36))";
    const INSUFFICIENT_FUNDS_AT_1: &str = "Failure(1, Custom(1))";

    fn plain() -> MintSpec {
        MintSpec {
            decimals: 6,
            transfer_fee: None,
        }
    }

    #[test]
    fn memo_gated_settlement_rejects_atomically_then_recovers_on_retry() {
        let mut h = Harness::new();
        h.load_memo_programs();
        let (alice, bob) = (derive_address("alice"), derive_address("bob"));
        let mint = h.create_mint("m", &plain()).unwrap();
        let src = h.create_token_account("src", &mint, &alice).unwrap();
        let dst = h.create_token_account("dst", &mint, &bob).unwrap();
        h.mint_to(&mint, &src, 10_000).unwrap();
        for ix in h.memo_transfer_instructions(&dst, &bob, true).unwrap() {
            h.execute(&ix).unwrap();
        }
        let send = |amount| {
            h.transfer_checked_ix(&src, &mint, &dst, &alice, amount, 6)
                .unwrap()
        };
        let memo = || Harness::memo_instruction("settlement 1");

        let steps = h.run_workflow(vec![
            ("transfer without a memo", vec![send(1_000)], false),
            ("memo then transfer", vec![memo(), send(1_000)], true),
            ("memo after the transfer", vec![send(500), memo()], false),
            (
                "recovery: memo then transfer",
                vec![memo(), send(500)],
                true,
            ),
        ]);
        assert!(steps.iter().all(|s| s.as_expected()), "{steps:#?}");
        assert!(steps.iter().all(|s| s.atomic()), "{steps:#?}");
        // The two rejections name the missing memo and changed nothing.
        for i in [0, 2] {
            assert_eq!(
                steps[i].error.as_deref(),
                Some(NO_MEMO_AT_0),
                "{}",
                steps[i].label
            );
            assert_eq!(
                steps[i].state_before, steps[i].state_after,
                "{}",
                steps[i].label
            );
        }
        // The two commits changed state, and a rejected step sits between them without effect.
        for i in [1, 3] {
            assert_ne!(
                steps[i].state_before, steps[i].state_after,
                "{}",
                steps[i].label
            );
        }
        assert_eq!(steps[1].state_after, steps[2].state_before);
        // Exact quantities: 1_000 + 500 moved, supply unchanged.
        assert_eq!(h.token_account(&src).unwrap().amount, 8_500);
        assert_eq!(h.token_account(&dst).unwrap().amount, 1_500);
        assert_eq!(h.mint_supply(&mint).unwrap(), 10_000);
    }

    #[test]
    fn a_failing_later_instruction_undoes_earlier_transfers_and_fees_and_recovery_conserves_supply()
    {
        let h = Harness::new();
        let (a, b, c) = (
            derive_address("a"),
            derive_address("b"),
            derive_address("c"),
        );
        let spec = MintSpec {
            decimals: 6,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 100,
                maximum_fee: u64::MAX,
            }),
        };
        let mint = h.create_mint("fee", &spec).unwrap();
        let (ta, tb, tc) = (
            h.create_token_account("a", &mint, &a).unwrap(),
            h.create_token_account("b", &mint, &b).unwrap(),
            h.create_token_account("c", &mint, &c).unwrap(),
        );
        h.mint_to(&mint, &ta, 10_000).unwrap();
        // 1% of 4_000 is 40, so b receives 3_960 and 40 is withheld on b.
        let with_fee = |from, to, auth, amount: u64, fee: u64| {
            h.transfer_checked_with_fee_ix(from, &mint, to, auth, amount, 6, fee)
                .unwrap()
        };
        // b can only forward 3_960. Asking for 4_000 fails after the first transfer succeeded.
        let steps = h.run_workflow(vec![
            (
                "overdraw on the second hop",
                vec![
                    with_fee(&ta, &tb, &a, 4_000, 40),
                    with_fee(&tb, &tc, &b, 4_000, 40),
                ],
                false,
            ),
            (
                "recovery: forward what arrived",
                vec![
                    with_fee(&ta, &tb, &a, 4_000, 40),
                    with_fee(&tb, &tc, &b, 3_960, 40),
                ],
                true,
            ),
        ]);
        assert!(
            steps.iter().all(|s| s.as_expected() && s.atomic()),
            "{steps:#?}"
        );
        assert_eq!(steps[0].error.as_deref(), Some(INSUFFICIENT_FUNDS_AT_1));
        assert_eq!(steps[0].state_before, steps[0].state_after);
        // After recovery: a 6_000, b 0 with 40 withheld, c 3_960 - 40 = 3_920 with 40 withheld (ceil(39.6)).
        let (va, vb, vc) = (
            h.token_account(&ta).unwrap(),
            h.token_account(&tb).unwrap(),
            h.token_account(&tc).unwrap(),
        );
        assert_eq!((va.amount, vb.amount, vc.amount), (6_000, 0, 3_920));
        assert_eq!((vb.withheld, vc.withheld), (Some(40), Some(40)));
        // Supply is conserved: balances plus every withheld fee.
        let total = va.amount + vb.amount + vc.amount + vb.withheld.unwrap() + vc.withheld.unwrap();
        assert_eq!(total, 10_000);
        assert_eq!(h.mint_supply(&mint).unwrap(), 10_000);
    }

    #[test]
    fn account_creation_in_a_rejected_transaction_is_rolled_back_and_retry_is_idempotent() {
        let mut h = Harness::new();
        h.load_associated_token_program();
        let (alice, carol) = (derive_address("alice"), derive_address("carol"));
        let mint = h.create_mint("m", &plain()).unwrap();
        let src = h.create_token_account("src", &mint, &alice).unwrap();
        h.mint_to(&mint, &src, 10_000).unwrap();
        let ata = Harness::associated_token_address(&carol, &mint);
        assert_eq!(h.raw_account(&ata).ok().map(|a| a.lamports), None);
        let create = || h.create_associated_token_account_ix(&carol, &mint);
        let send = |amount| {
            h.transfer_checked_ix(&src, &mint, &ata, &alice, amount, 6)
                .unwrap()
        };

        let steps = h.run_workflow(vec![
            ("create then overdraw", vec![create(), send(20_000)], false),
            (
                "recovery: create then pay",
                vec![create(), send(6_000)],
                true,
            ),
            (
                "idempotent create then pay",
                vec![create(), send(1_000)],
                true,
            ),
        ]);
        assert!(
            steps.iter().all(|s| s.as_expected() && s.atomic()),
            "{steps:#?}"
        );
        assert_eq!(steps[0].error.as_deref(), Some(INSUFFICIENT_FUNDS_AT_1));
        assert_eq!(steps[0].state_before, steps[0].state_after);
        assert_eq!(h.token_account(&ata).unwrap().owner, carol);
        assert_eq!(h.token_account(&ata).unwrap().amount, 7_000);
        assert_eq!(h.token_account(&src).unwrap().amount, 3_000);
    }

    /// `(committed, error, state_before, state_after)` per step, and the destination balance.
    type Observed = (Vec<(bool, Option<String>, String, String)>, u64);

    fn memo_workflow(load_memo: bool) -> Observed {
        let mut h = Harness::new();
        if load_memo {
            h.load_memo_programs();
        }
        let (alice, bob) = (derive_address("alice"), derive_address("bob"));
        let mint = h.create_mint("m", &plain()).unwrap();
        let src = h.create_token_account("src", &mint, &alice).unwrap();
        let dst = h.create_token_account("dst", &mint, &bob).unwrap();
        h.mint_to(&mint, &src, 10_000).unwrap();
        let steps = h.run_workflow(vec![(
            "memo then transfer",
            vec![
                Harness::memo_instruction("hello"),
                h.transfer_checked_ix(&src, &mint, &dst, &alice, 100, 6)
                    .unwrap(),
            ],
            true,
        )]);
        let observed = steps
            .into_iter()
            .map(|s| (s.committed, s.error, s.state_before, s.state_after))
            .collect();
        (observed, h.token_account(&dst).unwrap().amount)
    }

    #[test]
    fn identical_workflows_replay_with_identical_digests_and_outcomes() {
        let (first, first_moved) = memo_workflow(true);
        let (second, second_moved) = memo_workflow(true);
        assert!(first[0].0 && first[0].1.is_none());
        assert_eq!(first_moved, 100);
        assert_eq!((first.clone(), first_moved), (second, second_moved));
        assert_ne!(first[0].2, first[0].3);
    }

    #[test]
    fn a_transaction_naming_an_unloaded_program_is_unsupported_not_a_recoverable_rejection() {
        // Observed: the pinned harness engine panics when an instruction targets a program that was
        // never loaded, instead of returning a transaction error. There is therefore no rollback or
        // recovery evidence for this case, and workflows must load every program they invoke.
        let outcome = std::panic::catch_unwind(|| memo_workflow(false));
        let message = outcome
            .err()
            .and_then(|e| {
                e.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
            })
            .expect("the engine must panic for an unloaded program");
        assert!(message.contains("missing from the cache"), "{message}");
    }
}

// ---------------------------------------------------------------------------------------------
// Q24 / V20 at the finding and report layers. Q24's divergence evaluation lives in the adapter
// crate. Here the real engine, the extended registry and the report generator are scored against
// expectations written before they were run (`fixtures/evaluation/`, see the evaluation guide).
// ---------------------------------------------------------------------------------------------
mod finding_accuracy {
    use std::collections::{BTreeMap, BTreeSet};

    use tokenscope_core::{Engine, FnInvariant, PropertyRequirements, RequiredProperty};
    use tokenscope_invariants::{ACCT_001, InvariantRegistry, Verdict};
    use tokenscope_model::{
        Action, Campaign, ExecutionTrace, ObservationModel, OutcomeClass, RunRecord, Scenario,
        Snapshot, StepRecord, StepStatus, trace::evidence_sha256,
    };
    use tokenscope_report::{
        Report, render_json, render_junit, render_markdown, render_sarif, render_text,
    };

    const Q24_SHA256: &str = "453e2efa7079c64416575579658b9e2df6296110271259adaac22f7a2e26e187";
    const EXPECTED: &str = include_str!("../../../fixtures/evaluation/findings-labels.tsv");
    const CASES: &str = include_str!("../../../fixtures/evaluation/invariant-cases.tsv");
    const FAULTS: &str = include_str!("../../../fixtures/evaluation/fault-labels.tsv");
    const FAULT_SHA256: &str = "2ac96b2ba4885f54b937f71d0898c5193dc703b5f32a870e7ac2f5624afd6cff";
    const VERSION: &str = "tokenscope-framework/escrow/v1";

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct Confusion {
        tp: u32,
        fp: u32,
        fn_: u32,
        tn: u32,
    }

    impl Confusion {
        fn add(&mut self, expected: bool, predicted: bool) {
            match (expected, predicted) {
                (true, true) => self.tp += 1,
                (false, true) => self.fp += 1,
                (true, false) => self.fn_ += 1,
                (false, false) => self.tn += 1,
            }
        }
        fn total(items: impl IntoIterator<Item = Confusion>) -> Confusion {
            items
                .into_iter()
                .fold(Confusion::default(), |a, b| Confusion {
                    tp: a.tp + b.tp,
                    fp: a.fp + b.fp,
                    fn_: a.fn_ + b.fn_,
                    tn: a.tn + b.tn,
                })
        }
    }

    /// One run's reported findings: invariant ID to state deltas.
    type Findings = BTreeMap<String, BTreeMap<String, (u64, u64)>>;

    struct Expected {
        id: &'static str,
        outcome: &'static str,
        rejections: usize,
        /// Per step: success flag and one of `h`, `v`, `-` per invariant.
        steps: Vec<(bool, Vec<char>)>,
        /// Invariant ID to the state deltas of its first violating step.
        findings: BTreeMap<&'static str, BTreeMap<String, (u64, u64)>>,
        scenario: Scenario,
    }

    fn invariant_ids() -> Vec<&'static str> {
        EXPECTED
            .lines()
            .find_map(|line| line.strip_prefix("# invariants "))
            .unwrap()
            .split(' ')
            .collect()
    }

    fn expectations() -> Vec<Expected> {
        parse(EXPECTED)
    }

    fn parse(text: &'static str) -> Vec<Expected> {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let f: Vec<&'static str> = line.split('\t').collect();
                let steps = f[3]
                    .split(',')
                    .map(|s| (s.starts_with('S'), s[1..].chars().collect()))
                    .collect();
                let findings = f[4]
                    .split('|')
                    .filter(|finding| *finding != "-")
                    .map(|finding| {
                        let (head, deltas) = finding.split_once(':').unwrap();
                        let deltas = deltas
                            .split(';')
                            .map(|delta| {
                                let (label, values) = delta.split_once('=').unwrap();
                                let (before, after) = values.split_once('>').unwrap();
                                let values = (before.parse().unwrap(), after.parse().unwrap());
                                (label.to_string(), values)
                            })
                            .collect();
                        (head.split_once('@').unwrap().0, deltas)
                    })
                    .collect();
                Expected {
                    id: f[0],
                    outcome: f[1],
                    rejections: f[2].parse().unwrap(),
                    steps,
                    findings,
                    scenario: Scenario::from_json(f[5]).unwrap(),
                }
            })
            .collect()
    }

    /// Run one item through the real engine, requiring every property at every step and at one
    /// position past the end, which must be recorded as missing.
    fn execute(expected: &Expected) -> RunRecord {
        let positions: Vec<usize> = (0..=expected.steps.len()).collect();
        let properties = invariant_ids()
            .iter()
            .map(|id| RequiredProperty {
                property_id: (*id).into(),
                definition_version: VERSION.into(),
                step_positions: positions.clone(),
                allow_inapplicable: true,
            })
            .collect();
        let requirements = PropertyRequirements::new(
            "q24-evaluation",
            "1",
            expected.scenario.target.clone(),
            ObservationModel::Escrow,
            properties,
        )
        .unwrap();
        let run = Engine::with_extended_invariants()
            .with_property_requirements(requirements)
            .run_scenario(&expected.scenario);
        assert_eq!(run.setup_error, None, "{}", expected.id);
        run
    }

    fn outcome_name(outcome: OutcomeClass) -> &'static str {
        match outcome {
            OutcomeClass::Pass => "pass",
            OutcomeClass::ExecutionFailure => "execution_failure",
            OutcomeClass::InvariantViolation => "invariant_violation",
            OutcomeClass::SetupError => "setup_error",
            OutcomeClass::SuspectedVulnerability => "suspected_vulnerability",
        }
    }

    /// Wilson 95% interval. `None` without a denominator: the rate is then unmeasured.
    fn wilson(successes: u32, n: u32) -> Option<(f64, f64)> {
        if n == 0 {
            return None;
        }
        let (p, n, z) = (
            f64::from(successes) / f64::from(n),
            f64::from(n),
            1.959_964_f64,
        );
        let centre = (p + z * z / (2.0 * n)) / (1.0 + z * z / n);
        let half = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / (1.0 + z * z / n);
        Some(((centre - half).max(0.0), (centre + half).min(1.0)))
    }

    fn print(label: &str, c: Confusion) {
        let interval = |k, n| {
            wilson(k, n).map_or_else(
                || "unmeasured".to_string(),
                |(l, h)| format!("{l:.3}-{h:.3}"),
            )
        };
        eprintln!(
            "{label}: tp {} fp {} fn {} tn {} | sensitivity {} | specificity {}",
            c.tp,
            c.fp,
            c.fn_,
            c.tn,
            interval(c.tp, c.tp + c.fn_),
            interval(c.tn, c.tn + c.fp)
        );
    }

    /// Finding presence per item and invariant, plus findings whose deltas differ from expectation.
    fn score_findings(
        expected: &[Expected],
        reported: &[Findings],
    ) -> (BTreeMap<&'static str, Confusion>, u32, u32) {
        let mut per_invariant = BTreeMap::<&'static str, Confusion>::new();
        let (mut exact, mut wrong) = (0, 0);
        for (expected, reported) in expected.iter().zip(reported) {
            for id in invariant_ids() {
                per_invariant.entry(id).or_default().add(
                    expected.findings.contains_key(id),
                    reported.contains_key(id),
                );
                if let (Some(want), Some(got)) = (expected.findings.get(id), reported.get(id)) {
                    if want == got {
                        exact += 1;
                    } else {
                        wrong += 1;
                        eprintln!(
                            "evidence differs: {} {id}: {want:?} != {got:?}",
                            expected.id
                        );
                    }
                }
            }
        }
        (per_invariant, exact, wrong)
    }

    #[test]
    fn q24_findings_and_reports_are_scored_against_prior_expectations() {
        assert_eq!(
            evidence_sha256(include_bytes!("../../../fixtures/evaluation/labels.json")),
            Q24_SHA256
        );
        assert!(EXPECTED.starts_with(&format!(
            "# q24-findings-expectations revision 1; source labels.json sha256 {Q24_SHA256}"
        )));
        let expected = expectations();
        let ids = invariant_ids();
        assert_eq!((expected.len(), ids.len()), (72, 13));
        let runs: Vec<RunRecord> = expected.iter().map(execute).collect();

        // Layer: per-step verdicts, and the required-property ledger the report is built from.
        let registry = InvariantRegistry::with_extended_invariants();
        let mut steps = BTreeMap::<&str, Confusion>::new();
        let mut classes = BTreeMap::<(char, char), u32>::new();
        let mut ledger = BTreeMap::<(&str, &str), u32>::new();
        for (expected, run) in expected.iter().zip(&runs) {
            let trace = run.trace.as_ref().unwrap();
            assert_eq!(trace.steps.len(), expected.steps.len(), "{}", expected.id);
            for (step, (succeeded, _)) in trace.steps.iter().zip(&expected.steps) {
                assert_eq!(
                    matches!(step.status, StepStatus::Ok),
                    *succeeded,
                    "{}",
                    expected.id
                );
            }
            for evaluation in registry.evaluate(trace) {
                let column = ids
                    .iter()
                    .position(|id| *id == evaluation.invariant_id)
                    .unwrap();
                let want = expected.steps[evaluation.step_index].1[column];
                let got = match evaluation.verdict {
                    Verdict::Held => 'h',
                    Verdict::Violated { .. } => 'v',
                    Verdict::NotApplicable => '-',
                };
                steps
                    .entry(ids[column])
                    .or_default()
                    .add(want == 'v', got == 'v');
                *classes.entry((want, got)).or_default() += 1;
            }
            for record in &trace
                .required_property_evidence
                .as_ref()
                .unwrap()
                .properties
            {
                let column = ids.iter().position(|id| *id == record.property_id).unwrap();
                for position in &record.positions {
                    let want = match expected.steps.get(position.step_index) {
                        None => "missing",
                        Some((_, verdicts)) => match verdicts[column] {
                            'h' => "held",
                            'v' => "violated",
                            _ => "inapplicable",
                        },
                    };
                    *ledger.entry((want, position.status())).or_default() += 1;
                }
            }
        }

        // Layer: the final report. Two campaigns, one per escrow flavor.
        let mut outcomes = BTreeMap::<(String, String), u32>::new();
        let mut reported = Vec::new();
        let (mut report_findings, mut rejections_right) = (0, 0);
        // Held, violated, inapplicable and missing positions published by the report catalog.
        let mut published = [0usize; 4];
        for (chunk_expected, chunk_runs) in by_target(&expected, &runs) {
            let campaign = Campaign::new(
                chunk_expected[0].scenario.target.clone(),
                24,
                chunk_runs.clone(),
            );
            let report = Report::from_json(&render_json(&campaign)).unwrap();
            let (text, markdown) = (render_text(&campaign), render_markdown(&campaign));
            let sarif = render_sarif(&campaign);
            let junit = render_junit(&campaign);
            for (expected, summary) in chunk_expected.iter().zip(&report.runs) {
                assert_eq!(summary.scenario_id, expected.scenario.id());
                *outcomes
                    .entry((
                        expected.outcome.into(),
                        outcome_name(summary.outcome).into(),
                    ))
                    .or_default() += 1;
                rejections_right +=
                    u32::from(summary.expected_rejections == Some(expected.rejections));
                let mut findings = BTreeMap::new();
                for finding in report
                    .findings
                    .iter()
                    .filter(|f| f.scenario_id == summary.scenario_id)
                {
                    assert!(summary.finding_ids.contains(&finding.id));
                    assert!(text.contains(&finding.id) && markdown.contains(&finding.id));
                    assert!(sarif.contains(&finding.id));
                    let deltas = finding
                        .deltas
                        .iter()
                        .map(|d| (d.label.clone(), (d.before, d.after)))
                        .collect();
                    assert!(
                        findings
                            .insert(finding.invariant_id.clone(), deltas)
                            .is_none()
                    );
                }
                reported.push(findings);
            }
            report_findings += report.findings.len();
            assert_eq!(sarif.matches("\"ruleId\"").count(), report.findings.len());
            let violating = chunk_expected
                .iter()
                .filter(|e| e.outcome == "invariant_violation")
                .count();
            assert_eq!(report.totals.invariant_violations, violating);
            assert_eq!(junit.matches("<failure").count(), violating);
            let catalog = campaign.property_evidence_catalog().unwrap();
            assert_eq!(catalog.runs.len(), chunk_runs.len());
            for run in &catalog.runs {
                for entry in run.properties.value().unwrap() {
                    let c = entry.counts;
                    published[0] += c.held;
                    published[1] += c.violated;
                    published[2] += c.inapplicable;
                    published[3] += c.missing;
                }
            }
        }
        // Expectation order and report order agree because both follow target then item order.
        let ordered: Vec<Expected> = by_target(&expectations(), &runs)
            .into_iter()
            .flat_map(|(chunk, _)| chunk)
            .collect();
        let (findings, exact, wrong) = score_findings(&ordered, &reported);

        for id in &ids {
            print(&format!("step {id}"), steps[id]);
        }
        for id in &ids {
            print(&format!("finding {id}"), findings[id]);
        }
        print("step pooled", Confusion::total(steps.values().copied()));
        print(
            "finding pooled",
            Confusion::total(findings.values().copied()),
        );
        eprintln!("step classes (expected, actual): {classes:?}");
        eprintln!("ledger (expected, recorded): {ledger:?}");
        eprintln!("report outcomes (expected, reported): {outcomes:?}");
        eprintln!(
            "report findings {report_findings}, evidence exact {exact}, wrong {wrong}, rejection counts right {rejections_right}/72"
        );

        // The recorded measurement (docs/guides/evaluation.md). A change here is a new result.
        let measured = |tp, tn| Confusion {
            tp,
            fp: 0,
            fn_: 0,
            tn,
        };
        assert_eq!(
            Confusion::total(steps.values().copied()),
            measured(48, 1590)
        );
        assert_eq!(
            Confusion::total(findings.values().copied()),
            measured(43, 893)
        );
        let positives: Vec<(&str, u32)> = findings
            .iter()
            .filter(|(_, c)| c.tp > 0)
            .map(|(id, c)| (*id, c.tp))
            .collect();
        assert_eq!(
            positives,
            [
                ("INV-ACCT-001", 17),
                ("INV-CUST-001", 2),
                ("INV-DILUT-001", 2),
                ("INV-SOLV-001", 18),
                ("INV-ZERO-001", 4),
            ]
        );
        assert!(classes.keys().all(|(want, got)| want == got));
        assert!(ledger.keys().all(|(want, got)| want == got));
        assert!(outcomes.keys().all(|(want, got)| want == got));
        assert_eq!(published, [352, 48, 1238, 936]);
        assert_eq!(
            (report_findings, exact, wrong, rejections_right),
            (43, 43, 0, 72)
        );
    }

    /// Run one faulty-escrow item. The faulty ELF is staged under the vulnerable escrow's file
    /// name in a private program directory, so the adapter, its identity checks and the registered
    /// targets are unchanged. The faulty programs are never registered as targets.
    fn execute_faulty(expected: &Expected, fixtures: &std::path::Path) -> RunRecord {
        let flavor = expected.id.split('/').next().unwrap().replace('-', "_");
        execute_staged(
            expected,
            fixtures,
            &format!("fault_{}", &flavor["fault_".len()..]),
        )
    }

    fn execute_staged(expected: &Expected, fixtures: &std::path::Path, elf: &str) -> RunRecord {
        let staged = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "so") {
                std::fs::copy(&path, staged.path().join(path.file_name().unwrap())).unwrap();
            }
        }
        std::fs::copy(
            fixtures.join(format!("demo_escrow_{elf}.so")),
            staged.path().join("demo_escrow_vulnerable.so"),
        )
        .unwrap();
        let positions: Vec<usize> = (0..=expected.steps.len()).collect();
        let properties = invariant_ids()
            .iter()
            .map(|id| RequiredProperty {
                property_id: (*id).into(),
                definition_version: VERSION.into(),
                step_positions: positions.clone(),
                allow_inapplicable: true,
            })
            .collect();
        let requirements = PropertyRequirements::new(
            "q24-fault-evaluation",
            "1",
            expected.scenario.target.clone(),
            ObservationModel::Escrow,
            properties,
        )
        .unwrap();
        let run = Engine::with_program_dir_and_invariants(
            staged.path(),
            InvariantRegistry::with_extended_invariants(),
        )
        .with_property_requirements(requirements)
        .run_scenario(&expected.scenario);
        assert_eq!(run.setup_error, None, "{}", expected.id);
        run
    }

    /// Real-engine detection on programs with a known defect: per-step verdicts, findings and report
    /// outcomes against expectations committed before the engine was run on them.
    #[test]
    fn q24_faulty_escrows_are_scored_against_prior_expectations() {
        assert_eq!(
            evidence_sha256(include_bytes!(
                "../../../fixtures/evaluation/fault-scenarios.json"
            )),
            FAULT_SHA256
        );
        assert!(FAULTS.starts_with(&format!(
            "# q24-findings-expectations revision 1; source fault-scenarios.json sha256 {FAULT_SHA256}"
        )));
        let expected = parse(FAULTS);
        let ids = invariant_ids();
        assert_eq!(expected.len(), 21);
        let fixtures = tokenscope_adapter::default_program_dir();
        let runs: Vec<RunRecord> = expected
            .iter()
            .map(|e| execute_faulty(e, &fixtures))
            .collect();

        let registry = InvariantRegistry::with_extended_invariants();
        let mut steps = BTreeMap::<&str, Confusion>::new();
        let mut classes = BTreeMap::<(char, char), u32>::new();
        let mut reported = Vec::new();
        let mut outcomes = BTreeMap::<(String, String), u32>::new();
        for (expected, run) in expected.iter().zip(&runs) {
            let trace = run.trace.as_ref().unwrap();
            assert_eq!(trace.steps.len(), expected.steps.len(), "{}", expected.id);
            for (step, (succeeded, _)) in trace.steps.iter().zip(&expected.steps) {
                assert_eq!(
                    matches!(step.status, StepStatus::Ok),
                    *succeeded,
                    "{}",
                    expected.id
                );
            }
            for evaluation in registry.evaluate(trace) {
                let column = ids
                    .iter()
                    .position(|id| *id == evaluation.invariant_id)
                    .unwrap();
                let want = expected.steps[evaluation.step_index].1[column];
                let got = match evaluation.verdict {
                    Verdict::Held => 'h',
                    Verdict::Violated { .. } => 'v',
                    Verdict::NotApplicable => '-',
                };
                if want != got {
                    eprintln!(
                        "verdict differs: {} step {} {}: expected {want}, got {got}",
                        expected.id, evaluation.step_index, evaluation.invariant_id
                    );
                }
                steps
                    .entry(ids[column])
                    .or_default()
                    .add(want == 'v', got == 'v');
                *classes.entry((want, got)).or_default() += 1;
            }
            let campaign = Campaign::new(expected.scenario.target.clone(), 24, vec![run.clone()]);
            let report = Report::from_json(&render_json(&campaign)).unwrap();
            let summary = &report.runs[0];
            *outcomes
                .entry((
                    expected.outcome.into(),
                    outcome_name(summary.outcome).into(),
                ))
                .or_default() += 1;
            assert_eq!(
                summary.expected_rejections,
                Some(expected.rejections),
                "{}",
                expected.id
            );
            reported.push(
                report
                    .findings
                    .iter()
                    .map(|f| {
                        (
                            f.invariant_id.clone(),
                            f.deltas
                                .iter()
                                .map(|d| (d.label.clone(), (d.before, d.after)))
                                .collect(),
                        )
                    })
                    .collect::<Findings>(),
            );
        }
        let (findings, exact, wrong) = score_findings(&expected, &reported);
        for id in &ids {
            print(&format!("fault step {id}"), steps[id]);
        }
        for id in &ids {
            print(&format!("fault finding {id}"), findings[id]);
        }
        print(
            "fault step pooled",
            Confusion::total(steps.values().copied()),
        );
        print(
            "fault finding pooled",
            Confusion::total(findings.values().copied()),
        );
        eprintln!("fault step classes (expected, actual): {classes:?}");
        eprintln!("fault report outcomes (expected, reported): {outcomes:?}");
        eprintln!("fault findings evidence exact {exact}, wrong {wrong}");

        // The recorded measurement (docs/guides/evaluation.md). A change here is a new result.
        let measured = |tp, tn| Confusion {
            tp,
            fp: 0,
            fn_: 0,
            tn,
        };
        assert_eq!(Confusion::total(steps.values().copied()), measured(52, 455));
        assert_eq!(
            Confusion::total(findings.values().copied()),
            measured(52, 221)
        );
        let positives: Vec<(&str, u32)> = findings
            .iter()
            .filter(|(_, c)| c.tp > 0)
            .map(|(id, c)| (*id, c.tp))
            .collect();
        assert_eq!(
            positives,
            [
                ("INV-ACCT-001", 7),
                ("INV-AUTH-001", 4),
                ("INV-CONS-001", 7),
                ("INV-CPI-001", 1),
                ("INV-CUST-001", 2),
                ("INV-DILUT-001", 4),
                ("INV-FREEZE-001", 1),
                ("INV-HOOK-001", 1),
                ("INV-PAUSE-001", 2),
                ("INV-SOLV-001", 11),
                ("INV-SYMM-001", 3),
                ("INV-ZERO-001", 9),
            ]
        );
        // ATOM has no positive: the SVM rolls a failed instruction back, so no program can make a
        // failed step change state. Its real-engine sensitivity stays unmeasured.
        assert_eq!(findings["INV-ATOM-001"].tp, 0);
        assert!(classes.keys().all(|(want, got)| want == got));
        assert!(outcomes.keys().all(|(want, got)| want == got));
        assert_eq!((exact, wrong), (52, 0));

        // Control: the same items on the corrected escrow, which has none of the defects, must not
        // reproduce the expected violations, so the faulty programs are what is being detected.
        for item in expected
            .iter()
            .filter(|e| e.outcome == "invariant_violation")
        {
            let clean = execute_staged(item, &fixtures, "corrected");
            let violated = clean
                .findings
                .iter()
                .map(|f| f.invariant_id.as_str())
                .collect::<BTreeSet<_>>();
            let wanted: BTreeSet<&str> = item.findings.keys().copied().collect();
            assert_ne!(violated, wanted, "{} not distinguishable", item.id);
        }
    }

    /// Split items into one group per target, keeping item order inside each group.
    fn by_target(
        expected: &[Expected],
        runs: &[RunRecord],
    ) -> Vec<(Vec<Expected>, Vec<RunRecord>)> {
        let targets: BTreeSet<&str> = expected
            .iter()
            .map(|e| e.scenario.target.as_str())
            .collect();
        targets
            .into_iter()
            .map(|target| {
                expectations()
                    .into_iter()
                    .zip(runs.iter().cloned())
                    .filter(|(e, _)| e.scenario.target == target)
                    .unzip()
            })
            .collect()
    }

    fn snapshot(fields: &str) -> Snapshot {
        let mut s = Snapshot::default();
        for field in fields.split(',').filter(|f| *f != "-") {
            let (name, value) = field.split_once('=').unwrap();
            let number = || value.parse::<u64>().unwrap();
            let flag = || value.parse::<bool>().unwrap();
            match name {
                "vault_amount" => s.vault_amount = number(),
                "vault_withheld" => s.vault_withheld = Some(number()),
                "escrow_recorded" => s.escrow_recorded = number(),
                "depositor_balance" => s.depositor_balance = number(),
                "destination_balance" => s.destination_balance = number(),
                "attacker_balance" => s.attacker_balance = number(),
                "depositor_frozen" => s.depositor_frozen = flag(),
                "mint_paused" => s.mint_paused = Some(flag()),
                "source_cpi_guard" => s.source_cpi_guard = flag(),
                "hook_invocations" => s.hook_invocations = Some(number()),
                other => panic!("unknown snapshot field {other}"),
            }
        }
        s
    }

    /// Score the synthetic single-step cases against `registry`.
    fn score_cases(
        registry: &InvariantRegistry,
    ) -> (BTreeMap<String, Confusion>, Vec<String>, u32) {
        let mut per_invariant = BTreeMap::<String, Confusion>::new();
        let mut disagreements = Vec::new();
        let mut cases = 0;
        for line in CASES.lines().filter(|line| !line.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            let amount = f[4].parse().unwrap();
            let action = match f[3] {
                "deposit" => Action::Deposit { amount },
                "withdraw" => Action::Withdraw,
                "pause" => Action::Pause,
                "unauthorized_withdraw" => Action::UnauthorizedWithdraw,
                "reinit_escrow" => Action::ReinitEscrow,
                "delegate_transfer" => Action::DelegateTransfer { amount },
                "permanent_delegate_drain" => Action::PermanentDelegateDrain { amount },
                other => panic!("unknown action {other}"),
            };
            let before = snapshot(f[6]);
            let mut trace = ExecutionTrace::new(
                format!("case-{}", f[0]),
                "demo-escrow-corrected".into(),
                before,
                Vec::new(),
            );
            trace.steps = vec![StepRecord {
                index: 0,
                action,
                before,
                after: snapshot(f[7]),
                status: if f[5] == "true" {
                    StepStatus::Ok
                } else {
                    StepStatus::Failed {
                        error: "synthetic".into(),
                    }
                },
                logs: Vec::new(),
                compute_units: 0,
                raw_before: None,
                raw_after: None,
                observation: None,
            }];
            let got = registry
                .evaluate(&trace)
                .into_iter()
                .find(|e| e.invariant_id == f[1])
                .map(|e| match e.verdict {
                    Verdict::Held => "held",
                    Verdict::Violated { .. } => "violated",
                    Verdict::NotApplicable => "inapplicable",
                });
            let Some(got) = got else { continue };
            cases += 1;
            per_invariant
                .entry(f[1].into())
                .or_default()
                .add(f[2] == "violated", got == "violated");
            if got != f[2] {
                disagreements.push(format!("{}: expected {}, got {got}", f[0], f[2]));
            }
        }
        (per_invariant, disagreements, cases)
    }

    #[test]
    fn q24_synthetic_cases_score_every_invariant() {
        let (per_invariant, disagreements, cases) =
            score_cases(&InvariantRegistry::with_extended_invariants());
        for (id, confusion) in &per_invariant {
            print(&format!("case {id}"), *confusion);
        }
        print(
            "case pooled",
            Confusion::total(per_invariant.values().copied()),
        );
        eprintln!("cases {cases}, disagreements {disagreements:?}");
        assert_eq!((cases, disagreements), (52, Vec::new()));
    }

    /// The scoring must report a defective evaluator, a tampered report and wrong labels.
    #[test]
    fn q24_negative_controls_detect_incorrect_classifications() {
        fn held(_: &StepRecord) -> Verdict {
            Verdict::Held
        }
        fn violated(_: &StepRecord) -> Verdict {
            Verdict::Violated {
                observed: "control".into(),
            }
        }
        let acct = |check: fn(&StepRecord) -> Verdict| {
            let mut registry = InvariantRegistry::empty();
            registry.register(FnInvariant::new(ACCT_001, check));
            score_cases(&registry).0["INV-ACCT-001"]
        };
        let silent = acct(held);
        assert_eq!((silent.tp, silent.fn_), (0, 2));
        let noisy = acct(violated);
        assert_eq!((noisy.fp, noisy.tn), (2, 0));

        // A report that repeats the expectations scores clean, then each tampering shows up.
        let expected = expectations();
        let faithful: Vec<Findings> = expected
            .iter()
            .map(|e| {
                e.findings
                    .iter()
                    .map(|(id, deltas)| ((*id).to_string(), deltas.clone()))
                    .collect()
            })
            .collect();
        let (clean, exact, wrong) = score_findings(&expected, &faithful);
        let clean = Confusion::total(clean.into_values());
        assert_eq!((clean.fp, clean.fn_, wrong), (0, 0, 0));
        assert_eq!(exact, clean.tp);
        let target = faithful.iter().position(|f| !f.is_empty()).unwrap();
        let id = faithful[target].keys().next().unwrap().clone();

        let mut tampered = faithful.clone();
        tampered[target]
            .get_mut(&id)
            .unwrap()
            .get_mut("vault_amount")
            .unwrap()
            .1 += 1;
        assert_eq!(score_findings(&expected, &tampered).2, 1);
        let mut dropped = faithful.clone();
        dropped[target].remove(&id);
        let dropped = Confusion::total(score_findings(&expected, &dropped).0.into_values());
        assert_eq!(dropped.fn_, 1);
        let mut invented = faithful;
        invented[target].insert("INV-HOOK-001".into(), BTreeMap::new());
        let invented = Confusion::total(score_findings(&expected, &invented).0.into_values());
        assert_eq!(invented.fp, 1);
    }
}
