//! Required inapplicable positions carry the precondition the evaluator found unmet.
//!
//! The declaration is the six core invariants over every step of the fourteen core scenarios,
//! run against the built-in escrow controls.

use std::collections::BTreeMap;

use tokenscope_core::{Engine, PropertyRequirements, RequiredProperty};
use tokenscope_invariants::{InvariantRegistry, privilege_invariant};
use tokenscope_model::{
    Action, Campaign, ObservationModel, OutcomeClass, RequiredPropertyOutcome, Scenario,
    StepRecord, StepStatus,
};
use tokenscope_report::{JunitPolicy, render_junit_with_policy, render_property_catalog_json};
use tokenscope_scenarios::builtin_suite;

const CORRECTED: &str = "demo-escrow-corrected";
const VULNERABLE: &str = "demo-escrow-vulnerable";
const VERSION: &str = "tokenscope-framework/escrow/v1";
const UNREASONED: &str =
    include_str!("../../../fixtures/applicability/campaign-unreasoned-v1.json");

/// The reason each core definition must give, derived here from the recorded step alone.
fn expected_reason(property: &str, step: &StepRecord) -> &'static str {
    let ok = step.status == StepStatus::Ok;
    match property {
        "INV-ACCT-001" | "INV-CONS-001" => match step.action {
            Action::Deposit { .. } => "the step did not succeed",
            _ => "the step action is not a deposit",
        },
        "INV-SOLV-001" => "the step did not succeed",
        "INV-ATOM-001" => "the step did not fail",
        "INV-AUTH-001" => "the step action does not require rejection",
        "INV-CUST-001" if !ok => "the step did not succeed",
        "INV-CUST-001" => "the step is an authorized withdrawal",
        other => panic!("not a core property: {other}"),
    }
}

fn requirements(
    target: &str,
    steps: usize,
    version: &str,
    allow_inapplicable: bool,
) -> PropertyRequirements {
    let properties = InvariantRegistry::default()
        .catalog()
        .iter()
        .map(|definition| RequiredProperty {
            property_id: definition.id.into(),
            definition_version: version.into(),
            step_positions: (0..steps).collect(),
            allow_inapplicable,
        })
        .collect();
    PropertyRequirements::new(
        "applicability-control",
        "1",
        target,
        ObservationModel::Escrow,
        properties,
    )
    .unwrap()
}

/// One single-run campaign per core scenario, each declaring exactly the positions it has.
/// `extra` declares positions past the end of the trace.
fn record(target: &str, version: &str, allow_inapplicable: bool, extra: usize) -> Vec<Campaign> {
    let scenarios: Vec<Scenario> = builtin_suite(target);
    assert_eq!(scenarios.len(), 14);
    scenarios
        .into_iter()
        .map(|scenario| {
            let steps = Engine::new()
                .run_scenario(&scenario)
                .trace
                .expect("core scenarios execute")
                .steps
                .len();
            Engine::new()
                .with_property_requirements(requirements(
                    target,
                    steps + extra,
                    version,
                    allow_inapplicable,
                ))
                .run_campaign(target, 0, &[scenario])
        })
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    required: usize,
    held: usize,
    violated: usize,
    inapplicable: usize,
    excluded: usize,
    missing: usize,
    unknown: usize,
}

fn totals(campaigns: &[Campaign]) -> Totals {
    let mut totals = Totals::default();
    for campaign in campaigns {
        for run in campaign.property_evidence_catalog().unwrap().runs {
            for entry in run.properties.value().expect("recorded properties") {
                totals.required += entry.counts.required;
                totals.held += entry.counts.held;
                totals.violated += entry.counts.violated;
                totals.inapplicable += entry.counts.inapplicable;
                totals.excluded += entry.counts.excluded;
                totals.missing += entry.counts.missing;
                totals.unknown += entry.counts.unknown;
            }
        }
    }
    totals
}

fn strict_failures(campaign: &Campaign) -> bool {
    let xml = render_junit_with_policy(campaign, JunitPolicy::RequireCompleteEvidence);
    xml.contains("<failure")
}

#[test]
fn corrected_control_accounts_for_every_position_with_the_unmet_precondition() {
    let campaigns = record(CORRECTED, VERSION, true, 0);
    assert_eq!(
        totals(&campaigns),
        Totals {
            required: 120,
            held: 60,
            inapplicable: 60,
            excluded: 60,
            ..Totals::default()
        }
    );
    let mut by_property = BTreeMap::new();
    for campaign in &campaigns {
        let trace = campaign.runs[0].trace.as_ref().unwrap();
        let ledger = trace.required_property_evidence.as_ref().unwrap();
        assert!(ledger.is_complete());
        for property in &ledger.properties {
            for position in &property.positions {
                if let RequiredPropertyOutcome::Inapplicable { reason } = &position.outcome {
                    assert_eq!(
                        reason.as_deref(),
                        Some(expected_reason(
                            &property.property_id,
                            &trace.steps[position.step_index]
                        )),
                        "{} {}",
                        campaign.runs[0].scenario.name,
                        property.property_id
                    );
                    *by_property.entry(property.property_id.clone()).or_insert(0) += 1;
                }
            }
        }
        assert!(!strict_failures(campaign));
    }
    let counts: Vec<(&str, i32)> = by_property
        .iter()
        .map(|(id, count): (&String, &i32)| (id.as_str(), *count))
        .collect();
    assert_eq!(
        counts,
        [
            ("INV-ACCT-001", 8),
            ("INV-ATOM-001", 17),
            ("INV-AUTH-001", 19),
            ("INV-CONS-001", 8),
            ("INV-CUST-001", 5),
            ("INV-SOLV-001", 3),
        ]
    );
}

#[test]
fn vulnerable_control_stays_rejected() {
    let campaigns = record(VULNERABLE, VERSION, true, 0);
    let totals = totals(&campaigns);
    assert_eq!(totals.required, 120);
    assert!(totals.violated > 0);
    assert_eq!(totals.excluded, totals.inapplicable);
    for campaign in &campaigns {
        let run = &campaign.runs[0];
        let ledger = run.trace.as_ref().unwrap();
        let ledger = ledger.required_property_evidence.as_ref().unwrap();
        if run.outcome != OutcomeClass::Pass && !run.findings.is_empty() {
            assert_eq!(ledger.is_satisfied(), Some(false));
            assert!(strict_failures(campaign));
        }
    }
    assert!(campaigns.iter().any(strict_failures));
}

#[test]
fn a_reason_does_not_grant_permission_the_declaration_withholds() {
    let campaigns = record(CORRECTED, VERSION, false, 0);
    let totals = totals(&campaigns);
    assert_eq!((totals.inapplicable, totals.excluded), (60, 0));
    for campaign in &campaigns {
        let trace = campaign.runs[0].trace.as_ref().unwrap();
        assert!(
            !trace
                .required_property_evidence
                .as_ref()
                .unwrap()
                .is_complete()
        );
        assert_eq!(
            strict_failures(campaign),
            campaign.runs[0].outcome == OutcomeClass::Pass
        );
    }
}

#[test]
fn missing_and_unknown_positions_are_not_turned_into_exclusions() {
    // One declared position past the end of each trace.
    let past = totals(&record(CORRECTED, VERSION, true, 1));
    assert_eq!((past.required, past.missing, past.excluded), (204, 84, 60));
    // A definition version the registry does not issue.
    let campaigns = record(CORRECTED, "tokenscope-framework/escrow/v0", true, 0);
    let unissued = totals(&campaigns);
    assert_eq!(
        (unissued.missing, unissued.inapplicable, unissued.excluded),
        (120, 0, 0)
    );
    assert!(campaigns.iter().any(strict_failures));
}

#[test]
fn a_definition_without_a_version_is_unknown_and_has_no_exclusion() {
    let requirements = PropertyRequirements::new(
        "applicability-control",
        "1",
        CORRECTED,
        ObservationModel::Escrow,
        vec![RequiredProperty {
            property_id: "INV-PRIV-001".into(),
            definition_version: VERSION.into(),
            step_positions: vec![0],
            allow_inapplicable: true,
        }],
    )
    .unwrap();
    let mut engine = Engine::new().with_property_requirements(requirements);
    engine.register_invariant(privilege_invariant());
    let campaign = engine.run_campaign(CORRECTED, 0, &builtin_suite(CORRECTED)[..1]);
    let unknown = totals(std::slice::from_ref(&campaign));
    assert_eq!((unknown.unknown, unknown.excluded), (1, 0));
    assert!(strict_failures(&campaign));
}

#[test]
fn saved_evidence_without_reasons_stays_incomplete() {
    let campaign = Campaign::from_json(UNREASONED).unwrap();
    assert_eq!(format!("{}\n", campaign.to_json()), UNREASONED);
    let saved = totals(std::slice::from_ref(&campaign));
    assert_eq!(
        (
            saved.required,
            saved.held,
            saved.inapplicable,
            saved.excluded
        ),
        (6, 4, 2, 0)
    );
    let catalog = render_property_catalog_json(&campaign).unwrap();
    assert!(!catalog.contains("the step did not fail"));
    assert!(strict_failures(&campaign));
    // Rendering leaves the loaded record as it was.
    assert_eq!(format!("{}\n", campaign.to_json()), UNREASONED);
}

/// Every built-in escrow definition, including the extended ones: an exclusion is counted apart
/// from a held verdict, and a property with no applicable check is never reported as satisfied.
#[test]
fn extended_exclusions_are_not_held_verdicts() {
    let registry = InvariantRegistry::with_extended_invariants();
    let mut never_applied = 0;
    for scenario in builtin_suite(CORRECTED) {
        let mut trace = Engine::new().run_scenario(&scenario).trace.unwrap();
        let properties = registry
            .catalog()
            .iter()
            .map(|definition| RequiredProperty {
                property_id: definition.id.into(),
                definition_version: VERSION.into(),
                step_positions: (0..trace.steps.len()).collect(),
                allow_inapplicable: true,
            })
            .collect();
        let requirements = PropertyRequirements::new(
            "applicability-control",
            "1",
            CORRECTED,
            ObservationModel::Escrow,
            properties,
        )
        .unwrap();
        registry.evaluate_with_requirements(&mut trace, Some(&requirements));
        let ledger = trace.required_property_evidence.unwrap();
        assert_eq!(ledger.properties.len(), 13);
        for property in &ledger.properties {
            let count = |wanted: fn(&RequiredPropertyOutcome) -> bool| {
                property
                    .positions
                    .iter()
                    .filter(|p| wanted(&p.outcome))
                    .count()
            };
            let held = count(|o| *o == RequiredPropertyOutcome::Held);
            let violated = count(|o| matches!(o, RequiredPropertyOutcome::Violated { .. }));
            assert_eq!(property.applicable_positions(), held + violated);
            let satisfied = match (held, violated) {
                (0, 0) => None,
                (_, 0) => Some(true),
                _ => Some(false),
            };
            assert_eq!(property.is_satisfied(), satisfied);
            never_applied += usize::from(held + violated == 0);
        }
    }
    assert!(never_applied > 0);
}
