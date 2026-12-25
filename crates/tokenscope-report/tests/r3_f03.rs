//! F03: assessment v2 from saved v1 evidence. Real execution is in tokenscope-core/tests/r3_f03.rs.

use serde_json::{Value, json};
use tokenscope_model::r3::Id;
use tokenscope_model::r3::execution_v2::{BackendError, ExecutionStage, OutcomeKind, Producer};
use tokenscope_model::r3::progress::OperationState;
use tokenscope_model::r3::{ContractError, SafeText};
use tokenscope_model::{Campaign, OutcomeClass, evidence_view::Evidence};
use tokenscope_report::r3::assessment_v2::{
    AssessmentV2, CaseStatus, CheckStatus, Conclusion, PlannedCase,
};

const SAVED: &str = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");

fn producer() -> Producer {
    Producer {
        name: Id::try_from("r3-f03-test").unwrap(),
        version: Id::try_from("1").unwrap(),
        revision: Evidence::Unknown,
    }
}

fn plan(campaign: &Campaign) -> Vec<PlannedCase> {
    campaign
        .runs
        .iter()
        .map(|r| PlannedCase {
            scenario_id: r.scenario_id.clone(),
            failure: None,
        })
        .collect()
}

fn planned(id: &str, failure: Option<OutcomeKind>) -> PlannedCase {
    PlannedCase {
        scenario_id: id.into(),
        failure: failure.map(|outcome| BackendError {
            outcome,
            stage: ExecutionStage::Setup,
            code: Id::try_from("control").unwrap(),
            reason: SafeText::sanitize("control <reason>"),
        }),
    }
}

fn assess(
    campaign: &Campaign,
    plan: &[PlannedCase],
    state: OperationState,
) -> Result<AssessmentV2, ContractError> {
    AssessmentV2::new(producer(), campaign, plan, state)
}

fn saved() -> Campaign {
    Campaign::from_json(SAVED).unwrap()
}

#[test]
fn a_bound_ledger_is_projected_and_every_format_agrees() {
    let campaign = saved();
    let a = assess(&campaign, &plan(&campaign), OperationState::Completed).unwrap();
    assert_eq!((a.conclusion, a.partial), (Conclusion::Held, false));
    assert_eq!(a.conclusion.exit_code(), 0);
    assert_eq!(a.cases[0].checks[0].status, CheckStatus::Held);
    assert_eq!(AssessmentV2::from_json(&a.to_json()).unwrap(), a);

    assert!(a.render_text().starts_with("assessment: held\n"));
    assert!(
        a.render_junit()
            .contains("tests=\"1\" failures=\"0\" errors=\"0\"")
    );
    let sarif: Value = serde_json::from_str(&a.render_sarif()).unwrap();
    let run = &sarif["runs"][0];
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    assert_eq!(run["results"], json!([]));
    assert_eq!(
        run["properties"]["assessmentSha256"],
        a.digest().to_string()
    );
}

#[test]
fn a_setup_failure_has_no_checks_even_when_a_trace_claims_them() {
    let mut campaign = saved();
    campaign.runs[0].outcome = OutcomeClass::SetupError;
    campaign.runs[0].setup_error = Some("mint \u{1b}[31mfailed".into());
    let a = assess(&campaign, &plan(&campaign), OperationState::Completed).unwrap();
    assert_eq!(a.conclusion, Conclusion::Failed);
    assert_eq!(a.conclusion.exit_code(), 3);
    assert_eq!(a.cases[0].status, CaseStatus::SetupError);
    assert!(a.cases[0].checks.is_empty());
    assert!(!a.render_text().contains("[held]"));
    assert!(!a.render_text().contains('\u{1b}'));
    assert!(a.render_junit().contains("errors=\"1\""));
    let sarif: Value = serde_json::from_str(&a.render_sarif()).unwrap();
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
}

#[test]
fn a_cancelled_operation_stays_partial_and_keeps_its_evidence() {
    let campaign = saved();
    let mut cases = plan(&campaign);
    // Even with every case finished, a cancelled operation is not complete.
    let all = assess(&campaign, &cases, OperationState::Cancelled).unwrap();
    assert_eq!(
        (all.conclusion, all.partial),
        (Conclusion::Interrupted, true)
    );
    assert!(all.render_junit().contains("tests=\"2\""));

    cases.push(planned("sc_in_flight", Some(OutcomeKind::Cancelled)));
    cases.push(planned("sc_not_started", None));
    let a = assess(&campaign, &cases, OperationState::Cancelled).unwrap();
    assert!(a.partial);
    assert_eq!(a.conclusion.exit_code(), 6);
    assert_eq!(a.cases[0].status, CaseStatus::Held);
    assert_eq!(a.count(CaseStatus::Unfinished), 2);
    assert_eq!(a.cases[2].outcome, None);
    assert!(a.render_text().contains("the case did not start"));
    assert!(a.render_junit().contains("control &lt;reason&gt;"));
    assert!(
        a.render_junit()
            .contains("tests=\"4\" failures=\"0\" errors=\"3\"")
    );

    // The same plan cannot be called complete.
    let error = assess(&campaign, &cases, OperationState::Completed).unwrap_err();
    assert_eq!(error.code(), "invalid");
    assert_eq!(
        assess(&campaign, &cases, OperationState::Running)
            .unwrap_err()
            .code(),
        "invalid"
    );
}

#[test]
fn missing_evidence_is_never_a_success() {
    // No declaration was recorded.
    let mut campaign = saved();
    campaign.runs[0]
        .trace
        .as_mut()
        .unwrap()
        .required_property_evidence = None;
    let a = assess(&campaign, &plan(&campaign), OperationState::Completed).unwrap();
    assert_eq!(a.conclusion, Conclusion::Inconclusive);
    assert_eq!(a.conclusion.exit_code(), 5);
    assert!(a.render_text().contains("requirements_unrecorded"));
    assert!(a.render_junit().contains("failures=\"1\""));

    // The ledger no longer describes the observations.
    let mut campaign = saved();
    campaign.runs[0].trace.as_mut().unwrap().steps[0].compute_units += 1;
    let a = assess(&campaign, &plan(&campaign), OperationState::Completed).unwrap();
    assert_eq!(a.conclusion, Conclusion::Inconclusive);
    assert!(a.cases[0].checks.is_empty());

    // A rejected instruction is not a held case.
    let mut campaign = saved();
    campaign.runs[0].outcome = OutcomeClass::ExecutionFailure;
    let a = assess(&campaign, &plan(&campaign), OperationState::Completed).unwrap();
    assert_eq!(a.conclusion, Conclusion::Inconclusive);

    // An empty plan proves nothing, and JUnit has no empty green suite.
    let empty = Campaign::new("t".into(), 0, vec![]);
    let a = assess(&empty, &[], OperationState::Completed).unwrap();
    assert_eq!(a.conclusion, Conclusion::Inconclusive);
    assert!(a.render_junit().contains("tests=\"1\""));

    let a = assess(
        &empty,
        &[planned("sc_x", Some(OutcomeKind::Unsupported))],
        OperationState::Completed,
    )
    .unwrap();
    assert_eq!(a.conclusion.exit_code(), 4);
}

#[test]
fn the_plan_must_match_the_runs() {
    let campaign = saved();
    assert_eq!(
        assess(&campaign, &[], OperationState::Completed)
            .unwrap_err()
            .code(),
        "invalid"
    );
    let mut executed = plan(&campaign);
    executed.push(planned("sc_x", Some(OutcomeKind::Executed)));
    assert_eq!(
        assess(&campaign, &executed, OperationState::Completed)
            .unwrap_err()
            .code(),
        "invalid"
    );
    // A repeated scenario is two cases.
    let mut twice = campaign.clone();
    twice.runs.push(campaign.runs[0].clone());
    let a = assess(&twice, &plan(&twice), OperationState::Completed).unwrap();
    assert_eq!(a.count(CaseStatus::Held), 2);
}

#[test]
fn a_reader_refuses_forged_or_unknown_records() {
    let campaign = saved();
    let mut cancelled = plan(&campaign);
    cancelled.push(planned("sc_not_started", None));
    let a = assess(&campaign, &cancelled, OperationState::Cancelled).unwrap();
    let base: Value = serde_json::from_str(&a.to_json()).unwrap();
    let code = |pointer: &str, value: Value| {
        let mut forged = base.clone();
        *forged.pointer_mut(pointer).unwrap() = value;
        AssessmentV2::from_json(&forged.to_string())
            .unwrap_err()
            .code()
    };
    assert_eq!(code("/schema_version", json!(3)), "unsupported_schema");
    assert_eq!(code("/conclusion", json!("held")), "invalid");
    assert_eq!(code("/partial", json!(false)), "invalid");
    assert_eq!(code("/state", json!("completed")), "invalid");
    assert_eq!(code("/cases/1/status", json!("held")), "invalid");
    assert_eq!(
        code("/cases/0/checks/0/status", json!("missing")),
        "invalid"
    );
    assert_eq!(
        code("/cases/1/checks", base["cases"][0]["checks"].clone()),
        "invalid"
    );
    assert_eq!(code("/cases/0/checks/0/step", json!(0.5)), "malformed");
    let mut extra = base.clone();
    extra["telemetry"] = json!("1");
    assert_eq!(
        AssessmentV2::from_json(&extra.to_string())
            .unwrap_err()
            .code(),
        "malformed"
    );
}
