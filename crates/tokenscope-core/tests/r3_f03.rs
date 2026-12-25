//! F03 against real programs: progress at the executor boundary and assessment v2 of real runs.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tokenscope_core::{Engine, PropertyRequirements, RequiredProperty};
use tokenscope_executor::Harness;
use tokenscope_executor::r3::progress::{Discard, ProgressEmitter};
use tokenscope_invariants::ACCT_001;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{ExecutionControl, OutcomeKind, Producer};
use tokenscope_model::r3::progress::{
    OperationKind, OperationState, ProgressSink, ProgressStage, ProgressUpdate,
};
use tokenscope_model::r3::{Digest, Id};
use tokenscope_model::{Campaign, MintSpec, ObservationModel};
use tokenscope_report::r3::assessment_v2::{
    AssessmentV2, CaseStatus, CheckStatus, Conclusion, PlannedCase,
};
use tokenscope_scenarios::builtin_suite;

const VULN: &str = "demo-escrow-vulnerable";
const FIXED: &str = "demo-escrow-corrected";

#[derive(Default)]
struct Recorder(Mutex<Vec<ProgressUpdate>>);

impl ProgressSink for Recorder {
    fn emit(&self, event: ProgressUpdate) {
        self.0.lock().unwrap().push(event);
    }
}

#[derive(Default)]
struct Control {
    cancelled: AtomicBool,
    expired: AtomicBool,
}

impl ExecutionControl for Control {
    fn cancellation_requested(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
    fn remaining_ms(&self) -> u64 {
        if self.expired.load(Ordering::Relaxed) {
            0
        } else {
            1_000
        }
    }
}

/// Run up to `limit` cases of a two-case campaign, reporting progress to `sink`.
fn campaign(
    engine: &Engine,
    target: &str,
    limit: usize,
    sink: &dyn ProgressSink,
) -> (Campaign, AssessmentV2) {
    let suite = &builtin_suite(target)[..2];
    let mut progress = ProgressEmitter::new(OperationKind::Assessment, sink);
    progress
        .enter(OperationState::Preparing, ProgressStage::Prepare)
        .unwrap();
    progress
        .enter(OperationState::Running, ProgressStage::Execute)
        .unwrap();
    let runs = suite
        .iter()
        .take(limit)
        .map(|scenario| {
            let run = engine.run_scenario(scenario);
            progress
                .count("cases", "count", 1, Some(suite.len() as u64))
                .unwrap();
            run
        })
        .collect();
    let end: &[OperationState] = if limit < suite.len() {
        &[
            OperationState::CancelRequested,
            OperationState::Stopping,
            OperationState::Cancelled,
        ]
    } else {
        &[OperationState::Completed]
    };
    for state in end {
        progress.enter(*state, ProgressStage::Persist).unwrap();
    }
    let campaign = Campaign::new(target.into(), 0, runs);
    let plan: Vec<_> = suite
        .iter()
        .map(|s| PlannedCase {
            scenario_id: s.id(),
            failure: None,
        })
        .collect();
    let producer = Producer {
        name: Id::try_from("r3-f03-test").unwrap(),
        version: Id::try_from("1").unwrap(),
        revision: Evidence::Unknown,
    };
    let assessment =
        AssessmentV2::new(producer, &campaign, &plan, progress.latest().state).unwrap();
    (campaign, assessment)
}

fn requirements(target: &str) -> PropertyRequirements {
    PropertyRequirements::new(
        "r3-f03",
        "1",
        target,
        ObservationModel::Escrow,
        vec![RequiredProperty {
            property_id: ACCT_001.id.into(),
            definition_version: "tokenscope-framework/escrow/v1".into(),
            step_positions: vec![0],
            allow_inapplicable: false,
        }],
    )
    .unwrap()
}

#[test]
fn real_runs_are_held_or_violated_and_the_sink_changes_nothing() {
    for (target, conclusion) in [(FIXED, Conclusion::Held), (VULN, Conclusion::Violated)] {
        let engine = Engine::new().with_property_requirements(requirements(target));
        let recorder = Recorder::default();
        let (observed_runs, observed) = campaign(&engine, target, 2, &recorder);
        let (silent_runs, silent) = campaign(&engine, target, 2, &Discard);
        assert_eq!(
            observed.conclusion,
            conclusion,
            "{}",
            observed.render_text()
        );
        assert_eq!(observed_runs, silent_runs);
        assert_eq!(observed.digest(), silent.digest());

        let updates = recorder.0.into_inner().unwrap();
        assert!(updates.windows(2).all(|w| w[0].check_next(&w[1]).is_ok()));
        let last = updates.last().unwrap();
        assert_eq!(last.state, OperationState::Completed);
        assert_eq!(last.metrics[0].value, last.metrics[0].total);
    }
}

#[test]
fn a_real_violation_keeps_its_finding_and_its_execution_outcome() {
    let engine = Engine::new().with_property_requirements(requirements(VULN));
    let (_, a) = campaign(&engine, VULN, 2, &Discard);
    let case = &a.cases[1];
    assert_eq!(case.status, CaseStatus::Violated);
    assert_eq!(case.outcome.unwrap().effective(), OutcomeKind::Executed);
    assert_eq!(case.findings[0].property_id.as_str(), ACCT_001.id);
    assert!(a.render_junit().contains("failures=\"1\""));
    let sarif: serde_json::Value = serde_json::from_str(&a.render_sarif()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), case.findings.len());
}

#[test]
fn a_real_setup_failure_has_no_held_checks() {
    let missing = tempfile::tempdir().unwrap();
    let engine =
        Engine::with_program_dir(missing.path()).with_property_requirements(requirements(FIXED));
    let (_, a) = campaign(&engine, FIXED, 2, &Discard);
    assert_eq!(a.conclusion, Conclusion::Failed);
    assert_eq!(a.count(CaseStatus::SetupError), 2);
    assert!(a.cases.iter().all(|c| c.checks.is_empty()));
    assert!(a.cases.iter().all(|c| c.reason.is_some()));
}

#[test]
fn a_cancelled_campaign_is_partial_and_keeps_the_finished_case() {
    let engine = Engine::new().with_property_requirements(requirements(FIXED));
    let (_, a) = campaign(&engine, FIXED, 1, &Discard);
    assert_eq!((a.conclusion, a.partial), (Conclusion::Interrupted, true));
    assert_eq!(a.cases[0].checks[0].status, CheckStatus::Held);
    assert_eq!(a.cases[1].status, CaseStatus::Unfinished);
}

/// Send one good and one failing transaction through the emitter, try two that must not start, and
/// digest what happened.
fn transactions(sink: &dyn ProgressSink) -> (Digest, ProgressUpdate) {
    let harness = Harness::new();
    let mint = harness
        .create_mint(
            "mint",
            &MintSpec {
                decimals: 6,
                transfer_fee: None,
            },
        )
        .unwrap();
    let alice = harness.payer();
    let from = harness.create_token_account("from", &mint, &alice).unwrap();
    let to = harness.create_token_account("to", &mint, &alice).unwrap();
    harness.mint_to(&mint, &from, 10).unwrap();
    let send = |amount| {
        harness
            .transfer_checked_ix(&from, &mint, &to, &alice, amount, 6)
            .unwrap()
    };

    let control = Control::default();
    let mut progress = ProgressEmitter::new(OperationKind::Replay, sink);
    progress
        .enter(OperationState::Preparing, ProgressStage::Prepare)
        .unwrap();
    progress
        .enter(OperationState::Running, ProgressStage::Execute)
        .unwrap();
    let good = progress
        .execute(&harness, &[send(1), send(2)], &control)
        .unwrap();
    assert_eq!(good.error, None);
    let bad = progress.execute(&harness, &[send(100)], &control).unwrap();
    assert!(bad.error.is_some());

    let before = harness.snapshot_state().digest();
    control.expired.store(true, Ordering::Relaxed);
    let error = progress
        .execute(&harness, &[send(3)], &control)
        .unwrap_err();
    assert_eq!(error.outcome, OutcomeKind::Interrupted);
    control.cancelled.store(true, Ordering::Relaxed);
    let error = progress
        .execute(&harness, &[send(3)], &control)
        .unwrap_err();
    assert_eq!(error.outcome, OutcomeKind::Cancelled);
    assert_eq!(harness.snapshot_state().digest(), before);

    let units = progress.latest().metrics[0].value.unwrap().0;
    assert_eq!(units, good.compute_units + bad.compute_units);
    progress.stop(&error).unwrap();
    let result = format!("{good:?}{bad:?}{before}");
    (
        Digest::of_bytes(result.as_bytes()),
        progress.latest().clone(),
    )
}

#[test]
fn execution_is_identical_with_and_without_a_sink() {
    let recorder = Recorder::default();
    let (observed, last) = transactions(&recorder);
    let (silent, _) = transactions(&Discard);
    assert_eq!(observed, silent);

    assert_eq!(last.state, OperationState::Cancelled);
    assert_eq!(last.error.as_ref().unwrap().code.as_str(), "cancelled");
    let value = |name: &str| {
        let metric = last.metrics.iter().find(|m| m.name.as_str() == name);
        metric.unwrap().value.unwrap().0
    };
    assert_eq!(
        (value("transactions"), value("transactions_failed")),
        (2, 1)
    );
    let updates = recorder.0.into_inner().unwrap();
    assert!(updates.iter().all(|u| u.validate().is_ok()));
    assert!(updates.windows(2).all(|w| w[0].check_next(&w[1]).is_ok()));
    assert_eq!(updates.last(), Some(&last));
}

#[test]
fn an_invalid_change_is_refused_and_not_emitted() {
    let recorder = Recorder::default();
    let mut progress = ProgressEmitter::new(OperationKind::Replay, &recorder);
    let error = progress
        .enter(OperationState::Completed, ProgressStage::Persist)
        .unwrap_err();
    assert_eq!(error.code(), "invalid_transition");
    assert_eq!(progress.latest().state, OperationState::Queued);
    assert_eq!(recorder.0.lock().unwrap().len(), 1);
}
