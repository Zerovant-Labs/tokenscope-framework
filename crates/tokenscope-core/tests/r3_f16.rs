//! R3 F16: a campaign that survives killed workers, cancellation and the death of its parent.
//!
//! Real worker processes on the owned vulnerable escrow. Needs the built SBF fixtures
//! (`scripts/build-programs.sh`, or `TOKENSCOPE_PROGRAM_DIR`) and a Unix shell.
#![cfg(unix)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;
use tokenscope_core::Engine;
use tokenscope_core::corpus::replay_case;
use tokenscope_core::isolated::{ProcessRunner, ScenarioWorker, WorkerFailure, WorkerLimits};
use tokenscope_core::r3::checkpoint::{DurableCampaign, Stop};
use tokenscope_core::r3::feedback::FeedbackError;
use tokenscope_model::r3::execution_v2::OutcomeKind;
use tokenscope_model::r3::{DecimalU64, Digest, Id};
use tokenscope_model::{RunRecord, Scenario};
use tokenscope_scenarios::r3::campaign_v1::{
    CampaignEnvelope, CampaignPlan, CampaignRecord, CampaignScheduler, CaseStanding,
};
use tokenscope_shrinker::ShrinkConfig;

const TARGET: &str = "demo-escrow-vulnerable";
const WORKER: &str = env!("CARGO_BIN_EXE_tokenscope-worker");

fn plan() -> CampaignPlan {
    let valid: Value =
        serde_json::from_str(include_str!("../../../fixtures/r3/CAMPAIGN-1/valid.json")).unwrap();
    let envelope = valid["records"]["plan_escrow_stateful"].to_string();
    let CampaignRecord::Plan(plan) = CampaignEnvelope::from_json(&envelope).unwrap().body else {
        panic!("not a plan");
    };
    let mut plan = *plan;
    plan.identity.target = Id::try_from(TARGET).unwrap();
    plan.identity.target_sha256 = Digest::try_from("a".repeat(64)).unwrap();
    plan.limits.cases = 24;
    plan.limits.round_cases = 8;
    plan.limits.checkpoint_cases = 4;
    plan.limits.max_attempts = 2;
    plan.limits.corpus_entries = 100;
    plan.limits.corpus_bytes = DecimalU64(1 << 20);
    plan
}

fn programs() -> PathBuf {
    std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .map(Into::into)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs"))
}

fn runner() -> ProcessRunner {
    let mut runner = ProcessRunner::new(WORKER);
    runner.program_dir = Some(programs());
    runner
}

/// What happens to the parent at its `n`th dispatch.
enum Event {
    Nothing,
    Cancel(usize),
    Die(usize),
}

/// The real process runner, recording what it dispatches.
struct Hooked<'a> {
    inner: ProcessRunner,
    event: Event,
    cancelled: &'a AtomicBool,
    dispatched: Mutex<Vec<String>>,
}

impl<'a> Hooked<'a> {
    fn new(event: Event, cancelled: &'a AtomicBool) -> Self {
        Self {
            inner: runner(),
            event,
            cancelled,
            dispatched: Mutex::default(),
        }
    }
}

impl ScenarioWorker for Hooked<'_> {
    fn run_scenario(
        &self,
        scenario: &Scenario,
        limits: &WorkerLimits,
        cancelled: &AtomicBool,
    ) -> Result<RunRecord, WorkerFailure> {
        let n = {
            let mut dispatched = self.dispatched.lock().unwrap();
            dispatched.push(scenario.name.clone());
            dispatched.len()
        };
        match self.event {
            Event::Cancel(at) if n == at => self.cancelled.store(true, Ordering::Relaxed),
            Event::Die(at) if n == at => panic!("the parent dies here"),
            _ => {}
        }
        self.inner.run_scenario(scenario, limits, cancelled)
    }
}

fn run(campaign: &mut DurableCampaign) -> Stop {
    campaign.run(&runner(), &AtomicBool::new(false)).unwrap()
}

fn refusal<T: std::fmt::Debug>(result: Result<T, FeedbackError>) -> String {
    match result {
        Err(FeedbackError::Refused(reason)) => reason,
        Err(other) => other.to_string(),
        Ok(value) => panic!("accepted: {value:?}"),
    }
}

#[test]
fn an_interrupted_campaign_resumes_to_the_uninterrupted_result() {
    let plan = plan();
    let whole_dir = tempfile::tempdir().unwrap();
    let mut whole = DurableCampaign::open(whole_dir.path(), &plan).unwrap();
    assert_eq!(run(&mut whole), Stop::Completed);
    assert_eq!(whole.rounds().len(), 3);

    // The partition of cases among workers does not change any result.
    let mut one = plan.clone();
    one.limits.execution.max_workers = 1;
    let one_dir = tempfile::tempdir().unwrap();
    let mut serial = DurableCampaign::open(one_dir.path(), &one).unwrap();
    assert_eq!(run(&mut serial), Stop::Completed);
    assert_eq!(serial.rounds(), whole.rounds());

    let dir = tempfile::tempdir().unwrap();
    let cancelled = AtomicBool::new(false);
    let cancelling = Hooked::new(Event::Cancel(3), &cancelled);
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    assert_eq!(
        campaign.run(&cancelling, &cancelled).unwrap(),
        Stop::Cancelled
    );
    assert!(campaign.rounds().is_empty());
    // Cancellation uses no attempt and leaves nothing leased.
    assert!(campaign.ledger().cases().iter().all(|c| matches!(
        c.standing,
        CaseStanding::Rejected {}
            | CaseStanding::Completed { attempts: 1, .. }
            | CaseStanding::Pending { attempts: 0 }
    )));
    drop(campaign);

    cancelled.store(false, Ordering::Relaxed);
    let dying = Hooked::new(Event::Die(6), &cancelled);
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    assert!(catch_unwind(AssertUnwindSafe(|| campaign.run(&dying, &cancelled))).is_err());
    drop(campaign);

    let last = Hooked::new(Event::Nothing, &cancelled);
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    // The dead parent's lease is an interrupted attempt.
    assert!(
        campaign
            .ledger()
            .cases()
            .iter()
            .any(|c| c.standing == CaseStanding::Pending { attempts: 1 })
    );
    assert_eq!(campaign.run(&last, &cancelled).unwrap(), Stop::Completed);
    assert_eq!(campaign.rounds(), whole.rounds());
    assert_eq!(campaign.corpus().manifest(), whole.corpus().manifest());

    // A run that was saved before an interruption was not executed again.
    let saved_before: Vec<_> = dying.dispatched.lock().unwrap()[..5].to_vec();
    let after = last.dispatched.lock().unwrap().clone();
    assert!(after.len() < 24);
    assert!(
        saved_before
            .iter()
            .filter(|name| after.contains(name))
            .count()
            <= 1,
        "only the run in flight beside the dying one may repeat"
    );

    // Opening a completed campaign rebuilds it and runs nothing.
    drop(campaign);
    let mut again = DurableCampaign::open(dir.path(), &plan).unwrap();
    let idle = Hooked::new(Event::Die(1), &cancelled);
    assert_eq!(again.run(&idle, &cancelled).unwrap(), Stop::Completed);
    assert_eq!(again.rounds(), whole.rounds());

    // The regression reproduces and minimizes from the resumed corpus.
    let engine = Engine::with_program_dir(programs());
    let case = again
        .corpus()
        .runnable()
        .unwrap()
        .into_iter()
        .find(|c| !c.expect.violated.is_empty())
        .expect("the vulnerable escrow gives a finding");
    assert!(replay_case(&engine, &case).ok);
    let finding = engine.run_scenario(&case.scenario).findings.remove(0);
    let (minimized, _) = engine.minimize(&finding, ShrinkConfig::default()).unwrap();
    let smallest = engine.run_scenario(&minimized.minimized.unwrap());
    assert!(
        smallest
            .findings
            .iter()
            .any(|f| f.invariant_id == finding.invariant_id)
    );
}

/// A wrapper that kills the worker of one case on every attempt.
fn killing(dir: &Path, name: &str) -> ProcessRunner {
    let script = dir.join("wrapper.sh");
    std::fs::write(
        &script,
        format!(
            r#"in=$(cat)
case "$in" in *'"name":"{name}"'*) kill -KILL $$ ;; esac
printf '%s' "$in" | exec "{WORKER}"
"#
        ),
    )
    .unwrap();
    let mut runner = runner();
    runner.program = "sh".into();
    runner.args = vec![script.to_string_lossy().into_owned()];
    runner
}

#[test]
fn a_case_whose_worker_always_dies_is_a_recorded_loss() {
    let plan = plan();
    let index = (0..8)
        .find(|&i| {
            plan.generate(0, i, None)
                .unwrap()
                .planned
                .rejection
                .is_none()
        })
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let worker = killing(dir.path(), &format!("case-0-{index}"));
    let mut campaign = DurableCampaign::open(dir.path().join("campaign"), &plan).unwrap();
    assert_eq!(
        campaign.run(&worker, &AtomicBool::new(false)).unwrap(),
        Stop::Completed
    );
    let lost: Vec<_> = campaign
        .ledger()
        .cases()
        .iter()
        .filter(|c| matches!(c.standing, CaseStanding::Lost { .. }))
        .collect();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].standing, CaseStanding::Lost { attempts: 2 });
    let results = &campaign.rounds()[0].results;
    for result in &results.results {
        let interrupted = result.outcome.kind == OutcomeKind::Interrupted;
        assert_eq!(interrupted, result.case.index == index);
        assert_eq!(result.run_sha256.is_none(), interrupted);
    }
    assert!(results.coverage.iter().all(|c| !c.complete));
    let rounds = campaign.rounds().to_vec();

    drop(campaign);
    let mut again = DurableCampaign::open(dir.path().join("campaign"), &plan).unwrap();
    let none = ProcessRunner::new("/nonexistent/tokenscope-worker");
    assert_eq!(
        again.run(&none, &AtomicBool::new(false)).unwrap(),
        Stop::Completed
    );
    assert_eq!(again.rounds(), rounds);
}

#[test]
fn incompatible_state_and_an_unusable_worker_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan();
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    assert!(refusal(DurableCampaign::open(dir.path(), &plan)).contains("locked"));

    // A worker that cannot start is an error and costs no attempt.
    let none = ProcessRunner::new("/nonexistent/tokenscope-worker");
    let reason = refusal(campaign.run(&none, &AtomicBool::new(false)));
    assert!(reason.contains("cannot be started"), "{reason}");
    assert!(campaign.ledger().cases().iter().all(|c| matches!(
        c.standing,
        CaseStanding::Rejected {} | CaseStanding::Pending { attempts: 0 }
    )));
    assert_eq!(run(&mut campaign), Stop::Completed);

    // Another budget cannot use the checkpoint.
    let mut ledger = campaign.ledger().clone();
    let mut checkpoint = ledger.checkpoint().unwrap();
    checkpoint.plan_sha256 = Digest::of_bytes(b"another plan");
    assert!(ledger.restore(checkpoint).is_err());
    let mut other = plan.clone();
    other.limits.cases = 32;
    drop(campaign);
    assert!(refusal(DurableCampaign::open(dir.path(), &other)).contains("another plan"));

    // A leased case with no attempt left is lost on restore.
    let mut checkpoint = ledger.checkpoint().unwrap();
    let leased = checkpoint
        .cases
        .iter_mut()
        .find(|c| matches!(c.standing, CaseStanding::Completed { .. }))
        .unwrap();
    leased.standing = CaseStanding::Leased {
        attempt: 2,
        lease: Id::try_from("lease-test").unwrap(),
    };
    let case = leased.case.clone();
    ledger.restore(checkpoint).unwrap();
    assert!(
        ledger
            .cases()
            .iter()
            .any(|c| c.case == case && c.standing == CaseStanding::Lost { attempts: 2 })
    );

    // A changed or missing run is not accepted as the completed one.
    let runs = dir.path().join("runs");
    let file = std::fs::read_dir(&runs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".run.json"))
        .unwrap();
    let mut saved: RunRecord = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    saved.findings.clear();
    saved.trace = None;
    std::fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    let reason = refusal(campaign.run(&runner(), &AtomicBool::new(false)));
    assert!(reason.contains("does not match the checkpoint"), "{reason}");
    drop(campaign);
    std::fs::remove_file(&file).unwrap();
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    let reason = refusal(campaign.run(&runner(), &AtomicBool::new(false)));
    assert!(reason.contains("missing or unreadable"), "{reason}");
}

#[test]
fn a_used_up_time_budget_gives_a_partial_campaign() {
    let dir = tempfile::tempdir().unwrap();
    let mut plan = plan();
    plan.limits.elapsed_ms = DecimalU64(1);
    let mut campaign = DurableCampaign::open(dir.path(), &plan).unwrap();
    assert_eq!(run(&mut campaign), Stop::OutOfTime);
    let count = |campaign: &DurableCampaign| {
        campaign
            .ledger()
            .cases()
            .iter()
            .filter(|c| matches!(c.standing, CaseStanding::Completed { .. }))
            .count()
    };
    let done = count(&campaign);
    assert!((1..=4).contains(&done), "{done}");
    drop(campaign);
    let mut again = DurableCampaign::open(dir.path(), &plan).unwrap();
    assert_eq!(run(&mut again), Stop::OutOfTime);
    assert_eq!(count(&again), done);
}
