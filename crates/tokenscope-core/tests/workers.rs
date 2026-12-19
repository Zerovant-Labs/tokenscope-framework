//! Workers: deterministic partitioning, recovery that preserves evidence, cancellation,
//! duplicate-finding elimination, corpus synchronization and compute budgets. Synthetic workloads
//! only: a saved trace behind a fault-injecting adapter, and the owned vulnerable escrow.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokenscope_core::workers::{
    BaselineComparison, ComputeBudget, MAX_ATTEMPTS, Slot, compare_compute, deduplicate_findings,
    partition, run_isolated, sync_corpus,
};
use tokenscope_core::{Engine, TargetAdapter};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::trace::{ExecutionEnvironment, PROVENANCE_VERSION, RuntimeEnvironment};
use tokenscope_model::{Campaign, ExecutionTrace, Scenario};
use tokenscope_scenarios::generate;

const SAVED: &str = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");

fn saved() -> (Scenario, ExecutionTrace) {
    let campaign = Campaign::from_json(SAVED).unwrap();
    let run = &campaign.runs[0];
    (run.scenario.clone(), run.trace.clone().unwrap())
}

fn named(base: &Scenario, name: &str) -> Scenario {
    Scenario {
        name: name.into(),
        ..base.clone()
    }
}

/// Returns the saved trace. Panics for a scenario named `boom` the first `fail_first` times, and
/// raises the cancellation flag after `cancel_after` runs when one is set.
struct Fault {
    trace: ExecutionTrace,
    fail_first: usize,
    seen_boom: AtomicUsize,
    runs: AtomicUsize,
    cancel_after: Option<(usize, &'static AtomicBool)>,
}

impl TargetAdapter for Fault {
    fn target_id(&self) -> &str {
        &self.trace.target
    }
    fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, tokenscope_executor::ExecError> {
        if scenario.name == "boom"
            && self.seen_boom.fetch_add(1, Ordering::SeqCst) < self.fail_first
        {
            panic!("injected worker fault");
        }
        let done = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some((after, flag)) = self.cancel_after
            && done >= after
        {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(self.trace.clone())
    }
}

fn engine(fault: Fault) -> Engine {
    Engine::new().with_target(fault)
}

fn fault(trace: ExecutionTrace, fail_first: usize) -> Fault {
    Fault {
        trace,
        fail_first,
        seen_boom: AtomicUsize::new(0),
        runs: AtomicUsize::new(0),
        cancel_after: None,
    }
}

fn jobs(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

#[test]
fn partitioning_is_deterministic_complete_and_bounded() {
    let plan = partition(10, 3);
    assert_eq!(plan, vec![vec![0, 3, 6, 9], vec![1, 4, 7], vec![2, 5, 8]]);
    assert_eq!(plan, partition(10, 3));
    for (items, workers) in [(0, 4), (1, 4), (7, 7), (100, 1000)] {
        let plan = partition(items, workers);
        let mut all: Vec<usize> = plan.iter().flatten().copied().collect();
        all.sort();
        assert_eq!(all, (0..items).collect::<Vec<_>>());
        assert!(plan.len() <= 16);
    }
}

#[test]
fn the_result_does_not_depend_on_the_worker_count() {
    let (base, trace) = saved();
    let scenarios: Vec<_> = (0..9).map(|i| named(&base, &format!("s{i}"))).collect();
    let engine = engine(fault(trace, 0));
    let flag = AtomicBool::new(false);
    let serial = run_isolated(&engine, &scenarios, jobs(1), &flag, 1);
    for workers in [2, 3, 8] {
        assert_eq!(
            serial,
            run_isolated(&engine, &scenarios, jobs(workers), &flag, 1)
        );
    }
    assert!(serial.incomplete().is_empty());
    let ids: Vec<_> = serial.completed().map(|r| r.scenario_id.clone()).collect();
    assert_eq!(ids, scenarios.iter().map(Scenario::id).collect::<Vec<_>>());
}

#[test]
fn an_interrupted_scenario_is_retried_and_otherwise_recorded_without_losing_other_evidence() {
    let (base, trace) = saved();
    let scenarios: Vec<_> = ["a", "boom", "c", "d"]
        .iter()
        .map(|n| named(&base, n))
        .collect();
    let flag = AtomicBool::new(false);

    // Recovers on the second attempt.
    let recovered = run_isolated(
        &engine(fault(trace.clone(), 1)),
        &scenarios,
        jobs(2),
        &flag,
        3,
    );
    assert!(recovered.incomplete().is_empty());
    assert!(matches!(
        &recovered.slots[1],
        Slot::Completed { attempts: 2, .. }
    ));
    assert!(
        recovered
            .clone()
            .into_campaign("demo-escrow-corrected", 1)
            .is_ok()
    );

    // Never recovers: recorded as interrupted, the other three runs are kept.
    let lost = run_isolated(
        &engine(fault(trace.clone(), usize::MAX)),
        &scenarios,
        jobs(2),
        &flag,
        2,
    );
    match &lost.slots[1] {
        Slot::Interrupted {
            attempts,
            reason,
            scenario_id,
        } => {
            assert_eq!(*attempts, 2);
            assert_eq!(reason, "injected worker fault");
            assert_eq!(scenario_id, &scenarios[1].id());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(lost.completed().count(), 3);
    assert_eq!(lost.incomplete(), vec![scenarios[1].id().as_str()]);
    // A partial result is never returned as a complete campaign.
    assert!(lost.into_campaign("demo-escrow-corrected", 1).is_err());

    // The attempt bound is capped.
    let capped = run_isolated(
        &engine(fault(trace, usize::MAX)),
        &scenarios,
        jobs(1),
        &flag,
        200,
    );
    assert!(
        matches!(&capped.slots[1], Slot::Interrupted { attempts, .. } if *attempts == MAX_ATTEMPTS)
    );
}

#[test]
fn cancellation_stops_new_work_and_keeps_finished_runs() {
    let (base, trace) = saved();
    let scenarios: Vec<_> = (0..6).map(|i| named(&base, &format!("s{i}"))).collect();

    let already = AtomicBool::new(true);
    let none = run_isolated(
        &engine(fault(trace.clone(), 0)),
        &scenarios,
        jobs(3),
        &already,
        1,
    );
    assert!(none.cancelled && none.completed().count() == 0);
    assert!(
        none.slots
            .iter()
            .all(|s| matches!(s, Slot::NotStarted { .. }))
    );

    static LATE: AtomicBool = AtomicBool::new(false);
    let mut late = fault(trace, 0);
    late.cancel_after = Some((2, &LATE));
    let partial = run_isolated(&engine(late), &scenarios, jobs(1), &LATE, 1);
    assert!(partial.cancelled);
    assert_eq!(partial.completed().count(), 2);
    assert_eq!(partial.incomplete().len(), 4);
    assert!(matches!(&partial.slots[0], Slot::Completed { .. }));
    assert!(matches!(&partial.slots[5], Slot::NotStarted { .. }));
}

#[test]
fn repeated_findings_are_grouped_under_one_representative() {
    let scenarios = generate(7, 12, "demo-escrow-vulnerable");
    let flag = AtomicBool::new(false);
    let campaign = run_isolated(&Engine::new(), &scenarios, jobs(4), &flag, 1)
        .into_campaign("demo-escrow-vulnerable", 7)
        .unwrap();
    let report = deduplicate_findings(&campaign.runs);
    let total: usize = campaign.runs.iter().map(|r| r.findings.len()).sum();
    assert!(
        total > report.representatives.len(),
        "the sample must contain repeats"
    );
    assert_eq!(
        report.representatives.len() + report.duplicates.len(),
        total
    );
    let reps: BTreeSet<_> = report.representatives.iter().collect();
    assert!(report.duplicates.iter().all(|(_, rep)| reps.contains(rep)));
    // Deterministic: the same runs give the same grouping.
    assert_eq!(report, deduplicate_findings(&campaign.runs));
}

#[test]
fn corpus_synchronization_is_order_and_grouping_independent() {
    let a = generate(1, 6, "demo-escrow-vulnerable");
    let b = generate(2, 6, "demo-escrow-vulnerable");
    let overlap: Vec<_> = a.iter().take(3).chain(b.iter()).cloned().collect();
    let one = sync_corpus(&[&a, &b, &overlap]);
    let two = sync_corpus(&[&overlap, &b, &a]);
    let three = sync_corpus(&[&b, &a]);
    assert_eq!(one, two);
    assert_eq!(one, three);
    let ids: Vec<_> = one.iter().map(Scenario::id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted);
}

fn campaign_with(
    trace: &ExecutionTrace,
    scenario: &Scenario,
    compute: u64,
    runtime: Option<(&str, &str)>,
) -> Campaign {
    let mut trace = trace.clone();
    for step in &mut trace.steps {
        step.compute_units = compute;
    }
    trace.environment = runtime.map(|(name, version)| ExecutionEnvironment {
        schema_version: PROVENANCE_VERSION,
        adapter_name: "synthetic".into(),
        adapter_version: "1".into(),
        framework_version: "1".into(),
        producer_revision: Evidence::Unknown,
        runtime: Evidence::observed(RuntimeEnvironment {
            name: name.into(),
            version: version.into(),
            features: vec![],
            max_step_compute_units: Evidence::Unknown,
        }),
        host_os: "x".into(),
        host_arch: "y".into(),
        max_scenario_actions: 64,
        profile: Evidence::Unknown,
        no_adapter_config: true,
    });
    if let Some(provenance) = trace.provenance.as_mut() {
        provenance.runtime_dependency_lock_sha256 = "a".repeat(64);
    }
    let engine = Engine::new().with_target(Fault {
        trace,
        fail_first: 0,
        seen_boom: AtomicUsize::new(0),
        runs: AtomicUsize::new(0),
        cancel_after: None,
    });
    engine.run_campaign("demo-escrow-corrected", 1, std::slice::from_ref(scenario))
}

#[test]
fn compute_budgets_compare_only_comparable_baselines() {
    let (scenario, trace) = saved();
    let runtime = Some(("mollusk-svm", "0.16.2"));
    let baseline = campaign_with(&trace, &scenario, 1_000, runtime);
    let budget = ComputeBudget {
        max_increase_percent: 5,
        absolute_cap: None,
    };

    let same = campaign_with(&trace, &scenario, 1_050, runtime);
    assert_eq!(
        compare_compute(&baseline, &same, budget),
        BaselineComparison::Compared {
            regressions: vec![]
        }
    );

    let over = campaign_with(&trace, &scenario, 1_051, runtime);
    match compare_compute(&baseline, &over, budget) {
        BaselineComparison::Compared { regressions } => {
            assert_eq!(
                (regressions[0].baseline, regressions[0].current),
                (1_000, 1_051)
            );
        }
        other => panic!("{other:?}"),
    }

    let capped = ComputeBudget {
        max_increase_percent: 100,
        absolute_cap: Some(1_100),
    };
    let big = campaign_with(&trace, &scenario, 1_200, runtime);
    assert!(matches!(
        compare_compute(&baseline, &big, capped),
        BaselineComparison::Compared { regressions } if regressions.len() == 1
    ));

    // A different runtime, or no recorded runtime, is incomparable: never a pass.
    let other_runtime = campaign_with(&trace, &scenario, 1_000, Some(("mollusk-svm", "0.17.0")));
    assert!(matches!(
        compare_compute(&baseline, &other_runtime, budget),
        BaselineComparison::Incomparable { .. }
    ));
    let unrecorded = campaign_with(&trace, &scenario, 1_000, None);
    assert!(matches!(
        compare_compute(&baseline, &unrecorded, budget),
        BaselineComparison::Incomparable { .. }
    ));
    // Different scenario sets are incomparable too.
    let renamed = Scenario {
        name: "other".into(),
        ..scenario.clone()
    };
    let different = campaign_with(&trace, &renamed, 1_000, runtime);
    assert!(matches!(
        compare_compute(&baseline, &different, budget),
        BaselineComparison::Incomparable { .. }
    ));
}
