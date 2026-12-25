//! R3 F15: measured feedback and the campaign corpus.
//!
//! The tests with a scripted adapter need no SBF programs. The test in `real` runs the owned
//! escrow and needs the built fixtures:
//! `cargo test -p tokenscope-core --features sbf-coverage --test r3_f15`.

use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;

use serde_json::Value;
use tokenscope_core::r3::feedback::{CampaignCorpus, Feedback, FeedbackError, Imported, Round};
use tokenscope_core::{Engine, TargetAdapter};
use tokenscope_model::r3::{DecimalU64, Digest, Id};
use tokenscope_model::trace::{ObservedBinaryLocations, StepStatus};
use tokenscope_model::{Campaign, ExecutionTrace, InstructionCoverageObservation, Scenario};
use tokenscope_scenarios::r3::campaign_v1::{
    CampaignEnvelope, CampaignPlan, CampaignRecord, InterestReason, LocationObservation,
    SelectionBasis,
};

const TARGET: &str = "demo-escrow-vulnerable";

fn digest(c: char) -> Digest {
    Digest::try_from(c.to_string().repeat(64)).unwrap()
}

fn plan(target_sha256: Digest) -> CampaignPlan {
    let valid: Value =
        serde_json::from_str(include_str!("../../../fixtures/r3/CAMPAIGN-1/valid.json")).unwrap();
    let envelope = valid["records"]["plan_escrow_stateful"].to_string();
    let CampaignRecord::Plan(plan) = CampaignEnvelope::from_json(&envelope).unwrap().body else {
        panic!("not a plan");
    };
    let mut plan = *plan;
    plan.identity.target = Id::try_from(TARGET).unwrap();
    plan.identity.target_sha256 = target_sha256;
    plan.limits.cases = 24;
    plan.limits.round_cases = 8;
    plan.limits.corpus_entries = 100;
    plan.limits.corpus_bytes = DecimalU64(1 << 20);
    plan
}

fn round(feedback: &mut Feedback, engine: &Engine, corpus: &mut CampaignCorpus) -> Round {
    feedback
        .run_round(engine, corpus, NonZeroUsize::MIN, &AtomicBool::new(false))
        .unwrap()
        .unwrap()
}

/// One location for each action kind of the scenario, so that coverage follows the input.
struct Scripted {
    saved: ExecutionTrace,
    truncated: bool,
}

impl TargetAdapter for Scripted {
    fn target_id(&self) -> &str {
        TARGET
    }
    fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, tokenscope_executor::ExecError> {
        let mut trace = self.saved.clone();
        trace.target = TARGET.into();
        trace.scenario_id = scenario.id();
        let step = trace.steps[0].clone();
        trace.steps = scenario
            .actions
            .iter()
            .enumerate()
            .map(|(index, &action)| {
                let mut step = step.clone();
                (step.index, step.action, step.status) = (index, action, StepStatus::Ok);
                step
            })
            .collect();
        let mut pcs: Vec<u64> = scenario
            .actions
            .iter()
            .map(|a| a.kind_name().bytes().map(u64::from).sum())
            .collect();
        pcs.sort_unstable();
        pcs.dedup();
        trace.instruction_coverage = Some(InstructionCoverageObservation {
            schema_version: tokenscope_model::INSTRUCTION_COVERAGE_VERSION,
            runtime: tokenscope_model::evidence_view::Evidence::Unknown,
            location_limit: if self.truncated { pcs.len() } else { 1000 } as u64,
            truncated: self.truncated,
            binaries: vec![ObservedBinaryLocations {
                program_id: "program".into(),
                elf_sha256: digest('a').as_str().into(),
                instruction_indices: pcs,
            }],
        });
        Ok(trace)
    }
}

fn scripted(truncated: bool) -> Engine {
    let campaign = Campaign::from_json(include_str!(
        "../../../fixtures/saved-evidence/campaign-v1.json"
    ))
    .unwrap();
    let saved = campaign.runs[0].trace.clone().unwrap();
    let mut engine = Engine::new();
    engine.register_target(Scripted { saved, truncated });
    engine
}

#[test]
fn a_known_input_adds_no_entry_and_corpus_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(digest('a'));
    let engine = scripted(false);
    let mut corpus = CampaignCorpus::open(dir.path(), &plan).unwrap();
    let mut first = Feedback::new(plan.clone(), true).unwrap();
    let results = round(&mut first, &engine, &mut corpus).results;
    assert!(results.coverage[0].observed > 0);
    assert_eq!(results.coverage[0].ratio(), None);
    let kept = corpus.manifest().clone();
    assert!(!kept.entries.is_empty());
    assert!(
        kept.entries
            .iter()
            .any(|e| e.reasons.contains(&InterestReason::NewLocation))
    );

    // The same campaign again produces the same inputs.
    let mut again = Feedback::new(plan.clone(), true).unwrap();
    round(&mut again, &engine, &mut corpus);
    assert_eq!(corpus.manifest(), &kept);

    let reopened = CampaignCorpus::open(dir.path(), &plan).unwrap();
    assert_eq!(reopened.manifest(), &kept);
    assert_eq!(reopened.runnable().unwrap().len(), kept.entries.len());

    let mut other = plan.clone();
    other.identity.runtime_sha256 = digest('c');
    assert!(matches!(
        CampaignCorpus::open(dir.path(), &other),
        Err(FeedbackError::Refused(_))
    ));
}

#[test]
fn a_truncated_observation_never_ranks_and_is_never_complete() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(digest('a'));
    let engine = scripted(true);
    let mut corpus = CampaignCorpus::open(dir.path(), &plan).unwrap();
    let mut feedback = Feedback::new(plan, true).unwrap();
    let first = round(&mut feedback, &engine, &mut corpus).results;
    assert!(
        first
            .results
            .iter()
            .all(|r| matches!(r.locations, LocationObservation::Truncated { .. }))
    );
    assert!(
        first
            .coverage
            .iter()
            .all(|c| !c.complete && c.ratio().is_none())
    );
    assert!(
        corpus
            .manifest()
            .entries
            .iter()
            .all(|e| !e.reasons.contains(&InterestReason::NewLocation))
    );
    assert!(matches!(
        round(&mut feedback, &engine, &mut corpus).plan.basis,
        SelectionBasis::DimensionsOnly { .. }
    ));
}

#[test]
fn cancellation_and_another_executable_leave_the_campaign_where_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let engine = scripted(false);
    let wrong = plan(digest('b'));
    let mut corpus = CampaignCorpus::open(dir.path(), &wrong).unwrap();
    let mut feedback = Feedback::new(wrong, true).unwrap();
    let jobs = NonZeroUsize::MIN;
    assert!(
        feedback
            .run_round(&engine, &mut corpus, jobs, &AtomicBool::new(true))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        feedback.run_round(&engine, &mut corpus, jobs, &AtomicBool::new(false)),
        Err(FeedbackError::Refused(_))
    ));
    assert!(corpus.manifest().entries.is_empty());
    assert!(!feedback.done());
}

#[test]
fn import_quarantines_other_runtimes_and_refuses_altered_files() {
    let source = tempfile::tempdir().unwrap();
    let plan_a = plan(digest('a'));
    let mut corpus = CampaignCorpus::open(source.path(), &plan_a).unwrap();
    let mut feedback = Feedback::new(plan_a.clone(), true).unwrap();
    round(&mut feedback, &scripted(false), &mut corpus);
    let count = corpus.manifest().entries.len();

    let mut plan_c = plan_a.clone();
    plan_c.identity.runtime_sha256 = digest('c');
    let foreign = tempfile::tempdir().unwrap();
    let mut quarantine = CampaignCorpus::open(foreign.path(), &plan_c).unwrap();
    assert_eq!(
        quarantine.import(source.path()).unwrap(),
        Imported {
            quarantined: count,
            ..Imported::default()
        }
    );
    assert!(quarantine.runnable().unwrap().is_empty());

    let copy = tempfile::tempdir().unwrap();
    let mut same = CampaignCorpus::open(copy.path(), &plan_a).unwrap();
    assert_eq!(same.import(source.path()).unwrap().added, count);
    assert_eq!(same.import(source.path()).unwrap().duplicates, count);
    // The same inputs, run here, take the place of the quarantined entries.
    let mut local = Feedback::new(plan_c, true).unwrap();
    round(&mut local, &scripted(false), &mut quarantine);
    assert_eq!(quarantine.runnable().unwrap().len(), count);
    assert_eq!(quarantine.manifest().entries.len(), count);

    let file = &corpus.manifest().entries[0].case_file_sha256;
    std::fs::write(source.path().join(format!("cases/{file}.json")), "{}").unwrap();
    let empty = tempfile::tempdir().unwrap();
    let mut target = CampaignCorpus::open(empty.path(), &plan_a).unwrap();
    assert!(matches!(
        target.import(source.path()),
        Err(FeedbackError::Refused(_))
    ));
    assert!(target.manifest().entries.is_empty());
    assert!(CampaignCorpus::open(source.path(), &plan_a).is_err());
}

#[test]
fn a_full_corpus_stays_within_its_limits() {
    let dir = tempfile::tempdir().unwrap();
    let mut plan = plan(digest('a'));
    plan.limits.corpus_entries = 2;
    let engine = scripted(false);
    let mut corpus = CampaignCorpus::open(dir.path(), &plan).unwrap();
    let mut feedback = Feedback::new(plan, true).unwrap();
    while !feedback.done() {
        round(&mut feedback, &engine, &mut corpus);
    }
    assert_eq!(corpus.manifest().entries.len(), 2);
    assert_eq!(
        std::fs::read_dir(dir.path().join("cases")).unwrap().count(),
        2
    );
}

/// Real executor observations from the owned escrow.
#[cfg(feature = "sbf-coverage")]
mod real {
    use super::*;
    use tokenscope_core::corpus::replay_case;
    use tokenscope_core::observed::observing_engine;
    use tokenscope_scenarios::r3::campaign_v1::CorpusDisposition;

    fn programs() -> std::path::PathBuf {
        std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
            .map(Into::into)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs")
            })
    }

    fn engine(limit: usize) -> Engine {
        observing_engine(TARGET, Some(&programs()), NonZeroUsize::new(limit).unwrap()).unwrap()
    }

    #[test]
    fn an_observed_location_changes_the_next_selection() {
        let elf = std::fs::read(programs().join("demo_escrow_vulnerable.so")).unwrap();
        let plan = plan(Digest::of_bytes(&elf));
        let engine = engine(1_000_000);
        let run = |guided, jobs| {
            let dir = tempfile::tempdir().unwrap();
            let mut corpus = CampaignCorpus::open(dir.path(), &plan).unwrap();
            let mut feedback = Feedback::new(plan.clone(), guided).unwrap();
            let rounds: Vec<Round> = (0..3)
                .map(|_| {
                    feedback
                        .run_round(
                            &engine,
                            &mut corpus,
                            NonZeroUsize::new(jobs).unwrap(),
                            &AtomicBool::new(false),
                        )
                        .unwrap()
                        .unwrap()
                })
                .collect();
            assert!(feedback.done());
            (rounds, corpus, dir)
        };
        let (guided, mut corpus, dir) = run(true, 1);
        let (control, _, _control_dir) = run(false, 1);
        let (parallel, ..) = run(true, 4);
        assert_eq!(guided, parallel, "worker count changed the campaign");

        assert_eq!(guided[0], control[0]);
        assert_eq!(guided[1].plan.basis, SelectionBasis::Observed {});
        assert_eq!(control[1].plan.basis, SelectionBasis::Unguided {});
        let parent = guided[1].plan.cases[0].parent.clone().unwrap();
        assert!(control[1].plan.cases.iter().all(|c| c.parent.is_none()));
        assert_ne!(
            guided[1].plan.cases[0].input_sha256,
            control[1].plan.cases[0].input_sha256
        );
        let chosen = corpus
            .manifest()
            .entries
            .iter()
            .find(|e| e.input_sha256 == parent)
            .unwrap();
        assert!(chosen.reasons.contains(&InterestReason::NewLocation));

        for round in &guided {
            assert!(
                round
                    .results
                    .results
                    .iter()
                    .all(|r| matches!(r.locations, LocationObservation::Observed { .. }))
            );
            assert!(
                round
                    .results
                    .coverage
                    .iter()
                    .all(|c| c.complete && c.ratio().is_none())
            );
        }

        // A finding becomes an accepted regression that still reproduces.
        let finding = corpus
            .manifest()
            .entries
            .iter()
            .find(|e| e.finding_sha256.is_some())
            .expect("the vulnerable escrow gives a finding")
            .input_sha256
            .clone();
        corpus.accept_regression(&finding).unwrap();
        let reopened = CampaignCorpus::open(dir.path(), &plan).unwrap();
        assert!(reopened.manifest().entries.iter().any(|e| {
            e.input_sha256 == finding && e.disposition == CorpusDisposition::AcceptedRegression {}
        }));
        let regression = reopened
            .runnable()
            .unwrap()
            .into_iter()
            .find(|c| !c.expect.violated.is_empty())
            .unwrap();
        assert!(replay_case(&engine, &regression).ok);

        // New inputs evict candidates of a full corpus, never the accepted regression.
        let mut full = plan.clone();
        full.limits.corpus_entries = reopened.manifest().entries.len() as u32;
        full.identity.root_seed = DecimalU64(1);
        let before = reopened.manifest().clone();
        let mut full_corpus = CampaignCorpus::open(dir.path(), &full).unwrap();
        let mut feedback = Feedback::new(full, true).unwrap();
        round(&mut feedback, &engine, &mut full_corpus);
        let after = full_corpus.manifest();
        assert_ne!(*after, before, "nothing was evicted");
        assert_eq!(after.entries.len(), before.entries.len());
        assert!(after.entries.iter().any(|e| e.input_sha256 == finding));
    }

    #[test]
    fn a_small_location_limit_gives_truncated_results() {
        let dir = tempfile::tempdir().unwrap();
        let elf = std::fs::read(programs().join("demo_escrow_vulnerable.so")).unwrap();
        let plan = plan(Digest::of_bytes(&elf));
        let mut corpus = CampaignCorpus::open(dir.path(), &plan).unwrap();
        let mut feedback = Feedback::new(plan, true).unwrap();
        let results = round(&mut feedback, &engine(4), &mut corpus).results;
        assert!(
            results
                .results
                .iter()
                .all(|r| matches!(r.locations, LocationObservation::Truncated { .. }))
        );
        assert!(
            results
                .coverage
                .iter()
                .all(|c| !c.complete && c.ratio().is_none())
        );
    }
}
