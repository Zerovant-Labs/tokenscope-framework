//! Replay, shrinking and corpus behavior against real SVM execution.

use tokenscope_core::{
    Engine,
    corpus::{Corpus, CorpusError, replay_case},
};
use tokenscope_model::{
    Action, CorpusCase, Expectation, Finding, MintSpec, OutcomeClass, SCHEMA_VERSION, Scenario,
    TransferFeeParams,
};
use tokenscope_scenarios::builtin_suite;
use tokenscope_shrinker::ShrinkConfig;

const VULN: &str = "demo-escrow-vulnerable";
const FIXED: &str = "demo-escrow-corrected";

fn noisy(target: &str) -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: "noisy".into(),
        seed: 12,
        target: target.into(),
        mint: MintSpec {
            decimals: 6,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 777,
                maximum_fee: 123_456,
            }),
        },
        initial_balance: 9_999_999,
        extensions: vec![],
        actions: vec![
            Action::Withdraw,
            Action::Deposit { amount: 50_000 },
            Action::Deposit { amount: 3 },
            Action::Withdraw,
            Action::Deposit { amount: 4_000 },
        ],
    }
}

fn acct_finding(engine: &Engine) -> Finding {
    let run = engine.run_scenario(&noisy(VULN));
    run.findings
        .into_iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .expect("vulnerable run must violate INV-ACCT-001")
}

#[test]
fn replay_reproduces_a_real_finding_and_not_on_the_corrected_target() {
    let engine = Engine::new();
    let f = acct_finding(&engine);
    let replay = engine.replay_finding(&f);
    assert!(replay.reproduced);
    assert_eq!(replay.run.outcome, OutcomeClass::InvariantViolation);

    let mut fixed = f.clone();
    fixed.reproduction.scenario.target = FIXED.into();
    assert!(!engine.replay_finding(&fixed).reproduced);
}

#[test]
fn replay_is_deterministic() {
    let engine = Engine::new();
    let f = acct_finding(&engine);
    assert_eq!(engine.replay_finding(&f), engine.replay_finding(&f));
}

#[test]
fn minimization_reaches_the_smallest_failing_scenario_and_preserves_the_failure() {
    let engine = Engine::new();
    let f = acct_finding(&engine);
    let (minimized_finding, report) = engine.minimize(&f, ShrinkConfig::default()).unwrap();
    let m = minimized_finding
        .minimized
        .clone()
        .expect("minimized scenario recorded");

    // The smallest scenario that still loses tokens to the fee: 1 unit at 1 bp with a cap of 1.
    assert_eq!(m.actions, vec![Action::Deposit { amount: 1 }]);
    assert_eq!(m.initial_balance, 1);
    assert_eq!(m.mint.decimals, 0);
    assert_eq!(
        m.mint.transfer_fee,
        Some(TransferFeeParams {
            basis_points: 1,
            maximum_fee: 1
        })
    );
    assert!(!report.budget_exhausted, "{report:?}");

    // Same failure predicate holds on the minimized scenario (real execution)...
    let again = engine.run_scenario(&m);
    assert!(
        again
            .findings
            .iter()
            .any(|x| x.invariant_id == "INV-ACCT-001")
    );
    // ...and the corrected escrow passes the very same minimized scenario.
    let mut on_fixed = m.clone();
    on_fixed.target = FIXED.into();
    assert_eq!(engine.run_scenario(&on_fixed).outcome, OutcomeClass::Pass);
    // The original artifact is untouched.
    assert_eq!(
        minimized_finding.reproduction.scenario,
        f.reproduction.scenario
    );
}

#[test]
fn minimizing_a_finding_that_no_longer_reproduces_is_an_error() {
    let engine = Engine::new();
    let mut f = acct_finding(&engine);
    f.reproduction.scenario.target = FIXED.into();
    assert!(engine.minimize(&f, ShrinkConfig::default()).is_err());
}

fn case(target: &str, expect: Expectation) -> CorpusCase {
    let mut s = noisy(target);
    s.actions = vec![Action::Deposit { amount: 1_000 }];
    CorpusCase::new("test case", s, expect)
}

#[test]
fn corpus_round_trips_and_replays_against_real_execution() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = Corpus::open(dir.path().join("corpus"));
    assert!(
        corpus.list().unwrap().is_empty(),
        "missing directory is an empty corpus"
    );

    let bad = case(
        VULN,
        Expectation {
            outcome: OutcomeClass::InvariantViolation,
            violated: vec!["INV-ACCT-001".into(), "INV-SOLV-001".into()],
        },
    );
    let good = case(
        FIXED,
        Expectation {
            outcome: OutcomeClass::Pass,
            violated: vec![],
        },
    );
    corpus.add(&bad).unwrap();
    corpus.add(&good).unwrap();

    let listed = corpus.list().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.windows(2).all(|w| w[0].id < w[1].id), "sorted by id");
    assert_eq!(corpus.get(&bad.id).unwrap(), bad);

    let engine = Engine::new();
    for c in &listed {
        let r = replay_case(&engine, c);
        assert!(r.ok, "{r:?}");
    }
}

#[test]
fn replay_detects_a_regression() {
    // Expectation claims the vulnerable escrow passes; replay must say it does not.
    let wrong = case(
        VULN,
        Expectation {
            outcome: OutcomeClass::Pass,
            violated: vec![],
        },
    );
    let r = replay_case(&Engine::new(), &wrong);
    assert!(!r.ok);
    assert_eq!(r.actual.outcome, OutcomeClass::InvariantViolation);
}

#[test]
fn corpus_reports_bad_files_and_missing_cases() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = Corpus::open(dir.path());
    assert!(matches!(
        corpus.get("rc_nope"),
        Err(CorpusError::NotFound(_))
    ));
    assert!(matches!(
        corpus.get("../rc_0000000000000000"),
        Err(CorpusError::NotFound(_))
    ));
    std::fs::write(dir.path().join("README.txt"), "ignored").unwrap();
    assert!(corpus.list().unwrap().is_empty());
    std::fs::write(dir.path().join("broken.json"), "{not json").unwrap();
    assert!(matches!(corpus.list(), Err(CorpusError::Invalid { .. })));
}

#[test]
fn minimization_of_an_extension_finding_drops_unneeded_extensions_and_actions() {
    use tokenscope_model::MintExtension;
    let engine = Engine::new();
    let mut s = noisy(FIXED);
    s.mint.transfer_fee = None;
    s.initial_balance = 5_000;
    s.extensions = vec![MintExtension::Pausable, MintExtension::PermanentDelegate];
    s.actions = vec![
        Action::Pause,
        Action::Resume,
        Action::Deposit { amount: 3_000 },
        Action::PermanentDelegateDrain { amount: 2_000 },
        Action::Withdraw,
    ];
    let run = engine.run_scenario(&s);
    let finding = run
        .findings
        .into_iter()
        .find(|f| f.invariant_id == "INV-CUST-001")
        .expect("custody finding");
    let (min, report) = engine.minimize(&finding, ShrinkConfig::default()).unwrap();
    let m = min.minimized.unwrap();
    assert_eq!(
        m.extensions,
        vec![MintExtension::PermanentDelegate],
        "Pausable was irrelevant"
    );
    assert_eq!(
        m.actions,
        vec![
            Action::Deposit { amount: 1 },
            Action::PermanentDelegateDrain { amount: 1 }
        ]
    );
    assert_eq!(m.initial_balance, 1);
    assert!(!report.budget_exhausted, "{report:?}");
    // Same failure on the minimized scenario, validated by real execution.
    assert!(
        engine
            .run_scenario(&m)
            .findings
            .iter()
            .any(|f| f.invariant_id == "INV-CUST-001")
    );
}

#[test]
fn recurrence_does_not_supply_full_saved_replay_identity() {
    use tokenscope_core::compare_replay_evidence;
    use tokenscope_model::{Campaign, evidence_view::Evidence, trace::IdentityMatch};

    let legacy =
        Campaign::from_json(include_str!("../../../fixtures/saved-evidence/legacy.json")).unwrap();
    let run = legacy
        .runs
        .iter()
        .find(|run| !run.findings.is_empty())
        .unwrap();
    let cmp = compare_replay_evidence(run, run, &run.findings[0].invariant_id);
    assert_eq!(cmp.recorded_recurrence, Evidence::observed(true));
    assert_eq!(cmp.measured_evidence, IdentityMatch::Unavailable);
    assert_eq!(cmp.identity["profile"], IdentityMatch::Unavailable);

    use tokenscope_model::trace::{ExecutionEnvironment, PROVENANCE_VERSION, RuntimeEnvironment};
    let mut source = Campaign::from_json(include_str!(
        "../../../fixtures/saved-evidence/campaign-v1.json"
    ))
    .unwrap()
    .runs
    .remove(0);
    let trace = source.trace.as_mut().unwrap();
    trace
        .provenance
        .as_mut()
        .unwrap()
        .runtime_dependency_lock_sha256 = "a".repeat(64);
    trace.environment = Some(ExecutionEnvironment {
        schema_version: PROVENANCE_VERSION,
        adapter_name: "synthetic".into(),
        adapter_version: "1".into(),
        framework_version: "1".into(),
        producer_revision: Evidence::observed("synthetic-revision".into()),
        runtime: Evidence::observed(RuntimeEnvironment {
            name: "synthetic".into(),
            version: "1".into(),
            features: vec![],
            max_step_compute_units: Evidence::observed(1000),
        }),
        host_os: "synthetic".into(),
        host_arch: "synthetic".into(),
        max_scenario_actions: 10,
        profile: Evidence::Unknown,
        no_adapter_config: true,
    });
    let digest = trace.observation_sha256();
    trace
        .required_property_evidence
        .as_mut()
        .unwrap()
        .observation_sha256 = digest;
    let property = "INV-ACCT-001";
    assert_eq!(
        compare_replay_evidence(&source, &source, property).measured_evidence,
        IdentityMatch::Equal
    );
    let mut changed = source.clone();
    let trace = changed.trace.as_mut().unwrap();
    trace.steps[0].after.vault_amount += 1;
    let digest = trace.observation_sha256();
    trace
        .required_property_evidence
        .as_mut()
        .unwrap()
        .observation_sha256 = digest;
    assert_eq!(
        compare_replay_evidence(&source, &changed, property).measured_evidence,
        IdentityMatch::Different
    );
    changed
        .trace
        .as_mut()
        .unwrap()
        .environment
        .as_mut()
        .unwrap()
        .runtime = Evidence::Unavailable;
    assert_eq!(
        compare_replay_evidence(&source, &changed, property).measured_evidence,
        IdentityMatch::Unavailable
    );
}

#[test]
fn replay_distinguishes_an_unregistered_invariant_from_a_fixed_finding() {
    let extended = Engine::with_extended_invariants();
    let finding = builtin_suite(FIXED)
        .iter()
        .flat_map(|s| extended.run_scenario(s).findings)
        .find(|f| f.invariant_id == "INV-ZERO-001")
        .expect("extended catalog flags truncation on the corrected target");

    // The recorded catalog reproduces it.
    let same = extended.replay_finding(&finding);
    assert!(same.reproduced && same.invariant_registered);

    // The default catalog cannot evaluate it: not reproduced, and not evidence of a fix.
    let plain = Engine::new().replay_finding(&finding);
    assert!(!plain.reproduced);
    assert!(!plain.invariant_registered);

    // A genuinely fixed finding stays registered but unreproduced.
    let mut fixed = acct_finding(&Engine::new());
    fixed.reproduction.scenario.target = FIXED.into();
    let r = Engine::new().replay_finding(&fixed);
    assert!(!r.reproduced && r.invariant_registered);
}
