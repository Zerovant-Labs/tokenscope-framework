//! Research-platform pieces on owned synthetic workloads: multi-program campaigns, cross-program
//! conservation, stateful sequence minimization, and the portable corpus bundle.

use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;

use tokenscope_core::Engine;
use tokenscope_core::research::{
    BundleError, Conservation, CorpusBundle, cross_program_conservation, run_targets,
};
use tokenscope_model::{CorpusCase, ObservedValueFlow, Scenario};
use tokenscope_scenarios::generate_stateful;
use tokenscope_shrinker::ShrinkConfig;

fn jobs() -> NonZeroUsize {
    NonZeroUsize::new(3).unwrap()
}

#[test]
fn campaigns_over_several_programs_do_not_depend_on_plan_order() {
    let vulnerable = generate_stateful(5, 6, "demo-escrow-vulnerable");
    let corrected = generate_stateful(5, 6, "demo-escrow-corrected");
    let flag = AtomicBool::new(false);
    let engine = Engine::new();
    let one = run_targets(
        &engine,
        &[
            ("demo-escrow-vulnerable", 5, &vulnerable),
            ("demo-escrow-corrected", 5, &corrected),
        ],
        jobs(),
        &flag,
    )
    .unwrap()
    .unwrap();
    let two = run_targets(
        &engine,
        &[
            ("demo-escrow-corrected", 5, &corrected),
            ("demo-escrow-vulnerable", 5, &vulnerable),
        ],
        jobs(),
        &flag,
    )
    .unwrap()
    .unwrap();
    assert_eq!(one, two);
    assert_eq!(
        one.campaigns.keys().collect::<Vec<_>>(),
        ["demo-escrow-corrected", "demo-escrow-vulnerable"]
    );
    assert!(
        one.campaigns["demo-escrow-corrected"]
            .runs
            .iter()
            .all(|r| r.findings.is_empty())
    );
    assert!(one.has_findings());

    // The same target twice would silently share one key, so it is refused.
    assert!(
        run_targets(
            &engine,
            &[("a", 1, &vulnerable), ("a", 2, &vulnerable)],
            jobs(),
            &flag
        )
        .is_err()
    );
    // Cancellation discards everything.
    let cancelled = AtomicBool::new(true);
    assert!(
        run_targets(
            &engine,
            &[("demo-escrow-vulnerable", 5, &vulnerable)],
            jobs(),
            &cancelled
        )
        .unwrap()
        .is_none()
    );
}

fn flow(asset: &str, account: &str, owner: &str, delta: i128, kind: &str) -> ObservedValueFlow {
    ObservedValueFlow {
        asset: asset.into(),
        account: account.into(),
        role: "user".into(),
        owner: owner.into(),
        before: 100,
        after: 100 + delta,
        delta,
        kind: kind.into(),
    }
}

#[test]
fn conservation_is_checked_across_accounts_owned_by_different_programs() {
    // A vault owned by the token program and an account owned by another program: -200 and +180
    // with 20 withheld as a fee nets to zero.
    let held = [
        flow("A", "source", "program_x", -200, "balance"),
        flow("A", "vault", "token2022", 180, "balance"),
        flow("A", "vault", "token2022", 20, "fee"),
    ];
    assert_eq!(
        cross_program_conservation(&held),
        Conservation::Held {
            assets: vec!["A".into()]
        }
    );

    // The same step with the fee unaccounted for.
    let leaked = [
        flow("A", "source", "program_x", -200, "balance"),
        flow("A", "vault", "token2022", 180, "balance"),
    ];
    assert_eq!(
        cross_program_conservation(&leaked),
        Conservation::Violated {
            asset: "A".into(),
            net: -20
        }
    );

    // One asset conserved does not excuse another.
    let mixed = [
        flow("A", "s", "p", -5, "balance"),
        flow("A", "d", "t", 5, "balance"),
        flow("B", "s", "p", -5, "balance"),
        flow("B", "d", "t", 6, "balance"),
    ];
    assert!(
        matches!(cross_program_conservation(&mixed), Conservation::Violated { asset, .. } if asset == "B")
    );

    // No flows, or an unobservable amount: unavailable, never held.
    assert!(matches!(
        cross_program_conservation(&[]),
        Conservation::Unavailable { .. }
    ));
    let hidden = [flow(
        "A",
        "v",
        "t",
        0,
        tokenscope_model::UNOBSERVABLE_BALANCE_KIND,
    )];
    assert!(matches!(
        cross_program_conservation(&hidden),
        Conservation::Unavailable { .. }
    ));
}

#[test]
fn a_stateful_sequence_minimizes_to_a_shorter_sequence_that_still_violates_deterministically() {
    let engine = Engine::new();
    let scenarios = generate_stateful(9, 24, "demo-escrow-vulnerable");
    let (finding, original) = scenarios
        .iter()
        .filter(|s| s.actions.len() >= 3)
        .find_map(|s| {
            engine
                .run_scenario(s)
                .findings
                .into_iter()
                .next()
                .map(|f| (f, s.clone()))
        })
        .expect("a stateful sample with a violation and at least three actions");
    let (minimized_finding, report) = engine.minimize(&finding, ShrinkConfig::default()).unwrap();
    let minimized = minimized_finding.minimized.clone().unwrap();
    assert!(
        minimized.actions.len() < original.actions.len(),
        "{} -> {}",
        original.actions.len(),
        minimized.actions.len()
    );
    assert!(!report.budget_exhausted);
    // Real execution confirms the minimized sequence still violates the same invariant.
    assert!(
        engine
            .run_scenario(&minimized)
            .findings
            .iter()
            .any(|f| f.invariant_id == finding.invariant_id)
    );
    // And the minimization is repeatable.
    let (again, _) = engine.minimize(&finding, ShrinkConfig::default()).unwrap();
    assert_eq!(again.minimized.unwrap(), minimized);
}

fn controls() -> Vec<CorpusCase> {
    [
        include_str!("../../../fixtures/corpus/rc_57eb493188fffb5c.json"),
        include_str!("../../../fixtures/corpus/rc_887f80cfe420065b.json"),
    ]
    .iter()
    .map(|text| CorpusCase::from_json(text).unwrap())
    .collect()
}

#[test]
fn the_corpus_bundle_is_portable_ordered_and_checks_its_digest() {
    let cases = controls();
    let forward = CorpusBundle::new(cases.clone()).unwrap();
    let reversed = CorpusBundle::new(cases.iter().rev().cloned().chain(cases.clone())).unwrap();
    assert_eq!(forward, reversed);
    assert_eq!(forward.to_text(), reversed.to_text());
    assert_eq!(forward.cases.len(), 2);

    // Round trip through the text form.
    let text = forward.to_text();
    assert_eq!(CorpusBundle::from_text(&text).unwrap(), forward);

    // A changed description keeps the case valid, so only the digest detects it.
    let edited = text.replacen("Same minimized", "Same Minimized", 1);
    assert_ne!(edited, text);
    assert!(matches!(
        CorpusBundle::from_text(&edited),
        Err(BundleError::DigestMismatch)
    ));
    // A changed scenario no longer matches its content-derived ID and is refused as a format error.
    let altered = text.replacen("\"initial_balance\": 1,", "\"initial_balance\": 2,", 1);
    assert_ne!(altered, text);
    assert!(CorpusBundle::from_text(&altered).is_err());
    assert!(matches!(
        CorpusBundle::from_text("not a bundle"),
        Err(BundleError::Format(_))
    ));

    // Two different cases under one ID are refused.
    let mut conflicting = cases[0].clone();
    conflicting.description = "a different description".into();
    assert!(matches!(
        CorpusBundle::new([cases[0].clone(), conflicting]),
        Err(BundleError::IdConflict(_))
    ));

    // Every bundled case replays to its recorded expectation.
    let engine = Engine::new();
    for case in &forward.cases {
        let scenario: &Scenario = &case.scenario;
        let run = engine.run_scenario(scenario);
        assert_eq!(tokenscope_model::Expectation::from_run(&run), case.expect);
    }
}
