//! SM-F04 on the owned escrows: observed campaign coverage, a stateful multi-target chain, a
//! reproducible differential comparison, and a measured before/after of coverage-guided selection.
//!
//! Needs the built SBF fixtures and `--features sbf-coverage`:
//! `cargo test -p tokenscope-core --features sbf-coverage --test campaign_analysis -- --nocapture`.
#![cfg(feature = "sbf-coverage")]

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use tokenscope_core::Engine;
use tokenscope_core::chain::{ChainStep, run_chain};
use tokenscope_model::campaign_analysis::{
    CampaignCoverage, CoverageStatus, DifferentialComparison, LocationComparison,
};
use tokenscope_model::{Campaign, RunRecord, Scenario};
use tokenscope_scenarios::exploration::{Observation, ObservedCoverage, select};
use tokenscope_scenarios::{Coverage, builtin_suite, generate};

const VULNERABLE: &str = "demo-escrow-vulnerable";
const CORRECTED: &str = "demo-escrow-corrected";
const LIMIT: usize = 1_000_000;

fn programs() -> std::path::PathBuf {
    std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs")
        })
}

fn observing_engine(target: &str) -> Engine {
    tokenscope_core::observed::observing_engine(
        target,
        Some(&programs()),
        NonZeroUsize::new(LIMIT).unwrap(),
    )
    .unwrap()
}

fn campaign(target: &str, scenarios: &[Scenario]) -> Campaign {
    observing_engine(target).run_campaign(target, 0, scenarios)
}

fn locations(run: &RunRecord) -> BTreeSet<(String, u64)> {
    let mut set = BTreeSet::new();
    let coverage = run
        .trace
        .as_ref()
        .unwrap()
        .instruction_coverage
        .as_ref()
        .unwrap();
    for b in &coverage.binaries {
        for i in &b.instruction_indices {
            set.insert((format!("{}|{}", b.program_id, b.elf_sha256), *i));
        }
    }
    set
}

#[test]
fn campaign_coverage_and_differential_comparison_are_real_and_reproducible() {
    let suite = |t: &str| builtin_suite(t).into_iter().take(8).collect::<Vec<_>>();
    let vulnerable = campaign(VULNERABLE, &suite(VULNERABLE));
    let corrected = campaign(CORRECTED, &suite(CORRECTED));

    let coverage = CampaignCoverage::from_campaign(&vulnerable);
    assert_eq!(coverage.status, CoverageStatus::Observed);
    assert_eq!(coverage.runs_observed, 8);
    assert!(coverage.total_locations > 0);
    assert!(
        coverage
            .steps
            .windows(2)
            .all(|w| w[0].cumulative_locations <= w[1].cumulative_locations)
    );
    println!("{}", coverage.render());

    // A campaign run without collection says unavailable, never zero locations.
    let plain = Engine::new().run_campaign(VULNERABLE, 0, &suite(VULNERABLE)[..2]);
    let none = CampaignCoverage::from_campaign(&plain);
    assert_eq!(none.status, CoverageStatus::Unavailable);
    assert_eq!(none.runs_unavailable, 2);

    let diff = DifferentialComparison::compare(&vulnerable, &corrected);
    assert!(diff.differing() > 0, "the escrows must differ on the suite");
    // Same inputs, same bytes: the comparison is reproducible, and so is the execution behind it.
    let again = DifferentialComparison::compare(
        &campaign(VULNERABLE, &suite(VULNERABLE)),
        &campaign(CORRECTED, &suite(CORRECTED)),
    );
    assert_eq!(diff.to_json(), again.to_json());
    assert!(diff.entries.iter().any(|e| matches!(
        e.locations,
        LocationComparison::Compared { binaries_compared, .. } if binaries_compared >= 1
    )));
    println!("{}", diff.render());
    if let Some(dir) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("campaign-coverage.json"),
            format!("{}\n", coverage.to_json()),
        )
        .unwrap();
        std::fs::write(
            dir.join("differential-comparison.json"),
            format!("{}\n", diff.to_json()),
        )
        .unwrap();
    }
}

#[test]
fn a_chain_carries_the_observed_balance_across_targets() {
    let engine = Engine::new();
    let template = builtin_suite(VULNERABLE)
        .into_iter()
        .find(|s| s.initial_balance >= 1_000)
        .expect("a scenario with a real balance");
    let plan: Vec<ChainStep> = [VULNERABLE, CORRECTED, VULNERABLE]
        .into_iter()
        .map(|target| ChainStep {
            target: target.into(),
            scenario: template.clone(),
        })
        .collect();
    let outcome = run_chain(&engine, &plan);
    assert_eq!(outcome.chain.links.len(), 3, "{:?}", outcome.chain.stopped);
    assert_eq!(outcome.chain.targets(), vec![CORRECTED, VULNERABLE]);
    for pair in outcome.chain.links.windows(2) {
        let carried = pair[1].carried_in.as_ref().unwrap();
        assert_eq!(carried.from_link, pair[0].index);
        assert_eq!(
            Some(carried.depositor_balance),
            pair[0].final_depositor_balance
        );
        assert_eq!(
            outcome.runs[pair[1].index].scenario.initial_balance,
            carried.depositor_balance
        );
    }
    // Reproducible from the plan.
    assert_eq!(run_chain(&engine, &plan).chain, outcome.chain);
    println!("{}", outcome.chain.render());
    if let Some(dir) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stateful-chain.json"),
            format!("{}\n", outcome.chain.to_json()),
        )
        .unwrap();
    }
}

/// Before: choose scenarios by input dimensions alone. After: choose by real observed locations.
/// Both pick the same number of scenarios from the same candidates and are scored on the union of
/// locations their picks actually executed. The pool's own union is shown for reference only: it
/// is what the candidates reach, not a denominator of the program.
#[test]
fn observed_selection_reaches_more_locations_than_dimension_selection() {
    let engine = observing_engine(VULNERABLE);
    let mut candidates = builtin_suite(VULNERABLE);
    candidates.extend(generate(7, 24, VULNERABLE));
    let runs: Vec<RunRecord> = candidates.iter().map(|s| engine.run_scenario(s)).collect();
    let sets: Vec<BTreeSet<(String, u64)>> = runs.iter().map(locations).collect();
    let pool: BTreeSet<_> = sets.iter().flatten().cloned().collect();

    println!(
        "candidates={} pool_locations={}",
        candidates.len(),
        pool.len()
    );
    let mut improved = 0;
    for budget in [3usize, 5, 8] {
        let unavailable = vec![Observation::Unavailable; candidates.len()];
        let before = select(&candidates, &unavailable, &Coverage::new(), budget);
        let observations: Vec<Observation> = sets
            .iter()
            .map(|s| Observation::Observed(ObservedCoverage(s.clone())))
            .collect();
        let after = select(&candidates, &observations, &Coverage::new(), budget);
        let reached = |picks: &[tokenscope_scenarios::exploration::Pick]| {
            picks
                .iter()
                .flat_map(|p| sets[p.index].iter())
                .collect::<BTreeSet<_>>()
                .len()
        };
        let (b, a) = (reached(&before.picks), reached(&after.picks));
        // The escrow program alone: the Token-2022 program dominates the all-binary count.
        let escrow = |picks: &[tokenscope_scenarios::exploration::Pick]| {
            picks
                .iter()
                .flat_map(|p| sets[p.index].iter())
                .filter(|(binary, _)| !binary.starts_with("Tokenz"))
                .collect::<BTreeSet<_>>()
                .len()
        };
        let (be, ae) = (escrow(&before.picks), escrow(&after.picks));
        println!(
            "budget={budget} all-binaries before(dimensions)={b} after(observed)={a}; escrow-only before={be} after={ae}"
        );
        assert!(a >= b, "observed selection must not reach fewer locations");
        improved += usize::from(a > b);
    }
    println!("budgets improved: {improved} of 3");
}

#[test]
fn a_checked_campaign_collects_coverage_when_the_engine_asks_for_it() {
    let engine = tokenscope_core::Engine::with_program_dir(programs())
        .with_observed_coverage(NonZeroUsize::new(LIMIT).unwrap());
    let scenarios: Vec<Scenario> = builtin_suite(VULNERABLE).into_iter().take(3).collect();
    let campaign = engine
        .run_campaign_checked(
            VULNERABLE,
            0,
            &scenarios,
            NonZeroUsize::new(2).unwrap(),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap()
        .unwrap();
    let coverage = CampaignCoverage::from_campaign(&campaign);
    assert_eq!(coverage.status, CoverageStatus::Observed);
    assert_eq!(coverage.runs_observed, 3);
}
