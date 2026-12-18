//! Q25 replacement proposal adopted by the owner's delegate: compare the existing seeded, guided
//! and stateful scenario strategies on the owned labeled escrow fixtures with equal budgets.
//!
//! Scope: the two owned demo escrows, the labeling rule of `fixtures/evaluation/labels.json`, three
//! fixed seeds and one budget. The result describes these fixtures only. It is not a statement
//! about detection in any other program.
//!
//! The label of a generated scenario comes from the dataset's construction rule, evaluated with the
//! independent reference model. It does not come from running the invariant detector.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use tokenscope_core::Engine;
use tokenscope_invariants::{InvariantRegistry, Verdict};
use tokenscope_model::{Action, Scenario, TokenReferenceModel};
use tokenscope_scenarios::{builtin_suite, generate, generate_guided, generate_stateful};

const VULNERABLE: &str = "demo-escrow-vulnerable";
const CORRECTED: &str = "demo-escrow-corrected";
const SEEDS: [u64; 3] = [1, 2, 3];
/// Maximum scenarios per strategy per seed. A strategy may produce fewer; that is reported.
const BUDGET: usize = 24;
const EXPECTED: &str = include_str!("../../../fixtures/evaluation/strategy-comparison.tsv");

/// The dataset rule: a scenario deviates when it runs the vulnerable escrow and contains a deposit
/// that should succeed on a mint whose fee for that amount is above zero.
fn labeled_deviates(scenario: &Scenario) -> bool {
    if scenario.target != VULNERABLE {
        return false;
    }
    let mut model = TokenReferenceModel::from_scenario(scenario);
    let mut deviates = false;
    for action in &scenario.actions {
        let fee_applies =
            matches!(action, Action::Deposit { amount } if model.calculate_fee(*amount) > 0);
        if model.step(*action, false).is_ok() && fee_applies {
            deviates = true;
        }
    }
    deviates
}

#[test]
fn the_labeling_rule_reproduces_every_fixture_label() {
    let dataset: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/evaluation/labels.json")).unwrap();
    let items = dataset["items"].as_array().unwrap();
    assert_eq!(items.len(), 72);
    for item in items {
        let scenario: Scenario = serde_json::from_value(item["scenario"].clone()).unwrap();
        assert_eq!(
            labeled_deviates(&scenario),
            item["label"] == "deviates",
            "{}",
            item["id"]
        );
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Row {
    executed: usize,
    distinct: usize,
    labeled_deviates: usize,
    detected: usize,
    detected_unlabeled: usize,
    flagged_on_corrected: usize,
    first_detection: Option<usize>,
    invariants_with_verdict: usize,
}

fn strategy(name: &str, seed: u64) -> Vec<Scenario> {
    match name {
        "seeded" => generate(seed, BUDGET, VULNERABLE),
        "guided" => generate_guided(seed, BUDGET, VULNERABLE, &builtin_suite(VULNERABLE)).scenarios,
        "stateful" => generate_stateful(seed, BUDGET, VULNERABLE),
        other => panic!("unknown strategy {other}"),
    }
}

fn measure(name: &str) -> Row {
    let engine = Engine::with_extended_invariants();
    let registry = InvariantRegistry::with_extended_invariants();
    let mut row = Row::default();
    let mut ids = BTreeSet::new();
    let mut with_verdict = BTreeSet::new();
    for seed in SEEDS {
        for scenario in strategy(name, seed) {
            let index = row.executed;
            row.executed += 1;
            ids.insert(scenario.id());
            let run = engine.run_scenario(&scenario);
            let deviates = labeled_deviates(&scenario);
            let flagged = run
                .findings
                .iter()
                .any(|f| f.invariant_id == "INV-ACCT-001");
            row.labeled_deviates += usize::from(deviates);
            row.detected += usize::from(flagged);
            row.detected_unlabeled += usize::from(flagged && !deviates);
            if flagged && row.first_detection.is_none() {
                row.first_detection = Some(index);
            }
            if let Some(trace) = &run.trace {
                for evaluation in registry.evaluate(trace) {
                    if matches!(evaluation.verdict, Verdict::Held | Verdict::Violated { .. }) {
                        with_verdict.insert(evaluation.invariant_id);
                    }
                }
            }
            let mut on_corrected = scenario.clone();
            on_corrected.target = CORRECTED.into();
            row.flagged_on_corrected += usize::from(
                engine
                    .run_scenario(&on_corrected)
                    .findings
                    .iter()
                    .any(|f| f.invariant_id == "INV-ACCT-001"),
            );
        }
    }
    row.distinct = ids.len();
    row.invariants_with_verdict = with_verdict.len();
    row
}

fn table() -> String {
    let mut out = String::from(
        "# q25 strategy comparison revision 1: seeds 1 2 3, budget 24 per seed per strategy, owned demo escrows only\n\
         # strategy\texecuted\tdistinct\tlabeled_deviates\tdetected\tdetected_unlabeled\tflagged_on_corrected\tfirst_detection\tinvariants_with_verdict\n",
    );
    for name in ["seeded", "guided", "stateful"] {
        let r = measure(name);
        let first = r
            .first_detection
            .map_or("none".to_string(), |i| i.to_string());
        writeln!(
            out,
            "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{first}\t{}",
            r.executed,
            r.distinct,
            r.labeled_deviates,
            r.detected,
            r.detected_unlabeled,
            r.flagged_on_corrected,
            r.invariants_with_verdict
        )
        .unwrap();
    }
    out
}

#[test]
fn strategies_are_compared_reproducibly_and_never_flag_what_is_not_labeled() {
    // Reproducibility is the equality with the checked-in table below, which was produced by an
    // earlier run: a second in-process run would only double the cost of the same check.
    let first = table();
    eprintln!("{first}");
    // Safety: a detection on the vulnerable escrow is always a labeled deviation, and the
    // corrected escrow is never flagged, under every strategy.
    for line in first.lines().filter(|l| !l.starts_with('#')) {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(cells[5], "0", "detected but not labeled: {line}");
        assert_eq!(cells[6], "0", "flagged on the corrected escrow: {line}");
    }
    if std::env::var_os("TOKENSCOPE_UPDATE_STRATEGY_TABLE").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/evaluation/strategy-comparison.tsv"
            ),
            &first,
        )
        .unwrap();
        return;
    }
    assert_eq!(
        first, EXPECTED,
        "a changed result is a new measurement; see docs/guides/evaluation.md"
    );
}
