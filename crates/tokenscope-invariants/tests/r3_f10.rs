//! Accounting facets: positive case, negative control, undecided cases and the owned
//! share ledger (run `scripts/build-programs.sh` first).

use tokenscope_adapter::{GenericSbfAdapter, default_program_dir, parse_strict_config};
use tokenscope_invariants::r3::accounting::*;

fn of(asset: &str, scale: u8, value: u64) -> Observed {
    Observed {
        name: format!("{asset}-{value}"),
        value: Some(value),
        unit: Unit {
            asset: asset.into(),
            scale,
        },
        evidence: "test:declared".into(),
    }
}

fn token(value: u64) -> Observed {
    of("mint", 6, value)
}

fn share(value: u64) -> Observed {
    of("share", 9, value)
}

fn ratio(deposit: u64, shares: u64, assets: u64, result: u64, rounding: Rounding) -> Ratio {
    Ratio {
        value: token(deposit),
        numerator: share(shares),
        denominator: token(assets),
        result: share(result),
        rounding,
    }
}

fn fees(gross: u64, net: u64, credits: [u64; 2], maximum_fee: Option<u64>) -> Check {
    Check::Fees {
        gross: token(gross),
        net: token(net),
        destinations: credits.map(token).to_vec(),
        basis_points: 30,
        maximum_fee,
        rounding: Rounding::Ceil,
    }
}

fn bounds(value: u64, minimum: u64, maximum: u64) -> Check {
    Check::Bounds {
        value: token(value),
        minimum,
        maximum,
    }
}

fn conservation(after: u64, issued: u64, burned: u64) -> Check {
    Check::Conservation {
        debits: vec![token(1_000)],
        credits: vec![token(after)],
        issued: vec![token(issued)],
        burned: vec![token(burned)],
    }
}

fn solvency(assets: u64, liabilities: u64) -> Check {
    Check::Solvency {
        assets: vec![token(assets)],
        liabilities: vec![token(liabilities)],
    }
}

fn one(check: Check) -> FacetResult {
    let facet = check.facet();
    let report = Ledger {
        checks: vec![check],
    }
    .assess();
    report
        .results
        .into_iter()
        .find(|result| result.facet == facet)
        .unwrap()
}

fn reason(verdict: Verdict) -> String {
    serde_json::to_value(verdict).unwrap()["reason"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
fn every_facet_holds_its_positive_case_and_rejects_its_control() {
    // 1001 * 30 / 10000 = 3.003, so the fee rounds up to 4. 100 * 7 / 3 = 233.33.
    let cases = [
        (bounds(10, 0, 10), bounds(11, 0, 10)),
        (
            Check::Denominator { value: token(1) },
            Check::Denominator { value: token(0) },
        ),
        (
            Check::Units {
                left: token(1),
                right: token(2),
            },
            Check::Units {
                left: token(1),
                right: of("mint", 9, 2),
            },
        ),
        (
            Check::Rounding(ratio(100, 7, 3, 233, Rounding::Floor)),
            Check::Rounding(ratio(100, 7, 3, 234, Rounding::Floor)),
        ),
        (
            fees(1_001, 997, [3, 1], None),
            fees(1_001, 998, [2, 1], None),
        ),
        (conservation(1_040, 50, 10), conservation(1_041, 50, 10)),
        (solvency(500, 500), solvency(499, 500)),
        (
            Check::Shares(ratio(100, 7, 3, 234, Rounding::Ceil)),
            Check::Shares(ratio(100, 7, 3, 233, Rounding::Ceil)),
        ),
    ];
    for (facet, (positive, control)) in Facet::ALL.into_iter().zip(cases) {
        assert_eq!(positive.facet(), facet);
        let held = one(positive);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(held.requirement, facet.requirement());
        assert!(held.observed.iter().all(|seen| !seen.evidence.is_empty()));
        assert!(!held.relations.is_empty());
        for relation in &held.relations {
            assert!(
                !(relation.minimum..=relation.maximum).contains(&relation.control),
                "{facet:?} {relation:?}"
            );
        }
        let violated = one(control);
        assert_eq!(violated.verdict, Verdict::Violated, "{violated:?}");
    }
}

#[test]
fn an_exact_division_does_not_decide_the_rounding_direction() {
    for rounding in [Rounding::Floor, Rounding::Ceil] {
        let undecided = one(Check::Rounding(ratio(30, 7, 3, 70, rounding)));
        assert_eq!(reason(undecided.verdict), "exact_division");
        let held = one(Check::Shares(ratio(30, 7, 3, 70, rounding)));
        assert_eq!(held.verdict, Verdict::Held);
        assert!(held.limitation.is_some());
        let wrong = one(Check::Rounding(ratio(30, 7, 3, 71, rounding)));
        assert_eq!(wrong.verdict, Verdict::Violated);
    }
    let inexact = one(Check::Shares(ratio(100, 7, 3, 233, Rounding::Floor)));
    assert_eq!(inexact.limitation, None);
    assert!(
        one(fees(10_000, 9_970, [20, 10], None))
            .limitation
            .is_some()
    );
}

#[test]
fn the_fee_cap_and_the_integer_limits_are_exact() {
    assert_eq!(
        one(fees(1_001, 999, [2, 0], Some(2))).verdict,
        Verdict::Held
    );
    let max = u64::MAX;
    let widest = Check::Shares(ratio(max, max, max, max, Rounding::Floor));
    assert_eq!(one(widest).verdict, Verdict::Held);
    // The quotient does not fit in u64, so no observed result can match it.
    let overflow = Check::Shares(ratio(max, 2, 1, max, Rounding::Floor));
    assert_eq!(one(overflow).verdict, Verdict::Violated);
    let sums = Check::Solvency {
        assets: vec![token(max), token(max)],
        liabilities: vec![token(max), token(max)],
    };
    assert_eq!(one(sums).verdict, Verdict::Held);
    // An underflow that wrapped is outside any realistic bound.
    let wrapped = one(bounds(0u64.wrapping_sub(1), 0, 1_000));
    assert_eq!(wrapped.verdict, Verdict::Violated);
}

#[test]
fn undecidable_cases_are_never_held() {
    let mut unseen = token(1);
    unseen.value = None;
    let mut unlinked = token(1);
    unlinked.evidence = " ".into();
    let mut mixed = ratio(1, 1, 1, 1, Rounding::Floor);
    mixed.denominator = share(1);
    let mut rate = fees(1, 0, [1, 0], None);
    if let Check::Fees { basis_points, .. } = &mut rate {
        *basis_points = 10_001;
    }
    let cases = [
        (
            Check::Denominator { value: unseen },
            "missing_evidence",
            "value_not_observed",
        ),
        (
            Check::Denominator { value: unlinked },
            "missing_evidence",
            "no_evidence_link",
        ),
        (
            Check::Shares(ratio(1, 1, 0, 1, Rounding::Floor)),
            "unsupported",
            "zero_denominator",
        ),
        (
            Check::Rounding(ratio(1, 1, 0, 1, Rounding::Ceil)),
            "unsupported",
            "zero_denominator",
        ),
        (Check::Shares(mixed), "unsupported", "incompatible_units"),
        (
            Check::Solvency {
                assets: vec![token(1)],
                liabilities: vec![share(1)],
            },
            "unsupported",
            "incompatible_units",
        ),
        (bounds(1, 0, u64::MAX), "not_applicable", "vacuous_relation"),
        (solvency(1, 0), "not_applicable", "vacuous_relation"),
        (bounds(1, 2, 1), "setup_error", "empty_range"),
        (rate, "setup_error", "fee_rate_above_one"),
        (
            Check::Conservation {
                debits: Vec::new(),
                credits: Vec::new(),
                issued: Vec::new(),
                burned: Vec::new(),
            },
            "setup_error",
            "empty_side",
        ),
    ];
    for (check, status, code) in cases {
        let result = one(check);
        let verdict = serde_json::to_value(result.verdict).unwrap();
        assert_eq!(verdict["status"], status, "{result:?}");
        assert_eq!(verdict["reason"], code, "{result:?}");
        assert!(result.relations.is_empty());
    }
}

#[test]
fn the_documented_example_is_valid() {
    let guide = include_str!("../../../docs/r3/f10.md");
    let (_, rest) = guide.split_once("```json\n").unwrap();
    let (example, _) = rest.split_once("```").unwrap();
    let report = Ledger::from_json(example.as_bytes()).unwrap().assess();
    let shares = report.results.last().unwrap();
    assert_eq!(shares.verdict, Verdict::Held, "{shares:?}");
    assert_eq!(shares.limitation, None);
    let unknown = example.replace("\"rounding\"", "\"extra\": 1, \"rounding\"");
    assert!(Ledger::from_json(unknown.as_bytes()).is_err());
}

#[test]
fn omitted_facets_are_listed_and_documents_are_strict() {
    let text = r#"{"checks": [{"facet": "denominator", "value":
        {"name": "supply", "value": 5, "unit": {"asset": "mint", "scale": 6},
         "evidence": "step 1"}}]}"#;
    let report = Ledger::from_json(text.as_bytes()).unwrap().assess();
    assert_eq!(report.results.len(), Facet::ALL.len());
    for (facet, result) in Facet::ALL.into_iter().zip(&report.results) {
        assert_eq!(result.facet, facet);
        if facet == Facet::Denominator {
            assert_eq!(result.verdict, Verdict::Held);
        } else {
            assert_eq!(reason(result.verdict), "no_check_declared");
        }
    }
    for refused in [
        text.replace("\"evidence\"", "\"extra\": 1, \"evidence\""),
        text.replace("\"facet\"", "\"extra\": 1, \"facet\""),
        text.replace("\"value\": 5", "\"value\": 5, \"value\": 6"),
        text.replace("\"value\": 5", "\"value\": -5"),
        text.replace("\"value\": 5", "\"value\": 18446744073709551616"),
        " ".repeat(MAX_LEDGER_BYTES + 1),
    ] {
        assert!(Ledger::from_json(refused.as_bytes()).is_err());
    }
}

/// Run the owned share ledger and check its second call against the first one's state.
fn share_ledger(example: &str) -> Vec<FacetResult> {
    let mut spec = parse_strict_config(example.as_bytes()).unwrap();
    let program = spec.config.elf_path.file_name().unwrap().to_owned();
    spec.config.elf_path = default_program_dir().join(program);
    let output = GenericSbfAdapter::new(spec).execute_batch().unwrap();
    let flow = |account: &str| {
        let flows = &output.steps[1].value_flows;
        let flow = flows.iter().find(|flow| flow.account == account).unwrap();
        let seen = |field: &str, value: i128| {
            let mut observed = of("fixture_shares", 0, u64::try_from(value).unwrap());
            observed.name = format!("{account}.{field}");
            observed.evidence = format!("share-ledger call 1 {account} {field}");
            observed
        };
        (
            seen("before", flow.before),
            seen("after", flow.after),
            seen("delta", flow.delta),
        )
    };
    let (issued_before, _, issued) = flow("issued_shares");
    let (reported_before, reported_after, reported) = flow("reported_shares");
    let rate = Ratio {
        value: issued.clone(),
        numerator: reported_before.clone(),
        denominator: issued_before,
        result: reported,
        rounding: Rounding::Floor,
    };
    let checks = vec![
        Check::Rounding(rate.clone()),
        Check::Conservation {
            debits: vec![reported_before],
            credits: vec![reported_after],
            issued: vec![issued],
            burned: Vec::new(),
        },
        Check::Shares(rate),
    ];
    Ledger { checks }.assess().results
}

#[test]
fn the_share_ledger_separates_a_violation_from_an_exact_division() {
    let faulty = include_str!("../../../examples/generic-sbf/share-ledger-faulty.json");
    let corrected = include_str!("../../../examples/generic-sbf/share-ledger-corrected.json");
    for (example, expected) in [(faulty, Verdict::Violated), (corrected, Verdict::Held)] {
        let results = share_ledger(example);
        let of_facet = |facet| results.iter().find(|result| result.facet == facet).unwrap();
        assert_eq!(of_facet(Facet::Conservation).verdict, expected);
        let shares = of_facet(Facet::Shares);
        assert_eq!(shares.verdict, expected, "{shares:?}");
        assert!(shares.limitation.is_some());
        // 7 * 7 / 7 is exact: only a wrong result can be judged, not the direction.
        let rounding = of_facet(Facet::Rounding).verdict;
        if expected == Verdict::Held {
            assert_eq!(reason(rounding), "exact_division");
        } else {
            assert_eq!(rounding, Verdict::Violated);
        }
    }
}
