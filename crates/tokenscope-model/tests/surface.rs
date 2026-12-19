//! The machine-readable and text views keep their identifiers and never turn unknown into good.

use serde_json::Value;
use tokenscope_model::ObservedProgramInvocation;
use tokenscope_model::accounting::Reconciliation;
use tokenscope_model::economic::{EconomicModelDeclaration, examples};
use tokenscope_model::invocation_graph::InvocationGraph;
use tokenscope_model::runtime_identity::RuntimeIdentity;
use tokenscope_model::surface::*;

fn parse(text: &str, schema: &str) -> Value {
    let value: Value = serde_json::from_str(text).unwrap();
    assert_eq!(value["schema"], schema);
    assert_eq!(value["schema_version"], 1);
    value
}

#[test]
fn the_invocation_graph_views_show_depth_privilege_and_escape_labels() {
    let call = |label: &str, depth| ObservedProgramInvocation {
        program_id: "id".into(),
        program_label: label.into(),
        depth,
        succeeded: true,
    };
    let graph = InvocationGraph::from_invocations(
        &[
            call("outer\nforged", 1),
            call("inner", 2),
            call("orphan", 4),
        ],
        &[(vec!["payer".into()], vec!["vault".into()])],
    );
    let json = parse(&invocation_graph_json(&graph), INVOCATION_GRAPH_SCHEMA);
    assert_eq!(json["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(json["fully_resolved"], false);
    assert_eq!(json["privilege_fully_observed"], false);

    let text = render_invocation_graph(&graph);
    assert_eq!(text.lines().count(), 4, "{text}");
    assert!(text.contains("outer\\nforged"));
    assert!(text.contains("signers [payer], writable [vault]"));
    assert!(text.contains("privilege not observed"));
    assert!(text.contains("caller not established"));
}

#[test]
fn economic_views_never_report_missing_or_blocked_checks_as_held() {
    let model = examples::reserve_ledger(0);
    let observed = |assets| {
        model.check_accounting(Some(Reconciliation {
            assets,
            liabilities: 10,
            protocol_fees: 0,
            surplus: assets as i128 - 10,
        }))
    };
    let held = [observed(10)];
    let report = EconomicReport {
        declaration: &model,
        checks: &held,
    };
    let json = parse(&report.to_json(), ECONOMIC_CHECKS_SCHEMA);
    assert_eq!(json["overall"], "held");
    assert_eq!(json["assurance"], "synthetic_control_only");
    assert_eq!(json["checks"][0]["id"], "ECON-ACCT");

    let mixed = [observed(10), observed(9)];
    let report = EconomicReport {
        declaration: &model,
        checks: &mixed,
    };
    assert_eq!(report.overall(), "violated");
    assert!(report.render().contains("ECON-ACCT violated"));

    let missing = [observed(10), model.check_accounting(None)];
    assert_eq!(
        EconomicReport {
            declaration: &model,
            checks: &missing
        }
        .overall(),
        "unavailable"
    );
    assert_eq!(
        EconomicReport {
            declaration: &model,
            checks: &[]
        }
        .overall(),
        "unavailable"
    );

    let blocked = EconomicModelDeclaration::awaiting_customer_model("m", "1");
    let report = EconomicReport {
        declaration: &blocked,
        checks: &held,
    };
    assert_eq!(report.overall(), "unavailable");
    let json = parse(&report.to_json(), ECONOMIC_CHECKS_SCHEMA);
    assert_eq!(json["assurance"], "blocked");
    assert_eq!(json["origin"], "customer_supplied");
}

#[test]
fn runtime_comparison_views_do_not_state_parity_for_incomparable_runtimes() {
    let lock = "a".repeat(64);
    let identity =
        |version: &str| RuntimeIdentity::new("mollusk", version, &[], Some(&lock)).unwrap();
    let (old, new) = (identity("1"), identity("2"));
    let report = RuntimeComparisonReport {
        case: "c",
        left: (&old, "pass"),
        right: (&new, "pass"),
    };
    let json = parse(&report.to_json(), RUNTIME_COMPARISON_SCHEMA);
    assert_eq!(json["comparison"]["result"], "incomparable");
    assert!(json["comparison"].get("outcomes_equal").is_none());
    let text = report.render();
    assert!(
        text.contains("incomparable (version), outcomes not compared"),
        "{text}"
    );

    let same = RuntimeComparisonReport {
        case: "c",
        left: (&new, "pass"),
        right: (&new, "fail"),
    };
    assert!(same.render().contains("same runtime, outcomes differ"));
}
