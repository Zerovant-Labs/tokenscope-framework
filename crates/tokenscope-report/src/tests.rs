use tokenscope_model::{
    Action, Campaign, Finding, MintSpec, OutcomeClass, Reproduction, RunRecord, SCHEMA_VERSION,
    Scenario, Severity, StateDelta,
};

use crate::*;

fn scenario(name: &str) -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: name.into(),
        seed: 4,
        target: "t".into(),
        mint: MintSpec {
            decimals: 0,
            transfer_fee: None,
        },
        initial_balance: 5,
        extensions: vec![],
        actions: vec![Action::Deposit { amount: 5 }],
    }
}

fn finding(s: &Scenario) -> Finding {
    let sid = s.id();
    Finding {
        schema_version: SCHEMA_VERSION,
        id: Finding::compute_id("t", &sid, "INV-ACCT-001"),
        target: "t".into(),
        scenario_id: sid,
        seed: 4,
        invariant_id: "INV-ACCT-001".into(),
        class: OutcomeClass::InvariantViolation,
        expected: "e".into(),
        observed: "o".into(),
        deltas: vec![StateDelta {
            label: "vault_amount".into(),
            account: "A".into(),
            before: 0,
            after: 4,
        }],
        logs: vec![],
        severity: Severity::Medium,
        severity_rationale: "r".into(),
        reproduction: Reproduction {
            command: "tokenscope replay x.json".into(),
            scenario: s.clone(),
        },
        minimized: None,
    }
}

fn campaign() -> Campaign {
    let bad = scenario("bad");
    let good = scenario("good");
    let mut good = good;
    good.initial_balance = 6;
    let runs = vec![
        RunRecord {
            scenario_id: bad.id(),
            findings: vec![finding(&bad)],
            scenario: bad,
            outcome: OutcomeClass::InvariantViolation,
            setup_error: None,
            trace: None,
        },
        RunRecord {
            scenario_id: good.id(),
            findings: vec![],
            scenario: good,
            outcome: OutcomeClass::Pass,
            setup_error: None,
            trace: None,
        },
    ];
    Campaign::new("t".into(), 4, runs)
}

#[test]
fn json_report_matches_campaign_contents() {
    let c = campaign();
    let r: Report = serde_json::from_str(&render_json(&c)).unwrap();
    assert_eq!(r.campaign_id, c.id);
    assert_eq!(r.totals, c.totals());
    assert_eq!(r.findings, c.findings().cloned().collect::<Vec<_>>());
    assert_eq!(r.runs.len(), 2);
    assert_eq!(r.runs[0].finding_ids, vec![r.findings[0].id.clone()]);
    assert_eq!(r.schema_version, 1);
}

#[test]
fn rendering_is_deterministic() {
    assert_eq!(render_json(&campaign()), render_json(&campaign()));
    assert_eq!(render_text(&campaign()), render_text(&campaign()));
    assert_eq!(render_markdown(&campaign()), render_markdown(&campaign()));
    assert_eq!(render_sarif(&campaign()), render_sarif(&campaign()));
}

#[test]
fn markdown_report_renders_headers_and_tables() {
    let c = campaign();
    let md = render_markdown(&c);
    assert!(md.contains("# TokenScope Campaign Report"));
    assert!(md.contains(&c.id));
    assert!(md.contains("INV-ACCT-001"));
    assert!(md.contains("State Deltas"));
    assert!(md.contains("tokenscope replay x.json"));
}

#[test]
fn sarif_report_is_valid_json_and_contains_schema_and_results() {
    let c = campaign();
    let sarif = render_sarif(&c);
    let v: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["runs"][0]["tool"]["driver"]["name"], "TokenScope");
    assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 1);
    assert_eq!(v["runs"][0]["results"][0]["ruleId"], "INV-ACCT-001");
}

#[test]
fn text_report_shows_counts_findings_evidence_and_caveat() {
    let c = campaign();
    let t = render_text(&c);
    assert!(t.contains(&c.id));
    assert!(t.contains("invariant violations 1"));
    assert!(t.contains("INV-ACCT-001"));
    assert!(t.contains("vault_amount 0 -> 4 (A)"));
    assert!(t.contains("tokenscope replay x.json"));
    assert!(t.contains("not proof of exploitability"));
}

#[test]
fn artifacts_are_written_and_reloadable() {
    let dir = tempfile::tempdir().unwrap();
    let c = campaign();
    let a = write_artifacts(&c, dir.path()).unwrap();
    assert_eq!(
        Campaign::from_json(&std::fs::read_to_string(&a.campaign).unwrap()).unwrap(),
        c
    );
    assert_eq!(a.findings.len(), 1);
    let f = Finding::from_json(&std::fs::read_to_string(&a.findings[0]).unwrap()).unwrap();
    assert_eq!(&f, c.findings().next().unwrap());
    let s = Scenario::from_json(&std::fs::read_to_string(&a.scenarios[0]).unwrap()).unwrap();
    assert_eq!(s, f.reproduction.scenario);
    assert!(
        a.report_json.exists()
            && a.report_text.exists()
            && a.report_markdown.exists()
            && a.report_sarif.exists()
            && a.report_junit.exists()
    );
}

fn private_campaign() -> Campaign {
    use tokenscope_model::{
        AccountRef, ExecutionTrace, ObservedStateDelta, RawSnapshot, Snapshot, StepObservation,
        StepRecord,
    };

    let mut c = campaign();
    c.target = "private-customer-target".into();
    let run = &mut c.runs[0];
    run.scenario.name = "private-scenario-name".into();
    run.scenario_id = run.scenario.id();
    let mut trace = ExecutionTrace::new_generic(
        run.scenario_id.clone(),
        c.target.clone(),
        RawSnapshot::default(),
        vec![AccountRef {
            label: "private-account-label".into(),
            address: "private-address".into(),
        }],
    );
    trace.steps.push(StepRecord {
        index: 42,
        action: Action::generic_with_amount(0, 9_007_199_254_740_993),
        before: Snapshot::default(),
        after: Snapshot::default(),
        status: StepStatus::Failed {
            error: "private-runtime-error".into(),
        },
        logs: vec!["private-runtime-log".into()],
        compute_units: 100,
        raw_before: None,
        raw_after: None,
        observation: Some(StepObservation {
            state_deltas: vec![ObservedStateDelta {
                var_name: "private-name".into(),
                contract: "private-contract".into(),
                before: serde_json::json!(null),
                after: serde_json::json!({"private-key": "private-nested-value"}),
            }],
            ..StepObservation::default()
        }),
    });
    trace.has_applicable_verdicts = Some(true);
    let mut evidence = trace.new_required_property_evidence("private-profile", "private-rev");
    let record = evidence.require("private-property-id", "private-version", &[0, 1], false);
    record.expected = Some("private-predicate".into());
    record.positions[0].record_violation("private-evaluation-diagnostic");
    trace.required_property_evidence = Some(evidence);
    run.trace = Some(trace);
    let finding = &mut run.findings[0];
    finding.scenario_id = run.scenario_id.clone();
    finding.id = Finding::compute_id(&finding.target, &finding.scenario_id, &finding.invariant_id);
    finding.expected = "private-finding-expected".into();
    finding.observed = "private-finding-observed".into();
    finding.reproduction.command = "tokenscope replay /internal/customer/scenario.json".into();
    finding.reproduction.scenario.name = "private-repro-scenario".into();
    finding.minimized = Some(finding.reproduction.scenario.clone());
    finding.logs.push("private-copied-log".into());

    let mut setup = c.runs[1].clone();
    setup.outcome = OutcomeClass::SetupError;
    setup.setup_error = Some("missing /internal/customer/build/target.so".into());
    c.runs.push(setup);
    Campaign::new(c.target, c.seed, c.runs)
}

#[test]
fn redacted_report_keeps_scoped_results_and_withholds_sensitive_payloads() {
    use EvidenceAvailability::{Absent, Redacted, Unavailable};

    let c = private_campaign();
    let original = c.to_json();
    let json = render_redacted_json(&c).unwrap();
    assert_eq!(json, render_redacted_json(&c).unwrap());
    assert!(!json.contains("private-"));
    assert!(!json.contains("/internal/customer"));
    assert!(!json.contains("9007199254740993"));
    assert_eq!(c.to_json(), original);
    assert!(render_json(&c).contains("/internal/customer"));

    let report = RedactedReport::from_json(&json).unwrap();
    assert!(report.matches_source(&c));
    assert_eq!(report.source_campaign_id.as_deref(), Some(c.id.as_str()));
    assert_eq!(report.totals, c.totals());
    let run = &report.runs[0];
    assert_eq!(
        run.scenario_id.as_deref(),
        Some(c.runs[0].scenario_id.as_str())
    );
    assert_eq!(
        run.findings[0].id.as_deref(),
        Some(c.runs[0].findings[0].id.as_str())
    );
    assert_eq!(run.outcome, OutcomeClass::InvariantViolation);
    assert_eq!(run.has_applicable_verdicts, Some(true));
    assert_eq!(run.trace, Redacted);
    assert_eq!(run.observation_model, Some(ObservationModel::Generic));
    assert_eq!(run.steps[0].logs, Redacted);
    assert_eq!(run.steps[0].error, Redacted);
    assert!(!run.steps[0].succeeded);
    assert_eq!(run.findings[0].logs, Redacted);
    assert_eq!(run.findings[0].details, Redacted);
    assert_eq!(run.required_property_details, Redacted);
    assert_eq!(
        run.required_positions,
        [
            RedactedPropertyPosition {
                property_index: 0,
                step_index: 0,
                status: RedactedPropertyStatus::Violated,
                observation: Redacted
            },
            RedactedPropertyPosition {
                property_index: 0,
                step_index: 1,
                status: RedactedPropertyStatus::Missing,
                observation: Absent
            },
        ]
    );
    assert_eq!(report.runs[1].trace, Unavailable);
    assert_eq!(report.runs[1].has_applicable_verdicts, None);
    assert_eq!(report.runs[2].trace, Absent);
    assert_eq!(report.runs[2].setup_error, Redacted);
}

#[test]
fn redacted_report_preserves_unknown_and_false_applicability() {
    let archived = include_str!("../../../fuzz/corpus/parse_campaign/cp_4f9c4e631b104655.json");
    let mut c = Campaign::from_json(archived).unwrap();
    let report = build_redacted_report(&c).unwrap();
    assert_eq!(report.runs[0].trace, EvidenceAvailability::Redacted);
    assert_eq!(report.runs[0].has_applicable_verdicts, None);
    assert_eq!(
        report.runs[0].required_property_details,
        EvidenceAvailability::Unavailable
    );
    c.runs[0].trace.as_mut().unwrap().has_applicable_verdicts = Some(false);
    assert_eq!(
        build_redacted_report(&c).unwrap().runs[0].has_applicable_verdicts,
        Some(false)
    );
}

#[test]
fn redacted_report_checks_source_binding_and_version() {
    let mut c = private_campaign();
    let json = render_redacted_json(&c).unwrap();
    let report = RedactedReport::from_json(&json).unwrap();
    assert!(Report::from_json(&json).is_err());
    assert!(Campaign::from_json(&json).is_err());
    assert!(RedactedReport::from_json(&render_json(&c)).is_err());
    assert!(matches!(
        RedactedReport::from_json(&json.replace("\"schema_version\": 1", "\"schema_version\": 2")),
        Err(ModelError::UnsupportedSchema {
            found: 2,
            supported: 1
        }),
    ));

    c.runs[0].trace.as_mut().unwrap().steps[0].logs.clear();
    assert!(!report.matches_source(&c));
    let refreshed = build_redacted_report(&c).unwrap();
    assert_ne!(
        refreshed.source_campaign_sha256,
        report.source_campaign_sha256
    );
    assert_eq!(
        refreshed.runs[0].required_property_details,
        EvidenceAvailability::Unavailable
    );
    assert!(refreshed.runs[0].required_positions.is_empty());
    assert_eq!(
        refreshed.runs[0].steps[0].logs,
        EvidenceAvailability::Absent
    );
    let mut changed_projection = refreshed.clone();
    changed_projection.runs[0].outcome = OutcomeClass::Pass;
    assert!(!changed_projection.matches_source(&c));
    changed_projection.source_campaign_sha256 = "private-digest-field".into();
    assert!(
        RedactedReport::from_json(&serde_json::to_string(&changed_projection).unwrap()).is_err()
    );

    let mut invalid_ids = c;
    invalid_ids.id = "cp_0000111122223333".into();
    invalid_ids.runs[0].scenario_id = "sc_0000111122223333".into();
    invalid_ids.runs[0].findings[0].id = "fd_0000111122223333".into();
    assert!(
        !render_redacted_json(&invalid_ids)
            .unwrap()
            .contains("0000111122223333")
    );
}

#[test]
fn redacted_writer_emits_one_artifact_and_refuses_to_replace_a_file() {
    let c = private_campaign();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("redacted-report.json");
    write_redacted_report(&c, &path).unwrap();
    let contents = fs::read_to_string(&path).unwrap();
    assert!(
        RedactedReport::from_json(&contents)
            .unwrap()
            .matches_source(&c)
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    assert_eq!(
        write_redacted_report(&campaign(), &path)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read_to_string(path).unwrap(), contents);
}

#[test]
fn report_json_rejects_unknown_schema_versions() {
    let report = render_json(&campaign());
    assert_eq!(
        Report::from_json(&report).unwrap(),
        build_report(&campaign())
    );
    let mut document: serde_json::Value = serde_json::from_str(&report).unwrap();
    document["schema_version"] = 99.into();
    assert!(matches!(
        Report::from_json(&document.to_string()),
        Err(tokenscope_model::ModelError::UnsupportedSchema { found: 99, .. }),
    ));
}

#[test]
fn junit_distinguishes_outcomes_and_escapes_evidence() {
    let mut c = campaign();
    c.target = "target & \"quotes\"".into();
    c.runs[0].findings[0].observed = "<mismatch> & value".into();
    let mut setup = c.runs[1].clone();
    setup.outcome = OutcomeClass::SetupError;
    setup.setup_error = Some("bad <fixture>\u{0}".into());
    let mut rejected = c.runs[1].clone();
    rejected.outcome = OutcomeClass::ExecutionFailure;
    c.runs.extend([setup, rejected]);

    let xml = render_junit(&c);
    assert_eq!(xml, render_junit(&c));
    assert!(xml.contains(r#"tests="4" failures="1" errors="1" skipped="1""#));
    assert!(xml.contains("target &amp; &quot;quotes&quot;"));
    assert!(xml.contains("<failure"));
    assert!(xml.contains("&lt;mismatch&gt; &amp; value"));
    assert!(xml.contains("<error"));
    assert!(xml.contains("bad &lt;fixture&gt;\u{fffd}"));
    assert!(xml.contains("<skipped"));
}

#[test]
fn view_import_preserves_exact_generic_quantities_and_required_scope() {
    use tokenscope_model::evidence_view::PropertyStatus;
    use tokenscope_model::{ObservedValueFlow, RawAccount, RawSnapshot};

    let mut c = private_campaign();
    c.seed = u64::MAX;
    let trace = c.runs[0].trace.as_mut().unwrap();
    trace.steps[0]
        .observation
        .as_mut()
        .unwrap()
        .value_flows
        .push(ObservedValueFlow {
            asset: "asset".into(),
            account: "account".into(),
            role: "vault".into(),
            owner: String::new(),
            before: i128::MAX,
            after: 0,
            delta: i128::MIN,
            kind: "balance".into(),
        });
    trace.steps[0].raw_after = Some(RawSnapshot {
        accounts: vec![RawAccount {
            address: "synthetic".into(),
            owner: "synthetic-owner".into(),
            lamports: u64::MAX,
            executable: false,
            data_hex: String::new(),
            data_len: 0,
        }],
        total_lamports: u64::MAX,
    });
    let digest = trace.observation_sha256();
    trace
        .required_property_evidence
        .as_mut()
        .unwrap()
        .observation_sha256 = digest;
    let input = format!(" \n{}\n", c.to_json());

    let imported = import_evidence(EvidenceKind::Campaign, &input).unwrap();
    assert_eq!(imported.source_json(), input);
    assert_eq!(imported.view.source.kind, EvidenceKind::Campaign);
    assert_eq!(
        imported.view.seed.value().unwrap().decimal(),
        u64::MAX.to_string()
    );
    let run = &imported.view.runs.value().unwrap()[0];
    let execution = run.execution.value().unwrap();
    assert_eq!(
        execution.model,
        Evidence::observed(ObservationModel::Generic)
    );
    assert_eq!(execution.escrow_initial, Evidence::Absent);
    let step = &execution.steps[0];
    assert_eq!(step.position, 0);
    assert_eq!(step.recorded_index.value().unwrap().decimal(), "42");
    assert_eq!(
        step.action_amount.value().unwrap().decimal(),
        "9007199254740993"
    );
    assert_eq!(step.escrow_before, Evidence::Absent);
    assert_eq!(step.raw_before, Evidence::Unavailable);
    let raw = step.raw_after.value().unwrap();
    assert_eq!(raw.accounts[0].lamports.decimal(), "18446744073709551615");
    assert_eq!(raw.accounts[0].lamports.scale(), Some(9));
    let flow = &step.observation.value().unwrap().value_flows[0];
    assert_eq!(flow.before.decimal(), i128::MAX.to_string());
    assert_eq!(flow.after.decimal(), "0");
    assert_eq!(flow.delta.decimal(), i128::MIN.to_string());
    assert_eq!(flow.delta.unit(), Some("asset"));
    assert_eq!(flow.delta.scale(), None);

    let positions = execution.required_positions.value().unwrap();
    assert_eq!(positions[0].status, PropertyStatus::Violated);
    assert_eq!(positions[0].observation, Evidence::observed(()));
    assert_eq!(positions[1].status, PropertyStatus::Missing);
    assert_eq!(positions[1].observation, Evidence::Missing);
    assert!(!execution.required_properties.value().unwrap().complete);
    assert_eq!(
        execution.required_properties.value().unwrap().satisfied,
        Evidence::observed(false)
    );
    assert!(
        serde_json::to_string(&imported.view)
            .unwrap()
            .contains("\"9007199254740993\"")
    );
}

#[test]
fn view_import_distinguishes_legacy_report_and_redacted_evidence() {
    use tokenscope_model::evidence_view::DisplayValue;

    let legacy = include_str!("../../../fuzz/corpus/parse_campaign/cp_4f9c4e631b104655.json");
    let view = import_evidence(EvidenceKind::Campaign, legacy).unwrap();
    assert_eq!(view.source_json(), legacy);
    let run = &view.view.runs.value().unwrap()[0];
    assert_eq!(run.has_applicable_verdicts, Evidence::Unknown);
    let trace = run.execution.value().unwrap();
    assert_eq!(trace.required_properties, Evidence::Unknown);
    let escrow = trace.escrow_initial.value().unwrap();
    assert!(
        matches!(&escrow["issuer_balance"], DisplayValue::Integer(value) if value.decimal() == "0")
    );
    assert_eq!(escrow["vault_withheld"], DisplayValue::Absent);
    let mut legacy_shape: serde_json::Value = serde_json::from_str(legacy).unwrap();
    legacy_shape["runs"][0]["trace"]["initial"]
        .as_object_mut()
        .unwrap()
        .remove("issuer_balance");
    let older = import_evidence(EvidenceKind::Campaign, &legacy_shape.to_string()).unwrap();
    let initial = older.view.runs.value().unwrap()[0]
        .execution
        .value()
        .unwrap()
        .escrow_initial
        .value()
        .unwrap();
    assert_eq!(initial["issuer_balance"], DisplayValue::Unknown);

    let c = private_campaign();
    let report_json = render_json(&c);
    let report = import_evidence(EvidenceKind::Report, &report_json).unwrap();
    assert_eq!(
        report.view.source.campaign_id,
        Evidence::observed(c.id.clone())
    );
    let runs = report.view.runs.value().unwrap();
    assert_eq!(runs[0].execution, Evidence::Unavailable);
    assert_eq!(runs[0].has_applicable_verdicts, Evidence::observed(true));
    assert_eq!(runs[2].execution, Evidence::Absent);
    let redacted_json = render_redacted_json(&c).unwrap();
    let redacted = import_evidence(EvidenceKind::RedactedReport, &redacted_json).unwrap();
    let run = &redacted.view.runs.value().unwrap()[0];
    assert_eq!(run.trace, Evidence::Redacted);
    assert_eq!(
        run.execution.value().unwrap().steps[0].logs,
        Evidence::Redacted
    );
    assert_eq!(
        run.execution.value().unwrap().required_properties,
        Evidence::Redacted
    );
    assert_eq!(
        run.execution
            .value()
            .unwrap()
            .required_positions
            .value()
            .unwrap()[1]
            .observation,
        Evidence::Missing
    );
    assert_eq!(redacted.view.target, Evidence::Redacted);
    assert!(
        !serde_json::to_string(&redacted.view)
            .unwrap()
            .contains("private-")
    );
    assert!(import_evidence(EvidenceKind::Report, legacy).is_err());
    assert!(import_evidence(EvidenceKind::Campaign, &report_json).is_err());
    assert!(import_evidence(EvidenceKind::Batch, &report_json).is_err());
    assert!(matches!(
        import_evidence(
            EvidenceKind::Campaign,
            &legacy.replace("\"schema_version\": 1", "\"schema_version\": 99")
        ),
        Err(ModelError::UnsupportedSchema { found: 99, .. })
    ));
}

#[test]
fn view_import_keeps_batch_diagnostics_and_call_statuses_separate() {
    use tokenscope_model::evidence_view::PropertyNamespace;

    let step = |status| {
        serde_json::json!({
            "status": status, "revert_reason": "", "compute_units": u64::MAX, "logs": [],
            "value_flows": [], "state_deltas": [], "privilege_changes": [],
            "raw_before": {"accounts": [], "total_lamports": 0},
            "raw_after": {"accounts": [], "total_lamports": 0}
        })
    };
    let mut batch = serde_json::json!({
        "kind": "batch", "schema_version": 1, "batch_id": "synthetic-batch",
        "call_names": ["one", "two", "three", "four", "five", "unpaired"],
        "target_id": "synthetic", "accounts": {},
        "raw_initial": {"accounts": [], "total_lamports": 0},
        "steps": [step("unsupported"), step("untested"), step("reverted"), step("failed"), step("ok")],
        "findings": [{
            "rule_id": "INV-ACCT-001", "title": "batch check", "severity": "warning",
            "step_index": 0, "step": "one", "message": "cannot evaluate an operand"
        }]
    });
    let import = import_evidence(EvidenceKind::Batch, &batch.to_string()).unwrap();
    assert_eq!(
        import.view.source.id,
        Evidence::observed("synthetic-batch".into())
    );
    assert_eq!(import.view.runs, Evidence::Absent);
    let steps = &import.view.execution.value().unwrap().steps;
    assert_eq!(
        steps.iter().map(|step| step.status).collect::<Vec<_>>(),
        [
            ViewStatus::Unsupported,
            ViewStatus::Untested,
            ViewStatus::Rejected,
            ViewStatus::Failed,
            ViewStatus::Succeeded,
            ViewStatus::Unavailable,
        ]
    );
    assert_eq!(steps[5].observation, Evidence::Missing);
    let text = render_view_text(&import.view);
    for (position, status) in [
        "unsupported",
        "untested",
        "rejected",
        "failed",
        "succeeded",
        "unavailable",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(text.contains(&format!("step {position} {status}")));
    }
    let checks = import.view.batch_checks.value().unwrap();
    assert_eq!(checks[0].producer_namespace, PropertyNamespace::BatchCheck);
    assert_eq!(checks[0].status, PropertyStatus::Unknown);
    assert_eq!(import.view.findings, Evidence::Absent);
    for key in ["schema_version", "kind", "batch_id", "call_names"] {
        batch.as_object_mut().unwrap().remove(key);
    }
    let legacy = import_evidence(EvidenceKind::Batch, &batch.to_string()).unwrap();
    assert_eq!(legacy.view.source.schema_version, Evidence::Unknown);
    assert_eq!(legacy.view.source.id, Evidence::Unknown);
}

#[test]
fn all_report_formats_use_shared_statuses_and_keep_exact_compute_counts() {
    let source = private_campaign();
    let mut held = source.runs[0].clone();
    held.outcome = OutcomeClass::Pass;
    held.findings.clear();
    let trace = held.trace.as_mut().unwrap();
    trace.required_property_evidence = None;
    trace.steps[0].status = StepStatus::Ok;
    trace.steps[0].compute_units = u64::MAX;
    trace.steps.push(trace.steps[0].clone());

    let mut untested = held.clone();
    untested.trace.as_mut().unwrap().has_applicable_verdicts = Some(false);
    untested.trace.as_mut().unwrap().steps.clear();
    let mut rejected = source.runs[0].clone();
    rejected.outcome = OutcomeClass::ExecutionFailure;
    rejected.findings.clear();
    rejected.trace.as_mut().unwrap().has_applicable_verdicts = Some(false);
    rejected.trace.as_mut().unwrap().steps[0].compute_units = 0;
    let c = Campaign::new(
        "synthetic".into(),
        0,
        vec![
            held,
            untested,
            source.runs[1].clone(),
            rejected,
            source.runs[2].clone(),
        ],
    );

    let expected = [
        ViewStatus::Held,
        ViewStatus::Untested,
        ViewStatus::Unavailable,
        ViewStatus::Rejected,
        ViewStatus::Failed,
    ];
    let json = render_json(&c);
    let report = Report::from_json(&json).unwrap();
    assert_eq!(
        report
            .runs
            .iter()
            .map(RunSummary::view_status)
            .collect::<Vec<_>>(),
        expected
    );
    let imported = import_evidence(EvidenceKind::Report, &json).unwrap();
    assert_eq!(
        imported
            .view
            .runs
            .value()
            .unwrap()
            .iter()
            .map(|run| run.status)
            .collect::<Vec<_>>(),
        expected
    );
    let view_json: serde_json::Value =
        serde_json::from_str(&render_view_json(&imported.view)).unwrap();
    assert_eq!(
        view_json["runs"]["value"][1]["has_applicable_verdicts"]["value"],
        false
    );
    assert_eq!(
        view_json["runs"]["value"][2]["has_applicable_verdicts"]["state"],
        "unknown"
    );
    let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&c)).unwrap();
    let sarif_runs = sarif["runs"][0]["properties"]["runEvidence"]
        .as_array()
        .unwrap();
    for (entry, status) in sarif_runs.iter().zip(expected) {
        assert_eq!(entry["status"], status.label());
    }
    assert_eq!(sarif_runs[1]["hasApplicableVerdicts"], false);
    assert!(sarif_runs[2]["hasApplicableVerdicts"].is_null());

    let text = render_text(&c);
    let markdown = render_markdown(&c);
    let junit = render_junit(&c);
    for status in ["held (", "untested (", "unavailable (", "rejected ("] {
        for output in [&text, &markdown, &junit] {
            assert!(output.contains(status));
        }
    }
    assert!(junit.contains(r#"failures="0" errors="1" skipped="1""#));
    assert!(text.contains("36893488147419103230 CU"));
    assert!(text.contains("(0 CU)"));
    assert!(text.contains("(compute units unavailable)"));
    assert!(markdown.contains("36893488147419103230 CU"));
    assert!(markdown.contains("`0 CU`"));
}

#[test]
fn strict_junit_requires_affirmative_scoped_evidence() {
    let saved = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");
    let mut campaign = Campaign::from_json(saved).unwrap();
    let mut partial = campaign.runs[0].clone();
    let trace = partial.trace.as_mut().unwrap();
    trace
        .required_property_evidence
        .as_mut()
        .unwrap()
        .properties[0]
        .positions
        .push(tokenscope_model::RequiredPropertyPosition {
            step_index: 99,
            outcome: tokenscope_model::RequiredPropertyOutcome::Missing,
        });
    let mut legacy = campaign.runs[0].clone();
    legacy.trace.as_mut().unwrap().required_property_evidence = None;
    let mut unchecked = legacy.clone();
    unchecked.trace.as_mut().unwrap().has_applicable_verdicts = Some(false);
    legacy.trace.as_mut().unwrap().has_applicable_verdicts = None;
    campaign.runs.extend([partial, legacy, unchecked]);
    let strict = render_junit_with_policy(&campaign, JunitPolicy::RequireCompleteEvidence);
    assert_eq!(strict.matches(r#"type="inconclusive""#).count(), 3);
    assert!(strict.contains(r#"tests="4" failures="3" errors="0" skipped="0""#));
    assert_eq!(
        render_junit(&campaign),
        render_junit_with_policy(&campaign, JunitPolicy::Legacy)
    );
    assert!(render_junit(&campaign).contains(r#"tests="4" failures="0""#));
    assert_eq!(campaign.totals().passed, 4);
}

#[test]
fn portable_evidence_checks_access_digests_and_members_before_import() {
    use tokenscope_model::trace::evidence_sha256;

    let original = include_str!("../../../fixtures/saved-evidence/exact-amounts.json");
    let inputs = [PackageInput {
        name: "exact.json",
        kind: PackageSourceKind::Campaign,
        source_json: original,
    }];
    let package = PortableEvidencePackage::new(PackageAudience::Private, &inputs).unwrap();
    let json = package.to_json().unwrap();
    let digest = evidence_sha256(json.as_bytes());
    assert!(
        PortableEvidencePackage::from_json(&json, &digest, PackageAccess::ShareableOnly).is_err()
    );
    assert!(
        PortableEvidencePackage::from_json(&json, &"0".repeat(64), PackageAccess::PrivateEvidence)
            .is_err()
    );
    let read =
        PortableEvidencePackage::from_json(&json, &digest, PackageAccess::PrivateEvidence).unwrap();
    assert_eq!(
        read.read_member("exact.json").unwrap().source_json(),
        original
    );
    assert!(read.read_member("missing.json").is_err());
    assert!(PortableEvidencePackage::new(PackageAudience::Shareable, &inputs).is_err());
    assert!(
        PortableEvidencePackage::new(
            PackageAudience::Private,
            &[PackageInput {
                name: "../exact.json",
                kind: PackageSourceKind::Campaign,
                source_json: original
            },]
        )
        .is_err()
    );

    let mut archive: serde_json::Value = serde_json::from_str(&json).unwrap();
    archive["entries"][0]["sha256"] = "0".repeat(64).into();
    let altered = archive.to_string();
    assert!(
        PortableEvidencePackage::from_json(
            &altered,
            &evidence_sha256(altered.as_bytes()),
            PackageAccess::PrivateEvidence
        )
        .is_err()
    );
}

#[test]
fn shareable_portable_evidence_retains_q22_redaction() {
    use tokenscope_model::trace::evidence_sha256;

    let original = include_str!("../../../fixtures/saved-evidence/missing.json");
    let archive = PortableEvidencePackage::new(
        PackageAudience::Shareable,
        &[PackageInput {
            name: "redacted.json",
            kind: PackageSourceKind::RedactedCampaignReport,
            source_json: original,
        }],
    )
    .unwrap()
    .to_json()
    .unwrap();
    let digest = evidence_sha256(archive.as_bytes());
    let package =
        PortableEvidencePackage::from_json(&archive, &digest, PackageAccess::ShareableOnly)
            .unwrap();
    assert_eq!(package.audience(), PackageAudience::Shareable);
    let view = package.read_member("redacted.json").unwrap();
    assert_eq!(view.source_json(), original);
    assert_eq!(view.view.runs.value().unwrap()[0].trace, Evidence::Redacted);
}

#[test]
fn saved_comparison_compares_exact_values_only_after_identity_matches() {
    use tokenscope_model::evidence_view::{ComparisonEligibility, ComparisonValue};
    use tokenscope_model::trace::{
        ExecutionEnvironment, PROVENANCE_VERSION, RuntimeEnvironment, evidence_sha256,
    };

    let saved = include_str!("../../../fixtures/saved-evidence/exact-amounts.json");
    let mut left = Campaign::from_json(saved).unwrap();
    let run = &mut left.runs[0];
    let trace = run.trace.as_mut().unwrap();
    trace.provenance = Some(ExecutionProvenance {
        program_elf_sha256: [("synthetic-program".into(), "b".repeat(64))].into(),
        scenario_config_sha256: evidence_sha256(run.scenario.to_json().as_bytes()),
        adapter_config_sha256: Some("c".repeat(64)),
        runtime_dependency_lock_sha256: "d".repeat(64),
    });
    trace.environment = Some(ExecutionEnvironment {
        schema_version: PROVENANCE_VERSION,
        adapter_name: "synthetic".into(),
        adapter_version: "1".into(),
        framework_version: "1".into(),
        producer_revision: Evidence::observed("synthetic-revision".into()),
        runtime: Evidence::observed(RuntimeEnvironment {
            name: "synthetic-runtime".into(),
            version: "1".into(),
            features: vec!["one".into()],
            max_step_compute_units: Evidence::observed(1_000),
        }),
        host_os: "synthetic".into(),
        host_arch: "synthetic".into(),
        max_scenario_actions: 10,
        profile: Evidence::Absent,
        no_adapter_config: false,
    });
    let mut right = left.clone();
    let trace = right.runs[0].trace.as_mut().unwrap();
    let flow = &mut trace.steps[0].observation.as_mut().unwrap().value_flows[0];
    flow.before -= 1;
    flow.delta += 1;
    trace.steps[0]
        .logs
        .push("private-control-log /internal/private".into());
    let compare = |a: &Campaign, b: &Campaign| {
        compare_saved_evidence(
            EvidenceKind::Campaign,
            &a.to_json(),
            EvidenceKind::Campaign,
            &b.to_json(),
        )
        .unwrap()
    };
    let difference = compare(&left, &right);
    assert_eq!(difference.eligibility, ComparisonEligibility::Eligible);
    assert!(difference.differences.iter().any(|item| matches!(
        (&item.left, &item.right),
        (Evidence::Observed { value: ComparisonValue::Quantity(a) }, Evidence::Observed { value: ComparisonValue::Quantity(b) })
        if a.decimal() == i128::MAX.to_string() && b.decimal() == (i128::MAX - 1).to_string()
    )));
    assert!(
        !serde_json::to_string(&difference)
            .unwrap()
            .contains("private-control-log")
    );

    right.runs[0]
        .trace
        .as_mut()
        .unwrap()
        .provenance
        .as_mut()
        .unwrap()
        .runtime_dependency_lock_sha256 = "e".repeat(64);
    let mismatch = compare(&left, &right);
    assert_eq!(mismatch.eligibility, ComparisonEligibility::Incompatible);
    assert!(
        mismatch
            .issues
            .iter()
            .any(|issue| issue.field == "runtime_lock")
    );
    assert!(mismatch.differences.is_empty());
}

#[test]
fn saved_comparison_preserves_unavailable_redacted_and_missing_identity() {
    use tokenscope_model::evidence_view::ComparisonEligibility;
    let legacy = include_str!("../../../fixtures/saved-evidence/legacy.json");
    let unavailable = compare_saved_evidence(
        EvidenceKind::Campaign,
        legacy,
        EvidenceKind::Campaign,
        legacy,
    )
    .unwrap();
    assert_eq!(unavailable.eligibility, ComparisonEligibility::Unavailable);
    assert!(
        unavailable
            .issues
            .iter()
            .any(|issue| issue.field == "profile")
    );
    assert!(unavailable.differences.is_empty());

    let redacted = include_str!("../../../fixtures/saved-evidence/missing.json");
    let withheld = compare_saved_evidence(
        EvidenceKind::RedactedReport,
        redacted,
        EvidenceKind::RedactedReport,
        redacted,
    )
    .unwrap();
    assert_eq!(withheld.eligibility, ComparisonEligibility::Redacted);
    assert!(withheld.differences.is_empty());

    let mut absent = Campaign::from_json(legacy).unwrap();
    absent.runs[0].trace = None;
    let result = compare_saved_evidence(
        EvidenceKind::Campaign,
        &absent.to_json(),
        EvidenceKind::Campaign,
        legacy,
    )
    .unwrap();
    assert_eq!(result.eligibility, ComparisonEligibility::Missing);
    assert!(result.differences.is_empty());
}

const HOSTILE: &str = "a\nFORGED\r\x1b[2J\u{9b}\u{202e}\u{2028}`<b>|[x](y)\tz";

fn hostile_campaign() -> Campaign {
    let mut s = scenario(HOSTILE);
    s.target = HOSTILE.into();
    let mut f = finding(&s);
    f.id = HOSTILE.into();
    f.invariant_id = HOSTILE.into();
    f.target = HOSTILE.into();
    f.scenario_id = HOSTILE.into();
    f.expected = HOSTILE.into();
    f.observed = HOSTILE.into();
    f.severity_rationale = HOSTILE.into();
    f.reproduction.command = HOSTILE.into();
    f.deltas[0].label = HOSTILE.into();
    f.deltas[0].account = HOSTILE.into();
    let run = |outcome, setup_error: Option<&str>, findings| RunRecord {
        scenario_id: HOSTILE.into(),
        scenario: s.clone(),
        outcome,
        setup_error: setup_error.map(Into::into),
        trace: None,
        findings,
    };
    let mut c = Campaign::new(
        HOSTILE.into(),
        4,
        vec![
            run(OutcomeClass::InvariantViolation, None, vec![f]),
            run(OutcomeClass::SetupError, Some(HOSTILE), vec![]),
        ],
    );
    c.id = HOSTILE.into();
    c
}

fn assert_no_raw_controls(output: &str) {
    assert!(
        !output
            .chars()
            .any(|ch| { (ch.is_control() && ch != '\n') || matches!(ch, '\u{202e}' | '\u{2028}') })
    );
    assert!(!output.lines().any(|line| line.starts_with("FORGED")));
}

#[test]
fn text_report_escapes_untrusted_strings() {
    let c = hostile_campaign();
    let text = render_text(&c);
    assert_no_raw_controls(&text);
    assert!(text.contains(r"a\nFORGED\r\x1b[2J\u{9b}\u{202e}\u{2028}`<b>|[x](y)\tz"));
    for finding in c.findings() {
        assert_no_raw_controls(&render_finding_text(finding));
    }
}

#[test]
fn markdown_report_escapes_untrusted_strings() {
    let markdown = render_markdown(&hostile_campaign());
    assert_no_raw_controls(&markdown);
    assert!(markdown.contains(r"&lt;b>\|\[x\](y)"));
}

#[test]
fn markdown_code_spans_and_fences_outlast_embedded_backticks() {
    let mut c = campaign();
    c.runs[0].findings[0].target = "`<img>`".into();
    c.runs[0].findings[0].reproduction.command = "````".into();
    let markdown = render_markdown(&c);
    assert!(markdown.contains("* **Target:** `` `<img>` ``\n"));
    assert!(markdown.contains("\n`````sh\n````\n`````\n"));
}

#[test]
fn escaping_keeps_ordinary_text_and_structured_formats() {
    let mut c = campaign();
    c.runs[0].scenario.name = "vault_amount é 👩\u{200d}💻".into();
    assert!(render_text(&c).contains("vault_amount é 👩\u{200d}💻"));
    assert!(render_markdown(&c).contains("| vault_amount é 👩\u{200d}💻 |"));
    let hostile = hostile_campaign();
    let report: Report = serde_json::from_str(&render_json(&hostile)).unwrap();
    assert_eq!(report.runs[0].name, HOSTILE);
}

#[test]
fn text_report_shows_invisible_characters_and_space_runs() {
    let mut c = campaign();
    c.runs[0].scenario.name = "a   pass\u{200b}\u{2060}\u{feff} b".into();
    let text = render_text(&c);
    assert!(text.contains(r"a \x20\x20pass\u{200b}\u{2060}\u{feff} b"));
}

// ---- S13 runtime-keyed assurance (replacement proposal adopted by the owner's delegate) -------

mod assurance_scope_tests {
    use super::*;
    use tokenscope_model::evidence_view::Evidence;
    use tokenscope_model::trace::{
        ExecutionEnvironment, ExecutionProvenance, PROVENANCE_VERSION, RuntimeEnvironment,
    };
    use tokenscope_model::{ExecutionTrace, Snapshot};

    const LOCK: &str = "c61b81beb96f0809336b50bf4fd9b6c3238ea6c5bf13df22ed85c47d7e652e69";

    fn run_with(runtime: Option<Evidence<RuntimeEnvironment>>, lock: Option<&str>) -> RunRecord {
        let s = scenario("scope");
        let mut trace = ExecutionTrace::new(s.id(), "t".into(), Snapshot::default(), vec![]);
        if let Some(runtime) = runtime {
            trace.environment = Some(ExecutionEnvironment {
                schema_version: PROVENANCE_VERSION,
                adapter_name: "synthetic".into(),
                adapter_version: "1".into(),
                framework_version: "1".into(),
                producer_revision: Evidence::Unknown,
                runtime,
                host_os: "synthetic".into(),
                host_arch: "synthetic".into(),
                max_scenario_actions: 10,
                profile: Evidence::Unknown,
                no_adapter_config: true,
            });
        }
        trace.provenance = lock.map(|lock| ExecutionProvenance {
            program_elf_sha256: Default::default(),
            scenario_config_sha256: "0".repeat(64),
            adapter_config_sha256: None,
            runtime_dependency_lock_sha256: lock.into(),
        });
        RunRecord {
            scenario_id: s.id(),
            scenario: s,
            outcome: OutcomeClass::Pass,
            setup_error: None,
            trace: Some(trace),
            findings: vec![],
        }
    }

    fn runtime() -> Evidence<RuntimeEnvironment> {
        Evidence::observed(RuntimeEnvironment {
            name: "mollusk-svm".into(),
            version: "0.16.2".into(),
            features: vec![],
            max_step_compute_units: Evidence::Unknown,
        })
    }

    #[test]
    fn a_run_with_runtime_and_lock_is_keyed_to_both() {
        assert_eq!(
            assurance_scope(&run_with(Some(runtime()), Some(LOCK))),
            AssuranceScope::Scoped {
                runtime_name: "mollusk-svm".into(),
                runtime_version: "0.16.2".into(),
                dependency_lock_sha256: LOCK.into(),
            }
        );
    }

    #[test]
    fn every_missing_piece_is_unscoped_with_its_own_reason() {
        use UnscopedReason::*;
        let unscoped = |run: RunRecord| assurance_scope(&run);
        assert_eq!(
            unscoped(run_with(None, Some(LOCK))),
            AssuranceScope::Unscoped(NoEnvironment)
        );
        for state in [
            Evidence::Unknown,
            Evidence::Unavailable,
            Evidence::Missing,
            Evidence::Redacted,
        ] {
            assert_eq!(
                unscoped(run_with(Some(state), Some(LOCK))),
                AssuranceScope::Unscoped(RuntimeNotObserved)
            );
        }
        for lock in [None, Some("unavailable"), Some("not-a-digest")] {
            assert_eq!(
                unscoped(run_with(Some(runtime()), lock)),
                AssuranceScope::Unscoped(LockNotRecorded)
            );
        }
        let mut no_trace = run_with(Some(runtime()), Some(LOCK));
        no_trace.trace = None;
        assert_eq!(unscoped(no_trace), AssuranceScope::Unscoped(NoTrace));
    }

    #[test]
    fn saved_fixtures_without_an_environment_are_unscoped() {
        for fixture in [
            include_str!("../../../fixtures/saved-evidence/campaign-v1.json"),
            include_str!("../../../fixtures/saved-evidence/legacy.json"),
        ] {
            let campaign = Campaign::from_json(fixture).unwrap();
            for run in &campaign.runs {
                assert!(
                    matches!(assurance_scope(run), AssuranceScope::Unscoped(_)),
                    "{}",
                    run.scenario.name
                );
            }
        }
    }
}

// ---- E18 cross-runtime import check (replacement proposal adopted by the owner's delegate) ----
//
// A saved or packaged capture from one runtime is compared with one from another. Each runtime
// identity field is varied alone. A mismatch must be visible as an issue and must never be
// eligible, and an unestablished runtime must never read as eligible either.

mod cross_runtime_import {
    use super::*;
    use tokenscope_model::evidence_view::ComparisonEligibility;
    use tokenscope_model::trace::{
        ExecutionEnvironment, PROVENANCE_VERSION, RuntimeEnvironment, evidence_sha256,
    };

    fn base() -> Campaign {
        let saved = include_str!("../../../fixtures/saved-evidence/exact-amounts.json");
        let mut campaign = Campaign::from_json(saved).unwrap();
        let run = &mut campaign.runs[0];
        let trace = run.trace.as_mut().unwrap();
        trace.provenance = Some(ExecutionProvenance {
            program_elf_sha256: [("synthetic-program".into(), "b".repeat(64))].into(),
            scenario_config_sha256: evidence_sha256(run.scenario.to_json().as_bytes()),
            adapter_config_sha256: Some("c".repeat(64)),
            runtime_dependency_lock_sha256: "d".repeat(64),
        });
        trace.environment = Some(ExecutionEnvironment {
            schema_version: PROVENANCE_VERSION,
            adapter_name: "synthetic".into(),
            adapter_version: "1".into(),
            framework_version: "1".into(),
            producer_revision: Evidence::observed("synthetic-revision".into()),
            runtime: Evidence::observed(RuntimeEnvironment {
                name: "synthetic-runtime".into(),
                version: "1".into(),
                features: vec!["one".into()],
                max_step_compute_units: Evidence::observed(1_000),
            }),
            host_os: "synthetic".into(),
            host_arch: "synthetic".into(),
            max_scenario_actions: 10,
            profile: Evidence::Absent,
            no_adapter_config: false,
        });
        campaign
    }

    fn vary(change: impl FnOnce(&mut ExecutionEnvironment, &mut ExecutionProvenance)) -> Campaign {
        let mut campaign = base();
        let trace = campaign.runs[0].trace.as_mut().unwrap();
        change(
            trace.environment.as_mut().unwrap(),
            trace.provenance.as_mut().unwrap(),
        );
        campaign
    }

    fn runtime(environment: &mut ExecutionEnvironment) -> &mut RuntimeEnvironment {
        match &mut environment.runtime {
            Evidence::Observed { value } => value,
            _ => unreachable!(),
        }
    }

    fn compare(
        left: &Campaign,
        right: &Campaign,
    ) -> tokenscope_model::evidence_view::SavedComparison {
        compare_saved_evidence(
            EvidenceKind::Campaign,
            &left.to_json(),
            EvidenceKind::Campaign,
            &right.to_json(),
        )
        .unwrap()
    }

    #[test]
    fn identical_runtime_identity_is_eligible_and_each_changed_field_is_visible() {
        assert_eq!(
            compare(&base(), &base()).eligibility,
            ComparisonEligibility::Eligible
        );
        type Change = fn(&mut ExecutionEnvironment, &mut ExecutionProvenance);
        let cases: [(&str, Change); 7] = [
            ("runtime", |e, _| runtime(e).name = "other-runtime".into()),
            ("runtime", |e, _| runtime(e).version = "2".into()),
            ("runtime", |e, _| runtime(e).features = vec![]),
            ("runtime_lock", |_, p| {
                p.runtime_dependency_lock_sha256 = "e".repeat(64)
            }),
            ("platform", |e, _| e.host_arch = "other-arch".into()),
            ("platform", |e, _| e.host_os = "other-os".into()),
            ("limits", |e, _| {
                runtime(e).max_step_compute_units = Evidence::observed(2_000)
            }),
        ];
        for (index, (field, change)) in cases.into_iter().enumerate() {
            let result = compare(&base(), &vary(change));
            assert_eq!(
                result.eligibility,
                ComparisonEligibility::Incompatible,
                "case {index} ({field})"
            );
            assert!(
                result.issues.iter().any(|issue| issue.field == field
                    && issue.state == ComparisonEligibility::Incompatible),
                "case {index}: no incompatible issue for {field}"
            );
            assert!(
                result.differences.is_empty(),
                "case {index}: values were compared across runtimes"
            );
        }
    }

    #[test]
    fn an_unestablished_runtime_is_never_eligible() {
        for state in [
            Evidence::Unknown,
            Evidence::Unavailable,
            Evidence::Missing,
            Evidence::Redacted,
        ] {
            let other = vary(|e, _| e.runtime = state.clone());
            for (left, right) in [(base(), other.clone()), (other.clone(), other)] {
                let result = compare(&left, &right);
                assert_ne!(
                    result.eligibility,
                    ComparisonEligibility::Eligible,
                    "{state:?}"
                );
                assert!(
                    result.issues.iter().any(|issue| issue.field == "runtime"),
                    "{state:?}"
                );
                assert!(result.differences.is_empty());
            }
        }
        let mut no_lock = base();
        no_lock.runs[0].trace.as_mut().unwrap().provenance = None;
        let result = compare(&base(), &no_lock);
        assert_ne!(result.eligibility, ComparisonEligibility::Eligible);
    }

    #[test]
    fn packaged_captures_from_two_runtimes_stay_incompatible_after_import() {
        use tokenscope_model::trace::evidence_sha256;

        let left = base().to_json();
        let right = vary(|e, _| runtime(e).version = "2".into()).to_json();
        let archive = PortableEvidencePackage::new(
            PackageAudience::Private,
            &[
                PackageInput {
                    name: "left.json",
                    kind: PackageSourceKind::Campaign,
                    source_json: &left,
                },
                PackageInput {
                    name: "right.json",
                    kind: PackageSourceKind::Campaign,
                    source_json: &right,
                },
            ],
        )
        .unwrap()
        .to_json()
        .unwrap();
        let package = PortableEvidencePackage::from_json(
            &archive,
            &evidence_sha256(archive.as_bytes()),
            PackageAccess::PrivateEvidence,
        )
        .unwrap();
        let result = compare_saved_evidence(
            EvidenceKind::Campaign,
            package.read_member("left.json").unwrap().source_json(),
            EvidenceKind::Campaign,
            package.read_member("right.json").unwrap().source_json(),
        )
        .unwrap();
        assert_eq!(result.eligibility, ComparisonEligibility::Incompatible);
        assert!(result.issues.iter().any(|issue| issue.field == "runtime"));
        assert!(result.differences.is_empty());
    }
}
