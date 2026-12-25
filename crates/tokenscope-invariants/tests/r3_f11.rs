//! R3 F11: composition and lifecycle checks on the owned forwarder and escrow fixtures.
//! Needs `scripts/build-programs.sh` output.

use serde_json::{Value, json};
use tokenscope_adapter::{
    GenericBatchSpec, GenericSbfAdapter, SbfCallSpec, TargetAdapter, default_program_dir,
};
use tokenscope_invariants::r3::composition::*;
use tokenscope_model::{
    Action, ExecutionTrace, MintSpec, SCHEMA_VERSION, Scenario, Snapshot, StepStatus,
};

const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const FORWARDER: &str = "Forwarder1111111111111111111111111111111111";

/// `"name"` is read-only, `"name:s"` signs, `"name:w"` is writable.
fn call(program: Option<&str>, data: &str, accounts: &[&str]) -> SbfCallSpec {
    let accounts: Vec<Value> = accounts
        .iter()
        .map(|meta| {
            let (label, flag) = meta.split_once(':').unwrap_or((meta, ""));
            json!({"label": label, "is_signer": flag == "s", "is_writable": flag == "w"})
        })
        .collect();
    serde_json::from_value(json!({
        "program_label": program, "data_hex": data, "accounts": accounts,
        "caller_label": "user", "caller_role": "depositor",
    }))
    .unwrap()
}

fn amount(opcode: u8, value: u64) -> String {
    let bytes = [&[opcode][..], &value.to_le_bytes()].concat();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run(batch: GenericBatchSpec, steps: Vec<Vec<SbfCallSpec>>) -> ExecutionTrace {
    let actions = (0..steps.len() as u16).map(Action::generic).collect();
    let adapter = GenericSbfAdapter::new(batch).with_transaction_steps(steps);
    adapter
        .run(&Scenario {
            schema_version: SCHEMA_VERSION,
            name: "r3-f11".into(),
            seed: 0,
            target: adapter.target_id().into(),
            mint: MintSpec {
                decimals: 6,
                transfer_fee: None,
            },
            extensions: vec![],
            initial_balance: 0,
            actions,
        })
        .unwrap()
}

fn approve() -> SbfCallSpec {
    call(
        Some("token2022"),
        &amount(4, 500),
        &["source:w", "delegate", "owner:s"],
    )
}

fn revoke() -> SbfCallSpec {
    call(Some("token2022"), "05", &["source:w", "owner:s"])
}

/// A delegate `TransferChecked` with 6 decimals, sent through the forwarder.
fn forwarded(value: u64) -> SbfCallSpec {
    call(
        Some("forwarder"),
        &format!("{}06", amount(12, value)),
        &["token2022", "source:w", "mint", "dest:w", "delegate:s"],
    )
}

fn forwarder(steps: Vec<Vec<SbfCallSpec>>) -> ExecutionTrace {
    let dir = default_program_dir();
    let token = |label: &str, owner: &str, amount: u64| {
        json!({"label": label, "role": "user", "kind": "token", "mint": "mint",
               "owner_label": owner, "initial_amount": amount})
    };
    let batch = serde_json::from_value(json!({"calls": [], "config": {
        "target_id": "f11-forwarder",
        "elf_path": dir.join("demo_hook.so"),
        "extra_programs": [{"label": "forwarder", "program_id": FORWARDER,
                            "elf_path": dir.join("demo_forwarder.so")}],
        "mints": [{"label": "mint", "decimals": 6}],
        "accounts": [
            {"label": "owner", "role": "depositor", "kind": "system"},
            {"label": "delegate", "role": "user", "kind": "system"},
            token("source", "owner", 1_000),
            token("dest", "delegate", 0),
        ],
    }}))
    .unwrap();
    run(batch, steps)
}

fn plan(steps: Value) -> Plan {
    let document = json!({
        "initial": "idle",
        "transitions": [
            {"operation": "approve", "from": "idle", "to": "approved"},
            {"operation": "cancel", "from": "approved", "to": "cancelled"},
            {"operation": "settle", "from": "approved", "to": "settled"},
        ],
        "steps": steps,
    });
    Plan::from_json(document.to_string().as_bytes()).unwrap()
}

fn verdict(report: &Report, facet: Facet) -> Verdict {
    report.results[facet as usize].verdict
}

fn missing(reason: &'static str) -> Verdict {
    Verdict::MissingEvidence { reason }
}

fn settle_step() -> Value {
    json!({"operation": "settle",
        "calls": [{"program_id": FORWARDER, "depth": 1}, {"program_id": TOKEN_2022, "depth": 2}],
        "effects": [{"account": "source", "kind": "balance", "delta": -500},
                    {"account": "dest", "kind": "balance", "delta": 500}],
        "privilege_changes": ["source.delegate"]})
}

fn approve_step() -> Value {
    json!({"operation": "approve", "effects": [], "privilege_changes": ["source.delegate"],
           "calls": [{"program_id": TOKEN_2022, "depth": 1}]})
}

/// Approve, overdraw in one transaction, settle, settle again.
fn settlement() -> (Plan, ExecutionTrace) {
    let trace = forwarder(vec![
        vec![approve()],
        vec![forwarded(100), forwarded(10_000)],
        vec![forwarded(500)],
        vec![forwarded(500)],
    ]);
    let plan = plan(json!([
        approve_step(),
        {"operation": "overdraw"},
        settle_step(),
        settle_step(),
    ]));
    (plan, trace)
}

#[test]
fn forwarder_settlement_holds_and_cpi_privileges_stay_unknown() {
    let (plan, trace) = settlement();
    let report = plan.assess(&trace);
    for (facet, result) in Facet::ALL.into_iter().zip(&report.results) {
        assert_eq!(result.facet, facet);
        let expected = match facet {
            Facet::Privileges => missing("cpi_privileges_unobserved"),
            // Nothing is recorded by the target, out of turn or expired here.
            Facet::Reload | Facet::Order | Facet::Expire => missing("nothing_to_compare"),
            _ => Verdict::Held,
        };
        assert_eq!(result.verdict, expected, "{facet:?}: {result:#?}");
        for relation in &result.relations {
            assert_ne!(relation.control, relation.expected);
            assert!(relation.evidence.starts_with(&trace.scenario_id));
        }
    }

    // Controls on the same observations: a wrong dependency, amount and privilege declaration.
    let mut wrong = plan.clone();
    wrong.steps[2].calls.as_mut().unwrap().pop();
    wrong.steps[2].effects.as_mut().unwrap()[0].delta = -499;
    wrong.steps[0].privilege_changes.clear();
    let report = wrong.assess(&trace);
    for facet in [Facet::Identity, Facet::Settlement, Facet::Privileges] {
        assert_eq!(verdict(&report, facet), Verdict::Violated, "{facet:?}");
    }

    // A rejected step that did change state, and state that moved between steps.
    let mut tampered = trace.clone();
    let observation = tampered.steps[1].observation.as_mut().unwrap();
    observation.value_flows[0].after += 1;
    observation.value_flows[0].delta += 1;
    let report = plan.assess(&tampered);
    for facet in [Facet::Consistency, Facet::Failure, Facet::Atomicity] {
        assert_eq!(verdict(&report, facet), Verdict::Violated, "{facet:?}");
    }
}

#[test]
fn cancellation_rejects_a_later_settlement() {
    let trace = forwarder(vec![vec![approve()], vec![revoke()], vec![forwarded(100)]]);
    let cancel = json!({"operation": "cancel", "privilege_changes": ["source.delegate"]});
    let case = plan(json!([approve_step(), cancel, {"operation": "settle"}]));
    let report = case.assess(&trace);
    assert_eq!(verdict(&report, Facet::Order), Verdict::Held);
    assert_eq!(verdict(&report, Facet::Transition), Verdict::Held);

    // Without the cancellation the delegate still settles: the order control.
    let trace = forwarder(vec![vec![approve()], vec![forwarded(100)]]);
    let mut case = plan(json!([approve_step(), {"operation": "settle"}]));
    case.transitions.retain(|t| t.operation != "settle");
    case.transitions.push(Transition {
        operation: "settle".into(),
        from: "cancelled".into(),
        to: "settled".into(),
    });
    assert_eq!(
        verdict(&case.assess(&trace), Facet::Order),
        Verdict::Violated
    );
}

// No owned fixture enforces a deadline, so the plan declares it over observed outcomes.
#[test]
fn an_expired_operation_must_be_rejected() {
    let (mut case, trace) = settlement();
    case.steps[3].expired = true;
    assert_eq!(verdict(&case.assess(&trace), Facet::Expire), Verdict::Held);
    case.steps[2].expired = true;
    assert_eq!(
        verdict(&case.assess(&trace), Facet::Expire),
        Verdict::Violated
    );
}

/// Deposit, withdraw, withdraw again on the escrow with a 2% transfer fee.
fn escrow(example: &str) -> ExecutionTrace {
    let mut batch: GenericBatchSpec = serde_json::from_str(example).unwrap();
    let program = batch.config.elf_path.file_name().unwrap().to_owned();
    batch.config.elf_path = default_program_dir().join(program);
    let deposit = batch.calls[0].clone();
    let withdraw = call(
        None,
        "02",
        &[
            "escrow_state:w",
            "depositor:s",
            "vault:w",
            "depositor_source:w",
            "mint",
            "token2022",
            "escrow_authority",
        ],
    );
    run(
        batch,
        vec![vec![deposit], vec![withdraw.clone()], vec![withdraw]],
    )
}

#[test]
fn escrow_reload_separates_the_vulnerable_and_corrected_programs() {
    let case: Plan = serde_json::from_value(json!({
        "initial": "empty",
        "transitions": [
            {"operation": "deposit", "from": "empty", "to": "funded"},
            {"operation": "withdraw", "from": "funded", "to": "empty"},
        ],
        "steps": [
            {"operation": "deposit",
             "effects": [{"account": "depositor_source", "kind": "balance", "delta": -1000},
                         {"account": "vault", "kind": "balance", "delta": 980},
                         {"account": "vault", "kind": "fee", "delta": 20},
                         {"account": "escrow_state", "kind": "liability", "delta": 980}],
             "reload": [{"recorded": {"account": "escrow_state", "kind": "liability"},
                         "received": {"account": "vault", "kind": "balance"}}]},
            {"operation": "withdraw"},
            {"operation": "withdraw"},
        ],
    }))
    .unwrap();

    let trace = escrow(include_str!(
        "../../../examples/generic-sbf/escrow-corrected.json"
    ));
    let report = case.assess(&trace);
    for facet in [
        Facet::Reload,
        Facet::Settlement,
        Facet::Consistency,
        Facet::Transition,
    ] {
        assert_eq!(
            verdict(&report, facet),
            Verdict::Held,
            "{facet:?}: {report:#?}"
        );
    }
    // The demo program accepts a second, empty withdrawal.
    assert_eq!(trace.steps[2].status, StepStatus::Ok);
    assert_eq!(verdict(&report, Facet::Replay), Verdict::Violated);

    let report = case.assess(&escrow(include_str!(
        "../../../examples/generic-sbf/escrow-vulnerable.json"
    )));
    for facet in [Facet::Reload, Facet::Settlement, Facet::Transition] {
        assert_eq!(verdict(&report, facet), Verdict::Violated, "{facet:?}");
    }
}

#[test]
fn unreadable_and_partial_cases_are_never_held() {
    let (case, trace) = settlement();
    let all = |report: Report, expected: Verdict| {
        assert_eq!(report.results.len(), Facet::ALL.len());
        assert!(report.results.iter().all(|r| r.verdict == expected));
    };

    let escrow_model = ExecutionTrace::new("s".into(), "t".into(), Snapshot::default(), vec![]);
    all(
        case.assess(&escrow_model),
        Verdict::Unsupported {
            reason: "observation_model_not_generic",
        },
    );
    let setup = |reason| Verdict::SetupError { reason };
    let mut short = case.clone();
    short.steps.pop();
    all(short.assess(&trace), setup("step_count_mismatch"));
    let mut ambiguous = case.clone();
    ambiguous.transitions.push(case.transitions[0].clone());
    all(ambiguous.assess(&trace), setup("ambiguous_transition"));

    let mut unobserved = trace.clone();
    unobserved
        .steps
        .iter_mut()
        .for_each(|s| s.observation = None);
    let report = case.assess(&unobserved);
    for facet in [
        Facet::Identity,
        Facet::Privileges,
        Facet::Reload,
        Facet::Consistency,
        Facet::Settlement,
        Facet::Atomicity,
        Facet::Failure,
    ] {
        assert_eq!(verdict(&report, facet), missing("step_not_observed"));
    }

    let text = serde_json::to_string(&case).unwrap();
    for refused in [
        text.replace("\"initial\"", "\"extra\":1,\"initial\""),
        text.replace("\"initial\"", "\"initial\":\"a\",\"initial\""),
        " ".repeat(MAX_PLAN_BYTES + 1),
    ] {
        assert!(Plan::from_json(refused.as_bytes()).is_err());
    }
}

#[test]
fn the_documented_plan_is_accepted() {
    let guide = include_str!("../../../docs/r3/f11.md");
    let example = guide.split("```json\n").nth(1).unwrap();
    let example = example.split("```").next().unwrap();
    assert_eq!(Plan::from_json(example.as_bytes()).unwrap().steps.len(), 3);
}
