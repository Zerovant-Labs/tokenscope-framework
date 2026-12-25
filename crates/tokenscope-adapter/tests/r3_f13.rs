//! R3 F13: onboarding of one owned program with source, as a binary and without an IDL.
//!
//! The program is the share ledger, run on Mollusk. The property preset states the expectation (the
//! reported total follows the issued total) and reads nothing from the program or the declaration.
//! The declaration is the one of the TARGET-1 share-ledger target in Scan.

use serde_json::{Value, json};
use tokenscope_adapter::default_program_dir;
use tokenscope_adapter::r3::onboarding::{Interface, OnboardedTarget, OnboardingReport};
use tokenscope_adapter::r3::properties::{
    InstalledAdapters, PropertyPreset, PropertyRegistry, ReasonCode, Verdict,
};
use tokenscope_executor::r3::{
    mollusk::{FixtureBlobs, MolluskBackend},
    progress::Discard,
};
use tokenscope_model::r3::execution_v2::{
    ExecutionBackend, ExecutionControl, ExecutionLimits, ExecutionRequest, FixtureManifest,
};
use tokenscope_model::r3::{ContractError, Digest};

const PROGRAM: &str = "Bwc4q5v4HfYkA27FbWZBXNdGy2Gn9ud3ShWab8gRHZgd";
const ISSUED: &str = "BSHmgHGVyGCrHKQF34PKFJRGpFT7Act6H7A8hgAXd53d";
const REPORTED: &str = "2JnUEpcJvaFg6r6vmR4SKiuYTU2i9nD1GnWQzgnZQsAt";
const PAYER: &str = "B8KqSwiRziHxSD8gweNyKmny5tuanagD1ogEfFu1BnPT";
const SYSTEM: &str = "11111111111111111111111111111111";
const FOLLOWS: &str = "ledger.reported-follows-issued";
const ADJUSTED: &str = "ledger.adjusted-keeps-totals";
const COMPLETES: &str = "ledger.call-completes";

struct Go;

impl ExecutionControl for Go {
    fn cancellation_requested(&self) -> bool {
        false
    }
    fn remaining_ms(&self) -> u64 {
        u64::MAX
    }
}

fn property(id: &str, step: Option<&str>, fields: &[&str], when: Value, holds: Value) -> Value {
    let needs: Vec<Value> = fields
        .iter()
        .map(|field| {
            let kind = if field.starts_with("account.") {
                "digest"
            } else {
                "boolean"
            };
            json!({"field": field, "value": {"type": kind}})
        })
        .collect();
    json!({
        "descriptor": {
            "id": id, "version": "1", "title": id, "step": step, "expected_outcome": "executed",
            "needs": needs, "capabilities": [],
            "severity": {"impact": "high", "rationale": "Shares are reported that were not issued"},
            "confidence": {"level": "high", "rationale": "Reads account digests"},
            "limitations": [],
        },
        "check": {"kind": "expression", "when": when, "holds": holds},
    })
}

fn registry() -> PropertyRegistry {
    let field = |path: &str| json!({"op": "field", "path": path});
    let same = |when: &str| {
        json!({"op": "compare", "operator": "eq",
            "left": field(&format!("account.issued.data_sha256.{when}")),
            "right": field(&format!("account.reported.data_sha256.{when}"))})
    };
    let totals = [
        "account.issued.data_sha256.after",
        "account.issued.data_sha256.before",
        "account.reported.data_sha256.after",
        "account.reported.data_sha256.before",
    ];
    let preset = json!({
        "schema": "tokenscope.property.v1", "schema_version": 1, "kind": "preset",
        "id": "ledger", "version": "1",
        "properties": [
            property(ADJUSTED, Some("record_adjusted"), &totals, same("before"), same("after")),
            property(COMPLETES, None, &["execution.succeeded"], Value::Null,
                field("execution.succeeded")),
            property(FOLLOWS, None, &totals, same("before"), same("after")),
        ],
    });
    let none = json!({"schema": "tokenscope.property.v1", "schema_version": 1,
        "kind": "adapters", "installations": []});
    let mut registry = PropertyRegistry::default();
    registry
        .add_preset(
            PropertyPreset::from_json(preset.to_string().as_bytes()).unwrap(),
            &InstalledAdapters::from_json(none.to_string().as_bytes()).unwrap(),
        )
        .unwrap();
    registry
}

fn declaration(origin: Value) -> Value {
    let account = |name: &str| json!({"name": name, "signer": false, "writable": true, "address": null, "pda": null});
    let instruction = |name: &str, discriminator: &str| {
        json!({"name": name, "discriminator_hex": discriminator,
            "args": [{"name": "amount", "type": "u8"}],
            "accounts": [account("issued"), account("reported")]})
    };
    json!({"program_id": PROGRAM, "origin": origin, "omitted": [], "instructions": [
        instruction("record_plain", "00"), instruction("record_adjusted", "01"),
    ]})
}

fn elf(flavor: &str) -> Vec<u8> {
    let path = default_program_dir().join(format!("demo_share_ledger_{flavor}.so"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The three onboarding paths and the unsupported one, as the manifest fields that differ.
fn manifest(path: &str, flavor: &str) -> Value {
    let idl = json!({"codama_idl": {"file": "idl.json", "sha256": "0".repeat(64)}});
    let (source, declared) = match path {
        "source" => (true, declaration(json!("manual"))),
        "binary" => (false, declaration(idl)),
        "noidl" => (false, declaration(json!("manual"))),
        "undeclared" => (true, Value::Null),
        other => panic!("{other}"),
    };
    let source = source.then(|| {
        json!({"repository": "owned", "revision": "0".repeat(40),
            "tree_sha256": "1".repeat(64), "program_id": {"state": "missing"}})
    });
    json!({
        "schema": "tokenscope.target-manifest.v1", "schema_version": 1,
        "program": {"id": PROGRAM, "cluster": null,
            "loader": "BPFLoaderUpgradeab1e11111111111111111111111"},
        "artifact": {"sha256": Digest::of_bytes(&elf(flavor)).to_string()},
        "source": source,
        "declaration": declared,
    })
}

fn target(manifest: &Value) -> OnboardedTarget {
    OnboardedTarget::from_manifest(manifest.to_string().as_bytes()).unwrap()
}

/// Both counters start at zero.
fn fixture(flavor: &str) -> (FixtureManifest, FixtureBlobs) {
    let (program, counter) = (elf(flavor), vec![0u8; 8]);
    let digest = |bytes: &[u8]| Digest::of_bytes(bytes).to_string();
    let account = |address: &str, owner: &str, data: &[u8]| {
        json!({"address": address, "owner": owner, "lamports": "1000000000",
            "rent_epoch": "18446744073709551615", "executable": false,
            "data_len": data.len(), "data_sha256": digest(data),
            "blob": (!data.is_empty()).then_some("counter")})
    };
    let fixture = serde_json::from_value(json!({
        "programs": [{"address": PROGRAM, "loader": "BPFLoaderUpgradeab1e11111111111111111111111",
            "executable_sha256": digest(&program), "blob": "program"}],
        "accounts": [
            account(REPORTED, PROGRAM, &counter),
            account(PAYER, SYSTEM, &[]),
            account(ISSUED, PROGRAM, &counter),
        ],
        "clock": {"state": "observed", "value": {"slot": "1", "epoch": "0",
            "unix_timestamp": "1700000000"}},
        "sysvars": {"state": "unknown"},
        "slot": {"state": "absent"},
        "commitment": {"state": "absent"},
        "missing": [],
    }))
    .unwrap();
    let blobs = [("program", program), ("counter", counter)]
        .map(|(name, bytes)| (name.to_string().try_into().unwrap(), bytes))
        .into();
    (fixture, blobs)
}

/// Run one transaction of `calls` (instruction data in hex) and assess it.
fn run(
    target: &OnboardedTarget,
    flavor: &str,
    calls: &[&str],
) -> Result<OnboardingReport, ContractError> {
    let (fixture, blobs) = fixture(flavor);
    let mut backend = MolluskBackend::new(blobs, None).unwrap();
    let session = backend
        .prepare(&fixture, &ExecutionLimits::local(1_400_000))
        .unwrap();
    let writable = |address: &str| json!({"address": address, "signer": false, "writable": true});
    let instructions: Vec<Value> = calls
        .iter()
        .map(|data| {
            json!({"program": PROGRAM, "accounts": [writable(ISSUED), writable(REPORTED)],
                "data_hex": data})
        })
        .collect();
    let request: ExecutionRequest = serde_json::from_value(json!({
        "case_id": "case",
        "fixture_sha256": fixture.digest().to_string(),
        "runtime_sha256": backend.identity().digest().to_string(),
        "capabilities_sha256": backend.capabilities().digest().to_string(),
        "version": "legacy",
        "transaction": {"form": "declared", "instructions": instructions},
        "payer": PAYER,
        "signers": [{"address": PAYER, "key_ref": "fixture"}],
        "lifetime": {"source": "not_enforced"},
        "lookup_tables": [],
        "compute_unit_limit": "1400000",
        "required_capabilities": ["transaction_legacy"],
    }))
    .unwrap();
    let observation = backend.execute(session, &request, &Go, &Discard).unwrap();
    target.assess(
        &registry(),
        &fixture,
        &request,
        &observation,
        backend.capabilities().clone(),
    )
}

fn assess(target: &OnboardedTarget, flavor: &str, calls: &[&str]) -> OnboardingReport {
    run(target, flavor, calls).unwrap()
}

fn verdict<'a>(report: &'a OnboardingReport, property: &str) -> &'a Verdict {
    let found = report
        .report
        .results
        .iter()
        .find(|r| r.property.id.as_str() == property);
    &found.unwrap().verdict
}

fn code(verdict: &Verdict) -> ReasonCode {
    match verdict {
        Verdict::Held => panic!("held"),
        Verdict::Violated { reason }
        | Verdict::NotApplicable { reason }
        | Verdict::MissingEvidence { reason }
        | Verdict::Unsupported { reason }
        | Verdict::SetupError { reason } => reason.code,
    }
}

/// Run the defective call on both builds of one onboarding path.
fn corrected_and_defective(path: &str, interface: Interface, source: bool) {
    for (flavor, defective) in [("corrected", false), ("faulty", true)] {
        let target = target(&manifest(path, flavor));
        let report = assess(&target, flavor, &["0105"]);
        assert_eq!(report.metadata.interface, interface);
        assert_eq!(report.metadata.source_tree_sha256.is_some(), source);
        assert_eq!(
            report.instruction.as_ref().unwrap().as_str(),
            "record_adjusted"
        );
        assert_eq!((report.eligible.len(), report.omitted.len()), (3, 0));
        for property in [FOLLOWS, ADJUSTED] {
            let found = verdict(&report, property);
            if defective {
                assert_eq!(code(found), ReasonCode::ExpectationFailed, "{property}");
                assert!(matches!(found, Verdict::Violated { .. }));
            } else {
                assert_eq!(found, &Verdict::Held, "{property}");
            }
        }
        assert_eq!(verdict(&report, COMPLETES), &Verdict::Held);
        // Replay on a new session gives the same record.
        assert_eq!(
            report.to_json(),
            assess(&target, flavor, &["0105"]).to_json()
        );
    }
}

#[test]
fn source_path_reports_the_defect_and_the_correction() {
    corrected_and_defective("source", Interface::Manual, true);
}

#[test]
fn binary_path_reports_the_defect_and_the_correction() {
    corrected_and_defective("binary", Interface::CodamaIdl, false);
}

#[test]
fn no_idl_path_reports_the_defect_and_the_correction() {
    corrected_and_defective("noidl", Interface::Manual, false);
}

#[test]
fn the_finding_is_scoped_to_the_defective_instruction() {
    let target = target(&manifest("source", "faulty"));
    let plain = assess(&target, "faulty", &["0005"]);
    assert_eq!(verdict(&plain, FOLLOWS), &Verdict::Held);
    assert_eq!(
        code(verdict(&plain, ADJUSTED)),
        ReasonCode::CallSelectorMismatch
    );

    // An expected rejection is not a finding and not a pass.
    let zero = assess(&target, "faulty", &["0100"]);
    for property in [FOLLOWS, ADJUSTED] {
        assert_eq!(
            code(verdict(&zero, property)),
            ReasonCode::TransactionRejected
        );
    }
}

#[test]
fn a_missing_schema_never_inherits_a_named_check() {
    let declared = target(&manifest("source", "faulty"));
    let undeclared = target(&manifest("undeclared", "faulty"));
    let cases = [
        (&undeclared, vec!["0105"], "no interface is declared"),
        (
            &declared,
            vec!["0205"],
            "the instruction data does not select one declared instruction",
        ),
        (
            &declared,
            vec!["0105", "0105"],
            "the transaction does not call the program exactly once",
        ),
    ];
    for (target, calls, why) in cases {
        let report = assess(target, "faulty", &calls);
        assert_eq!(report.instruction, None, "{why}");
        assert_eq!(report.eligible.len(), 1, "{why}");
        assert_eq!(report.eligible[0].as_str(), COMPLETES);
        for omitted in &report.omitted {
            assert_eq!(omitted.reason.as_str(), why);
        }
        for property in [FOLLOWS, ADJUSTED] {
            let found = verdict(&report, property);
            assert!(matches!(found, Verdict::MissingEvidence { .. }), "{why}");
        }
        // Every registered property keeps a result.
        assert_eq!(report.report.results.len(), 3);
    }
}

#[test]
fn another_executable_or_an_incomplete_manifest_is_refused() {
    // The faulty build cannot be reported under the identity of the corrected one.
    let corrected = target(&manifest("source", "corrected"));
    let refused = run(&corrected, "faulty", &["0105"]).unwrap_err();
    assert!(
        refused.to_string().contains("another executable"),
        "{refused}"
    );

    let base = manifest("source", "corrected");
    let refusals = [
        ("/schema", json!("tokenscope.target.v1")),
        ("/schema_version", json!(2)),
        ("/artifact", Value::Null),
        ("/declaration/program_id", json!(SYSTEM)),
        (
            "/declaration/instructions/0/accounts/1/name",
            json!("issued"),
        ),
    ];
    for (pointer, value) in refusals {
        let mut other = base.clone();
        *other.pointer_mut(pointer).unwrap() = value;
        let bytes = other.to_string();
        assert!(
            OnboardedTarget::from_manifest(bytes.as_bytes()).is_err(),
            "{pointer}"
        );
    }
    let twice = base
        .to_string()
        .replacen("\"schema\"", "\"schema\":1,\"schema\"", 1);
    assert!(OnboardedTarget::from_manifest(twice.as_bytes()).is_err());
}
