//! PROPERTY-1 against its frozen schema and fixtures, and against the real escrow programs.

use std::collections::BTreeMap;

use serde_json::{Map, Value as Json, json};
use tokenscope_adapter::generic_checks::evaluate_batch_evidence;
use tokenscope_adapter::r3::properties::*;
use tokenscope_adapter::{
    ConfigError, GenericBatchOutput, GenericBatchSpec, GenericSbfAdapter, default_program_dir,
    parse_strict_config,
};
use tokenscope_model::RequiredPropertyOutcome;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::*;
use tokenscope_model::r3::{Digest, Id, Key32, SafeText};

const SCHEMA: &str = include_str!("../../../contracts/r3/PROPERTY-1.json");
const VALID: &str = include_str!("../../../fixtures/r3/PROPERTY-1/valid.json");
const INVALID: &str = include_str!("../../../fixtures/r3/PROPERTY-1/invalid.json");
const EXEC_VALID: &str = include_str!("../../../fixtures/r3/EXEC-1/valid.json");

fn parse(text: &str) -> Json {
    serde_json::from_str(text).unwrap()
}

fn object(value: &Json) -> &Map<String, Json> {
    value.as_object().unwrap()
}

fn array(value: &Json) -> &Vec<Json> {
    value.as_array().unwrap()
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap()
}

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn record(name: &str) -> Json {
    parse(VALID)["records"][name].clone()
}

fn preset(name: &str) -> PropertyPreset {
    PropertyPreset::from_json(record(name).to_string().as_bytes()).unwrap()
}

fn adapters() -> InstalledAdapters {
    InstalledAdapters::from_json(record("adapters").to_string().as_bytes()).unwrap()
}

/// Read a document of any kind and return its canonical form.
fn read(document: &Json) -> Result<Json, ConfigError> {
    let bytes = document.to_string();
    let bytes = bytes.as_bytes();
    let value = match document["kind"].as_str() {
        Some("report") => serde_json::to_value(PropertyReport::from_json(bytes)?),
        Some("adapters") if document.get("installations").is_some() => {
            serde_json::to_value(InstalledAdapters::from_json(bytes)?)
        }
        _ => serde_json::to_value(PropertyPreset::from_json(bytes)?),
    };
    Ok(value.unwrap())
}

fn capabilities(reported: &Json) -> Option<BackendCapabilities> {
    let reported = object(reported);
    (!reported.is_empty()).then(|| {
        let all = CapabilityId::ALL.map(|id| {
            let status = match reported.get(&id.wire_name()) {
                Some(status) => serde_json::from_value(status.clone()).unwrap(),
                None => CapabilityStatus::Unavailable,
            };
            Capability {
                id,
                status,
                reason: (status != CapabilityStatus::Supported)
                    .then(|| SafeText::sanitize("fixture reason")),
            }
        });
        BackendCapabilities(all.to_vec())
    })
}

fn scope() -> EvidenceScope {
    EvidenceScope {
        target_sha256: Digest::of_bytes(b"target"),
        adapter: id("fixture"),
        adapter_version: id("1"),
        runtime_sha256: Evidence::Unknown,
        fixture_sha256: Evidence::Unknown,
        observation_sha256: Evidence::Unknown,
    }
}

fn context(case: &Json) -> AssessmentContext {
    let mut state = ObservedState::default();
    for (field, evidence) in object(&case["fields"]) {
        state.set(field, serde_json::from_value(evidence.clone()).unwrap());
    }
    AssessmentContext {
        scope: scope(),
        step: case["step"].as_str().map(str::to_string),
        capabilities: capabilities(&case["capabilities"]),
        outcome: match &case["outcome"] {
            Json::Null => Evidence::Missing,
            kind => Evidence::observed(serde_json::from_value(kind.clone()).unwrap()),
        },
        failure: None,
        state,
        limitations: Vec::new(),
    }
}

/// Apply `set` and `remove` of a negative case.
fn patched(base: &Json, case: &Json) -> Json {
    let mut out = base.clone();
    let split = |pointer: &str| {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        (parent.to_string(), key.to_string())
    };
    for (pointer, value) in case["set"].as_object().into_iter().flatten() {
        let (parent, key) = split(pointer);
        match out.pointer_mut(&parent).unwrap() {
            Json::Object(map) => {
                map.insert(key, value.clone());
            }
            Json::Array(items) => items[key.parse::<usize>().unwrap()] = value.clone(),
            other => panic!("{other}"),
        }
    }
    for pointer in case["remove"].as_array().into_iter().flatten() {
        let (parent, key) = split(text(pointer));
        match out.pointer_mut(&parent).unwrap() {
            Json::Object(map) => assert!(map.remove(&key).is_some()),
            Json::Array(items) => drop(items.remove(key.parse().unwrap())),
            other => panic!("{other}"),
        }
    }
    out
}

/// The JSON Schema keywords that the contract uses, except `pattern`, which the Rust types own.
fn conforms(value: &Json, schema: &Json, root: &Json) -> Result<(), String> {
    for (keyword, rule) in object(schema) {
        let holds = match keyword.as_str() {
            "$ref" => {
                let target = root
                    .pointer(text(rule).strip_prefix('#').unwrap())
                    .ok_or_else(|| format!("no {rule}"))?;
                conforms(value, target, root)?;
                true
            }
            "oneOf" => {
                let matching = array(rule)
                    .iter()
                    .filter(|s| conforms(value, s, root).is_ok());
                matching.count() == 1
            }
            "const" => value == rule,
            "enum" => array(rule).contains(value),
            "type" => match text(rule) {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "integer" => value.is_u64(),
                "boolean" => value.is_boolean(),
                "null" => value.is_null(),
                other => panic!("type {other}"),
            },
            "required" => array(rule).iter().all(|k| value.get(text(k)).is_some()),
            "properties" => {
                for (key, inner) in object(rule) {
                    if let Some(found) = value.get(key) {
                        conforms(found, inner, root).map_err(|e| format!("{key}: {e}"))?;
                    }
                }
                true
            }
            "additionalProperties" => {
                for (key, found) in value.as_object().into_iter().flatten() {
                    if schema["properties"].get(key).is_none() {
                        if rule == &json!(false) {
                            return Err(format!("unexpected {key}"));
                        }
                        conforms(found, rule, root)?;
                    }
                }
                true
            }
            "items" => {
                for item in value.as_array().into_iter().flatten() {
                    conforms(item, rule, root)?;
                }
                true
            }
            "minItems" => value.as_array().unwrap().len() as u64 >= rule.as_u64().unwrap(),
            "maxItems" => value.as_array().unwrap().len() as u64 <= rule.as_u64().unwrap(),
            "minimum" => value.as_u64() >= rule.as_u64(),
            "maximum" => value.as_u64() <= rule.as_u64(),
            "pattern" | "description" | "title" | "$schema" | "$defs" => true,
            other if other.starts_with("x-") => true,
            other => panic!("the test does not know the keyword {other}"),
        };
        if !holds {
            return Err(format!("{keyword} {rule} refuses {value}"));
        }
    }
    Ok(())
}

#[test]
fn every_valid_record_matches_type_and_schema_and_round_trips() {
    let schema = parse(SCHEMA);
    for (name, document) in object(&parse(VALID)["records"]) {
        conforms(document, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&read(document).unwrap(), document, "{name}");
    }
}

#[test]
fn every_invalid_record_is_refused_at_its_location() {
    let valid = parse(VALID);
    for case in array(&parse(INVALID)["cases"]) {
        let base = &valid["records"][text(&case["base"])];
        let error = read(&patched(base, case)).expect_err(text(&case["name"]));
        let first = &error.diagnostics[0];
        assert_eq!(first.kind.code(), text(&case["error"]), "{case}: {error}");
        assert_eq!(first.path, text(&case["path"]), "{case}: {error}");
    }
}

#[test]
fn unbounded_or_ambiguous_bytes_are_refused() {
    let document = record("escrow").to_string();
    let twice = document.replacen("\"id\"", "\"id\":\"other\",\"id\"", 1);
    let error = PropertyPreset::from_json(twice.as_bytes()).unwrap_err();
    assert_eq!(error.diagnostics[0].kind.code(), "duplicate_key", "{error}");
    let long = format!("{document}{}", " ".repeat(MAX_DOCUMENT_BYTES));
    let error = PropertyPreset::from_json(long.as_bytes()).unwrap_err();
    assert_eq!(error.diagnostics[0].kind.code(), "too_large");
    let nested = "[".repeat(100_000);
    let error = PropertyPreset::from_json(nested.as_bytes()).unwrap_err();
    assert_eq!(error.diagnostics[0].kind.code(), "syntax");
}

#[test]
fn every_evaluation_has_the_exact_verdict() {
    let schema = parse(SCHEMA);
    let valid = parse(VALID);
    let mut codes = Vec::new();
    for case in array(&valid["evaluations"]) {
        let preset = preset(text(&case["preset"]));
        let property = preset
            .properties
            .iter()
            .find(|p| p.descriptor.id.as_str() == text(&case["property"]))
            .unwrap();
        let result = property.evaluate(&context(case));
        let json = serde_json::to_value(&result).unwrap();
        conforms(&json, &json!({"$ref": "#/$defs/Result"}), &schema)
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        let verdict = &json["verdict"];
        assert_eq!(verdict["status"], case["status"], "{case}: {json}");
        assert_eq!(verdict["reason"]["code"], case["code"], "{case}: {json}");
        assert_eq!(verdict["reason"]["at"], case["at"], "{case}: {json}");
        assert_eq!(json["confidence"], case["confidence"], "{case}: {json}");
        assert_eq!(result.reads.len(), property.descriptor.needs.len());
        codes.push(case["code"].clone());
    }
    for code in array(&schema["$defs"]["Reason"]["properties"]["code"]["enum"]) {
        assert!(codes.contains(code), "no evaluation reaches {code}");
    }
}

fn registry() -> PropertyRegistry {
    let mut registry = PropertyRegistry::default();
    registry.add_preset(preset("escrow"), &adapters()).unwrap();
    registry.add_preset(preset("state"), &adapters()).unwrap();
    registry
}

#[test]
fn a_repeated_preset_gives_an_identical_report() {
    let valid = parse(VALID);
    let context = context(&valid["evaluations"][0]);
    let report = registry().assess(&context);
    let mut reversed = PropertyRegistry::default();
    reversed.add_preset(preset("state"), &adapters()).unwrap();
    reversed.add_preset(preset("escrow"), &adapters()).unwrap();
    assert_eq!(reversed.assess(&context), report);
    assert_eq!(reversed.assess(&context).digest(), report.digest());

    // Every property is listed, and only the two with evidence are decided.
    assert_eq!(report.results.len(), registry().descriptors().count());
    let decided = report.results.iter().filter(|r| r.verdict.is_decided());
    assert_eq!(decided.count(), 2);
    assert_eq!(
        serde_json::to_value(&report).unwrap(),
        valid["records"]["report"],
        "{}",
        report.to_json()
    );

    // Another definition under the same identifier has another identity.
    let mut changed = record("escrow");
    changed["properties"][0]["descriptor"]["severity"]["impact"] = json!("low");
    let changed = PropertyPreset::from_json(changed.to_string().as_bytes()).unwrap();
    assert_ne!(
        changed.properties[0].digest(),
        preset("escrow").properties[0].digest()
    );
    let mut other = PropertyRegistry::default();
    other.add_preset(changed, &adapters()).unwrap();
    other.add_preset(preset("state"), &adapters()).unwrap();
    assert_ne!(other.digest(), registry().digest());
}

#[test]
fn an_adapter_needs_a_reviewed_installation() {
    let mut registry = PropertyRegistry::default();
    let refused = registry
        .add_preset(preset("state"), &InstalledAdapters::none())
        .unwrap_err();
    assert_eq!(refused.diagnostics[0].path, "/properties/0/check");
    assert_eq!(
        registry.descriptors().count(),
        0,
        "a refused preset adds nothing"
    );

    let mut replaced = record("adapters");
    replaced["installations"][0]["executable_sha256"] = json!("ee".repeat(32));
    let replaced = InstalledAdapters::from_json(replaced.to_string().as_bytes()).unwrap();
    assert!(registry.add_preset(preset("state"), &replaced).is_err());

    registry.add_preset(preset("state"), &adapters()).unwrap();
    let again = registry.add_preset(preset("state"), &adapters());
    assert_eq!(again.unwrap_err().diagnostics[0].kind.code(), "ambiguous");
}

#[test]
fn reviewed_code_cannot_skip_the_evidence_gate() {
    struct Careless(PropertyDescriptor);
    impl SecurityProperty for Careless {
        fn descriptor(&self) -> &PropertyDescriptor {
            &self.0
        }
        fn definition_sha256(&self) -> Digest {
            Digest::of_bytes(b"careless")
        }
        fn applicability(&self, _: &AssessmentContext) -> Applicability {
            Ok(())
        }
        fn decide(&self, _: &AssessmentContext) -> Verdict {
            Verdict::Held
        }
    }
    let descriptor = preset("escrow").properties[1].descriptor.clone();
    let mut case = parse(VALID)["evaluations"][7].clone();
    let mut registry = PropertyRegistry::default();
    registry
        .register(Box::new(Careless(descriptor.clone())))
        .unwrap();
    assert_eq!(
        registry.assess(&context(&case)).results[0].verdict,
        Verdict::Held
    );
    case["fields"] = json!({});
    let result = registry.assess(&context(&case)).results.remove(0);
    assert!(matches!(result.verdict, Verdict::MissingEvidence { .. }));

    let blind = PropertyDescriptor {
        needs: Vec::new(),
        ..descriptor
    };
    let error = PropertyRegistry::default().register(Box::new(Careless(blind)));
    assert_eq!(error.unwrap_err().diagnostics[0].path, "/needs");
}

#[test]
fn undecided_verdicts_stay_undecided_in_the_v1_ledger() {
    let reason = Reason::new(ReasonCode::NotObserved, "no observer", None);
    let of = |verdict: Verdict| RequiredPropertyOutcome::from(&verdict);
    assert_eq!(of(Verdict::Held), RequiredPropertyOutcome::Held);
    let missing = of(Verdict::MissingEvidence { reason });
    assert_eq!(
        missing,
        RequiredPropertyOutcome::Unknown {
            reason: "missing_evidence: no observer".into()
        }
    );
}

/// Execute an example batch on the real program.
fn batch(
    example: &str,
    edit: impl Fn(&mut GenericBatchSpec),
) -> (GenericBatchSpec, GenericBatchOutput) {
    let mut spec = parse_strict_config(example.as_bytes()).unwrap();
    let program = spec.config.elf_path.file_name().unwrap().to_owned();
    spec.config.elf_path = default_program_dir().join(program);
    edit(&mut spec);
    let output = GenericSbfAdapter::new(spec.clone())
        .execute_batch()
        .unwrap();
    (spec, output)
}

fn restated(spec: &GenericBatchSpec, unit: &str) -> PropertyDefinition {
    PropertyDefinition::from_check(&spec.checks[0], id("1"), &id(unit)).unwrap()
}

fn step(spec: &GenericBatchSpec, output: &GenericBatchOutput, index: usize) -> AssessmentContext {
    AssessmentContext::from_batch_step(Digest::of_bytes(b"elf"), spec, output, index).unwrap()
}

const VULNERABLE: &str = include_str!("../../../examples/generic-sbf/escrow-vulnerable.json");
const CORRECTED: &str = include_str!("../../../examples/generic-sbf/escrow-corrected.json");
const FAULTY_SHARES: &str = include_str!("../../../examples/generic-sbf/share-ledger-faulty.json");

#[test]
fn a_restated_check_agrees_with_v1_on_real_programs() {
    let overdraw = |spec: &mut GenericBatchSpec| {
        spec.calls[0].data_hex = "01ffffffff00000000".into();
    };
    let keep = |_: &mut GenericBatchSpec| {};
    let examples = [
        (batch(VULNERABLE, keep), "mint", "violated"),
        (batch(CORRECTED, keep), "mint", "held"),
        (batch(CORRECTED, overdraw), "mint", "violated"),
        (batch(FAULTY_SHARES, keep), "fixture_shares", "violated"),
    ];
    for ((spec, output), unit, expected) in examples {
        let ledger = evaluate_batch_evidence(&spec, &output).unwrap();
        for (index, v1) in ledger.records.iter().enumerate() {
            let result = restated(&spec, unit).evaluate(&step(&spec, &output, index));
            let v2 = RequiredPropertyOutcome::from(&result.verdict);
            assert_eq!(
                std::mem::discriminant(&v2),
                std::mem::discriminant(&v1.outcome),
                "{index}: {result:?} against {v1:?}"
            );
        }
        let last = step(&spec, &output, spec.calls.len() - 1);
        let result = serde_json::to_value(restated(&spec, unit).evaluate(&last)).unwrap();
        assert_eq!(result["verdict"]["status"], expected, "{result}");
    }
}

#[test]
fn an_unrecorded_quantity_is_missing_where_v1_reads_zero() {
    let (mut spec, output) = batch(CORRECTED, |_| {});
    // Nothing watches this account, so v1 takes 0 == 0 for a pass.
    let check = &mut spec.checks[0];
    for quantity in [&mut check.left, &mut check.right] {
        quantity.as_mut().unwrap().account = "unwatched".into();
    }
    let v1 = evaluate_batch_evidence(&spec, &output).unwrap();
    assert_eq!(v1.records[0].outcome, RequiredPropertyOutcome::Held);
    let result = restated(&spec, "mint").evaluate(&step(&spec, &output, 0));
    assert!(
        matches!(result.verdict, Verdict::MissingEvidence { .. }),
        "{result:?}"
    );

    let mut stopped = output;
    stopped.steps.clear();
    let result = restated(&spec, "mint").evaluate(&step(&spec, &stopped, 0));
    assert!(
        matches!(result.verdict, Verdict::MissingEvidence { .. }),
        "{result:?}"
    );
}

#[test]
fn an_exec_observation_is_bound_to_its_request() {
    let body = |name: &str| parse(EXEC_VALID)["records"][name].to_string();
    let open = |name: &str| ExecutionEnvelope::from_json(&body(name)).unwrap().body;
    let ExecutionRecord::Request(mut request) = open("request_declared") else {
        panic!()
    };
    let ExecutionRecord::Observation(mut observation) = open("observation_executed") else {
        panic!()
    };
    let ExecutionRecord::Handshake { capabilities, .. } = open("handshake_local") else {
        panic!()
    };
    request.capabilities_sha256 = capabilities.digest();
    observation.runtime_sha256 = request.runtime_sha256.clone();
    observation.request_sha256 = Evidence::observed(request.digest());
    let account = observation.accounts.value().unwrap()[0].clone();
    let labels = BTreeMap::from([
        (id("first"), account.address.clone()),
        (id("elsewhere"), Key32::from_bytes([9; 32])),
    ]);
    let context = AssessmentContext::from_execution(
        scope(),
        &request,
        &observation,
        capabilities.clone(),
        &labels,
    )
    .unwrap();
    assert_eq!(
        context.state.get("execution.succeeded"),
        Evidence::observed(Value::Boolean { value: true })
    );
    let Evidence::Observed {
        value: Value::Integer { value, unit },
    } = context.state.get("account.first.lamports.delta")
    else {
        panic!("{:?}", context.state)
    };
    assert_eq!(Some(&value), account.lamports_delta.value());
    assert_eq!(unit.as_str(), "lamports");
    // A labelled account that the observation does not mention is missing, not zero.
    assert_eq!(
        context.state.get("account.elsewhere.lamports.delta"),
        Evidence::Missing
    );
    assert_eq!(
        context.scope.observation_sha256,
        Evidence::observed(observation.digest())
    );

    let refused = |request: &ExecutionRequest, capabilities: &BackendCapabilities| {
        AssessmentContext::from_execution(
            scope(),
            request,
            &observation,
            capabilities.clone(),
            &labels,
        )
        .unwrap_err()
        .code()
    };
    let mut other = request.clone();
    other.case_id = id("another-case");
    assert_eq!(refused(&other, &capabilities), "invalid");
    let mut fewer = capabilities.clone();
    fewer.0[0].status = CapabilityStatus::Unavailable;
    fewer.0[0].reason = Some(SafeText::sanitize("off"));
    assert_eq!(refused(&request, &fewer), "capability_mismatch");
}

#[test]
fn a_backend_failure_keeps_its_reason() {
    let ExecutionRecord::Failure(error) =
        ExecutionEnvelope::from_json(&parse(EXEC_VALID)["records"]["failure_setup"].to_string())
            .unwrap()
            .body
    else {
        panic!()
    };
    let report = registry().assess(&AssessmentContext::from_failure(scope(), &error));
    for result in &report.results {
        match &result.verdict {
            Verdict::SetupError { reason } => assert_eq!(reason.detail, error.reason),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn two_values_for_one_field_are_unknown() {
    let mut state = ObservedState::default();
    let value = |v| Evidence::observed(Value::Boolean { value: v });
    state.set("x", value(true));
    state.set("x", value(true));
    assert_eq!(state.get("x"), value(true));
    state.set("x", value(false));
    state.set("x", value(true));
    assert_eq!(state.get("x"), Evidence::Unknown);
}

/// The manifest digest rule shared by the R3 contracts.
#[test]
fn the_manifest_digest_is_frozen() {
    let files = [
        ("contracts/r3/PROPERTY-1.json", SCHEMA),
        ("fixtures/r3/PROPERTY-1/invalid.json", INVALID),
        ("fixtures/r3/PROPERTY-1/valid.json", VALID),
    ];
    let lines: String = files
        .iter()
        .map(|(path, text)| {
            format!(
                "{path}\0{}\0{}\n",
                text.len(),
                Digest::of_bytes(text.as_bytes())
            )
        })
        .collect();
    assert_eq!(
        Digest::of_bytes(lines.as_bytes()).as_str(),
        PROPERTY_1_SHA256
    );
}
