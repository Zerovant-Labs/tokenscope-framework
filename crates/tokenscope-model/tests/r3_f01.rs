//! EXEC-1 and PROGRESS-1 against their frozen schemas and fixtures.

use serde_json::{Map, Value, json};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::*;
use tokenscope_model::r3::progress::*;
use tokenscope_model::r3::*;

const EXEC_SCHEMA: &str = include_str!("../../../contracts/r3/EXEC-1.json");
const EXEC_VALID: &str = include_str!("../../../fixtures/r3/EXEC-1/valid.json");
const EXEC_INVALID: &str = include_str!("../../../fixtures/r3/EXEC-1/invalid.json");
const PROGRESS_SCHEMA_TEXT: &str = include_str!("../../../contracts/r3/PROGRESS-1.json");
const PROGRESS_VALID: &str = include_str!("../../../fixtures/r3/PROGRESS-1/valid.json");
const PROGRESS_INVALID: &str = include_str!("../../../fixtures/r3/PROGRESS-1/invalid.json");
const CAMPAIGN_V1: &str = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn object(value: &Value) -> &Map<String, Value> {
    value.as_object().unwrap()
}

fn array(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn record(name: &str) -> ExecutionRecord {
    let envelope = &parse(EXEC_VALID)["records"][name];
    ExecutionEnvelope::from_json(&envelope.to_string())
        .unwrap()
        .body
}

fn handshake(name: &str) -> (RuntimeIdentityV2, BackendCapabilities) {
    match record(name) {
        ExecutionRecord::Handshake {
            identity,
            capabilities,
        } => (*identity, capabilities),
        other => panic!("{other:?}"),
    }
}

fn request(name: &str) -> ExecutionRequest {
    match record(name) {
        ExecutionRecord::Request(request) => *request,
        other => panic!("{other:?}"),
    }
}

fn observation(name: &str) -> ExecutionObservation {
    match record(name) {
        ExecutionRecord::Observation(observation) => *observation,
        other => panic!("{other:?}"),
    }
}

/// Apply `set` and `remove` of a negative case.
fn patched(base: &Value, case: &Value) -> Value {
    let mut out = base.clone();
    let split = |pointer: &str| {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        (parent.to_string(), key.to_string())
    };
    for (pointer, value) in case["set"].as_object().into_iter().flatten() {
        let (parent, key) = split(pointer);
        match out.pointer_mut(&parent).unwrap() {
            Value::Object(map) => {
                map.insert(key, value.clone());
            }
            Value::Array(items) => items[key.parse::<usize>().unwrap()] = value.clone(),
            other => panic!("{other}"),
        }
    }
    for pointer in case["remove"].as_array().into_iter().flatten() {
        let (parent, key) = split(text(pointer));
        match out.pointer_mut(&parent).unwrap() {
            Value::Object(map) => assert!(map.remove(&key).is_some()),
            Value::Array(items) => drop(items.remove(key.parse().unwrap())),
            other => panic!("{other}"),
        }
    }
    out
}

fn assert_refused(result: Result<(), ContractError>, case: &Value) {
    let error = result.expect_err(&case.to_string());
    assert_eq!(error.code(), text(&case["error"]), "{case}: {error}");
    if let Some(detail) = case["detail"].as_str() {
        assert!(error.to_string().contains(detail), "{case}: {error}");
    }
}

/// The JSON Schema keywords that the two contracts use, except `pattern`, which the Rust types own.
fn conforms(value: &Value, schema: &Value, root: &Value) -> Result<(), String> {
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
fn every_valid_execution_record_matches_type_and_schema_and_round_trips() {
    let schema = parse(EXEC_SCHEMA);
    let mut kinds = Vec::new();
    for (name, envelope) in object(&parse(EXEC_VALID)["records"]) {
        let read = ExecutionEnvelope::from_json(&envelope.to_string())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        conforms(envelope, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parse(&read.to_json()), *envelope, "{name}");
        assert_eq!(ExecutionEnvelope::from_json(&read.to_json()).unwrap(), read);
        kinds.push(envelope["body"]["kind"].clone());
    }
    for variant in array(&schema["properties"]["body"]["oneOf"]) {
        assert!(
            kinds.contains(&variant["properties"]["kind"]["const"]),
            "no fixture for {variant}"
        );
    }
    assert_eq!(
        schema["$defs"]["CapabilityId"]["enum"],
        json!(CapabilityId::ALL)
    );
}

#[test]
fn digests_agree_with_an_independent_implementation() {
    // The fixture digests were computed by a separate script from the rule in the contract.
    let digests = &parse(EXEC_VALID)["digests"];
    for name in ["handshake_local", "handshake_reference"] {
        let (identity, capabilities) = handshake(name);
        assert_eq!(
            identity.digest().as_str(),
            text(&digests[format!("{name}/identity")])
        );
        assert_eq!(
            capabilities.digest().as_str(),
            text(&digests[format!("{name}/capabilities")])
        );
    }
    for name in ["request_declared", "request_nonce_v0", "request_serialized"] {
        assert_eq!(request(name).digest().as_str(), text(&digests[name]));
    }
    let ExecutionRecord::Fixture(fixture) = record("fixture_synthetic") else {
        panic!("not a fixture")
    };
    assert_eq!(
        fixture.digest().as_str(),
        text(&digests["fixture_synthetic"])
    );
    let executed = observation("observation_executed");
    assert_eq!(
        executed.digest().as_str(),
        text(&digests["observation_executed"])
    );
    assert_eq!(executed.request_sha256.value().unwrap().as_str(), {
        text(&digests["request_declared"])
    });
}

#[test]
fn every_invalid_execution_record_is_refused_with_its_code() {
    let (valid, invalid) = (parse(EXEC_VALID), parse(EXEC_INVALID));
    for case in array(&invalid["cases"]) {
        let bad = patched(&valid["records"][text(&case["base"])], case);
        assert_refused(
            ExecutionEnvelope::from_json(&bad.to_string()).map(drop),
            case,
        );
    }
    for case in array(&invalid["raw"]) {
        assert_refused(
            ExecutionEnvelope::from_json(text(&case["text"])).map(drop),
            case,
        );
    }
    let long = " ".repeat(MAX_ENVELOPE_BYTES + 1);
    let error = ExecutionEnvelope::from_json(&long).unwrap_err();
    assert_eq!(error.code(), "too_large");
}

#[test]
fn a_backend_admits_only_requests_for_its_own_runtime_and_capabilities() {
    let (identity, capabilities) = handshake("handshake_local");
    assert_eq!(
        request("request_declared").admit(&identity, &capabilities),
        Ok(vec![CapabilityId::CpiPrivileges]),
        "a conditional capability is reported, not hidden"
    );
    let (reference, all) = handshake("handshake_reference");
    for name in ["request_nonce_v0", "request_serialized"] {
        assert_eq!(request(name).admit(&reference, &all), Ok(vec![]));
    }
    // One changed status is another capability set.
    let mut weaker = all.clone();
    weaker.0[6].status = CapabilityStatus::Conditional;
    weaker.0[6].reason = Some(SafeText::sanitize("Only on a fresh genesis."));
    assert_eq!(
        request("request_nonce_v0").admit(&reference, &weaker),
        Err(ContractError::CapabilityMismatch)
    );

    let (valid, invalid) = (parse(EXEC_VALID), parse(EXEC_INVALID));
    for case in array(&invalid["admission"]) {
        let base = &valid["records"][text(&case["request"])]["body"]["record"];
        let request: ExecutionRequest = serde_json::from_value(patched(base, case)).unwrap();
        let (identity, capabilities) = handshake(text(&case["handshake"]));
        assert_refused(request.admit(&identity, &capabilities).map(drop), case);
    }
}

#[test]
fn a_verdict_keeps_the_execution_outcome() {
    let failed = Outcome::of(OutcomeKind::ExecutionFailed);
    let violated = failed.with_verdict(OutcomeKind::InvariantViolated);
    assert_eq!(violated.effective(), OutcomeKind::ExecutionFailed);
    let compared = violated.with_verdict(OutcomeKind::NotComparable);
    assert_eq!(compared.effective(), OutcomeKind::ExecutionFailed);
}

#[test]
fn a_v1_runtime_key_never_establishes_a_v2_runtime() {
    let (known, _) = handshake("handshake_local");
    assert!(known.differences(&known).is_empty());
    let migrated = RuntimeIdentityV2::from_v1(known.runtime.clone());
    assert_ne!(migrated.key(), known.runtime.key());
    assert_ne!(migrated.key(), known.key());
    let unresolved = [
        "backend",
        "backend_version",
        "host_triple",
        "worker_sha256",
        "active_features",
        "builtins",
        "programs",
        "config_sha256",
    ];
    assert_eq!(migrated.differences(&known), unresolved);
    assert_eq!(
        migrated.differences(&migrated),
        unresolved,
        "two unknown values are not equal evidence"
    );
}

#[test]
fn escrow_v1_evidence_migrates_with_unknown_fields_left_unknown() {
    let campaign = parse(CAMPAIGN_V1);
    let traces: Vec<String> = array(&campaign["runs"])
        .iter()
        .filter(|run| run["trace"].is_object())
        .map(|run| run["trace"].to_string())
        .collect();
    let mut steps = 0;
    for source in &traces {
        let migrated = migrate_trace_v1(source).unwrap();
        assert_eq!(
            migrated.sidecar.source_sha256,
            Digest::of_bytes(source.as_bytes())
        );
        let v1 = parse(source);
        assert_eq!(migrated.observations.len(), array(&v1["steps"]).len());
        for (observation, step) in migrated.observations.iter().zip(array(&v1["steps"])) {
            steps += 1;
            assert_eq!(observation.request_sha256, Evidence::Unknown);
            assert_eq!(observation.validation, Evidence::Unknown);
            assert_eq!(observation.fee_lamports, Evidence::Unknown);
            assert_eq!(observation.nonce, Evidence::Unknown);
            let compute = observation.compute_units.value().unwrap().0;
            assert_eq!(Some(compute), step["compute_units"].as_u64());
            let expected = match text(&step["status"]["status"]) {
                "ok" => OutcomeKind::Executed,
                _ => OutcomeKind::ExecutionFailed,
            };
            assert_eq!(observation.outcome, Outcome::of(expected));
            assert_eq!(
                observation.accounts.value().is_some(),
                step["raw_before"].is_object() && step["raw_after"].is_object()
            );
        }
        let losses: Vec<&str> = migrated
            .sidecar
            .field_losses
            .iter()
            .map(Id::as_str)
            .collect();
        for field in ["fee_lamports", "nonce", "validation", "runtime.backend"] {
            assert!(losses.contains(&field), "{field} is a recorded loss");
        }
        let producer = Producer {
            name: Id::try_from("r3-f01-test").unwrap(),
            version: Id::try_from("1").unwrap(),
            revision: Evidence::Unknown,
        };
        let schema = parse(EXEC_SCHEMA);
        let records = migrated
            .observations
            .into_iter()
            .map(|o| ExecutionRecord::Observation(Box::new(o)))
            .chain([ExecutionRecord::Migration(migrated.sidecar)]);
        for record in records {
            let json = ExecutionEnvelope::new(producer.clone(), record).to_json();
            ExecutionEnvelope::from_json(&json).unwrap();
            conforms(&parse(&json), &schema, &schema).unwrap();
        }
    }
    assert!(steps > 0, "the saved escrow campaign has executed steps");
}

#[test]
fn migration_carries_raw_accounts_and_refuses_what_it_cannot_read() {
    let key = |byte| Key32::from_bytes([byte; 32]).to_string();
    let account = |byte: u8, lamports: u64, data: &str| {
        json!({"address": key(byte), "owner": key(9), "lamports": lamports, "executable": false,
               "data_hex": data, "data_len": data.len() / 2})
    };
    let snapshot = |accounts: Value| json!({"accounts": accounts, "total_lamports": 0});
    let campaign = parse(CAMPAIGN_V1);
    let mut trace = array(&campaign["runs"])
        .iter()
        .map(|run| run["trace"].clone())
        .find(|t| t["steps"].as_array().is_some_and(|s| !s.is_empty()))
        .unwrap();
    trace["steps"][0]["raw_before"] = snapshot(json!([account(2, 7, ""), account(1, 10, "00ff")]));
    trace["steps"][0]["raw_after"] = snapshot(json!([account(1, 4, "00ff"), account(3, 5, "")]));
    let migrated = migrate_trace_v1(&trace.to_string()).unwrap();
    let accounts = migrated.observations[0].accounts.value().unwrap();
    assert_eq!(accounts.len(), 3);
    let of = |byte| {
        accounts
            .iter()
            .find(|a| a.address.as_str() == key(byte))
            .unwrap()
    };
    assert_eq!(
        of(1).lamports_delta,
        Evidence::observed(DecimalI128(-6)),
        "both sides were recorded"
    );
    assert_eq!(
        of(1).before.value().unwrap().data_sha256,
        Digest::of_bytes(&[0, 255])
    );
    for unlisted in [of(2), of(3)] {
        assert_eq!(
            unlisted.lamports_delta,
            Evidence::Unknown,
            "an account that v1 did not list is not proof that it did not exist"
        );
    }

    let mut wrong_length = trace.clone();
    wrong_length["steps"][0]["raw_after"]["accounts"][0]["data_len"] = json!(3);
    let mut newer = trace;
    newer["schema_version"] = json!(2);
    assert_eq!(
        migrate_trace_v1(&wrong_length.to_string())
            .unwrap_err()
            .code(),
        "invalid"
    );
    assert_eq!(
        migrate_trace_v1(&newer.to_string()).unwrap_err().code(),
        "malformed"
    );
}

#[test]
fn progress_sequences_are_valid_and_match_the_schema() {
    let schema = parse(PROGRESS_SCHEMA_TEXT);
    for (name, sequence) in object(&parse(PROGRESS_VALID)["sequences"]) {
        let updates: Vec<ProgressUpdate> = array(sequence)
            .iter()
            .map(|update| {
                conforms(update, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
                let read = ProgressUpdate::from_json(&update.to_string()).unwrap();
                assert_eq!(parse(&read.to_json()), *update);
                read
            })
            .collect();
        for pair in updates.windows(2) {
            pair[0]
                .check_next(&pair[1])
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}

#[test]
fn invalid_progress_and_every_forbidden_transition_are_refused() {
    let invalid = parse(PROGRESS_INVALID);
    for case in array(&invalid["cases"]) {
        let bad = patched(&invalid["bases"][text(&case["base"])], case);
        assert_refused(ProgressUpdate::from_json(&bad.to_string()).map(drop), case);
    }
    for case in array(&invalid["next"]) {
        let read = |key: &str| ProgressUpdate::from_json(&case[key].to_string()).unwrap();
        assert_refused(read("first").check_next(&read("next")), case);
    }
    // The contract's table and its complement decide every ordered pair of states.
    let edges = &parse(PROGRESS_SCHEMA_TEXT)["x-transitions"];
    let forbidden = array(&invalid["transitions"]);
    for from in OperationState::ALL {
        for to in OperationState::ALL.into_iter().filter(|to| *to != from) {
            let (a, b) = (json!(from), json!(to));
            let permitted = array(&edges[text(&a)]).contains(&b);
            let refused = forbidden.iter().find(|t| t["from"] == a && t["to"] == b);
            assert_eq!(permitted, refused.is_none(), "{a} to {b}");
            match refused {
                Some(case) => assert_refused(from.transition(to).map(drop), case),
                None => assert_eq!(from.transition(to), Ok(to)),
            }
        }
        assert!(!from.is_terminal() || array(&edges[text(&json!(from))]).is_empty());
    }
}

#[test]
fn wire_values_are_strict() {
    for bytes in [[0u8; 32], [255; 32], {
        let mut b = [0; 32];
        b[31] = 1;
        b
    }] {
        let key = Key32::from_bytes(bytes);
        assert_eq!(key.to_bytes(), bytes);
        assert_eq!(Key32::try_from(key.as_str()), Ok(key.clone()));
    }
    assert_eq!(Key32::from_bytes([0; 32]).as_str(), "1".repeat(32));
    // 31 and 33 bytes, an excluded letter, and an overflow of 32 bytes.
    for bad in [
        "1".repeat(31),
        "1".repeat(33),
        "0".repeat(32),
        "z".repeat(44),
    ] {
        assert!(Key32::try_from(bad.as_str()).is_err(), "{bad}");
    }
    assert_eq!(
        SafeText::sanitize("a\u{1b}[31m\u{202e}b").as_str(),
        "a\\u{1b}[31m?b"
    );
    assert_eq!(SafeText::sanitize("").as_str(), "unspecified");
    assert_eq!(SafeText::sanitize(&"x".repeat(9_999)).as_str().len(), 512);
    // Framing keeps ["ab", "c"] and ["a", "bc"] apart.
    assert_ne!(
        Digest::framed(&[b"ab", b"c"]),
        Digest::framed(&[b"a", b"bc"])
    );
}

#[test]
fn the_limits_presets_are_valid() {
    ExecutionLimits::local(1_400_000).validate().unwrap();
    ExecutionLimits::reference(1_400_000).validate().unwrap();
    assert!(ExecutionLimits::local(0).validate().is_err());
}

#[test]
fn the_frozen_contract_digests_are_current() {
    // One line per file in path order: path NUL length NUL sha256 LF.
    let manifest = |name: &str, contract: &str, invalid: &str, valid: &str| {
        let lines: String = [
            (format!("contracts/r3/{name}.json"), contract),
            (format!("fixtures/r3/{name}/invalid.json"), invalid),
            (format!("fixtures/r3/{name}/valid.json"), valid),
        ]
        .iter()
        .map(|(path, bytes)| {
            let sha = Digest::of_bytes(bytes.as_bytes());
            format!("{path}\0{}\0{sha}\n", bytes.len())
        })
        .collect();
        Digest::of_bytes(lines.as_bytes())
    };
    assert_eq!(
        manifest("EXEC-1", EXEC_SCHEMA, EXEC_INVALID, EXEC_VALID).as_str(),
        EXEC_1_SHA256
    );
    assert_eq!(
        manifest(
            "PROGRESS-1",
            PROGRESS_SCHEMA_TEXT,
            PROGRESS_INVALID,
            PROGRESS_VALID
        )
        .as_str(),
        PROGRESS_1_SHA256
    );
}
