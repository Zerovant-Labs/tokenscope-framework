//! R3 F19: TOKEN-1, the pinned inventory, the legacy lifecycle and the compatibility disposition.

use std::sync::Mutex;

use serde_json::{Value, json};
use tokenscope_executor::r3::{progress::Discard, token_inventory::*};
use tokenscope_model::r3::{
    Id,
    progress::{OperationKind, OperationState, ProgressSink, ProgressUpdate},
};

const SCHEMA: &str = include_str!("../../../contracts/r3/TOKEN-1.json");
const VALID: &str = include_str!("../../../fixtures/r3/TOKEN-1/valid.json");
const INVALID: &str = include_str!("../../../fixtures/r3/TOKEN-1/invalid.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn record() -> TokenReport {
    TokenReport::from_json(&parse(VALID)["record"].to_string()).unwrap()
}

fn assess_again(subject: TokenProfile, checks: Vec<Check>) -> TokenReport {
    let record = record();
    TokenReport::new(record.producer.revision, record.scope, subject, checks).unwrap()
}

#[derive(Default)]
struct Sink(Mutex<Vec<ProgressUpdate>>);

impl ProgressSink for Sink {
    fn emit(&self, event: ProgressUpdate) {
        self.0.lock().unwrap().push(event);
    }
}

#[test]
fn inventory_is_extracted_from_the_pinned_interface() {
    let entries = inventory();
    assert_eq!(entries.len(), 29);
    assert!(
        entries
            .iter()
            .enumerate()
            .all(|(at, e)| usize::from(e.id) == at)
    );
    assert_eq!(entries[0].support, Support::Reserved);
    let unsupported: Vec<u16> = entries
        .iter()
        .filter(|e| e.support == Support::Unsupported)
        .map(|e| e.id)
        .collect();
    assert_eq!(unsupported, [4, 5, 16, 17, 24, 28]);
    let requires: Vec<(u16, &[u16])> = entries
        .iter()
        .filter(|e| !e.requires.is_empty())
        .map(|e| (e.id, e.requires.as_slice()))
        .collect();
    assert_eq!(
        requires,
        [(1, &[2u16][..]), (9, &[7, 13]), (14, &[15]), (26, &[27])]
    );
    let text = serde_json::to_value(&entries).unwrap();
    assert_eq!(text, parse(VALID)["record"]["inventory"]);
}

#[test]
fn the_owned_lifecycle_holds_on_both_programs() {
    let sink = Sink::default();
    let checks = lifecycle_checks(&sink).unwrap();
    for check in &checks {
        assert_ne!(check.outcome, Outcome::Violated, "{check:#?}");
    }
    let requirements: std::collections::BTreeSet<&str> =
        checks.iter().map(|c| c.requirement.as_str()).collect();
    assert_eq!(requirements.len(), 10);
    // The retained evidence is exactly the frozen one.
    assert_eq!(checks, record().checks);

    let updates = sink.0.into_inner().unwrap();
    assert!(
        updates
            .iter()
            .all(|u| u.kind == OperationKind::Compatibility)
    );
    assert_eq!(updates.last().unwrap().state, OperationState::Completed);
}

#[test]
fn four_profiles_compare() {
    let record = record();
    let profiles = parse(VALID)["profiles"].clone();
    let mut seen = Vec::new();
    for profile in profiles.as_array().unwrap() {
        let subject: TokenProfile = serde_json::from_value(profile["subject"].clone()).unwrap();
        let report = assess_again(subject, record.checks.clone());
        let json = parse(&report.to_json());
        assert_eq!(json["disposition"], profile["disposition"], "{profile}");
        assert_eq!(json["reasons"], profile["reasons"], "{profile}");
        assert_eq!(TokenReport::from_json(&report.to_json()).unwrap(), report);
        seen.push(report.disposition);
    }
    for disposition in [
        Disposition::Compatible,
        Disposition::Incompatible,
        Disposition::Indeterminate,
        Disposition::OutOfScope,
    ] {
        assert!(seen.contains(&disposition), "{disposition:?}");
    }
}

#[test]
fn a_failed_relation_or_control_is_never_a_pass() {
    let record = record();
    let at = record
        .checks
        .iter()
        .position(|c| c.id.as_str() == "R3-P4-01.03.spl_token")
        .unwrap();
    type Break = fn(&mut Check);
    let breaks: [Break; 3] = [
        |c| c.observations[1].observed = c.observations[2].observed.clone(),
        |c| c.control.observed = c.observations[0].observed.clone(),
        |c| c.observations.clear(),
    ];
    for tamper in breaks {
        let mut checks = record.checks.clone();
        tamper(&mut checks[at]);
        // A stored outcome that the values do not support is refused.
        assert!(
            TokenReport::new(
                Id::try_from("test").unwrap(),
                record.scope.clone(),
                record.subject.clone(),
                checks.clone(),
            )
            .is_err()
        );
        checks[at].outcome = checks[at].derived_outcome();
        assert_eq!(checks[at].outcome, Outcome::Violated);
        let report = assess_again(record.subject.clone(), checks);
        assert_eq!(report.disposition, Disposition::Incompatible);
    }
    // Missing evidence is not a pass either.
    let mut checks = record.checks.clone();
    checks.remove(at);
    let report = assess_again(record.subject.clone(), checks);
    assert_eq!(report.disposition, Disposition::Indeterminate);
}

#[test]
fn the_reader_refuses_invalid_records() {
    let cases = parse(INVALID)["cases"].clone();
    for case in cases.as_array().unwrap() {
        let mut document = parse(VALID)["record"].clone();
        for (pointer, value) in case["set"].as_object().unwrap() {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            match document.pointer_mut(parent).unwrap() {
                Value::Array(items) => items[key.parse::<usize>().unwrap()] = value.clone(),
                object => object[key] = value.clone(),
            }
        }
        for pointer in case["remove"].as_array().unwrap() {
            let (parent, key) = pointer.as_str().unwrap().rsplit_once('/').unwrap();
            let parent = document.pointer_mut(parent).unwrap();
            parent.as_object_mut().unwrap().remove(key).unwrap();
        }
        let error = TokenReport::from_json(&document.to_string()).unwrap_err();
        assert_eq!(
            json!(error.code()),
            case["error"],
            "{}: {error}",
            case["name"]
        );
    }

    let text = record().to_json();
    let duplicate = text.replacen('{', "{\"schema\":\"tokenscope.compatibility.v2\",", 1);
    let float = text.replace("\"schema_version\":2", "\"schema_version\":2.0");
    let long = " ".repeat(MAX_TOKEN_BYTES) + &text;
    for (text, code) in [
        (duplicate, "malformed"),
        (float, "malformed"),
        (long, "too_large"),
    ] {
        assert_eq!(TokenReport::from_json(&text).unwrap_err().code(), code);
    }
}

/// The keywords that TOKEN-1 uses. Patterns and integer bounds are left to the reader.
fn conforms(value: &Value, schema: &Value, root: &Value) -> Result<(), String> {
    for (keyword, rule) in schema.as_object().unwrap() {
        let holds = match keyword.as_str() {
            "$ref" => {
                let pointer = rule.as_str().unwrap().strip_prefix('#').unwrap();
                conforms(value, root.pointer(pointer).unwrap(), root)?;
                true
            }
            "oneOf" => {
                let choices = rule.as_array().unwrap().iter();
                choices.filter(|s| conforms(value, s, root).is_ok()).count() == 1
            }
            "const" => value == rule,
            "enum" => rule.as_array().unwrap().contains(value),
            "type" => match rule.as_str().unwrap() {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "integer" => value.is_u64(),
                "null" => value.is_null(),
                other => panic!("type {other}"),
            },
            "required" => rule
                .as_array()
                .unwrap()
                .iter()
                .all(|k| value.get(k.as_str().unwrap()).is_some()),
            "properties" => {
                for (key, inner) in rule.as_object().unwrap() {
                    if let Some(found) = value.get(key) {
                        conforms(found, inner, root).map_err(|e| format!("{key}: {e}"))?;
                    }
                }
                true
            }
            "additionalProperties" => value
                .as_object()
                .into_iter()
                .flat_map(|o| o.keys())
                .all(|k| schema["properties"].get(k).is_some()),
            "items" => {
                for item in value.as_array().into_iter().flatten() {
                    conforms(item, rule, root)?;
                }
                true
            }
            _ => true,
        };
        if !holds {
            return Err(format!("{keyword} {rule} refuses {value}"));
        }
    }
    Ok(())
}

#[test]
fn records_conform_to_the_frozen_schema() {
    let schema = parse(SCHEMA);
    let mut record = parse(VALID)["record"].clone();
    conforms(&record, &schema, &schema).unwrap();
    record["checks"][0]["outcome"] = json!("passed");
    assert!(conforms(&record, &schema, &schema).is_err());
}

/// The record example of `docs/r3/f19.md`.
#[test]
fn the_documented_example_holds() {
    let report = TokenReport::new(
        Id::try_from("local").unwrap(),
        TokenScope {
            programs: vec![TokenProgram::SplToken],
            extensions: vec![],
            operations: vec![Operation::Transfer, Operation::Close],
        },
        TokenProfile {
            program: TokenProgram::SplToken,
            extensions: vec![],
            operations: vec![Operation::Transfer],
        },
        lifecycle_checks(&Discard).unwrap(),
    )
    .unwrap();
    assert_eq!(report.disposition, Disposition::Compatible);
    assert_eq!(TokenReport::from_json(&report.to_json()).unwrap(), report);
}
