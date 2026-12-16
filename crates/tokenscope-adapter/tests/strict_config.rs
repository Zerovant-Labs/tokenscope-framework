//! Strict configuration reader, over synthetic documents and the tracked example specs.

use std::path::PathBuf;

use serde_json::{Value, json};
use tokenscope_adapter::{
    ConfigError, ConfigErrorKind, GenericBatchSpec, MAX_CONFIG_DOCUMENT_BYTES, MAX_CONFIG_VALUES,
    MAX_PROGRAM_BYTES, MAX_TOTAL_PROGRAM_BYTES, ProgramByteBudget, parse_strict_config,
    read_strict_config,
};

/// Every object in the schema appears at least once. No referenced file exists.
fn full() -> Value {
    json!({
        "config": {
            "target_id": "synthetic",
            "program_id": null,
            "elf_path": "/nonexistent/primary.so",
            "extra_programs": [{ "label": "helper", "elf_path": "/nonexistent/helper.so" }],
            "mints": [{ "label": "mint", "decimals": 6, "transfer_fee_bp": 200, "maximum_fee": 9 }],
            "accounts": [
                { "label": "user", "kind": "system" },
                {
                    "label": "state", "kind": "pda", "space": 40,
                    "pda_seeds": [
                        { "kind": "utf8", "value": "s" },
                        { "kind": "hex", "hex": "0x01" },
                        { "kind": "account", "label": "user" }
                    ],
                    "u64_fields": [{ "name": "total", "offset": 0, "kind": "shares" }],
                    "authority_offsets": [8]
                }
            ],
            "setup_calls": [{ "data_hex": "00", "accounts": [{ "label": "state" }] }]
        },
        "scenario": {
            "schema_version": 1, "name": "n", "seed": 0, "target": "synthetic",
            "mint": { "decimals": 6, "transfer_fee": { "basis_points": 1, "maximum_fee": 1 } },
            "extensions": [],
            "initial_balance": 0,
            "actions": [
                { "kind": "generic", "slot": 0, "amount": null, "expects_rejection": false },
                { "kind": "withdraw" }
            ]
        },
        "calls": [{ "fn_name": "go", "data_hex": "01", "accounts": [{ "label": "user" }] }],
        "checks": [{
            "id": "C-1", "title": "t",
            "left": { "account": "state", "kind": "shares" },
            "right": { "account": "state", "kind": "shares", "measure": "after" },
            "location": { "uri": "a.rs" }
        }]
    })
}

fn parse(document: &Value) -> Result<GenericBatchSpec, ConfigError> {
    parse_strict_config(document.to_string().as_bytes())
}

fn rejected(bytes: &[u8]) -> Vec<(ConfigErrorKind, String)> {
    parse_strict_config(bytes)
        .expect_err("document must be rejected")
        .diagnostics
        .into_iter()
        .map(|d| (d.kind, d.path))
        .collect()
}

fn with(path: &str, value: Value) -> Value {
    let mut document = full();
    let (parent, key) = path.rsplit_once('/').unwrap();
    document.pointer_mut(parent).unwrap()[key] = value;
    document
}

#[test]
fn accepts_a_full_document_without_reading_programs_and_matches_legacy() {
    let text = full().to_string();
    let strict = parse_strict_config(text.as_bytes()).unwrap();
    assert_eq!(strict, serde_json::from_str(&text).unwrap());
    assert_eq!(read_strict_config(text.as_bytes()).unwrap(), strict);
}

#[test]
fn accepts_every_tracked_spec_and_its_reserialized_form() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut count = 0;
    for dir in ["examples/generic-sbf", "demo/specs", "demo/control"] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read(&path).unwrap();
            let strict =
                parse_strict_config(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let written = serde_json::to_vec(&strict).unwrap();
            assert_eq!(parse_strict_config(&written).unwrap(), strict);
            count += 1;
        }
    }
    assert!(count >= 5, "found only {count} specs");
}

#[test]
fn rejects_unknown_fields_in_every_object_that_legacy_ignores() {
    let objects = [
        "",
        "/config",
        "/config/extra_programs/0",
        "/config/mints/0",
        "/config/accounts/0",
        "/config/accounts/1/pda_seeds/0",
        "/config/accounts/1/pda_seeds/1",
        "/config/accounts/1/pda_seeds/2",
        "/config/accounts/1/u64_fields/0",
        "/config/setup_calls/0",
        "/config/setup_calls/0/accounts/0",
        "/scenario",
        "/scenario/mint",
        "/scenario/mint/transfer_fee",
        "/scenario/actions/0",
        "/scenario/actions/1",
        "/calls/0",
        "/calls/0/accounts/0",
        "/checks/0",
        "/checks/0/left",
        "/checks/0/right",
        "/checks/0/location",
    ];
    for object in objects {
        for value in [json!(1), json!(null), json!({ "nested": [] })] {
            let document = with(&format!("{object}/surprise"), value);
            let text = document.to_string();
            assert!(serde_json::from_str::<GenericBatchSpec>(&text).is_ok());
            assert_eq!(
                rejected(text.as_bytes()),
                [(ConfigErrorKind::UnknownField, format!("{object}/surprise"))],
            );
        }
    }
}

#[test]
fn reports_several_unknown_fields_and_bounds_the_list() {
    let mut document = full();
    document["a/b~"] = json!(1);
    document["config"]["elf_pathh"] = json!("x");
    let paths: Vec<_> = rejected(document.to_string().as_bytes())
        .into_iter()
        .map(|d| d.1)
        .collect();
    assert_eq!(paths, ["/a~1b~0", "/config/elf_pathh"]);

    for i in 0..1000 {
        document[format!("k{i}")] = json!(0);
    }
    let error = parse(&document).unwrap_err();
    assert_eq!(error.diagnostics.len(), 32);
    assert!(error.truncated);
}

#[test]
fn rejects_malformed_and_ambiguous_bytes() {
    use ConfigErrorKind::{DuplicateKey, Schema, Syntax};
    let valid = full().to_string();
    for bytes in [
        Vec::new(),
        b"{".to_vec(),
        b"\xff".to_vec(),
        format!("{valid} {{}}").into_bytes(),
        format!("\u{feff}{valid}").into_bytes(),
        format!("// comment\n{valid}").into_bytes(),
        [b"[".repeat(10_000), b"]".repeat(10_000)].concat(),
    ] {
        assert_eq!(rejected(&bytes)[0].0, Syntax);
    }
    for (bytes, path) in [
        (br#"{"calls":[],"calls":[]}"#.as_slice(), "/calls"),
        (br#"{"config":{"x":1,"x":2}}"#, "/config/x"),
    ] {
        assert_eq!(rejected(bytes), [(DuplicateKey, path.to_string())]);
    }

    let error = parse_strict_config(b"{\n  \"calls\": []\n}").unwrap_err();
    assert_eq!(error.diagnostics[0].kind, Schema);
    assert!(error.diagnostics[0].message.contains("config"));
    assert_eq!(error.diagnostics[0].line, Some(3));
    assert_eq!(rejected(b"null")[0].0, Schema);
    assert_eq!(
        rejected(
            with("/config/mints/0/decimals", json!(256))
                .to_string()
                .as_bytes()
        )[0]
        .0,
        Schema
    );
}

#[test]
fn rejects_structs_written_as_arrays() {
    let document = with("/checks/0/location", json!(["a.rs", 3]));
    assert!(serde_json::from_str::<GenericBatchSpec>(&document.to_string()).is_ok());
    assert_eq!(
        rejected(document.to_string().as_bytes()),
        [(ConfigErrorKind::Schema, "/checks/0/location".to_string())],
    );
}

#[test]
fn rejects_values_the_runtime_would_default_or_cannot_use() {
    use ConfigErrorKind::{Ambiguous, UnsupportedValue};
    for (path, value, kind) in [
        ("/config/target_id", json!(" "), UnsupportedValue),
        ("/config/program_id", json!("nope"), UnsupportedValue),
        ("/config/elf_path", json!(""), UnsupportedValue),
        (
            "/config/mints/0/transfer_fee_bp",
            json!(10_001),
            UnsupportedValue,
        ),
        ("/config/accounts/0/kind", json!("sytem"), UnsupportedValue),
        ("/config/accounts/0/pubkey", json!("nope"), UnsupportedValue),
        (
            "/config/accounts/1/u64_fields/0/kind",
            json!("debt"),
            UnsupportedValue,
        ),
        (
            "/config/accounts/1/pda_seeds/1/hex",
            json!("+f"),
            UnsupportedValue,
        ),
        ("/calls/0/data_hex", json!("abc"), UnsupportedValue),
        ("/checks/0/op", json!("lt"), UnsupportedValue),
        ("/checks/0/severity", json!("fatal"), UnsupportedValue),
        ("/checks/0/left/kind", json!("balanse"), UnsupportedValue),
        ("/checks/0/left/measure", json!("diff"), UnsupportedValue),
        ("/config/extra_programs/0/label", json!("system"), Ambiguous),
        ("/config/accounts/1/label", json!("mint"), Ambiguous),
        ("/config/accounts/1/label", json!("user"), Ambiguous),
        ("/scenario/target", json!("other"), Ambiguous),
    ] {
        let found = rejected(with(path, value).to_string().as_bytes());
        assert!(
            found.contains(&(kind, path.to_string())),
            "{path}: {found:?}"
        );
    }
    let version = with("/scenario/schema_version", json!(2));
    assert_eq!(
        rejected(version.to_string().as_bytes()),
        [(UnsupportedValue, "/scenario".into())]
    );
    let one_sided = with("/checks/0/right", Value::Null);
    assert_eq!(
        rejected(one_sided.to_string().as_bytes()),
        [(Ambiguous, "/checks/0".into())]
    );
}

#[test]
fn enforces_the_document_and_program_budgets() {
    let mut padded = full().to_string().into_bytes();
    padded.resize(MAX_CONFIG_DOCUMENT_BYTES as usize, b' ');
    assert!(read_strict_config(padded.as_slice()).is_ok());
    padded.push(b' ');
    assert_eq!(rejected(&padded)[0].0, ConfigErrorKind::TooLarge);
    let endless = std::io::repeat(b' ');
    assert_eq!(
        read_strict_config(endless).unwrap_err().diagnostics[0].kind,
        ConfigErrorKind::TooLarge,
    );

    let mut budget = ProgramByteBudget::default();
    assert!(budget.admit(MAX_PROGRAM_BYTES + 1).is_err());
    for _ in 0..MAX_TOTAL_PROGRAM_BYTES / MAX_PROGRAM_BYTES {
        budget.admit(MAX_PROGRAM_BYTES).unwrap();
    }
    assert!(budget.admit(1).is_err());
    assert_eq!(budget.total(), MAX_TOTAL_PROGRAM_BYTES);
}

#[test]
fn bounds_the_number_of_values_without_lowering_the_byte_budget() {
    let calls = |count: usize| {
        let items = vec!["{}"; count].join(",");
        format!(r#"{{"config":{{"target_id":"t","elf_path":"x"}},"calls":[{items}]}}"#)
    };
    // The document, `config`, its two strings and `calls` are the other five values.
    let spec = parse_strict_config(calls(MAX_CONFIG_VALUES - 5).as_bytes()).unwrap();
    assert_eq!(spec.calls.len(), MAX_CONFIG_VALUES - 5);
    let error = parse_strict_config(calls(MAX_CONFIG_VALUES - 4).as_bytes()).unwrap_err();
    assert_eq!(error.diagnostics[0].kind, ConfigErrorKind::TooLarge);
    assert!(error.diagnostics[0].column.is_some());

    // Few values, many bytes: account data is not affected by the value limit.
    let mut document = full();
    document["calls"][0]["data_hex"] = json!("00".repeat(8 * 1024 * 1024));
    assert!(parse(&document).is_ok());
}
