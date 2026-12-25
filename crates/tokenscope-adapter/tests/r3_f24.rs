//! PACK-1 against its frozen schema and fixtures, and the owned escrow model against the real
//! programs.

use serde_json::{Map, Value as Json, json};
use tokenscope_adapter::r3::pack_registry::*;
use tokenscope_adapter::r3::properties::{
    PROPERTY_1_SHA256, PropertyDescriptor, PropertyResult, Value, Verdict,
};
use tokenscope_adapter::{EscrowAdapter, EscrowFlavor};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::*;
use tokenscope_model::r3::{DecimalI128, Digest, Id};
use tokenscope_model::{Action, MintSpec, SCHEMA_VERSION, Scenario, TransferFeeParams};

const SCHEMA: &str = include_str!("../../../contracts/r3/PACK-1.json");
const VALID: &str = include_str!("../../../fixtures/r3/PACK-1/valid.json");
const INVALID: &str = include_str!("../../../fixtures/r3/PACK-1/invalid.json");
const PROPERTY_1: &str = include_str!("../../../contracts/r3/PROPERTY-1.json");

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

fn target() -> PackTarget {
    PackTarget::from_json(record("target").to_string().as_bytes()).unwrap()
}

fn escrow() -> PackDescriptor {
    OwnedEscrow.descriptor()
}

/// The owned escrow model and fixtures behind another descriptor.
struct Variant(PackDescriptor);

impl SecurityPack for Variant {
    fn descriptor(&self) -> PackDescriptor {
        self.0.clone()
    }
    fn reference_model(&self) -> Box<dyn ReferenceModel> {
        OwnedEscrow.reference_model()
    }
    fn fixtures(&self) -> Vec<FixtureManifest> {
        OwnedEscrow.fixtures()
    }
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
            "additionalProperties" => value
                .as_object()
                .into_iter()
                .flatten()
                .all(|(key, _)| schema["properties"].get(key).is_some()),
            "items" => {
                for item in value.as_array().into_iter().flatten() {
                    conforms(item, rule, root)?;
                }
                true
            }
            "minItems" => value.as_array().unwrap().len() as u64 >= rule.as_u64().unwrap(),
            "maxItems" => value.as_array().unwrap().len() as u64 <= rule.as_u64().unwrap(),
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
fn the_frozen_contract_is_the_one_that_this_build_names() {
    let manifest: String = [
        ("contracts/r3/PACK-1.json", SCHEMA),
        ("fixtures/r3/PACK-1/invalid.json", INVALID),
        ("fixtures/r3/PACK-1/valid.json", VALID),
    ]
    .iter()
    .map(|(path, body)| {
        let digest = Digest::of_bytes(body.as_bytes());
        format!("{path}\0{}\0{digest}\n", body.len())
    })
    .collect();
    assert_eq!(
        Digest::of_bytes(manifest.as_bytes()).as_str(),
        PACK_1_SHA256
    );
    let pins = &parse(SCHEMA)["x-contracts"];
    assert_eq!(pins["PROPERTY-1"], json!(PROPERTY_1_SHA256));
}

#[test]
fn every_valid_record_matches_schema_and_what_the_registry_says() {
    let schema = parse(SCHEMA);
    for (name, document) in object(&parse(VALID)["records"]) {
        conforms(document, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let property = parse(PROPERTY_1);
    for found in array(&record("escrow")["properties"]) {
        conforms(found, &property["$defs"]["Descriptor"], &property).unwrap();
        serde_json::from_value::<PropertyDescriptor>(found.clone()).unwrap();
    }

    let registry = PackRegistry::builtin().unwrap();
    let read = PackDescriptor::from_json(record("escrow").to_string().as_bytes()).unwrap();
    assert_eq!(read, escrow());
    let plan = registry.plan(&target()).unwrap();
    assert_eq!(serde_json::to_value(&plan).unwrap(), record("plan"));
    assert!(plan.properties.iter().all(|p| p.undecided.is_none()));
    assert_eq!(parse(&registry.catalog().to_json()), record("catalog"));
}

/// Apply `set` and `remove` of a negative case.
fn patched(base: &Json, case: &Json) -> Json {
    let mut out = base.clone();
    let split = |pointer: &str| {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        (parent.to_string(), key.to_string())
    };
    for (pointer, value) in object(&case["set"]) {
        let (parent, key) = split(pointer);
        match out.pointer_mut(&parent).unwrap() {
            Json::Object(map) => drop(map.insert(key, value.clone())),
            Json::Array(items) => items[key.parse::<usize>().unwrap()] = value.clone(),
            other => panic!("{other}"),
        }
    }
    for pointer in array(&case["remove"]) {
        let (parent, key) = split(text(pointer));
        let map = out.pointer_mut(&parent).unwrap().as_object_mut().unwrap();
        assert!(map.remove(&key).is_some());
    }
    out
}

#[test]
fn every_invalid_record_is_refused_with_its_diagnostic() {
    let valid = parse(VALID);
    for case in array(&parse(INVALID)["cases"]) {
        let base = text(&case["base"]);
        let document = patched(&valid["records"][base], case).to_string();
        let mut registry = PackRegistry::builtin().unwrap();
        let error = match (base, text(&case["by"])) {
            ("escrow", "read") => PackDescriptor::from_json(document.as_bytes()).unwrap_err(),
            ("escrow", "register") => {
                let descriptor = PackDescriptor::from_json(document.as_bytes()).unwrap();
                registry
                    .register(Box::new(Variant(descriptor)))
                    .unwrap_err()
            }
            ("target", "read") => PackTarget::from_json(document.as_bytes()).unwrap_err(),
            ("target", "plan") => {
                let target = PackTarget::from_json(document.as_bytes()).unwrap();
                registry.plan(&target).unwrap_err()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(error.code(), text(&case["error"]), "{case}: {error}");
        let detail = text(&case["detail"]);
        assert!(error.to_string().contains(detail), "{case}: {error}");
        assert_eq!(registry.catalog().packs.len(), 1, "{case}");
    }
    let repeated = record("escrow")
        .to_string()
        .replacen("\"id\"", "\"id\":\"other\",\"id\"", 1);
    let error = PackDescriptor::from_json(repeated.as_bytes()).unwrap_err();
    assert_eq!(error.code(), "invalid", "{error}");
}

#[test]
fn a_compatible_dependency_resolves_and_property_capabilities_stay_visible() {
    let mut registry = PackRegistry::builtin().unwrap();
    let mut descriptor = escrow();
    descriptor.id = id("owned-vault");
    descriptor.version = "0.2.3".to_string().try_into().unwrap();
    descriptor.dependencies = vec![Requirement {
        id: id("owned-escrow"),
        version: "1.0.0".to_string().try_into().unwrap(),
    }];
    descriptor.properties[0].capabilities = vec![CapabilityId::CpiDetail];
    registry
        .register(Box::new(Variant(descriptor.clone())))
        .unwrap();

    let ids: Vec<_> = registry.catalog().packs.into_iter().map(|p| p.id).collect();
    assert_eq!(ids, [id("owned-escrow"), id("owned-vault")]);

    let mut target = target();
    target.pack.id = id("owned-vault");
    target.pack.version = "0.2.0".to_string().try_into().unwrap();
    let capabilities = target.capabilities.as_mut().unwrap();
    let cpi = capabilities
        .0
        .iter_mut()
        .find(|c| c.id == CapabilityId::CpiDetail)
        .unwrap();
    cpi.status = CapabilityStatus::Unavailable;
    target.instructions.push(id("zap"));
    let plan = registry.plan(&target).unwrap();
    assert_eq!(plan.dependencies, descriptor.dependencies);
    assert!(matches!(
        plan.properties[0].undecided,
        Some(Verdict::Unsupported { .. })
    ));
    assert!(plan.properties[1].undecided.is_none());
    let limits: Vec<_> = plan.limits.iter().map(|l| l.as_str()).collect();
    assert!(limits.contains(&"instruction zap is not covered"));

    // While the major number is 0, another minor number is incompatible.
    target.pack.version = "0.1.0".to_string().try_into().unwrap();
    assert_eq!(registry.plan(&target).unwrap_err().code(), "incompatible");
}

fn amount(value: i128, unit: &str) -> Value {
    Value::Integer {
        value: DecimalI128(value),
        unit: id(unit),
    }
}

fn read(state: &ModelState, field: &str) -> i128 {
    match &state[field] {
        Value::Integer { value, .. } => value.0,
        other => panic!("{other:?}"),
    }
}

fn start() -> ModelState {
    let model = OwnedEscrow.reference_model();
    model.initialize(&OwnedEscrow.fixtures()[0]).unwrap()
}

#[test]
fn the_model_keeps_an_exact_ledger_and_refuses_what_the_target_must_refuse() {
    let model = OwnedEscrow.reference_model();
    let step = |state: &ModelState, action: Action| {
        model.transition(state, &escrow_action(&action).unwrap())
    };
    let deposited = step(&start(), Action::Deposit { amount: 1000 }).unwrap();
    assert_eq!(read(&deposited, "vault.amount"), 980);
    assert_eq!(read(&deposited, "vault.withheld"), 20);
    assert_eq!(read(&deposited, "escrow.recorded"), 980);
    let withdrawn = step(&deposited, Action::Withdraw).unwrap();
    // 2 percent of 980 is 19.6 and is rounded up.
    assert_eq!(read(&withdrawn, "destination.balance"), 960);
    assert_eq!(read(&withdrawn, "escrow.recorded"), 0);
    let dust = step(&start(), Action::Deposit { amount: 1 }).unwrap();
    assert_eq!(read(&dust, "escrow.recorded"), 0);

    for action in [
        Action::Deposit { amount: 10_001 },
        Action::UnauthorizedWithdraw,
    ] {
        let refused = step(&start(), action);
        assert!(
            matches!(refused, Err(ModelError::Rejected(_))),
            "{action:?}"
        );
    }
    assert!(escrow_action(&Action::Pause).is_none());
    let mut swap = escrow_action(&Action::Withdraw).unwrap();
    swap.instruction = id("swap");
    assert!(matches!(
        model.transition(&start(), &swap),
        Err(ModelError::Unsupported(_))
    ));
    let mut other = OwnedEscrow.fixtures().remove(0);
    other.missing.pop();
    assert!(model.initialize(&other).is_err());
}

#[test]
fn absent_or_mistyped_evidence_is_never_held() {
    let model = OwnedEscrow.reference_model();
    let expected = start();
    let observed = |value: Evidence<Value>| {
        let mut state = tokenscope_adapter::r3::properties::ObservedState::default();
        state.set("escrow.recorded", value);
        model.compare(&expected, &state).remove(1)
    };
    let held = observed(Evidence::observed(amount(0, "token-units")));
    assert_eq!(held.verdict, Verdict::Held);
    for value in [
        Evidence::Missing,
        Evidence::Unknown,
        Evidence::Redacted,
        Evidence::observed(amount(0, "lamports")),
    ] {
        let result = observed(value);
        assert!(
            matches!(result.verdict, Verdict::MissingEvidence { .. }),
            "{result:?}"
        );
        assert_eq!(result.confidence, None);
    }
    // A model that states nothing decides nothing.
    let silent = model.compare(&ModelState::new(), &Default::default());
    assert!(
        silent
            .iter()
            .all(|r| matches!(r.verdict, Verdict::Unsupported { .. }))
    );
}

/// Select the pack through the registry, run the real program and compare every step.
fn against_the_program(flavor: EscrowFlavor) -> Vec<Vec<PropertyResult>> {
    let actions = vec![Action::Deposit { amount: 1000 }, Action::Withdraw];
    let trace = EscrowAdapter::new(flavor)
        .run(&Scenario {
            schema_version: SCHEMA_VERSION,
            name: "pack".into(),
            seed: 0,
            target: flavor.target_id().into(),
            mint: MintSpec {
                decimals: 6,
                transfer_fee: Some(TransferFeeParams {
                    basis_points: 200,
                    maximum_fee: u64::MAX,
                }),
            },
            extensions: Vec::new(),
            initial_balance: 10_000,
            actions,
        })
        .expect("setup must succeed (did you run scripts/build-programs.sh?)");

    let registry = PackRegistry::builtin().unwrap();
    let plan = registry.plan(&target()).unwrap();
    let pack = registry.resolve(&plan.pack).unwrap();
    let model = pack.reference_model();
    let mut expected = model.initialize(&pack.fixtures()[0]).unwrap();
    trace
        .steps
        .iter()
        .map(|step| {
            let action = escrow_action(&step.action).unwrap();
            expected = model.transition(&expected, &action).unwrap();
            model.compare(&expected, &observed_escrow(&step.after))
        })
        .collect()
}

#[test]
fn the_corrected_escrow_agrees_with_the_model_and_the_vulnerable_one_does_not() {
    for results in against_the_program(EscrowFlavor::Corrected) {
        assert!(
            results.iter().all(|r| r.verdict == Verdict::Held),
            "{results:?}"
        );
    }

    let results = against_the_program(EscrowFlavor::Vulnerable);
    let violated = |step: usize| -> Vec<&str> {
        results[step]
            .iter()
            .filter(|r| matches!(r.verdict, Verdict::Violated { .. }))
            .map(|r| r.property.id.as_str())
            .collect()
    };
    // The vault holds what arrived, and the record claims the nominal amount.
    assert_eq!(violated(0), ["owned-escrow.liability"]);
    let Verdict::Violated { reason } = &results[0][1].verdict else {
        unreachable!()
    };
    assert_eq!(
        reason.detail.as_str(),
        "escrow.recorded: model 980 token-units, observed 1000 token-units"
    );
    // The withdrawal of 1000 from a vault of 980 fails, so nothing is paid out.
    assert_eq!(
        violated(1),
        [
            "owned-escrow.custody",
            "owned-escrow.liability",
            "owned-escrow.payout"
        ]
    );
}
