//! CAMPAIGN-1 against its frozen schema and fixtures, and the generation that it describes.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use tokenscope_model::r3::*;
use tokenscope_model::{Action, Scenario};
use tokenscope_scenarios::r3::campaign_v1::*;

const SCHEMA: &str = include_str!("../../../contracts/r3/CAMPAIGN-1.json");
const VALID: &str = include_str!("../../../fixtures/r3/CAMPAIGN-1/valid.json");
const INVALID: &str = include_str!("../../../fixtures/r3/CAMPAIGN-1/invalid.json");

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

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn record(name: &str) -> CampaignRecord {
    let envelope = &parse(VALID)["records"][name];
    CampaignEnvelope::from_json(&envelope.to_string())
        .unwrap()
        .body
}

macro_rules! fixture {
    ($name:literal, $kind:ident) => {
        match record($name) {
            CampaignRecord::$kind(record) => record,
            other => panic!("{other:?}"),
        }
    };
}

fn plan(name: &str) -> CampaignPlan {
    match record(name) {
        CampaignRecord::Plan(plan) => *plan,
        other => panic!("{other:?}"),
    }
}

const PLANS: [&str; 4] = [
    "plan_escrow_stateless",
    "plan_escrow_sequence",
    "plan_escrow_stateful",
    "plan_declared",
];

fn model(plan: &CampaignPlan) -> &StateModel {
    match &plan.identity.profile {
        GenerationProfile::Declared { model, .. } => model,
        other => panic!("{other:?}"),
    }
}

/// The declared plan with another mode and room for many cases.
fn declared(mode: CaseMode) -> CampaignPlan {
    let mut plan = plan("plan_declared");
    plan.identity.profile = GenerationProfile::Declared {
        mode,
        max_steps: 6,
        model: model(&plan).clone(),
    };
    plan.limits.cases = 400;
    plan.limits.round_cases = 400;
    plan
}

fn all(plan: &CampaignPlan, round: u32) -> Vec<GeneratedCase> {
    (0..plan.round_size(round))
        .map(|index| plan.generate(round, index, None).unwrap())
        .collect()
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

/// The JSON Schema keywords that the contract uses, except `pattern`, which the Rust types own.
fn conforms(value: &Value, schema: &Value, root: &Value) -> Result<(), String> {
    for (keyword, rule) in object(schema) {
        let holds = match keyword.as_str() {
            "$ref" => {
                let target = root.pointer(text(rule).strip_prefix('#').unwrap());
                conforms(value, target.ok_or_else(|| format!("no {rule}"))?, root)?;
                true
            }
            "oneOf" => {
                let options = array(rule).iter();
                options.filter(|s| conforms(value, s, root).is_ok()).count() == 1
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
                assert_eq!(rule, &json!(false));
                let mut keys = value.as_object().into_iter().flatten();
                keys.all(|(key, _)| schema["properties"].get(key).is_some())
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

// Contract ---------------------------------------------------------------------------------------

#[test]
fn every_valid_record_matches_type_and_schema_and_round_trips() {
    let schema = parse(SCHEMA);
    let mut kinds = Vec::new();
    for (name, envelope) in object(&parse(VALID)["records"]) {
        let read = CampaignEnvelope::from_json(&envelope.to_string())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        conforms(envelope, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parse(&read.to_json()), *envelope, "{name}");
        assert_eq!(CampaignEnvelope::new(read.body.clone()), read, "{name}");
        kinds.push(envelope["body"]["kind"].clone());
    }
    for variant in array(&schema["properties"]["body"]["oneOf"]) {
        let kind = &variant["properties"]["kind"]["const"];
        assert!(kinds.contains(kind), "no fixture for {kind}");
    }
    assert_eq!(schema["x-max-bytes"], json!(MAX_CAMPAIGN_BYTES));
}

#[test]
fn every_invalid_record_is_refused_for_its_reason() {
    let records = &parse(VALID)["records"];
    let refused = |input: &str, case: &Value| {
        let error = CampaignEnvelope::from_json(input).expect_err(&case.to_string());
        assert_eq!(error.code(), text(&case["error"]), "{case}: {error}");
        let detail = case["detail"].as_str().unwrap_or("");
        assert!(error.to_string().contains(detail), "{case}: {error}");
    };
    let invalid = parse(INVALID);
    for case in array(&invalid["cases"]) {
        let input = patched(&records[text(&case["base"])], case);
        refused(&input.to_string(), case);
    }
    for case in array(&invalid["raw"]) {
        refused(text(&case["text"]), case);
    }
    let oversized = " ".repeat(MAX_CAMPAIGN_BYTES + 1);
    refused(&oversized, &json!({"error": "too_large"}));
}

#[test]
fn digests_and_seeds_agree_with_an_independent_implementation() {
    // A separate script computed these from the rules in the contract.
    let valid = parse(VALID);
    let expected = |name: &str| text(&valid["digests"][name]).to_string();
    for name in PLANS {
        let plan = plan(name);
        assert_eq!(plan.digest().as_str(), expected(name));
        let identity = plan.identity.digest();
        assert_eq!(identity.as_str(), expected(&format!("{name}/campaign")));
        let case = plan.case_ref(1, 2);
        assert_eq!(
            case.case_sha256.as_str(),
            expected(&format!("{name}/case_1_2"))
        );
    }
    assert_eq!(
        fixture!("round_first", Round).digest().as_str(),
        expected("round_first")
    );
    assert_eq!(
        fixture!("results_first", Results).digest().as_str(),
        expected("results_first")
    );
    assert_eq!(
        fixture!("corpus", Corpus).digest().as_str(),
        expected("corpus")
    );
    for (planned, scenario) in fixture!("round_first", Round)
        .cases
        .iter()
        .zip(array(&valid["scenarios"]))
    {
        let index = planned.case.index;
        assert_eq!(
            planned.input_sha256.as_str(),
            expected(&format!("input_{index}"))
        );
        assert_eq!(
            planned.seed.0.to_string(),
            expected(&format!("seed_{index}"))
        );
        let scenario: Scenario = serde_json::from_value(scenario.clone()).unwrap();
        assert_eq!(input_digest(&scenario), planned.input_sha256);
    }
}

#[test]
fn the_fixture_records_agree_with_each_other() {
    let plan = plan("plan_declared");
    let first = fixture!("round_first", Round);
    let second = fixture!("round_observed", Round);
    let results = fixture!("results_first", Results);
    let corpus = fixture!("corpus", Corpus);
    let checkpoint = fixture!("checkpoint", Checkpoint);
    first.check(&plan).unwrap();
    second.check(&plan).unwrap();
    results.check(&first).unwrap();
    checkpoint.check(&plan).unwrap();
    assert_eq!(second.previous_results_sha256, Some(results.digest()));
    assert_eq!(checkpoint.corpus_sha256, corpus.digest());
    assert_eq!(checkpoint.round_sha256, Some(second.digest()));
}

// R3-P3-01 and seed ------------------------------------------------------------------------------

/// Generate a round on `workers` threads that each take every `workers`-th case, last one first.
fn partitioned(
    plan: &CampaignPlan,
    round: u32,
    workers: u32,
    parents: &[Scenario],
) -> Vec<GeneratedCase> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..workers)
            .map(|worker| {
                scope.spawn(move || {
                    (0..plan.round_size(round))
                        .rev()
                        .filter(|index| index % workers == worker)
                        .map(|index| {
                            let parent = parents.get(index as usize % (parents.len() + 1));
                            plan.generate(round, index, parent).unwrap()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let joined = threads.into_iter().rev();
        joined.flat_map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn every_mode_regenerates_byte_identically_for_every_partition() {
    for name in PLANS {
        let plan = plan(name);
        let parents: Vec<_> = all(&plan, 0).into_iter().map(|c| c.scenario).collect();
        for (round, parents) in [(0, &[][..]), (1, &parents[..])] {
            let bytes = |workers| {
                let mut cases = partitioned(&plan, round, workers, parents);
                let planned = cases.iter().map(|c| c.planned.clone()).collect();
                let (previous, basis) = match round {
                    0 => (None, SelectionBasis::Unguided {}),
                    _ => (
                        Some(Digest::of_bytes(b"results")),
                        SelectionBasis::Observed {},
                    ),
                };
                let round = RoundPlan::new(&plan, round, previous, basis, planned).unwrap();
                cases.sort_by_key(|c| c.planned.case.index);
                let scenarios: Vec<_> = cases.iter().map(|c| c.scenario.to_json()).collect();
                (canonical_json(&round), scenarios)
            };
            let one = bytes(1);
            for workers in 2..=5 {
                assert_eq!(bytes(workers), one, "{name}, {workers} workers");
            }
        }
    }
}

#[test]
fn the_saved_round_regenerates() {
    let plan = plan("plan_declared");
    let saved = parse(VALID)["scenarios"].clone();
    let cases = all(&plan, 0);
    let planned: Vec<_> = cases.iter().map(|c| c.planned.clone()).collect();
    assert_eq!(planned, fixture!("round_first", Round).cases);
    let scenarios: Vec<_> = cases.iter().map(|c| &c.scenario).collect();
    assert_eq!(serde_json::to_value(scenarios).unwrap(), saved);
}

/// A failure here means that saved campaigns no longer regenerate. Raise `GENERATOR_VERSION`.
#[test]
fn the_built_in_generators_still_give_the_cases_of_this_version() {
    let found = PLANS.map(|name| {
        let plan = plan(name);
        let fresh = all(&plan, 0);
        let parents: Vec<_> = fresh.iter().map(|c| c.scenario.clone()).collect();
        let mutated = partitioned(&plan, 1, 1, &parents);
        let inputs: Vec<_> = fresh.iter().chain(&mutated).map(|c| &c.planned).collect();
        Digest::of_record("r3_f14", &inputs).to_string()
    });
    assert_eq!(GENERATOR_VERSION, "1");
    assert_eq!(
        found,
        [
            "dec80a0ff6d84f42a7a53ffed8c9317e7183f17ec29e98eeca84fb683f85d008",
            "9a5b29321fb00d908a46e994a77bfd7a888fe25c0aebeff2241fa08ddbfb9ea1",
            "37ad914f53886d80e63bdca52a939d50ab7b3c6e96df20b36d55bddf8ab90597",
            "3412edcc277de0632d0d50c4c34e7b83ca718009ad7293dcd7ee4642ae007788"
        ]
    );
}

#[test]
fn the_manifest_digest_is_the_one_in_the_crate() {
    let lines: String = [
        ("contracts/r3/CAMPAIGN-1.json", SCHEMA),
        ("fixtures/r3/CAMPAIGN-1/invalid.json", INVALID),
        ("fixtures/r3/CAMPAIGN-1/valid.json", VALID),
    ]
    .map(|(path, text)| {
        let sha256 = Digest::of_bytes(text.as_bytes());
        format!("{path}\0{}\0{sha256}\n", text.len())
    })
    .concat();
    let found = Digest::of_bytes(lines.as_bytes());
    assert_eq!(found.as_str(), CAMPAIGN_1_SHA256);
}

#[test]
fn modes_bound_the_steps_and_give_valid_scenarios() {
    for name in PLANS {
        let plan = plan(name);
        let cases = all(&plan, 0);
        for case in &cases {
            case.scenario.validate().unwrap();
        }
        let longest = cases.iter().map(|c| c.scenario.actions.len()).max();
        if name == "plan_escrow_stateless" {
            assert_eq!(longest, Some(1));
        } else {
            assert!(longest > Some(1), "{name}");
        }
    }
    let longest = |mode| {
        let cases = all(&declared(mode), 0);
        cases.iter().map(|c| c.scenario.actions.len()).max()
    };
    assert_eq!(longest(CaseMode::Stateless), Some(1));
    assert_eq!(longest(CaseMode::Sequence), Some(6));
    assert_eq!(longest(CaseMode::Stateful), Some(6));
}

#[test]
fn the_seed_namespace_separates_what_changes_a_case_and_nothing_else() {
    let base = plan("plan_declared");
    let case = base.case_ref(1, 2);
    let changed = |edit: fn(&mut CampaignPlan)| {
        let mut plan = base.clone();
        edit(&mut plan);
        plan
    };
    for edit in [
        (|p| p.identity.root_seed.0 -= 1) as fn(&mut CampaignPlan),
        |p| p.identity.target = Id::try_from("another-target").unwrap(),
        |p| p.identity.generator.version = Id::try_from("2").unwrap(),
        |p| {
            p.identity.profile = GenerationProfile::Escrow {
                mode: CaseMode::Sequence,
                max_steps: 4,
            }
        },
    ] {
        let plan = changed(edit);
        assert_ne!(plan.case_ref(1, 2).case_sha256, case.case_sha256);
        assert_ne!(plan.identity.digest(), base.identity.digest());
    }
    // An unguided control, another runtime and another executable run the same cases.
    for edit in [
        (|p| p.identity.scheduler.name = Id::try_from("unguided").unwrap())
            as fn(&mut CampaignPlan),
        |p| p.identity.runtime_sha256 = Digest::of_bytes(b"another runtime"),
        |p| p.identity.target_sha256 = Digest::of_bytes(b"another executable"),
    ] {
        let plan = changed(edit);
        assert_eq!(plan.case_ref(1, 2), case);
        assert_ne!(plan.identity.digest(), base.identity.digest());
    }
    // A budget is part of the plan and not of the campaign ID.
    let longer = changed(|p| p.limits.elapsed_ms.0 += 1);
    assert_eq!(longer.identity.digest(), base.identity.digest());
    assert_ne!(longer.digest(), base.digest());

    let mut seen = BTreeSet::new();
    for round in 0..20 {
        for index in 0..500 {
            assert!(seen.insert(base.case_ref(round, index).case_sha256));
        }
    }
}

// Preconditions ----------------------------------------------------------------------------------

#[test]
fn an_invalid_precondition_is_recorded_and_never_dispatched() {
    let plan = declared(CaseMode::Sequence);
    let cases = all(&plan, 0);
    let planned = cases.iter().map(|c| c.planned.clone()).collect();
    let round = RoundPlan::new(&plan, 0, None, SelectionBasis::Unguided {}, planned).unwrap();
    let rejected: Vec<_> = round
        .cases
        .iter()
        .filter(|c| c.rejection.is_some())
        .collect();
    assert_eq!(round.cases.len(), 400);
    assert!(!rejected.is_empty() && rejected.len() < 400);
    assert_eq!(round.dispatched().count() + rejected.len(), 400);
    for case in &rejected {
        let rejection = case.rejection.as_ref().unwrap();
        let steps = &cases[case.case.index as usize].scenario.actions;
        assert!((rejection.step as usize) < steps.len());
        assert_eq!(rejection.code.as_str(), "precondition_failed");
        // The steps before it hold, and it does not.
        let mut shorter = cases[case.case.index as usize].scenario.clone();
        shorter.actions.truncate(rejection.step as usize);
        assert_eq!(plan.identity.profile.check_preconditions(&shorter), None);
    }
}

#[test]
fn results_for_a_rejected_case_are_refused() {
    let round = fixture!("round_first", Round);
    let mut results = fixture!("results_first", Results);
    results.check(&round).unwrap();
    let rejected = round.cases.iter().find(|c| c.rejection.is_some()).unwrap();
    let mut extra = results.results[0].clone();
    extra.case = rejected.case.clone();
    results.results.push(extra);
    results.results.sort_by_key(|r| r.case.index);
    let error = results.check(&round).unwrap_err().to_string();
    assert!(
        error.contains("not exactly the dispatched cases"),
        "{error}"
    );
}

#[test]
fn stateful_cases_hold_and_unguided_sequences_do_not_always() {
    let rejected = |mode| {
        let cases = all(&declared(mode), 0);
        let rejected = cases.iter().filter(|c| c.planned.rejection.is_some());
        rejected.count()
    };
    assert_eq!(rejected(CaseMode::Stateful), 0);
    assert!(rejected(CaseMode::Sequence) > 0);
}

#[test]
fn escrow_preconditions_use_the_intended_accounting_for_every_target() {
    let plan = plan("plan_escrow_sequence");
    let profile = &plan.identity.profile;
    let mut codes = BTreeSet::new();
    let mut dispatched = 0;
    for case in all(&plan, 0) {
        // The defective target must not decide which cases may show its defect.
        let mut corrected = case.scenario.clone();
        corrected.target = "demo-escrow-corrected".into();
        assert_eq!(
            profile.check_preconditions(&corrected),
            case.planned.rejection
        );
        match case.planned.rejection {
            Some(rejection) => drop(codes.insert(rejection.code.to_string())),
            None => dispatched += 1,
        }
    }
    assert!(
        dispatched > 0 && !codes.is_empty(),
        "{dispatched} {codes:?}"
    );
}

#[test]
fn a_call_that_the_model_does_not_declare_is_rejected() {
    let plan = plan("plan_declared");
    let mut scenario = all(&plan, 0).remove(0).scenario;
    let code = |actions: Vec<Action>, scenario: &mut Scenario| {
        scenario.actions = actions;
        let rejection = plan.identity.profile.check_preconditions(scenario);
        rejection.map(|r| r.code.to_string())
    };
    let generic = |slot, amount, expects_rejection| Action::Generic {
        slot,
        amount,
        expects_rejection,
    };
    let unsupported = Some("unsupported_action".to_string());
    assert_eq!(code(vec![generic(0, Some(1), false)], &mut scenario), None);
    for action in [
        generic(9, Some(1), false),
        generic(0, None, false),
        generic(0, Some(1), true),
        Action::Deposit { amount: 1 },
    ] {
        assert_eq!(code(vec![action], &mut scenario), unsupported);
    }
}

// R3-P3-02 ---------------------------------------------------------------------------------------

#[test]
fn accounts_come_from_declared_bindings_and_a_rejected_one_changes_nothing() {
    let plan = declared(CaseMode::Stateful);
    let mut slots = BTreeSet::new();
    for case in all(&plan, 0) {
        for action in &case.scenario.actions {
            let Action::Generic {
                slot,
                expects_rejection,
                ..
            } = action
            else {
                panic!("{action:?}")
            };
            assert_eq!(*expects_rejection, *slot == 1);
            slots.insert(*slot);
        }
    }
    assert_eq!(slots, BTreeSet::from([0, 1, 2, 3]));

    // The wrong-vault deposit leaves the vault empty, so it can still be closed.
    let mut scenario = all(&plan, 0).remove(0).scenario;
    let step = |slot, amount| Action::Generic {
        slot,
        amount,
        expects_rejection: slot == 1,
    };
    let profile = &plan.identity.profile;
    scenario.actions = vec![step(1, Some(5)), step(3, None)];
    assert_eq!(profile.check_preconditions(&scenario), None);
    scenario.actions = vec![step(0, Some(5)), step(3, None)];
    assert_eq!(profile.check_preconditions(&scenario).unwrap().step, 1);
}

#[test]
fn arguments_stay_in_their_domain_and_reach_its_boundaries() {
    let mut seen = BTreeSet::new();
    for case in all(&declared(CaseMode::Sequence), 0) {
        for action in &case.scenario.actions {
            match action {
                Action::Generic {
                    slot: 0 | 1,
                    amount: Some(amount),
                    ..
                } => drop(seen.insert(*amount)),
                Action::Generic {
                    slot: 2 | 3,
                    amount: None,
                    ..
                } => {}
                other => panic!("{other:?}"),
            }
        }
    }
    // The boundaries are 0, 1 and 1001. The source starts with 1000 and only falls or recovers.
    assert!(seen.contains(&0) && seen.contains(&1) && seen.contains(&1000));
    assert_eq!(seen.last(), Some(&1001));
}

#[test]
fn relations_and_effects_decide_exactly_at_their_limits() {
    let mut plan = plan("plan_declared");
    let mut scenario = all(&plan, 0).remove(0).scenario;
    scenario.actions = vec![Action::Generic {
        slot: 0,
        amount: Some(5),
        expects_rejection: false,
    }];
    let mut check = |relation, right, kind, operand| {
        let GenerationProfile::Declared { model, .. } = &mut plan.identity.profile else {
            unreachable!()
        };
        let deposit = &mut model.transitions[1];
        deposit.preconditions = vec![Condition {
            left: Operand::Argument {},
            relation,
            right: Operand::Constant {
                value: DecimalU64(right),
            },
        }];
        deposit.effects = vec![Effect {
            variable: id("source"),
            kind,
            operand: Operand::Constant {
                value: DecimalU64(operand),
            },
        }];
        plan.validate().unwrap();
        let rejection = plan.identity.profile.check_preconditions(&scenario);
        rejection.map(|r| r.code.to_string())
    };
    let failed = Some("precondition_failed".to_string());
    let range = Some("effect_out_of_range".to_string());
    for (relation, right, holds) in [
        (Relation::Equal, 5, true),
        (Relation::Equal, 6, false),
        (Relation::NotEqual, 5, false),
        (Relation::NotEqual, 6, true),
        (Relation::AtLeast, 5, true),
        (Relation::AtLeast, 6, false),
        (Relation::AtMost, 5, true),
        (Relation::AtMost, 4, false),
    ] {
        let expected = if holds { None } else { failed.clone() };
        let found = check(relation, right, EffectKind::Set, 0);
        assert_eq!(found, expected, "{relation:?} {right}");
    }
    // The source holds 1000.
    for (kind, operand, expected) in [
        (EffectKind::Subtract, 1000, None),
        (EffectKind::Subtract, 1001, range.clone()),
        (EffectKind::Add, u64::MAX - 1000, None),
        (EffectKind::Add, u64::MAX - 999, range),
    ] {
        assert_eq!(check(Relation::Equal, 5, kind, operand), expected);
    }
}

#[test]
fn a_mutated_declared_case_keeps_the_declared_target() {
    let plan = declared(CaseMode::Sequence);
    let parent = all(&plan, 0).remove(0).scenario;
    let mut tampered = parent.clone();
    tampered.initial_balance += 1;
    let mut changed = 0;
    for index in 0..200 {
        let mut round = plan.clone();
        round.limits.round_cases = 200;
        let child = round.generate(1, index, Some(&tampered)).unwrap();
        assert_eq!(child.scenario.mint, parent.mint);
        assert_eq!(child.scenario.extensions, parent.extensions);
        assert_eq!(child.scenario.initial_balance, parent.initial_balance);
        assert_eq!(child.planned.parent, Some(input_digest(&tampered)));
        changed += u32::from(child.scenario.actions != parent.actions);
    }
    assert!(changed > 100, "{changed}");
}

#[test]
fn the_budget_bounds_every_position() {
    let mut plan = plan("plan_declared");
    assert_eq!((plan.limits.cases, plan.limits.round_cases), (10, 6));
    let sizes: Vec<_> = (0..4).map(|round| plan.round_size(round)).collect();
    assert_eq!(sizes, [6, 4, 0, 0]);
    assert_eq!(plan.round_size(u32::MAX), 0);
    for (round, index) in [(0, 6), (1, 4), (2, 0), (u32::MAX, u32::MAX)] {
        let error = plan.generate(round, index, None).unwrap_err();
        assert!(
            error.to_string().contains("no such position"),
            "{round} {index}"
        );
    }
    plan.identity.generator.version = id("2");
    let error = plan.generate(0, 0, None).unwrap_err();
    assert_eq!(error.code(), "unsupported_capability");
}

#[test]
fn an_incomplete_or_foreign_round_is_refused() {
    let plan = plan("plan_declared");
    let planned: Vec<_> = all(&plan, 0).into_iter().map(|c| c.planned).collect();
    let refused = |cases: Vec<PlannedCase>| {
        let basis = SelectionBasis::Unguided {};
        RoundPlan::new(&plan, 0, None, basis, cases)
            .unwrap_err()
            .to_string()
    };
    assert!(refused(planned[..5].to_vec()).contains("not complete"));
    let mut twice = planned.clone();
    twice[5] = twice[4].clone();
    assert!(refused(twice).contains("one case per index"));
    let mut other = plan.clone();
    other.identity.root_seed.0 -= 1;
    let mut foreign = planned;
    foreign[5] = other.generate(0, 5, None).unwrap().planned;
    assert!(refused(foreign).contains("not the ID of its position"));
}

#[test]
fn a_checkpoint_continues_only_its_own_plan() {
    let plan = plan("plan_declared");
    let checkpoint = fixture!("checkpoint", Checkpoint);
    let mut raised = plan.clone();
    raised.limits.elapsed_ms.0 += 1;
    let error = checkpoint.check(&raised).unwrap_err().to_string();
    assert!(error.contains("another plan"), "{error}");

    let refused = |edit: &dyn Fn(&mut Checkpoint)| {
        let mut checkpoint = checkpoint.clone();
        edit(&mut checkpoint);
        checkpoint.check(&plan).unwrap_err().to_string()
    };
    let gap = refused(&|c| {
        c.cases.remove(2);
        c.next_case -= 1;
    });
    assert!(gap.contains("an allocated case is missing"), "{gap}");
    let foreign = refused(&|c| c.cases[0].case.case_sha256 = Digest::of_bytes(b"other"));
    assert!(foreign.contains("not the ID of its position"), "{foreign}");
    let attempts = refused(&|c| c.cases[0].standing = CaseStanding::Lost { attempts: 3 });
    assert!(attempts.contains("over the attempt limit"), "{attempts}");
}

#[test]
fn a_percentage_needs_a_denominator_and_complete_observations() {
    let mut coverage = fixture!("results_first", Results).coverage.remove(0);
    assert_eq!(coverage.ratio(), None);
    coverage.executable = Some(100);
    assert_eq!(coverage.ratio(), Some((coverage.observed, 100)));
    coverage.complete = false;
    assert_eq!(coverage.ratio(), None);
}

#[test]
fn the_scheduler_interface_can_be_a_trait_object() {
    fn drive(scheduler: &mut dyn CampaignScheduler) -> Vec<CaseRef> {
        scheduler.next_batch(1)
    }
    let _ = drive;
}
