//! Finding identity through reduction and replay: with chosen observations, and on the escrow
//! programs built by `scripts/build-programs.sh` (mutant: vulnerable, control: corrected).

use tokenscope_adapter::r3::properties::*;
use tokenscope_adapter::{
    GenericBatchSpec, GenericSbfAdapter, default_program_dir, parse_strict_config,
};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::OutcomeKind;
use tokenscope_model::r3::{DecimalI128, Digest, Id};
use tokenscope_model::{Action, MintSpec, SCHEMA_VERSION, Scenario, TransferFeeParams};
use tokenscope_scenarios::r3::campaign_v1::{CaseRef, CorpusOrigin, input_digest};
use tokenscope_shrinker::ShrinkConfig;
use tokenscope_shrinker::r3::semantic_replay::*;

const VULNERABLE: &str = include_str!("../../../examples/generic-sbf/escrow-vulnerable.json");
const CORRECTED: &str = include_str!("../../../examples/generic-sbf/escrow-corrected.json");
const LIABILITY: &str = "account.escrow_state.liability.delta";
const VAULT: &str = "account.vault.balance.delta";
const SUCCEEDED: &str = "execution.succeeded";

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn spec(example: &str) -> GenericBatchSpec {
    let mut spec = parse_strict_config(example.as_bytes()).unwrap();
    let program = spec.config.elf_path.file_name().unwrap().to_owned();
    spec.config.elf_path = default_program_dir().join(program);
    spec
}

/// "Credited liability equals the tokens the vault received", as the example batch declares it.
fn property() -> PropertyDefinition {
    PropertyDefinition::from_check(&spec(VULNERABLE).checks[0], id("1"), &id("mint")).unwrap()
}

fn scenario(amount: u64) -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: "deposit".into(),
        seed: 7,
        target: "my-escrow".into(),
        mint: MintSpec {
            decimals: 6,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 200,
                maximum_fee: u64::MAX,
            }),
        },
        extensions: Vec::new(),
        initial_balance: 10_000,
        actions: vec![Action::Deposit { amount }],
    }
}

fn origin() -> CorpusOrigin {
    CorpusOrigin::Campaign {
        campaign_sha256: Digest::of_bytes(b"campaign"),
        profile_sha256: Digest::of_bytes(b"profile"),
        case: CaseRef {
            round: 0,
            index: 3,
            case_sha256: Digest::of_bytes(b"case"),
        },
    }
}

fn amount(scenario: &Scenario) -> u64 {
    let amounts = scenario.actions.iter().copied();
    amounts.filter_map(Action::amount).next().unwrap_or(0)
}

/// One observation in which the liability and the vault grew by the given amounts.
fn observation(liability: u64, vault: u64) -> Vec<AssessmentContext> {
    let mut state = ObservedState::default();
    for (field, value) in [(LIABILITY, liability), (VAULT, vault)] {
        state.set(
            field,
            Evidence::observed(Value::Integer {
                value: DecimalI128(value.into()),
                unit: id("mint"),
            }),
        );
    }
    // The example check requires the deposit to succeed.
    state.set(
        SUCCEEDED,
        Evidence::observed(Value::Boolean { value: true }),
    );
    let digest = Digest::of_bytes(b"synthetic");
    vec![AssessmentContext {
        scope: EvidenceScope {
            target_sha256: digest.clone(),
            adapter: id("synthetic"),
            adapter_version: id("1"),
            runtime_sha256: Evidence::observed(digest.clone()),
            fixture_sha256: Evidence::observed(digest.clone()),
            observation_sha256: Evidence::observed(digest),
        },
        step: Some("deposit".into()),
        capabilities: None,
        outcome: Evidence::observed(OutcomeKind::Executed),
        failure: None,
        state,
        limitations: Vec::new(),
    }]
}

/// Over-credits from 100 upward. Below that it under-credits, which is another failure.
fn defect(s: &Scenario) -> Vec<AssessmentContext> {
    let a = amount(s);
    if a >= 100 {
        observation(a, a - 1)
    } else {
        observation(a, a + 1)
    }
}

fn correct(s: &Scenario) -> Vec<AssessmentContext> {
    observation(amount(s), amount(s))
}

#[test]
fn a_smaller_case_with_another_failure_is_refused() {
    let property = property();
    let original = scenario(1_000);
    let found = minimize(
        &original,
        origin(),
        &property,
        ShrinkConfig::default(),
        defect,
        correct,
    )
    .unwrap();

    assert_eq!(amount(&found.minimized), 100);
    assert!(found.diverged > 0);
    assert!(!found.budget_exhausted);
    assert_eq!(found.minimized.seed, original.seed);
    assert_eq!(found.original_input_sha256, input_digest(&original));
    assert_eq!(found.origin, origin());
    let observed = [
        format!("{LIABILITY} > {VAULT}"),
        format!("{SUCCEEDED} is true"),
    ];
    assert_eq!(found.fingerprint.observed, observed);
    let other = Fingerprint::of(&property, &defect(&scenario(5))[0]).unwrap();
    assert_ne!(other.digest(), found.fingerprint.digest());

    // A restart has only the saved text.
    let saved = found.to_json();
    let loaded = Regression::from_json(&saved).unwrap();
    assert_eq!(loaded, found);
    loaded.replay(&property, defect, correct).unwrap();
    assert!(matches!(
        loaded.replay(&property, correct, correct),
        Err(ReplayError::NotReproduced)
    ));
    assert!(matches!(
        loaded.replay(&property, defect, defect),
        Err(ReplayError::ControlNotClean)
    ));

    let digest = format!("\"{}\"", found.input_sha256);
    let tampered = saved.replace(&digest, &format!("\"{}\"", Digest::of_bytes(b"other")));
    assert_ne!(tampered, saved);
    assert!(Regression::from_json(&tampered).is_err());
}

#[test]
fn nothing_is_minimized_without_a_finding_and_a_clean_control() {
    let run = |property: &PropertyDefinition,
               failing: fn(&Scenario) -> Vec<AssessmentContext>,
               control: fn(&Scenario) -> Vec<AssessmentContext>| {
        minimize(
            &scenario(1_000),
            origin(),
            property,
            ShrinkConfig::default(),
            failing,
            control,
        )
        .unwrap_err()
    };

    assert!(matches!(
        run(&property(), correct, correct),
        ReplayError::NoFinding(v) if v == [Verdict::Held]
    ));
    assert!(matches!(
        run(&property(), defect, defect),
        ReplayError::ControlNotClean
    ));

    // An advanced adapter has no runner, so it never becomes a finding.
    let mut unsupported = property();
    unsupported.check = Check::Adapter {
        id: id("advanced"),
        executable_sha256: Digest::of_bytes(b"adapter"),
    };
    assert!(matches!(
        run(&unsupported, defect, correct),
        ReplayError::NoFinding(v) if matches!(v[..], [Verdict::Unsupported { .. }])
    ));
}

/// Run the deposits of a scenario on one of the real escrow programs.
fn execute(example: &str, scenario: &Scenario) -> Vec<AssessmentContext> {
    let mut spec = spec(example);
    let mint = &mut spec.config.mints[0];
    mint.decimals = scenario.mint.decimals;
    mint.transfer_fee_bp = scenario.mint.transfer_fee.map(|f| f.basis_points);
    mint.maximum_fee = scenario.mint.transfer_fee.map(|f| f.maximum_fee);
    for account in &mut spec.config.accounts {
        if account.label == "depositor_source" {
            account.initial_amount = Some(scenario.initial_balance);
        }
    }
    let deposit = spec.calls[0].clone();
    spec.calls = scenario
        .actions
        .iter()
        .map(|action| {
            let mut call = deposit.clone();
            let amount = action.amount().unwrap().to_le_bytes();
            let amount: String = amount.iter().map(|b| format!("{b:02x}")).collect();
            call.data_hex = format!("01{amount}");
            call
        })
        .collect();

    let target = Digest::of_bytes(&std::fs::read(&spec.config.elf_path).unwrap());
    let output = GenericSbfAdapter::new(spec.clone())
        .execute_batch()
        .unwrap();
    (0..output.steps.len())
        .map(|step| {
            AssessmentContext::from_batch_step(target.clone(), &spec, &output, step).unwrap()
        })
        .collect()
}

#[test]
fn the_escrow_regression_replays_before_and_after_reduction() {
    let property = property();
    let original = scenario(1_000);
    let mutant = |s: &Scenario| execute(VULNERABLE, s);
    let control = |s: &Scenario| execute(CORRECTED, s);
    let before = Fingerprint::of(&property, &mutant(&original)[0]).unwrap();

    let found = minimize(
        &original,
        origin(),
        &property,
        ShrinkConfig::default(),
        mutant,
        control,
    )
    .unwrap();

    assert_eq!(found.fingerprint, before);
    assert!(amount(&found.minimized) < 1_000);
    assert!(found.minimized.initial_balance < 10_000);
    // A balance below the amount makes the deposit fail. That is another failure.
    assert!(found.diverged > 0);
    assert_ne!(found.failing.target_sha256, found.control.target_sha256);

    let loaded = Regression::from_json(&found.to_json()).unwrap();
    loaded.replay(&property, mutant, control).unwrap();
    // The correction stays clean on the original case too.
    assert_eq!(
        property.evaluate(&control(&original)[0]).verdict,
        Verdict::Held
    );
    println!("minimized: {}", found.to_json());
}
