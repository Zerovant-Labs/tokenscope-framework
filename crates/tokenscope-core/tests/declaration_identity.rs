//! Declaration identity over saved samples and live built-in escrow campaigns.

use std::{
    fs,
    num::NonZeroUsize,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use tokenscope_adapter::{
    EscrowAdapter, EscrowFlavor, ExecError, default_program_dir, set_runtime_dependency_lock_sha256,
};
use tokenscope_core::{CheckedCampaignError, Engine, TargetAdapter};
use tokenscope_executor::{demo_hook_program_id, derive_address};
use tokenscope_invariants::{
    ACCT_001, Invariant, InvariantDef, InvariantRegistry, PropertyRequirements, Verdict,
};
use tokenscope_model::compatibility_profile::{
    CompatibilityDisposition, CompatibilityProfile, ObservedProfileContext,
};
use tokenscope_model::evidence_view::{
    ComparisonEligibility, Evidence, compare_imported_evidence, import_campaign,
};
use tokenscope_model::trace::{CatalogEvidenceGap, IdentityMatch, evidence_sha256};
use tokenscope_model::{
    Campaign, DeclarationMatch, IdentityBinding, MintExtension, OutcomeClass,
    RequiredPropertyEvidence, Scenario, StepRecord,
};
use tokenscope_report::{
    JunitPolicy, build_redacted_report, render_junit_with_policy, render_property_catalog_json,
    render_view_json,
};

const HISTORICAL: &str = include_str!("../../../fixtures/saved-evidence/campaign-v1.json");
const DECLARED: &str = include_str!("../../../fixtures/declaration-identity/declaration-v1.json");
const EDITED: &str =
    include_str!("../../../fixtures/declaration-identity/declaration-edited-v1.json");
const OTHER_BINARY: &str =
    include_str!("../../../fixtures/declaration-identity/declaration-other-binary-v1.json");
const BOUND: &str = include_str!("../../../fixtures/declaration-identity/campaign-bound-v1.json");
const MISMATCHED: &str =
    include_str!("../../../fixtures/declaration-identity/campaign-mismatched-v1.json");
const UNBOUND: &str =
    include_str!("../../../fixtures/declaration-identity/campaign-unbound-v1.json");
const CORRECTED_ELF: &str = "demo_escrow_corrected.so";
const VULNERABLE_ELF: &str = "demo_escrow_vulnerable.so";
const HOOK_ELF: &str = "demo_hook.so";
const TEST_LOCK: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn declaration(text: &str) -> CompatibilityProfile {
    CompatibilityProfile::from_json(text).unwrap()
}

/// Re-evaluate the saved synthetic trace under a declaration, with a chosen recorded lock.
/// Nothing executes: the registry reads the saved observations.
fn record(profile: &CompatibilityProfile, lock: &str) -> Campaign {
    let mut campaign = Campaign::from_json(HISTORICAL).unwrap();
    let trace = campaign.runs[0].trace.as_mut().unwrap();
    trace
        .provenance
        .as_mut()
        .unwrap()
        .runtime_dependency_lock_sha256 = lock.into();
    let requirements = PropertyRequirements::from_profile(profile).unwrap();
    InvariantRegistry::default().evaluate_with_requirements(trace, Some(&requirements));
    campaign
}

fn ledger(campaign: &Campaign) -> &RequiredPropertyEvidence {
    let trace = campaign.runs[0].trace.as_ref().unwrap();
    trace.required_property_evidence.as_ref().unwrap()
}

/// Disposition when every other identity is taken as observed.
fn disposition(campaign: &Campaign, profile: &CompatibilityProfile) -> CompatibilityDisposition {
    let observed = ObservedProfileContext {
        target: Evidence::observed(profile.target.clone()),
        runtime: Evidence::observed(profile.runtime.clone()),
        issuer_policy: Evidence::observed(profile.issuer_policy.clone()),
        scope: Evidence::observed(profile.scope.clone()),
    };
    campaign
        .assess_compatibility_profile(profile, &observed, 2)
        .unwrap()
        .assessment
        .disposition
}

#[test]
fn samples_are_what_the_recording_code_produces() {
    let lock = "1".repeat(64);
    for (sample, profile, lock) in [
        (BOUND, DECLARED, lock.as_str()),
        (MISMATCHED, OTHER_BINARY, lock.as_str()),
        (UNBOUND, DECLARED, "unavailable"),
    ] {
        assert_eq!(
            sample,
            format!("{}\n", record(&declaration(profile), lock).to_json())
        );
    }
}

#[test]
fn matching_mismatched_unbound_and_historical_evidence_stay_distinct() {
    use CatalogEvidenceGap::{IdentityMismatched, IdentityUnestablished};
    use CompatibilityDisposition::{Inconclusive, Verified};
    use DeclarationMatch::{Matching, Mismatched, Unavailable};
    use IdentityBinding::{Bound, Unestablished};

    for (sample, profile, matched, identity, gap, expected) in [
        (BOUND, DECLARED, Matching, Some(Bound), None, Verified),
        (BOUND, EDITED, Mismatched, Some(Bound), None, Inconclusive),
        (
            MISMATCHED,
            OTHER_BINARY,
            Matching,
            Some(IdentityBinding::Mismatched),
            Some(IdentityMismatched),
            Inconclusive,
        ),
        (
            UNBOUND,
            DECLARED,
            Matching,
            Some(Unestablished),
            Some(IdentityUnestablished),
            Inconclusive,
        ),
        (HISTORICAL, DECLARED, Unavailable, None, None, Inconclusive),
    ] {
        let campaign = Campaign::from_json(sample).unwrap();
        let profile = declaration(profile);
        let ledger = ledger(&campaign);
        assert_eq!(ledger.declaration_match(&profile), matched);
        assert_eq!(ledger.identity, identity);
        assert_eq!(
            campaign.property_evidence_catalog().unwrap().runs[0].evidence_gap,
            gap
        );
        assert_eq!(disposition(&campaign, &profile), expected);
        // A ledger that is not bound never reports its properties as satisfied.
        assert_eq!(ledger.is_satisfied(), gap.is_none().then_some(true));
    }
}

#[test]
fn a_violation_recorded_without_binding_is_still_reported_as_violated() {
    let mut campaign = Campaign::from_json(MISMATCHED).unwrap();
    let trace = campaign.runs[0].trace.as_mut().unwrap();
    let ledger = trace.required_property_evidence.as_mut().unwrap();
    ledger.properties[0].positions[0].record_violation("synthetic");
    assert_eq!(ledger.is_satisfied(), Some(false));
    assert!(!ledger.is_complete());
}

#[test]
fn partial_or_malformed_identity_fields_are_not_accepted() {
    let bound = Campaign::from_json(BOUND).unwrap();
    for edit in [
        |l: &mut RequiredPropertyEvidence| l.identity = None,
        |l: &mut RequiredPropertyEvidence| l.declaration_sha256 = None,
        |l: &mut RequiredPropertyEvidence| l.declaration_sha256 = Some("x".into()),
    ] {
        let mut ledger = ledger(&bound).clone();
        edit(&mut ledger);
        assert!(!ledger.permits_acceptance());
        assert_eq!(ledger.is_satisfied(), None);
    }
}

#[test]
fn a_loaded_companion_cannot_bind_the_primary_program() {
    let campaign = Campaign::from_json(BOUND).unwrap();
    let trace = campaign.runs[0].trace.as_ref().unwrap();
    let original = declaration(DECLARED);
    let (companion, elf) = trace
        .provenance
        .as_ref()
        .unwrap()
        .program_elf_sha256
        .iter()
        .find(|(id, _)| **id != original.target.program_id)
        .unwrap();
    let profile = declaration(
        &DECLARED
            .replace(&original.target.program_id, companion)
            .replace(&original.target.elf_sha256, elf),
    );
    let mut campaign = record(&profile, &original.runtime.dependency_lock_sha256);
    assert_eq!(
        ledger(&campaign).identity,
        Some(IdentityBinding::Mismatched)
    );
    assert_eq!(ledger(&campaign).is_satisfied(), None);

    // A saved ledger from the older membership check still fails against the declaration.
    campaign.runs[0]
        .trace
        .as_mut()
        .unwrap()
        .required_property_evidence
        .as_mut()
        .unwrap()
        .identity = Some(IdentityBinding::Bound);
    assert_eq!(
        ledger(&campaign).declaration_match(&profile),
        DeclarationMatch::Matching
    );
    assert_eq!(
        disposition(&campaign, &profile),
        CompatibilityDisposition::Inconclusive
    );
}

#[test]
fn a_missing_primary_fingerprint_is_unestablished_even_with_a_loaded_companion() {
    let profile = declaration(DECLARED);
    let requirements = PropertyRequirements::from_profile(&profile).unwrap();
    let mut campaign = Campaign::from_json(BOUND).unwrap();
    let trace = campaign.runs[0].trace.as_mut().unwrap();
    trace
        .provenance
        .as_mut()
        .unwrap()
        .program_elf_sha256
        .remove(&profile.target.program_id);
    InvariantRegistry::default().evaluate_with_requirements(trace, Some(&requirements));
    assert_eq!(
        trace.required_property_identity(),
        Some(IdentityBinding::Unestablished)
    );

    // An independently known lock mismatch still takes precedence.
    trace
        .provenance
        .as_mut()
        .unwrap()
        .runtime_dependency_lock_sha256 = "2".repeat(64);
    InvariantRegistry::default().evaluate_with_requirements(trace, Some(&requirements));
    assert_eq!(
        trace.required_property_identity(),
        Some(IdentityBinding::Mismatched)
    );
}

#[test]
fn recorded_bound_claim_needs_observed_identity_on_every_reader() {
    let mut campaign = Campaign::from_json(BOUND).unwrap();
    let trace = campaign.runs[0].trace.as_mut().unwrap();
    trace
        .provenance
        .as_mut()
        .unwrap()
        .runtime_dependency_lock_sha256 = "unavailable".into();
    let digest = trace.observation_sha256();
    trace
        .required_property_evidence
        .as_mut()
        .unwrap()
        .observation_sha256 = digest;

    let catalog = campaign.property_evidence_catalog().unwrap();
    let run = &catalog.runs[0];
    assert_eq!(run.identity, Some(IdentityBinding::Unestablished));
    assert_eq!(
        run.evidence_gap,
        Some(CatalogEvidenceGap::IdentityUnestablished)
    );
    assert_eq!(run.properties, Evidence::Unavailable);
    let view = import_campaign(&campaign.to_json()).unwrap().view;
    let summary = view.runs.value().unwrap()[0]
        .execution
        .value()
        .unwrap()
        .required_properties
        .value()
        .unwrap();
    assert_eq!(summary.identity, Some(IdentityBinding::Unestablished));
    assert!(!summary.complete);
    assert_eq!(summary.satisfied, Evidence::Unknown);
    let junit = render_junit_with_policy(&campaign, JunitPolicy::RequireCompleteEvidence);
    assert!(junit.contains(r#"type="inconclusive""#));
    assert!(
        build_redacted_report(&campaign).unwrap().runs[0]
            .required_positions
            .is_empty()
    );
}

#[test]
fn declared_scope_requires_a_held_verdict_in_each_scenario_independent_of_run_outcome() {
    let mut campaign = Campaign::from_json(BOUND).unwrap();
    let mut second = campaign.runs[0].clone();
    second.scenario.name.push_str(" second");
    second.scenario_id = second.scenario.id();
    let trace = second.trace.as_mut().unwrap();
    trace.scenario_id.clone_from(&second.scenario_id);
    trace.provenance.as_mut().unwrap().scenario_config_sha256 =
        evidence_sha256(second.scenario.to_json().as_bytes());
    campaign.runs.push(second);

    let first_id = &campaign.runs[0].scenario_id;
    let second_id = &campaign.runs[1].scenario_id;
    let profile = declaration(
        &DECLARED
            .replace(
                &format!("\"{first_id}\""),
                &format!("\"{first_id}\", \"{second_id}\""),
            )
            .replace(
                "\"allow_inapplicable\": false",
                "\"allow_inapplicable\": true",
            ),
    );
    let requirements = PropertyRequirements::from_profile(&profile).unwrap();
    for run in &mut campaign.runs {
        InvariantRegistry::default()
            .evaluate_with_requirements(run.trace.as_mut().unwrap(), Some(&requirements));
    }

    campaign.runs[0].outcome = OutcomeClass::ExecutionFailure;
    assert_eq!(
        disposition(&campaign, &profile),
        CompatibilityDisposition::Verified
    );
    campaign.runs[0].outcome = OutcomeClass::Pass;
    campaign.runs[1]
        .trace
        .as_mut()
        .unwrap()
        .required_property_evidence
        .as_mut()
        .unwrap()
        .properties[0]
        .positions[0]
        .record_inapplicable(Some("synthetic exclusion"));
    assert_eq!(
        disposition(&campaign, &profile),
        CompatibilityDisposition::Inconclusive
    );
}

#[test]
fn only_the_declaration_as_read_carries_a_digest() {
    let read = declaration(DECLARED);
    let digest = read.declaration_sha256().unwrap().to_string();
    assert_eq!(digest, evidence_sha256(DECLARED.as_bytes()));
    let reformatted = declaration(&DECLARED.replace('\n', ""));
    assert_eq!(read, reformatted);
    assert_ne!(reformatted.declaration_sha256().unwrap(), digest);

    let mut rebuilt = read.clone();
    rebuilt.source = Default::default();
    let mut changed = read;
    changed.validity.expires_at += 1;
    for profile in [rebuilt, changed] {
        assert_eq!(profile.declaration_sha256(), None);
        let campaign = record(&profile, &"1".repeat(64));
        assert_eq!(ledger(&campaign).declaration_sha256, None);
        assert_eq!(ledger(&campaign).identity, None);
        // Evidence that names a declaration is not accepted without its bytes.
        assert_eq!(
            disposition(&Campaign::from_json(BOUND).unwrap(), &profile),
            CompatibilityDisposition::Inconclusive
        );
    }
}

#[test]
fn historical_artifacts_read_unchanged_and_gain_no_claim() {
    let campaign = Campaign::from_json(HISTORICAL).unwrap();
    let written = campaign.to_json();
    assert_eq!(written, HISTORICAL);
    let catalog = render_property_catalog_json(&campaign).unwrap();
    assert!(!catalog.contains("declaration_sha256") && !catalog.contains("\"identity\""));
    let view = render_view_json(&import_campaign(HISTORICAL).unwrap().view);
    assert!(!view.contains("declaration_sha256") && !view.contains("\"identity\""));
    let view = render_view_json(&import_campaign(BOUND).unwrap().view);
    assert!(view.contains("declaration_sha256") && view.contains("bound"));
}

#[test]
fn saved_comparison_detects_an_edit_that_keeps_the_version() {
    let lock = "1".repeat(64);
    let bound_campaign = Campaign::from_json(BOUND).unwrap();
    let bound = import_campaign(BOUND).unwrap();
    let edited = record(&declaration(EDITED), &lock).to_json();
    let mut ledgerless = bound_campaign.clone();
    ledgerless.runs[0]
        .trace
        .as_mut()
        .unwrap()
        .required_property_evidence = None;
    let ledgerless = ledgerless.to_json();
    let mut stale = bound_campaign.clone();
    stale.runs[0]
        .trace
        .as_mut()
        .unwrap()
        .required_property_evidence
        .as_mut()
        .unwrap()
        .observation_sha256 = "0".repeat(64);
    let stale = stale.to_json();
    for (other, state) in [
        (edited.as_str(), ComparisonEligibility::Incompatible),
        (HISTORICAL, ComparisonEligibility::Unavailable),
        (ledgerless.as_str(), ComparisonEligibility::Unavailable),
        (stale.as_str(), ComparisonEligibility::Unavailable),
    ] {
        let result = compare_imported_evidence(&bound, &import_campaign(other).unwrap()).unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.field == "required_properties" && i.state == state),
            "{:?}",
            result.issues
        );
    }
    let edited_campaign = Campaign::from_json(&edited).unwrap();
    let replay = tokenscope_core::compare_replay_evidence(
        &bound_campaign.runs[0],
        &edited_campaign.runs[0],
        "INV-ACCT-001",
    );
    assert_eq!(replay.identity["property_scope"], IdentityMatch::Different);
    assert_eq!(replay.measured_evidence, IdentityMatch::Unavailable);
}

#[test]
fn strict_junit_and_redaction_do_not_accept_unbound_evidence() {
    for (sample, accepted) in [
        (BOUND, true),
        (MISMATCHED, false),
        (UNBOUND, false),
        (HISTORICAL, true),
    ] {
        let campaign = Campaign::from_json(sample).unwrap();
        let junit = render_junit_with_policy(&campaign, JunitPolicy::RequireCompleteEvidence);
        assert_eq!(junit.contains(r#"type="inconclusive""#), !accepted);
        let redacted = build_redacted_report(&campaign).unwrap();
        assert_eq!(redacted.runs[0].required_positions.is_empty(), !accepted);
        let text = tokenscope_report::render_redacted_json(&campaign).unwrap();
        assert!(!text.contains("declaration_sha256") && !text.contains("identity"));
    }
}

/// Uses the built SBF fixtures: the comparison is with the bytes the adapter loaded.
#[test]
fn a_real_run_binds_only_to_the_executed_program_and_lock() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let elf = fixture_elf(CORRECTED_ELF);
    let scenario = real_scenario();
    let saved_elf = declaration(DECLARED).target.elf_sha256;
    let scenarios = [scenario.clone(), scenario];
    for (elf_sha256, expected_lock, identity) in [
        (
            evidence_sha256(&elf),
            TEST_LOCK.to_owned(),
            IdentityBinding::Bound,
        ),
        (
            "3".repeat(64),
            TEST_LOCK.to_owned(),
            IdentityBinding::Mismatched,
        ),
        (
            evidence_sha256(&elf),
            "2".repeat(64),
            IdentityBinding::Mismatched,
        ),
    ] {
        let text = DECLARED
            .replace(&saved_elf, &elf_sha256)
            .replace(TEST_LOCK, &expected_lock);
        let requirements = PropertyRequirements::from_profile(&declaration(&text)).unwrap();
        let engine = Engine::new().with_property_requirements(requirements);
        let target = &scenarios[0].target;
        let serial = engine.run_campaign(target, 0, &scenarios);
        let parallel = engine
            .run_campaign_parallel(
                target,
                0,
                &scenarios,
                NonZeroUsize::new(2).unwrap(),
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(serial.to_json(), parallel.to_json());
        let ledger = ledger(&serial);
        assert_eq!(ledger.identity, Some(identity));
        assert_eq!(
            ledger.declaration_sha256,
            Some(evidence_sha256(text.as_bytes()))
        );
    }
}

fn real_scenario() -> Scenario {
    Campaign::from_json(HISTORICAL)
        .unwrap()
        .runs
        .remove(0)
        .scenario
}

fn fixture_elf(name: &str) -> Vec<u8> {
    fs::read(default_program_dir().join(name)).expect("build with scripts/build-programs.sh")
}

fn real_declaration(scenarios: &[Scenario], elf: &[u8]) -> String {
    let template = declaration(DECLARED);
    let target = &scenarios[0].target;
    let program = derive_address(&format!("program/{target}")).to_string();
    let scenario_ids = scenarios
        .iter()
        .map(|s| format!("\"{}\"", s.id()))
        .collect::<Vec<_>>()
        .join(", ");
    DECLARED
        .replace(&template.target.target_id, target)
        .replace(&template.target.program_id, &program)
        .replace(&template.target.elf_sha256, &evidence_sha256(elf))
        .replace("\"sc_887f80cfe420065b\"", &scenario_ids)
}

fn declared_engine(dir: &Path, text: &str) -> Engine {
    Engine::with_program_dir(dir)
        .with_property_requirements(PropertyRequirements::from_profile(&declaration(text)).unwrap())
}

fn run_checked(
    engine: &Engine,
    scenarios: &[Scenario],
    jobs: NonZeroUsize,
) -> Result<Option<Campaign>, CheckedCampaignError> {
    engine.run_campaign_checked(
        &scenarios[0].target,
        0,
        scenarios,
        jobs,
        &AtomicBool::new(false),
    )
}

// The primary ELF is loaded before the first setup instruction. This input panics in
// that loader if dispatch starts, so a typed refusal also proves setup was never reached.
const NO_DISPATCH_ELF: &[u8] = b"not an ELF: dispatch must not attempt to load these bytes";

#[test]
fn checked_refuses_primary_elf_mismatch_before_setup() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CORRECTED_ELF), NO_DISPATCH_ELF).unwrap();
    let scenarios = [real_scenario()];
    let text = real_declaration(&scenarios, &fixture_elf(CORRECTED_ELF));
    let engine = declared_engine(dir.path(), &text);
    let error = run_checked(&engine, &scenarios, NonZeroUsize::MIN).unwrap_err();
    assert_eq!(
        error,
        CheckedCampaignError::IdentityMismatch {
            field: "elf_sha256",
            expected: declaration(&text).target.elf_sha256,
            actual: evidence_sha256(NO_DISPATCH_ELF),
        }
    );
}

#[test]
fn checked_refuses_effective_lock_mismatch_before_setup() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CORRECTED_ELF), NO_DISPATCH_ELF).unwrap();
    let scenarios = [real_scenario()];
    let other_lock = "2f".repeat(32);
    let text = real_declaration(&scenarios, NO_DISPATCH_ELF).replace(TEST_LOCK, &other_lock);
    let engine = declared_engine(dir.path(), &text);
    let error = run_checked(&engine, &scenarios, NonZeroUsize::MIN).unwrap_err();
    assert_eq!(
        error,
        CheckedCampaignError::IdentityMismatch {
            field: "dependency_lock_sha256",
            expected: other_lock,
            actual: TEST_LOCK.to_owned(),
        }
    );
}

#[test]
fn checked_validates_later_scenarios_before_dispatching_the_first() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CORRECTED_ELF), NO_DISPATCH_ELF).unwrap();
    let first = real_scenario();
    let mut wrong_target = first.clone();
    wrong_target.target = EscrowFlavor::Vulnerable.target_id().into();
    let mut invalid = first.clone();
    invalid.actions.clear();
    let mut needs_hook = first.clone();
    needs_hook.extensions.push(MintExtension::TransferHook);
    let engine = Engine::with_program_dir(dir.path());
    for (later, expected_step) in [
        (wrong_target, "select-target"),
        (invalid, "validate-scenario"),
        (needs_hook, "load-program"),
    ] {
        let scenarios = [first.clone(), later];
        let error = run_checked(&engine, &scenarios, NonZeroUsize::new(2).unwrap()).unwrap_err();
        assert!(matches!(
            error,
            CheckedCampaignError::Preparation(ExecError::Setup { step, .. })
                if step == expected_step
        ));
    }
}

#[test]
fn prepared_escrow_uses_original_primary_and_hook_after_files_change() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let primary = fixture_elf(CORRECTED_ELF);
    let hook = fixture_elf(HOOK_ELF);
    fs::write(dir.path().join(CORRECTED_ELF), &primary).unwrap();
    fs::write(dir.path().join(HOOK_ELF), &hook).unwrap();
    let first = real_scenario();
    let mut hooked = first.clone();
    hooked.extensions.push(MintExtension::TransferHook);
    let scenarios = [first, hooked];
    let text = real_declaration(&scenarios, &primary);
    let engine = declared_engine(dir.path(), &text);
    let adapter = EscrowAdapter::with_program_dir(EscrowFlavor::Corrected, dir.path());
    let prepared = adapter.prepare_campaign(&scenarios).unwrap();
    let profile = declaration(&text);
    assert_eq!(prepared.target_id(), profile.target.target_id);
    assert_eq!(prepared.primary_program_id(), profile.target.program_id);
    assert_eq!(prepared.primary_elf_sha256(), profile.target.elf_sha256);
    assert_eq!(prepared.runtime_dependency_lock_sha256(), Some(TEST_LOCK));
    let target = &scenarios[0].target;
    let expected = engine.run_campaign(target, 0, &scenarios);

    fs::write(dir.path().join(CORRECTED_ELF), NO_DISPATCH_ELF).unwrap();
    fs::remove_file(dir.path().join(HOOK_ELF)).unwrap();
    let actual = engine.run_campaign_with_adapter(target, 0, &scenarios, &prepared);
    assert_eq!(actual.to_json(), expected.to_json());
    let trace = actual.runs[1].trace.as_ref().unwrap();
    let provenance = trace.provenance.as_ref().unwrap();
    assert_eq!(
        provenance.program_elf_sha256[&prepared.primary_program_id()],
        evidence_sha256(&primary)
    );
    assert_eq!(
        provenance.program_elf_sha256[&demo_hook_program_id().to_string()],
        evidence_sha256(&hook)
    );
    assert_eq!(
        trace.required_property_identity(),
        Some(IdentityBinding::Bound)
    );
}

#[test]
fn checked_refuses_companion_identity_even_when_the_hook_is_prepared() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let mut scenario = real_scenario();
    scenario.extensions.push(MintExtension::TransferHook);
    let scenarios = [scenario];
    let dir = default_program_dir();
    let primary = fixture_elf(CORRECTED_ELF);
    let hook = fixture_elf(HOOK_ELF);
    let correct = real_declaration(&scenarios, &primary);
    let primary_id = declaration(&correct).target.program_id;
    let correct_id_wrong_elf = real_declaration(&scenarios, &hook);
    let companion = correct_id_wrong_elf.replace(&primary_id, &demo_hook_program_id().to_string());
    for (text, expected_field) in [
        (companion, "program_id"),
        (correct_id_wrong_elf, "elf_sha256"),
    ] {
        let engine = declared_engine(&dir, &text);
        let error = run_checked(&engine, &scenarios, NonZeroUsize::MIN).unwrap_err();
        assert!(
            matches!(error, CheckedCampaignError::IdentityMismatch { field, .. } if field == expected_field)
        );
    }
}

#[test]
fn checked_missing_lock_stays_unestablished_and_prepared_lock_stays_frozen() {
    // Other live tests register the process-wide lock. Start this test alone in a fresh process.
    const CHILD: &str = "TOKENSCOPE_TEST_UNREGISTERED_CAMPAIGN_LOCK";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "checked_missing_lock_stays_unestablished_and_prepared_lock_stays_frozen",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let dir = default_program_dir();
    let scenarios = [real_scenario()];
    let text = real_declaration(&scenarios, &fixture_elf(CORRECTED_ELF));
    let profile = declaration(&text);
    let engine = declared_engine(&dir, &text);
    let adapter = EscrowAdapter::with_program_dir(EscrowFlavor::Corrected, dir);
    let prepared = adapter.prepare_campaign(&scenarios).unwrap();
    assert_eq!(prepared.runtime_dependency_lock_sha256(), None);
    let target = &scenarios[0].target;
    let checked = run_checked(&engine, &scenarios, NonZeroUsize::MIN)
        .unwrap()
        .unwrap();
    assert_eq!(checked.runs[0].outcome, OutcomeClass::Pass);
    assert_eq!(
        ledger(&checked).identity,
        Some(IdentityBinding::Unestablished)
    );
    assert_eq!(
        ledger(&checked).declaration_match(&profile),
        DeclarationMatch::Matching
    );
    assert!(!ledger(&checked).permits_acceptance());
    assert_eq!(
        disposition(&checked, &profile),
        CompatibilityDisposition::Inconclusive
    );

    let mismatched_text = text.replace(&profile.target.elf_sha256, &"3".repeat(64));
    let mismatch = declared_engine(&default_program_dir(), &mismatched_text);
    assert!(matches!(
        run_checked(&mismatch, &scenarios, NonZeroUsize::MIN),
        Err(CheckedCampaignError::IdentityMismatch {
            field: "elf_sha256",
            ..
        })
    ));

    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let after_registration = engine.run_campaign_with_adapter(target, 0, &scenarios, &prepared);
    assert_eq!(after_registration.to_json(), checked.to_json());

    let mut in_memory = profile;
    in_memory.source = Default::default();
    let engine =
        engine.with_property_requirements(PropertyRequirements::from_profile(&in_memory).unwrap());
    let checked = run_checked(&engine, &scenarios, NonZeroUsize::MIN)
        .unwrap()
        .unwrap();
    assert_eq!(ledger(&checked).declaration_sha256, None);
    assert_eq!(
        ledger(&checked).identity,
        Some(IdentityBinding::Unestablished)
    );
    assert_eq!(
        disposition(&checked, &in_memory),
        CompatibilityDisposition::Inconclusive
    );
    let unchecked = engine.run_campaign(target, 0, &scenarios);
    assert_eq!(ledger(&unchecked).identity, None);
    assert_eq!(
        disposition(&unchecked, &in_memory),
        CompatibilityDisposition::Verified
    );
}

#[test]
fn checked_serial_and_parallel_match_ordered_unchecked_execution_for_both_flavors() {
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    for (flavor, name) in [
        (EscrowFlavor::Corrected, CORRECTED_ELF),
        (EscrowFlavor::Vulnerable, VULNERABLE_ELF),
    ] {
        let mut first = real_scenario();
        first.target = flavor.target_id().into();
        let mut second = first.clone();
        second.seed += 1;
        let mut third = first.clone();
        third.name.push_str(" third");
        third.extensions.push(MintExtension::TransferHook);
        let scenarios = [first, second, third];
        let text = real_declaration(&scenarios, &fixture_elf(name));
        let engine = declared_engine(&default_program_dir(), &text);
        let target = flavor.target_id();
        let expected = engine.run_campaign(target, 0, &scenarios);
        for jobs in [
            NonZeroUsize::MIN,
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::MAX,
        ] {
            let campaign = run_checked(&engine, &scenarios, jobs).unwrap().unwrap();
            assert_eq!(campaign.to_json(), expected.to_json());
            for (run, scenario) in campaign.runs.iter().zip(&scenarios) {
                assert_eq!(&run.scenario, scenario);
                let evidence = run
                    .trace
                    .as_ref()
                    .unwrap()
                    .required_property_evidence
                    .as_ref()
                    .unwrap();
                assert_eq!(evidence.identity, Some(IdentityBinding::Bound));
                assert_eq!(
                    evidence.declaration_sha256,
                    Some(evidence_sha256(text.as_bytes()))
                );
            }
        }
    }
}

#[test]
fn checked_cancellation_skips_preparation_and_discards_partial_runs() {
    struct CancelOnEvaluation {
        flag: Arc<AtomicBool>,
        steps: Arc<AtomicUsize>,
    }

    impl Invariant for CancelOnEvaluation {
        fn def(&self) -> InvariantDef {
            InvariantDef {
                id: "CANCEL-TEST",
                ..ACCT_001
            }
        }

        fn evaluate(&self, _: &StepRecord) -> Verdict {
            self.steps.fetch_add(1, Ordering::Relaxed);
            self.flag.store(true, Ordering::Relaxed);
            Verdict::NotApplicable
        }
    }

    let scenario = real_scenario();
    let empty_dir = tempfile::tempdir().unwrap();
    assert!(
        Engine::with_program_dir(empty_dir.path())
            .run_campaign_checked(
                &scenario.target,
                0,
                std::slice::from_ref(&scenario),
                NonZeroUsize::new(2).unwrap(),
                &AtomicBool::new(true)
            )
            .unwrap()
            .is_none()
    );

    let flag = Arc::new(AtomicBool::new(false));
    let steps = Arc::new(AtomicUsize::new(0));
    let mut engine = Engine::new();
    engine.register_invariant(CancelOnEvaluation {
        flag: flag.clone(),
        steps: steps.clone(),
    });
    let scenarios = [scenario.clone(), scenario];
    assert!(
        engine
            .run_campaign_checked(
                &scenarios[0].target,
                0,
                &scenarios,
                NonZeroUsize::MIN,
                &flag
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(steps.load(Ordering::Relaxed), scenarios[0].actions.len());
}

#[test]
fn sample_checksums_hold() {
    let sums = include_str!("../../../fixtures/declaration-identity/SHA256SUMS");
    let samples = [
        ("campaign-bound-v1.json", BOUND),
        ("campaign-mismatched-v1.json", MISMATCHED),
        ("campaign-unbound-v1.json", UNBOUND),
        ("declaration-edited-v1.json", EDITED),
        ("declaration-other-binary-v1.json", OTHER_BINARY),
        ("declaration-v1.json", DECLARED),
        ("../saved-evidence/campaign-v1.json", HISTORICAL),
    ];
    let expected: String = samples
        .iter()
        .map(|(name, text)| format!("{}  {name}\n", evidence_sha256(text.as_bytes())))
        .collect();
    assert_eq!(sums, expected);
}

#[test]
fn recorded_reasons_do_not_bind_a_mismatched_declaration() {
    let profile = declaration(OTHER_BINARY);
    let campaign = record(&profile, TEST_LOCK);
    let ledger = ledger(&campaign);
    assert_eq!(ledger.identity, Some(IdentityBinding::Mismatched));
    assert!(!ledger.is_complete());
    assert_eq!(ledger.is_satisfied(), None);
}

#[test]
fn the_worker_path_refuses_an_identity_mismatch_before_any_worker_starts() {
    use tokenscope_core::isolated::{ProcessRunner, WorkerLimits, run_isolated_processes_checked};
    set_runtime_dependency_lock_sha256(TEST_LOCK).unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CORRECTED_ELF), NO_DISPATCH_ELF).unwrap();
    let scenarios = [real_scenario()];
    let text = real_declaration(&scenarios, &fixture_elf(CORRECTED_ELF));
    let engine = declared_engine(dir.path(), &text);
    // The runner points at nothing: if a worker were started the slot would be `start_failed`.
    let runner = ProcessRunner::new("/nonexistent/tokenscope-worker");
    let error = run_isolated_processes_checked(
        &engine,
        &runner,
        &scenarios[0].target,
        &scenarios,
        WorkerLimits::default(),
        &AtomicBool::new(false),
        None,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CheckedCampaignError::IdentityMismatch {
            field: "elf_sha256",
            ..
        }
    ));
    // Cancellation before the check returns nothing.
    assert!(
        run_isolated_processes_checked(
            &engine,
            &runner,
            &scenarios[0].target,
            &scenarios,
            WorkerLimits::default(),
            &AtomicBool::new(true),
            None,
        )
        .unwrap()
        .is_none()
    );
}
