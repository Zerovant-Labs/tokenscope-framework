//! Declaration identity over the checked-in synthetic samples.

use std::{num::NonZeroUsize, sync::atomic::AtomicBool};

use tokenscope_invariants::{InvariantRegistry, PropertyRequirements};
use tokenscope_model::compatibility_profile::{
    CompatibilityDisposition, CompatibilityProfile, ObservedProfileContext,
};
use tokenscope_model::evidence_view::{
    ComparisonEligibility, Evidence, compare_imported_evidence, import_campaign,
};
use tokenscope_model::trace::{CatalogEvidenceGap, IdentityMatch, evidence_sha256};
use tokenscope_model::{
    Campaign, DeclarationMatch, IdentityBinding, OutcomeClass, RequiredPropertyEvidence,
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
    let lock: &'static str = "1111111111111111111111111111111111111111111111111111111111111111";
    tokenscope_adapter::set_runtime_dependency_lock_sha256(lock).unwrap();
    let elf =
        std::fs::read(tokenscope_adapter::default_program_dir().join("demo_escrow_corrected.so"))
            .expect("build with scripts/build-programs.sh");
    let scenario = Campaign::from_json(HISTORICAL).unwrap().runs[0]
        .scenario
        .clone();
    let saved_elf = declaration(DECLARED).target.elf_sha256;
    let scenarios = [scenario.clone(), scenario];
    for (elf_sha256, expected_lock, identity) in [
        (
            evidence_sha256(&elf),
            lock.to_owned(),
            IdentityBinding::Bound,
        ),
        ("3".repeat(64), lock.to_owned(), IdentityBinding::Mismatched),
        (
            evidence_sha256(&elf),
            "2".repeat(64),
            IdentityBinding::Mismatched,
        ),
    ] {
        let text = DECLARED
            .replace(&saved_elf, &elf_sha256)
            .replace(lock, &expected_lock);
        let requirements = PropertyRequirements::from_profile(&declaration(&text)).unwrap();
        let engine = tokenscope_core::Engine::new().with_property_requirements(requirements);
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
