//! Declaration identity over the checked-in synthetic samples.

use tokenscope_invariants::{InvariantRegistry, PropertyRequirements};
use tokenscope_model::compatibility_profile::{
    CompatibilityDisposition, CompatibilityProfile, ObservedProfileContext,
};
use tokenscope_model::evidence_view::{
    ComparisonEligibility, Evidence, compare_imported_evidence, import_campaign,
};
use tokenscope_model::trace::{CatalogEvidenceGap, evidence_sha256};
use tokenscope_model::{Campaign, DeclarationMatch, IdentityBinding, RequiredPropertyEvidence};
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
    assert!(!written.contains("declaration_sha256") && !written.contains("\"identity\""));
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
    let bound = import_campaign(BOUND).unwrap();
    let edited = record(&declaration(EDITED), &lock).to_json();
    for (other, state) in [
        (edited.as_str(), ComparisonEligibility::Incompatible),
        (HISTORICAL, ComparisonEligibility::Unavailable),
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
    for (elf_sha256, identity) in [
        (evidence_sha256(&elf), IdentityBinding::Bound),
        ("3".repeat(64), IdentityBinding::Mismatched),
    ] {
        let text = DECLARED.replace(&saved_elf, &elf_sha256);
        let requirements = PropertyRequirements::from_profile(&declaration(&text)).unwrap();
        let run = tokenscope_core::Engine::new()
            .with_property_requirements(requirements)
            .run_scenario(&scenario);
        let trace = run.trace.expect("the run is not stopped by a mismatch");
        let ledger = trace.required_property_evidence.unwrap();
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
