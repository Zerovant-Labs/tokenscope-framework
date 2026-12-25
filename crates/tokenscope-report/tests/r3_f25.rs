//! F25: pack reports keep every kind of verdict, its count and its evidence link.

use tokenscope_adapter::r3::pack_registry::*;
use tokenscope_adapter::r3::properties::{PropertyResult, Verdict};
use tokenscope_adapter::{EscrowAdapter, EscrowFlavor};
use tokenscope_model::r3::execution_v2::{CapabilityStatus, EvidenceRef};
use tokenscope_model::r3::{Digest, Id, SafeText};
use tokenscope_model::{Action, MintSpec, SCHEMA_VERSION, Scenario, TransferFeeParams};
use tokenscope_report::r3::pack_report::*;

const VALID: &str = include_str!("../../../fixtures/r3/PACK-1/valid.json");

fn id(text: &str) -> Id {
    Id::try_from(text).unwrap()
}

fn target() -> PackTarget {
    let fixtures: serde_json::Value = serde_json::from_str(VALID).unwrap();
    PackTarget::from_json(fixtures["records"]["target"].to_string().as_bytes()).unwrap()
}

fn case(name: &str, results: Vec<PropertyResult>) -> PackCase {
    PackCase {
        case_id: id(name),
        target: target(),
        fixture: OwnedEscrow.descriptor().fixtures[0].id.clone(),
        results,
        evidence: EvidenceRef {
            id: id(&format!("{name}.trace")),
            sha256: Digest::try_from("ab".repeat(32)).unwrap(),
        },
    }
}

/// Select the pack through the registry, run the real program and compare every step.
fn against_the_program(flavor: EscrowFlavor) -> Vec<Vec<PropertyResult>> {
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
            actions: vec![Action::Deposit { amount: 1000 }, Action::Withdraw],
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
fn mixed_controls_keep_their_counts_and_links() {
    let registry = PackRegistry::builtin().unwrap();
    let corrected = against_the_program(EscrowFlavor::Corrected);
    let vulnerable = against_the_program(EscrowFlavor::Vulnerable);

    // Nothing was observed, so nothing is held.
    let model = OwnedEscrow.reference_model();
    let start = model.initialize(&OwnedEscrow.fixtures()[0]).unwrap();
    let unobserved = model.compare(&start, &Default::default());

    let mut unsupported = case("unsupported-encoding", Vec::new());
    unsupported.target.encoding = id("other");

    let cases = [
        case("corrected-deposit", corrected[0].clone()),
        case("vulnerable-deposit", vulnerable[0].clone()),
        case("unobserved", unobserved),
        case("no-results", Vec::new()),
        unsupported,
    ];
    let report = PackReport::compose(&registry, &cases).unwrap();

    let [group] = report.groups.as_slice() else {
        panic!("{:?}", report.groups)
    };
    let properties = group.properties.len() as u64;
    assert_eq!(group.counts.violated, 1);
    assert_eq!(group.counts.held, 2 * properties - 1);
    assert_eq!(group.counts.missing_evidence, 2 * properties);
    let liability = group
        .properties
        .iter()
        .find(|row| row.property.id.as_str() == "owned-escrow.liability")
        .unwrap();
    assert_eq!(liability.counts.violated, 1);
    assert_eq!(liability.observations.len(), 4);

    let [refusal] = report.refused.as_slice() else {
        panic!("{:?}", report.refused)
    };
    assert_eq!(refusal.code, "unsupported");

    let json = report.to_json();
    let markdown = report.to_markdown();
    for case in &cases {
        for surface in [&json, &markdown] {
            assert!(surface.contains(case.evidence.id.as_str()), "{surface}");
        }
    }
    let model_versus_observation = "escrow.recorded: model 980 token-units, observed 1000";
    assert!(json.contains(model_versus_observation));
    assert!(markdown.contains(model_versus_observation));
    assert!(markdown.contains("escrow.recorded = 1000 token-units"));
    assert!(markdown.contains("; confidence "));
    assert!(markdown.contains("escrow.recorded = not observed"));
    assert!(markdown.contains(&format!(
        "violated 1, not applicable 0, missing evidence {}",
        2 * properties
    )));

    let mut reversed = cases.to_vec();
    reversed.reverse();
    assert_eq!(
        PackReport::compose(&registry, &reversed).unwrap().to_json(),
        json
    );
}

#[test]
fn what_the_backend_cannot_decide_is_not_held_and_targets_with_other_limits_stay_apart() {
    let registry = PackRegistry::builtin().unwrap();
    let results = against_the_program(EscrowFlavor::Corrected)[0].clone();

    let mut extra = case("extra-instruction", results.clone());
    extra.target.instructions.push(id("zz-sweep"));
    let report = PackReport::compose(&registry, &[case("plain", results.clone()), extra]).unwrap();
    assert_eq!(report.groups.len(), 2);

    // The pack needs a capability that the backend says it does not have.
    let needed = OwnedEscrow.descriptor().capabilities[0];
    let mut without = case("without-capability", Vec::new());
    let reported = without.target.capabilities.as_mut().unwrap();
    let capability = reported.0.iter_mut().find(|c| c.id == needed).unwrap();
    capability.status = CapabilityStatus::Unavailable;
    capability.reason = Some(SafeText::sanitize("not on this backend"));
    let report = PackReport::compose(&registry, &[without]).unwrap();
    assert!(report.groups.is_empty());
    assert_eq!(report.refused[0].code, "unsupported");
}

#[test]
fn inconsistent_cases_are_refused() {
    let registry = PackRegistry::builtin().unwrap();
    let results = against_the_program(EscrowFlavor::Corrected)[0].clone();
    let refused = |cases: &[PackCase]| PackReport::compose(&registry, cases).unwrap_err().message;

    let good = case("a", results.clone());
    assert!(refused(&[good.clone(), good.clone()]).contains("repeated"));

    let mut twice = good.clone();
    twice.results.push(results[0].clone());
    assert!(refused(&[twice]).contains("two results"));

    let mut forged = good.clone();
    forged.results[0].property.definition_sha256 = Digest::try_from("cd".repeat(32)).unwrap();
    assert!(refused(&[forged]).contains("does not define"));

    let mut elsewhere = good.clone();
    elsewhere.fixture = id("other");
    assert!(refused(&[elsewhere]).contains("no fixture"));

    let mut unplanned = good;
    unplanned.target.encoding = id("other");
    assert!(refused(&[unplanned]).contains("refused target"));
    assert!(results.iter().all(|r| r.verdict == Verdict::Held));
}
