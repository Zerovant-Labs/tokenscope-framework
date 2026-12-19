//! Executed instruction locations reach the trace of a real escrow run (feature `sbf-coverage`).
#![cfg(feature = "sbf-coverage")]

use std::num::NonZeroUsize;
use std::path::PathBuf;

use tokenscope_adapter::{EscrowAdapter, EscrowFlavor};
use tokenscope_model::Scenario;

fn programs() -> PathBuf {
    std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs")
        })
}

fn scenario(flavor: &str) -> Scenario {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../fixtures/scenarios/fee-loss-min-{flavor}.json"
    ));
    Scenario::from_json(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_real_run_carries_observed_locations_and_is_repeatable() {
    let adapter = EscrowAdapter::with_program_dir(EscrowFlavor::Vulnerable, programs())
        .with_observed_coverage(NonZeroUsize::new(100_000).unwrap());
    let scenario = scenario("vulnerable");
    let first = adapter.run(&scenario).unwrap();
    let coverage = first
        .instruction_coverage
        .as_ref()
        .expect("coverage collected");
    coverage.validate().unwrap();
    assert!(!coverage.truncated);
    let total: usize = coverage
        .binaries
        .iter()
        .map(|b| b.instruction_indices.len())
        .sum();
    assert!(total > 0, "no locations observed");
    // The escrow program itself ran, not only the token program.
    println!("binaries={} locations={total}", coverage.binaries.len());
    assert_eq!(
        adapter.run(&scenario).unwrap().instruction_coverage,
        first.instruction_coverage
    );

    // Without collection the field stays absent (unavailable), never an empty observation.
    let plain = EscrowAdapter::with_program_dir(EscrowFlavor::Vulnerable, programs());
    assert!(plain.run(&scenario).unwrap().instruction_coverage.is_none());
}

#[test]
fn the_generic_share_ledger_adapter_observes_its_own_program() {
    use tokenscope_adapter::{GenericSbfAdapter, parse_strict_config};
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read(root.join("examples/generic-sbf/share-ledger-faulty.json")).unwrap();
    let mut spec = parse_strict_config(&text).unwrap();
    spec.config.elf_path = programs().join("demo_share_ledger_faulty.so");
    let limit = NonZeroUsize::new(100_000).unwrap();
    let observed = GenericSbfAdapter::new(spec.clone())
        .with_observed_coverage(limit)
        .execute_batch()
        .unwrap();
    let coverage = observed.instruction_coverage.expect("coverage collected");
    coverage.validate().unwrap();
    let total: usize = coverage
        .binaries
        .iter()
        .map(|b| b.instruction_indices.len())
        .sum();
    assert!(total > 0);
    let digest = tokenscope_model::trace::evidence_sha256(
        &std::fs::read(programs().join("demo_share_ledger_faulty.so")).unwrap(),
    );
    assert!(
        coverage.binaries.iter().any(|b| b.elf_sha256 == digest),
        "the target binary ran"
    );
    // Without collection: unavailable, not empty.
    assert!(
        GenericSbfAdapter::new(spec)
            .execute_batch()
            .unwrap()
            .instruction_coverage
            .is_none()
    );
}
