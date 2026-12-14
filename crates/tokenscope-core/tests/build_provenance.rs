//! Build provenance uses an isolated test process because the lock digest is set once.

use tokenscope_core::Engine;
use tokenscope_scenarios::builtin_suite;

const FIXED: &str = "demo-escrow-corrected";

#[test]
fn escrow_campaign_records_the_loaded_elf_and_configuration_identity() {
    let scenario = builtin_suite(FIXED).remove(0);
    const LOCK_SHA256: &str = "b82b0a1dc7258e157ae61b3f8647fb62908bbe9a6e6b1808a3363d30a257f9bb";

    let engine = Engine::new();
    let standalone = engine.run_campaign(FIXED, 0, std::slice::from_ref(&scenario));
    assert_eq!(
        standalone.runs[0]
            .trace
            .as_ref()
            .unwrap()
            .provenance
            .as_ref()
            .unwrap()
            .runtime_dependency_lock_sha256,
        "unavailable"
    );

    assert!(tokenscope_adapter::set_runtime_dependency_lock_sha256("invalid").is_err());
    tokenscope_adapter::set_runtime_dependency_lock_sha256(LOCK_SHA256).unwrap();
    tokenscope_adapter::set_runtime_dependency_lock_sha256(LOCK_SHA256).unwrap();
    let campaign = engine.run_campaign(FIXED, 0, std::slice::from_ref(&scenario));
    let trace = campaign.runs[0].trace.as_ref().unwrap();
    let provenance = trace.provenance.as_ref().unwrap();
    let path = tokenscope_adapter::default_program_dir().join("demo_escrow_corrected.so");
    let bytes = std::fs::read(path).unwrap();
    let target = tokenscope_executor::derive_address(&format!("program/{FIXED}"));
    assert_eq!(
        provenance.program_elf_sha256[&target.to_string()],
        tokenscope_executor::sha256_hex(&bytes),
    );
    assert!(
        provenance
            .program_elf_sha256
            .values()
            .any(|digest| { *digest == tokenscope_executor::token_2022_elf_sha256() })
    );
    assert_eq!(
        provenance.scenario_config_sha256,
        tokenscope_executor::sha256_hex(scenario.to_json().as_bytes()),
    );
    assert_eq!(provenance.runtime_dependency_lock_sha256, LOCK_SHA256);
    assert_eq!(standalone.id, campaign.id);
    assert_eq!(standalone.runs[0].outcome, campaign.runs[0].outcome);
    assert_eq!(
        tokenscope_model::Campaign::from_json(&campaign.to_json()).unwrap(),
        campaign,
    );
    let mut old_trace = trace.clone();
    old_trace.provenance = None;
    let old_json = old_trace.to_json();
    assert!(!old_json.contains("provenance"));
    assert!(
        tokenscope_model::ExecutionTrace::from_json(&old_json)
            .unwrap()
            .provenance
            .is_none()
    );
}
