//! Integration tests for GenericSbfAdapter and SbfRpcHandler.

use std::path::PathBuf;

use tokenscope_adapter::{
    AccountSetupSpec, CheckLocation, CheckSpec, GenericBatchSpec, GenericSbfAdapter,
    GenericSbfConfig, MintSetupSpec, QuantitySpec, SbfAccountMetaSpec, SbfCallSpec, SbfRpcHandler,
    SbfRpcRequest, SeedSpec, TargetAdapter, U64FieldSpec, default_program_dir, findings_to_sarif,
};
use tokenscope_executor::ExecError;
use tokenscope_model::{
    Action, MintSpec, ObservationModel, SCHEMA_VERSION, Scenario, StepStatus, TransferFeeParams,
};

fn build_escrow_generic_config(elf_name: &str) -> GenericSbfConfig {
    let dir: PathBuf = default_program_dir();
    GenericSbfConfig {
        target_id: format!("generic-{elf_name}"),
        program_id: None,
        elf_path: dir.join(elf_name),
        extra_programs: vec![],
        mints: vec![MintSetupSpec {
            label: "mint".into(),
            seed_label: None,
            decimals: 6,
            transfer_fee_bp: Some(200),
            maximum_fee: Some(u64::MAX),
            pausable: false,
            default_frozen: None,
            freeze_authority: None,
            permanent_delegate: None,
            hook_program_label: None,
        }],
        accounts: vec![
            AccountSetupSpec {
                label: "depositor".into(),
                pubkey: None,
                role: "depositor".into(),
                kind: "system".into(),
                mint: None,
                owner_label: None,
                associated: false,
                initial_amount: None,
                lamports: None,
                space: None,
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            },
            AccountSetupSpec {
                label: "escrow_state".into(),
                pubkey: None,
                role: "protocol".into(),
                kind: "program_owned".into(),
                mint: None,
                owner_label: Some("target".into()),
                associated: false,
                initial_amount: None,
                lamports: None,
                space: Some(105),
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![U64FieldSpec {
                    name: "escrow_recorded".into(),
                    offset: 97,
                    kind: "liability".into(),
                    asset: Some("mint".into()),
                }],
                authority_offsets: vec![1],
            },
            AccountSetupSpec {
                label: "escrow_authority".into(),
                pubkey: None,
                role: "protocol".into(),
                kind: "pda".into(),
                mint: None,
                owner_label: None,
                associated: false,
                initial_amount: None,
                lamports: None,
                space: None,
                data_hex: None,
                pda_seeds: vec![
                    SeedSpec::Utf8 {
                        value: "escrow".into(),
                    },
                    SeedSpec::Account {
                        label: "escrow_state".into(),
                    },
                ],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            },
            AccountSetupSpec {
                label: "vault".into(),
                pubkey: None,
                role: "vault".into(),
                kind: "token".into(),
                mint: Some("mint".into()),
                owner_label: Some("escrow_authority".into()),
                associated: false,
                initial_amount: Some(0),
                lamports: None,
                space: None,
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            },
            AccountSetupSpec {
                label: "depositor_source".into(),
                pubkey: None,
                role: "depositor".into(),
                kind: "token".into(),
                mint: Some("mint".into()),
                owner_label: Some("depositor".into()),
                associated: false,
                initial_amount: Some(10_000),
                lamports: None,
                space: None,
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            },
        ],
        setup_calls: vec![SbfCallSpec {
            program_label: None,
            data_hex: "00".into(),
            accounts: vec![
                SbfAccountMetaSpec {
                    label: "escrow_state".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                },
                SbfAccountMetaSpec {
                    label: "depositor".into(),
                    pubkey: None,
                    is_signer: true,
                    is_writable: false,
                },
                SbfAccountMetaSpec {
                    label: "mint".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: false,
                },
                SbfAccountMetaSpec {
                    label: "vault".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: false,
                },
            ],
            caller_label: Some("depositor".into()),
            caller_role: Some("depositor".into()),
            fn_name: Some("init".into()),
        }],
    }
}

fn deposit_call(amount: u64) -> SbfCallSpec {
    let mut payload = vec![1u8];
    payload.extend_from_slice(&amount.to_le_bytes());
    let data_hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
    SbfCallSpec {
        program_label: None,
        data_hex,
        accounts: vec![
            SbfAccountMetaSpec {
                label: "escrow_state".into(),
                pubkey: None,
                is_signer: false,
                is_writable: true,
            },
            SbfAccountMetaSpec {
                label: "depositor".into(),
                pubkey: None,
                is_signer: true,
                is_writable: false,
            },
            SbfAccountMetaSpec {
                label: "depositor_source".into(),
                pubkey: None,
                is_signer: false,
                is_writable: true,
            },
            SbfAccountMetaSpec {
                label: "vault".into(),
                pubkey: None,
                is_signer: false,
                is_writable: true,
            },
            SbfAccountMetaSpec {
                label: "mint".into(),
                pubkey: None,
                is_signer: false,
                is_writable: false,
            },
            SbfAccountMetaSpec {
                label: "token2022".into(),
                pubkey: None,
                is_signer: false,
                is_writable: false,
            },
        ],
        caller_label: Some("depositor".into()),
        caller_role: Some("depositor".into()),
        fn_name: Some("deposit".into()),
    }
}

#[test]
fn generic_sbf_adapter_distinguishes_vulnerable_and_corrected_elfs() {
    let vuln = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    })
    .execute_batch()
    .expect("vulnerable generic batch");

    let corr = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_corrected.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    })
    .execute_batch()
    .expect("corrected generic batch");

    let v_step = &vuln.steps[0];
    assert_eq!(v_step.status, "ok");
    let v_vault = v_step
        .value_flows
        .iter()
        .find(|f| f.account == "vault" && f.kind == "balance")
        .unwrap();
    let v_rec = v_step
        .value_flows
        .iter()
        .find(|f| f.account == "escrow_state" && f.kind == "liability")
        .unwrap();
    assert_eq!(v_vault.delta, 980);
    assert_eq!(v_rec.delta, 1_000);

    let c_step = &corr.steps[0];
    let c_vault = c_step
        .value_flows
        .iter()
        .find(|f| f.account == "vault" && f.kind == "balance")
        .unwrap();
    let c_rec = c_step
        .value_flows
        .iter()
        .find(|f| f.account == "escrow_state" && f.kind == "liability")
        .unwrap();
    assert_eq!(c_vault.delta, 980);
    assert_eq!(c_rec.delta, 980);
}

#[test]
fn generic_sbf_rpc_snapshot_and_restore_rewind_svm_state() {
    let mut rpc = SbfRpcHandler::new();
    let (dep_res, exit1) = rpc.handle(SbfRpcRequest::Deploy {
        id: 1,
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
    });
    assert!(!exit1);
    assert_eq!(dep_res["ok"], serde_json::json!(true));

    let (snap_res, _) = rpc.handle(SbfRpcRequest::Snapshot { id: 2 });
    let snap_id = snap_res["result"]["snapshot_id"].as_u64().unwrap();

    let (call_res, _) = rpc.handle(SbfRpcRequest::Call {
        id: 3,
        call: Some(deposit_call(1_000)),
        calls: vec![],
    });
    assert_eq!(call_res["ok"], serde_json::json!(true));

    let (read_after, _) = rpc.handle(SbfRpcRequest::ReadAccount {
        id: 4,
        label: "vault".into(),
    });
    assert_eq!(read_after["result"]["token_amount"], serde_json::json!(980));

    let (rst_res, _) = rpc.handle(SbfRpcRequest::Restore {
        id: 5,
        snapshot_id: snap_id,
    });
    assert_eq!(rst_res["ok"], serde_json::json!(true));

    let (read_restored, _) = rpc.handle(SbfRpcRequest::ReadAccount {
        id: 6,
        label: "vault".into(),
    });
    assert_eq!(
        read_restored["result"]["token_amount"],
        serde_json::json!(0)
    );
}

fn accounting_check() -> CheckSpec {
    CheckSpec {
        id: "INV-ACCT-001".into(),
        title: "Credited liability equals tokens the vault received".into(),
        severity: "error".into(),
        step: Some("deposit".into()),
        must_succeed: true,
        left: Some(QuantitySpec {
            account: "escrow_state".into(),
            kind: "liability".into(),
            measure: "delta".into(),
            negate: false,
        }),
        right: Some(QuantitySpec {
            account: "vault".into(),
            kind: "balance".into(),
            measure: "delta".into(),
            negate: false,
        }),
        op: "eq".into(),
        location: Some(CheckLocation {
            uri: "programs/demo-escrow/src/lib.rs".into(),
            line: 1,
        }),
    }
}

fn run_with_check(elf: &str, amount: u64) -> tokenscope_adapter::GenericBatchOutput {
    GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config(elf),
        scenario: None,
        calls: vec![deposit_call(amount)],
        checks: vec![accounting_check()],
    })
    .execute_batch()
    .expect("generic batch with checks")
}

#[test]
fn generic_checks_flag_vulnerable_escrow_and_pass_corrected() {
    let vuln = run_with_check("demo_escrow_vulnerable.so", 1_000);
    assert_eq!(vuln.findings.len(), 1, "{:?}", vuln.findings);
    let finding = &vuln.findings[0];
    assert_eq!(finding.rule_id, "INV-ACCT-001");
    assert_eq!(finding.step_index, 0);
    assert!(
        finding.message.contains("observed 1000 vs 980"),
        "{}",
        finding.message
    );

    let corr = run_with_check("demo_escrow_corrected.so", 1_000);
    assert!(corr.findings.is_empty(), "{:?}", corr.findings);
}

#[test]
fn generic_checks_report_reverted_steps_and_render_sarif() {
    // Depositing more than the source holds reverts inside Token-2022.
    let out = run_with_check("demo_escrow_corrected.so", 1_000_000);
    assert_eq!(out.steps[0].status, "reverted");
    assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
    assert!(out.findings[0].message.contains("reverted"));

    let sarif = findings_to_sarif(&out.findings, "spec.json");
    assert_eq!(sarif["version"], "2.1.0");
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "INV-ACCT-001");
    assert_eq!(result["level"], "error");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "programs/demo-escrow/src/lib.rs"
    );
}

#[test]
fn generic_sbf_explicit_program_owned_pubkey_is_preserved() {
    let mut cfg = build_escrow_generic_config("demo_escrow_corrected.so");
    let explicit_state = "4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM";
    cfg.accounts[1].pubkey = Some(explicit_state.to_string());
    let sess = tokenscope_adapter::GenericSbfSession::deploy(cfg).expect("deploy with pubkey");
    let resolved = sess.resolved_accounts();
    assert_eq!(
        resolved.get("escrow_state").map(String::as_str),
        Some(explicit_state)
    );
    let ins = sess.inspect_label("escrow_state").expect("inspect state");
    assert_eq!(ins.data.len(), 105);
}

fn scenario_for(
    target: &str,
    transfer_fee: Option<TransferFeeParams>,
    actions: Vec<Action>,
) -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: "generic-adapter-test".into(),
        seed: 7,
        target: target.into(),
        mint: MintSpec {
            decimals: 6,
            transfer_fee,
        },
        extensions: vec![],
        initial_balance: 5_000,
        actions,
    }
}

#[test]
fn generic_sbf_adapter_rejects_target_mismatch() {
    let adapter = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    });
    let sc = scenario_for("wrong-target", None, vec![Action::generic(0)]);
    let err = adapter.run(&sc).expect_err("target mismatch must fail");
    match err {
        ExecError::Setup { step, detail } => {
            assert_eq!(step, "target-mismatch");
            assert!(detail.contains("wrong-target"), "{detail}");
        }
        other => panic!("expected ExecError::Setup, got {other:?}"),
    }
}

#[test]
fn generic_sbf_adapter_rejects_action_call_length_mismatch() {
    let one_call = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    });
    let target = one_call.target_id().to_string();
    let two_actions = scenario_for(
        &target,
        None,
        vec![
            Action::Deposit { amount: 1_000 },
            Action::Deposit { amount: 500 },
        ],
    );
    match one_call.run(&two_actions) {
        Err(ExecError::Setup { step, .. }) => assert_eq!(step, "action-call-count-mismatch"),
        other => panic!("expected ExecError::Setup for 1 call vs 2 actions, got {other:?}"),
    }

    let two_calls = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000), deposit_call(500)],
        checks: vec![],
    });
    let one_action = scenario_for(&target, None, vec![Action::Deposit { amount: 1_000 }]);
    match two_calls.run(&one_action) {
        Err(ExecError::Setup { step, .. }) => assert_eq!(step, "action-call-count-mismatch"),
        other => panic!("expected ExecError::Setup for 2 calls vs 1 action, got {other:?}"),
    }
}

#[test]
fn generic_sbf_adapter_rejects_action_kind_mismatch() {
    let adapter = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    });
    let sc = scenario_for(adapter.target_id(), None, vec![Action::Withdraw]);
    match adapter.run(&sc) {
        Err(ExecError::Setup { step, detail }) => {
            assert_eq!(step, "action-kind-mismatch");
            assert!(detail.contains("withdraw"), "{detail}");
        }
        other => panic!("expected ExecError::Setup for action kind mismatch, got {other:?}"),
    }
}

#[test]
fn generic_sbf_adapter_rejects_out_of_bounds_generic_slot() {
    let adapter = GenericSbfAdapter::new(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1_000)],
        checks: vec![],
    });
    let sc = scenario_for(adapter.target_id(), None, vec![Action::generic(99)]);
    match adapter.run(&sc) {
        Err(ExecError::Setup { step, detail }) => {
            assert_eq!(step, "action-slot-out-of-bounds");
            assert!(detail.contains("99"), "{detail}");
        }
        other => panic!("expected ExecError::Setup for out-of-bounds slot, got {other:?}"),
    }
}

fn build_demo_hook_batch() -> GenericBatchSpec {
    let dir: PathBuf = default_program_dir();
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: "demo-hook-generic".into(),
            program_id: None,
            elf_path: dir.join("demo_hook.so"),
            extra_programs: vec![],
            mints: vec![],
            accounts: vec![AccountSetupSpec {
                label: "counter".into(),
                pubkey: None,
                role: "protocol".into(),
                kind: "program_owned".into(),
                mint: None,
                owner_label: Some("target".into()),
                associated: false,
                initial_amount: None,
                lamports: None,
                space: Some(17),
                data_hex: None,
                pda_seeds: vec![],
                pda_program_label: None,
                u64_fields: vec![],
                authority_offsets: vec![],
            }],
            setup_calls: vec![],
        },
        scenario: None,
        calls: vec![
            SbfCallSpec {
                program_label: None,
                data_hex: "f001".into(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("admin".into()),
                fn_name: Some("set_reject_on".into()),
            },
            SbfCallSpec {
                program_label: None,
                data_hex: "f000".into(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("admin".into()),
                fn_name: Some("set_reject_off".into()),
            },
        ],
        checks: vec![],
    }
}

#[test]
fn generic_sbf_adapter_runs_non_escrow_demo_hook_with_generic_observations() {
    let adapter = GenericSbfAdapter::new(build_demo_hook_batch());
    let sc = scenario_for(
        adapter.target_id(),
        None,
        vec![Action::generic(0), Action::generic(1)],
    );
    let trace1 = adapter.run(&sc).expect("demo_hook generic run 1");
    let trace2 = adapter.run(&sc).expect("demo_hook generic run 2");

    assert_eq!(trace1.observation_model, ObservationModel::Generic);
    assert!(trace1.raw_initial.is_some());
    assert!(
        trace1.accounts.windows(2).all(|w| w[0].label <= w[1].label),
        "accounts must be deterministically sorted by label: {:?}",
        trace1.accounts
    );
    assert_eq!(trace1.accounts, trace2.accounts);

    assert_eq!(trace1.steps.len(), 2);
    let s0 = &trace1.steps[0];
    let s1 = &trace1.steps[1];
    assert_eq!(s0.status, StepStatus::Ok);
    assert_eq!(s1.status, StepStatus::Ok);
    assert!(s0.raw_before.is_some() && s0.raw_after.is_some());
    assert!(s1.raw_before.is_some() && s1.raw_after.is_some());

    let obs0 = s0.observation.as_ref().expect("step 0 observation");
    let obs1 = s1.observation.as_ref().expect("step 1 observation");
    let d0 = obs0
        .state_deltas
        .iter()
        .find(|d| d.contract == "counter" && d.var_name == "raw_data_digest")
        .expect("step 0 raw_data_digest delta on counter");
    let d1 = obs1
        .state_deltas
        .iter()
        .find(|d| d.contract == "counter" && d.var_name == "raw_data_digest")
        .expect("step 1 raw_data_digest delta on counter");
    assert_ne!(d0.before, d0.after);
    assert_eq!(d0.after, d1.before);
    assert_eq!(d0.before, d1.after);
}

#[test]
fn generic_sbf_adapter_with_scenario_mint_drives_fee_vs_plain_control() {
    let adapter = GenericSbfAdapter::with_scenario_mint(GenericBatchSpec {
        config: build_escrow_generic_config("demo_escrow_vulnerable.so"),
        scenario: None,
        calls: vec![deposit_call(1)],
        checks: vec![],
    });
    assert_eq!(adapter.batch().calls.len(), 1);

    let fee_sc = scenario_for(
        adapter.target_id(),
        Some(TransferFeeParams {
            basis_points: 200,
            maximum_fee: u64::MAX,
        }),
        vec![Action::generic_with_amount(0, 1_000)],
    );
    let plain_sc = scenario_for(
        adapter.target_id(),
        None,
        vec![Action::generic_with_amount(0, 1_000)],
    );

    let fee_trace = adapter.run(&fee_sc).expect("2% fee scenario run");
    let plain_trace = adapter.run(&plain_sc).expect("0% plain control run");

    assert_eq!(fee_trace.observation_model, ObservationModel::Generic);
    assert_eq!(plain_trace.observation_model, ObservationModel::Generic);

    let fee_obs = fee_trace.steps[0]
        .observation
        .as_ref()
        .expect("fee step observation");
    let fee_vault = fee_obs
        .value_flows
        .iter()
        .find(|f| f.account == "vault" && f.kind == "balance")
        .expect("fee vault balance flow");
    let fee_liab = fee_obs
        .value_flows
        .iter()
        .find(|f| f.account == "escrow_state" && f.kind == "liability")
        .expect("fee escrow liability flow");
    let fee_src = fee_obs
        .value_flows
        .iter()
        .find(|f| f.account == "depositor_source" && f.kind == "balance")
        .expect("fee depositor source flow");
    assert_eq!(fee_vault.delta, 980);
    assert_eq!(fee_liab.delta, 1_000);
    assert_eq!(fee_src.before, 5_000);
    assert_eq!(fee_src.after, 4_000);

    let plain_obs = plain_trace.steps[0]
        .observation
        .as_ref()
        .expect("plain step observation");
    let plain_vault = plain_obs
        .value_flows
        .iter()
        .find(|f| f.account == "vault" && f.kind == "balance")
        .expect("plain vault balance flow");
    let plain_liab = plain_obs
        .value_flows
        .iter()
        .find(|f| f.account == "escrow_state" && f.kind == "liability")
        .expect("plain escrow liability flow");
    assert_eq!(plain_vault.delta, 1_000);
    assert_eq!(plain_liab.delta, 1_000);
}
