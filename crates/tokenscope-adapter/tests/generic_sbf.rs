//! Integration tests for GenericSbfAdapter and SbfRpcHandler.

use std::{path::PathBuf, str::FromStr};

use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::pausable,
    instruction::{AuthorityType, TokenInstruction},
};
use tokenscope_adapter::{
    AccountSetupSpec, CheckLocation, CheckSpec, ExtraProgramSpec, GenericBatchSpec,
    GenericSbfAdapter, GenericSbfConfig, GenericSbfSession, MintSetupSpec, QuantitySpec,
    SbfAccountMetaSpec, SbfCallSpec, SbfRpcHandler, SbfRpcRequest, SeedSpec, TargetAdapter,
    U64FieldSpec, default_program_dir, findings_to_sarif,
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
fn generic_deploy_validates_account_size_and_pda_seeds_before_loading_programs() {
    let mut cfg = build_escrow_generic_config("unavailable-test-fixture.so");
    cfg.accounts[1].space = Some(solana_system_interface::MAX_PERMITTED_DATA_LENGTH as usize + 1);
    assert!(matches!(
        GenericSbfSession::deploy(cfg.clone()),
        Err(ExecError::Setup { step, .. }) if step == "account-data-limit"
    ));
    cfg.accounts[1].space = None;
    cfg.accounts[1].kind = "pda".into();
    cfg.accounts[1].pda_seeds = vec![SeedSpec::Utf8 {
        value: "a".repeat(solana_pubkey::MAX_SEED_LEN + 1),
    }];
    assert!(matches!(
        GenericSbfSession::deploy(cfg),
        Err(ExecError::Setup { step, .. }) if step == "pda-seed-limit"
    ));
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

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn meta(label: &str, is_signer: bool, is_writable: bool) -> SbfAccountMetaSpec {
    SbfAccountMetaSpec {
        label: label.into(),
        pubkey: None,
        is_signer,
        is_writable,
    }
}

fn simple_system_account(label: &str, role: &str) -> AccountSetupSpec {
    AccountSetupSpec {
        label: label.into(),
        pubkey: None,
        role: role.into(),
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
    }
}

fn simple_token_account(
    label: &str,
    role: &str,
    mint: &str,
    owner: &str,
    initial_amount: u64,
) -> AccountSetupSpec {
    AccountSetupSpec {
        label: label.into(),
        pubkey: None,
        role: role.into(),
        kind: "token".into(),
        mint: Some(mint.into()),
        owner_label: Some(owner.into()),
        associated: false,
        initial_amount: Some(initial_amount),
        lamports: None,
        space: None,
        data_hex: None,
        pda_seeds: vec![],
        pda_program_label: None,
        u64_fields: vec![],
        authority_offsets: vec![],
    }
}

fn approve_call(amount: u64) -> SbfCallSpec {
    SbfCallSpec {
        program_label: Some("token2022".into()),
        data_hex: hex_bytes(&TokenInstruction::Approve { amount }.pack()),
        accounts: vec![
            meta("source", false, true),
            meta("delegate", false, false),
            meta("owner", true, false),
        ],
        caller_label: Some("owner".into()),
        caller_role: Some("depositor".into()),
        fn_name: Some("approve".into()),
    }
}

fn forwarded_delegate_transfer_call(
    amount: u64,
    source_writable: bool,
    delegate_signer: bool,
) -> SbfCallSpec {
    SbfCallSpec {
        program_label: Some("forwarder".into()),
        data_hex: hex_bytes(
            &TokenInstruction::TransferChecked {
                amount,
                decimals: 6,
            }
            .pack(),
        ),
        accounts: vec![
            meta("token2022", false, false),
            meta("source", false, source_writable),
            meta("mint", false, false),
            meta("dest", false, true),
            meta("delegate", delegate_signer, false),
        ],
        caller_label: Some("delegate".into()),
        caller_role: Some("user".into()),
        fn_name: Some("forwarded_transfer".into()),
    }
}

fn build_forwarder_token_config(target_id: &str) -> GenericSbfConfig {
    let dir: PathBuf = default_program_dir();
    GenericSbfConfig {
        target_id: target_id.into(),
        program_id: None,
        elf_path: dir.join("demo_hook.so"),
        extra_programs: vec![ExtraProgramSpec {
            label: "forwarder".into(),
            program_id: None,
            elf_path: dir.join("demo_forwarder.so"),
        }],
        mints: vec![MintSetupSpec {
            label: "mint".into(),
            seed_label: None,
            decimals: 6,
            transfer_fee_bp: None,
            maximum_fee: None,
            pausable: false,
            default_frozen: None,
            freeze_authority: None,
            permanent_delegate: None,
            hook_program_label: None,
        }],
        accounts: vec![
            simple_system_account("owner", "depositor"),
            simple_system_account("delegate", "user"),
            simple_token_account("source", "depositor", "mint", "owner", 1_000),
            simple_token_account("dest", "user", "mint", "delegate", 0),
        ],
        setup_calls: vec![],
    }
}

#[test]
fn generic_sbf_transaction_observes_multi_ix_cpi_invocations_and_atomic_rollback() {
    let batch = GenericBatchSpec {
        config: build_forwarder_token_config("generic-forwarder-tx"),
        scenario: None,
        calls: vec![],
        checks: vec![],
    };
    let adapter = GenericSbfAdapter::new(batch).with_transaction_steps(vec![
        vec![
            approve_call(500),
            forwarded_delegate_transfer_call(200, true, true),
        ],
        vec![
            forwarded_delegate_transfer_call(100, true, true),
            forwarded_delegate_transfer_call(10_000, true, true),
        ],
    ]);

    let sc = scenario_for(
        adapter.target_id(),
        None,
        vec![Action::generic(0), Action::generic(1)],
    );
    let trace = adapter.run(&sc).expect("forwarder transaction trace");
    assert_eq!(trace.steps.len(), 2);

    let step0 = &trace.steps[0];
    assert_eq!(step0.status, StepStatus::Ok);
    let obs0 = step0.observation.as_ref().expect("step 0 observation");
    assert_eq!(obs0.instruction_count, 2);
    assert!(
        obs0.invocations
            .iter()
            .any(|i| i.depth == 1 && i.program_label == "forwarder" && i.succeeded),
        "expected depth-1 forwarder invocation: {:?}",
        obs0.invocations
    );
    assert!(
        obs0.invocations
            .iter()
            .any(|i| i.depth == 2 && i.program_label == "token2022" && i.succeeded),
        "expected depth-2 token2022 CPI invocation: {:?}",
        obs0.invocations
    );
    assert!(
        obs0.privilege_violations.is_empty(),
        "unexpected privilege violations: {:?}",
        obs0.privilege_violations
    );

    let step1 = &trace.steps[1];
    assert!(
        matches!(step1.status, StepStatus::Failed { .. }),
        "expected step 1 failure, got {:?}",
        step1.status
    );
    assert_eq!(step1.raw_before, step1.raw_after);
    let obs1 = step1.observation.as_ref().expect("step 1 observation");
    assert_eq!(obs1.instruction_count, 2);
    assert!(
        obs1.value_flows.iter().all(|f| f.delta == 0),
        "failed atomic transaction must have zero net value flows: {:?}",
        obs1.value_flows
    );
    assert!(
        obs1.privilege_violations.is_empty(),
        "unexpected privilege violations on rollback: {:?}",
        obs1.privilege_violations
    );
}

#[test]
fn generic_sbf_observes_mint_and_account_authority_freeze_and_pause_transitions() {
    let dir: PathBuf = default_program_dir();
    let cfg = GenericSbfConfig {
        target_id: "generic-mint-account-transitions".into(),
        program_id: None,
        elf_path: dir.join("demo_hook.so"),
        extra_programs: vec![],
        mints: vec![MintSetupSpec {
            label: "mint".into(),
            seed_label: None,
            decimals: 6,
            transfer_fee_bp: Some(100),
            maximum_fee: Some(u64::MAX),
            pausable: true,
            default_frozen: None,
            freeze_authority: Some(true),
            permanent_delegate: None,
            hook_program_label: None,
        }],
        accounts: vec![
            simple_system_account("owner", "depositor"),
            simple_system_account("delegate", "user"),
            simple_system_account("new_fee_auth", "admin"),
            simple_token_account("source", "depositor", "mint", "owner", 1_000),
        ],
        setup_calls: vec![],
    };

    let mut sess = GenericSbfSession::deploy(cfg).expect("deploy transitions session");
    let resolved = sess.resolved_accounts();
    let new_fee_auth_pk =
        Pubkey::from_str(resolved.get("new_fee_auth").expect("new_fee_auth pubkey"))
            .expect("parse new_fee_auth pubkey");
    let token_pid = spl_token_2022_interface::id();
    let dummy = Pubkey::new_unique();

    let approve_obs = sess.call(&approve_call(250)).expect("approve call");
    assert_eq!(approve_obs.status, "ok", "{:?}", approve_obs.revert_reason);
    assert!(
        approve_obs
            .privilege_changes
            .iter()
            .any(|p| p.action == "delegate_change" && p.target == "source"),
        "expected delegate_change privilege change: {:?}",
        approve_obs.privilege_changes
    );

    let freeze_obs = sess
        .call(&SbfCallSpec {
            program_label: Some("token2022".into()),
            data_hex: hex_bytes(&TokenInstruction::FreezeAccount.pack()),
            accounts: vec![
                meta("source", false, true),
                meta("mint", false, false),
                meta("payer", true, false),
            ],
            caller_label: Some("payer".into()),
            caller_role: Some("admin".into()),
            fn_name: Some("freeze_account".into()),
        })
        .expect("freeze call");
    assert_eq!(freeze_obs.status, "ok", "{:?}", freeze_obs.revert_reason);
    assert!(
        freeze_obs
            .state_deltas
            .iter()
            .any(|d| d.var_name == "frozen"
                && d.contract == "source"
                && d.before == serde_json::json!(false)
                && d.after == serde_json::json!(true)),
        "expected frozen state delta: {:?}",
        freeze_obs.state_deltas
    );

    let pause_ix = pausable::instruction::pause(&token_pid, &dummy, &dummy, &[]).expect("pause ix");
    let pause_obs = sess
        .call(&SbfCallSpec {
            program_label: Some("token2022".into()),
            data_hex: hex_bytes(&pause_ix.data),
            accounts: vec![meta("mint", false, true), meta("payer", true, false)],
            caller_label: Some("payer".into()),
            caller_role: Some("admin".into()),
            fn_name: Some("pause".into()),
        })
        .expect("pause call");
    assert_eq!(pause_obs.status, "ok", "{:?}", pause_obs.revert_reason);
    assert!(
        pause_obs
            .state_deltas
            .iter()
            .any(|d| d.var_name == "mint_paused"
                && d.contract == "mint"
                && d.before == serde_json::json!(false)
                && d.after == serde_json::json!(true)),
        "expected mint_paused state delta: {:?}",
        pause_obs.state_deltas
    );

    let set_auth_data = TokenInstruction::SetAuthority {
        authority_type: AuthorityType::TransferFeeConfig,
        new_authority: Some(new_fee_auth_pk).into(),
    }
    .pack();
    let set_auth_obs = sess
        .call(&SbfCallSpec {
            program_label: Some("token2022".into()),
            data_hex: hex_bytes(&set_auth_data),
            accounts: vec![meta("mint", false, true), meta("payer", true, false)],
            caller_label: Some("payer".into()),
            caller_role: Some("admin".into()),
            fn_name: Some("set_transfer_fee_config_authority".into()),
        })
        .expect("set_authority call");
    assert_eq!(
        set_auth_obs.status, "ok",
        "{:?}",
        set_auth_obs.revert_reason
    );
    assert!(
        set_auth_obs.privilege_changes.iter().any(|p| {
            p.action == "mint_authority_change"
                && p.subject == "mint.transfer_fee_config_authority"
                && p.target == "mint"
        }),
        "expected mint_authority_change privilege change: {:?}",
        set_auth_obs.privilege_changes
    );
}

#[test]
fn generic_sbf_cpi_privilege_demotion_is_rejected_without_violation() {
    let mut cfg = build_forwarder_token_config("generic-forwarder-privilege-demotion");
    cfg.setup_calls.push(approve_call(500));
    let mut sess = GenericSbfSession::deploy(cfg).expect("deploy demotion session");

    let readonly_obs = sess
        .call(&forwarded_delegate_transfer_call(100, false, true))
        .expect("readonly source forwarded call");
    assert_eq!(readonly_obs.status, "reverted");
    assert_eq!(readonly_obs.raw_before, readonly_obs.raw_after);
    assert!(
        readonly_obs.privilege_violations.is_empty(),
        "unexpected privilege violations: {:?}",
        readonly_obs.privilege_violations
    );

    let non_signer_obs = sess
        .call(&forwarded_delegate_transfer_call(100, true, false))
        .expect("non-signer delegate forwarded call");
    assert_eq!(non_signer_obs.status, "reverted");
    assert_eq!(non_signer_obs.raw_before, non_signer_obs.raw_after);
    assert!(
        non_signer_obs.privilege_violations.is_empty(),
        "unexpected privilege violations: {:?}",
        non_signer_obs.privilege_violations
    );
}

#[test]
fn batch_property_ledger_distinguishes_held_missing_and_unresolved() {
    use tokenscope_adapter::generic_checks::evaluate_batch_evidence;
    use tokenscope_model::{RequiredPropertyOutcome, compatibility_profile::PropertyProducer};

    let elf = "demo_escrow_corrected.so";
    let mut spec = GenericBatchSpec {
        config: build_escrow_generic_config(elf),
        scenario: None,
        calls: vec![deposit_call(1_000), deposit_call(1_000)],
        checks: vec![accounting_check()],
    };
    let mut output = run_with_check(elf, 1_000);
    let ledger = evaluate_batch_evidence(&spec, &output).unwrap();
    assert_eq!(
        ledger.records[0].property.producer_namespace,
        PropertyProducer::BatchCheck
    );
    assert_eq!(ledger.records[0].outcome, RequiredPropertyOutcome::Held);
    assert_eq!(ledger.records[1].outcome, RequiredPropertyOutcome::Missing);
    output.steps[0].value_flows.clear();
    spec.checks[0].left.as_mut().unwrap().measure = "before".into();
    let changed = evaluate_batch_evidence(&spec, &output).unwrap();
    assert_ne!(changed.records[0].property, ledger.records[0].property);
    assert!(matches!(
        changed.records[0].outcome,
        RequiredPropertyOutcome::Unknown { .. }
    ));
    spec.checks[0].step = Some("other".into());
    assert!(matches!(
        evaluate_batch_evidence(&spec, &output).unwrap().records[0].outcome,
        RequiredPropertyOutcome::Inapplicable { .. }
    ));
    spec.checks.push(spec.checks[0].clone());
    assert!(evaluate_batch_evidence(&spec, &output).is_err());
}

#[test]
fn invocation_graph_shows_the_observed_cpi_tree_and_what_it_cannot_know() {
    let batch = GenericBatchSpec {
        config: build_forwarder_token_config("generic-forwarder-graph"),
        scenario: None,
        calls: vec![],
        checks: vec![],
    };
    let calls = vec![
        approve_call(500),
        forwarded_delegate_transfer_call(200, true, true),
    ];
    let adapter = GenericSbfAdapter::new(batch).with_transaction_steps(vec![calls.clone()]);
    let sc = scenario_for(adapter.target_id(), None, vec![Action::generic(0)]);
    let trace = adapter.run(&sc).expect("forwarder transaction trace");
    let observation = trace.steps[0].observation.as_ref().unwrap();
    let top_level: Vec<_> = calls.iter().map(|c| c.declared_privileges()).collect();
    let graph = observation.invocation_graph(&top_level);

    // Two top-level instructions, and the forwarder's CPI into Token-2022 under the second.
    assert!(graph.is_fully_resolved(), "{graph:?}");
    assert!(graph.max_depth >= 2);
    let cpi = graph
        .nodes
        .iter()
        .find(|n| n.depth == 2 && n.program_label == "token2022")
        .expect("the CPI into token2022");
    let edge = graph
        .edges
        .iter()
        .find(|e| e.child == cpi.index)
        .expect("its caller");
    assert_eq!(graph.nodes[edge.parent].program_label, "forwarder");
    assert!(graph.dependencies["forwarder"].contains(&"token2022".to_string()));

    // Privilege: observed for the declared top-level instructions, unobserved for the CPI.
    use tokenscope_model::invocation_graph::PrivilegeEvidence;
    assert!(matches!(
        cpi.privilege,
        PrivilegeEvidence::Unobserved { .. }
    ));
    assert!(
        graph
            .nodes
            .iter()
            .filter(|n| n.depth == 1)
            .all(|n| matches!(n.privilege, PrivilegeEvidence::Observed { .. }))
    );
    assert!(!graph.privilege_fully_observed());

    // The same step gives the same bytes.
    assert_eq!(
        graph.to_json(),
        observation.invocation_graph(&top_level).to_json()
    );
}
