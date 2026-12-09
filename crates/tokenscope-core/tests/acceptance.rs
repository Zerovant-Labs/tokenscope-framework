//! P0 acceptance tests: the same valid scenarios expose the vulnerable escrow's accounting bug
//! and pass against the corrected escrow, using real SVM execution and real Token-2022 state.

use tokenscope_core::Engine;
use tokenscope_model::{Action, OutcomeClass, Scenario};
use tokenscope_scenarios::{builtin_suite, generate};

const VULN: &str = "demo-escrow-vulnerable";
const FIXED: &str = "demo-escrow-corrected";

fn by_name<'a>(c: &'a tokenscope_model::Campaign, name: &str) -> &'a tokenscope_model::RunRecord {
    c.runs
        .iter()
        .find(|r| r.scenario.name == name)
        .unwrap_or_else(|| panic!("no scenario {name}"))
}

#[test]
fn fee_scenario_fails_vulnerable_and_passes_corrected() {
    let engine = Engine::new();
    let v = engine.run_scenario(&builtin_suite(VULN)[1]);
    let c = engine.run_scenario(&builtin_suite(FIXED)[1]);
    assert_eq!(v.scenario.name, "fee-2pct-deposit");
    assert_eq!(v.outcome, OutcomeClass::InvariantViolation, "{v:#?}");
    let ids: Vec<_> = v.findings.iter().map(|f| f.invariant_id.as_str()).collect();
    assert_eq!(ids, ["INV-ACCT-001", "INV-SOLV-001"]);
    assert_eq!(c.outcome, OutcomeClass::Pass, "{c:#?}");
    assert!(c.findings.is_empty());
}

#[test]
fn builtin_suite_vulnerable_vs_corrected() {
    let engine = Engine::new();
    let v = engine.run_campaign(VULN, 0, &builtin_suite(VULN));
    let c = engine.run_campaign(FIXED, 0, &builtin_suite(FIXED));

    // Corrected escrow never violates an invariant and never fails setup.
    assert_eq!(
        c.totals().invariant_violations,
        0,
        "{:#?}",
        c.findings().collect::<Vec<_>>()
    );
    assert_eq!(c.totals().setup_errors, 0);

    // Vulnerable escrow: control passes; every fee scenario that moves tokens violates.
    assert_eq!(by_name(&v, "control-no-fee").outcome, OutcomeClass::Pass);
    for name in [
        "fee-2pct-deposit",
        "fee-2pct-deposit-withdraw",
        "fee-rounds-up-tiny-deposit",
        "fee-capped-by-maximum",
        "fee-100pct-consumes-deposit",
        "two-deposits-accumulate",
        "large-amount",
    ] {
        assert_eq!(
            by_name(&v, name).outcome,
            OutcomeClass::InvariantViolation,
            "{name}"
        );
        assert_eq!(
            by_name(&c, name).outcome,
            OutcomeClass::Pass,
            "corrected: {name}"
        );
    }
    // A zero-amount deposit has a zero fee, so it exposes nothing.
    assert_eq!(
        by_name(&v, "zero-amount-deposit").outcome,
        OutcomeClass::Pass
    );
    // Frozen source: the real Token-2022 rejects the deposit; that is an execution failure.
    for run in [&v, &c] {
        assert_eq!(
            by_name(run, "frozen-source-deposit-rejected").outcome,
            OutcomeClass::ExecutionFailure
        );
    }
    // After a thaw the fee bug is exposed again on the vulnerable flavor only.
    assert_eq!(
        by_name(&v, "freeze-thaw-then-deposit").outcome,
        OutcomeClass::InvariantViolation
    );
    assert_eq!(
        by_name(&c, "freeze-thaw-then-deposit").outcome,
        OutcomeClass::Pass
    );
    // Authorization holds on both flavors: the rejected attack is the desired behavior.
    for run in [&v, &c] {
        let r = by_name(run, "unauthorized-withdraw-rejected");
        assert_eq!(r.outcome, OutcomeClass::Pass);
        assert!(r.findings.iter().all(|f| f.invariant_id != "INV-AUTH-001"));
    }
    // Withdrawing with nothing recorded is a valid zero-amount transfer.
    assert_eq!(
        by_name(&v, "withdraw-with-nothing-recorded").outcome,
        OutcomeClass::Pass
    );
    // Rejected instructions are execution failures, not findings.
    for run in [&v, &c] {
        let r = by_name(run, "failure-insufficient-funds");
        assert_eq!(r.outcome, OutcomeClass::ExecutionFailure);
        assert!(r.findings.is_empty());
    }
    assert_eq!(v.totals().setup_errors, 0);
}

#[test]
fn locked_funds_after_vulnerable_deposit_are_visible_as_failed_withdraw() {
    let r = Engine::new().run_scenario(&builtin_suite(VULN)[2]);
    assert_eq!(r.scenario.name, "fee-2pct-deposit-withdraw");
    let trace = r.trace.unwrap();
    assert!(matches!(
        trace.steps[1].status,
        tokenscope_model::StepStatus::Failed { .. }
    ));
}

#[test]
fn setup_problems_are_never_reported_as_violations() {
    let engine = Engine::new();
    let mut s: Scenario = builtin_suite(VULN)[1].clone();
    s.target = "no-such-target".into();
    let r = engine.run_scenario(&s);
    assert_eq!(r.outcome, OutcomeClass::SetupError);
    assert!(r.findings.is_empty() && r.trace.is_none());

    let missing =
        Engine::with_program_dir("/nonexistent-dir").run_scenario(&builtin_suite(VULN)[1]);
    assert_eq!(missing.outcome, OutcomeClass::SetupError);
    assert!(missing.setup_error.unwrap().contains("build-programs.sh"));

    let mut invalid = builtin_suite(VULN)[1].clone();
    invalid.actions.clear();
    assert_eq!(
        engine.run_scenario(&invalid).outcome,
        OutcomeClass::SetupError
    );
}

#[test]
fn campaigns_are_deterministic() {
    let engine = Engine::new();
    let suite = builtin_suite(VULN);
    assert_eq!(
        engine.run_campaign(VULN, 0, &suite),
        engine.run_campaign(VULN, 0, &suite)
    );
}

#[test]
fn seeded_generation_runs_deterministically_and_corrected_never_violates() {
    let engine = Engine::new();
    let a = engine.run_campaign(VULN, 99, &generate(99, 25, VULN));
    let b = engine.run_campaign(VULN, 99, &generate(99, 25, VULN));
    assert_eq!(a, b);
    assert_eq!(a.totals().setup_errors, 0);
    let c = engine.run_campaign(FIXED, 99, &generate(99, 25, FIXED));
    assert_eq!(
        c.totals().invariant_violations,
        0,
        "{:#?}",
        c.findings().collect::<Vec<_>>()
    );
    // Any vulnerable finding must come from a scenario that actually deposits under a fee.
    for f in a.findings() {
        let fee = f.reproduction.scenario.mint.transfer_fee.is_some();
        let deposits = f
            .reproduction
            .scenario
            .actions
            .iter()
            .any(|x| matches!(x, Action::Deposit { amount } if *amount > 0));
        assert!(fee && deposits, "unexpected finding {f:#?}");
    }
}

struct MockVaultAdapter;

impl tokenscope_core::TargetAdapter for MockVaultAdapter {
    fn target_id(&self) -> &str {
        "custom-vault-target"
    }

    fn run(
        &self,
        scenario: &Scenario,
    ) -> Result<tokenscope_model::ExecutionTrace, tokenscope_executor::ExecError> {
        let snap_before = tokenscope_model::Snapshot {
            vault_amount: 500,
            escrow_recorded: 500,
            depositor_balance: 1000,
            ..tokenscope_model::Snapshot::default()
        };
        let snap_after = tokenscope_model::Snapshot {
            vault_amount: 1500,
            escrow_recorded: 1500,
            depositor_balance: 0,
            ..tokenscope_model::Snapshot::default()
        };
        let step = tokenscope_model::StepRecord {
            index: 0,
            action: scenario
                .actions
                .first()
                .cloned()
                .unwrap_or(Action::Deposit { amount: 1000 }),
            before: snap_before,
            after: snap_after,
            status: tokenscope_model::StepStatus::Ok,
            logs: vec!["Program log: Vault credited deposit".into()],
            compute_units: 450,
            raw_before: None,
            raw_after: None,
            observation: None,
        };
        Ok(tokenscope_model::ExecutionTrace {
            schema_version: 1,
            scenario_id: scenario.id(),
            target: "custom-vault-target".into(),
            initial: snap_before,
            steps: vec![step],
            accounts: vec![],
            raw_initial: None,
            observation_model: tokenscope_model::ObservationModel::Escrow,
            provenance: None,
        })
    }
}

#[test]
fn second_target_adapter_can_be_executed_and_generates_valid_campaign() {
    let engine = Engine::new();
    let adapter = MockVaultAdapter;
    let s = builtin_suite(VULN)[0].clone();
    let r = engine.run_scenario_with_adapter(&s, &adapter);
    assert_eq!(r.outcome, OutcomeClass::Pass);
    assert!(r.trace.is_some());

    let c = engine.run_campaign_with_adapter("custom-vault-target", 42, &[s], &adapter);
    assert_eq!(c.runs.len(), 1);
    assert_eq!(c.totals().passed, 1);
    assert_eq!(c.totals().invariant_violations, 0);
}

#[test]
fn extended_invariants_evaluated_on_real_vulnerable_and_corrected_contracts() {
    use tokenscope_scenarios::{extension_suite, mint_profile_suite};

    let engine = Engine::with_extended_invariants();
    assert_eq!(engine.catalog().len(), 13);

    // 1. Real vulnerable contract breaches accounting & solvency invariants
    let v_run = engine.run_scenario(&builtin_suite(VULN)[1]); // fee-2pct-deposit
    let v_ids: Vec<_> = v_run
        .findings
        .iter()
        .map(|f| f.invariant_id.as_str())
        .collect();
    assert!(v_ids.contains(&"INV-ACCT-001"), "missing ACCT: {v_ids:?}");
    assert!(v_ids.contains(&"INV-SOLV-001"), "missing SOLV: {v_ids:?}");

    // 2. Corrected contract fee-2pct-deposit and deposit-withdraw pass all 13 invariants
    for idx in [1, 2] {
        let c_run = engine.run_scenario(&builtin_suite(FIXED)[idx]);
        assert_eq!(
            c_run.outcome,
            OutcomeClass::Pass,
            "corrected suite[{idx}] should pass extended invariants: {:#?}",
            c_run.findings
        );
    }

    // 3. Corrected contract passes core 6 invariants on 100%-fee scenario,
    //    but extended Engine catches INV-ZERO-001 truncation.
    let core_100 = Engine::new().run_scenario(&builtin_suite(FIXED)[5]);
    assert_eq!(core_100.outcome, OutcomeClass::Pass);
    let ext_100 = engine.run_scenario(&builtin_suite(FIXED)[5]);
    assert_eq!(ext_100.outcome, OutcomeClass::InvariantViolation);
    assert!(
        ext_100
            .findings
            .iter()
            .any(|f| f.invariant_id == "INV-ZERO-001"),
        "expected INV-ZERO-001 finding, got: {:#?}",
        ext_100.findings
    );

    // 4. Extension policy invariants (PAUSE/FREEZE/CPI/HOOK) never false-positive on extension suite
    let ext_camp = engine.run_campaign(FIXED, 0, &extension_suite(FIXED));
    assert_eq!(ext_camp.totals().setup_errors, 0);
    for run in &ext_camp.runs {
        for f in &run.findings {
            assert!(
                !matches!(
                    f.invariant_id.as_str(),
                    "INV-PAUSE-001" | "INV-FREEZE-001" | "INV-CPI-001" | "INV-HOOK-001"
                ),
                "unexpected policy false positive in {}: {:#?}",
                run.scenario.name,
                f
            );
        }
    }

    // 5. Combined mint profile suite executes cleanly with extended invariants
    let profiles = mint_profile_suite(FIXED);
    let prof_camp = engine.run_campaign(FIXED, 0, &profiles);
    assert_eq!(prof_camp.totals().setup_errors, 0);

    let rwa = by_name(&prof_camp, "profile-rwa-regulated-mint");
    assert_eq!(rwa.outcome, OutcomeClass::InvariantViolation);
    assert!(
        rwa.findings
            .iter()
            .any(|f| f.invariant_id == "INV-CUST-001")
    );
    assert!(
        !rwa.findings
            .iter()
            .any(|f| matches!(f.invariant_id.as_str(), "INV-PAUSE-001" | "INV-FREEZE-001"))
    );

    let cpi_pause = by_name(&prof_camp, "profile-cpi-guarded-pausable-fee");
    assert_eq!(
        cpi_pause.outcome,
        OutcomeClass::ExecutionFailure,
        "{:#?}",
        cpi_pause.findings
    );
    assert!(cpi_pause.findings.is_empty(), "{:#?}", cpi_pause.findings);

    let dust = by_name(&prof_camp, "profile-micro-fee-dust-truncation");
    assert_eq!(dust.outcome, OutcomeClass::InvariantViolation);
    assert!(
        dust.findings
            .iter()
            .any(|f| f.invariant_id == "INV-ZERO-001")
    );

    let freeze_wd = by_name(&prof_camp, "profile-freeze-source-allows-withdraw-dest");
    assert_eq!(
        freeze_wd.outcome,
        OutcomeClass::ExecutionFailure,
        "{:#?}",
        freeze_wd.findings
    );
    assert!(freeze_wd.findings.is_empty(), "{:#?}", freeze_wd.findings);
    let wd_trace = freeze_wd.trace.as_ref().expect("freeze withdraw trace");
    assert_eq!(wd_trace.steps[3].action, Action::Withdraw);
    assert_eq!(wd_trace.steps[3].status, tokenscope_model::StepStatus::Ok);
    assert!(wd_trace.steps[3].before.depositor_frozen);

    let hooked = by_name(&prof_camp, "profile-hooked-rwa-pause-freeze");
    assert_eq!(hooked.outcome, OutcomeClass::ExecutionFailure);
    assert!(hooked.findings.is_empty(), "{:#?}", hooked.findings);
}

struct HookFlagInvariant;

impl tokenscope_core::Invariant for HookFlagInvariant {
    fn def(&self) -> tokenscope_core::InvariantDef {
        tokenscope_core::InvariantDef {
            id: "INV-HOOK-FLAG-001",
            name: "Hook SetReject toggles raw account digest",
            description: "Successful SetReject steps mutate the hook counter account bytes.",
            preconditions: &["target is demo-hook-generic", "step succeeded"],
            expected: "raw_data_digest delta present on counter",
            exceptions: &[],
            level: tokenscope_invariants::InvariantLevel::Custom,
        }
    }

    fn is_applicable(&self, trace: &tokenscope_model::ExecutionTrace) -> bool {
        trace.target == "demo-hook-generic"
            && trace.observation_model == tokenscope_model::ObservationModel::Generic
    }

    fn evaluate(&self, step: &tokenscope_model::StepRecord) -> tokenscope_invariants::Verdict {
        if step.status != tokenscope_model::StepStatus::Ok {
            return tokenscope_invariants::Verdict::NotApplicable;
        }
        let mutated = step.observation.as_ref().is_some_and(|obs| {
            obs.state_deltas
                .iter()
                .any(|d| d.contract == "counter" && d.var_name == "raw_data_digest")
        });
        if mutated {
            tokenscope_invariants::Verdict::Held
        } else {
            tokenscope_invariants::Verdict::Violated {
                observed: "counter account raw_data_digest did not change".into(),
            }
        }
    }
}

fn demo_hook_generic_spec() -> tokenscope_core::GenericBatchSpec {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericBatchSpec, GenericSbfConfig, SbfAccountMetaSpec, SbfCallSpec,
        default_program_dir,
    };
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: "demo-hook-generic".into(),
            program_id: None,
            elf_path: default_program_dir().join("demo_hook.so"),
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
            SbfCallSpec {
                program_label: None,
                data_hex: String::new(),
                accounts: vec![SbfAccountMetaSpec {
                    label: "counter".into(),
                    pubkey: None,
                    is_signer: false,
                    is_writable: true,
                }],
                caller_label: Some("payer".into()),
                caller_role: Some("attacker".into()),
                fn_name: Some("invalid_empty".into()),
            },
        ],
        checks: vec![],
    }
}

fn generic_escrow_spec(target_id: &str, elf_name: &str) -> tokenscope_core::GenericBatchSpec {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericBatchSpec, GenericSbfConfig, MintSetupSpec, SbfAccountMetaSpec,
        SbfCallSpec, SeedSpec, U64FieldSpec, default_program_dir,
    };
    let meta = |label: &str, is_signer: bool, is_writable: bool| SbfAccountMetaSpec {
        label: label.into(),
        pubkey: None,
        is_signer,
        is_writable,
    };
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: target_id.into(),
            program_id: None,
            elf_path: default_program_dir().join(elf_name),
            extra_programs: vec![],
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
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("mint", false, false),
                    meta("vault", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("init".into()),
            }],
        },
        scenario: None,
        calls: vec![
            SbfCallSpec {
                program_label: None,
                data_hex: "01e803000000000000".into(),
                accounts: vec![
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("depositor_source", false, true),
                    meta("vault", false, true),
                    meta("mint", false, false),
                    meta("token2022", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("deposit".into()),
            },
            SbfCallSpec {
                program_label: None,
                data_hex: "02".into(),
                accounts: vec![
                    meta("escrow_state", false, true),
                    meta("depositor", true, false),
                    meta("vault", false, true),
                    meta("depositor_source", false, true),
                    meta("mint", false, false),
                    meta("token2022", false, false),
                    meta("escrow_authority", false, false),
                ],
                caller_label: Some("depositor".into()),
                caller_role: Some("depositor".into()),
                fn_name: Some("withdraw".into()),
            },
        ],
        checks: vec![],
    }
}

#[test]
fn generic_non_escrow_sbf_target_enforces_applicability_and_custom_invariants() {
    let mut engine = Engine::with_extended_invariants();
    engine
        .register_sbf_target(demo_hook_generic_spec())
        .register_invariant(HookFlagInvariant);
    assert!(
        engine
            .known_targets()
            .iter()
            .any(|t| t == "demo-hook-generic")
    );

    let scenario = Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "hook-toggle-and-reject".into(),
        seed: 7,
        target: "demo-hook-generic".into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: None,
        },
        extensions: vec![],
        initial_balance: 0,
        actions: vec![
            Action::generic(0),
            Action::generic(1),
            Action::generic_rejected(2),
        ],
    };

    let run = engine.run_scenario(&scenario);
    assert_eq!(run.outcome, OutcomeClass::Pass, "{run:#?}");
    assert!(run.findings.is_empty(), "{:#?}", run.findings);

    let trace = run.trace.as_ref().expect("generic trace");
    assert_eq!(
        trace.observation_model,
        tokenscope_model::ObservationModel::Generic
    );
    let applicable_ids: Vec<&str> = engine
        .registry()
        .applicable_catalog(trace)
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert!(
        applicable_ids.contains(&"INV-ATOM-001"),
        "{applicable_ids:?}"
    );
    assert!(
        applicable_ids.contains(&"INV-AUTH-001"),
        "{applicable_ids:?}"
    );
    assert!(
        applicable_ids.contains(&"INV-HOOK-FLAG-001"),
        "{applicable_ids:?}"
    );
    for excluded in [
        "INV-ACCT-001",
        "INV-SOLV-001",
        "INV-CONS-001",
        "INV-CUST-001",
        "INV-PAUSE-001",
        "INV-FREEZE-001",
        "INV-CPI-001",
        "INV-HOOK-001",
    ] {
        assert!(
            !applicable_ids.contains(&excluded),
            "{excluded} must not apply to non-vault generic target: {applicable_ids:?}"
        );
    }

    let evals = engine.registry().evaluate(trace);
    assert!(tokenscope_core::has_applicable_verdicts(&evals));

    let bad_slot = Scenario {
        actions: vec![Action::generic(42)],
        ..scenario
    };
    let err_run = engine.run_scenario(&bad_slot);
    assert_eq!(err_run.outcome, OutcomeClass::SetupError);
    assert!(err_run.findings.is_empty());
}

const SHARE_LEDGER_FAULTY: &str = "demo-share-ledger-faulty";
const SHARE_LEDGER_CORRECTED: &str = "demo-share-ledger-corrected";
const SHARE_REPORT_ID: &str = "INV-SHARE-REPORT-001";
const SHARES_TO_RECORD: u8 = 7;

fn share_delta(step: &tokenscope_model::StepRecord, account: &str) -> Option<i128> {
    step.observation
        .as_ref()?
        .value_flows
        .iter()
        .find(|flow| {
            flow.account == account && flow.kind == "shares" && flow.asset == "fixture_shares"
        })
        .map(|flow| flow.delta)
}

struct ShareReportInvariant;

impl tokenscope_core::Invariant for ShareReportInvariant {
    fn def(&self) -> tokenscope_core::InvariantDef {
        tokenscope_core::InvariantDef {
            id: SHARE_REPORT_ID,
            name: "Reported shares match issued shares",
            description: "A successful recording call reports exactly the shares it issues.",
            preconditions: &["share ledger recording step succeeded and both flows were observed"],
            expected: "reported share delta equals issued share delta",
            exceptions: &[],
            level: tokenscope_invariants::InvariantLevel::Custom,
        }
    }

    fn is_applicable(&self, trace: &tokenscope_model::ExecutionTrace) -> bool {
        matches!(
            trace.target.as_str(),
            SHARE_LEDGER_FAULTY | SHARE_LEDGER_CORRECTED
        ) && trace.observation_model == tokenscope_model::ObservationModel::Generic
    }

    fn evaluate(&self, step: &tokenscope_model::StepRecord) -> tokenscope_invariants::Verdict {
        use tokenscope_invariants::Verdict;
        if step.status != tokenscope_model::StepStatus::Ok {
            return Verdict::NotApplicable;
        }
        match (
            share_delta(step, "issued_shares"),
            share_delta(step, "reported_shares"),
        ) {
            (Some(issued), Some(reported)) if issued == reported => Verdict::Held,
            (Some(issued), Some(reported)) => Verdict::Violated {
                observed: format!("issued {issued} shares and reported {reported}"),
            },
            _ => Verdict::NotApplicable,
        }
    }
}

fn share_ledger_spec(target: &str, elf_name: &str) -> tokenscope_core::GenericBatchSpec {
    use tokenscope_adapter::{
        AccountSetupSpec, GenericBatchSpec, GenericSbfConfig, SbfAccountMetaSpec, SbfCallSpec,
        U64FieldSpec, default_program_dir,
    };

    let counters = ["issued_shares", "reported_shares"];
    GenericBatchSpec {
        config: GenericSbfConfig {
            target_id: target.into(),
            program_id: None,
            elf_path: default_program_dir().join(elf_name),
            extra_programs: vec![],
            mints: vec![],
            accounts: counters
                .into_iter()
                .map(|name| AccountSetupSpec {
                    label: name.into(),
                    kind: "program_owned".into(),
                    role: "protocol".into(),
                    owner_label: Some("target".into()),
                    space: Some(8),
                    u64_fields: vec![U64FieldSpec {
                        name: name.into(),
                        offset: 0,
                        kind: "shares".into(),
                        asset: Some("fixture_shares".into()),
                    }],
                    pubkey: None,
                    mint: None,
                    associated: false,
                    initial_amount: None,
                    lamports: None,
                    data_hex: None,
                    pda_seeds: vec![],
                    pda_program_label: None,
                    authority_offsets: vec![],
                })
                .collect(),
            setup_calls: vec![],
        },
        scenario: None,
        calls: ["record_plain", "record_adjusted"]
            .into_iter()
            .enumerate()
            .map(|(slot, name)| SbfCallSpec {
                program_label: None,
                data_hex: format!("{slot:02x}{SHARES_TO_RECORD:02x}"),
                accounts: counters
                    .into_iter()
                    .map(|label| SbfAccountMetaSpec {
                        label: label.into(),
                        pubkey: None,
                        is_signer: false,
                        is_writable: true,
                    })
                    .collect(),
                caller_label: Some("payer".into()),
                caller_role: Some("operator".into()),
                fn_name: Some(name.into()),
            })
            .collect(),
        checks: vec![],
    }
}

#[test]
fn share_ledger_sbf_fixture_distinguishes_faulty_and_corrected_records() {
    use tokenscope_invariants::Verdict;
    let mut engine = Engine::new();
    engine
        .register_sbf_target(share_ledger_spec(
            SHARE_LEDGER_FAULTY,
            "demo_share_ledger_faulty.so",
        ))
        .register_sbf_target(share_ledger_spec(
            SHARE_LEDGER_CORRECTED,
            "demo_share_ledger_corrected.so",
        ))
        .register_invariant(ShareReportInvariant);

    let scenario = |target: &str, slot| Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: format!("{target}-slot-{slot}"),
        seed: 29,
        target: target.into(),
        mint: tokenscope_model::MintSpec {
            decimals: 0,
            transfer_fee: None,
        },
        extensions: vec![],
        initial_balance: 0,
        actions: vec![Action::generic(slot)],
    };

    let amount = i128::from(SHARES_TO_RECORD);
    for (target, slot, reported, outcome) in [
        (
            SHARE_LEDGER_FAULTY,
            1,
            amount + 1,
            OutcomeClass::InvariantViolation,
        ),
        (SHARE_LEDGER_CORRECTED, 1, amount, OutcomeClass::Pass),
        (SHARE_LEDGER_FAULTY, 0, amount, OutcomeClass::Pass),
    ] {
        let run = engine.run_scenario(&scenario(target, slot));
        assert_eq!(run.outcome, outcome, "{run:#?}");
        let trace = run.trace.as_ref().expect("share ledger trace");
        let [step] = trace.steps.as_slice() else {
            panic!("expected one recording step")
        };
        assert_eq!(step.status, tokenscope_model::StepStatus::Ok);
        assert_eq!(share_delta(step, "issued_shares"), Some(amount));
        assert_eq!(share_delta(step, "reported_shares"), Some(reported));

        let verdict = engine
            .registry()
            .evaluate(trace)
            .into_iter()
            .find(|evaluation| {
                evaluation.invariant_id == SHARE_REPORT_ID && evaluation.step_index == 0
            })
            .expect("registered share report verdict")
            .verdict;
        if outcome == OutcomeClass::InvariantViolation {
            assert!(matches!(verdict, Verdict::Violated { .. }));
            assert_eq!(
                run.findings
                    .iter()
                    .map(|finding| finding.invariant_id.as_str())
                    .collect::<Vec<_>>(),
                [SHARE_REPORT_ID]
            );
        } else {
            assert_eq!(verdict, Verdict::Held);
            assert!(run.findings.is_empty());
        }
    }

    let invalid = engine.run_scenario(&scenario(SHARE_LEDGER_FAULTY, 2));
    assert_eq!(invalid.outcome, OutcomeClass::SetupError, "{invalid:#?}");
    assert!(invalid.trace.is_none());
    assert!(invalid.findings.is_empty());
}

#[test]
fn generic_sbf_target_runs_campaign_replays_and_minimizes_through_engine() {
    let mut engine = Engine::new();
    engine
        .register_sbf_target(generic_escrow_spec(
            "generic-escrow-vulnerable",
            "demo_escrow_vulnerable.so",
        ))
        .register_sbf_target(generic_escrow_spec(
            "generic-escrow-corrected",
            "demo_escrow_corrected.so",
        ));

    let fee_scenario = |target: &str| Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "generic-2pct-noisy".into(),
        seed: 11,
        target: target.into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: Some(tokenscope_model::TransferFeeParams {
                basis_points: 200,
                maximum_fee: u64::MAX,
            }),
        },
        extensions: vec![],
        initial_balance: 10_000,
        actions: vec![
            Action::generic_with_amount(0, 500),
            Action::generic(1),
            Action::generic_with_amount(0, 1_000),
        ],
    };
    let control_scenario = |target: &str| Scenario {
        schema_version: tokenscope_model::SCHEMA_VERSION,
        name: "generic-plain-control".into(),
        seed: 12,
        target: target.into(),
        mint: tokenscope_model::MintSpec {
            decimals: 6,
            transfer_fee: None,
        },
        extensions: vec![],
        initial_balance: 10_000,
        actions: vec![Action::generic_with_amount(0, 1_000)],
    };

    let vuln_camp = engine.run_campaign(
        "generic-escrow-vulnerable",
        11,
        &[
            fee_scenario("generic-escrow-vulnerable"),
            control_scenario("generic-escrow-vulnerable"),
        ],
    );
    assert_eq!(vuln_camp.runs[0].outcome, OutcomeClass::InvariantViolation);
    assert_eq!(vuln_camp.runs[1].outcome, OutcomeClass::Pass);
    let acct_finding = vuln_camp.runs[0]
        .findings
        .iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .expect("generic vulnerable must trigger INV-ACCT-001");
    assert!(
        vuln_camp.runs[0]
            .findings
            .iter()
            .any(|f| f.invariant_id == "INV-SOLV-001"),
        "generic vulnerable must trigger INV-SOLV-001"
    );
    assert!(
        acct_finding.deltas.iter().all(|d| d.account != "unknown"),
        "generic findings must carry resolved addresses: {:?}",
        acct_finding.deltas
    );

    let corr_camp = engine.run_campaign(
        "generic-escrow-corrected",
        11,
        &[
            fee_scenario("generic-escrow-corrected"),
            control_scenario("generic-escrow-corrected"),
        ],
    );
    assert_eq!(corr_camp.totals().invariant_violations, 0, "{corr_camp:#?}");
    assert_eq!(corr_camp.totals().passed, 2);

    let replay = engine.replay_finding(acct_finding);
    assert!(replay.reproduced);
    assert_eq!(replay.run, vuln_camp.runs[0]);

    let (minimized_finding, report) = engine
        .minimize(acct_finding, tokenscope_shrinker::ShrinkConfig::default())
        .expect("generic finding must minimize");
    let min_sc = minimized_finding
        .minimized
        .expect("minimized scenario present");
    assert_eq!(
        min_sc.actions.len(),
        1,
        "should shrink 3 steps to 1: {min_sc:?}"
    );
    assert!(
        min_sc.actions[0].amount().unwrap_or(u64::MAX) < 500,
        "should shrink amount below 500: {:?}",
        min_sc.actions[0]
    );
    assert!(report.accepted > 0);
}

#[test]
fn existing_escrow_scenario_and_finding_ids_are_preserved() {
    let engine = Engine::new();
    let sc = &builtin_suite(VULN)[1];
    assert_eq!(sc.id(), "sc_3573a0f4384e7945");
    let run = engine.run_scenario(sc);
    let acct = run
        .findings
        .iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .expect("INV-ACCT-001 finding");
    assert_eq!(acct.id, "fd_eb4facd442285199");
}

#[test]
fn escrow_campaign_records_the_loaded_elf_and_configuration_identity() {
    let scenario = builtin_suite(FIXED).remove(0);
    let campaign = Engine::new().run_campaign(FIXED, 0, std::slice::from_ref(&scenario));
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
    assert_eq!(provenance.runtime_dependency_lock_sha256.len(), 64);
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

#[test]
fn parallel_campaign_preserves_serial_order_and_honors_cancellation() {
    use std::{num::NonZeroUsize, sync::atomic::AtomicBool};

    let engine = Engine::new();
    let mut scenarios = builtin_suite(FIXED);
    let mut unavailable = scenarios[0].clone();
    unavailable.target = "unregistered-test-target".into();
    scenarios.insert(1, unavailable);
    let expected = engine.run_campaign(FIXED, 7, &scenarios);
    let jobs = NonZeroUsize::new(3).unwrap();
    let output = engine
        .run_campaign_parallel(FIXED, 7, &scenarios, jobs, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(output, expected);
    assert_eq!(output.to_json(), expected.to_json());
    assert!(
        engine
            .run_campaign_parallel(FIXED, 7, &scenarios, jobs, &AtomicBool::new(true))
            .is_none()
    );
}

#[test]
fn campaign_cancellation_discards_partial_runs() {
    use std::{
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };
    use tokenscope_core::TargetAdapter;

    struct CancellingAdapter {
        cancelled: Arc<AtomicBool>,
        started: Arc<AtomicUsize>,
    }

    impl TargetAdapter for CancellingAdapter {
        fn target_id(&self) -> &str {
            MockVaultAdapter.target_id()
        }

        fn run(
            &self,
            scenario: &Scenario,
        ) -> Result<tokenscope_model::ExecutionTrace, tokenscope_executor::ExecError> {
            self.started.fetch_add(1, Ordering::Relaxed);
            self.cancelled.store(true, Ordering::Relaxed);
            MockVaultAdapter.run(scenario)
        }
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let adapter = CancellingAdapter {
        cancelled: cancelled.clone(),
        started: started.clone(),
    };
    let target = adapter.target_id().to_string();
    let engine = Engine::new().with_target(adapter);
    let mut scenario = builtin_suite(FIXED).remove(0);
    scenario.target = target.clone();
    let scenarios = vec![scenario; 3];

    assert!(
        engine
            .run_campaign_parallel(&target, 1, &scenarios, NonZeroUsize::MIN, &cancelled)
            .is_none()
    );
    assert_eq!(started.load(Ordering::Relaxed), 1);
}
