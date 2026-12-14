//! Observations captured while executing a scenario against a target.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Action, RawSnapshot, SCHEMA_VERSION};

/// Which observation contract populates an [`ExecutionTrace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationModel {
    /// Escrow domain [`Snapshot`] fields (`initial`, `before`, `after`) are authoritative.
    #[default]
    Escrow,
    /// Target-agnostic [`StepObservation`] and [`RawSnapshot`] fields are authoritative;
    /// legacy [`Snapshot`] fields are unused placeholders and must not drive escrow invariants.
    Generic,
}

impl ObservationModel {
    /// Whether this observation model is the legacy escrow domain model.
    pub fn is_escrow(&self) -> bool {
        matches!(self, Self::Escrow)
    }
}

/// Normalized balance/accounting flow emitted from real SVM account diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedValueFlow {
    /// Asset identifier (mint label, `"SOL"`, or watched token asset).
    pub asset: String,
    /// Account label.
    pub account: String,
    /// Account economic role.
    pub role: String,
    /// Logical owner label (or Base58 pubkey) owning this account on-chain.
    #[serde(default)]
    pub owner: String,
    /// Quantity before the step.
    pub before: i128,
    /// Quantity after the step.
    pub after: i128,
    /// Delta (`after - before`).
    pub delta: i128,
    /// Flow classification (`balance`, `supply`, `liability`, `reserve`, `shares`, `fee`).
    pub kind: String,
}

/// Normalized state/byte delta emitted from real SVM account diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedStateDelta {
    /// Watched field name or `raw_data_digest`.
    pub var_name: String,
    /// Owning account label.
    pub contract: String,
    /// String/integer representation before the step.
    pub before: serde_json::Value,
    /// String/integer representation after the step.
    pub after: serde_json::Value,
}

/// Normalized authority/pubkey mutation observed during a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPrivilegeChange {
    /// Subject identifier (`<account>@<offset>` or `<account>.owner`).
    pub subject: String,
    /// Action tag (`authority_change`, `token_owner_change`, `delegate_change`).
    pub action: String,
    /// Caller label.
    pub actor: String,
    /// Caller role.
    pub actor_role: String,
    /// Account label whose authority slot changed.
    pub target: String,
    /// Human-readable `before -> after` detail.
    pub detail: String,
}

/// One top-level or CPI program invocation observed from real SVM execution logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProgramInvocation {
    /// Base58 program ID invoked.
    pub program_id: String,
    /// Resolved logical label (`"target"`, `"token2022"`, `"memo"`, companion label, or Base58).
    pub program_label: String,
    /// Call-stack depth (`1` = top-level instruction, `>= 2` = CPI).
    pub depth: u32,
    /// Whether this invocation completed with `"success"`.
    pub succeeded: bool,
}

fn default_instruction_count() -> usize {
    1
}

fn is_single_instruction(count: &usize) -> bool {
    *count <= 1
}

/// Target-agnostic transition observation captured for one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepObservation {
    /// Objective balance/supply/liability/reserve/shares/fee deltas across tracked accounts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_flows: Vec<ObservedValueFlow>,
    /// Watched byte fields and raw data digests that changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_deltas: Vec<ObservedStateDelta>,
    /// Observed authority pubkey or token ownership mutations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privilege_changes: Vec<ObservedPrivilegeChange>,
    /// Number of top-level instructions executed in this transaction step (`1` when omitted).
    #[serde(
        default = "default_instruction_count",
        skip_serializing_if = "is_single_instruction"
    )]
    pub instruction_count: usize,
    /// Top-level and CPI program invocations parsed from real SVM execution logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<ObservedProgramInvocation>,
    /// Detected transaction or CPI privilege/atomicity violations (empty when clean).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privilege_violations: Vec<String>,
}

impl Default for StepObservation {
    fn default() -> Self {
        Self {
            value_flows: Vec::new(),
            state_deltas: Vec::new(),
            privilege_changes: Vec::new(),
            instruction_count: 1,
            invocations: Vec::new(),
            privilege_violations: Vec::new(),
        }
    }
}

/// Real account quantities observed after setup and after each step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Snapshot {
    /// Token balance of the escrow vault (decoded from the Token-2022 account).
    pub vault_amount: u64,
    /// Fee withheld on the vault by the transfer-fee extension, if the extension is present.
    pub vault_withheld: Option<u64>,
    /// Amount the escrow program has recorded as owed to the depositor.
    pub escrow_recorded: u64,
    /// Depositor's source token balance.
    pub depositor_balance: u64,
    /// Withdrawal destination token balance.
    pub destination_balance: u64,
    /// Whether the depositor's source token account is frozen.
    pub depositor_frozen: bool,
    /// Token balance of the attacker's account (used by authorization checks).
    pub attacker_balance: u64,
    /// Whether the escrow vault is frozen.
    #[serde(default)]
    pub vault_frozen: bool,
    /// Whether the mint is paused (`None` without the `Pausable` extension).
    #[serde(default)]
    pub mint_paused: Option<bool>,
    /// Whether CPI Guard is enabled on the depositor's source account.
    #[serde(default)]
    pub source_cpi_guard: bool,
    /// Remaining allowance of the harness delegate on the source account.
    #[serde(default)]
    pub delegate_allowance: u64,
    /// Hook invocations so far (`None` without the `TransferHook` extension).
    #[serde(default)]
    pub hook_invocations: Option<u64>,
    /// Balance of the permanent delegate's own token account.
    #[serde(default)]
    pub issuer_balance: u64,
}

/// Whether an instruction executed successfully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StepStatus {
    /// The instruction succeeded and its state changes were persisted.
    Ok,
    /// The program or runtime rejected the instruction; state was not persisted.
    Failed {
        /// Error as reported by the runtime.
        error: String,
    },
}

/// Record of one executed action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    /// Zero-based action index.
    pub index: usize,
    /// The action performed.
    pub action: Action,
    /// State before the action.
    pub before: Snapshot,
    /// State after the action (equal to `before` when the step failed).
    pub after: Snapshot,
    /// Success or failure.
    pub status: StepStatus,
    /// Program logs produced by the step.
    pub logs: Vec<String>,
    /// Compute units consumed.
    pub compute_units: u64,
    /// Raw account state before the action (generic layer, omitted when not captured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_before: Option<RawSnapshot>,
    /// Raw account state after the action (generic layer, omitted when not captured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_after: Option<RawSnapshot>,
    /// Objective value flows, watched field deltas, and privilege mutations (generic layer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<StepObservation>,
}

/// A named address involved in the run, for evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRef {
    /// Role label, e.g. `vault`.
    pub label: String,
    /// Base58 address.
    pub address: String,
}

/// Fingerprints of inputs observed by an execution adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionProvenance {
    /// SHA-256 by base58 program ID for identified program ELFs loaded for the run.
    pub program_elf_sha256: BTreeMap<String, String>,
    /// SHA-256 of the serialized scenario configuration.
    pub scenario_config_sha256: String,
    /// SHA-256 of the effective adapter configuration and resolved call sequences, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_config_sha256: Option<String>,
    /// SHA-256 of the producer's build-time dependency lockfile, or `unavailable`.
    pub runtime_dependency_lock_sha256: String,
}

/// Complete observation of one scenario run (setup succeeded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionTrace {
    /// Persisted-format version.
    pub schema_version: u32,
    /// Scenario identifier.
    pub scenario_id: String,
    /// Target identifier.
    pub target: String,
    /// Snapshot after setup, before the first action.
    pub initial: Snapshot,
    /// Accounts involved.
    pub accounts: Vec<AccountRef>,
    /// Executed steps in order.
    pub steps: Vec<StepRecord>,
    /// Raw account state after setup (generic layer, omitted when not captured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_initial: Option<RawSnapshot>,
    /// Observation contract populated on this trace (`Escrow` by default for v1 compatibility).
    #[serde(default, skip_serializing_if = "ObservationModel::is_escrow")]
    pub observation_model: ObservationModel,
    /// Execution fingerprints supplied by the adapter, absent from older traces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ExecutionProvenance>,
    /// Whether the campaign engine recorded at least one held or violated invariant verdict.
    /// Absent when the engine did not record applicability, including in older traces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_applicable_verdicts: Option<bool>,
}

impl ExecutionTrace {
    /// Create an empty escrow-domain trace.
    pub fn new(
        scenario_id: String,
        target: String,
        initial: Snapshot,
        accounts: Vec<AccountRef>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            scenario_id,
            target,
            initial,
            accounts,
            steps: Vec::new(),
            raw_initial: None,
            observation_model: ObservationModel::Escrow,
            provenance: None,
            has_applicable_verdicts: None,
        }
    }

    /// Create an empty target-agnostic generic trace backed by raw and objective observations.
    pub fn new_generic(
        scenario_id: String,
        target: String,
        raw_initial: RawSnapshot,
        accounts: Vec<AccountRef>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            scenario_id,
            target,
            initial: Snapshot::default(),
            accounts,
            steps: Vec::new(),
            raw_initial: Some(raw_initial),
            observation_model: ObservationModel::Generic,
            provenance: None,
            has_applicable_verdicts: None,
        }
    }

    /// Parse a trace from JSON, rejecting unknown schema versions.
    pub fn from_json(input: &str) -> Result<Self, crate::ModelError> {
        let t: ExecutionTrace =
            serde_json::from_str(input).map_err(|e| crate::ModelError::Malformed(e.to_string()))?;
        if t.schema_version != SCHEMA_VERSION {
            return Err(crate::ModelError::UnsupportedSchema {
                found: t.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(t)
    }

    /// Serialize to pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("trace serialization is infallible")
    }

    /// Look up an account address by label.
    pub fn address_of(&self, label: &str) -> Option<&str> {
        self.accounts
            .iter()
            .find(|a| a.label == label)
            .map(|a| a.address.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(v: u64) -> Snapshot {
        Snapshot {
            vault_amount: v,
            vault_withheld: None,
            escrow_recorded: 0,
            depositor_balance: 0,
            destination_balance: 0,
            depositor_frozen: false,
            attacker_balance: 0,
            vault_frozen: false,
            mint_paused: None,
            source_cpi_guard: false,
            delegate_allowance: 0,
            hook_invocations: None,
            issuer_balance: 0,
        }
    }

    #[test]
    fn trace_round_trips_through_json() {
        let mut t = ExecutionTrace::new(
            "sc_1".into(),
            "t".into(),
            snap(0),
            vec![AccountRef {
                label: "vault".into(),
                address: "A".into(),
            }],
        );
        t.steps.push(StepRecord {
            index: 0,
            action: Action::Deposit { amount: 5 },
            before: snap(0),
            after: snap(4),
            status: StepStatus::Failed { error: "x".into() },
            logs: vec!["l".into()],
            compute_units: 9,
            raw_before: None,
            raw_after: None,
            observation: None,
        });
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("observation_model"));
        assert!(!json.contains("\"observation\""));
        assert_eq!(serde_json::from_str::<ExecutionTrace>(&json).unwrap(), t);
        assert_eq!(t.address_of("vault"), Some("A"));
        assert_eq!(t.address_of("nope"), None);
        assert!(json.contains("\"status\":\"failed\""));
    }

    #[test]
    fn generic_trace_round_trips_observation_model_and_step_observations() {
        let mut t = ExecutionTrace::new_generic(
            "sc_gen".into(),
            "custom-sbf".into(),
            RawSnapshot::default(),
            vec![AccountRef {
                label: "vault".into(),
                address: "V1".into(),
            }],
        );
        t.steps.push(StepRecord {
            index: 0,
            action: Action::generic_with_amount(0, 1_000),
            before: Snapshot::default(),
            after: Snapshot::default(),
            status: StepStatus::Ok,
            logs: vec![],
            compute_units: 120,
            raw_before: Some(RawSnapshot::default()),
            raw_after: Some(RawSnapshot::default()),
            observation: Some(StepObservation {
                value_flows: vec![ObservedValueFlow {
                    asset: "mint".into(),
                    account: "vault".into(),
                    role: "vault".into(),
                    owner: "auth".into(),
                    before: 0,
                    after: 980,
                    delta: 980,
                    kind: "balance".into(),
                }],
                state_deltas: vec![],
                privilege_changes: vec![],
                ..StepObservation::default()
            }),
        });
        let json = t.to_json();
        assert!(json.contains("\"observation_model\": \"generic\""));
        assert!(!json.contains("instruction_count"));
        assert!(!json.contains("\"invocations\""));
        let back = ExecutionTrace::from_json(&json).unwrap();
        assert_eq!(back, t);
        assert_eq!(back.observation_model, ObservationModel::Generic);

        let tx_obs = StepObservation {
            instruction_count: 2,
            invocations: vec![
                ObservedProgramInvocation {
                    program_id: "Fwd111".into(),
                    program_label: "forwarder".into(),
                    depth: 1,
                    succeeded: true,
                },
                ObservedProgramInvocation {
                    program_id: "TokenzQd".into(),
                    program_label: "token2022".into(),
                    depth: 2,
                    succeeded: true,
                },
            ],
            privilege_violations: vec!["readonly account mutated".into()],
            ..StepObservation::default()
        };
        let obs_json = serde_json::to_string(&tx_obs).unwrap();
        assert!(obs_json.contains("\"instruction_count\":2"));
        assert_eq!(
            serde_json::from_str::<StepObservation>(&obs_json).unwrap(),
            tx_obs
        );
    }
}
