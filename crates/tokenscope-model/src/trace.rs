//! Observations captured while executing a scenario against a target.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Action, Campaign, RawSnapshot, SCHEMA_VERSION};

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

/// PROPERTY-1 v1 evidence for a declared requirement set, scoped to the enclosing trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredPropertyEvidence {
    /// PROPERTY-1 producer namespace for these records.
    pub producer_namespace: CampaignPropertyNamespace,
    /// Versioned requirement declaration.
    pub profile_id: String,
    /// Immutable revision of the declaration.
    pub profile_version: String,
    /// SHA-256 of the enclosing trace's observation payload.
    pub observation_sha256: String,
    /// Required campaign registry properties.
    pub properties: Vec<RequiredPropertyRecord>,
}

/// Namespace of the required properties recorded by the campaign engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignPropertyNamespace {
    /// Properties defined by an invariant registry.
    CampaignRegistry,
}

impl RequiredPropertyEvidence {
    /// Whether all required positions have a verdict or an authorized, evidenced exclusion.
    pub fn is_complete(&self) -> bool {
        !self.properties.is_empty()
            && self
                .properties
                .iter()
                .all(RequiredPropertyRecord::is_complete)
    }

    /// Whether the required properties held. None indicates unresolved or zero applicable evidence.
    pub fn is_satisfied(&self) -> Option<bool> {
        if self
            .properties
            .iter()
            .any(|property| property.is_satisfied() == Some(false))
        {
            return Some(false);
        }
        (self.is_complete() && self.applicable_positions() > 0).then_some(true)
    }

    /// Number of required positions with an applicable verdict.
    pub fn applicable_positions(&self) -> usize {
        self.properties
            .iter()
            .map(RequiredPropertyRecord::applicable_positions)
            .sum()
    }

    /// Add a required property, with an initially missing record for each declared position.
    pub fn require(
        &mut self,
        property_id: &str,
        definition_version: &str,
        step_positions: &[usize],
        allow_inapplicable: bool,
    ) -> &mut RequiredPropertyRecord {
        self.properties.push(RequiredPropertyRecord {
            property_id: property_id.into(),
            definition_version: definition_version.into(),
            preconditions: Vec::new(),
            expected: None,
            allow_inapplicable,
            positions: step_positions
                .iter()
                .map(|&step_index| RequiredPropertyPosition {
                    step_index,
                    outcome: RequiredPropertyOutcome::Missing,
                })
                .collect(),
        });
        self.properties
            .last_mut()
            .expect("just appended a property")
    }
}

/// A requirement for one versioned property in the campaign registry namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredPropertyRecord {
    /// Exact campaign registry ID.
    pub property_id: String,
    /// Definition version required by the declaration.
    pub definition_version: String,
    /// Preconditions from the uniquely resolved definition.
    pub preconditions: Vec<String>,
    /// Expected behavior, when the definition resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// Whether the declaration allows exclusions with an evidenced reason.
    pub allow_inapplicable: bool,
    /// Evidence indexed by position in the enclosing trace's steps.
    pub positions: Vec<RequiredPropertyPosition>,
}

impl RequiredPropertyRecord {
    /// Whether this property's required positions are accounted for.
    pub fn is_complete(&self) -> bool {
        self.expected.is_some()
            && !self.positions.is_empty()
            && self
                .positions
                .iter()
                .all(|position| match &position.outcome {
                    RequiredPropertyOutcome::Held | RequiredPropertyOutcome::Violated { .. } => {
                        true
                    }
                    RequiredPropertyOutcome::Inapplicable { reason } => {
                        self.allow_inapplicable
                            && reason
                                .as_ref()
                                .is_some_and(|reason| !reason.trim().is_empty())
                    }
                    RequiredPropertyOutcome::Missing | RequiredPropertyOutcome::Unknown { .. } => {
                        false
                    }
                })
    }

    /// Whether this property's expectation held. None indicates unresolved or zero applicable evidence.
    pub fn is_satisfied(&self) -> Option<bool> {
        if self.expected.is_some()
            && self.positions.iter().any(|position| {
                matches!(position.outcome, RequiredPropertyOutcome::Violated { .. })
            })
        {
            return Some(false);
        }
        (self.is_complete() && self.applicable_positions() > 0).then_some(true)
    }

    /// Number of this property's required positions with held or violated verdicts.
    pub fn applicable_positions(&self) -> usize {
        self.positions
            .iter()
            .filter(|position| {
                matches!(
                    position.outcome,
                    RequiredPropertyOutcome::Held | RequiredPropertyOutcome::Violated { .. }
                )
            })
            .count()
    }
}

/// Evidence for one required zero-based position in `trace.steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredPropertyPosition {
    /// Position in the vector, independent of the step's self-reported index.
    pub step_index: usize,
    /// Outcome for the required property definition.
    pub outcome: RequiredPropertyOutcome,
}

impl RequiredPropertyPosition {
    /// PROPERTY-1 wire name of the recorded outcome.
    pub fn status(&self) -> &'static str {
        match self.outcome {
            RequiredPropertyOutcome::Held => "held",
            RequiredPropertyOutcome::Violated { .. } => "violated",
            RequiredPropertyOutcome::Inapplicable { .. } => "inapplicable",
            RequiredPropertyOutcome::Missing => "missing",
            RequiredPropertyOutcome::Unknown { .. } => "unknown",
        }
    }

    /// Record an affirmative held verdict.
    pub fn record_held(&mut self) {
        self.outcome = RequiredPropertyOutcome::Held;
    }

    /// Record a violation and its observation.
    pub fn record_violation(&mut self, observed: &str) {
        self.outcome = RequiredPropertyOutcome::Violated {
            observed: observed.into(),
        };
    }

    /// Record inapplicability. An absent reason cannot justify exclusion.
    pub fn record_inapplicable(&mut self, reason: Option<&str>) {
        self.outcome = RequiredPropertyOutcome::Inapplicable {
            reason: reason.map(str::to_owned),
        };
    }

    /// Record an evaluation that could not be tied to the required definition.
    pub fn record_unknown(&mut self, reason: &str) {
        self.outcome = RequiredPropertyOutcome::Unknown {
            reason: reason.into(),
        };
    }
}

/// Outcome and diagnostic for a required position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RequiredPropertyOutcome {
    /// A supported applicable verdict held.
    Held,
    /// A supported applicable verdict failed.
    Violated {
        /// Diagnostic recorded by the evaluator.
        observed: String,
    },
    /// The evaluator returned an inapplicable verdict.
    Inapplicable {
        /// Producer-supported reason, when available.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// An expected observation or evaluation is absent.
    Missing,
    /// The required verdict could not be established.
    Unknown {
        /// Why the required verdict could not be established.
        reason: String,
    },
}

impl Campaign {
    /// Return the source ID only if it matches the content ID defined by [`Campaign::new`].
    pub fn redaction_source_id(&self) -> Option<&str> {
        let mut hash = Sha256::new();
        hash.update(format!("{}|{}", self.target, self.seed));
        for run in &self.runs {
            hash.update(b"|");
            hash.update(run.scenario_id.as_bytes());
        }
        let digest = hash.finalize();
        let id = format!(
            "cp_{:016x}",
            u64::from_be_bytes(digest[..8].try_into().unwrap())
        );
        (self.id == id).then_some(self.id.as_str())
    }

    /// SHA-256 of the UTF-8 bytes produced by [`Campaign::to_json`], without a trailing newline.
    /// Identifies the canonical source of a redacted export independently of its file formatting.
    pub fn redaction_source_sha256(&self) -> String {
        format!("{:x}", Sha256::digest(self.to_json().as_bytes()))
    }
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
    /// Required-property evidence. Absent when no scoped declaration was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_property_evidence: Option<RequiredPropertyEvidence>,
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
            required_property_evidence: None,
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
            required_property_evidence: None,
        }
    }

    /// Digest of the saved observations, independent of the attached property results.
    pub fn observation_sha256(&self) -> String {
        let payload = serde_json::to_vec(&(
            self.schema_version,
            &self.target,
            &self.scenario_id,
            self.observation_model,
            &self.initial,
            &self.accounts,
            &self.steps,
            &self.raw_initial,
            &self.provenance,
        ))
        .expect("trace observations are serializable");
        format!("{:x}", Sha256::digest(payload))
    }

    /// Start an evidence record for a versioned, scoped declaration against this trace.
    pub fn new_required_property_evidence(
        &self,
        profile_id: &str,
        profile_version: &str,
    ) -> RequiredPropertyEvidence {
        RequiredPropertyEvidence {
            producer_namespace: CampaignPropertyNamespace::CampaignRegistry,
            profile_id: profile_id.into(),
            profile_version: profile_version.into(),
            observation_sha256: self.observation_sha256(),
            properties: Vec::new(),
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
