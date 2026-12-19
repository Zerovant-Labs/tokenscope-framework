//! Observations captured while executing a scenario against a target.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compatibility_profile::{
    CompatibilityProfile, ObservedProfileContext, PROFILE_VERSION, ProfileAssessment,
    ProfileEvidence, ProfileScope, ProfileTarget, PropertyIdentity, PropertyProducer, VersionedId,
};
use crate::evidence_view::Evidence;
use crate::{Action, Campaign, ModelError, OutcomeClass, RawSnapshot, RunRecord, SCHEMA_VERSION};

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

/// Flow kind for a token account whose total amount cannot be observed because it carries a
/// confidential balance. The flow's before/after hold only the public part of the balance. No
/// amount check may treat it as the account's balance, so no check reads this kind as `balance`.
pub const UNOBSERVABLE_BALANCE_KIND: &str = "balance_unobservable";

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

impl StepObservation {
    /// The invocation graph this step's observed invocations show. See
    /// [`crate::invocation_graph`] for what it does and does not establish.
    pub fn invocation_graph(
        &self,
        top_level: &[(Vec<String>, Vec<String>)],
    ) -> crate::invocation_graph::InvocationGraph {
        crate::invocation_graph::InvocationGraph::from_invocations(&self.invocations, top_level)
    }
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

/// Version of the optional execution provenance extension.
pub const PROVENANCE_VERSION: u32 = 1;

/// SHA-256 of the original evidence bytes.
pub fn evidence_sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Independently supplied identity of the effective execution runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeEnvironment {
    /// Runtime name.
    pub name: String,
    /// Immutable runtime version.
    pub version: String,
    /// Explicit runtime features in sorted order. An empty set is observed.
    pub features: Vec<String>,
    /// Effective declared compute limit of a step, if known.
    pub max_step_compute_units: Evidence<u64>,
}

/// Optional PROVENANCE-1 v1 supplement to legacy ELF/config/lock provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEnvironment {
    /// Version of these provenance fields.
    pub schema_version: u32,
    /// Framework adapter identity and version.
    pub adapter_name: String,
    /// Version supplied by the producer.
    pub adapter_version: String,
    /// Framework producer version.
    pub framework_version: String,
    /// Source revision supplied by the build, when available.
    pub producer_revision: Evidence<String>,
    /// Runtime identity and features supplied by the host.
    pub runtime: Evidence<RuntimeEnvironment>,
    /// Operating system of the producing host.
    pub host_os: String,
    /// Architecture of the producing host.
    pub host_arch: String,
    /// Framework scenario action limit.
    pub max_scenario_actions: usize,
    /// Profile declaration attached by the campaign engine, if recorded.
    pub profile: Evidence<VersionedId>,
    /// Whether the producer explicitly has no separate adapter config.
    pub no_adapter_config: bool,
}

/// Comparison of an identity field. Two unknown values cannot establish equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMatch {
    /// Both sources establish the same value.
    Equal,
    /// Both sources establish different values.
    Different,
    /// One or both values are unavailable.
    Unavailable,
}

fn compare_known<T: Eq>(left: Option<T>, right: Option<T>) -> IdentityMatch {
    match (left, right) {
        (Some(left), Some(right)) if left == right => IdentityMatch::Equal,
        (Some(_), Some(_)) => IdentityMatch::Different,
        _ => IdentityMatch::Unavailable,
    }
}

fn compare_evidence<T: Eq>(left: &Evidence<T>, right: &Evidence<T>) -> IdentityMatch {
    match (left, right) {
        (Evidence::Absent, Evidence::Absent) => IdentityMatch::Equal,
        (Evidence::Absent, Evidence::Observed { .. })
        | (Evidence::Observed { .. }, Evidence::Absent) => IdentityMatch::Different,
        _ => compare_known(left.value(), right.value()),
    }
}

fn sha256_identity(value: &str) -> Option<&str> {
    (value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(value)
}

fn adapter_config_identity(trace: &ExecutionTrace) -> Evidence<&str> {
    match trace
        .provenance
        .as_ref()
        .and_then(|value| value.adapter_config_sha256.as_deref())
    {
        Some(value) => Evidence::optional(sha256_identity(value), Evidence::Unavailable),
        None if trace.environment.as_ref().is_some_and(|env| {
            env.schema_version == PROVENANCE_VERSION && env.no_adapter_config
        }) =>
        {
            Evidence::Absent
        }
        _ => Evidence::Unavailable,
    }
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
    /// SHA-256 of the exact declaration bytes the requirements were read from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_sha256: Option<String>,
    /// How this trace's program and build identity compared with that declaration.
    /// Recorded together with `declaration_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityBinding>,
}

/// Recorded program and build identity of a trace against its declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityBinding {
    /// The declared primary program ID, ELF digest and dependency lock digest matched.
    Bound,
    /// An identified primary program or a known digest did not match.
    Mismatched,
    /// The required program or build identity could not be established.
    Unestablished,
}

/// Whether evidence names the same declaration bytes as a reader's copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationMatch {
    /// Both digests are known and equal.
    Matching,
    /// Both digests are known and differ.
    Mismatched,
    /// The evidence or the reader's copy has no digest.
    Unavailable,
}

/// Namespace of the required properties recorded by the campaign engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignPropertyNamespace {
    /// Properties defined by an invariant registry.
    CampaignRegistry,
}

impl RequiredPropertyEvidence {
    /// Compare the recorded declaration digest with a declaration read from bytes. This says
    /// nothing about program identity or whether the ledger still matches its trace.
    pub fn declaration_match(&self, profile: &CompatibilityProfile) -> DeclarationMatch {
        match (
            self.declaration_sha256.as_deref().and_then(sha256_identity),
            profile.declaration_sha256(),
        ) {
            (Some(recorded), Some(expected)) if recorded == expected => DeclarationMatch::Matching,
            (Some(_), Some(_)) => DeclarationMatch::Mismatched,
            _ => DeclarationMatch::Unavailable,
        }
    }

    /// Check the recorded binding fields in isolation. Historical ledgers return true.
    /// Readers with a trace should also check its recorded identity, and readers with a
    /// declaration should validate that identity against the declaration itself.
    pub fn permits_acceptance(&self) -> bool {
        match (&self.declaration_sha256, self.identity) {
            (None, None) => true,
            (Some(digest), Some(IdentityBinding::Bound)) => sha256_identity(digest).is_some(),
            _ => false,
        }
    }

    /// Whether all required positions have a verdict or an authorized, evidenced exclusion,
    /// in a ledger that [permits acceptance](Self::permits_acceptance).
    pub fn is_complete(&self) -> bool {
        self.permits_acceptance()
            && !self.properties.is_empty()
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

/// Version of the standalone campaign property catalog.
pub const PROPERTY_CATALOG_VERSION: u32 = 1;

/// Identifies the PROPERTY-1 campaign catalog artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyCatalogKind {
    /// Derived evidence catalog of a saved campaign.
    CampaignPropertyCatalog,
}

/// PROPERTY-1 required evidence indexed by original run and step positions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyEvidenceCatalog {
    /// Catalog discriminator.
    pub kind: PropertyCatalogKind,
    /// Version of the catalog schema.
    pub schema_version: u32,
    /// Original campaign identifier.
    pub campaign_id: String,
    /// Original campaign target.
    pub target: String,
    /// SHA-256 of the canonical typed source JSON, without a trailing newline.
    pub source_campaign_sha256: String,
    /// Run catalogs in original order.
    pub runs: Vec<PropertyCatalogRun>,
}

/// Evidence scope and coverage in one original campaign run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyCatalogRun {
    /// Zero-based position in the source campaign.
    pub run_position: usize,
    /// Source scenario identifier.
    pub scenario_id: String,
    /// Original classification, independent of the per-property counts.
    pub outcome: OutcomeClass,
    /// Whether the enclosing trace was accessible.
    pub trace: Evidence<()>,
    /// Target reported by the trace.
    pub target: Evidence<String>,
    /// Observation contract of the trace.
    pub observation_model: Evidence<ObservationModel>,
    /// Trace fingerprints, when available.
    pub provenance: Evidence<ExecutionProvenance>,
    /// Whether the trace scenario fingerprint matches the saved scenario.
    pub scenario_config_matches: Evidence<bool>,
    /// Independent any-applicable flag.
    pub has_applicable_verdicts: Evidence<bool>,
    /// Source declaration identity for the bound required records.
    pub profile: Evidence<VersionedId>,
    /// Declaration digest of a ledger that reads against its trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_sha256: Option<String>,
    /// Recorded program and build identity of that ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityBinding>,
    /// Source observation digest for the bound records.
    pub observation_sha256: Evidence<String>,
    /// Per-property evidence. No declared history remains unknown.
    pub properties: Evidence<Vec<PropertyCatalogEntry>>,
    /// Why trace or required-property evidence is unavailable.
    pub evidence_gap: Option<CatalogEvidenceGap>,
    /// Original finding references. They do not establish required coverage.
    pub findings: Vec<CatalogFindingRef>,
}

/// Diagnostic explaining unavailable or unrecorded run evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogEvidenceGap {
    /// Setup stopped before an execution trace could be captured.
    SetupTraceAbsent,
    /// A run is missing its trace.
    TraceMissing,
    /// The trace has an unsupported artifact schema.
    UnsupportedTraceSchema,
    /// The trace references a different scenario.
    TraceScenarioMismatch,
    /// No declaration was saved by the producer.
    RequirementsUnrecorded,
    /// The ledger no longer binds to these observations.
    ObservationDigestMismatch,
    /// The declaration has an invalid or ambiguous identity or position.
    InvalidDeclaration,
    /// The trace ran a program or build the named declaration does not declare.
    IdentityMismatched,
    /// The ledger names a declaration without an established identity binding.
    IdentityUnestablished,
}

/// Reference to a saved finding, independently of required-property positions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogFindingRef {
    /// Position in the original run's findings array.
    pub finding_position: usize,
    /// Original finding ID.
    pub finding_id: String,
    /// Original campaign registry ID.
    pub property_id: String,
    /// The legacy finding does not establish a definition version.
    pub definition_version: Evidence<String>,
    /// Original finding classification.
    pub class: OutcomeClass,
}

/// Required evidence for a single exact PROPERTY-1 identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyCatalogEntry {
    /// Campaign registry namespace, property ID and definition version.
    pub property: PropertyIdentity,
    /// Recorded definition preconditions and expected behavior are distinct.
    pub preconditions: Vec<String>,
    /// Expected behavior when the producer resolved the definition.
    pub expected: Evidence<String>,
    /// Whether the declaration permits evidenced inapplicability.
    pub allow_inapplicable: bool,
    /// Counts for this property's declared positions within the run.
    pub counts: PropertyEvidenceCounts,
    /// Recorded positions and outcomes in declaration order.
    pub positions: Vec<CatalogPropertyPosition>,
}

/// Counts of required positions and the evidence recorded at those positions.
/// Observed is independent of the outcome buckets. Excluded is a subset of
/// inapplicable positions accounted for by the declaration.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyEvidenceCounts {
    /// Number of distinct declared positions.
    pub required: usize,
    /// Number with a captured source step.
    pub observed: usize,
    /// Number with an affirmative held verdict.
    pub held: usize,
    /// Number with an affirmative violated verdict.
    pub violated: usize,
    /// Number with an inapplicable verdict.
    pub inapplicable: usize,
    /// Number with a missing observation or evaluation.
    pub missing: usize,
    /// Number with an unresolved outcome.
    pub unknown: usize,
    /// Number with a justified exclusion.
    pub excluded: usize,
}

impl PropertyEvidenceCounts {
    /// Whether every declared position has supported evidence or an exclusion.
    pub fn is_complete(self) -> bool {
        self.required > 0
            && self
                .held
                .checked_add(self.violated)
                .and_then(|applicable| applicable.checked_add(self.excluded))
                == Some(self.required)
    }
}

/// Applicability of a scoped property evaluation, independently of capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyApplicability {
    /// A held or violated verdict establishes applicability.
    Applicable,
    /// A recorded verdict established inapplicability.
    Inapplicable,
    /// The recorded evidence does not establish applicability.
    Unknown,
}

/// One required position tied to the original trace step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPropertyPosition {
    /// Zero-based position in the original trace's steps.
    pub step_index: usize,
    /// Availability of a trace step, independently of a verdict.
    pub observation: Evidence<()>,
    /// Applicability supported by the trace and the saved evaluation.
    pub applicability: PropertyApplicability,
    /// Outcome with its producer diagnostic when present.
    pub outcome: RequiredPropertyOutcome,
    /// Additional reason used to distinguish missing steps from missing evaluations.
    pub absence_reason: Option<CatalogPositionGap>,
    /// Whether an evidenced inapplicability accounts for this position.
    pub excluded: bool,
}

/// A stable code and an actionable explanation for one required position.
///
/// Derived from the recorded position only; it is not persisted, so saved formats are
/// unchanged. Codes are stable identifiers. Message wording may be refined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionDiagnostic {
    /// Stable machine-readable code.
    pub code: &'static str,
    /// Whether the position counts as successful evidence (held, or a justified exclusion).
    pub evidenced: bool,
    /// What happened and what to do about it.
    pub message: String,
}

impl CatalogPropertyPosition {
    /// Explain this position. Missing observations and missing evaluations are distinct from
    /// each other and from held results; none of them is reported as a successful check.
    pub fn diagnostic(&self) -> PositionDiagnostic {
        use RequiredPropertyOutcome::{Held, Inapplicable, Missing, Unknown, Violated};
        let step = self.step_index;
        let (code, evidenced, message) = match &self.outcome {
            Held => (
                "held",
                true,
                format!("step {step}: an applicable check ran and held"),
            ),
            Violated { observed } => (
                "violated",
                false,
                format!("step {step}: the property was violated: {observed}"),
            ),
            Inapplicable { reason } if self.excluded => (
                "excluded",
                true,
                format!(
                    "step {step}: excluded by the declaration because {}; this is not a held result",
                    reason.as_deref().unwrap_or_default().trim()
                ),
            ),
            Inapplicable { reason }
                if reason.as_deref().is_none_or(|text| text.trim().is_empty()) =>
            {
                (
                    "inapplicable_without_reason",
                    false,
                    format!(
                        "step {step}: the check did not apply but the producer gave no reason, so it cannot be excluded; record the unmet precondition"
                    ),
                )
            }
            Inapplicable { reason } => (
                "inapplicable_not_allowed",
                false,
                format!(
                    "step {step}: the check did not apply ({}) but the declaration does not allow exclusions; allow inapplicability or change the declared position",
                    reason.as_deref().unwrap_or_default().trim()
                ),
            ),
            Missing if self.absence_reason == Some(CatalogPositionGap::ObservationMissing) => (
                "observation_missing",
                false,
                format!(
                    "step {step}: the trace has no step at this position; the run ended early or the position is declared past its end"
                ),
            ),
            Missing => (
                "evaluation_missing",
                false,
                format!(
                    "step {step}: the step was observed but no verdict was recorded; re-evaluate with a registry that declares this property"
                ),
            ),
            Unknown { reason } => {
                let (code, hint) = match reason.as_str() {
                    "definition_unresolved" => (
                        "unknown_definition_unresolved",
                        "the saved evidence names no resolvable definition; the verdict cannot be trusted",
                    ),
                    "definition_version_unknown" => (
                        "unknown_definition_version_unknown",
                        "the registry has the property but not the declared definition version",
                    ),
                    "definition_ambiguous" => (
                        "unknown_definition_ambiguous",
                        "more than one registered definition matches; register exactly one",
                    ),
                    _ => ("unknown", "the verdict could not be established"),
                };
                (code, false, format!("step {step}: {hint} ({reason})"))
            }
        };
        PositionDiagnostic {
            code,
            evidenced,
            message,
        }
    }
}

/// The kind of missing evidence at a declared position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogPositionGap {
    /// No step exists at this required trace position.
    ObservationMissing,
    /// A trace step exists but the required evaluation is absent.
    EvaluationMissing,
}

/// A PROFILE-1 result together with the PROPERTY-1 catalog it used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPropertyAssessment {
    /// Assessment artifact discriminator.
    pub kind: CampaignAssessmentKind,
    /// PROFILE-1 version used by the assessment.
    pub schema_version: u32,
    /// Assessment tied to the supplied profile revision.
    pub assessment: ProfileAssessment,
    /// Catalog of the exact saved campaign used as source evidence.
    pub catalog: PropertyEvidenceCatalog,
}

/// Identifies a campaign compatibility assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignAssessmentKind {
    /// A PROFILE-1 assessment with its saved PROPERTY-1 catalog.
    CampaignCompatibilityAssessment,
}

impl PropertyCatalogRun {
    fn from_run(run_position: usize, run: &RunRecord) -> Self {
        let mut catalog = Self {
            run_position,
            scenario_id: run.scenario_id.clone(),
            outcome: run.outcome,
            trace: Evidence::Unavailable,
            target: Evidence::Unavailable,
            observation_model: Evidence::Unavailable,
            provenance: Evidence::Unknown,
            scenario_config_matches: Evidence::Unknown,
            has_applicable_verdicts: Evidence::Unknown,
            profile: Evidence::Unknown,
            declaration_sha256: None,
            identity: None,
            observation_sha256: Evidence::Unknown,
            properties: Evidence::Unknown,
            evidence_gap: None,
            findings: run
                .findings
                .iter()
                .enumerate()
                .filter(|(_, finding)| finding.schema_version == SCHEMA_VERSION)
                .map(|(finding_position, finding)| CatalogFindingRef {
                    finding_position,
                    finding_id: finding.id.clone(),
                    property_id: finding.invariant_id.clone(),
                    definition_version: Evidence::Unknown,
                    class: finding.class,
                })
                .collect(),
        };
        match &run.trace {
            None => {
                let setup = run.outcome == OutcomeClass::SetupError;
                catalog.trace = if setup {
                    Evidence::Absent
                } else {
                    Evidence::Missing
                };
                catalog.evidence_gap = Some(if setup {
                    CatalogEvidenceGap::SetupTraceAbsent
                } else {
                    CatalogEvidenceGap::TraceMissing
                });
            }
            Some(trace) if trace.schema_version != SCHEMA_VERSION => {
                catalog.evidence_gap = Some(CatalogEvidenceGap::UnsupportedTraceSchema);
                catalog.properties = Evidence::Unavailable;
            }
            Some(trace) if trace.scenario_id != run.scenario_id => {
                catalog.evidence_gap = Some(CatalogEvidenceGap::TraceScenarioMismatch);
                catalog.properties = Evidence::Unavailable;
            }
            Some(trace) => {
                catalog.attach_trace(trace);
                if let Some(provenance) = &trace.provenance {
                    let saved = format!("{:x}", Sha256::digest(run.scenario.to_json().as_bytes()));
                    catalog.scenario_config_matches = Evidence::observed(
                        run.scenario.id() == run.scenario_id
                            && provenance.scenario_config_sha256 == saved,
                    );
                }
            }
        }
        catalog
    }

    fn attach_trace(&mut self, trace: &ExecutionTrace) {
        self.trace = Evidence::observed(());
        self.target = Evidence::observed(trace.target.clone());
        self.observation_model = Evidence::observed(trace.observation_model);
        self.provenance = Evidence::optional(trace.provenance.clone(), Evidence::Unknown);
        self.has_applicable_verdicts =
            Evidence::optional(trace.has_applicable_verdicts, Evidence::Unknown);
        let Some(ledger) = &trace.required_property_evidence else {
            self.evidence_gap = Some(CatalogEvidenceGap::RequirementsUnrecorded);
            return;
        };
        let mut identities = BTreeSet::new();
        if ledger.profile_id.trim().is_empty()
            || ledger.profile_version.trim().is_empty()
            || ledger.properties.is_empty()
            || ledger.properties.iter().any(|property| {
                let positions: BTreeSet<_> = property
                    .positions
                    .iter()
                    .map(|position| position.step_index)
                    .collect();
                property.property_id.trim().is_empty()
                    || property.definition_version.trim().is_empty()
                    || !identities.insert((&property.property_id, &property.definition_version))
                    || positions.is_empty()
                    || positions.len() != property.positions.len()
            })
        {
            self.evidence_gap = Some(CatalogEvidenceGap::InvalidDeclaration);
        } else if trace.observation_sha256() != ledger.observation_sha256 {
            self.evidence_gap = Some(CatalogEvidenceGap::ObservationDigestMismatch);
        } else {
            self.declaration_sha256 = ledger.declaration_sha256.clone();
            self.identity = trace.required_property_identity();
            self.evidence_gap = match self.identity {
                Some(IdentityBinding::Mismatched) => Some(CatalogEvidenceGap::IdentityMismatched),
                Some(IdentityBinding::Unestablished) => {
                    Some(CatalogEvidenceGap::IdentityUnestablished)
                }
                _ => {
                    self.profile = Evidence::observed(VersionedId {
                        id: ledger.profile_id.clone(),
                        version: ledger.profile_version.clone(),
                    });
                    self.observation_sha256 = Evidence::observed(ledger.observation_sha256.clone());
                    self.properties = Evidence::observed(
                        ledger
                            .properties
                            .iter()
                            .map(|property| PropertyCatalogEntry::from_property(trace, property))
                            .collect(),
                    );
                    return;
                }
            };
        }
        self.profile = Evidence::Unavailable;
        self.properties = Evidence::Unavailable;
        self.observation_sha256 = Evidence::Unavailable;
    }

    fn matching_properties<'a>(
        &'a self,
        profile: &CompatibilityProfile,
        declaration_sha256: Option<&str>,
        model: ObservationModel,
        trace: &ExecutionTrace,
    ) -> Option<&'a [PropertyCatalogEntry]> {
        let provenance = self.provenance.value()?;
        // A declaration read from bytes accepts only evidence that names those bytes, and
        // evidence that names a declaration is not accepted without them.
        if declaration_sha256 != self.declaration_sha256.as_deref() {
            return None;
        }
        if self.scenario_config_matches.value() != Some(&true)
            || self.target.value() != Some(&profile.target.target_id)
            || self.observation_model.value() != Some(&model)
            || self.profile.value() != Some(&profile.profile)
        {
            return None;
        }
        if declaration_sha256.is_some() {
            if trace.declaration_identity(&profile.target, &profile.runtime.dependency_lock_sha256)
                != IdentityBinding::Bound
            {
                return None;
            }
        } else if provenance
            .program_elf_sha256
            .get(&profile.target.program_id)
            != Some(&profile.target.elf_sha256)
            || provenance.runtime_dependency_lock_sha256 != profile.runtime.dependency_lock_sha256
        {
            return None;
        }
        let properties = self.properties.value()?;
        if properties.len() != profile.required_properties.len() {
            return None;
        }
        let by_identity: BTreeMap<_, _> = properties
            .iter()
            .map(|entry| (&entry.property, entry))
            .collect();
        for required in &profile.required_properties {
            let property = by_identity.get(&required.property)?;
            let recorded: BTreeSet<_> = property
                .positions
                .iter()
                .map(|position| position.step_index)
                .collect();
            let declared: BTreeSet<_> = required
                .positions
                .iter()
                .map(|&position| position as usize)
                .collect();
            if property.allow_inapplicable != required.allow_inapplicable || recorded != declared {
                return None;
            }
        }
        Some(properties)
    }
}

impl PropertyCatalogEntry {
    fn from_property(trace: &ExecutionTrace, property: &RequiredPropertyRecord) -> Self {
        use RequiredPropertyOutcome::{Held, Inapplicable, Missing, Unknown, Violated};

        let mut counts = PropertyEvidenceCounts {
            required: property.positions.len(),
            ..PropertyEvidenceCounts::default()
        };
        let positions = property
            .positions
            .iter()
            .map(|position| {
                let observed = trace.steps.get(position.step_index).is_some();
                counts.observed += usize::from(observed);
                let outcome = if !observed {
                    Missing
                } else if property.expected.is_none()
                    && matches!(
                        position.outcome,
                        Held | Violated { .. } | Inapplicable { .. }
                    )
                {
                    Unknown {
                        reason: "definition_unresolved".into(),
                    }
                } else {
                    position.outcome.clone()
                };
                let mut excluded = false;
                let applicability = match &outcome {
                    Held => {
                        counts.held += 1;
                        PropertyApplicability::Applicable
                    }
                    Violated { .. } => {
                        counts.violated += 1;
                        PropertyApplicability::Applicable
                    }
                    Inapplicable { reason } => {
                        counts.inapplicable += 1;
                        excluded = property.allow_inapplicable
                            && reason
                                .as_deref()
                                .is_some_and(|reason| !reason.trim().is_empty());
                        counts.excluded += usize::from(excluded);
                        PropertyApplicability::Inapplicable
                    }
                    Missing => {
                        counts.missing += 1;
                        PropertyApplicability::Unknown
                    }
                    Unknown { .. } => {
                        counts.unknown += 1;
                        PropertyApplicability::Unknown
                    }
                };
                let absence_reason = matches!(outcome, Missing).then_some(if observed {
                    CatalogPositionGap::EvaluationMissing
                } else {
                    CatalogPositionGap::ObservationMissing
                });
                CatalogPropertyPosition {
                    step_index: position.step_index,
                    observation: if observed {
                        Evidence::observed(())
                    } else {
                        Evidence::Missing
                    },
                    applicability,
                    outcome,
                    absence_reason,
                    excluded,
                }
            })
            .collect();
        Self {
            property: PropertyIdentity {
                producer_namespace: PropertyProducer::CampaignRegistry,
                property_id: property.property_id.clone(),
                definition_version: property.definition_version.clone(),
            },
            preconditions: property.preconditions.clone(),
            expected: Evidence::optional(property.expected.clone(), Evidence::Unknown),
            allow_inapplicable: property.allow_inapplicable,
            counts,
            positions,
        }
    }
}

impl PropertyEvidenceCatalog {
    /// Decode a standalone catalog after checking its kind and schema version.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        #[derive(Deserialize)]
        struct Header {
            kind: PropertyCatalogKind,
            schema_version: u32,
        }
        let invalid = |error: serde_json::Error| ModelError::Malformed(error.to_string());
        let header: Header = serde_json::from_str(input).map_err(invalid)?;
        match header.kind {
            PropertyCatalogKind::CampaignPropertyCatalog => {}
        }
        if header.schema_version != PROPERTY_CATALOG_VERSION {
            return Err(ModelError::UnsupportedSchema {
                found: header.schema_version,
                supported: PROPERTY_CATALOG_VERSION,
            });
        }
        serde_json::from_str(input).map_err(invalid)
    }

    fn evidence_for(
        &self,
        campaign: &Campaign,
        profile: &CompatibilityProfile,
    ) -> Evidence<ProfileEvidence> {
        let ProfileScope::Campaign {
            observation_model,
            scenario_ids,
        } = &profile.scope
        else {
            return Evidence::Unavailable;
        };
        if self.target != profile.target.target_id {
            return Evidence::Unavailable;
        }
        let mut matching_runs = BTreeSet::new();
        let mut complete = true;
        let mut applicable_runs = BTreeSet::new();
        let mut has_in_scope_runs = false;
        let scenarios: BTreeSet<_> = scenario_ids.iter().collect();
        let declaration_sha256 = profile.declaration_sha256();
        for (run, original) in self
            .runs
            .iter()
            .zip(&campaign.runs)
            .filter(|(run, _)| scenarios.contains(&run.scenario_id))
        {
            has_in_scope_runs = true;
            let Some(properties) = original.trace.as_ref().and_then(|trace| {
                run.matching_properties(profile, declaration_sha256, *observation_model, trace)
            }) else {
                complete = false;
                continue;
            };
            matching_runs.insert(&run.scenario_id);
            if declaration_sha256.is_none() {
                complete &= !matches!(
                    run.outcome,
                    OutcomeClass::SetupError | OutcomeClass::ExecutionFailure
                );
            }
            for property in properties {
                if property.counts.violated != 0 {
                    return Evidence::observed(ProfileEvidence::Violated);
                }
                complete &= property.counts.is_complete();
                if property.counts.held != 0 {
                    applicable_runs.insert(&run.scenario_id);
                }
            }
        }
        if !has_in_scope_runs {
            return Evidence::Missing;
        }
        if matching_runs.is_empty() {
            return Evidence::Unavailable;
        }
        if !complete || matching_runs != scenarios {
            Evidence::observed(ProfileEvidence::Incomplete)
        } else if applicable_runs.is_empty() {
            Evidence::observed(ProfileEvidence::NoApplicableVerdicts)
        } else if declaration_sha256.is_some() && applicable_runs != scenarios {
            Evidence::observed(ProfileEvidence::Incomplete)
        } else {
            Evidence::observed(ProfileEvidence::Satisfied)
        }
    }
}

impl Campaign {
    /// Derive a PROPERTY-1 catalog from saved evidence without running the registry.
    pub fn property_evidence_catalog(&self) -> Result<PropertyEvidenceCatalog, ModelError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ModelError::UnsupportedSchema {
                found: self.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(PropertyEvidenceCatalog {
            kind: PropertyCatalogKind::CampaignPropertyCatalog,
            schema_version: PROPERTY_CATALOG_VERSION,
            campaign_id: self.id.clone(),
            target: self.target.clone(),
            source_campaign_sha256: self.redaction_source_sha256(),
            runs: self
                .runs
                .iter()
                .enumerate()
                .map(|(position, run)| PropertyCatalogRun::from_run(position, run))
                .collect(),
        })
    }

    /// Assess a campaign profile using bound required evidence, binary and lock
    /// fingerprints, and independently observed context. Does not replay a run.
    pub fn assess_compatibility_profile(
        &self,
        profile: &CompatibilityProfile,
        observed: &ObservedProfileContext,
        assessed_at: u64,
    ) -> Result<ScopedPropertyAssessment, ModelError> {
        profile.validate()?;
        let catalog = self.property_evidence_catalog()?;
        let assessment =
            profile.assess(observed, catalog.evidence_for(self, profile), assessed_at)?;
        Ok(ScopedPropertyAssessment {
            kind: CampaignAssessmentKind::CampaignCompatibilityAssessment,
            schema_version: PROFILE_VERSION,
            assessment,
            catalog,
        })
    }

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

/// Version of the OBSERVATION-1 resource measurement record.
pub const RESOURCE_OBSERVATION_VERSION: u32 = 1;

/// Collection boundary for resource measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCollectionPoint {
    /// One adapter run, from invocation through captured trace.
    AdapterRun,
    /// An independently measured child process through exit.
    ChildProcessExit,
}

/// Measured resources, with units and availability recorded independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceObservation {
    /// Resource measurement schema version.
    pub schema_version: u32,
    /// Boundary at which the measurements were taken.
    pub collection_point: ResourceCollectionPoint,
    /// Monotonic elapsed wall time in nanoseconds.
    pub wall_time_ns: Evidence<u64>,
    /// User CPU time in nanoseconds.
    pub user_cpu_time_ns: Evidence<u64>,
    /// System CPU time in nanoseconds.
    pub system_cpu_time_ns: Evidence<u64>,
    /// Peak resident memory in bytes.
    pub peak_rss_bytes: Evidence<u64>,
    /// Observed output in bytes. At AdapterRun this covers retained step log text.
    pub output_bytes: Evidence<u64>,
}

/// Version of the OBSERVATION-1 instruction coverage record.
pub const INSTRUCTION_COVERAGE_VERSION: u32 = 1;

/// Executed instruction indices for one loaded program binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedBinaryLocations {
    /// Base58 program ID that executed.
    pub program_id: String,
    /// Lowercase SHA-256 of the loaded ELF.
    pub elf_sha256: String,
    /// Strictly ascending instruction indices in the executable text.
    pub instruction_indices: Vec<u64>,
}

/// Observed executed instruction locations. No denominator is established: the record does
/// not state how many instructions exist or what fraction ran. Absence of this record on a
/// trace means collection was unavailable, not that nothing executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionCoverageObservation {
    /// Record schema version.
    pub schema_version: u32,
    /// Runtime that produced the observation, when the collector can identify it.
    pub runtime: Evidence<String>,
    /// Maximum number of unique locations the collector retained.
    pub location_limit: u64,
    /// At least one additional unique location was omitted because of the limit.
    pub truncated: bool,
    /// Observed locations by program binary, sorted by program ID and digest.
    pub binaries: Vec<ObservedBinaryLocations>,
}

impl InstructionCoverageObservation {
    /// Check version, digests, ordering and the retention bound.
    pub fn validate(&self) -> Result<(), crate::ModelError> {
        let bad = |m: &str| Err(crate::ModelError::Malformed(m.into()));
        if self.schema_version != INSTRUCTION_COVERAGE_VERSION {
            return Err(crate::ModelError::UnsupportedSchema {
                found: self.schema_version,
                supported: INSTRUCTION_COVERAGE_VERSION,
            });
        }
        let mut total: u64 = 0;
        let mut previous: Option<(&str, &str)> = None;
        for binary in &self.binaries {
            let key = (binary.program_id.as_str(), binary.elf_sha256.as_str());
            if binary.program_id.trim().is_empty()
                || binary.elf_sha256.len() != 64
                || !binary
                    .elf_sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return bad("coverage binaries need a program ID and a lowercase SHA-256");
            }
            if previous.is_some_and(|p| p >= key) {
                return bad("coverage binaries must be unique and sorted");
            }
            previous = Some(key);
            if binary.instruction_indices.windows(2).any(|w| w[0] >= w[1]) {
                return bad("instruction indices must be strictly ascending");
            }
            total += binary.instruction_indices.len() as u64;
        }
        if total > self.location_limit {
            return bad("coverage retains more locations than its limit");
        }
        if self.truncated && total != self.location_limit {
            return bad("a truncated coverage record must be at its limit");
        }
        Ok(())
    }

    /// Number of retained unique locations.
    pub fn location_count(&self) -> u64 {
        self.binaries
            .iter()
            .map(|b| b.instruction_indices.len() as u64)
            .sum()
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
    /// Optional PROVENANCE-1 v1 execution environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<ExecutionEnvironment>,
    /// Opt-in resource observation for this trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceObservation>,
    /// Opt-in executed instruction locations. Absent means unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_coverage: Option<InstructionCoverageObservation>,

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
            environment: None,
            resources: None,
            instruction_coverage: None,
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
            environment: None,
            resources: None,
            instruction_coverage: None,
            has_applicable_verdicts: None,
            required_property_evidence: None,
        }
    }

    fn supports_declaration_identity(&self) -> bool {
        self.observation_model == ObservationModel::Escrow
            && matches!(
                self.target.as_str(),
                "demo-escrow-vulnerable" | "demo-escrow-corrected"
            )
    }

    fn primary_program_id(&self) -> Option<&str> {
        // The built-in escrow traces name the primary account separately from loaded
        // dependencies. A loaded companion is never a substitute for that account.
        if !self.supports_declaration_identity() {
            return None;
        }
        let mut programs = self
            .accounts
            .iter()
            .filter(|account| account.label == "program");
        let address = programs.next()?.address.as_str();
        (programs.next().is_none() && !address.trim().is_empty()).then_some(address)
    }

    fn program_elf_identity(&self, program_id: &str) -> Option<&str> {
        sha256_identity(
            self.provenance
                .as_ref()?
                .program_elf_sha256
                .get(program_id)?,
        )
    }

    fn runtime_lock_identity(&self) -> Option<&str> {
        sha256_identity(&self.provenance.as_ref()?.runtime_dependency_lock_sha256)
    }

    /// Compare a declaration with observations from a built-in escrow trace.
    /// A known difference takes precedence over an unavailable fingerprint.
    /// This is a post-execution data check.
    pub fn declaration_identity(
        &self,
        target: &ProfileTarget,
        lock_sha256: &str,
    ) -> IdentityBinding {
        use IdentityMatch::{Different, Equal};

        if !self.supports_declaration_identity() {
            return IdentityBinding::Unestablished;
        }
        let program_id = self.primary_program_id();
        let program = compare_known(program_id, Some(target.program_id.as_str()));
        let elf = compare_known(
            program_id.and_then(|id| self.program_elf_identity(id)),
            sha256_identity(&target.elf_sha256),
        );
        let lock = compare_known(self.runtime_lock_identity(), sha256_identity(lock_sha256));
        if self.target != target.target_id || [program, elf, lock].contains(&Different) {
            IdentityBinding::Mismatched
        } else if [program, elf, lock] == [Equal; 3] {
            IdentityBinding::Bound
        } else {
            IdentityBinding::Unestablished
        }
    }

    /// Binding state supported by the ledger and its provenance when the declaration
    /// itself is unavailable. A bound claim still needs checking against the declaration
    /// to establish identity for that particular file.
    pub fn required_property_identity(&self) -> Option<IdentityBinding> {
        let ledger = self.required_property_evidence.as_ref()?;
        match ledger.identity {
            None if ledger.declaration_sha256.is_none() => None,
            Some(IdentityBinding::Mismatched) => Some(IdentityBinding::Mismatched),
            Some(IdentityBinding::Bound)
                if ledger.permits_acceptance()
                    && self
                        .primary_program_id()
                        .and_then(|id| self.program_elf_identity(id))
                        .is_some()
                    && self.runtime_lock_identity().is_some() =>
            {
                Some(IdentityBinding::Bound)
            }
            _ => Some(IdentityBinding::Unestablished),
        }
    }

    /// Compare declaration bindings before comparing recorded property verdicts.
    /// Two historical traces have no declaration binding to compare.
    pub fn compare_required_property_declarations(&self, other: &Self) -> IdentityMatch {
        fn digest(trace: &ExecutionTrace) -> Option<&str> {
            trace
                .required_property_evidence
                .as_ref()
                .and_then(|ledger| ledger.declaration_sha256.as_deref())
                .and_then(sha256_identity)
        }
        fn observation_bound(trace: &ExecutionTrace) -> bool {
            trace
                .required_property_evidence
                .as_ref()
                .is_some_and(|ledger| ledger.observation_sha256 == trace.observation_sha256())
        }
        match (
            self.required_property_identity(),
            other.required_property_identity(),
        ) {
            (None, None) => IdentityMatch::Equal,
            _ if matches!(
                compare_known(digest(self), digest(other)),
                IdentityMatch::Different
            ) =>
            {
                IdentityMatch::Different
            }
            (Some(IdentityBinding::Bound), Some(IdentityBinding::Bound))
                if observation_bound(self) && observation_bound(other) =>
            {
                IdentityMatch::Equal
            }
            _ => IdentityMatch::Unavailable,
        }
    }

    /// Compare saved trace identities without executing or treating unknowns as matches.
    pub fn identity_checks(&self, other: &Self) -> BTreeMap<&'static str, IdentityMatch> {
        let hashes = |p: &ExecutionProvenance| {
            !p.program_elf_sha256.is_empty()
                && p.program_elf_sha256
                    .values()
                    .all(|value| sha256_identity(value).is_some())
        };
        let left = self.provenance.as_ref();
        let right = other.provenance.as_ref();
        let mut checks = BTreeMap::from([
            (
                "target",
                compare_known(Some(&self.target), Some(&other.target)),
            ),
            (
                "scenario_id",
                compare_known(Some(&self.scenario_id), Some(&other.scenario_id)),
            ),
            (
                "observation_model",
                compare_known(Some(self.observation_model), Some(other.observation_model)),
            ),
            (
                "program_elfs",
                compare_known(
                    left.filter(|p| hashes(p)).map(|p| &p.program_elf_sha256),
                    right.filter(|p| hashes(p)).map(|p| &p.program_elf_sha256),
                ),
            ),
            (
                "scenario_config",
                compare_known(
                    left.and_then(|p| sha256_identity(&p.scenario_config_sha256)),
                    right.and_then(|p| sha256_identity(&p.scenario_config_sha256)),
                ),
            ),
            (
                "runtime_lock",
                compare_known(
                    left.and_then(|p| sha256_identity(&p.runtime_dependency_lock_sha256)),
                    right.and_then(|p| sha256_identity(&p.runtime_dependency_lock_sha256)),
                ),
            ),
            (
                "adapter_config",
                compare_evidence(
                    &adapter_config_identity(self),
                    &adapter_config_identity(other),
                ),
            ),
        ]);
        let paired = self
            .environment
            .as_ref()
            .zip(other.environment.as_ref())
            .filter(|(left, right)| {
                left.schema_version == PROVENANCE_VERSION
                    && right.schema_version == PROVENANCE_VERSION
            });
        if let Some((left, right)) = paired {
            let runtime = left.runtime.value().zip(right.runtime.value());
            checks.extend([
                (
                    "producer",
                    compare_known(
                        Some((
                            &left.framework_version,
                            &left.adapter_name,
                            &left.adapter_version,
                        )),
                        Some((
                            &right.framework_version,
                            &right.adapter_name,
                            &right.adapter_version,
                        )),
                    ),
                ),
                (
                    "producer_revision",
                    compare_known(
                        left.producer_revision.value(),
                        right.producer_revision.value(),
                    ),
                ),
                (
                    "runtime",
                    runtime.map_or(IdentityMatch::Unavailable, |(left, right)| {
                        compare_known(
                            Some((&left.name, &left.version, &left.features)),
                            Some((&right.name, &right.version, &right.features)),
                        )
                    }),
                ),
                (
                    "platform",
                    compare_known(
                        Some((&left.host_os, &left.host_arch)),
                        Some((&right.host_os, &right.host_arch)),
                    ),
                ),
                (
                    "limits",
                    runtime.map_or(IdentityMatch::Unavailable, |(l, r)| {
                        if left.max_scenario_actions != right.max_scenario_actions {
                            IdentityMatch::Different
                        } else {
                            compare_known(
                                l.max_step_compute_units.value(),
                                r.max_step_compute_units.value(),
                            )
                        }
                    }),
                ),
                (
                    "profile",
                    compare_evidence(&self.profile_identity(), &other.profile_identity()),
                ),
            ]);
        } else {
            checks.extend(
                [
                    "producer",
                    "producer_revision",
                    "runtime",
                    "platform",
                    "limits",
                    "profile",
                ]
                .map(|field| (field, IdentityMatch::Unavailable)),
            );
        }
        checks
    }

    fn profile_identity(&self) -> Evidence<VersionedId> {
        if let Some(ledger) = &self.required_property_evidence {
            if ledger.observation_sha256 == self.observation_sha256() {
                return Evidence::observed(VersionedId {
                    id: ledger.profile_id.clone(),
                    version: ledger.profile_version.clone(),
                });
            }
            return Evidence::Unavailable;
        }
        match &self.environment {
            Some(environment) if environment.profile == Evidence::Absent => Evidence::Absent,
            _ => Evidence::Unknown,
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
            declaration_sha256: None,
            identity: None,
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
        if let Some(coverage) = &t.instruction_coverage {
            coverage.validate()?;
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
