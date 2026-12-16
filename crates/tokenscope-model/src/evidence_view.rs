//! VIEW-1 v1 projects saved observations into display data. Import only decodes
//! JSON and derives metadata from the saved evidence. The original bytes and
//! the projection have separate lifetimes and formats.
//!
//! Artifact SHA-256 references identify the exact imported bytes. Ordered
//! positions in the projection refer to source arrays. Quantities use canonical
//! signed base-10 strings. Scale is the number of decimal places in the stated
//! unit, when supplied by the source or the unit's definition.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::IgnoredAny};
use sha2::{Digest, Sha256};

use crate::{
    AccountRef, Action, Campaign, ExecutionProvenance, ExecutionTrace, Finding, ModelError,
    ObservationModel, ObservedPrivilegeChange, ObservedProgramInvocation, ObservedStateDelta,
    ObservedValueFlow, OutcomeClass, RawSnapshot, RunRecord, SCHEMA_VERSION, Severity, Snapshot,
    StepObservation, StepRecord, StepStatus, Totals,
};

/// Version of the VIEW-1 display projection.
pub const VIEW_VERSION: u32 = 1;

/// Availability of a field independently of its recorded value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Evidence<T> {
    /// The recorded value is accessible, including zero, false and empty collections.
    Observed {
        /// Value from the source or a lossless projection of it.
        value: T,
    },
    /// The source establishes the field is absent or out of scope.
    Absent,
    /// A required record or observation is demonstrably missing.
    Missing,
    /// The source does not resolve the value or verdict.
    Unknown,
    /// Detail was deliberately withheld.
    Redacted,
    /// The source does not carry usable detail for this field.
    Unavailable,
}

impl<T> Evidence<T> {
    /// Project a known value.
    pub fn observed(value: T) -> Self {
        Self::Observed { value }
    }

    /// Return the accessible value.
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Observed { value } => Some(value),
            _ => None,
        }
    }

    /// Project an optional value with its source-specific absence state.
    pub fn optional(value: Option<T>, absent: Self) -> Self {
        value.map_or(absent, Self::observed)
    }
}

/// Exact integer expressed as a count of smallest units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Quantity {
    value: String,
    unit: Option<String>,
    scale: Option<u8>,
}

impl Quantity {
    /// Encode an unsigned integer exactly.
    pub fn unsigned(value: u128, unit: Option<&str>, scale: Option<u8>) -> Self {
        Self {
            value: value.to_string(),
            unit: unit.map(str::to_owned),
            scale,
        }
    }

    /// Encode a signed integer exactly.
    pub fn signed(value: i128, unit: Option<&str>, scale: Option<u8>) -> Self {
        Self {
            value: value.to_string(),
            unit: unit.map(str::to_owned),
            scale,
        }
    }

    /// Canonical base-10 representation, with a minus sign for negative values.
    pub fn decimal(&self) -> &str {
        &self.value
    }

    /// Unit named by the observation contract, if known.
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Decimal places in the named unit, if known.
    pub fn scale(&self) -> Option<u8> {
        self.scale
    }
}

/// Kinds of source that the projection can identify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Saved campaign, including recorded runs.
    Campaign,
    /// Standalone execution trace.
    Trace,
    /// Structured campaign report.
    Report,
    /// Q22 redacted report.
    #[serde(rename = "redacted_campaign_report")]
    RedactedReport,
    /// Saved generic SBF batch result.
    Batch,
}

impl EvidenceKind {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::Trace => "trace",
            Self::Report => "report",
            Self::RedactedReport => "redacted_campaign_report",
            Self::Batch => "batch",
        }
    }
}

/// Immutable reference to the source JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceReference {
    /// Parser selected by the caller.
    pub kind: EvidenceKind,
    /// Artifact schema version. Legacy unversioned batch results carry unknown.
    pub schema_version: Evidence<u32>,
    /// Original campaign, scenario or batch identifier, where present.
    pub id: Evidence<String>,
    /// Original parent campaign ID for a report.
    pub campaign_id: Evidence<String>,
    /// SHA-256 of the original imported JSON bytes.
    pub sha256: String,
    /// Canonical private campaign digest supplied by a redacted report.
    pub source_campaign_sha256: Evidence<String>,
    /// Saved input/spec digest supplied by a versioned batch.
    pub batch_spec_sha256: Evidence<String>,
}

impl SourceReference {
    /// Bind a projection to the supplied original JSON bytes.
    pub fn new(
        kind: EvidenceKind,
        schema_version: Option<u32>,
        id: Evidence<String>,
        json: &str,
    ) -> Self {
        Self {
            kind,
            schema_version: Evidence::optional(schema_version, Evidence::Unknown),
            id,
            campaign_id: Evidence::Absent,
            sha256: format!("{:x}", Sha256::digest(json.as_bytes())),
            source_campaign_sha256: Evidence::Absent,
            batch_spec_sha256: Evidence::Absent,
        }
    }
}

/// Recorded interpretation for a run or step. Success of an instruction is
/// independent of assurance that a property held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewStatus {
    /// The producer explicitly marked the operation unsupported.
    Unsupported,
    /// The producer recorded that no applicable check ran, or marked a call untested.
    Untested,
    /// Execution was rejected.
    Rejected,
    /// A setup, execution or invariant failure was recorded.
    Failed,
    /// An applicable check held on a passing run.
    Held,
    /// A recorded instruction succeeded.
    Succeeded,
    /// The record does not establish a status.
    Unavailable,
}

impl ViewStatus {
    /// Shared interpretation of the saved classification and any-applicable flag.
    pub fn for_run(outcome: OutcomeClass, any_applicable: Option<bool>) -> Self {
        match (outcome, any_applicable) {
            (OutcomeClass::Pass, Some(true)) => Self::Held,
            (OutcomeClass::Pass, Some(false)) => Self::Untested,
            (OutcomeClass::Pass, None) => Self::Unavailable,
            (OutcomeClass::ExecutionFailure, _) => Self::Rejected,
            _ => Self::Failed,
        }
    }

    /// Stable display status.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Untested => "untested",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::Held => "held",
            Self::Succeeded => "succeeded",
            Self::Unavailable => "unavailable",
        }
    }

    fn for_batch(status: &str) -> Self {
        match status {
            "ok" => Self::Succeeded,
            "reverted" | "rejected" => Self::Rejected,
            "failed" => Self::Failed,
            "unsupported" => Self::Unsupported,
            "untested" => Self::Untested,
            _ => Self::Unavailable,
        }
    }
}

/// Shared interpretation of a campaign run used by saved views and renderers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunFacts {
    /// Original classification.
    pub outcome: OutcomeClass,
    /// Producer's optional any-applicable flag.
    pub has_applicable_verdicts: Option<bool>,
    /// Observed expected rejections, if a usable trace was available.
    pub expected_rejections: Option<usize>,
    /// Sum of recorded compute units, if a usable trace was available.
    pub compute_units: Option<u128>,
}

impl RunFacts {
    /// Read the recorded facts of a campaign run.
    pub fn from_run(run: &RunRecord) -> Self {
        let trace = run.trace.as_ref().filter(|trace| {
            trace.schema_version == SCHEMA_VERSION && trace.scenario_id == run.scenario_id
        });
        Self {
            outcome: run.outcome,
            has_applicable_verdicts: trace.and_then(|trace| trace.has_applicable_verdicts),
            expected_rejections: trace.map(|trace| {
                trace
                    .steps
                    .iter()
                    .filter(|step| {
                        step.action.expects_rejection()
                            && matches!(step.status, StepStatus::Failed { .. })
                    })
                    .count()
            }),
            compute_units: trace.map(|trace| {
                trace
                    .steps
                    .iter()
                    .map(|step| u128::from(step.compute_units))
                    .sum()
            }),
        }
    }

    /// Status visible in the shared projection.
    pub fn status(self) -> ViewStatus {
        ViewStatus::for_run(self.outcome, self.has_applicable_verdicts)
    }
}

/// One saved evidence projection. Campaign/report run positions, batch call
/// positions and finding positions are zero-based in their respective sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceView {
    /// VIEW-1 version, independent of the source schema.
    pub schema_version: u32,
    /// Source kind and identity.
    pub source: SourceReference,
    /// Target name or identifier.
    pub target: Evidence<String>,
    /// Campaign seed where applicable.
    pub seed: Evidence<Quantity>,
    /// Original aggregate counts, represented exactly.
    pub totals: Evidence<BTreeMap<&'static str, Quantity>>,
    /// Ordered run views for campaigns and reports.
    pub runs: Evidence<Vec<RunView>>,
    /// Direct execution view for a trace or batch.
    pub execution: Evidence<ExecutionView>,
    /// Campaign registry findings for campaigns and reports.
    pub findings: Evidence<Vec<FindingView>>,
    /// Batch check diagnostics, distinct from campaign registry findings.
    pub batch_checks: Evidence<Vec<BatchCheckView>>,
}

impl EvidenceView {
    /// Start a view for one source. Set applicable fields to their recorded values.
    pub fn new(source: SourceReference) -> Self {
        Self {
            schema_version: VIEW_VERSION,
            source,
            target: Evidence::Absent,
            seed: Evidence::Absent,
            totals: Evidence::Absent,
            runs: Evidence::Absent,
            execution: Evidence::Absent,
            findings: Evidence::Absent,
            batch_checks: Evidence::Absent,
        }
    }
}

/// View paired with the original UTF-8 bytes. Serialize the view for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedEvidence {
    source_json: String,
    /// Derived, versioned display data.
    pub view: EvidenceView,
}

impl ImportedEvidence {
    /// Pair a projection with its original JSON.
    pub fn new(mut view: EvidenceView, source_json: &str) -> Self {
        view.source.sha256 = format!("{:x}", Sha256::digest(source_json.as_bytes()));
        Self {
            source_json: source_json.into(),
            view,
        }
    }

    /// Original source bytes, including whitespace and legacy numeric literals.
    pub fn source_json(&self) -> &str {
        &self.source_json
    }
}

/// Ordered run summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunView {
    /// Run position in the source artifact.
    pub position: usize,
    /// Original scenario ID.
    pub scenario_id: Evidence<String>,
    /// Saved scenario name.
    pub name: Evidence<String>,
    /// Original run outcome.
    pub outcome: OutcomeClass,
    /// Shared interpretation of the saved run facts.
    pub status: ViewStatus,
    /// Optional legacy flag, with unknown distinct from false.
    pub has_applicable_verdicts: Evidence<bool>,
    /// Recorded expected rejections.
    pub expected_rejections: Evidence<Quantity>,
    /// Sum of recorded compute units.
    pub compute_units: Evidence<Quantity>,
    /// Setup error text.
    pub setup_error: Evidence<String>,
    /// Trace provenance, when recorded.
    pub provenance: Evidence<ExecutionProvenance>,
    /// Raw trace availability, independently of any shareable step metadata.
    pub trace: Evidence<()>,
    /// Execution facts that can be displayed.
    pub execution: Evidence<ExecutionView>,
    /// Original finding IDs in run order.
    pub finding_ids: Evidence<Vec<Evidence<String>>>,
}

impl RunView {
    /// Project common run facts. Attach details only where the source offers them.
    pub fn new(position: usize, facts: RunFacts) -> Self {
        Self {
            position,
            scenario_id: Evidence::Unknown,
            name: Evidence::Unknown,
            outcome: facts.outcome,
            status: facts.status(),
            has_applicable_verdicts: Evidence::optional(
                facts.has_applicable_verdicts,
                Evidence::Unknown,
            ),
            expected_rejections: Evidence::optional(
                facts.expected_rejections.map(|value| count(value as u128)),
                Evidence::Unavailable,
            ),
            compute_units: Evidence::optional(
                facts.compute_units.map(compute_units),
                Evidence::Unavailable,
            ),
            setup_error: if facts.outcome == OutcomeClass::SetupError {
                Evidence::Unavailable
            } else {
                Evidence::Absent
            },
            provenance: Evidence::Unknown,
            trace: if facts.outcome == OutcomeClass::SetupError {
                Evidence::Absent
            } else {
                Evidence::Unavailable
            },
            execution: Evidence::Unavailable,
            finding_ids: Evidence::Unavailable,
        }
    }
}

/// Execution evidence and scoped property results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutionView {
    /// Governing observation contract.
    pub model: Evidence<ObservationModel>,
    /// Target actually recorded by the trace.
    pub target: Evidence<String>,
    /// Original scenario ID where applicable.
    pub scenario_id: Evidence<String>,
    /// Recorded legacy applicability, independently of required coverage.
    pub has_applicable_verdicts: Evidence<bool>,
    /// Runtime and input provenance when supplied by the trace.
    pub provenance: Evidence<ExecutionProvenance>,
    /// Named account references.
    pub accounts: Evidence<Vec<AccountRef>>,
    /// Initial authoritative generic raw state.
    pub raw_initial: Evidence<RawSnapshotView>,
    /// Initial authoritative escrow state.
    pub escrow_initial: Evidence<BTreeMap<String, DisplayValue>>,
    /// Ordered step metadata.
    pub steps: Vec<StepView>,
    /// Versioned required-property declaration and result summaries.
    pub required_properties: Evidence<RequiredPropertiesView>,
    /// Recorded property positions, including positions retained by redaction.
    pub required_positions: Evidence<Vec<PropertyPositionView>>,
}

/// Observed execution at one source array position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepView {
    /// Zero-based position in the source array.
    pub position: usize,
    /// Self-reported index, where captured.
    pub recorded_index: Evidence<Quantity>,
    /// Action tag or saved call name.
    pub action: Evidence<String>,
    /// Recorded scenario action amount, when present.
    pub action_amount: Evidence<Quantity>,
    /// Normalized execution state.
    pub status: ViewStatus,
    /// Original execution status tag, when recorded.
    pub recorded_status: Evidence<String>,
    /// Whether the scenario explicitly expected a rejection.
    pub expected_rejection: Evidence<bool>,
    /// Runtime error message.
    pub error: Evidence<String>,
    /// Program log lines.
    pub logs: Evidence<Vec<String>>,
    /// Step compute units.
    pub compute_units: Evidence<Quantity>,
    /// Generic step observations.
    pub observation: Evidence<ObservationView>,
    /// Raw snapshot before the step.
    pub raw_before: Evidence<RawSnapshotView>,
    /// Raw snapshot after the step.
    pub raw_after: Evidence<RawSnapshotView>,
    /// Escrow observations before the step.
    pub escrow_before: Evidence<BTreeMap<String, DisplayValue>>,
    /// Escrow observations after the step.
    pub escrow_after: Evidence<BTreeMap<String, DisplayValue>>,
}

impl StepView {
    /// Create a step with unavailable detail, then attach source-supported fields.
    pub fn new(position: usize, status: ViewStatus) -> Self {
        Self {
            position,
            status,
            recorded_index: Evidence::Unavailable,
            action: Evidence::Unavailable,
            action_amount: Evidence::Unavailable,
            recorded_status: Evidence::Unavailable,
            expected_rejection: Evidence::Unknown,
            error: Evidence::Unavailable,
            logs: Evidence::Unavailable,
            compute_units: Evidence::Unavailable,
            observation: Evidence::Unavailable,
            raw_before: Evidence::Unavailable,
            raw_after: Evidence::Unavailable,
            escrow_before: Evidence::Unavailable,
            escrow_after: Evidence::Unavailable,
        }
    }
}

/// A watched value, with numeric values kept distinct from text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum DisplayValue {
    /// Exact integer.
    Integer(Quantity),
    /// Literal text.
    Text(String),
    /// Recorded boolean.
    Boolean(bool),
    /// Explicit JSON null.
    Null,
    /// Nested ordered values.
    Array(Vec<DisplayValue>),
    /// Nested named values.
    Object(BTreeMap<String, DisplayValue>),
    /// Field explicitly absent.
    Absent,
    /// Source did not establish the value.
    Unknown,
    /// A value is present but cannot be interpreted exactly.
    Unavailable,
}

/// Generic observation data. Escrow placeholders never populate this view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservationView {
    /// Flows in recorded order, retaining signed operands.
    pub value_flows: Vec<ValueFlowView>,
    /// Watched-state deltas in recorded order.
    pub state_deltas: Vec<WatchedStateView>,
    /// Authority or ownership changes.
    pub privilege_changes: Vec<ObservedPrivilegeChange>,
    /// Count of top-level instructions.
    pub instruction_count: Quantity,
    /// Top-level and CPI invocations.
    pub invocations: Vec<ObservedProgramInvocation>,
    /// Recorded privilege/atomicity diagnostics.
    pub privilege_violations: Vec<String>,
}

/// Exact flow quantities as reported by the producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValueFlowView {
    /// Observed asset label.
    pub asset: String,
    /// Account label.
    pub account: String,
    /// Account role.
    pub role: String,
    /// Recorded owner label or address.
    pub owner: Evidence<String>,
    /// Flow classification.
    pub kind: String,
    /// Before quantity.
    pub before: Quantity,
    /// After quantity.
    pub after: Quantity,
    /// Recorded signed delta.
    pub delta: Quantity,
}

/// Generic before/after watched state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchedStateView {
    /// Watched field.
    pub var_name: String,
    /// Owning account label.
    pub contract: String,
    /// Saved before value.
    pub before: DisplayValue,
    /// Saved after value.
    pub after: DisplayValue,
}

/// Raw generic snapshot with exact lamport quantities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawSnapshotView {
    /// Total observed lamports.
    pub total_lamports: Quantity,
    /// Accounts in source order.
    pub accounts: Vec<RawAccountView>,
}

/// Raw account display data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawAccountView {
    /// Account address.
    pub address: String,
    /// Owner program.
    pub owner: String,
    /// Observed lamports.
    pub lamports: Quantity,
    /// Executable flag.
    pub executable: bool,
    /// Recorded data length.
    pub data_len: Quantity,
    /// Recorded account bytes.
    pub data_hex: String,
}

/// PROPERTY-1 result independent of observation availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyStatus {
    /// Affirmative verdict.
    Held,
    /// Recorded divergence.
    Violated,
    /// Preconditions were not satisfied.
    Inapplicable,
    /// Expected evidence is absent.
    Missing,
    /// The saved data does not establish an outcome.
    Unknown,
}

/// Disjoint PROPERTY-1 producer namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyNamespace {
    /// Campaign invariant registry.
    CampaignRegistry,
    /// Declarative batch checks.
    BatchCheck,
}

/// A recorded required property position in the enclosing trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyPositionView {
    /// Property position in the source declaration.
    pub property_index: usize,
    /// Position in the original trace's step array.
    pub step_index: usize,
    /// Recorded scoped outcome.
    pub status: PropertyStatus,
    /// Whether the referenced step is accessible.
    pub observation: Evidence<()>,
    /// Violation observation, evidenced exclusion reason or unresolved diagnostic.
    pub diagnostic: Evidence<String>,
}

/// Versioned campaign-registry declaration with its independently evaluated coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequiredPropertiesView {
    /// Producer namespace of the versioned declaration.
    pub producer_namespace: PropertyNamespace,
    /// Original declaration ID.
    pub profile_id: String,
    /// Original declaration version.
    pub profile_version: String,
    /// Digest binding this evidence to the observed steps.
    pub observation_sha256: String,
    /// SHA-256 of the exact declaration bytes, when the producer recorded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_sha256: Option<String>,
    /// Recorded program and build identity against that declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::IdentityBinding>,
    /// Whether every required position is accounted for.
    pub complete: bool,
    /// Whether all supported required expectations were satisfied.
    pub satisfied: Evidence<bool>,
    /// Count of required applicable positions.
    pub applicable_positions: Quantity,
    /// Declared properties in source order.
    pub properties: Vec<RequiredDefinitionView>,
}

/// Identity and expectation from a campaign registry requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequiredDefinitionView {
    /// Original case-sensitive property ID.
    pub property_id: String,
    /// Required version of the definition.
    pub definition_version: String,
    /// Definition preconditions.
    pub preconditions: Vec<String>,
    /// Expected behavior from the resolved definition.
    pub expected: Evidence<String>,
    /// Whether the declaration permits evidenced exclusions.
    pub allow_inapplicable: bool,
}

/// Campaign registry finding with source-preserving references and exact deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingView {
    /// Producer namespace. A legacy finding does not establish a definition version.
    pub producer_namespace: PropertyNamespace,
    /// Run position when the source stores this finding inside an ordered run.
    pub run_position: Evidence<usize>,
    /// Original finding identifier.
    pub id: Evidence<String>,
    /// Original scenario identifier.
    pub scenario_id: Evidence<String>,
    /// Source finding target.
    pub target: Evidence<String>,
    /// Source finding seed.
    pub seed: Evidence<Quantity>,
    /// Invariant ID. Legacy findings do not establish a definition version.
    pub invariant_id: Evidence<String>,
    /// Reported classification.
    pub class: OutcomeClass,
    /// Reported severity.
    pub severity: Severity,
    /// Expected behavior.
    pub expected: Evidence<String>,
    /// Recorded observation.
    pub observed: Evidence<String>,
    /// Before/after evidence.
    pub deltas: Evidence<Vec<FindingDeltaView>>,
    /// Recorded log lines.
    pub logs: Evidence<Vec<String>>,
}

/// One replay-independent finding delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingDeltaView {
    /// Field or role label.
    pub label: String,
    /// Account reference.
    pub account: String,
    /// Before quantity.
    pub before: Quantity,
    /// After quantity.
    pub after: Quantity,
    /// Signed difference.
    pub delta: Quantity,
}

impl From<&Finding> for FindingView {
    fn from(finding: &Finding) -> Self {
        Self {
            producer_namespace: PropertyNamespace::CampaignRegistry,
            run_position: Evidence::Unavailable,
            id: Evidence::observed(finding.id.clone()),
            scenario_id: Evidence::observed(finding.scenario_id.clone()),
            target: Evidence::observed(finding.target.clone()),
            seed: Evidence::observed(Quantity::unsigned(finding.seed.into(), None, None)),
            invariant_id: Evidence::observed(finding.invariant_id.clone()),
            class: finding.class,
            severity: finding.severity,
            expected: Evidence::observed(finding.expected.clone()),
            observed: Evidence::observed(finding.observed.clone()),
            deltas: Evidence::observed(
                finding
                    .deltas
                    .iter()
                    .map(|delta| FindingDeltaView {
                        label: delta.label.clone(),
                        account: delta.account.clone(),
                        before: Quantity::unsigned(u128::from(delta.before), None, None),
                        after: Quantity::unsigned(u128::from(delta.after), None, None),
                        delta: Quantity::signed(
                            i128::from(delta.after) - i128::from(delta.before),
                            None,
                            None,
                        ),
                    })
                    .collect(),
            ),
            logs: Evidence::observed(finding.logs.clone()),
        }
    }
}

/// A diagnostic in the batch-check namespace. The saved result alone carries
/// no affirmative evaluation ledger or immutable check definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchCheckView {
    /// Producer namespace for this saved diagnostic.
    pub producer_namespace: PropertyNamespace,
    /// Original rule ID.
    pub rule_id: String,
    /// Reported rule title.
    pub title: String,
    /// Reported diagnostic severity.
    pub severity: String,
    /// Original call position.
    pub step_index: usize,
    /// Reported call name.
    pub step: Evidence<String>,
    /// Diagnostic preserved as text.
    pub message: String,
    /// Optional source location supplied by the check.
    pub location: Evidence<BatchCheckLocation>,
    /// Verdict supported by this saved diagnostic.
    pub status: PropertyStatus,
    /// Availability of the referenced call observation.
    pub observation: Evidence<()>,
}

/// Source location on a saved batch diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCheckLocation {
    /// Saved source URI.
    pub uri: String,
    /// One-based line number.
    pub line: u32,
}

/// Exact display counts for a campaign or report.
pub fn totals_view(totals: Totals) -> BTreeMap<&'static str, Quantity> {
    [
        ("executed", totals.executed),
        ("passed", totals.passed),
        ("execution_failures", totals.execution_failures),
        ("invariant_violations", totals.invariant_violations),
        ("setup_errors", totals.setup_errors),
        ("findings", totals.findings),
    ]
    .into_iter()
    .map(|(key, value)| (key, count(value as u128)))
    .collect()
}

fn count(value: u128) -> Quantity {
    Quantity::unsigned(value, Some("count"), Some(0))
}

fn compute_units(value: u128) -> Quantity {
    Quantity::unsigned(value, Some("compute_unit"), Some(0))
}

impl From<&RawSnapshot> for RawSnapshotView {
    fn from(snapshot: &RawSnapshot) -> Self {
        Self {
            total_lamports: Quantity::unsigned(
                u128::from(snapshot.total_lamports),
                Some("SOL"),
                Some(9),
            ),
            accounts: snapshot
                .accounts
                .iter()
                .map(|account| RawAccountView {
                    address: account.address.clone(),
                    owner: account.owner.clone(),
                    lamports: Quantity::unsigned(
                        u128::from(account.lamports),
                        Some("SOL"),
                        Some(9),
                    ),
                    executable: account.executable,
                    data_len: Quantity::unsigned(account.data_len as u128, Some("byte"), Some(0)),
                    data_hex: account.data_hex.clone(),
                })
                .collect(),
        }
    }
}

impl From<&StepObservation> for ObservationView {
    fn from(observation: &StepObservation) -> Self {
        Self {
            value_flows: observation
                .value_flows
                .iter()
                .map(|flow| {
                    let quantity = |value| Quantity::signed(value, Some(&flow.asset), None);
                    ValueFlowView {
                        asset: flow.asset.clone(),
                        account: flow.account.clone(),
                        role: flow.role.clone(),
                        owner: Evidence::optional(
                            (!flow.owner.is_empty()).then(|| flow.owner.clone()),
                            Evidence::Unknown,
                        ),
                        kind: flow.kind.clone(),
                        before: quantity(flow.before),
                        after: quantity(flow.after),
                        delta: quantity(flow.delta),
                    }
                })
                .collect(),
            state_deltas: observation
                .state_deltas
                .iter()
                .map(|delta| WatchedStateView {
                    var_name: delta.var_name.clone(),
                    contract: delta.contract.clone(),
                    before: display_value(&delta.before),
                    after: display_value(&delta.after),
                })
                .collect(),
            privilege_changes: observation.privilege_changes.clone(),
            instruction_count: count(observation.instruction_count as u128),
            invocations: observation.invocations.clone(),
            privilege_violations: observation.privilege_violations.clone(),
        }
    }
}

fn display_value(value: &serde_json::Value) -> DisplayValue {
    use serde_json::Value;
    match value {
        Value::Null => DisplayValue::Null,
        Value::Bool(value) => DisplayValue::Boolean(*value),
        Value::String(value) => DisplayValue::Text(value.clone()),
        Value::Array(values) => DisplayValue::Array(values.iter().map(display_value).collect()),
        Value::Object(values) => DisplayValue::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), display_value(value)))
                .collect(),
        ),
        Value::Number(value) => {
            let exact = if let Some(value) = value.as_u64() {
                Some(Quantity::unsigned(value.into(), None, None))
            } else {
                value
                    .as_i64()
                    .map(|value| Quantity::signed(value.into(), None, None))
            };
            exact.map_or(DisplayValue::Unavailable, DisplayValue::Integer)
        }
    }
}

#[derive(Default, Deserialize)]
struct SnapshotShape {
    #[serde(default, deserialize_with = "present")]
    vault_frozen: bool,
    #[serde(default, deserialize_with = "present")]
    source_cpi_guard: bool,
    #[serde(default, deserialize_with = "present")]
    delegate_allowance: bool,
    #[serde(default, deserialize_with = "present")]
    issuer_balance: bool,
    #[serde(default, deserialize_with = "present")]
    vault_withheld: bool,
    #[serde(default, deserialize_with = "present")]
    mint_paused: bool,
    #[serde(default, deserialize_with = "present")]
    hook_invocations: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

#[derive(Default, Deserialize)]
struct StepShape {
    #[serde(default)]
    before: SnapshotShape,
    #[serde(default)]
    after: SnapshotShape,
}

#[derive(Default, Deserialize)]
struct TraceShape {
    #[serde(default)]
    initial: SnapshotShape,
    #[serde(default)]
    steps: Vec<StepShape>,
}

#[derive(Deserialize)]
struct RunShape {
    trace: Option<TraceShape>,
}

#[derive(Deserialize)]
struct CampaignShape {
    runs: Vec<RunShape>,
}

fn escrow_snapshot(
    snapshot: Snapshot,
    scale: Option<u8>,
    shape: &SnapshotShape,
) -> BTreeMap<String, DisplayValue> {
    let tokens =
        |value: u64| DisplayValue::Integer(Quantity::unsigned(value.into(), Some("token"), scale));
    let optional = |present: bool, value| {
        if present {
            value
        } else {
            DisplayValue::Unknown
        }
    };
    [
        ("vault_amount", tokens(snapshot.vault_amount)),
        (
            "vault_withheld",
            optional(
                shape.vault_withheld,
                snapshot.vault_withheld.map_or(DisplayValue::Absent, tokens),
            ),
        ),
        ("escrow_recorded", tokens(snapshot.escrow_recorded)),
        ("depositor_balance", tokens(snapshot.depositor_balance)),
        ("destination_balance", tokens(snapshot.destination_balance)),
        ("attacker_balance", tokens(snapshot.attacker_balance)),
        (
            "depositor_frozen",
            DisplayValue::Boolean(snapshot.depositor_frozen),
        ),
        (
            "vault_frozen",
            optional(
                shape.vault_frozen,
                DisplayValue::Boolean(snapshot.vault_frozen),
            ),
        ),
        (
            "mint_paused",
            optional(
                shape.mint_paused,
                snapshot
                    .mint_paused
                    .map_or(DisplayValue::Absent, DisplayValue::Boolean),
            ),
        ),
        (
            "source_cpi_guard",
            optional(
                shape.source_cpi_guard,
                DisplayValue::Boolean(snapshot.source_cpi_guard),
            ),
        ),
        (
            "delegate_allowance",
            optional(
                shape.delegate_allowance,
                tokens(snapshot.delegate_allowance),
            ),
        ),
        (
            "hook_invocations",
            optional(
                shape.hook_invocations,
                snapshot.hook_invocations.map_or(DisplayValue::Absent, |n| {
                    DisplayValue::Integer(count(n.into()))
                }),
            ),
        ),
        (
            "issuer_balance",
            optional(shape.issuer_balance, tokens(snapshot.issuer_balance)),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value))
    .collect()
}

fn project_trace(trace: &ExecutionTrace, scale: Option<u8>, shape: &TraceShape) -> ExecutionView {
    let escrow = trace.observation_model.is_escrow();
    let mut execution = ExecutionView {
        model: Evidence::observed(trace.observation_model),
        target: Evidence::observed(trace.target.clone()),
        scenario_id: Evidence::observed(trace.scenario_id.clone()),
        has_applicable_verdicts: Evidence::optional(
            trace.has_applicable_verdicts,
            Evidence::Unknown,
        ),
        provenance: Evidence::optional(trace.provenance.clone(), Evidence::Unknown),
        accounts: Evidence::observed(trace.accounts.clone()),
        raw_initial: Evidence::optional(
            trace.raw_initial.as_ref().map(RawSnapshotView::from),
            if escrow {
                Evidence::Absent
            } else {
                Evidence::Unavailable
            },
        ),
        escrow_initial: if escrow {
            Evidence::observed(escrow_snapshot(trace.initial, scale, &shape.initial))
        } else {
            Evidence::Absent
        },
        steps: trace
            .steps
            .iter()
            .zip(&shape.steps)
            .enumerate()
            .map(|(position, (step, shape))| project_step(position, step, shape, escrow, scale))
            .collect(),
        required_properties: Evidence::Unknown,
        required_positions: Evidence::Unknown,
    };
    if let Some(evidence) = &trace.required_property_evidence {
        if evidence.observation_sha256 != trace.observation_sha256() {
            execution.required_properties = Evidence::Unavailable;
            execution.required_positions = Evidence::Unavailable;
        } else {
            project_required(trace, &mut execution, evidence);
        }
    }
    execution
}

fn project_step(
    position: usize,
    step: &StepRecord,
    shape: &StepShape,
    escrow: bool,
    scale: Option<u8>,
) -> StepView {
    let (status, status_tag, error) = match &step.status {
        StepStatus::Ok => (ViewStatus::Succeeded, "ok", Evidence::Absent),
        StepStatus::Failed { error } => (
            ViewStatus::Rejected,
            "failed",
            Evidence::observed(error.clone()),
        ),
    };
    let mut view = StepView::new(position, status);
    view.recorded_index = Evidence::observed(count(step.index as u128));
    view.recorded_status = Evidence::observed(status_tag.into());
    view.action = Evidence::observed(step.action.kind_name().into());
    let generic_amount = matches!(step.action, Action::Generic { .. });
    let amount = step.action.amount().map(|value| {
        Quantity::unsigned(
            value.into(),
            (!generic_amount).then_some("token"),
            if generic_amount { None } else { scale },
        )
    });
    view.action_amount = Evidence::optional(amount, Evidence::Absent);
    view.expected_rejection = Evidence::observed(step.action.expects_rejection());
    view.error = error;
    view.logs = Evidence::observed(step.logs.clone());
    view.compute_units = Evidence::observed(compute_units(step.compute_units.into()));
    if escrow {
        view.escrow_before = Evidence::observed(escrow_snapshot(step.before, scale, &shape.before));
        view.escrow_after = Evidence::observed(escrow_snapshot(step.after, scale, &shape.after));
        view.raw_before = Evidence::Absent;
        view.raw_after = Evidence::Absent;
        view.observation = Evidence::Absent;
    } else {
        view.escrow_before = Evidence::Absent;
        view.escrow_after = Evidence::Absent;
        view.raw_before = Evidence::optional(
            step.raw_before.as_ref().map(RawSnapshotView::from),
            Evidence::Unavailable,
        );
        view.raw_after = Evidence::optional(
            step.raw_after.as_ref().map(RawSnapshotView::from),
            Evidence::Unavailable,
        );
        view.observation = Evidence::optional(
            step.observation.as_ref().map(ObservationView::from),
            Evidence::Unavailable,
        );
    }
    view
}

fn project_required(
    trace: &ExecutionTrace,
    execution: &mut ExecutionView,
    evidence: &crate::RequiredPropertyEvidence,
) {
    use crate::RequiredPropertyOutcome;

    let mut scoped = evidence.clone();
    let positions = scoped
        .properties
        .iter_mut()
        .enumerate()
        .flat_map(|(property_index, property)| {
            let definition_resolved = property.expected.is_some();
            property.positions.iter_mut().map(move |position| {
                let present = position.step_index < trace.steps.len();
                if !present {
                    position.outcome = RequiredPropertyOutcome::Missing;
                } else if !definition_resolved
                    && matches!(
                        position.outcome,
                        RequiredPropertyOutcome::Held
                            | RequiredPropertyOutcome::Violated { .. }
                            | RequiredPropertyOutcome::Inapplicable { .. }
                    )
                {
                    position.record_unknown("definition_unresolved");
                }
                let (status, diagnostic) = match &position.outcome {
                    RequiredPropertyOutcome::Held => (PropertyStatus::Held, Evidence::Absent),
                    RequiredPropertyOutcome::Violated { observed } => (
                        PropertyStatus::Violated,
                        Evidence::observed(observed.clone()),
                    ),
                    RequiredPropertyOutcome::Inapplicable { reason } => (
                        PropertyStatus::Inapplicable,
                        Evidence::optional(reason.clone(), Evidence::Unknown),
                    ),
                    RequiredPropertyOutcome::Missing => (PropertyStatus::Missing, Evidence::Absent),
                    RequiredPropertyOutcome::Unknown { reason } => {
                        (PropertyStatus::Unknown, Evidence::observed(reason.clone()))
                    }
                };
                PropertyPositionView {
                    property_index,
                    step_index: position.step_index,
                    status,
                    diagnostic,
                    observation: if present {
                        Evidence::observed(())
                    } else {
                        Evidence::Missing
                    },
                }
            })
        })
        .collect();
    let complete = scoped.is_complete();
    let satisfied = scoped.is_satisfied();
    let applicable_positions = scoped.applicable_positions();
    execution.required_positions = Evidence::observed(positions);
    execution.required_properties = Evidence::observed(RequiredPropertiesView {
        producer_namespace: PropertyNamespace::CampaignRegistry,
        profile_id: scoped.profile_id,
        profile_version: scoped.profile_version,
        observation_sha256: scoped.observation_sha256,
        declaration_sha256: scoped.declaration_sha256,
        identity: scoped.identity,
        complete,
        satisfied: Evidence::optional(satisfied, Evidence::Unknown),
        applicable_positions: count(applicable_positions as u128),
        properties: scoped
            .properties
            .into_iter()
            .map(|property| RequiredDefinitionView {
                property_id: property.property_id,
                definition_version: property.definition_version,
                preconditions: property.preconditions,
                expected: Evidence::optional(property.expected, Evidence::Unknown),
                allow_inapplicable: property.allow_inapplicable,
            })
            .collect(),
    });
}

/// Maximum saved document size accepted by the view importers.
pub const MAX_VIEW_SOURCE_BYTES: usize = 32 * 1024 * 1024;

/// Validate the source size, kind if declared, and version before decoding data.
/// Legacy batch outputs are the only unversioned inputs.
pub fn validate_source(kind: EvidenceKind, input: &str) -> Result<Option<u32>, ModelError> {
    #[derive(Deserialize)]
    struct Header {
        kind: Option<String>,
        schema_version: Option<u32>,
    }

    if input.len() > MAX_VIEW_SOURCE_BYTES {
        return Err(ModelError::Malformed(
            "saved evidence exceeds the 32 MiB limit".into(),
        ));
    }
    let header: Header = decode(input)?;
    if header
        .kind
        .as_deref()
        .is_some_and(|name| name != kind.wire_name())
    {
        return Err(ModelError::Malformed(
            "saved evidence kind does not match the selected reader".into(),
        ));
    }
    match header.schema_version {
        Some(version) if version != SCHEMA_VERSION => Err(ModelError::UnsupportedSchema {
            found: version,
            supported: SCHEMA_VERSION,
        }),
        None if kind != EvidenceKind::Batch || header.kind.is_some() => Err(ModelError::Malformed(
            "missing saved evidence schema version".into(),
        )),
        version => Ok(version),
    }
}

fn decode<T: serde::de::DeserializeOwned>(input: &str) -> Result<T, ModelError> {
    serde_json::from_str(input).map_err(|error| ModelError::Malformed(error.to_string()))
}

/// Import a saved campaign as display data, retaining the original JSON.
pub fn import_campaign(input: &str) -> Result<ImportedEvidence, ModelError> {
    let version = validate_source(EvidenceKind::Campaign, input)?;
    let campaign = Campaign::from_json(input)?;
    let shape: CampaignShape = decode(input)?;
    let mut view = EvidenceView::new(SourceReference::new(
        EvidenceKind::Campaign,
        version,
        Evidence::observed(campaign.id.clone()),
        input,
    ));
    view.target = Evidence::observed(campaign.target.clone());
    view.seed = Evidence::observed(Quantity::unsigned(campaign.seed.into(), None, None));
    view.totals = Evidence::observed(totals_view(campaign.totals()));
    view.findings = Evidence::observed(
        campaign
            .runs
            .iter()
            .enumerate()
            .flat_map(|(position, run)| {
                run.findings.iter().map(move |finding| FindingView {
                    run_position: Evidence::observed(position),
                    ..FindingView::from(finding)
                })
            })
            .collect(),
    );
    view.runs = Evidence::observed(
        campaign
            .runs
            .iter()
            .zip(&shape.runs)
            .enumerate()
            .map(|(position, (run, shape))| {
                let mut view = RunView::new(position, RunFacts::from_run(run));
                view.scenario_id = Evidence::observed(run.scenario_id.clone());
                view.name = Evidence::observed(run.scenario.name.clone());
                if let Some(error) = &run.setup_error {
                    view.setup_error = Evidence::observed(error.clone());
                }
                view.finding_ids = Evidence::observed(
                    run.findings
                        .iter()
                        .map(|finding| Evidence::observed(finding.id.clone()))
                        .collect(),
                );
                match (&run.trace, &shape.trace) {
                    (Some(trace), Some(shape))
                        if trace.schema_version == SCHEMA_VERSION
                            && trace.scenario_id == run.scenario_id =>
                    {
                        view.trace = Evidence::observed(());
                        view.provenance =
                            Evidence::optional(trace.provenance.clone(), Evidence::Unknown);
                        view.execution = Evidence::observed(project_trace(
                            trace,
                            Some(run.scenario.mint.decimals),
                            shape,
                        ));
                    }
                    (None, _) if run.outcome == OutcomeClass::SetupError => {
                        view.execution = Evidence::Absent
                    }
                    (None, _) => view.trace = Evidence::Missing,
                    _ => view.trace = Evidence::Unavailable,
                }
                view
            })
            .collect(),
    );
    Ok(ImportedEvidence::new(view, input))
}

/// Import a standalone saved trace. Escrow decimal scale is unknown without its scenario.
pub fn import_trace(input: &str) -> Result<ImportedEvidence, ModelError> {
    let version = validate_source(EvidenceKind::Trace, input)?;
    let trace = ExecutionTrace::from_json(input)?;
    let shape = decode(input)?;
    let mut view = EvidenceView::new(SourceReference::new(
        EvidenceKind::Trace,
        version,
        Evidence::observed(trace.scenario_id.clone()),
        input,
    ));
    view.target = Evidence::observed(trace.target.clone());
    view.execution = Evidence::observed(project_trace(&trace, None, &shape));
    Ok(ImportedEvidence::new(view, input))
}

// Read the adapter's existing saved output shape without depending on an execution crate.
// The versioned form adds kind, schema_version, batch_id, and optional input binding.
#[derive(Deserialize)]
struct BatchSource {
    batch_id: Option<String>,
    spec_sha256: Option<String>,
    call_names: Option<Vec<Option<String>>>,
    target_id: String,
    accounts: BTreeMap<String, String>,
    raw_initial: RawSnapshot,
    steps: Vec<BatchStep>,
    #[serde(default)]
    findings: Vec<BatchCheck>,
}

#[derive(Deserialize)]
struct BatchStep {
    status: String,
    revert_reason: Option<String>,
    compute_units: Option<u64>,
    logs: Option<Vec<String>>,
    value_flows: Option<Vec<ObservedValueFlow>>,
    #[serde(default)]
    state_deltas: Vec<ObservedStateDelta>,
    #[serde(default)]
    privilege_changes: Vec<ObservedPrivilegeChange>,
    raw_before: Option<RawSnapshot>,
    raw_after: Option<RawSnapshot>,
    instruction_count: Option<usize>,
    #[serde(default)]
    invocations: Vec<ObservedProgramInvocation>,
    #[serde(default)]
    privilege_violations: Vec<String>,
}

#[derive(Deserialize)]
struct BatchCheck {
    rule_id: String,
    title: String,
    severity: String,
    step_index: usize,
    step: Option<String>,
    message: String,
    location: Option<BatchCheckLocation>,
}

/// Import a versioned or legacy generic batch result without an adapter or executor.
pub fn import_batch(input: &str) -> Result<ImportedEvidence, ModelError> {
    let version = validate_source(EvidenceKind::Batch, input)?;
    let batch: BatchSource = decode(input)?;
    if version.is_some()
        && batch
            .batch_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
    {
        return Err(ModelError::Malformed(
            "a versioned batch requires a batch_id".into(),
        ));
    }
    if batch.spec_sha256.as_ref().is_some_and(|digest| {
        digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }) {
        return Err(ModelError::Malformed(
            "invalid saved batch spec digest".into(),
        ));
    }
    let mut view = EvidenceView::new(SourceReference::new(
        EvidenceKind::Batch,
        version,
        Evidence::optional(batch.batch_id, Evidence::Unknown),
        input,
    ));
    view.source.batch_spec_sha256 = Evidence::optional(batch.spec_sha256, Evidence::Unknown);
    view.target = Evidence::observed(batch.target_id.clone());
    let step_count = batch.steps.len();
    let mut steps: Vec<_> = batch
        .steps
        .into_iter()
        .enumerate()
        .map(|(position, step)| {
            let status = ViewStatus::for_batch(&step.status);
            let mut view = StepView::new(position, status);
            view.action = batch
                .call_names
                .as_ref()
                .and_then(|names| names.get(position))
                .map_or(Evidence::Unknown, |name| {
                    Evidence::optional(name.clone(), Evidence::Absent)
                });
            view.recorded_status = Evidence::observed(step.status);
            view.error = Evidence::optional(
                step.revert_reason.filter(|reason| !reason.is_empty()),
                if status == ViewStatus::Succeeded {
                    Evidence::Absent
                } else {
                    Evidence::Unavailable
                },
            );
            view.logs = Evidence::optional(step.logs, Evidence::Unavailable);
            view.compute_units = Evidence::optional(
                step.compute_units.map(|units| compute_units(units.into())),
                Evidence::Unavailable,
            );
            view.escrow_before = Evidence::Absent;
            view.escrow_after = Evidence::Absent;
            view.raw_before = Evidence::optional(
                step.raw_before.as_ref().map(RawSnapshotView::from),
                Evidence::Unavailable,
            );
            view.raw_after = Evidence::optional(
                step.raw_after.as_ref().map(RawSnapshotView::from),
                Evidence::Unavailable,
            );
            if let Some(value_flows) = step.value_flows {
                view.observation = Evidence::observed(ObservationView::from(&StepObservation {
                    value_flows,
                    state_deltas: step.state_deltas,
                    privilege_changes: step.privilege_changes,
                    instruction_count: step.instruction_count.unwrap_or(1),
                    invocations: step.invocations,
                    privilege_violations: step.privilege_violations,
                }));
            }
            view
        })
        .collect();
    if let Some(names) = batch.call_names {
        steps.extend(
            names
                .into_iter()
                .enumerate()
                .skip(step_count)
                .map(|(position, name)| {
                    let mut step = StepView::new(position, ViewStatus::Unavailable);
                    step.action = Evidence::optional(name, Evidence::Absent);
                    step.observation = Evidence::Missing;
                    step
                }),
        );
    }
    view.batch_checks = Evidence::observed(
        batch
            .findings
            .into_iter()
            .map(|finding| BatchCheckView {
                producer_namespace: PropertyNamespace::BatchCheck,
                rule_id: finding.rule_id,
                title: finding.title,
                severity: finding.severity,
                step_index: finding.step_index,
                step: Evidence::optional(finding.step, Evidence::Unknown),
                message: finding.message,
                location: Evidence::optional(finding.location, Evidence::Absent),
                status: PropertyStatus::Unknown,
                observation: if finding.step_index < step_count {
                    Evidence::observed(())
                } else {
                    Evidence::Missing
                },
            })
            .collect(),
    );
    view.execution = Evidence::observed(ExecutionView {
        model: Evidence::observed(ObservationModel::Generic),
        target: Evidence::observed(batch.target_id),
        scenario_id: Evidence::Absent,
        has_applicable_verdicts: Evidence::Absent,
        provenance: Evidence::Unavailable,
        accounts: Evidence::observed(
            batch
                .accounts
                .into_iter()
                .map(|(label, address)| AccountRef { label, address })
                .collect(),
        ),
        raw_initial: Evidence::observed(RawSnapshotView::from(&batch.raw_initial)),
        escrow_initial: Evidence::Absent,
        steps,
        required_properties: Evidence::Absent,
        required_positions: Evidence::Absent,
    });
    Ok(ImportedEvidence::new(view, input))
}

/// Eligibility for comparing two saved sources under PROVENANCE-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonEligibility {
    /// Source scope and identity match.
    Eligible,
    /// The saved inputs establish an identity or scope mismatch.
    Incompatible,
    /// A run or trace expected in this scope is missing.
    Missing,
    /// A relevant identity is deliberately withheld.
    Redacted,
    /// The sources do not supply enough identity information.
    Unavailable,
}

/// One unresolved or mismatched comparison prerequisite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparisonIssue {
    /// Position of the affected run for a campaign, when applicable.
    pub run_position: Option<usize>,
    /// Field whose identity or availability prevented comparison.
    pub field: &'static str,
    /// Reason the field could not be compared.
    pub state: ComparisonEligibility,
}

/// Typed, display-safe comparison value. Quantities keep decimal precision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ComparisonValue {
    /// Exact integer with units and scale when known.
    Quantity(Quantity),
    /// Recorded boolean.
    Boolean(bool),
    /// Original classification.
    Outcome(OutcomeClass),
    /// Normalized step execution state.
    Status(ViewStatus),
    /// Recorded scoped property verdict.
    Property(PropertyStatus),
    /// A source observation group is available.
    Present,
}

/// One display difference. Field labels and positions are structural.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedDifference {
    /// Source campaign run position, if applicable.
    pub run_position: Option<usize>,
    /// Source step position, if applicable.
    pub step_position: Option<usize>,
    /// Structural property or measurement field.
    pub field: String,
    /// Left recorded state and value.
    pub left: Evidence<ComparisonValue>,
    /// Right recorded state and value.
    pub right: Evidence<ComparisonValue>,
}

/// Canonical read-only saved evidence comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedComparison {
    /// PROVENANCE-1 comparison version.
    pub schema_version: u32,
    /// Original left source reference and digest.
    pub left: SourceReference,
    /// Original right source reference and digest.
    pub right: SourceReference,
    /// Whether the source scope supports displaying differences.
    pub eligibility: ComparisonEligibility,
    /// Explicit mismatches and unknowns.
    pub issues: Vec<ComparisonIssue>,
    /// Observed field differences, only for eligible scope.
    pub differences: Vec<SavedDifference>,
}

impl SavedComparison {
    fn issue(
        &mut self,
        run_position: Option<usize>,
        field: &'static str,
        state: ComparisonEligibility,
    ) {
        use ComparisonEligibility::{Eligible, Incompatible, Missing, Redacted, Unavailable};
        let priority = |status| match status {
            Eligible => 0,
            Unavailable => 1,
            Missing => 2,
            Redacted => 3,
            Incompatible => 4,
        };
        if priority(state) > priority(self.eligibility) {
            self.eligibility = state;
        }
        self.issues.push(ComparisonIssue {
            run_position,
            field,
            state,
        });
    }

    fn difference<T: Clone>(
        &mut self,
        position: (Option<usize>, Option<usize>),
        field: impl Into<String>,
        left: &Evidence<T>,
        right: &Evidence<T>,
        convert: impl Fn(T) -> ComparisonValue,
    ) {
        let project = |source: &Evidence<T>| match source {
            Evidence::Observed { value } => Evidence::observed(convert(value.clone())),
            Evidence::Absent => Evidence::Absent,
            Evidence::Missing => Evidence::Missing,
            Evidence::Unknown => Evidence::Unknown,
            Evidence::Redacted => Evidence::Redacted,
            Evidence::Unavailable => Evidence::Unavailable,
        };
        let left = project(left);
        let right = project(right);
        if left != right {
            self.differences.push(SavedDifference {
                run_position: position.0,
                step_position: position.1,
                field: field.into(),
                left,
                right,
            });
        }
    }
}

/// Compare validated imports. This path reads only saved data and never invokes an adapter.
pub fn compare_imported_evidence(
    left: &ImportedEvidence,
    right: &ImportedEvidence,
) -> Result<SavedComparison, ModelError> {
    use ComparisonEligibility::{Eligible, Incompatible, Missing, Redacted, Unavailable};

    let mut result = SavedComparison {
        schema_version: crate::trace::PROVENANCE_VERSION,
        left: left.view.source.clone(),
        right: right.view.source.clone(),
        eligibility: Eligible,
        issues: Vec::new(),
        differences: Vec::new(),
    };
    let left_kind = result.left.kind;
    let right_kind = result.right.kind;
    if left_kind == EvidenceKind::RedactedReport || right_kind == EvidenceKind::RedactedReport {
        result.issue(None, "execution_identity", Redacted);
    }
    if left_kind != right_kind {
        result.issue(None, "source_kind", Incompatible);
        return Ok(result);
    }
    match left_kind {
        EvidenceKind::Campaign => {
            let a = Campaign::from_json(left.source_json())?;
            let b = Campaign::from_json(right.source_json())?;
            if a.target != b.target || a.seed != b.seed || a.runs.len() != b.runs.len() {
                result.issue(None, "campaign_scope", Incompatible);
            }
            if a.runs.is_empty() || b.runs.is_empty() {
                result.issue(None, "runs", Missing);
            }
            for (position, (a, b)) in a.runs.iter().zip(&b.runs).enumerate() {
                let scope = Some(position);
                if a.scenario != b.scenario
                    || a.scenario_id != b.scenario_id
                    || a.scenario_id != a.scenario.id()
                    || b.scenario_id != b.scenario.id()
                {
                    result.issue(scope, "scenario_scope", Incompatible);
                }
                if let Some((first, second)) = a.trace.as_ref().zip(b.trace.as_ref()) {
                    if first.scenario_id != a.scenario_id
                        || second.scenario_id != b.scenario_id
                        || first.target != a.scenario.target
                        || second.target != b.scenario.target
                    {
                        result.issue(scope, "trace_scope", Incompatible);
                    }
                    for (trace, scenario) in [(first, &a.scenario), (second, &b.scenario)] {
                        if trace.provenance.as_ref().is_some_and(|provenance| {
                            provenance.scenario_config_sha256.len() == 64
                                && provenance.scenario_config_sha256
                                    != crate::trace::evidence_sha256(scenario.to_json().as_bytes())
                        }) {
                            result.issue(scope, "scenario_config_binding", Incompatible);
                        }
                    }
                    check_saved_traces(&mut result, scope, first, second);
                } else {
                    result.issue(scope, "trace", Missing);
                }
            }
            if result.eligibility == Eligible
                && let Some((left, right)) = left.view.runs.value().zip(right.view.runs.value())
            {
                for (position, (a, b)) in left.iter().zip(right).enumerate() {
                    let position = Some(position);
                    result.difference(
                        (position, None),
                        "outcome",
                        &Evidence::observed(a.outcome),
                        &Evidence::observed(b.outcome),
                        ComparisonValue::Outcome,
                    );
                    result.difference(
                        (position, None),
                        "has_applicable_verdicts",
                        &a.has_applicable_verdicts,
                        &b.has_applicable_verdicts,
                        ComparisonValue::Boolean,
                    );
                    if let Some((a, b)) = a.execution.value().zip(b.execution.value()) {
                        compare_execution_values(&mut result, position, a, b);
                    }
                }
            }
        }
        EvidenceKind::Trace => {
            let a = ExecutionTrace::from_json(left.source_json())?;
            let b = ExecutionTrace::from_json(right.source_json())?;
            check_saved_traces(&mut result, None, &a, &b);
            if result.eligibility == Eligible
                && let Some((a, b)) = left
                    .view
                    .execution
                    .value()
                    .zip(right.view.execution.value())
            {
                compare_execution_values(&mut result, None, a, b);
            }
        }
        EvidenceKind::Report | EvidenceKind::Batch => {
            if left
                .view
                .target
                .value()
                .zip(right.view.target.value())
                .is_some_and(|(a, b)| a != b)
            {
                result.issue(None, "target", Incompatible);
            }
            result.issue(None, "execution_identity", Unavailable);
        }
        EvidenceKind::RedactedReport => {}
    }
    Ok(result)
}

fn check_saved_traces(
    result: &mut SavedComparison,
    run: Option<usize>,
    left: &ExecutionTrace,
    right: &ExecutionTrace,
) {
    use crate::trace::IdentityMatch;
    use ComparisonEligibility::{Incompatible, Unavailable};

    if left.schema_version != SCHEMA_VERSION || right.schema_version != SCHEMA_VERSION {
        result.issue(run, "trace_schema", Unavailable);
        return;
    }
    for (field, state) in left.identity_checks(right) {
        match state {
            IdentityMatch::Equal => {}
            IdentityMatch::Different => result.issue(run, field, Incompatible),
            IdentityMatch::Unavailable => result.issue(run, field, Unavailable),
        }
    }
    if left.steps.len() != right.steps.len()
        || left
            .steps
            .iter()
            .zip(&right.steps)
            .any(|(left, right)| left.action != right.action)
    {
        result.issue(run, "step_scope", Incompatible);
    }
    if let Some((left, right)) = left
        .required_property_evidence
        .as_ref()
        .zip(right.required_property_evidence.as_ref())
    {
        type RequirementScope<'a> = (&'a str, &'a str, bool, Vec<usize>);
        fn requirements(
            ledger: &crate::RequiredPropertyEvidence,
        ) -> Option<Vec<RequirementScope<'_>>> {
            let mut scope = Vec::new();
            let mut identities = std::collections::BTreeSet::new();
            for entry in &ledger.properties {
                if entry.property_id.trim().is_empty()
                    || entry.definition_version.trim().is_empty()
                    || !identities.insert((&entry.property_id, &entry.definition_version))
                {
                    return None;
                }
                let mut positions: Vec<_> = entry.positions.iter().map(|p| p.step_index).collect();
                positions.sort_unstable();
                if positions.is_empty() || positions.windows(2).any(|pair| pair[0] == pair[1]) {
                    return None;
                }
                scope.push((
                    entry.property_id.as_str(),
                    entry.definition_version.as_str(),
                    entry.allow_inapplicable,
                    positions,
                ));
            }
            scope.sort_unstable();
            (!scope.is_empty()).then_some(scope)
        }
        match (requirements(left), requirements(right)) {
            _ if left.declaration_sha256 != right.declaration_sha256
                && left.declaration_sha256.is_some()
                && right.declaration_sha256.is_some() =>
            {
                result.issue(run, "required_properties", Incompatible)
            }
            _ if left.declaration_sha256 != right.declaration_sha256
                || !left.permits_acceptance()
                || !right.permits_acceptance() =>
            {
                result.issue(run, "required_properties", Unavailable)
            }
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => result.issue(run, "required_properties", Incompatible),
            _ => result.issue(run, "required_properties", Unavailable),
        }
    }
}

fn observation_presence<T>(value: &Evidence<T>) -> Evidence<()> {
    match value {
        Evidence::Observed { .. } => Evidence::observed(()),
        Evidence::Absent => Evidence::Absent,
        Evidence::Missing => Evidence::Missing,
        Evidence::Unknown => Evidence::Unknown,
        Evidence::Redacted => Evidence::Redacted,
        Evidence::Unavailable => Evidence::Unavailable,
    }
}

type FlowKey<'a> = (&'a str, &'a str, &'a str, &'a str, Option<&'a str>);

fn flow_key(flow: &ValueFlowView) -> FlowKey<'_> {
    (
        &flow.asset,
        &flow.account,
        &flow.role,
        &flow.kind,
        flow.owner.value().map(String::as_str),
    )
}

fn unique_flows(flows: &[ValueFlowView]) -> BTreeMap<FlowKey<'_>, Option<(usize, &ValueFlowView)>> {
    let mut unique = BTreeMap::new();
    for (index, flow) in flows.iter().enumerate() {
        unique
            .entry(flow_key(flow))
            .and_modify(|entry| *entry = None)
            .or_insert(Some((index, flow)));
    }
    unique
}

fn compare_execution_values(
    result: &mut SavedComparison,
    run: Option<usize>,
    left: &ExecutionView,
    right: &ExecutionView,
) {
    result.difference(
        (run, None),
        "has_applicable_verdicts",
        &left.has_applicable_verdicts,
        &right.has_applicable_verdicts,
        ComparisonValue::Boolean,
    );
    if let Some((a, b)) = left
        .required_properties
        .value()
        .zip(right.required_properties.value())
        && let Some((left, right)) = left
            .required_positions
            .value()
            .zip(right.required_positions.value())
    {
        let keys = |definition: &RequiredDefinitionView| {
            (
                definition.property_id.clone(),
                definition.definition_version.clone(),
            )
        };
        let right_positions: BTreeMap<_, _> = right
            .iter()
            .filter_map(|position| {
                b.properties
                    .get(position.property_index)
                    .map(|definition| ((keys(definition), position.step_index), position.status))
            })
            .collect();
        for position in left {
            if let Some(definition) = a.properties.get(position.property_index)
                && let Some(other) = right_positions.get(&(keys(definition), position.step_index))
            {
                result.difference(
                    (run, Some(position.step_index)),
                    format!("required_properties[{}].status", position.property_index),
                    &Evidence::observed(position.status),
                    &Evidence::observed(*other),
                    ComparisonValue::Property,
                );
            }
        }
    }
    for (a, b) in left.steps.iter().zip(&right.steps) {
        let position = (run, Some(a.position));
        result.difference(
            position,
            "step_status",
            &Evidence::observed(a.status),
            &Evidence::observed(b.status),
            ComparisonValue::Status,
        );
        result.difference(
            position,
            "compute_units",
            &a.compute_units,
            &b.compute_units,
            ComparisonValue::Quantity,
        );
        for (prefix, left, right) in [
            ("escrow_before", &a.escrow_before, &b.escrow_before),
            ("escrow_after", &a.escrow_after, &b.escrow_after),
        ] {
            if let Some((left, right)) = left.value().zip(right.value()) {
                for (field, first) in left {
                    let Some(second) = right.get(field) else {
                        continue;
                    };
                    match (first, second) {
                        (DisplayValue::Integer(first), DisplayValue::Integer(second)) => result
                            .difference(
                                position,
                                format!("{prefix}.{field}"),
                                &Evidence::observed(first.clone()),
                                &Evidence::observed(second.clone()),
                                ComparisonValue::Quantity,
                            ),
                        (DisplayValue::Boolean(first), DisplayValue::Boolean(second)) => result
                            .difference(
                                position,
                                format!("{prefix}.{field}"),
                                &Evidence::observed(*first),
                                &Evidence::observed(*second),
                                ComparisonValue::Boolean,
                            ),
                        _ => {}
                    }
                }
            }
        }
        for (field, left, right) in [
            ("raw_before.total_lamports", &a.raw_before, &b.raw_before),
            ("raw_after.total_lamports", &a.raw_after, &b.raw_after),
        ] {
            if let Some((left, right)) = left.value().zip(right.value()) {
                result.difference(
                    position,
                    field,
                    &Evidence::observed(left.total_lamports.clone()),
                    &Evidence::observed(right.total_lamports.clone()),
                    ComparisonValue::Quantity,
                );
            }
        }
        for (field, left, right) in [
            (
                "observation",
                observation_presence(&a.observation),
                observation_presence(&b.observation),
            ),
            (
                "raw_before",
                observation_presence(&a.raw_before),
                observation_presence(&b.raw_before),
            ),
            (
                "raw_after",
                observation_presence(&a.raw_after),
                observation_presence(&b.raw_after),
            ),
        ] {
            result.difference(position, field, &left, &right, |_| ComparisonValue::Present);
        }
        if let Some((left, right)) = a.observation.value().zip(b.observation.value()) {
            let left_flows = unique_flows(&left.value_flows);
            let right_flows = unique_flows(&right.value_flows);
            for (key, left) in &left_flows {
                let Some((index, first)) = left else {
                    continue;
                };
                match right_flows.get(key) {
                    Some(Some((_, second))) => {
                        for (field, a, b) in [
                            ("before", &first.before, &second.before),
                            ("after", &first.after, &second.after),
                            ("delta", &first.delta, &second.delta),
                        ] {
                            result.difference(
                                position,
                                format!("left.value_flows[{index}].{field}"),
                                &Evidence::observed(a.clone()),
                                &Evidence::observed(b.clone()),
                                ComparisonValue::Quantity,
                            );
                        }
                    }
                    other => result.difference(
                        position,
                        format!("left.value_flows[{index}]"),
                        &Evidence::observed(()),
                        &if other.is_some() {
                            Evidence::Unavailable
                        } else {
                            Evidence::Missing
                        },
                        |_| ComparisonValue::Present,
                    ),
                }
            }
            for (key, entry) in right_flows {
                if let Some((index, _)) = entry
                    && !left_flows.contains_key(&key)
                {
                    result.difference(
                        position,
                        format!("right.value_flows[{index}]"),
                        &Evidence::Missing,
                        &Evidence::observed(()),
                        |_| ComparisonValue::Present,
                    );
                }
            }
        }
    }
}
