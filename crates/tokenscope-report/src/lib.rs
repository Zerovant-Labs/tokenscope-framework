//! Reports and reproduction artifacts derived from a [`Campaign`].
//!
//! Reports contain no wall-clock data, so the same campaign always renders identically. Every
//! rendering (JSON, text, CLI, TUI) is a view of the same [`Campaign`] value.

use std::{
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokenscope_model::compatibility_profile::{CompatibilityProfile, ObservedProfileContext};
use tokenscope_model::evidence_view::{
    Evidence, EvidenceKind, EvidenceView, ExecutionView, FindingView, ImportedEvidence,
    PropertyNamespace, PropertyPositionView, PropertyStatus, Quantity, RunFacts, RunView,
    SourceReference, StepView, ViewStatus, import_batch, import_campaign, import_trace,
    totals_view, validate_source,
};
use tokenscope_model::{
    Campaign, ExecutionProvenance, Finding, IdentityBinding, InstructionCoverageObservation,
    ModelError, ObservationModel, OutcomeClass, RunRecord, SCHEMA_VERSION, Severity, StepStatus,
    Totals,
};

pub mod r3;

/// Version of the tool that produced a report.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Per-run summary line in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummary {
    /// Scenario identifier.
    pub scenario_id: String,
    /// Scenario name.
    pub name: String,
    /// Classification.
    pub outcome: OutcomeClass,
    /// Setup error detail, if any.
    pub setup_error: Option<String>,
    /// Identifiers of findings from this run.
    pub finding_ids: Vec<String>,
    /// Execution fingerprints carried by the trace, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ExecutionProvenance>,
    /// Whether any invariant verdict applied. Absent when applicability was unrecorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_applicable_verdicts: Option<bool>,
    /// Number of observed instruction rejections expected by the scenario, if a trace exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rejections: Option<usize>,
    /// Observed executed instruction locations. Absent when collection was unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_coverage: Option<InstructionCoverageObservation>,
}

impl RunSummary {
    /// VIEW-1 interpretation of the legacy report fields.
    pub fn view_status(&self) -> ViewStatus {
        ViewStatus::for_run(self.outcome, self.has_applicable_verdicts)
    }
}

/// The versioned JSON report (see `FORMAT.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report format version.
    pub schema_version: u32,
    /// Tool version that produced it.
    pub tokenscope_version: String,
    /// Campaign identifier.
    pub campaign_id: String,
    /// Target identifier.
    pub target: String,
    /// Campaign seed.
    pub seed: u64,
    /// Aggregate counts.
    pub totals: Totals,
    /// Per-run summaries.
    pub runs: Vec<RunSummary>,
    /// All findings with full evidence and reproduction details.
    pub findings: Vec<Finding>,
}

impl Report {
    /// Parse a JSON report and reject unsupported schema versions.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        let report: Self = serde_json::from_str(input)
            .map_err(|error| ModelError::Malformed(error.to_string()))?;
        if report.schema_version != SCHEMA_VERSION {
            return Err(ModelError::UnsupportedSchema {
                found: report.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(report)
    }
}

/// Read a saved artifact into the Framework VIEW-1 projection. The selected
/// kind is validated independently of similarly shaped legacy JSON.
pub fn import_evidence(kind: EvidenceKind, input: &str) -> Result<ImportedEvidence, ModelError> {
    match kind {
        EvidenceKind::Campaign => import_campaign(input),
        EvidenceKind::Trace => import_trace(input),
        EvidenceKind::Batch => import_batch(input),
        EvidenceKind::Report => import_report(input),
        EvidenceKind::RedactedReport => import_redacted_report(input),
    }
}

/// Compare two saved artifacts after kind and schema validation. This is a
/// read-only PROVENANCE-1 operation.
pub fn compare_saved_evidence(
    left_kind: EvidenceKind,
    left_source: &str,
    right_kind: EvidenceKind,
    right_source: &str,
) -> Result<tokenscope_model::evidence_view::SavedComparison, ModelError> {
    let left = import_evidence(left_kind, left_source)?;
    let right = import_evidence(right_kind, right_source)?;
    tokenscope_model::evidence_view::compare_imported_evidence(&left, &right)
}

fn import_report(input: &str) -> Result<ImportedEvidence, ModelError> {
    let version = validate_source(EvidenceKind::Report, input)?;
    let report = Report::from_json(input)?;
    let mut view = EvidenceView::new(SourceReference::new(
        EvidenceKind::Report,
        version,
        Evidence::Absent,
        input,
    ));
    view.source.campaign_id = Evidence::observed(report.campaign_id);
    view.target = Evidence::observed(report.target);
    view.seed = Evidence::observed(Quantity::unsigned(report.seed.into(), None, None));
    view.totals = Evidence::observed(totals_view(report.totals));
    view.findings = Evidence::observed(report.findings.iter().map(FindingView::from).collect());
    view.runs = Evidence::observed(
        report
            .runs
            .into_iter()
            .enumerate()
            .map(|(position, run)| {
                let mut view = RunView::new(
                    position,
                    RunFacts {
                        outcome: run.outcome,
                        has_applicable_verdicts: run.has_applicable_verdicts,
                        expected_rejections: run.expected_rejections,
                        compute_units: None,
                    },
                );
                view.scenario_id = Evidence::observed(run.scenario_id);
                view.name = Evidence::observed(run.name);
                if let Some(error) = run.setup_error {
                    view.setup_error = Evidence::observed(error);
                }
                view.provenance = Evidence::optional(run.provenance, Evidence::Unknown);
                view.finding_ids = Evidence::observed(
                    run.finding_ids
                        .into_iter()
                        .map(Evidence::observed)
                        .collect(),
                );
                if run.outcome == OutcomeClass::SetupError {
                    view.execution = Evidence::Absent;
                }
                view
            })
            .collect(),
    );
    Ok(ImportedEvidence::new(view, input))
}

/// Declared audience of a portable evidence package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageAudience {
    /// Access is restricted to callers authorized for source evidence.
    Private,
    /// All members are Q22 redacted reports.
    Shareable,
}

/// Permission supplied by the caller after applying its local access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageAccess {
    /// Read shareable packages.
    ShareableOnly,
    /// Read private or shareable packages.
    PrivateEvidence,
}

/// Portable source kind, independent of the archive schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSourceKind {
    /// Saved campaign.
    Campaign,
    /// Saved standalone trace.
    Trace,
    /// Saved report.
    Report,
    /// Q22 redacted report.
    RedactedCampaignReport,
    /// Saved batch output.
    Batch,
}

impl PackageSourceKind {
    fn view_kind(self) -> EvidenceKind {
        match self {
            Self::Campaign => EvidenceKind::Campaign,
            Self::Trace => EvidenceKind::Trace,
            Self::Report => EvidenceKind::Report,
            Self::RedactedCampaignReport => EvidenceKind::RedactedReport,
            Self::Batch => EvidenceKind::Batch,
        }
    }
}

/// Redaction state of an archived source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRedaction {
    /// Original source as supplied, including any unknown detail.
    SourceAsSaved,
    /// Deliberately withheld details under the Q22 contract.
    Redacted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PackageKind {
    PortableEvidence,
}

/// One source to package. Names are flat portable identifiers.
pub struct PackageInput<'a> {
    /// Unique package member name.
    pub name: &'a str,
    /// Saved artifact kind.
    pub kind: PackageSourceKind,
    /// Original saved JSON bytes as UTF-8.
    pub source_json: &'a str,
}

/// Validated PROVENANCE-1 v1 archive of saved evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortableEvidencePackage {
    kind: PackageKind,
    schema_version: u32,
    audience: PackageAudience,
    entries: Vec<PackageEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageEntry {
    name: String,
    kind: PackageSourceKind,
    redaction: PackageRedaction,
    byte_count: usize,
    sha256: String,
    source_json: String,
}

const PACKAGE_VERSION: u32 = 1;
const MAX_PACKAGE_MEMBERS: usize = 64;

fn package_error(message: &str) -> ModelError {
    ModelError::Malformed(message.into())
}

fn package_redaction(kind: PackageSourceKind) -> PackageRedaction {
    match kind {
        PackageSourceKind::RedactedCampaignReport => PackageRedaction::Redacted,
        _ => PackageRedaction::SourceAsSaved,
    }
}

impl PortableEvidencePackage {
    /// Collect validated, original saved sources into a portable archive.
    pub fn new(audience: PackageAudience, inputs: &[PackageInput<'_>]) -> Result<Self, ModelError> {
        if inputs.len() > MAX_PACKAGE_MEMBERS
            || inputs
                .iter()
                .try_fold(0usize, |size, entry| {
                    size.checked_add(entry.source_json.len())
                })
                .is_none_or(|size| size > tokenscope_model::evidence_view::MAX_VIEW_SOURCE_BYTES)
        {
            return Err(package_error("portable evidence exceeds package limits"));
        }
        let mut package = Self {
            kind: PackageKind::PortableEvidence,
            schema_version: PACKAGE_VERSION,
            audience,
            entries: inputs
                .iter()
                .map(|entry| PackageEntry {
                    name: entry.name.into(),
                    kind: entry.kind,
                    redaction: package_redaction(entry.kind),
                    byte_count: entry.source_json.len(),
                    sha256: tokenscope_model::trace::evidence_sha256(entry.source_json.as_bytes()),
                    source_json: entry.source_json.into(),
                })
                .collect(),
        };
        package.entries.sort_by(|a, b| a.name.cmp(&b.name));
        package.validate()?;
        Ok(package)
    }

    /// Serialize the archive. Record the SHA-256 of these exact bytes separately.
    pub fn to_json(&self) -> Result<String, ModelError> {
        let json = serde_json::to_string(self)
            .map_err(|error| ModelError::Malformed(error.to_string()))?;
        if json.len() > tokenscope_model::evidence_view::MAX_VIEW_SOURCE_BYTES {
            return Err(package_error(
                "portable evidence exceeds the encoded size limit",
            ));
        }
        Ok(json)
    }

    /// Verify a trusted archive digest and explicit access before exposing sources.
    pub fn from_json(
        input: &str,
        trusted_sha256: &str,
        access: PackageAccess,
    ) -> Result<Self, ModelError> {
        if input.len() > tokenscope_model::evidence_view::MAX_VIEW_SOURCE_BYTES
            || tokenscope_model::trace::evidence_sha256(input.as_bytes()) != trusted_sha256
        {
            return Err(package_error(
                "portable evidence exceeds limits or does not match the trusted digest",
            ));
        }
        #[derive(Deserialize)]
        struct Header {
            kind: PackageKind,
            schema_version: u32,
            audience: PackageAudience,
        }
        let invalid = |error: serde_json::Error| ModelError::Malformed(error.to_string());
        let header: Header = serde_json::from_str(input).map_err(invalid)?;
        match header.kind {
            PackageKind::PortableEvidence => {
                require_schema(header.schema_version, PACKAGE_VERSION)?
            }
        }
        if header.audience == PackageAudience::Private && access != PackageAccess::PrivateEvidence {
            return Err(package_error("private evidence access required"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WirePackage {
            kind: PackageKind,
            schema_version: u32,
            audience: PackageAudience,
            entries: Vec<PackageEntry>,
        }
        let wire: WirePackage = serde_json::from_str(input).map_err(invalid)?;
        let package = Self {
            kind: wire.kind,
            schema_version: wire.schema_version,
            audience: wire.audience,
            entries: wire.entries,
        };
        package.validate()?;
        Ok(package)
    }

    fn validate(&self) -> Result<(), ModelError> {
        let mut names = std::collections::BTreeSet::new();
        if self.entries.is_empty() || self.entries.len() > MAX_PACKAGE_MEMBERS {
            return Err(package_error(
                "portable evidence must contain one to 64 members",
            ));
        }
        for entry in &self.entries {
            let name = entry.name.as_bytes();
            if name.len() > 96 || !name.first().is_some_and(u8::is_ascii_alphanumeric)
                || !name.iter().all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
                || !names.insert(entry.name.to_ascii_lowercase()) {
                return Err(package_error("invalid or duplicate portable evidence member name"));
            }
            if entry.redaction != package_redaction(entry.kind)
                || (self.audience == PackageAudience::Shareable
                    && entry.redaction != PackageRedaction::Redacted)
            {
                return Err(package_error(
                    "portable evidence redaction conflicts with source kind or audience",
                ));
            }
            if entry.byte_count != entry.source_json.len()
                || entry.sha256
                    != tokenscope_model::trace::evidence_sha256(entry.source_json.as_bytes())
            {
                return Err(package_error(
                    "portable evidence member does not match its manifest",
                ));
            }
        }
        for entry in &self.entries {
            import_evidence(entry.kind.view_kind(), &entry.source_json)?;
        }
        Ok(())
    }

    /// Declared package audience.
    pub fn audience(&self) -> PackageAudience {
        self.audience
    }

    /// Names and source kinds after validation.
    pub fn members(&self) -> impl Iterator<Item = (&str, PackageSourceKind)> {
        self.entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.kind))
    }

    /// Import a validated member without starting a job or extracting a file.
    pub fn read_member(&self, name: &str) -> Result<ImportedEvidence, ModelError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| package_error("portable evidence member is absent"))?;
        import_evidence(entry.kind.view_kind(), &entry.source_json)
    }
}

const REDACTED_REPORT_VERSION: u32 = 1;

/// Availability of evidence in a shareable report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAvailability {
    /// Recorded evidence is included.
    Observed,
    /// The source establishes that the detail is absent.
    Absent,
    /// Detail was present in the source and deliberately withheld.
    Redacted,
    /// The source does not establish whether the detail was recorded.
    Unavailable,
}

impl EvidenceAvailability {
    fn withheld(present: bool) -> Self {
        if present {
            Self::Redacted
        } else {
            Self::Absent
        }
    }

    fn details<T>(self) -> Evidence<T> {
        match self {
            Self::Absent => Evidence::Absent,
            Self::Redacted => Evidence::Redacted,
            Self::Observed | Self::Unavailable => Evidence::Unavailable,
        }
    }

    fn reference(self) -> Evidence<()> {
        if self == Self::Observed {
            Evidence::observed(())
        } else {
            self.details()
        }
    }
}

/// Artifact kind of a shareable redacted report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactedReportKind {
    /// An allowlisted report projected from a saved campaign.
    RedactedCampaignReport,
}

/// A shareable report linked to a canonical source campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedReport {
    /// Identifies the redacted report format.
    pub kind: RedactedReportKind,
    /// Redacted report version.
    pub schema_version: u32,
    /// Original content-derived campaign ID, when in standard form.
    pub source_campaign_id: Option<String>,
    /// SHA-256 of the canonical source campaign serialization.
    pub source_campaign_sha256: String,
    /// Original campaign totals.
    pub totals: Totals,
    /// Summaries in source run order.
    pub runs: Vec<RedactedRun>,
}

impl RedactedReport {
    /// Read the versioned redacted format.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        let report: Self = serde_json::from_str(input)
            .map_err(|error| ModelError::Malformed(error.to_string()))?;
        require_schema(report.schema_version, REDACTED_REPORT_VERSION)?;
        if !is_lower_hex(&report.source_campaign_sha256, 64)
            || !valid_optional_id(report.source_campaign_id.as_deref(), "cp_")
            || report.runs.iter().any(|run| {
                !valid_optional_id(run.scenario_id.as_deref(), "sc_")
                    || run
                        .findings
                        .iter()
                        .any(|finding| !valid_optional_id(finding.id.as_deref(), "fd_"))
            })
        {
            return Err(ModelError::Malformed(
                "invalid redacted report source reference".into(),
            ));
        }
        Ok(report)
    }

    /// Verify the source reference and the entire projection against a trusted source campaign.
    pub fn matches_source(&self, source: &Campaign) -> bool {
        build_redacted_report(source).is_ok_and(|expected| *self == expected)
    }
}

fn import_redacted_report(input: &str) -> Result<ImportedEvidence, ModelError> {
    let version = validate_source(EvidenceKind::RedactedReport, input)?;
    let report = RedactedReport::from_json(input)?;
    let mut view = EvidenceView::new(SourceReference::new(
        EvidenceKind::RedactedReport,
        version,
        Evidence::Absent,
        input,
    ));
    view.source.campaign_id = Evidence::optional(report.source_campaign_id, Evidence::Redacted);
    view.source.source_campaign_sha256 = Evidence::observed(report.source_campaign_sha256);
    view.target = Evidence::Redacted;
    view.seed = Evidence::Redacted;
    view.totals = Evidence::observed(totals_view(report.totals));
    let mut findings = Vec::new();
    view.runs = Evidence::observed(
        report
            .runs
            .into_iter()
            .enumerate()
            .map(|(position, run)| {
                let mut view = RunView::new(
                    position,
                    RunFacts {
                        outcome: run.outcome,
                        has_applicable_verdicts: run.has_applicable_verdicts,
                        expected_rejections: None,
                        compute_units: None,
                    },
                );
                view.scenario_id = Evidence::optional(run.scenario_id, Evidence::Redacted);
                view.name = Evidence::Redacted;
                view.setup_error = run.setup_error.details();
                view.trace = run.trace.reference();
                view.finding_ids = Evidence::observed(
                    run.findings
                        .iter()
                        .map(|finding| Evidence::optional(finding.id.clone(), Evidence::Redacted))
                        .collect(),
                );
                findings.extend(run.findings.into_iter().map(|finding| FindingView {
                    producer_namespace: PropertyNamespace::CampaignRegistry,
                    run_position: Evidence::observed(position),
                    id: Evidence::optional(finding.id, Evidence::Redacted),
                    scenario_id: view.scenario_id.clone(),
                    target: finding.details.details(),
                    seed: finding.details.details(),
                    invariant_id: finding.details.details(),
                    class: finding.class,
                    severity: finding.severity,
                    expected: finding.details.details(),
                    observed: finding.details.details(),
                    deltas: finding.details.details(),
                    logs: finding.logs.details(),
                }));
                view.execution = match run.trace {
                    EvidenceAvailability::Absent => Evidence::Absent,
                    EvidenceAvailability::Unavailable => Evidence::Unavailable,
                    _ => {
                        view.compute_units = Evidence::Redacted;
                        view.provenance = Evidence::Unavailable;
                        Evidence::observed(ExecutionView {
                            model: Evidence::optional(run.observation_model, Evidence::Unknown),
                            target: Evidence::Redacted,
                            scenario_id: view.scenario_id.clone(),
                            has_applicable_verdicts: view.has_applicable_verdicts.clone(),
                            provenance: Evidence::Unavailable,
                            accounts: Evidence::Redacted,
                            raw_initial: Evidence::Unavailable,
                            escrow_initial: Evidence::Unavailable,
                            steps: run
                                .steps
                                .into_iter()
                                .enumerate()
                                .map(|(position, step)| {
                                    let mut view = StepView::new(
                                        position,
                                        if step.succeeded {
                                            ViewStatus::Succeeded
                                        } else {
                                            ViewStatus::Rejected
                                        },
                                    );
                                    view.action = Evidence::Redacted;
                                    view.recorded_index = Evidence::Redacted;
                                    view.error = step.error.details();
                                    view.logs = step.logs.details();
                                    view.compute_units = Evidence::Redacted;
                                    view
                                })
                                .collect(),
                            required_properties: run.required_property_details.details(),
                            required_positions: match run.required_property_details {
                                EvidenceAvailability::Redacted | EvidenceAvailability::Observed => {
                                    Evidence::observed(
                                        run.required_positions
                                            .into_iter()
                                            .map(|position| PropertyPositionView {
                                                property_index: position.property_index,
                                                step_index: position.step_index,
                                                status: match position.status {
                                                    RedactedPropertyStatus::Held => {
                                                        PropertyStatus::Held
                                                    }
                                                    RedactedPropertyStatus::Violated => {
                                                        PropertyStatus::Violated
                                                    }
                                                    RedactedPropertyStatus::Inapplicable => {
                                                        PropertyStatus::Inapplicable
                                                    }
                                                    RedactedPropertyStatus::Missing => {
                                                        PropertyStatus::Missing
                                                    }
                                                    RedactedPropertyStatus::Unknown => {
                                                        PropertyStatus::Unknown
                                                    }
                                                },
                                                observation: if position.status
                                                    == RedactedPropertyStatus::Missing
                                                    && position.observation
                                                        == EvidenceAvailability::Absent
                                                {
                                                    Evidence::Missing
                                                } else {
                                                    position.observation.reference()
                                                },
                                                diagnostic: match position.status {
                                                    RedactedPropertyStatus::Held
                                                    | RedactedPropertyStatus::Missing => {
                                                        Evidence::Absent
                                                    }
                                                    RedactedPropertyStatus::Violated => {
                                                        Evidence::Redacted
                                                    }
                                                    _ => Evidence::Unavailable,
                                                },
                                            })
                                            .collect(),
                                    )
                                }
                                state => state.details(),
                            },
                        })
                    }
                };
                view
            })
            .collect(),
    );
    view.findings = Evidence::observed(findings);
    Ok(ImportedEvidence::new(view, input))
}

/// Shareable run metadata. Its array position locates the original run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedRun {
    /// Original content-derived scenario ID, when in standard form.
    pub scenario_id: Option<String>,
    /// Original run classification.
    pub outcome: OutcomeClass,
    /// Availability of setup diagnostics.
    pub setup_error: EvidenceAvailability,
    /// Availability of the raw execution trace.
    pub trace: EvidenceAvailability,
    /// Observation contract of the source trace, when available.
    pub observation_model: Option<ObservationModel>,
    /// Original any-applicable flag. Null means unknown.
    pub has_applicable_verdicts: Option<bool>,
    /// Log and error availability by zero-based position in the source trace.
    pub steps: Vec<RedactedStep>,
    /// Availability of required-property identity, requirement and diagnostic detail.
    pub required_property_details: EvidenceAvailability,
    /// Recorded required position results, located by position in the source evidence.
    pub required_positions: Vec<RedactedPropertyPosition>,
    /// Shareable finding metadata in source finding order for this run.
    pub findings: Vec<RedactedFinding>,
}

/// Availability of sensitive details attached to one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedStep {
    /// Whether the recorded execution status was successful.
    pub succeeded: bool,
    /// Availability of the step log payload.
    pub logs: EvidenceAvailability,
    /// Availability of the runtime error payload.
    pub error: EvidenceAvailability,
}

/// A recorded PROPERTY-1 position. Identity and diagnostic text remain in the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedPropertyPosition {
    /// Index of the property record in the source declaration.
    pub property_index: usize,
    /// Required zero-based step position.
    pub step_index: usize,
    /// Recorded PROPERTY-1 outcome.
    pub status: RedactedPropertyStatus,
    /// Availability of the source step observation.
    pub observation: EvidenceAvailability,
}

/// Outcome retained in the redacted report without evaluator diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactedPropertyStatus {
    /// The producer recorded affirmative evidence.
    Held,
    /// The producer recorded a violation.
    Violated,
    /// The producer recorded inapplicability.
    Inapplicable,
    /// A required observation or evaluation is missing.
    Missing,
    /// The required verdict could not be established.
    Unknown,
}

/// Shareable metadata from a finding. Its array position locates the source finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedFinding {
    /// Original content-derived finding ID, when in standard form.
    pub id: Option<String>,
    /// Recorded finding classification.
    pub class: OutcomeClass,
    /// Recorded advisory severity.
    pub severity: Severity,
    /// Availability of finding text, state and reproduction details.
    pub details: EvidenceAvailability,
    /// Availability of the finding's copied log payload.
    pub logs: EvidenceAvailability,
}

fn require_schema(found: u32, supported: u32) -> Result<(), ModelError> {
    if found != supported {
        return Err(ModelError::UnsupportedSchema { found, supported });
    }
    Ok(())
}

fn is_lower_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_optional_id(value: Option<&str>, prefix: &str) -> bool {
    value.is_none_or(|id| {
        id.strip_prefix(prefix)
            .is_some_and(|suffix| is_lower_hex(suffix, 16))
    })
}

/// Project safe metadata from a campaign using the shareable redaction policy.
pub fn build_redacted_report(campaign: &Campaign) -> Result<RedactedReport, ModelError> {
    require_schema(campaign.schema_version, SCHEMA_VERSION)?;
    Ok(RedactedReport {
        kind: RedactedReportKind::RedactedCampaignReport,
        schema_version: REDACTED_REPORT_VERSION,
        source_campaign_id: campaign.redaction_source_id().map(str::to_owned),
        source_campaign_sha256: campaign.redaction_source_sha256(),
        totals: campaign.totals(),
        runs: campaign.runs.iter().map(redact_run).collect(),
    })
}

fn redact_run(run: &RunRecord) -> RedactedRun {
    use EvidenceAvailability::{Absent, Redacted, Unavailable};

    let trace = run.trace.as_ref().filter(|trace| {
        trace.schema_version == SCHEMA_VERSION && trace.scenario_id == run.scenario_id
    });
    let trace_availability = match (trace, run.outcome, &run.trace) {
        (Some(_), _, _) => Redacted,
        (None, OutcomeClass::SetupError, None) => Absent,
        _ => Unavailable,
    };
    let evidence = trace.and_then(|trace| {
        trace
            .required_property_evidence
            .as_ref()
            .filter(|evidence| evidence.observation_sha256 == trace.observation_sha256())
            .filter(|_| {
                matches!(
                    trace.required_property_identity(),
                    None | Some(IdentityBinding::Bound)
                )
            })
    });
    let required_positions = match (trace, evidence) {
        (Some(trace), Some(evidence)) => evidence
            .properties
            .iter()
            .enumerate()
            .flat_map(|(property_index, property)| {
                property.positions.iter().map(move |position| {
                    let in_trace = position.step_index < trace.steps.len();
                    RedactedPropertyPosition {
                        property_index,
                        step_index: position.step_index,
                        status: match (in_trace, position.status()) {
                            (false, _) | (_, "missing") => RedactedPropertyStatus::Missing,
                            _ if property.expected.is_none() => RedactedPropertyStatus::Unknown,
                            (_, "held") => RedactedPropertyStatus::Held,
                            (_, "violated") => RedactedPropertyStatus::Violated,
                            (_, "inapplicable") => RedactedPropertyStatus::Inapplicable,
                            _ => RedactedPropertyStatus::Unknown,
                        },
                        observation: EvidenceAvailability::withheld(in_trace),
                    }
                })
            })
            .collect(),
        _ => Vec::new(),
    };
    RedactedRun {
        scenario_id: (run.scenario_id == run.scenario.id()).then(|| run.scenario_id.clone()),
        outcome: run.outcome,
        setup_error: match (&run.setup_error, run.outcome) {
            (Some(_), _) => Redacted,
            (None, OutcomeClass::SetupError) => Unavailable,
            _ => Absent,
        },
        trace: trace_availability,
        observation_model: trace.map(|trace| trace.observation_model),
        has_applicable_verdicts: trace.and_then(|trace| trace.has_applicable_verdicts),
        steps: trace
            .iter()
            .flat_map(|trace| &trace.steps)
            .map(|step| RedactedStep {
                succeeded: matches!(step.status, StepStatus::Ok),
                logs: EvidenceAvailability::withheld(!step.logs.is_empty()),
                error: EvidenceAvailability::withheld(matches!(
                    step.status,
                    StepStatus::Failed { .. }
                )),
            })
            .collect(),
        required_property_details: if evidence.is_some() {
            Redacted
        } else {
            Unavailable
        },
        required_positions,
        findings: run
            .findings
            .iter()
            .map(|finding| RedactedFinding {
                id: (finding.id
                    == Finding::compute_id(
                        &finding.target,
                        &finding.scenario_id,
                        &finding.invariant_id,
                    ))
                .then(|| finding.id.clone()),
                class: finding.class,
                severity: finding.severity,
                details: Redacted,
                logs: EvidenceAvailability::withheld(!finding.logs.is_empty()),
            })
            .collect(),
    }
}

/// Render one shareable JSON artifact with no reproduction sidecars.
pub fn render_redacted_json(campaign: &Campaign) -> Result<String, ModelError> {
    Ok(
        serde_json::to_string_pretty(&build_redacted_report(campaign)?)
            .expect("redacted report serialization is infallible")
            + "\n",
    )
}

/// Write only the shareable redacted JSON. The destination must be a new file.
pub fn write_redacted_report(campaign: &Campaign, path: &Path) -> io::Result<()> {
    let report = render_redacted_json(campaign).map_err(io::Error::other)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(report.as_bytes())
}

/// Report/artifact errors.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Filesystem failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
}

struct CampaignReport<'a> {
    campaign: &'a Campaign,
    totals: Totals,
    facts: Vec<RunFacts>,
}

impl<'a> CampaignReport<'a> {
    fn new(campaign: &'a Campaign) -> Self {
        Self {
            campaign,
            totals: campaign.totals(),
            facts: campaign.runs.iter().map(RunFacts::from_run).collect(),
        }
    }

    fn runs(&self) -> impl Iterator<Item = (&'a RunRecord, RunFacts)> + '_ {
        self.campaign.runs.iter().zip(self.facts.iter().copied())
    }

    fn compute_units(&self) -> u128 {
        self.facts
            .iter()
            .filter_map(|facts| facts.compute_units)
            .sum()
    }
}

/// Build the structured schema-v1 report for a campaign.
pub fn build_report(c: &Campaign) -> Report {
    build_report_from(&CampaignReport::new(c))
}

fn build_report_from(report: &CampaignReport<'_>) -> Report {
    let c = report.campaign;
    Report {
        schema_version: SCHEMA_VERSION,
        tokenscope_version: TOOL_VERSION.to_string(),
        campaign_id: c.id.clone(),
        target: c.target.clone(),
        seed: c.seed,
        totals: report.totals,
        runs: report
            .runs()
            .map(|(r, facts)| RunSummary {
                scenario_id: r.scenario_id.clone(),
                name: r.scenario.name.clone(),
                outcome: r.outcome,
                setup_error: r.setup_error.clone(),
                finding_ids: r.findings.iter().map(|f| f.id.clone()).collect(),
                provenance: r.trace.as_ref().and_then(|trace| trace.provenance.clone()),
                has_applicable_verdicts: facts.has_applicable_verdicts,
                expected_rejections: facts.expected_rejections,
                instruction_coverage: r
                    .trace
                    .as_ref()
                    .and_then(|trace| trace.instruction_coverage.clone()),
            })
            .collect(),
        findings: c.findings().cloned().collect(),
    }
}

/// The runtime identity an assurance statement about one run is keyed to.
///
/// Implements the S13 replacement proposal adopted by the owner's delegate (see
/// `docs/specifications/runtime-keyed-assurance.md`). Derived on read; nothing is persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssuranceScope {
    /// The run records its runtime and the dependency lock it was built with.
    Scoped {
        /// Runtime name.
        runtime_name: String,
        /// Immutable runtime version.
        runtime_version: String,
        /// SHA-256 of the build-time dependency lockfile.
        dependency_lock_sha256: String,
    },
    /// A statement about this run holds for no stated runtime.
    Unscoped(UnscopedReason),
}

/// Why a run's statements are not keyed to a runtime identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnscopedReason {
    /// The run has no trace (setup failed), so nothing was executed.
    NoTrace,
    /// The trace records no execution environment (an older producer).
    NoEnvironment,
    /// The environment records the runtime as something other than observed.
    RuntimeNotObserved,
    /// The runtime is observed but the dependency lock is not recorded.
    LockNotRecorded,
}

/// Key a run's assurance to the exact runtime it was measured on. A statement is scoped only
/// when both the runtime identity and the dependency lock are recorded; anything else is
/// unscoped and says why. Unscoped never means a different runtime would behave the same.
pub fn assurance_scope(run: &RunRecord) -> AssuranceScope {
    let Some(trace) = &run.trace else {
        return AssuranceScope::Unscoped(UnscopedReason::NoTrace);
    };
    let Some(environment) = &trace.environment else {
        return AssuranceScope::Unscoped(UnscopedReason::NoEnvironment);
    };
    let Some(runtime) = environment.runtime.value() else {
        return AssuranceScope::Unscoped(UnscopedReason::RuntimeNotObserved);
    };
    match trace
        .provenance
        .as_ref()
        .map(|p| &p.runtime_dependency_lock_sha256)
    {
        Some(lock) if lock.len() == 64 && lock.bytes().all(|b| b.is_ascii_hexdigit()) => {
            AssuranceScope::Scoped {
                runtime_name: runtime.name.clone(),
                runtime_version: runtime.version.clone(),
                dependency_lock_sha256: lock.clone(),
            }
        }
        _ => AssuranceScope::Unscoped(UnscopedReason::LockNotRecorded),
    }
}

/// Render the JSON report.
pub fn render_json(c: &Campaign) -> String {
    render_json_from(&CampaignReport::new(c))
}

fn render_json_from(report: &CampaignReport<'_>) -> String {
    serde_json::to_string_pretty(&build_report_from(report))
        .expect("report serialization is infallible")
        + "\n"
}

/// Render the canonical display JSON from a validated saved artifact.
pub fn render_view_json(view: &EvidenceView) -> String {
    serde_json::to_string_pretty(view).expect("view serialization is infallible") + "\n"
}

/// Render the full-detail PROPERTY-1 catalog separately from existing reports.
/// Contains source diagnostics and should be handled as private evidence.
pub fn render_property_catalog_json(campaign: &Campaign) -> Result<String, ModelError> {
    let catalog = campaign.property_evidence_catalog()?;
    Ok(serde_json::to_string_pretty(&catalog).expect("catalog serialization is infallible") + "\n")
}

/// Render a PROFILE-1 result and its full-detail PROPERTY-1 catalog.
pub fn render_profile_assessment_json(
    campaign: &Campaign,
    profile: &CompatibilityProfile,
    observed: &ObservedProfileContext,
    assessed_at: u64,
) -> Result<String, ModelError> {
    let assessment = campaign.assess_compatibility_profile(profile, observed, assessed_at)?;
    Ok(serde_json::to_string_pretty(&assessment)
        .expect("profile assessment serialization is infallible")
        + "\n")
}

/// Render saved run and step states without requiring a replay or the original source.
pub fn render_view_text(view: &EvidenceView) -> String {
    fn execution_text(text: &mut String, execution: &Evidence<ExecutionView>) {
        if let Some(execution) = execution.value() {
            for step in &execution.steps {
                writeln!(text, "  step {} {}", step.position, step.status.label()).unwrap();
            }
        }
    }

    let mut text = String::new();
    if let Some(runs) = view.runs.value() {
        for run in runs {
            writeln!(text, "run {} {}", run.position, run.status.label()).unwrap();
            execution_text(&mut text, &run.execution);
        }
    }
    execution_text(&mut text, &view.execution);
    text
}

fn xml_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t' => escaped.push_str("&#9;"),
            '\n' => escaped.push_str("&#10;"),
            '\r' => escaped.push_str("&#13;"),
            '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}' => {
                escaped.push(ch)
            }
            _ => escaped.push('\u{fffd}'),
        }
    }
    escaped
}

/// Selects how JUnit treats a passing run with unresolved required evidence.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum JunitPolicy {
    /// Preserve legacy classifications and report coverage in the detail.
    #[default]
    Legacy,
    /// Report inconclusive passing runs as JUnit failures for CI.
    RequireCompleteEvidence,
}

/// Render JUnit with an explicit coverage policy.
pub fn render_junit_with_policy(campaign: &Campaign, policy: JunitPolicy) -> String {
    let report = CampaignReport::new(campaign);
    render_junit_from(&report, policy)
}

/// Render deterministic JUnit XML, with setup errors and invariant failures reported separately.
pub fn render_junit(c: &Campaign) -> String {
    render_junit_with_policy(c, JunitPolicy::Legacy)
}

fn render_junit_from(report: &CampaignReport<'_>, policy: JunitPolicy) -> String {
    let c = report.campaign;
    let totals = report.totals;
    let catalog = (policy == JunitPolicy::RequireCompleteEvidence)
        .then(|| c.property_evidence_catalog().ok())
        .flatten();
    let inconclusive: Vec<_> = report
        .runs()
        .enumerate()
        .map(|(index, (_, facts))| {
            policy == JunitPolicy::RequireCompleteEvidence
                && facts.outcome == OutcomeClass::Pass
                && !catalog
                    .as_ref()
                    .and_then(|catalog| catalog.runs.get(index))
                    .and_then(|run| run.properties.value())
                    .is_some_and(|properties| {
                        facts.has_applicable_verdicts != Some(false)
                            && properties.iter().all(|entry| {
                                entry.counts.is_complete() && entry.counts.violated == 0
                            })
                            && properties.iter().any(|entry| entry.counts.held != 0)
                    })
        })
        .collect();
    let target = xml_text(&c.target);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">\n",
        target,
        totals.executed,
        totals.invariant_violations + inconclusive.iter().filter(|&&value| value).count(),
        totals.setup_errors,
        totals.execution_failures,
    );
    for (index, (run, facts)) in report.runs().enumerate() {
        let name = xml_text(&format!(
            "{} [{} #{}]",
            run.scenario.name,
            run.scenario_id,
            index + 1
        ));
        writeln!(xml, "    <testcase classname=\"{target}\" name=\"{name}\">").unwrap();
        match facts.outcome {
            OutcomeClass::Pass if inconclusive[index] => {
                let detail = xml_text(&run_detail(run, facts));
                writeln!(xml, "      <failure type=\"inconclusive\">required property evidence did not establish satisfaction ({detail})</failure>").unwrap();
            }
            OutcomeClass::Pass => {
                let detail = xml_text(&run_detail(run, facts));
                writeln!(xml, "      <system-out>{detail}</system-out>").unwrap();
            }
            OutcomeClass::SetupError => {
                let detail = xml_text(&run_detail(run, facts));
                writeln!(xml, "      <error type=\"setup-error\">{detail}</error>").unwrap();
            }
            OutcomeClass::ExecutionFailure => {
                let detail = xml_text(&run_detail(run, facts));
                writeln!(xml, "      <skipped message=\"{detail}\"/>").unwrap();
            }
            OutcomeClass::InvariantViolation | OutcomeClass::SuspectedVulnerability => {
                writeln!(
                    xml,
                    "      <failure type=\"{}\">",
                    outcome_label(facts.outcome)
                )
                .unwrap();
                for finding in &run.findings {
                    let detail = xml_text(&format!(
                        "{} expected {} observed {}",
                        finding.invariant_id, finding.expected, finding.observed,
                    ));
                    writeln!(xml, "        {detail}").unwrap();
                }
                xml.push_str("      </failure>\n");
            }
        }
        xml.push_str("    </testcase>\n");
    }
    xml.push_str("  </testsuite>\n</testsuites>\n");
    xml
}

fn run_detail(run: &RunRecord, facts: RunFacts) -> String {
    let status = facts.status();
    let detail = match facts.outcome {
        OutcomeClass::SetupError => {
            return run
                .setup_error
                .clone()
                .unwrap_or_else(|| "setup failed".into());
        }
        OutcomeClass::InvariantViolation => "invariant violation recorded",
        OutcomeClass::SuspectedVulnerability => "see findings",
        OutcomeClass::ExecutionFailure => "execution rejected without an invariant violation",
        OutcomeClass::Pass => match status {
            ViewStatus::Held => "applicable invariant checks held",
            ViewStatus::Untested => "no applicable invariant checks",
            _ => "invariant applicability unavailable",
        },
    };
    let mut detail = format!("{} ({detail})", status.label());
    if let Some(count) = facts.expected_rejections.filter(|&count| count > 0) {
        write!(detail, "; expected rejections: {count}").unwrap();
    }
    detail
}

fn outcome_label(o: OutcomeClass) -> &'static str {
    match o {
        OutcomeClass::Pass => "pass",
        OutcomeClass::SetupError => "setup-error",
        OutcomeClass::ExecutionFailure => "execution-failure",
        OutcomeClass::InvariantViolation => "invariant-violation",
        OutcomeClass::SuspectedVulnerability => "suspected-vulnerability",
    }
}

/// Make an artifact string safe to print on one line: controls, line separators, direction
/// overrides and invisible spacing become visible escapes. So does every space after the
/// first in a run, so that a value cannot imitate the report's columns.
fn visible(value: &str) -> String {
    let mut shown = String::with_capacity(value.len());
    let mut after_space = false;
    for ch in value.chars() {
        match ch {
            ' ' if after_space => shown.push_str("\\x20"),
            '\t' => shown.push_str("\\t"),
            '\n' => shown.push_str("\\n"),
            '\r' => shown.push_str("\\r"),
            '\0'..='\x1f' | '\x7f' => write!(shown, "\\x{:02x}", u32::from(ch)).unwrap(),
            '\u{80}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => {
                write!(shown, "\\u{{{:x}}}", u32::from(ch)).unwrap();
            }
            _ => shown.push(ch),
        }
        after_space = ch == ' ';
    }
    shown
}

/// Escape an artifact string placed in Markdown prose or a table cell.
fn markdown_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    let shown = visible(value);
    let mut chars = shown.chars().peekable();
    let mut previous = None;
    while let Some(ch) = chars.next() {
        // An underscore inside a word cannot start emphasis.
        let in_word = ch == '_'
            && previous.is_some_and(char::is_alphanumeric)
            && chars.peek().is_some_and(|next| next.is_alphanumeric());
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '\\' | '`' | '*' | '[' | ']' | '|' | '~' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '_' if !in_word => escaped.push_str("\\_"),
            _ => escaped.push(ch),
        }
        previous = Some(ch);
    }
    escaped
}

fn longest_backtick_run(value: &str) -> usize {
    value.split(|ch| ch != '`').map(str::len).max().unwrap_or(0)
}

/// Wrap an artifact string in a code span that its own backticks cannot close.
fn markdown_code(value: &str) -> String {
    let shown = visible(value);
    let fence = "`".repeat(longest_backtick_run(&shown) + 1);
    let pad = if shown.starts_with('`') || shown.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{shown}{pad}{fence}")
}

/// A code span in a table cell. A pipe would split the cell, and escaping it inside a
/// code span is renderer-dependent, so such values are written as escaped text.
fn markdown_cell_code(value: &str) -> String {
    if value.contains('|') {
        markdown_text(value)
    } else {
        markdown_code(value)
    }
}

/// Render one finding for humans.
pub fn render_finding_text(f: &Finding) -> String {
    let mut s = format!(
        "{} {} [{:?}] target={} scenario={} seed={}\n  expected: {}\n  observed: {}\n",
        visible(&f.id),
        visible(&f.invariant_id),
        f.severity,
        visible(&f.target),
        visible(&f.scenario_id),
        f.seed,
        visible(&f.expected),
        visible(&f.observed)
    );
    s.push_str("  evidence:\n");
    for d in &f.deltas {
        s.push_str(&format!(
            "    {} {} -> {} ({})\n",
            visible(&d.label),
            d.before,
            d.after,
            visible(&d.account)
        ));
    }
    s.push_str(&format!(
        "  severity rationale: {}\n",
        visible(&f.severity_rationale)
    ));
    s.push_str(&format!(
        "  reproduce: {}\n",
        visible(&f.reproduction.command)
    ));
    if let Some(m) = &f.minimized {
        s.push_str(&format!(
            "  minimized scenario: {} ({} action(s))\n",
            m.id(),
            m.actions.len()
        ));
    }
    s
}

/// Render the human-readable campaign report.
pub fn render_text(c: &Campaign) -> String {
    render_text_from(&CampaignReport::new(c))
}

fn render_text_from(report: &CampaignReport<'_>) -> String {
    let c = report.campaign;
    let t = report.totals;
    let total_cu = report.compute_units();
    let cu_summary = if total_cu > 0 {
        format!(" | compute units {} CU", total_cu)
    } else {
        String::new()
    };
    let mut s = format!(
        "TokenScope campaign {}\ntarget: {}   seed: {}\nexecuted {} | pass {} | execution failures {} | invariant violations {} | setup errors {} | findings {}{}\n\nRuns:\n",
        visible(&c.id),
        visible(&c.target),
        c.seed,
        t.executed,
        t.passed,
        t.execution_failures,
        t.invariant_violations,
        t.setup_errors,
        t.findings,
        cu_summary
    );
    for (r, facts) in report.runs() {
        let cu_str = facts.compute_units.map_or_else(
            || " (compute units unavailable)".into(),
            |cu| format!(" ({cu} CU)"),
        );
        s.push_str(&format!(
            "  {:<22} {:<32} {}{}  ({})\n",
            outcome_label(facts.outcome),
            visible(&r.scenario.name),
            visible(&r.scenario_id),
            cu_str,
            visible(&run_detail(r, facts))
        ));
    }
    if t.findings > 0 {
        s.push_str("\nFindings:\n");
        for f in c.findings() {
            s.push_str(&render_finding_text(f));
            s.push('\n');
        }
    }
    s.push_str("\nNote: an invariant violation is not proof of exploitability.\n");
    s
}

/// Render the Markdown campaign report.
pub fn render_markdown(c: &Campaign) -> String {
    render_markdown_from(&CampaignReport::new(c))
}

fn render_markdown_from(report: &CampaignReport<'_>) -> String {
    let c = report.campaign;
    let t = report.totals;
    let total_cu = report.compute_units();
    let cu_metric_row = if total_cu > 0 {
        format!("| **Total Compute Units** | `{} CU` |\n", total_cu)
    } else {
        String::new()
    };
    let mut s = format!(
        "# TokenScope Campaign Report\n\n\
        | Metric | Value |\n\
        |---|---|\n\
        | **Campaign ID** | {} |\n\
        | **Target** | {} |\n\
        | **Deterministic Seed** | `{}` |\n\
        | **Tool Version** | `tokenscope {}` |\n\
        | **Total Executed** | {} |\n\
        | **Passed** | {} |\n\
        | **Execution Failures** | {} |\n\
        | **Invariant Violations** | {} |\n\
        | **Setup Errors** | {} |\n\
        | **Findings** | {} |\n\
        {}\n\
        ## Runs\n\n\
        | Scenario ID | Name | Outcome | Compute Units | Detail |\n\
        |---|---|---|---|---|\n",
        markdown_cell_code(&c.id),
        markdown_cell_code(&c.target),
        c.seed,
        TOOL_VERSION,
        t.executed,
        t.passed,
        t.execution_failures,
        t.invariant_violations,
        t.setup_errors,
        t.findings,
        cu_metric_row
    );

    for (r, facts) in report.runs() {
        let detail = run_detail(r, facts);
        let cu_val = facts
            .compute_units
            .map_or_else(|| "unavailable".into(), |cu| format!("`{cu} CU`"));
        s.push_str(&format!(
            "| {} | {} | `{}` | {} | {} |\n",
            markdown_cell_code(&r.scenario_id),
            markdown_text(&r.scenario.name),
            outcome_label(facts.outcome),
            cu_val,
            markdown_text(&detail)
        ));
    }

    if t.findings > 0 {
        s.push_str("\n## Invariant Violations and Findings\n\n");
        for f in c.findings() {
            s.push_str(&format!(
                "### {}: {} [{:?}]\n\n\
                * **Target:** {}\n\
                * **Scenario:** {} (seed: `{}`)\n\
                * **Expected:** {}\n\
                * **Observed:** {}\n\
                * **Severity Rationale:** {}\n\n",
                markdown_code(&f.id),
                markdown_text(&f.invariant_id),
                f.severity,
                markdown_code(&f.target),
                markdown_code(&f.scenario_id),
                f.seed,
                markdown_text(&f.expected),
                markdown_text(&f.observed),
                markdown_text(&f.severity_rationale)
            ));

            if !f.deltas.is_empty() {
                s.push_str("#### State Deltas\n\n| Account | Metric | Before | After | Delta |\n|---|---|---|---|---|\n");
                for d in &f.deltas {
                    let diff = (d.after as i128) - (d.before as i128);
                    s.push_str(&format!(
                        "| {} | {} | {} | {} | {} |\n",
                        markdown_cell_code(&d.account),
                        markdown_cell_code(&d.label),
                        d.before,
                        d.after,
                        diff
                    ));
                }
                s.push('\n');
            }

            let command = visible(&f.reproduction.command);
            let fence = "`".repeat((longest_backtick_run(&command) + 1).max(3));
            s.push_str(&format!(
                "#### Reproduction\n\n{fence}sh\n{command}\n{fence}\n\n"
            ));

            if let Some(m) = &f.minimized {
                s.push_str(&format!(
                    "**Minimized Scenario:** `{}` ({} actions)\n\n",
                    m.id(),
                    m.actions.len()
                ));
            }
        }
    }

    s.push_str("\n---\n*Note: An invariant violation indicates an on-chain divergence under execution, but is not automatic proof of exploitability.*\n");
    s
}

/// Render the SARIF 2.1.0 report for code-scanning and CI integration.
pub fn render_sarif(c: &Campaign) -> String {
    render_sarif_from(&CampaignReport::new(c))
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn render_sarif_from(report: &CampaignReport<'_>) -> String {
    use std::collections::BTreeMap;

    let c = report.campaign;
    let mut rules_map = BTreeMap::new();
    for f in c.findings() {
        rules_map.entry(&f.invariant_id).or_insert_with(|| {
            serde_json::json!({
                "id": f.invariant_id,
                "name": f.invariant_id,
                "shortDescription": {
                    "text": format!("Token-2022 invariant violation: {}", f.invariant_id)
                },
                "defaultConfiguration": {
                    "level": sarif_level(f.severity)
                }
            })
        });
    }
    let rules: Vec<_> = rules_map.into_values().collect();

    let results: Vec<_> = c.findings().map(|f| {
        serde_json::json!({
            "ruleId": f.invariant_id,
            "level": sarif_level(f.severity),
            "message": {
                "text": format!("Invariant {}: expected {}, observed {}", f.invariant_id, f.expected, f.observed)
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": format!("scenarios/{}.json", f.scenario_id)
                        }
                    }
                }
            ],
            "properties": {
                "findingId": f.id,
                "target": f.target,
                "scenarioId": f.scenario_id,
                "seed": f.seed,
                "severityRationale": f.severity_rationale,
                "reproductionCommand": f.reproduction.command
            }
        })
    }).collect();

    let run_evidence: Vec<_> = report
        .runs()
        .enumerate()
        .map(|(position, (run, facts))| {
            serde_json::json!({
                "position": position,
                "scenarioId": run.scenario_id,
                "outcome": facts.outcome,
                "status": facts.status(),
                "hasApplicableVerdicts": facts.has_applicable_verdicts,
            "expectedRejections": facts.expected_rejections.map(|count| count.to_string()),
            "computeUnits": facts.compute_units.map(|count| count.to_string())
            })
        })
        .collect();
    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TokenScope",
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/Zerovant-Labs/tokenscope",
                        "rules": rules
                    }
                },
                "results": results,
                "properties": { "runEvidence": run_evidence }
            }
        ]
    });

    serde_json::to_string_pretty(&sarif).expect("sarif serialization is infallible") + "\n"
}

fn write(path: &Path, content: &str) -> Result<(), ReportError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|source| ReportError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    fs::write(path, content).map_err(|source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Files written for a campaign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifacts {
    /// Directory holding everything.
    pub dir: PathBuf,
    /// Full campaign (with traces) for `report` and the TUI.
    pub campaign: PathBuf,
    /// JSON report.
    pub report_json: PathBuf,
    /// Text report.
    pub report_text: PathBuf,
    /// Markdown report.
    pub report_markdown: PathBuf,
    /// SARIF 2.1.0 report.
    pub report_sarif: PathBuf,
    /// JUnit XML report.
    pub report_junit: PathBuf,
    /// One file per finding (`findings/<id>.json`), usable with `tokenscope minimize`.
    pub findings: Vec<PathBuf>,
    /// One file per distinct finding scenario (`scenarios/<id>.json`), usable with `replay`.
    pub scenarios: Vec<PathBuf>,
}

/// Write `<dir>/<campaign-id>/{campaign.json,report.json,report.txt,report.md,report.sarif,report.junit.xml,findings/*,scenarios/*}`.
pub fn write_artifacts(c: &Campaign, out_dir: &Path) -> Result<Artifacts, ReportError> {
    let report = CampaignReport::new(c);
    let dir = out_dir.join(&c.id);
    let campaign = dir.join("campaign.json");
    let report_json = dir.join("report.json");
    let report_text = dir.join("report.txt");
    let report_markdown = dir.join("report.md");
    let report_sarif = dir.join("report.sarif");
    let report_junit = dir.join("report.junit.xml");
    write(&campaign, &(c.to_json() + "\n"))?;
    write(&report_json, &render_json_from(&report))?;
    write(&report_text, &render_text_from(&report))?;
    write(&report_markdown, &render_markdown_from(&report))?;
    write(&report_sarif, &render_sarif_from(&report))?;
    write(
        &report_junit,
        &render_junit_from(&report, JunitPolicy::Legacy),
    )?;
    let mut findings = Vec::new();
    let mut scenarios = Vec::new();
    for f in c.findings() {
        let p = dir.join("findings").join(format!("{}.json", f.id));
        write(&p, &(f.to_json() + "\n"))?;
        findings.push(p);
        let sp = dir
            .join("scenarios")
            .join(format!("{}.json", f.scenario_id));
        if !scenarios.contains(&sp) {
            write(&sp, &(f.reproduction.scenario.to_json() + "\n"))?;
            scenarios.push(sp);
        }
    }
    Ok(Artifacts {
        dir,
        campaign,
        report_json,
        report_text,
        report_markdown,
        report_sarif,
        report_junit,
        findings,
        scenarios,
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod instruction_coverage_tests {
    use super::*;
    use tokenscope_model::{
        Action, ExecutionTrace, INSTRUCTION_COVERAGE_VERSION, MintSpec, ObservedBinaryLocations,
        Scenario, Snapshot,
    };

    fn run(name: &str, coverage: Option<InstructionCoverageObservation>) -> RunRecord {
        let scenario = Scenario {
            schema_version: SCHEMA_VERSION,
            name: name.into(),
            seed: 1,
            target: "t".into(),
            mint: MintSpec {
                decimals: 0,
                transfer_fee: None,
            },
            initial_balance: 1,
            extensions: vec![],
            actions: vec![Action::Deposit { amount: 1 }],
        };
        let mut trace = ExecutionTrace::new(scenario.id(), "t".into(), Snapshot::default(), vec![]);
        trace.instruction_coverage = coverage;
        RunRecord {
            scenario_id: scenario.id(),
            scenario,
            outcome: OutcomeClass::Pass,
            setup_error: None,
            trace: Some(trace),
            findings: vec![],
        }
    }

    fn observation(truncated: bool) -> InstructionCoverageObservation {
        InstructionCoverageObservation {
            schema_version: INSTRUCTION_COVERAGE_VERSION,
            runtime: Evidence::observed("synthetic-runtime 1".into()),
            location_limit: 3,
            truncated,
            binaries: vec![ObservedBinaryLocations {
                program_id: "SyntheticProgram111".into(),
                elf_sha256: "a".repeat(64),
                instruction_indices: vec![0, 4, 9],
            }],
        }
    }

    #[test]
    fn report_carries_locations_truncation_and_binary_identity_and_keeps_missing_absent() {
        let observed = observation(true);
        let campaign = Campaign::new(
            "t".into(),
            1,
            vec![run("with", Some(observed.clone())), run("without", None)],
        );
        let report = build_report(&campaign);
        assert_eq!(report.runs[0].instruction_coverage, Some(observed));
        assert_eq!(report.runs[1].instruction_coverage, None);
        let json = render_json(&campaign);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let coverage = &parsed["runs"][0]["instruction_coverage"];
        assert_eq!(coverage["truncated"], true);
        assert_eq!(coverage["binaries"][0]["elf_sha256"], "a".repeat(64));
        assert!(parsed["runs"][1].get("instruction_coverage").is_none());
        assert_eq!(Report::from_json(&json).unwrap(), report);
    }

    #[test]
    fn campaigns_without_coverage_render_exactly_as_before() {
        let campaign = Campaign::new("t".into(), 1, vec![run("without", None)]);
        assert!(!render_json(&campaign).contains("instruction_coverage"));
        let trace_json = campaign.runs[0].trace.as_ref().unwrap().to_json();
        assert!(!trace_json.contains("instruction_coverage"));
        assert!(ExecutionTrace::from_json(&trace_json).is_ok());
    }

    #[test]
    fn malformed_coverage_is_rejected_when_a_saved_trace_is_read() {
        let valid = observation(false);
        let mut cases = vec![];
        let mut c = valid.clone();
        c.binaries[0].instruction_indices = vec![4, 4];
        cases.push(c);
        let mut c = valid.clone();
        c.binaries[0].elf_sha256 = "A".repeat(64);
        cases.push(c);
        let mut c = valid.clone();
        c.location_limit = 2;
        cases.push(c);
        cases.push(observation(true).tap_limit(5));
        let mut c = valid.clone();
        c.schema_version = 2;
        cases.push(c);
        for case in cases {
            let run = run("bad", Some(case));
            let json = run.trace.unwrap().to_json();
            assert!(ExecutionTrace::from_json(&json).is_err());
        }
        let ok = run("ok", Some(valid)).trace.unwrap().to_json();
        assert!(ExecutionTrace::from_json(&ok).is_ok());
    }

    trait TapLimit {
        fn tap_limit(self, limit: u64) -> Self;
    }
    impl TapLimit for InstructionCoverageObservation {
        fn tap_limit(mut self, limit: u64) -> Self {
            self.location_limit = limit;
            self
        }
    }
}
