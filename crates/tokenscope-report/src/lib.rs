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
use tokenscope_model::evidence_view::{
    Evidence, EvidenceKind, EvidenceView, ExecutionView, FindingView, ImportedEvidence,
    PropertyNamespace, PropertyPositionView, PropertyStatus, Quantity, RunFacts, RunView,
    SourceReference, StepView, ViewStatus, import_batch, import_campaign, import_trace,
    totals_view, validate_source,
};
use tokenscope_model::{
    Campaign, ExecutionProvenance, Finding, ModelError, ObservationModel, OutcomeClass, RunRecord,
    SCHEMA_VERSION, Severity, StepStatus, Totals,
};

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

/// Build the structured report for a campaign.
pub fn build_report(c: &Campaign) -> Report {
    Report {
        schema_version: SCHEMA_VERSION,
        tokenscope_version: TOOL_VERSION.to_string(),
        campaign_id: c.id.clone(),
        target: c.target.clone(),
        seed: c.seed,
        totals: c.totals(),
        runs: c
            .runs
            .iter()
            .map(|r| RunSummary {
                scenario_id: r.scenario_id.clone(),
                name: r.scenario.name.clone(),
                outcome: r.outcome,
                setup_error: r.setup_error.clone(),
                finding_ids: r.findings.iter().map(|f| f.id.clone()).collect(),
                provenance: r.trace.as_ref().and_then(|trace| trace.provenance.clone()),
                has_applicable_verdicts: applicable_verdicts(r),
                expected_rejections: expected_rejections(r),
            })
            .collect(),
        findings: c.findings().cloned().collect(),
    }
}

/// Render the JSON report.
pub fn render_json(c: &Campaign) -> String {
    serde_json::to_string_pretty(&build_report(c)).expect("report serialization is infallible")
        + "\n"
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

/// Render deterministic JUnit XML, with setup errors and invariant failures reported separately.
pub fn render_junit(c: &Campaign) -> String {
    let totals = c.totals();
    let target = xml_text(&c.target);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">\n",
        target,
        totals.executed,
        totals.invariant_violations,
        totals.setup_errors,
        totals.execution_failures,
    );
    for (index, run) in c.runs.iter().enumerate() {
        let name = xml_text(&format!(
            "{} [{} #{}]",
            run.scenario.name,
            run.scenario_id,
            index + 1
        ));
        writeln!(xml, "    <testcase classname=\"{target}\" name=\"{name}\">").unwrap();
        match run.outcome {
            OutcomeClass::Pass => {
                let detail = xml_text(&run_detail(run));
                writeln!(xml, "      <system-out>{detail}</system-out>").unwrap();
            }
            OutcomeClass::SetupError => {
                let detail = xml_text(run.setup_error.as_deref().unwrap_or("setup failed"));
                writeln!(xml, "      <error type=\"setup-error\">{detail}</error>").unwrap();
            }
            OutcomeClass::ExecutionFailure => {
                xml.push_str("      <skipped message=\"execution rejected without an invariant violation\"/>\n");
            }
            OutcomeClass::InvariantViolation | OutcomeClass::SuspectedVulnerability => {
                writeln!(
                    xml,
                    "      <failure type=\"{}\">",
                    outcome_label(run.outcome)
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

fn applicable_verdicts(run: &RunRecord) -> Option<bool> {
    run.trace.as_ref()?.has_applicable_verdicts
}

fn expected_rejections(run: &RunRecord) -> Option<usize> {
    Some(
        run.trace
            .as_ref()?
            .steps
            .iter()
            .filter(|step| {
                step.action.expects_rejection() && matches!(step.status, StepStatus::Failed { .. })
            })
            .count(),
    )
}

fn run_detail(run: &RunRecord) -> String {
    let mut detail = match (run.outcome, applicable_verdicts(run)) {
        (OutcomeClass::SetupError, _) => {
            return run
                .setup_error
                .clone()
                .unwrap_or_else(|| "setup failed".into());
        }
        (OutcomeClass::InvariantViolation, _) => "invariant violation recorded",
        (OutcomeClass::SuspectedVulnerability, _) => "see findings",
        (_, Some(true)) => "applicable invariant checks held",
        (_, Some(false)) => "no applicable invariant checks",
        (_, None) => "invariant applicability unavailable",
    }
    .to_string();
    if let Some(count) = expected_rejections(run).filter(|&count| count > 0) {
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

/// Render one finding for humans.
pub fn render_finding_text(f: &Finding) -> String {
    let mut s = format!(
        "{} {} [{:?}] target={} scenario={} seed={}\n  expected: {}\n  observed: {}\n",
        f.id, f.invariant_id, f.severity, f.target, f.scenario_id, f.seed, f.expected, f.observed
    );
    s.push_str("  evidence:\n");
    for d in &f.deltas {
        s.push_str(&format!(
            "    {} {} -> {} ({})\n",
            d.label, d.before, d.after, d.account
        ));
    }
    s.push_str(&format!("  severity rationale: {}\n", f.severity_rationale));
    s.push_str(&format!("  reproduce: {}\n", f.reproduction.command));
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
    let t = c.totals();
    let total_cu: u64 = c
        .runs
        .iter()
        .filter_map(|r| r.trace.as_ref())
        .flat_map(|tr| &tr.steps)
        .map(|s| s.compute_units)
        .sum();
    let cu_summary = if total_cu > 0 {
        format!(" | compute units {} CU", total_cu)
    } else {
        String::new()
    };
    let mut s = format!(
        "TokenScope campaign {}\ntarget: {}   seed: {}\nexecuted {} | pass {} | execution failures {} | invariant violations {} | setup errors {} | findings {}{}\n\nRuns:\n",
        c.id,
        c.target,
        c.seed,
        t.executed,
        t.passed,
        t.execution_failures,
        t.invariant_violations,
        t.setup_errors,
        t.findings,
        cu_summary
    );
    for r in &c.runs {
        let cu_str = r.trace.as_ref().map_or(String::new(), |tr| {
            let cu: u64 = tr.steps.iter().map(|s| s.compute_units).sum();
            if cu > 0 {
                format!(" ({} CU)", cu)
            } else {
                String::new()
            }
        });
        s.push_str(&format!(
            "  {:<22} {:<32} {}{}  ({})\n",
            outcome_label(r.outcome),
            r.scenario.name,
            r.scenario_id,
            cu_str,
            run_detail(r)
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
    let t = c.totals();
    let total_cu: u64 = c
        .runs
        .iter()
        .filter_map(|r| r.trace.as_ref())
        .flat_map(|tr| &tr.steps)
        .map(|s| s.compute_units)
        .sum();
    let cu_metric_row = if total_cu > 0 {
        format!("| **Total Compute Units** | `{} CU` |\n", total_cu)
    } else {
        String::new()
    };
    let mut s = format!(
        "# TokenScope Campaign Report\n\n\
        | Metric | Value |\n\
        |---|---|\n\
        | **Campaign ID** | `{}` |\n\
        | **Target** | `{}` |\n\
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
        c.id,
        c.target,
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

    for r in &c.runs {
        let detail = run_detail(r);
        let cu_val = r.trace.as_ref().map_or("-".to_string(), |tr| {
            let cu: u64 = tr.steps.iter().map(|s| s.compute_units).sum();
            if cu > 0 {
                format!("`{} CU`", cu)
            } else {
                "-".to_string()
            }
        });
        s.push_str(&format!(
            "| `{}` | {} | `{}` | {} | {} |\n",
            r.scenario_id,
            r.scenario.name.replace('|', "\\|"),
            outcome_label(r.outcome),
            cu_val,
            detail.replace('|', "\\|")
        ));
    }

    if t.findings > 0 {
        s.push_str("\n## Invariant Violations and Findings\n\n");
        for f in c.findings() {
            s.push_str(&format!(
                "### `{}`: {} [{:?}]\n\n\
                * **Target:** `{}`\n\
                * **Scenario:** `{}` (seed: `{}`)\n\
                * **Expected:** {}\n\
                * **Observed:** {}\n\
                * **Severity Rationale:** {}\n\n",
                f.id,
                f.invariant_id,
                f.severity,
                f.target,
                f.scenario_id,
                f.seed,
                f.expected,
                f.observed,
                f.severity_rationale
            ));

            if !f.deltas.is_empty() {
                s.push_str("#### State Deltas\n\n| Account | Metric | Before | After | Delta |\n|---|---|---|---|---|\n");
                for d in &f.deltas {
                    let diff = (d.after as i128) - (d.before as i128);
                    s.push_str(&format!(
                        "| `{}` | `{}` | {} | {} | {} |\n",
                        d.account, d.label, d.before, d.after, diff
                    ));
                }
                s.push('\n');
            }

            s.push_str(&format!(
                "#### Reproduction\n\n```sh\n{}\n```\n\n",
                f.reproduction.command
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
    use std::collections::BTreeMap;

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
                    "level": match f.severity {
                        tokenscope_model::Severity::High => "error",
                        tokenscope_model::Severity::Medium => "warning",
                        tokenscope_model::Severity::Low | tokenscope_model::Severity::Info => "note",
                    }
                }
            })
        });
    }
    let rules: Vec<_> = rules_map.into_values().collect();

    let results: Vec<_> = c.findings().map(|f| {
        let level = match f.severity {
            tokenscope_model::Severity::High => "error",
            tokenscope_model::Severity::Medium => "warning",
            tokenscope_model::Severity::Low | tokenscope_model::Severity::Info => "note",
        };
        serde_json::json!({
            "ruleId": f.invariant_id,
            "level": level,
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
                "results": results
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
    let dir = out_dir.join(&c.id);
    let campaign = dir.join("campaign.json");
    let report_json = dir.join("report.json");
    let report_text = dir.join("report.txt");
    let report_markdown = dir.join("report.md");
    let report_sarif = dir.join("report.sarif");
    let report_junit = dir.join("report.junit.xml");
    write(&campaign, &(c.to_json() + "\n"))?;
    write(&report_json, &render_json(c))?;
    write(&report_text, &render_text(c))?;
    write(&report_markdown, &render_markdown(c))?;
    write(&report_sarif, &render_sarif(c))?;
    write(&report_junit, &render_junit(c))?;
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
