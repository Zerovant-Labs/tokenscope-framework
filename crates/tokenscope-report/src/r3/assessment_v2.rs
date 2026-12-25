//! Assessment v2: what a set of planned cases established, and what it did not.
//!
//! An assessment projects a v1 campaign and its required-property ledgers. It evaluates nothing
//! again. A check is `held` only when a bound ledger recorded it on an executed case. The record has
//! no clock or telemetry value, so its digest depends only on the evidence.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{
    BackendError, EvidenceRef, MAX_EVIDENCE, Outcome, OutcomeKind, Producer,
};
use tokenscope_model::r3::progress::OperationState;
use tokenscope_model::r3::{ContractError, Digest, Id, SafeText, canonical_json, parse_strict};
use tokenscope_model::trace::{CatalogEvidenceGap, PropertyCatalogRun};
use tokenscope_model::{
    Campaign, OutcomeClass, RequiredPropertyOutcome, RunRecord, Severity, StepStatus,
};

use crate::{TOOL_VERSION, sarif_level, xml_text};

/// Schema identifier of [`AssessmentV2`].
pub const ASSESSMENT_SCHEMA: &str = "tokenscope.assessment.v2";
/// Version of [`AssessmentV2`].
pub const ASSESSMENT_VERSION: u16 = 2;
/// Longest assessment that [`AssessmentV2::from_json`] reads, in bytes.
pub const MAX_ASSESSMENT_BYTES: usize = 64 * 1024 * 1024;

macro_rules! labels {
    ($name:ident { $($variant:ident = $label:literal),+ }) => {
        impl $name {
            /// The wire name.
            pub fn label(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

/// One case the operation set out to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCase {
    /// Scenario ID.
    pub scenario_id: String,
    /// Why the case has no run, when it was started and produced none.
    pub failure: Option<BackendError>,
}

/// Evidence recorded for one required position of a property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check applied and held.
    Held,
    /// The check applied and did not hold.
    Violated,
    /// The check did not apply, for a reason the declaration accepts.
    Excluded,
    /// The check did not apply, and that does not account for the position.
    Inapplicable,
    /// There is no observation or no verdict.
    Missing,
    /// The verdict could not be established.
    Unknown,
}

labels!(CheckStatus {
    Held = "held",
    Violated = "violated",
    Excluded = "excluded",
    Inapplicable = "inapplicable",
    Missing = "missing",
    Unknown = "unknown"
});

/// One required position of one property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessedCheck {
    /// Property.
    pub property_id: Id,
    /// Definition version that the declaration requires.
    pub definition_version: Id,
    /// Zero-based position in the steps of the trace.
    pub step: u32,
    /// Recorded evidence.
    pub status: CheckStatus,
    /// Stable diagnostic code.
    pub code: Id,
    /// Sanitized explanation.
    pub detail: SafeText,
}

/// One recorded violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessedFinding {
    /// Finding ID in the source campaign.
    pub finding_id: Id,
    /// Violated property.
    pub property_id: Id,
    /// Advisory severity.
    pub severity: Severity,
    /// Sanitized expectation.
    pub expected: SafeText,
    /// Sanitized observation.
    pub observed: SafeText,
}

/// What one case established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// Every required position is accounted for and at least one check held.
    Held,
    /// A violation was recorded.
    Violated,
    /// The case ran, and its evidence does not establish that the requirements held.
    Inconclusive,
    /// Setup failed, so nothing was tested.
    SetupError,
    /// The backend cannot do what the case needs.
    Unsupported,
    /// The case did not start, was cancelled or was interrupted.
    Unfinished,
}

labels!(CaseStatus {
    Held = "held",
    Violated = "violated",
    Inconclusive = "inconclusive",
    SetupError = "setup_error",
    Unsupported = "unsupported",
    Unfinished = "unfinished"
});

/// One planned case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessedCase {
    /// Scenario ID. A plan can repeat it; the position in `cases` is unique.
    pub case_id: Id,
    /// Saved scenario name. Null when the case has no run.
    pub name: Option<SafeText>,
    /// How execution ended. Null when the case did not start.
    pub outcome: Option<Outcome>,
    /// Derived from the other fields.
    pub status: CaseStatus,
    /// Sanitized reason of a case without a result.
    pub reason: Option<SafeText>,
    /// Required-property evidence, in declaration order.
    pub checks: Vec<AssessedCheck>,
    /// Why there is no required-property evidence.
    pub evidence_gap: Option<CatalogEvidenceGap>,
    /// Recorded violations.
    pub findings: Vec<AssessedFinding>,
}

impl AssessedCase {
    fn derived_status(&self) -> CaseStatus {
        let Some(outcome) = self.outcome else {
            return CaseStatus::Unfinished;
        };
        match outcome.effective() {
            OutcomeKind::Cancelled | OutcomeKind::Interrupted => return CaseStatus::Unfinished,
            OutcomeKind::SetupError => return CaseStatus::SetupError,
            OutcomeKind::Unsupported => return CaseStatus::Unsupported,
            _ => {}
        }
        let any = |status| self.checks.iter().any(|c| c.status == status);
        if outcome.kind == OutcomeKind::InvariantViolated
            || !self.findings.is_empty()
            || any(CheckStatus::Violated)
        {
            CaseStatus::Violated
        } else if outcome.kind == OutcomeKind::Executed
            && self.evidence_gap.is_none()
            && any(CheckStatus::Held)
            && self
                .checks
                .iter()
                .all(|c| matches!(c.status, CheckStatus::Held | CheckStatus::Excluded))
        {
            CaseStatus::Held
        } else {
            CaseStatus::Inconclusive
        }
    }

    fn validate(&self) -> Result<(), ContractError> {
        if let Some(outcome) = self.outcome {
            let verdict = |kind| {
                matches!(
                    kind,
                    OutcomeKind::InvariantViolated | OutcomeKind::NotComparable
                )
            };
            ensure(
                verdict(outcome.kind) == outcome.execution.is_some()
                    && !verdict(outcome.effective()),
                "outcome",
                "a verdict, and only a verdict, keeps an execution outcome",
            )?;
        }
        ensure(
            self.status == self.derived_status(),
            "status",
            "it does not follow from the recorded evidence",
        )?;
        ensure(
            self.checks.is_empty()
                || !matches!(
                    self.status,
                    CaseStatus::SetupError | CaseStatus::Unsupported | CaseStatus::Unfinished
                ),
            "checks",
            "a case that did not run has no checks",
        )
    }

    /// One line that explains the status.
    fn summary(&self) -> String {
        let mut text = self.status.label().to_string();
        if let Some(reason) = &self.reason {
            write!(text, ": {reason}").unwrap();
        } else if self.outcome.is_none() {
            text.push_str(": the case did not start");
        } else if let Some(gap) = self.evidence_gap {
            write!(text, ": no required-property evidence ({})", wire(&gap)).unwrap();
        }
        text
    }
}

/// What the whole assessment established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Conclusion {
    /// Every case held.
    Held,
    /// A violation was recorded and no case is incomplete.
    Violated,
    /// The evidence does not establish that the requirements held.
    Inconclusive,
    /// Setup or the operation failed.
    Failed,
    /// A case needs something the backend cannot do.
    Unsupported,
    /// The operation or a case was cancelled or interrupted.
    Interrupted,
}

labels!(Conclusion {
    Held = "held",
    Violated = "violated",
    Inconclusive = "inconclusive",
    Failed = "failed",
    Unsupported = "unsupported",
    Interrupted = "interrupted"
});

impl Conclusion {
    /// The R3 process exit code. An incomplete execution returns its own code even when a violation
    /// was recorded; the finding stays in the assessment.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Held => 0,
            Self::Violated => 1,
            Self::Failed => 3,
            Self::Unsupported => 4,
            Self::Inconclusive => 5,
            Self::Interrupted => 6,
        }
    }
}

/// The assessment record. Change only the provenance fields that [`new`](Self::new) leaves unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentV2 {
    /// [`ASSESSMENT_SCHEMA`].
    pub schema: String,
    /// [`ASSESSMENT_VERSION`].
    pub schema_version: u16,
    /// Producer.
    pub producer: Producer,
    /// Sanitized target name.
    pub target: SafeText,
    /// Digest of the assessed program.
    pub target_sha256: Evidence<Digest>,
    /// `source_campaign_sha256` of the projected campaign.
    pub input_sha256: Digest,
    /// Digest of the effective configuration.
    pub configuration_sha256: Evidence<Digest>,
    /// EXEC-1 runtime digest, when the backend reported one.
    pub runtime_sha256: Option<Digest>,
    /// How the operation ended: `completed`, `failed`, `cancelled` or `interrupted`.
    pub state: OperationState,
    /// Whether planned work is missing.
    pub partial: bool,
    /// Derived from `state` and `cases`.
    pub conclusion: Conclusion,
    /// Every planned case, in plan order.
    pub cases: Vec<AssessedCase>,
    /// Saved evidence, sorted by ID.
    pub evidence: Vec<EvidenceRef>,
    /// What the assessment does not establish.
    pub limitations: Vec<SafeText>,
}

impl AssessmentV2 {
    /// Project `campaign` onto the plan. Every run must be planned. A planned case with no run and
    /// no failure did not start, which a completed operation cannot have.
    pub fn new(
        producer: Producer,
        campaign: &Campaign,
        plan: &[PlannedCase],
        state: OperationState,
    ) -> Result<Self, ContractError> {
        let catalog = campaign
            .property_evidence_catalog()
            .map_err(|e| ContractError::Malformed(e.to_string()))?;
        let mut runs: BTreeMap<&str, VecDeque<(&RunRecord, &PropertyCatalogRun)>> = BTreeMap::new();
        for pair in campaign.runs.iter().zip(&catalog.runs) {
            runs.entry(&pair.0.scenario_id).or_default().push_back(pair);
        }
        let mut cases = Vec::with_capacity(plan.len());
        for planned in plan {
            let id = &planned.scenario_id;
            cases.push(match &planned.failure {
                Some(failure) => {
                    ensure(
                        !matches!(
                            failure.outcome,
                            OutcomeKind::Executed
                                | OutcomeKind::ExecutionFailed
                                | OutcomeKind::InvariantViolated
                                | OutcomeKind::NotComparable
                        ),
                        "plan",
                        "an execution result needs a run",
                    )?;
                    absent_case(id, Some(failure))?
                }
                None => match runs.get_mut(id.as_str()).and_then(VecDeque::pop_front) {
                    Some((run, evidence)) => ran_case(run, evidence)?,
                    None => absent_case(id, None)?,
                },
            });
        }
        ensure(
            runs.values().all(VecDeque::is_empty),
            "plan",
            "the campaign has a run that was not planned",
        )?;
        let mut assessment = Self {
            schema: ASSESSMENT_SCHEMA.into(),
            schema_version: ASSESSMENT_VERSION,
            producer,
            target: SafeText::sanitize(&campaign.target),
            target_sha256: Evidence::Unknown,
            input_sha256: Digest::try_from(catalog.source_campaign_sha256)?,
            configuration_sha256: Evidence::Unknown,
            runtime_sha256: None,
            state,
            partial: false,
            conclusion: Conclusion::Inconclusive,
            cases,
            evidence: Vec::new(),
            limitations: Vec::new(),
        };
        assessment.partial = assessment.derived_partial();
        assessment.conclusion = assessment.derived_conclusion();
        assessment.validate()?;
        Ok(assessment)
    }

    /// Parse and validate an assessment.
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let assessment: Self = parse_strict(
            text,
            MAX_ASSESSMENT_BYTES,
            ASSESSMENT_SCHEMA,
            ASSESSMENT_VERSION,
        )?;
        assessment.validate()?;
        Ok(assessment)
    }

    /// Canonical JSON, without a trailing newline.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// Digest of the result. Identical evidence gives an identical digest.
    pub fn digest(&self) -> Digest {
        Digest::of_record(ASSESSMENT_SCHEMA, self)
    }

    /// Check that every derived field follows from the evidence.
    pub fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.state.is_terminal() || self.state == OperationState::Interrupted,
            "state",
            "the operation has not ended",
        )?;
        ensure(
            self.state != OperationState::Completed
                || self.cases.iter().all(|c| c.outcome.is_some()),
            "state",
            "a completed operation has a case that did not start",
        )?;
        self.cases.iter().try_for_each(AssessedCase::validate)?;
        ensure(
            self.partial == self.derived_partial(),
            "partial",
            "it does not follow from the state and the cases",
        )?;
        ensure(
            self.conclusion == self.derived_conclusion(),
            "conclusion",
            "it does not follow from the state and the cases",
        )?;
        ensure(
            self.evidence.len() <= MAX_EVIDENCE
                && self.evidence.windows(2).all(|pair| pair[0].id < pair[1].id),
            "evidence",
            "too many references, or not sorted and unique",
        )
    }

    /// Number of cases with `status`.
    pub fn count(&self, status: CaseStatus) -> usize {
        self.cases.iter().filter(|c| c.status == status).count()
    }

    fn derived_partial(&self) -> bool {
        self.state != OperationState::Completed || self.count(CaseStatus::Unfinished) > 0
    }

    fn derived_conclusion(&self) -> Conclusion {
        let any = |status| self.count(status) > 0;
        if self.state == OperationState::Failed {
            Conclusion::Failed
        } else if self.derived_partial() {
            Conclusion::Interrupted
        } else if any(CaseStatus::SetupError) {
            Conclusion::Failed
        } else if any(CaseStatus::Unsupported) {
            Conclusion::Unsupported
        } else if any(CaseStatus::Violated) {
            Conclusion::Violated
        } else if self.cases.is_empty() || any(CaseStatus::Inconclusive) {
            Conclusion::Inconclusive
        } else {
            Conclusion::Held
        }
    }

    /// Human-readable text. Every value is printable ASCII.
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "assessment: {}\ntarget: {}\nstate: {}{}\nruntime: {}\ncases: {} planned",
            self.conclusion.label(),
            self.target,
            wire(&self.state),
            if self.partial { " (partial)" } else { "" },
            self.runtime_sha256
                .as_ref()
                .map_or("not recorded", |d| d.as_str()),
            self.cases.len(),
        );
        for status in [
            CaseStatus::Held,
            CaseStatus::Violated,
            CaseStatus::Inconclusive,
            CaseStatus::SetupError,
            CaseStatus::Unsupported,
            CaseStatus::Unfinished,
        ] {
            let count = self.count(status);
            if count > 0 {
                write!(out, ", {count} {}", status.label()).unwrap();
            }
        }
        out.push('\n');
        for case in &self.cases {
            write!(out, "\n{}", case.case_id).unwrap();
            if let Some(name) = &case.name {
                write!(out, " {name}").unwrap();
            }
            writeln!(out, "\n  {}", case.summary()).unwrap();
            for line in case_lines(case) {
                writeln!(out, "  {line}").unwrap();
            }
        }
        for limitation in &self.limitations {
            write!(out, "\nlimitation: {limitation}").unwrap();
        }
        if !self.limitations.is_empty() {
            out.push('\n');
        }
        out
    }

    /// JUnit XML with one test per case. Only a held case passes. An operation that did not
    /// complete, or has no case, adds a failing test, so CI never reads it as a success.
    pub fn render_junit(&self) -> String {
        let suite = xml_text(self.target.as_str());
        let whole = (self.state != OperationState::Completed || self.cases.is_empty()).then(|| {
            format!(
                "    <testcase classname=\"{suite}\" name=\"assessment\">\n      <error type=\"{}\">operation state {}, {} planned cases</error>\n    </testcase>\n",
                self.conclusion.label(),
                wire(&self.state),
                self.cases.len(),
            )
        });
        let failures = self.count(CaseStatus::Violated) + self.count(CaseStatus::Inconclusive);
        let errors = self.cases.len() - failures - self.count(CaseStatus::Held)
            + usize::from(whole.is_some());
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n  <testsuite name=\"{suite}\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"0\">\n",
            self.cases.len() + usize::from(whole.is_some()),
        );
        xml.push_str(whole.as_deref().unwrap_or_default());
        for (index, case) in self.cases.iter().enumerate() {
            let name = case.name.as_ref().map_or("", |n| n.as_str());
            let name = xml_text(&format!("{name} [{} #{}]", case.case_id, index + 1));
            let element = match case.status {
                CaseStatus::Held => "system-out",
                CaseStatus::Violated | CaseStatus::Inconclusive => "failure",
                _ => "error",
            };
            let kind = match case.status {
                CaseStatus::Held => String::new(),
                status => format!(" type=\"{}\"", status.label()),
            };
            let mut detail = case.summary();
            for line in case_lines(case) {
                write!(detail, "\n{line}").unwrap();
            }
            writeln!(
                xml,
                "    <testcase classname=\"{suite}\" name=\"{}\">\n      <{element}{kind}>{}</{element}>\n    </testcase>",
                name.trim_start(),
                xml_text(&detail),
            )
            .unwrap();
        }
        xml.push_str("  </testsuite>\n</testsuites>\n");
        xml
    }

    /// SARIF 2.1.0. Violations are results. Everything that keeps the assessment from being
    /// complete is an execution notification, and then `executionSuccessful` is false.
    pub fn render_sarif(&self) -> String {
        let mut rules = BTreeSet::new();
        let mut results = Vec::new();
        let mut notifications = Vec::new();
        for (index, case) in self.cases.iter().enumerate() {
            let location = json!([{
                "physicalLocation": { "artifactLocation": { "uri": scenario_uri(&case.case_id) } }
            }]);
            for finding in &case.findings {
                rules.insert(finding.property_id.as_str());
                results.push(json!({
                    "ruleId": finding.property_id,
                    "level": sarif_level(finding.severity),
                    "message": { "text": format!("expected {}, observed {}", finding.expected, finding.observed) },
                    "locations": location,
                    "properties": { "caseIndex": index, "findingId": finding.finding_id },
                }));
            }
            for check in &case.checks {
                if check.status != CheckStatus::Violated
                    || case
                        .findings
                        .iter()
                        .any(|f| f.property_id == check.property_id)
                {
                    continue;
                }
                rules.insert(check.property_id.as_str());
                results.push(json!({
                    "ruleId": check.property_id,
                    "level": "error",
                    "message": { "text": check.detail },
                    "locations": location,
                    "properties": { "caseIndex": index, "step": check.step },
                }));
            }
            if !matches!(case.status, CaseStatus::Held | CaseStatus::Violated) {
                notifications.push(json!({
                    "level": "error",
                    "message": { "text": case.summary() },
                    "locations": location,
                    "properties": { "caseIndex": index, "status": case.status },
                }));
            }
        }
        let rules: Vec<_> = rules.into_iter().map(|id| json!({ "id": id })).collect();
        let sarif = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": {
                    "name": "TokenScope",
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/Zerovant-Labs/tokenscope",
                    "rules": rules,
                } },
                "invocations": [{
                    "executionSuccessful":
                        matches!(self.conclusion, Conclusion::Held | Conclusion::Violated),
                    "toolExecutionNotifications": notifications,
                }],
                "results": results,
                "properties": {
                    "assessmentSha256": self.digest(),
                    "conclusion": self.conclusion,
                    "state": self.state,
                    "partial": self.partial,
                    "limitations": self.limitations,
                },
            }],
        });
        serde_json::to_string_pretty(&sarif).expect("sarif serialization is infallible") + "\n"
    }
}

fn ensure(holds: bool, field: &'static str, reason: &str) -> Result<(), ContractError> {
    if holds {
        Ok(())
    } else {
        Err(ContractError::Invalid {
            field,
            reason: reason.into(),
        })
    }
}

fn finished(mut case: AssessedCase) -> AssessedCase {
    case.status = case.derived_status();
    case
}

fn absent_case(id: &str, failure: Option<&BackendError>) -> Result<AssessedCase, ContractError> {
    Ok(finished(AssessedCase {
        case_id: Id::try_from(id)?,
        name: None,
        outcome: failure.map(|f| Outcome::of(f.outcome)),
        status: CaseStatus::Unfinished,
        reason: failure.map(|f| f.reason.clone()),
        checks: Vec::new(),
        evidence_gap: None,
        findings: Vec::new(),
    }))
}

fn ran_case(run: &RunRecord, evidence: &PropertyCatalogRun) -> Result<AssessedCase, ContractError> {
    let setup = run.outcome == OutcomeClass::SetupError;
    let mut checks = Vec::new();
    // A failed setup tested nothing, whatever a saved trace says.
    if let (false, Some(properties)) = (setup, evidence.properties.value()) {
        for entry in properties {
            for position in &entry.positions {
                let diagnostic = position.diagnostic();
                checks.push(AssessedCheck {
                    property_id: Id::try_from(entry.property.property_id.as_str())?,
                    definition_version: Id::try_from(entry.property.definition_version.as_str())?,
                    step: u32::try_from(position.step_index).map_err(|_| {
                        ContractError::Invalid {
                            field: "step",
                            reason: "the position is out of range".into(),
                        }
                    })?,
                    status: match position.outcome {
                        RequiredPropertyOutcome::Held => CheckStatus::Held,
                        RequiredPropertyOutcome::Violated { .. } => CheckStatus::Violated,
                        RequiredPropertyOutcome::Inapplicable { .. } if position.excluded => {
                            CheckStatus::Excluded
                        }
                        RequiredPropertyOutcome::Inapplicable { .. } => CheckStatus::Inapplicable,
                        RequiredPropertyOutcome::Missing => CheckStatus::Missing,
                        RequiredPropertyOutcome::Unknown { .. } => CheckStatus::Unknown,
                    },
                    code: Id::try_from(diagnostic.code)?,
                    detail: SafeText::sanitize(&diagnostic.message),
                });
            }
        }
    }
    Ok(finished(AssessedCase {
        case_id: Id::try_from(run.scenario_id.as_str())?,
        name: Some(SafeText::sanitize(&run.scenario.name)),
        outcome: Some(run_outcome(run)?),
        status: CaseStatus::Inconclusive,
        reason: run.setup_error.as_deref().map(SafeText::sanitize),
        checks,
        evidence_gap: evidence.evidence_gap,
        findings: run
            .findings
            .iter()
            .map(|f| {
                Ok(AssessedFinding {
                    finding_id: Id::try_from(f.id.as_str())?,
                    property_id: Id::try_from(f.invariant_id.as_str())?,
                    severity: f.severity,
                    expected: SafeText::sanitize(&f.expected),
                    observed: SafeText::sanitize(&f.observed),
                })
            })
            .collect::<Result<_, ContractError>>()?,
    }))
}

/// The EXEC-1 outcome of a v1 run. A violation keeps the execution outcome its trace shows.
fn run_outcome(run: &RunRecord) -> Result<Outcome, ContractError> {
    Ok(Outcome::of(match run.outcome {
        OutcomeClass::Pass => OutcomeKind::Executed,
        OutcomeClass::SetupError => OutcomeKind::SetupError,
        OutcomeClass::ExecutionFailure => OutcomeKind::ExecutionFailed,
        OutcomeClass::InvariantViolation | OutcomeClass::SuspectedVulnerability => {
            let trace = run.trace.as_ref().ok_or(ContractError::Invalid {
                field: "outcome",
                reason: "a violation has no trace, so its execution is unknown".into(),
            })?;
            let failed = trace.steps.iter().any(|step| {
                matches!(step.status, StepStatus::Failed { .. }) && !step.action.expects_rejection()
            });
            let execution = if failed {
                OutcomeKind::ExecutionFailed
            } else {
                OutcomeKind::Executed
            };
            return Ok(Outcome::of(execution).with_verdict(OutcomeKind::InvariantViolated));
        }
    }))
}

fn case_lines(case: &AssessedCase) -> impl Iterator<Item = String> + '_ {
    let checks = case
        .checks
        .iter()
        .map(|c| format!("[{}] {} {}", c.status.label(), c.property_id, c.detail));
    let findings = case.findings.iter().map(|f| {
        format!(
            "finding {} {} ({}): expected {}, observed {}",
            f.finding_id,
            f.property_id,
            wire(&f.severity),
            f.expected,
            f.observed
        )
    });
    checks.chain(findings)
}

/// The wire name of a unit variant.
fn wire<T: Serialize>(value: &T) -> String {
    canonical_json(value).trim_matches('"').to_string()
}

fn scenario_uri(id: &Id) -> String {
    let mut uri = String::from("scenarios/");
    for byte in id.as_str().bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            uri.push(byte as char);
        } else {
            write!(uri, "%{byte:02X}").unwrap();
        }
    }
    uri + ".json"
}
