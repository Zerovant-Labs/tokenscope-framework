//! What protocol packs established about their targets, in machine and human form.
//!
//! The report selects each pack through the PACK-1 registry and evaluates nothing again. Results are
//! grouped by pack version, fixture, model and the limits of the target. Every planned property gets
//! one observation per case, so an absent result is counted and never passes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::Serialize;
use tokenscope_adapter::r3::pack_registry::{
    FixtureRef, ModelIdentity, PackRegistry, PackTarget, Requirement,
};
use tokenscope_adapter::r3::properties::{
    ConfidenceLevel, FieldRead, ObservedState, PropertyRef, PropertyResult, Reason, ReasonCode,
    Value, Verdict,
};
use tokenscope_model::r3::execution_v2::EvidenceRef;
use tokenscope_model::r3::{Digest, Id, SafeText, canonical_json};

use crate::{markdown_code, markdown_text};

/// Schema identifier of [`PackReport`].
pub const PACK_REPORT_SCHEMA: &str = "tokenscope.pack-report.v1";

/// One case: what was asked of a pack and what its reference model found.
#[derive(Debug, Clone)]
pub struct PackCase {
    /// Unique in one report.
    pub case_id: Id,
    /// The target. The registry plans it.
    pub target: PackTarget,
    /// Fixture of the pack that the case started from. Not read when the target is refused.
    pub fixture: Id,
    /// Results of [`compare`](tokenscope_adapter::r3::pack_registry::ReferenceModel::compare).
    pub results: Vec<PropertyResult>,
    /// The saved artifact that holds what was observed.
    pub evidence: EvidenceRef,
}

/// Why cases cannot be reported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("case {case_id}: {message}")]
pub struct PackReportError {
    /// The case.
    pub case_id: Id,
    /// What is wrong with it.
    pub message: String,
}

/// Verdicts by kind. No kind is folded into another.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct VerdictCounts {
    /// Held.
    pub held: u64,
    /// Violated.
    pub violated: u64,
    /// Not about the case.
    pub not_applicable: u64,
    /// A needed observation does not exist.
    pub missing_evidence: u64,
    /// The backend, build or model cannot decide it.
    pub unsupported: u64,
    /// Nothing was tested.
    pub setup_error: u64,
}

impl VerdictCounts {
    fn add(&mut self, verdict: &Verdict) {
        *match verdict {
            Verdict::Held => &mut self.held,
            Verdict::Violated { .. } => &mut self.violated,
            Verdict::NotApplicable { .. } => &mut self.not_applicable,
            Verdict::MissingEvidence { .. } => &mut self.missing_evidence,
            Verdict::Unsupported { .. } => &mut self.unsupported,
            Verdict::SetupError { .. } => &mut self.setup_error,
        } += 1;
    }

    fn line(&self) -> String {
        format!(
            "held {}, violated {}, not applicable {}, missing evidence {}, unsupported {}, setup error {}",
            self.held,
            self.violated,
            self.not_applicable,
            self.missing_evidence,
            self.unsupported,
            self.setup_error
        )
    }
}

/// What one case found for one property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    /// Case.
    pub case_id: Id,
    /// Saved artifact.
    pub evidence: EvidenceRef,
    /// Verdict.
    pub verdict: Verdict,
    /// The model's confidence. Null unless the verdict is held or violated.
    pub confidence: Option<ConfidenceLevel>,
    /// Observed values.
    pub reads: Vec<FieldRead>,
    /// What the verdict does not establish.
    pub limitations: Vec<SafeText>,
}

/// One property of a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyRow {
    /// Definition.
    pub property: PropertyRef,
    /// Expectation.
    pub title: SafeText,
    /// Verdicts of the observations.
    pub counts: VerdictCounts,
    /// One per case, sorted by case.
    pub observations: Vec<Observation>,
}

/// Cases that share a pack version, fixture, model and limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackGroup {
    /// Registered pack.
    pub pack: Requirement,
    /// Digest of its descriptor.
    pub descriptor_sha256: Digest,
    /// Starting fixture.
    pub fixture: FixtureRef,
    /// Reference model and its assumptions.
    pub model: ModelIdentity,
    /// Pack and target limits.
    pub limits: Vec<SafeText>,
    /// Sum of the rows.
    pub counts: VerdictCounts,
    /// Every property of the pack.
    pub properties: Vec<PropertyRow>,
}

/// A target that the registry refused to plan. Nothing was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    /// Case.
    pub case_id: Id,
    /// Requested pack.
    pub pack: Requirement,
    /// Stable code of the [`PackError`](tokenscope_adapter::r3::pack_registry::PackError).
    pub code: &'static str,
    /// Cause.
    pub detail: SafeText,
    /// Saved artifact.
    pub evidence: EvidenceRef,
}

/// The report. Its bytes do not depend on the order of the cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackReport {
    /// [`PACK_REPORT_SCHEMA`].
    pub schema: &'static str,
    /// Sorted by pack, then digest of fixture, model and limits.
    pub groups: Vec<PackGroup>,
    /// Sorted by case.
    pub refused: Vec<Refusal>,
}

impl PackReport {
    /// Plan every case through `registry` and group what the models found.
    ///
    /// Refuses a repeated case or result, an unknown fixture, a result of another property
    /// definition, and results for a target that the registry refuses.
    pub fn compose(registry: &PackRegistry, cases: &[PackCase]) -> Result<Self, PackReportError> {
        let mut ordered: Vec<&PackCase> = cases.iter().collect();
        ordered.sort_by(|a, b| a.case_id.cmp(&b.case_id));
        let mut seen = BTreeSet::new();
        let mut groups = BTreeMap::<String, PackGroup>::new();
        let mut refused = Vec::new();
        for case in ordered {
            let fail = |message: String| PackReportError {
                case_id: case.case_id.clone(),
                message,
            };
            if !seen.insert(&case.case_id) {
                return Err(fail("the case is repeated".into()));
            }
            let planned = registry
                .resolve(&case.target.pack)
                .and_then(|pack| Ok((pack, pack.validate(&case.target)?)));
            let (pack, plan) = match planned {
                Ok(planned) => planned,
                Err(error) => {
                    if !case.results.is_empty() {
                        return Err(fail(format!("results for a refused target: {error}")));
                    }
                    refused.push(Refusal {
                        case_id: case.case_id.clone(),
                        pack: case.target.pack.clone(),
                        code: error.code(),
                        detail: SafeText::sanitize(&error.to_string()),
                        evidence: case.evidence.clone(),
                    });
                    continue;
                }
            };
            let fixture = plan
                .fixtures
                .iter()
                .find(|f| f.id == case.fixture)
                .ok_or_else(|| fail(format!("the pack has no fixture {}", case.fixture)))?;
            // A model returns one result per property, so this names every definition.
            let definitions: Vec<PropertyRef> = pack
                .reference_model()
                .compare(&Default::default(), &ObservedState::default())
                .into_iter()
                .map(|r| r.property)
                .collect();
            let mut found = BTreeMap::new();
            for result in &case.results {
                let id = &result.property.id;
                if !definitions.contains(&result.property) {
                    return Err(fail(format!("the pack does not define this {id}")));
                }
                if found.insert(id, result).is_some() {
                    return Err(fail(format!("{id} has two results")));
                }
            }
            let key = canonical_json(&(
                &plan.pack,
                &plan.descriptor_sha256,
                fixture,
                &plan.model,
                &plan.limits,
            ));
            let group = match groups.entry(key) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let properties = plan
                        .properties
                        .iter()
                        .map(|p| {
                            let property = definitions
                                .iter()
                                .find(|d| d.id == p.id && d.version == p.version)
                                .ok_or_else(|| fail(format!("the model omits {}", p.id)))?;
                            Ok(PropertyRow {
                                property: property.clone(),
                                title: p.title.clone(),
                                counts: VerdictCounts::default(),
                                observations: Vec::new(),
                            })
                        })
                        .collect::<Result<_, PackReportError>>()?;
                    entry.insert(PackGroup {
                        pack: plan.pack.clone(),
                        descriptor_sha256: plan.descriptor_sha256.clone(),
                        fixture: fixture.clone(),
                        model: plan.model.clone(),
                        limits: plan.limits.clone(),
                        counts: VerdictCounts::default(),
                        properties,
                    })
                }
            };
            // The rows were built from a plan with the same descriptor, in the same order.
            for (row, planned) in group.properties.iter_mut().zip(&plan.properties) {
                let result = found.get(&planned.id);
                // What the backend cannot decide stays undecided, whatever a model compared.
                let verdict = planned
                    .undecided
                    .clone()
                    .or_else(|| result.map(|r| r.verdict.clone()))
                    .unwrap_or_else(|| Verdict::MissingEvidence {
                        reason: Reason::new(
                            ReasonCode::NotObserved,
                            "the case has no result",
                            None,
                        ),
                    });
                let mut limitations = planned.limitations.clone();
                for limitation in result.iter().flat_map(|r| &r.limitations) {
                    if !limitations.contains(limitation) {
                        limitations.push(limitation.clone());
                    }
                }
                let confidence = result
                    .and_then(|r| r.confidence)
                    .filter(|_| verdict.is_decided());
                row.counts.add(&verdict);
                group.counts.add(&verdict);
                row.observations.push(Observation {
                    case_id: case.case_id.clone(),
                    evidence: case.evidence.clone(),
                    verdict,
                    confidence,
                    reads: result.map(|r| r.reads.clone()).unwrap_or_default(),
                    limitations,
                });
            }
        }
        Ok(Self {
            schema: PACK_REPORT_SCHEMA,
            groups: groups.into_values().collect(),
            refused,
        })
    }

    /// The machine report.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// The human report, with the same counts, limits and evidence links.
    pub fn to_markdown(&self) -> String {
        let mut out = String::from("# Protocol pack report\n");
        let link = |e: &EvidenceRef| {
            format!(
                "evidence {} {}",
                markdown_code(e.id.as_str()),
                markdown_code(&e.sha256.to_string())
            )
        };
        for group in &self.groups {
            let _ = write!(
                out,
                "\n## {} {}\n\n- Descriptor: {}\n- Fixture: {} {}\n- Model: {} {}\n- Totals: {}\n",
                markdown_text(group.pack.id.as_str()),
                group.pack.version,
                markdown_code(&group.descriptor_sha256.to_string()),
                markdown_code(group.fixture.id.as_str()),
                markdown_code(&group.fixture.sha256.to_string()),
                markdown_code(group.model.id.as_str()),
                group.model.version,
                group.counts.line(),
            );
            for (heading, lines) in [
                ("Model assumptions (not checked)", &group.model.assumptions),
                ("Limits", &group.limits),
            ] {
                let _ = write!(out, "\n{heading}:\n\n");
                for line in lines {
                    let _ = writeln!(out, "- {}", markdown_text(line.as_str()));
                }
            }
            for row in &group.properties {
                let _ = write!(
                    out,
                    "\n### {}: {}\n\n{}\n\n",
                    markdown_text(row.property.id.as_str()),
                    markdown_text(row.title.as_str()),
                    row.counts.line(),
                );
                for seen in &row.observations {
                    let _ = write!(
                        out,
                        "- {}: {}",
                        markdown_code(seen.case_id.as_str()),
                        described(&seen.verdict)
                    );
                    if let Some(level) = seen.confidence {
                        let level = format!("{level:?}").to_lowercase();
                        let _ = write!(out, "; confidence {level}");
                    }
                    for read in &seen.reads {
                        let value = match read.value.value() {
                            Some(Value::Integer { value, unit }) => format!("{} {unit}", value.0),
                            Some(Value::Boolean { value }) => value.to_string(),
                            Some(Value::Key { value }) => value.to_string(),
                            Some(Value::Digest { value }) => value.to_string(),
                            None => "not observed".into(),
                        };
                        let _ = write!(
                            out,
                            "; {} = {}",
                            markdown_text(read.field.as_str()),
                            markdown_text(&value)
                        );
                    }
                    for limitation in &seen.limitations {
                        let _ = write!(out, "; limit: {}", markdown_text(limitation.as_str()));
                    }
                    let _ = writeln!(out, "; {}", link(&seen.evidence));
                }
            }
        }
        if !self.refused.is_empty() {
            out.push_str("\n## Refused targets\n\nNothing was checked for these cases.\n\n");
            for refusal in &self.refused {
                let _ = writeln!(
                    out,
                    "- {}: {} {}, {}: {}; {}",
                    markdown_code(refusal.case_id.as_str()),
                    markdown_text(refusal.pack.id.as_str()),
                    refusal.pack.version,
                    refusal.code,
                    markdown_text(refusal.detail.as_str()),
                    link(&refusal.evidence),
                );
            }
        }
        out
    }
}

fn described(verdict: &Verdict) -> String {
    let (label, reason) = match verdict {
        Verdict::Held => return "held".into(),
        Verdict::Violated { reason } => ("violated", reason),
        Verdict::NotApplicable { reason } => ("not applicable", reason),
        Verdict::MissingEvidence { reason } => ("missing evidence", reason),
        Verdict::Unsupported { reason } => ("unsupported", reason),
        Verdict::SetupError { reason } => ("setup error", reason),
    };
    format!("{label} ({})", markdown_text(reason.detail.as_str()))
}
