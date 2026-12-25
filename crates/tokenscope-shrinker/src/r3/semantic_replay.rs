//! Minimization that keeps the identity of a finding.
//!
//! [`minimize`] shrinks a violating [`Scenario`] with [`shrink`](crate::shrink). A candidate is kept
//! only when the same [`Fingerprint`] replays on it and the control still holds the property. The
//! result is a [`Regression`]: the minimized case with the evidence of both sides.
//!
//! The caller runs the executions. A replay returns one [`AssessmentContext`] for each observation
//! of the scenario.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokenscope_adapter::r3::properties::{
    AssessmentContext, Check, EvidenceScope, Expr, PropertyDefinition, PropertyRef, ReasonCode,
    SecurityProperty, Value, Verdict,
};
use tokenscope_model::Scenario;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::OutcomeKind;
use tokenscope_model::r3::{ContractError, Digest, SafeText, canonical_json, parse_strict};
use tokenscope_scenarios::r3::campaign_v1::{CorpusOrigin, input_digest};

use crate::{ShrinkConfig, ShrinkError, shrink};

/// Schema identifier of a saved [`Regression`].
pub const REGRESSION_SCHEMA: &str = "tokenscope.regression.v1";
/// Version of [`REGRESSION_SCHEMA`].
pub const REGRESSION_VERSION: u16 = 1;
/// Longest saved regression in bytes.
pub const MAX_REGRESSION_BYTES: usize = 1024 * 1024;

/// What makes two violations the same finding. Concrete amounts are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    /// Property and the digest of its definition, which holds the expected relation.
    pub property: PropertyRef,
    /// Step of the observation.
    pub step: Option<SafeText>,
    /// How the execution ended.
    pub outcome: Evidence<OutcomeKind>,
    /// Why the property is violated.
    pub reason: ReasonCode,
    /// Failing part of the expression.
    pub at: Option<SafeText>,
    /// Observed relations: how the values that were read compare to each other and to the constants
    /// of the property.
    pub observed: Vec<String>,
}

impl Fingerprint {
    /// The fingerprint of one observation. `None` when it does not violate the property.
    pub fn of(property: &PropertyDefinition, context: &AssessmentContext) -> Option<Self> {
        let result = property.evaluate(context);
        let Verdict::Violated { reason } = result.verdict else {
            return None;
        };

        // (name, value, is a constant)
        let mut terms = Vec::new();
        if let Check::Expression { when, holds } = &property.check {
            for expr in when.iter().chain([holds]) {
                constants(expr, &mut terms);
            }
        }
        for read in &result.reads {
            if let Some(value) = read.value.value() {
                terms.push((read.field.to_string(), value.clone(), false));
            }
        }
        let mut observed = Vec::new();
        for (i, (left, a, constant)) in terms.iter().enumerate() {
            if let (Value::Boolean { value }, false) = (a, constant) {
                observed.push(format!("{left} is {value}"));
            }
            for (right, b, other) in &terms[i + 1..] {
                if *constant && *other {
                    continue;
                }
                let relation = match (a, b) {
                    (Value::Integer { value: x, unit }, Value::Integer { value: y, unit: u })
                        if unit == u =>
                    {
                        match x.0.cmp(&y.0) {
                            Ordering::Less => "<",
                            Ordering::Equal => "=",
                            Ordering::Greater => ">",
                        }
                    }
                    (Value::Key { .. }, Value::Key { .. })
                    | (Value::Digest { .. }, Value::Digest { .. }) => {
                        if a == b {
                            "="
                        } else {
                            "!="
                        }
                    }
                    _ => continue,
                };
                observed.push(format!("{left} {relation} {right}"));
            }
        }

        Some(Self {
            property: result.property,
            step: result.step,
            outcome: context.outcome.clone(),
            reason: reason.code,
            at: reason.at,
            observed,
        })
    }

    /// Finding identity, for [`CorpusEntry::finding_sha256`].
    ///
    /// [`CorpusEntry::finding_sha256`]: tokenscope_scenarios::r3::campaign_v1::CorpusEntry
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.regression.v1/finding", self)
    }
}

fn constants(expr: &Expr, out: &mut Vec<(String, Value, bool)>) {
    match expr {
        Expr::Const { value } => out.push((canonical_json(value), value.clone(), true)),
        Expr::Field { .. } => {}
        Expr::Arithmetic { left, right, .. }
        | Expr::Divide { left, right, .. }
        | Expr::Compare { left, right, .. } => {
            constants(left, out);
            constants(right, out);
        }
        Expr::All { args } | Expr::Any { args } => args.iter().for_each(|a| constants(a, out)),
        Expr::Not { arg } => constants(arg, out),
    }
}

/// The scope of a clean control: the property held, and no observation left it open or violated it.
fn clean(property: &PropertyDefinition, contexts: &[AssessmentContext]) -> Option<EvidenceScope> {
    let mut held = None;
    for context in contexts {
        match property.evaluate(context).verdict {
            Verdict::Held => held = held.or(Some(&context.scope)),
            Verdict::NotApplicable { .. } => {}
            _ => return None,
        }
    }
    held.cloned()
}

/// Why there is no regression.
#[derive(Debug, Error)]
pub enum ReplayError {
    /// The original case violates nothing. The verdicts say whether it held or was not decided.
    #[error("the original case does not violate the property")]
    NoFinding(Vec<Verdict>),
    /// The control did not hold the property.
    #[error("the control does not hold the property")]
    ControlNotClean,
    /// The saved finding did not occur.
    #[error("the saved finding does not reproduce")]
    NotReproduced,
    /// Reduction failed.
    #[error(transparent)]
    Shrink(#[from] ShrinkError),
    /// The saved record is refused.
    #[error(transparent)]
    Record(#[from] ContractError),
}

/// A minimized case with its finding and control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Regression {
    /// [`REGRESSION_SCHEMA`].
    pub schema: String,
    /// [`REGRESSION_VERSION`].
    pub schema_version: u16,
    /// What must reproduce.
    pub fingerprint: Fingerprint,
    /// Where the original case came from, with its seed namespace.
    pub origin: CorpusOrigin,
    /// [`input_digest`] of the original case.
    pub original_input_sha256: Digest,
    /// [`input_digest`] of the minimized case.
    pub input_sha256: Digest,
    /// The minimized case. It keeps the seed of the original.
    pub minimized: Scenario,
    /// Target, runtime and observation that showed the finding.
    pub failing: EvidenceScope,
    /// Target, runtime and observation that held the property on the same case.
    pub control: EvidenceScope,
    /// Candidates evaluated.
    pub attempts: usize,
    /// Candidates accepted.
    pub accepted: usize,
    /// Candidates refused because they violated the property in another way.
    pub diverged: usize,
    /// Whether the attempt budget ran out before a fixpoint.
    pub budget_exhausted: bool,
}

impl Regression {
    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// Read a saved regression. It is untrusted until [`Regression::replay`] succeeds.
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let record: Self = parse_strict(
            text,
            MAX_REGRESSION_BYTES,
            REGRESSION_SCHEMA,
            REGRESSION_VERSION,
        )?;
        let invalid = |field, reason: &str| ContractError::Invalid {
            field,
            reason: reason.into(),
        };
        record
            .minimized
            .validate()
            .map_err(|e| invalid("minimized", &e.to_string()))?;
        if input_digest(&record.minimized) != record.input_sha256 {
            return Err(invalid("input_sha256", "does not match the minimized case"));
        }
        Ok(record)
    }

    /// Run the minimized case again. Returns the scopes of the finding and of the control.
    pub fn replay(
        &self,
        property: &PropertyDefinition,
        mut failing: impl FnMut(&Scenario) -> Vec<AssessmentContext>,
        mut control: impl FnMut(&Scenario) -> Vec<AssessmentContext>,
    ) -> Result<(EvidenceScope, EvidenceScope), ReplayError> {
        let found = failing(&self.minimized)
            .into_iter()
            .find(|c| Fingerprint::of(property, c).as_ref() == Some(&self.fingerprint))
            .ok_or(ReplayError::NotReproduced)?;
        let held =
            clean(property, &control(&self.minimized)).ok_or(ReplayError::ControlNotClean)?;
        Ok((found.scope, held))
    }
}

/// Reduce `original` while its first violation of `property` stays the same finding and the control
/// stays clean.
pub fn minimize(
    original: &Scenario,
    origin: CorpusOrigin,
    property: &PropertyDefinition,
    config: ShrinkConfig,
    mut failing: impl FnMut(&Scenario) -> Vec<AssessmentContext>,
    mut control: impl FnMut(&Scenario) -> Vec<AssessmentContext>,
) -> Result<Regression, ReplayError> {
    original.validate().map_err(ShrinkError::from)?;
    let contexts = failing(original);
    let fingerprint = contexts
        .iter()
        .find_map(|c| Fingerprint::of(property, c))
        .ok_or_else(|| {
            let verdicts = contexts.iter().map(|c| property.evaluate(c).verdict);
            ReplayError::NoFinding(verdicts.collect())
        })?;
    if clean(property, &control(original)).is_none() {
        return Err(ReplayError::ControlNotClean);
    }

    let mut diverged = 0;
    let report = shrink(original, config, |candidate| {
        let found: Vec<_> = failing(candidate)
            .iter()
            .filter_map(|c| Fingerprint::of(property, c))
            .collect();
        if !found.contains(&fingerprint) {
            diverged += usize::from(!found.is_empty());
            return false;
        }
        clean(property, &control(candidate)).is_some()
    })?;

    let mut regression = Regression {
        schema: REGRESSION_SCHEMA.into(),
        schema_version: REGRESSION_VERSION,
        fingerprint,
        origin,
        original_input_sha256: input_digest(original),
        input_sha256: input_digest(&report.minimized),
        minimized: report.minimized,
        // Replaced by the scopes of the final replay.
        failing: contexts[0].scope.clone(),
        control: contexts[0].scope.clone(),
        attempts: report.attempts,
        accepted: report.accepted,
        diverged,
        budget_exhausted: report.budget_exhausted,
    };
    (regression.failing, regression.control) = regression.replay(property, failing, control)?;
    Ok(regression)
}
