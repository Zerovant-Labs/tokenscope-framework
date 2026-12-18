//! Declarative checks over generic SBF observations.
//!
//! A [`CheckSpec`] states an accounting expectation about a step of a [`GenericBatchSpec`]
//! (for example "the amount the maker receives equals the amount recorded in the offer") or
//! requires that a step succeeds. Checks are evaluated only against values observed from real
//! account state after real SVM execution; a failed check yields a [`CheckFinding`].
//!
//! [`GenericBatchSpec`]: crate::GenericBatchSpec

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tokenscope_model::compatibility_profile::{PropertyIdentity, PropertyProducer};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::{ModelError, RequiredPropertyOutcome};

use crate::generic_sbf::{SbfCallObservation, SbfCallSpec};

/// Source location a finding points to (for SARIF and code-scanning annotations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckLocation {
    /// Repository-relative file path.
    pub uri: String,
    /// 1-based line number.
    #[serde(default = "default_line")]
    pub line: u32,
}

fn default_line() -> u32 {
    1
}

/// One observed quantity: a value flow of an account in a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuantitySpec {
    /// Account label.
    pub account: String,
    /// Value-flow kind: `balance`, `fee`, `liability`, `reserve`, `shares` or `supply`.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// `delta` (after - before), `before` or `after`.
    #[serde(default = "default_measure")]
    pub measure: String,
    /// Multiply the measured value by -1 (for outflows).
    #[serde(default)]
    pub negate: bool,
}

fn default_kind() -> String {
    "balance".to_string()
}

fn default_measure() -> String {
    "delta".to_string()
}

/// A declarative check evaluated on the steps whose `fn_name` matches [`CheckSpec::step`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSpec {
    /// Stable rule identifier (e.g. `ESCROW-RECEIVED-001`).
    pub id: String,
    /// One-line description of the expectation.
    pub title: String,
    /// `error`, `warning` or `note`.
    #[serde(default = "default_severity")]
    pub severity: String,
    /// Step `fn_name` the check applies to; every step when omitted.
    #[serde(default)]
    pub step: Option<String>,
    /// Require that the step does not revert.
    #[serde(default)]
    pub must_succeed: bool,
    /// Left-hand quantity of a comparison.
    #[serde(default)]
    pub left: Option<QuantitySpec>,
    /// Right-hand quantity of a comparison.
    #[serde(default)]
    pub right: Option<QuantitySpec>,
    /// Comparison operator: `eq`, `le` or `ge` (left OP right).
    #[serde(default = "default_op")]
    pub op: String,
    /// Source location to attach to findings.
    #[serde(default)]
    pub location: Option<CheckLocation>,
}

fn default_severity() -> String {
    "error".to_string()
}

fn default_op() -> String {
    "eq".to_string()
}

/// A failed check on one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    /// Rule identifier.
    pub rule_id: String,
    /// Rule title.
    pub title: String,
    /// Severity (`error`, `warning`, `note`).
    pub severity: String,
    /// Index of the step in the batch.
    pub step_index: usize,
    /// Step `fn_name`, if any.
    pub step: Option<String>,
    /// Human-readable observation.
    pub message: String,
    /// Source location, if the check declared one.
    pub location: Option<CheckLocation>,
}

fn measure(obs: &SbfCallObservation, q: &QuantitySpec) -> Result<i128, String> {
    // A confidential account's balance is not observable. Without this guard the missing
    // `balance` flow would read as "nothing changed" and a check could hold on no evidence.
    if q.kind == "balance"
        && obs.value_flows.iter().any(|f| {
            f.account == q.account && f.kind == tokenscope_model::UNOBSERVABLE_BALANCE_KIND
        })
    {
        return Err(format!(
            "the amount of `{}` is not observable (confidential balance)",
            q.account
        ));
    }
    let flow = obs
        .value_flows
        .iter()
        .find(|f| f.account == q.account && f.kind == q.kind);
    let value = match (flow, q.measure.as_str()) {
        (Some(f), "delta") => f.delta,
        (Some(f), "before") => f.before,
        (Some(f), "after") => f.after,
        // No recorded flow of this kind means nothing changed (e.g. a reverted step).
        (None, "delta") => 0,
        (None, other) => {
            return Err(format!(
                "no `{}` value observed for `{}` (measure `{other}`)",
                q.kind, q.account
            ));
        }
        (Some(_), other) => return Err(format!("unknown measure `{other}`")),
    };
    if q.negate {
        value
            .checked_neg()
            .ok_or_else(|| "negated quantity is outside signed 128-bit range".into())
    } else {
        Ok(value)
    }
}

fn describe(q: &QuantitySpec) -> String {
    let sign = if q.negate { "-" } else { "" };
    format!("{sign}{}.{}.{}", q.account, q.kind, q.measure)
}

/// PROPERTY-1 v1 batch ledger for a specific canonical spec and observation sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchPropertyEvidence {
    /// PROPERTY-1 contract version.
    pub schema_version: u32,
    /// Target from the spec and result.
    pub target_id: String,
    /// SHA-256 of the canonical typed spec JSON.
    pub spec_sha256: String,
    /// SHA-256 of the canonical ordered observations JSON.
    pub observations_sha256: String,
    /// Evidence ordered by check and call position.
    pub records: Vec<BatchPropertyRecord>,
}

/// An evaluation within the batch-check namespace. A CheckSpec is an expectation,
/// and supplies no required-profile denominator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchPropertyRecord {
    /// Exact batch definition identity.
    pub property: PropertyIdentity,
    /// Position in the saved call sequence.
    pub step_index: usize,
    /// Selector/status/quantity expectation.
    pub expected: CheckSpec,
    /// Availability of the paired observation.
    pub observation: Evidence<()>,
    /// Producer's reason for applicability when established.
    pub applicability_reason: Evidence<String>,
    /// Recorded result.
    pub outcome: RequiredPropertyOutcome,
    /// Signed measured operands when the comparison ran, in decimal.
    pub operands: Evidence<[String; 2]>,
}

struct CheckResult {
    outcome: RequiredPropertyOutcome,
    operands: Evidence<[String; 2]>,
    finding: Option<String>,
}

fn check_result(
    check: &CheckSpec,
    call: &SbfCallSpec,
    obs: &SbfCallObservation,
    index: usize,
) -> CheckResult {
    use RequiredPropertyOutcome::{Held, Inapplicable, Unknown, Violated};
    let step = call.fn_name.as_deref().unwrap_or("call");
    let result = |outcome, finding| CheckResult {
        outcome,
        finding,
        operands: Evidence::Absent,
    };
    if check
        .step
        .as_ref()
        .is_some_and(|step| call.fn_name.as_ref() != Some(step))
    {
        return result(
            Inapplicable {
                reason: Some("call_selector_mismatch".into()),
            },
            None,
        );
    }
    if check.must_succeed && obs.status != "ok" {
        let message = format!("step {index} `{step}` reverted: {}", obs.revert_reason);
        return result(
            Violated {
                observed: message.clone(),
            },
            Some(message),
        );
    }
    let (Some(left), Some(right)) = (&check.left, &check.right) else {
        return if check.must_succeed && check.left.is_none() && check.right.is_none() {
            result(Held, None)
        } else {
            result(
                Unknown {
                    reason: "comparison_expectation_incomplete".into(),
                },
                None,
            )
        };
    };
    let (left_value, right_value) = match (measure(obs, left), measure(obs, right)) {
        (Ok(left), Ok(right)) => (left, right),
        (Err(error), _) | (_, Err(error)) => {
            let message = format!("step {index}: cannot evaluate: {error}");
            return CheckResult {
                outcome: Unknown {
                    reason: message.clone(),
                },
                finding: Some(message),
                operands: Evidence::Unavailable,
            };
        }
    };
    let (op, held) = match check.op.as_str() {
        "le" => ("<=", left_value <= right_value),
        "ge" => (">=", left_value >= right_value),
        _ => ("==", left_value == right_value),
    };
    let operands = Evidence::observed([left_value.to_string(), right_value.to_string()]);
    if held {
        return CheckResult {
            outcome: Held,
            operands,
            finding: None,
        };
    }
    let sign = if left_value < right_value { "-" } else { "" };
    let magnitude = left_value.abs_diff(right_value);
    let message = format!(
        "step {index} `{step}`: expected {} {op} {}, observed {left_value} vs {right_value} (difference {sign}{magnitude})",
        describe(left),
        describe(right),
    );
    CheckResult {
        outcome: Violated {
            observed: message.clone(),
        },
        operands,
        finding: Some(message),
    }
}

/// Evaluate saved observations against the exact supplied typed batch spec, without
/// executing its calls. Legacy findings are not used to infer successful checks.
pub fn evaluate_batch_evidence(
    spec: &crate::GenericBatchSpec,
    output: &crate::GenericBatchOutput,
) -> Result<BatchPropertyEvidence, ModelError> {
    let mut ids = BTreeSet::new();
    if spec.config.target_id.trim().is_empty()
        || spec.config.target_id != output.target_id
        || output.steps.len() > spec.calls.len()
        || output
            .steps
            .iter()
            .any(|step| !matches!(step.status.as_str(), "ok" | "reverted"))
        || spec
            .checks
            .iter()
            .any(|check| check.id.trim().is_empty() || !ids.insert(&check.id))
    {
        return Err(ModelError::Malformed(
            "batch target, call positions or check identities do not resolve".into(),
        ));
    }
    let digest = |bytes: Result<Vec<u8>, serde_json::Error>| {
        bytes
            .map(|bytes| tokenscope_executor::sha256_hex(&bytes))
            .map_err(|error| ModelError::Malformed(error.to_string()))
    };
    let spec_sha256 = digest(serde_json::to_vec(spec))?;
    let observations_sha256 = digest(serde_json::to_vec(&output.steps))?;
    let mut records = Vec::new();
    for check in &spec.checks {
        for (step_index, call) in spec.calls.iter().enumerate() {
            let paired = output.steps.get(step_index);
            let (outcome, operands) = paired.map_or(
                (RequiredPropertyOutcome::Missing, Evidence::Unavailable),
                |step| {
                    let result = check_result(check, call, step, step_index);
                    (result.outcome, result.operands)
                },
            );
            let applicability_reason = match &outcome {
                RequiredPropertyOutcome::Held | RequiredPropertyOutcome::Violated { .. } => {
                    Evidence::observed("paired_call_matches_selector".into())
                }
                RequiredPropertyOutcome::Inapplicable { reason } => {
                    Evidence::optional(reason.clone(), Evidence::Unknown)
                }
                _ => Evidence::Unknown,
            };
            records.push(BatchPropertyRecord {
                property: PropertyIdentity {
                    producer_namespace: PropertyProducer::BatchCheck,
                    property_id: check.id.clone(),
                    definition_version: format!("batch-spec/{spec_sha256}"),
                },
                step_index,
                expected: check.clone(),
                outcome,
                applicability_reason,
                operands,
                observation: Evidence::optional(paired.map(|_| ()), Evidence::Missing),
            });
        }
    }
    Ok(BatchPropertyEvidence {
        schema_version: 1,
        target_id: output.target_id.clone(),
        spec_sha256,
        observations_sha256,
        records,
    })
}

/// Evaluate `checks` against the executed `calls` and their observations.
pub fn evaluate_checks(
    checks: &[CheckSpec],
    calls: &[SbfCallSpec],
    steps: &[SbfCallObservation],
) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    for check in checks {
        for (index, (call, obs)) in calls.iter().zip(steps).enumerate() {
            if let Some(message) = check_result(check, call, obs, index).finding {
                findings.push(CheckFinding {
                    rule_id: check.id.clone(),
                    title: check.title.clone(),
                    severity: check.severity.clone(),
                    step_index: index,
                    step: call.fn_name.clone(),
                    message,
                    location: check.location.clone(),
                });
            }
        }
    }
    findings
}

/// Render findings as an OASIS SARIF 2.1.0 log. `spec_uri` is used as the location of findings
/// whose check declared none.
pub fn findings_to_sarif(findings: &[CheckFinding], spec_uri: &str) -> serde_json::Value {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for f in findings {
        if !seen.contains(&f.rule_id.as_str()) {
            seen.push(&f.rule_id);
            rules.push(serde_json::json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.title },
                "properties": { "tags": ["security", "solana", "token-2022"] }
            }));
        }
    }
    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let (uri, line) = f
                .location
                .as_ref()
                .map_or((spec_uri.to_string(), 1), |l| (l.uri.clone(), l.line));
            let level = match f.severity.as_str() {
                "warning" | "note" => f.severity.as_str(),
                _ => "error",
            };
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.message) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": line }
                    }
                }]
            })
        })
        .collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "TokenScope",
                "informationUri": "https://github.com/integral-830/tokenscope",
                "rules": rules
            }},
            "results": results
        }]
    })
}
