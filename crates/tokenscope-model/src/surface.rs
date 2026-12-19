//! Stable machine-readable and human-readable views for consumers such as a CLI or TUI.
//!
//! Each JSON document is one object with `schema` (the identifier), `schema_version` and the
//! payload fields. A consumer checks both before reading. Fields may be added within a version;
//! removing or changing one raises the version. Text is for people and is not a stable format.
//! Control characters in labels and details are escaped in text, so a label cannot forge a line.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::economic::{Assurance, CheckOutcome, EconomicModelDeclaration, ModelCheck, ModelOrigin};
use crate::invocation_graph::{InvocationGraph, InvocationOutcome, PrivilegeEvidence};
use crate::runtime_comparison::{CrossRuntimeComparison, compare_outcomes};
use crate::runtime_identity::RuntimeIdentity;

/// Schema identifier of [`invocation_graph_json`].
pub const INVOCATION_GRAPH_SCHEMA: &str = "tokenscope.invocation-graph";
/// Schema identifier of [`EconomicReport::to_json`].
pub const ECONOMIC_CHECKS_SCHEMA: &str = "tokenscope.economic-checks";
/// Schema identifier of [`RuntimeComparisonReport::to_json`].
pub const RUNTIME_COMPARISON_SCHEMA: &str = "tokenscope.runtime-comparison";
/// Version of the three schemas above.
pub const SURFACE_VERSION: u32 = 1;

/// Build the envelope: the payload object with `schema` and `schema_version` added.
pub fn envelope(schema: &str, version: u32, mut payload: Value) -> String {
    let object = payload
        .as_object_mut()
        .expect("a surface payload is a JSON object");
    object.insert("schema".into(), schema.into());
    object.insert("schema_version".into(), version.into());
    payload.to_string()
}

/// `text` with control characters escaped.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// JSON view of an invocation graph.
pub fn invocation_graph_json(graph: &InvocationGraph) -> String {
    envelope(
        INVOCATION_GRAPH_SCHEMA,
        SURFACE_VERSION,
        json!({
            "nodes": graph.nodes,
            "edges": graph.edges,
            "unresolved": graph.unresolved,
            "max_depth": graph.max_depth,
            "dropped": graph.dropped,
            "dependencies": graph.dependencies,
            "fully_resolved": graph.is_fully_resolved(),
            "privilege_fully_observed": graph.privilege_fully_observed(),
        }),
    )
}

/// Text view of an invocation graph: one line per invocation, indented by depth, in observed order.
pub fn render_invocation_graph(graph: &InvocationGraph) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Invocations: {} (max depth {}, dropped {})",
        graph.nodes.len(),
        graph.max_depth,
        graph.dropped
    );
    for node in &graph.nodes {
        let indent = "  ".repeat(node.depth.clamp(1, 16) as usize);
        let outcome = match node.outcome {
            InvocationOutcome::Succeeded => "succeeded",
            InvocationOutcome::NotSucceeded => "not succeeded",
        };
        let privilege = match &node.privilege {
            PrivilegeEvidence::Observed { signers, writable } => format!(
                "signers [{}], writable [{}]",
                printable(&signers.join(", ")),
                printable(&writable.join(", "))
            ),
            PrivilegeEvidence::Unobserved { reason } => {
                format!("privilege not observed: {}", printable(reason))
            }
        };
        let caller = if graph.unresolved.iter().any(|u| u.child == node.index) {
            "; caller not established"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{indent}{} {} [{outcome}]; {privilege}{caller}",
            node.index,
            printable(&node.program_label)
        );
    }
    out
}

/// The result of evaluating a declared economic model: the declaration's identity and assurance,
/// and the checks a caller ran with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicReport<'a> {
    /// The declaration the checks were run against.
    pub declaration: &'a EconomicModelDeclaration,
    /// The checks, in the caller's order.
    pub checks: &'a [ModelCheck],
}

impl EconomicReport<'_> {
    fn origin(&self) -> (&'static str, Option<&str>) {
        match &self.declaration.origin {
            ModelOrigin::Synthetic => ("synthetic", None),
            ModelOrigin::CustomerSupplied { source_ref } => {
                ("customer_supplied", source_ref.as_deref())
            }
        }
    }

    fn assurance(&self) -> (&'static str, Option<&'static str>) {
        match self.declaration.assurance() {
            Assurance::SyntheticControlOnly => ("synthetic_control_only", None),
            Assurance::DeclaredFromSuppliedModel => ("declared_from_supplied_model", None),
            Assurance::Blocked { reason } => ("blocked", Some(reason)),
        }
    }

    /// `violated` if any check is, else `unavailable` if any is or there is none, else `held`.
    /// Blocked assurance is always `unavailable` or `violated`, never `held`.
    pub fn overall(&self) -> &'static str {
        let any = |f: fn(&CheckOutcome) -> bool| self.checks.iter().any(|c| f(&c.outcome));
        if any(|o| matches!(o, CheckOutcome::Violated { .. })) {
            "violated"
        } else if self.checks.is_empty()
            || any(|o| matches!(o, CheckOutcome::Unavailable { .. }))
            || self.assurance().0 == "blocked"
        {
            "unavailable"
        } else {
            "held"
        }
    }

    /// JSON view.
    pub fn to_json(&self) -> String {
        let checks: Vec<Value> = self
            .checks
            .iter()
            .map(|c| {
                let (status, detail) = outcome(&c.outcome);
                json!({ "id": c.kind.id(), "status": status, "detail": detail })
            })
            .collect();
        let (origin, source_ref) = self.origin();
        let (assurance, blocked_reason) = self.assurance();
        envelope(
            ECONOMIC_CHECKS_SCHEMA,
            SURFACE_VERSION,
            json!({
                "model_id": self.declaration.model_id,
                "model_version": self.declaration.version,
                "origin": origin,
                "source_ref": source_ref,
                "assurance": assurance,
                "blocked_reason": blocked_reason,
                "overall": self.overall(),
                "checks": checks,
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let (assurance, blocked_reason) = self.assurance();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Economic model {} v{}: {} (assurance: {assurance}{})",
            printable(&self.declaration.model_id),
            printable(&self.declaration.version),
            self.overall(),
            blocked_reason.map(|r| format!(", {r}")).unwrap_or_default()
        );
        for check in self.checks {
            let (status, detail) = outcome(&check.outcome);
            let _ = writeln!(
                out,
                "  {} {status}{}",
                check.kind.id(),
                detail
                    .map(|d| format!(": {}", printable(d)))
                    .unwrap_or_default()
            );
        }
        out
    }
}

fn outcome(outcome: &CheckOutcome) -> (&'static str, Option<&str>) {
    match outcome {
        CheckOutcome::Held => ("held", None),
        CheckOutcome::Violated { detail } => ("violated", Some(detail)),
        CheckOutcome::Unavailable { reason } => ("unavailable", Some(reason)),
    }
}

/// One case compared across two recorded runtimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeComparisonReport<'a> {
    /// Case identifier.
    pub case: &'a str,
    /// First runtime and the outcome recorded on it.
    pub left: (&'a RuntimeIdentity, &'a str),
    /// Second runtime and the outcome recorded on it.
    pub right: (&'a RuntimeIdentity, &'a str),
}

impl RuntimeComparisonReport<'_> {
    /// The comparison.
    pub fn comparison(&self) -> CrossRuntimeComparison {
        compare_outcomes(self.left, self.right)
    }

    /// JSON view. Both recorded outcomes are kept even when the runtimes are incomparable; the
    /// `comparison` object then says nothing about their equality.
    pub fn to_json(&self) -> String {
        let side = |s: (&RuntimeIdentity, &str)| json!({ "runtime": s.0, "outcome": s.1 });
        envelope(
            RUNTIME_COMPARISON_SCHEMA,
            SURFACE_VERSION,
            json!({
                "case": self.case,
                "left": side(self.left),
                "right": side(self.right),
                "comparison": self.comparison(),
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let verdict = match self.comparison() {
            CrossRuntimeComparison::SameRuntime { outcomes_equal } => format!(
                "same runtime, outcomes {}",
                if outcomes_equal { "equal" } else { "differ" }
            ),
            CrossRuntimeComparison::ControlledDifference {
                differing_features,
                outcomes_equal,
            } => format!(
                "controlled difference [{}], outcomes {} on this case",
                printable(&differing_features.join(", ")),
                if outcomes_equal { "equal" } else { "differ" }
            ),
            CrossRuntimeComparison::Incomparable { differences } => format!(
                "incomparable ({}), outcomes not compared",
                printable(&differences.join(", "))
            ),
        };
        let mut out = format!("Case {}: {verdict}\n", printable(self.case));
        for (side, (runtime, outcome)) in [("left", self.left), ("right", self.right)] {
            let _ = writeln!(
                out,
                "  {side}: {} {} -> {}",
                printable(&runtime.name),
                printable(&runtime.version),
                printable(outcome)
            );
        }
        out
    }
}
