//! Composition and lifecycle checks over observed steps (R3 F11).
//!
//! A [`Plan`] declares the authorized transitions and the expected effects of each step.
//! [`Plan::assess`] compares them with a generic [`ExecutionTrace`]. All eleven facets appear
//! in every [`Report`]: a facet with nothing to compare is `missing_evidence`, not held. See
//! `docs/r3/f11.md`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tokenscope_model::{
    ExecutionTrace, ObservationModel, ObservedValueFlow, StepObservation, StepRecord, StepStatus,
    UNOBSERVABLE_BALANCE_KIND,
};

/// Largest accepted plan document.
pub const MAX_PLAN_BYTES: usize = 1 << 20;

/// One facet of requirements R3-P2-07 and R3-P2-08.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Facet {
    /// R3-P2-07.01: the programs a step invoked, in order.
    Identity,
    /// R3-P2-07.02: top-level privileges and authority changes.
    Privileges,
    /// R3-P2-07.03: the recorded value follows the balance after the CPI.
    Reload,
    /// R3-P2-07.04: state does not change between steps.
    Consistency,
    /// R3-P2-07.05: a step moves exactly the declared amounts.
    Settlement,
    /// R3-P2-08.01: declared transitions are accepted and undeclared operations are not.
    Transition,
    /// R3-P2-08.02: a repeated operation is rejected.
    Replay,
    /// R3-P2-08.03: an operation before its turn, or after cancellation, is rejected.
    Order,
    /// R3-P2-08.04: an expired operation is rejected.
    Expire,
    /// R3-P2-08.05: a rejected multi-instruction step changes nothing.
    Atomicity,
    /// R3-P2-08.06: a rejected step changes nothing.
    Failure,
}

impl Facet {
    /// Every facet, in requirement order.
    pub const ALL: [Self; 11] = [
        Self::Identity,
        Self::Privileges,
        Self::Reload,
        Self::Consistency,
        Self::Settlement,
        Self::Transition,
        Self::Replay,
        Self::Order,
        Self::Expire,
        Self::Atomicity,
        Self::Failure,
    ];

    /// Requirement identifier.
    pub fn requirement(self) -> &'static str {
        match self {
            Self::Identity => "R3-P2-07.01",
            Self::Privileges => "R3-P2-07.02",
            Self::Reload => "R3-P2-07.03",
            Self::Consistency => "R3-P2-07.04",
            Self::Settlement => "R3-P2-07.05",
            Self::Transition => "R3-P2-08.01",
            Self::Replay => "R3-P2-08.02",
            Self::Order => "R3-P2-08.03",
            Self::Expire => "R3-P2-08.04",
            Self::Atomicity => "R3-P2-08.05",
            Self::Failure => "R3-P2-08.06",
        }
    }

    /// What a held verdict does not show.
    fn limitation(self) -> Option<&'static str> {
        match self {
            Self::Privileges => Some("top-level privileges only"),
            Self::Reload => Some("compares values, does not observe the account reload"),
            Self::Replay | Self::Order | Self::Expire => {
                Some("the reason for a rejection is not compared")
            }
            _ => None,
        }
    }
}

/// Status of a facet. The status names are those of PROPERTY-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verdict {
    /// Every relation holds for the observed values.
    Held,
    /// At least one relation does not hold.
    Violated,
    /// Nothing, or not everything, to decide from.
    MissingEvidence {
        /// Stable code.
        reason: &'static str,
    },
    /// The trace has no observations these checks can read.
    Unsupported {
        /// Stable code.
        reason: &'static str,
    },
    /// The plan does not fit the trace.
    SetupError {
        /// Stable code.
        reason: &'static str,
    },
}

/// One expected relation with what was observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Relation {
    /// Zero-based step.
    pub step: usize,
    /// What is constrained.
    pub subject: String,
    /// Value found.
    pub observed: String,
    /// Value required.
    pub expected: String,
    /// Negative control: a value that this relation rejects.
    pub control: String,
    /// Where the observed value is in the trace.
    pub evidence: String,
    /// Whether the observed value satisfies the relation.
    pub holds: bool,
}

/// Result of one facet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FacetResult {
    /// Facet.
    pub facet: Facet,
    /// Requirement identifier.
    pub requirement: &'static str,
    /// Verdict.
    pub verdict: Verdict,
    /// Evaluated relations, in step order.
    pub relations: Vec<Relation>,
    /// What a held verdict does not show.
    pub limitation: Option<&'static str>,
}

/// One result per facet, in requirement order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Results.
    pub results: Vec<FacetResult>,
}

/// An authorized state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Operation name.
    pub operation: String,
    /// State in which the operation is authorized.
    pub from: String,
    /// State after it is accepted.
    pub to: String,
}

/// One program invocation a step must show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// Base58 program ID.
    pub program_id: String,
    /// `1` for a top-level instruction, more for a CPI.
    pub depth: u32,
}

/// One observed value flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRef {
    /// Account label.
    pub account: String,
    /// Flow kind, such as `balance`, `liability` or `fee`.
    pub kind: String,
}

/// An amount a step must move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    /// Account label.
    pub account: String,
    /// Flow kind.
    pub kind: String,
    /// Signed raw amount.
    pub delta: i64,
}

/// A value the target records and the balance it must follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reload {
    /// The value the target wrote.
    pub recorded: FlowRef,
    /// The balance that the CPI changed.
    pub received: FlowRef,
}

/// Declaration of the trace step at the same position.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedStep {
    /// Operation name.
    pub operation: String,
    /// The operation's deadline has passed, so it must be rejected.
    #[serde(default)]
    pub expired: bool,
    /// Every invocation of an accepted step, in order. Null leaves identity unchecked.
    #[serde(default)]
    pub calls: Option<Vec<Call>>,
    /// Every nonzero flow of an accepted step. Null leaves settlement unchecked.
    #[serde(default)]
    pub effects: Option<Vec<Effect>>,
    /// Reload relations of an accepted step.
    #[serde(default)]
    pub reload: Vec<Reload>,
    /// Privilege subjects the step may change, such as `source.delegate`.
    #[serde(default)]
    pub privilege_changes: Vec<String>,
}

/// Declared lifecycle of one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// State before the first step.
    pub initial: String,
    /// Authorized transitions. At most one per operation and state.
    pub transitions: Vec<Transition>,
    /// One declaration per trace step.
    pub steps: Vec<PlannedStep>,
}

/// Relations and gaps collected for one facet.
#[derive(Default)]
struct Draft {
    relations: Vec<Relation>,
    missing: Option<&'static str>,
}

struct Drafts<'a> {
    trace: &'a ExecutionTrace,
    by_facet: [Draft; 11],
}

impl Drafts<'_> {
    fn gap(&mut self, facet: Facet, reason: &'static str) {
        self.by_facet[facet as usize].missing.get_or_insert(reason);
    }

    /// Record a relation. `[observed, expected, control]`.
    fn relate(
        &mut self,
        facet: Facet,
        step: usize,
        subject: impl Into<String>,
        field: &str,
        [observed, expected, control]: [String; 3],
        holds: bool,
    ) {
        let evidence = format!("{}#steps/{step}/{field}", self.trace.scenario_id);
        self.by_facet[facet as usize].relations.push(Relation {
            step,
            subject: subject.into(),
            observed,
            expected,
            control,
            evidence,
            holds,
        });
    }

    fn equal(
        &mut self,
        facet: Facet,
        step: usize,
        subject: impl Into<String>,
        field: &str,
        observed: i128,
        expected: i128,
    ) {
        let values = [observed, expected, expected.saturating_add(1)].map(|v| v.to_string());
        self.relate(facet, step, subject, field, values, observed == expected);
    }

    fn status(&mut self, facet: Facet, step: &StepRecord, index: usize, accept: bool) {
        let name = |accepted| String::from(if accepted { "accepted" } else { "rejected" });
        let accepted = step.status == StepStatus::Ok;
        let values = [name(accepted), name(accept), name(!accept)];
        self.relate(facet, index, "status", "status", values, accepted == accept);
    }
}

fn find<'a>(obs: &'a StepObservation, flow: &FlowRef) -> Option<&'a ObservedValueFlow> {
    let mut matches = obs
        .value_flows
        .iter()
        .filter(|f| f.account == flow.account && f.kind == flow.kind);
    // Two assets or fields under one name cannot be told apart.
    matches.next().filter(|_| matches.next().is_none())
}

fn unobservable(obs: &StepObservation) -> bool {
    obs.value_flows
        .iter()
        .any(|f| f.kind == UNOBSERVABLE_BALANCE_KIND)
}

/// How many things a rejected step changed.
fn changes(step: &StepRecord, obs: &StepObservation) -> usize {
    obs.value_flows.iter().filter(|f| f.delta != 0).count()
        + obs.state_deltas.len()
        + obs.privilege_changes.len()
        + usize::from(step.raw_before != step.raw_after)
}

impl Plan {
    /// Read an untrusted plan document. Unknown and repeated fields are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_PLAN_BYTES {
            return Err(format!("plan exceeds {MAX_PLAN_BYTES} bytes"));
        }
        serde_json::from_slice(bytes).map_err(|error| error.to_string())
    }

    fn setup_error(&self, trace: &ExecutionTrace) -> Option<Verdict> {
        let setup = |reason| Some(Verdict::SetupError { reason });
        if trace.observation_model != ObservationModel::Generic {
            return Some(Verdict::Unsupported {
                reason: "observation_model_not_generic",
            });
        }
        if self.steps.len() != trace.steps.len() {
            return setup("step_count_mismatch");
        }
        let mut seen = BTreeSet::new();
        if !self
            .transitions
            .iter()
            .all(|t| seen.insert((&t.operation, &t.from)))
        {
            return setup("ambiguous_transition");
        }
        None
    }

    /// Compare the plan with the observed trace and report every facet.
    pub fn assess(&self, trace: &ExecutionTrace) -> Report {
        let blocked = self.setup_error(trace);
        let mut drafts = Drafts {
            trace,
            by_facet: Default::default(),
        };
        if blocked.is_none() {
            self.collect(&mut drafts);
        }
        let results = Facet::ALL
            .into_iter()
            .zip(drafts.by_facet)
            .map(|(facet, draft)| FacetResult {
                facet,
                requirement: facet.requirement(),
                verdict: blocked.unwrap_or_else(|| {
                    if draft.relations.iter().any(|r| !r.holds) {
                        Verdict::Violated
                    } else if let Some(reason) = draft.missing {
                        Verdict::MissingEvidence { reason }
                    } else if draft.relations.is_empty() {
                        Verdict::MissingEvidence {
                            reason: "nothing_to_compare",
                        }
                    } else {
                        Verdict::Held
                    }
                }),
                relations: draft.relations,
                limitation: facet.limitation(),
            })
            .collect();
        Report { results }
    }

    fn collect(&self, drafts: &mut Drafts<'_>) {
        let mut state = self.initial.as_str();
        let mut accepted = BTreeSet::new();
        // Last value seen for each (account, asset, kind).
        let mut last = BTreeMap::new();
        for (index, (step, planned)) in drafts.trace.steps.iter().zip(&self.steps).enumerate() {
            let ok = step.status == StepStatus::Ok;
            let operation = planned.operation.as_str();
            let next = self
                .transitions
                .iter()
                .find(|t| t.operation == operation && t.from == state)
                .filter(|_| !planned.expired);
            let facet = if planned.expired {
                Facet::Expire
            } else if next.is_some() || !self.transitions.iter().any(|t| t.operation == operation) {
                Facet::Transition
            } else if accepted.contains(operation) {
                Facet::Replay
            } else {
                Facet::Order
            };
            drafts.status(facet, step, index, next.is_some());
            if ok {
                accepted.insert(operation);
                if let Some(next) = next {
                    state = &next.to;
                }
            }
            match &step.observation {
                Some(obs) => observe(drafts, index, step, planned, obs, &mut last),
                None => {
                    use Facet::*;
                    for facet in [Identity, Privileges, Reload, Consistency, Settlement] {
                        drafts.gap(facet, "step_not_observed");
                    }
                    if !ok {
                        drafts.gap(Failure, "step_not_observed");
                        drafts.gap(Atomicity, "step_not_observed");
                    }
                }
            }
        }
    }
}

fn observe(
    drafts: &mut Drafts<'_>,
    index: usize,
    step: &StepRecord,
    planned: &PlannedStep,
    obs: &StepObservation,
    last: &mut BTreeMap<(String, String, String), i128>,
) {
    // Privileges.
    for violation in &obs.privilege_violations {
        let values = [violation.clone(), "none".into(), violation.clone()];
        drafts.relate(
            Facet::Privileges,
            index,
            "privilege_violation",
            "observation/privilege_violations",
            values,
            false,
        );
    }
    for change in &obs.privilege_changes {
        let allowed = planned.privilege_changes.contains(&change.subject);
        let values = [
            change.subject.clone(),
            format!("one of {:?}", planned.privilege_changes),
            "an undeclared subject".into(),
        ];
        drafts.relate(
            Facet::Privileges,
            index,
            "privilege_change",
            "observation/privilege_changes",
            values,
            allowed,
        );
    }
    if obs.invocations.is_empty() {
        drafts.gap(Facet::Privileges, "no_invocation_observed");
    } else if obs.invocations.iter().any(|i| i.depth > 1) {
        // A CPI's account metas are not recorded anywhere.
        drafts.gap(Facet::Privileges, "cpi_privileges_unobserved");
    } else if obs.privilege_violations.is_empty() {
        drafts.equal(
            Facet::Privileges,
            index,
            "privilege_violations",
            "observation/privilege_violations",
            0,
            0,
        );
    }

    // Consistency.
    for flow in &obs.value_flows {
        let field = "observation/value_flows";
        let name = format!("{}.{}", flow.account, flow.kind);
        let key = (flow.account.clone(), flow.asset.clone(), flow.kind.clone());
        if let Some(previous) = last.insert(key, flow.after) {
            drafts.equal(
                Facet::Consistency,
                index,
                format!("{name}.before"),
                field,
                flow.before,
                previous,
            );
        }
        if flow.after.checked_sub(flow.before) != Some(flow.delta) {
            drafts.equal(
                Facet::Consistency,
                index,
                format!("{name}.delta"),
                field,
                flow.delta,
                flow.after.saturating_sub(flow.before),
            );
        }
    }

    if step.status != StepStatus::Ok {
        let count = changes(step, obs) as i128;
        let field = "observation";
        drafts.equal(Facet::Failure, index, "changes", field, count, 0);
        if obs.instruction_count > 1 {
            drafts.equal(Facet::Atomicity, index, "changes", field, count, 0);
        }
        return;
    }

    // Identity.
    if let Some(calls) = &planned.calls {
        let show = |calls: &[(&str, u32)]| format!("{calls:?}");
        let found: Vec<_> = obs
            .invocations
            .iter()
            .map(|i| (i.program_id.as_str(), i.depth))
            .collect();
        let wanted: Vec<_> = calls
            .iter()
            .map(|c| (c.program_id.as_str(), c.depth))
            .collect();
        if found.is_empty() {
            drafts.gap(Facet::Identity, "no_invocation_observed");
        } else {
            let mut control = wanted.clone();
            control.push(("undeclared", 2));
            drafts.relate(
                Facet::Identity,
                index,
                "invocations",
                "observation/invocations",
                [show(&found), show(&wanted), show(&control)],
                found == wanted,
            );
        }
    }

    // Settlement.
    if let Some(effects) = &planned.effects {
        if unobservable(obs) {
            drafts.gap(Facet::Settlement, "amounts_unobservable");
        } else {
            let mut found: Vec<_> = obs
                .value_flows
                .iter()
                .filter(|f| f.delta != 0)
                .map(|f| (f.account.as_str(), f.kind.as_str(), f.delta))
                .collect();
            let mut wanted: Vec<_> = effects
                .iter()
                .map(|e| (e.account.as_str(), e.kind.as_str(), i128::from(e.delta)))
                .collect();
            found.sort_unstable();
            wanted.sort_unstable();
            let mut control = wanted.clone();
            control.push(("undeclared", "balance", 1));
            drafts.relate(
                Facet::Settlement,
                index,
                "moved",
                "observation/value_flows",
                [&found, &wanted, &control].map(|v| format!("{v:?}")),
                found == wanted,
            );
        }
    }

    // Reload.
    for reload in &planned.reload {
        match (find(obs, &reload.recorded), find(obs, &reload.received)) {
            _ if unobservable(obs) => drafts.gap(Facet::Reload, "amounts_unobservable"),
            (Some(recorded), Some(received)) => drafts.equal(
                Facet::Reload,
                index,
                format!("{}.{}", reload.recorded.account, reload.recorded.kind),
                "observation/value_flows",
                recorded.delta,
                received.delta,
            ),
            _ => drafts.gap(Facet::Reload, "flow_not_observed"),
        }
    }
}
