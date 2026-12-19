//! Stateful multi-target execution: a chain of runs over several targets in which each link starts
//! from the depositor balance the previous link ended with.
//!
//! The carried state is the observed final depositor balance, taken from the previous link's trace.
//! Each link runs in a fresh harness, so account state is not carried, and the record says so. A
//! link whose predecessor produced no trace, or ended with a zero balance, stops the chain with a
//! stated reason: nothing is invented to continue. Execution is deterministic, so a chain is
//! reproducible from its plan.

use tokenscope_adapter::{GenericSbfSession, SbfCallSpec};
use tokenscope_model::campaign_analysis::{
    CarriedState, ChainLink, SessionChain, SessionLink, StatefulChain,
};
use tokenscope_model::trace::evidence_sha256;
use tokenscope_model::{OutcomeClass, RunRecord, Scenario};

use crate::Engine;

/// One planned link: the target and the scenario template. For links after the first, the
/// template's `initial_balance` is replaced by the carried balance.
#[derive(Debug, Clone)]
pub struct ChainStep {
    /// Target identifier the link runs on.
    pub target: String,
    /// Scenario template.
    pub scenario: Scenario,
}

/// The chain record and the run behind each executed link, in order.
#[derive(Debug, Clone)]
pub struct ChainOutcome {
    /// The saved-document record.
    pub chain: StatefulChain,
    /// The full run of each executed link.
    pub runs: Vec<RunRecord>,
}

fn final_balance(run: &RunRecord) -> Option<u64> {
    let trace = run.trace.as_ref()?;
    Some(
        trace
            .steps
            .last()
            .map_or(trace.initial.depositor_balance, |s| {
                s.after.depositor_balance
            }),
    )
}

/// Run `plan` in order. Deterministic: the same plan on the same programs gives an equal record.
pub fn run_chain(engine: &Engine, plan: &[ChainStep]) -> ChainOutcome {
    let mut links: Vec<ChainLink> = Vec::new();
    let mut runs: Vec<RunRecord> = Vec::new();
    let mut stopped = None;
    let mut carried: Option<CarriedState> = None;
    for (index, step) in plan.iter().enumerate() {
        let mut scenario = step.scenario.clone();
        scenario.target = step.target.clone();
        if let Some(c) = &carried {
            scenario.initial_balance = c.depositor_balance;
        }
        let run = engine.run_scenario(&scenario);
        let balance = final_balance(&run);
        links.push(ChainLink {
            index,
            target: step.target.clone(),
            scenario_id: run.scenario_id.clone(),
            carried_in: carried.take(),
            outcome: run.outcome,
            violated_invariants: {
                let mut ids: Vec<String> = run
                    .findings
                    .iter()
                    .map(|f| f.invariant_id.clone())
                    .collect();
                ids.sort();
                ids.dedup();
                ids
            },
            final_depositor_balance: balance,
        });
        let setup_failed = run.outcome == OutcomeClass::SetupError;
        runs.push(run);
        if index + 1 == plan.len() {
            break;
        }
        match balance {
            _ if setup_failed => {
                stopped = Some(format!("link {index} could not be set up"));
                break;
            }
            None => {
                stopped = Some(format!(
                    "link {index} produced no trace to carry state from"
                ));
                break;
            }
            Some(0) => {
                stopped = Some(format!("link {index} ended with a zero balance to carry"));
                break;
            }
            Some(balance) => {
                carried = Some(CarriedState {
                    from_link: index,
                    depositor_balance: balance,
                });
            }
        }
    }
    ChainOutcome {
        chain: StatefulChain::new(links, stopped),
        runs,
    }
}

/// One link of a session chain: the instructions of one atomic step, run in the shared session.
#[derive(Debug, Clone)]
pub struct SessionStep {
    /// Caller's label for the link.
    pub label: String,
    /// The instructions, executed together as one transaction.
    pub calls: Vec<SbfCallSpec>,
}

fn state_digest(state: &tokenscope_model::RawSnapshot) -> String {
    evidence_sha256(&serde_json::to_vec(state).unwrap_or_default())
}

/// Run `steps` in order in one persistent [`GenericSbfSession`]. Because the harness persists, all
/// tracked account state (not only a balance) is the next link's starting state, and the record
/// holds the digests that show it. Programs of several targets are loaded in the same session by
/// the session's `extra_programs`. The chain stops, with the reason, at the first link the session
/// refuses to run.
pub fn run_session_chain(session: &mut GenericSbfSession, steps: &[SessionStep]) -> SessionChain {
    let mut links: Vec<SessionLink> = Vec::new();
    let mut stopped = None;
    for (index, step) in steps.iter().enumerate() {
        match session.call_many(&step.calls) {
            Err(error) => {
                stopped = Some(format!("link {index} could not run: {error}"));
                break;
            }
            Ok(observation) => {
                let before = state_digest(&observation.raw_before);
                let carried = links.last().map(|prev| prev.state_after_sha256 == before);
                links.push(SessionLink {
                    index,
                    label: step.label.clone(),
                    status: if observation.status == "ok" {
                        "ok".into()
                    } else {
                        observation.revert_reason.clone()
                    },
                    state_before_sha256: before,
                    state_after_sha256: state_digest(&observation.raw_after),
                    state_carried: carried,
                });
            }
        }
    }
    SessionChain::new(links, stopped)
}
