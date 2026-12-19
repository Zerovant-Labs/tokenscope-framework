//! Stateful multi-target execution: a chain of runs over several targets in which each link starts
//! from the depositor balance the previous link ended with.
//!
//! The carried state is the observed final depositor balance, taken from the previous link's trace.
//! Each link runs in a fresh harness, so account state is not carried, and the record says so. A
//! link whose predecessor produced no trace, or ended with a zero balance, stops the chain with a
//! stated reason: nothing is invented to continue. Execution is deterministic, so a chain is
//! reproducible from its plan.

use tokenscope_model::campaign_analysis::{CarriedState, ChainLink, StatefulChain};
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
