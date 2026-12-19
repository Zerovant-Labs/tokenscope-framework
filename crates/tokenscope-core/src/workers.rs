//! Bounded multi-worker campaign execution with deterministic partitioning, recovery from a
//! worker interruption that preserves completed evidence, duplicate-finding elimination,
//! deterministic corpus synchronization and compute-budget comparison against a baseline.
//!
//! These workers are threads in one process. A scenario that panics is caught at the scenario
//! boundary, retried a bounded number of times, and otherwise recorded as interrupted. Every other
//! scenario's evidence is kept. Thread isolation does not survive an abort, a stack overflow or
//! memory exhaustion: those end the process. Process-level isolation is the subject of the E19
//! research specification (`docs/research/e19-isolated-worker-recovery.md`) and is not provided here.
//!
//! Everything here is additive. The existing [`Engine::run_campaign_parallel`] is unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use tokenscope_model::runtime_comparison::{RuntimeRelation, relate};
use tokenscope_model::runtime_identity::RuntimeIdentity;
use tokenscope_model::{Campaign, Finding, RunRecord, Scenario};

use crate::{Engine, MAX_CAMPAIGN_JOBS};

/// Largest number of attempts per scenario. Retrying a deterministic failure cannot help, so the
/// bound is small.
pub const MAX_ATTEMPTS: u8 = 3;

/// The scenario indices each worker runs: worker `w` of `n` takes indices `w, w + n, w + 2n, ...`.
/// Deterministic, covers every index exactly once, and independent of timing. The worker count is
/// capped at [`MAX_CAMPAIGN_JOBS`] and at the number of items.
pub fn partition(items: usize, workers: usize) -> Vec<Vec<usize>> {
    let workers = workers.clamp(1, MAX_CAMPAIGN_JOBS).min(items.max(1));
    (0..workers)
        .map(|worker| (worker..items).step_by(workers).collect())
        .collect()
}

/// How one scenario ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Slot {
    /// The run finished (any outcome, including a violation). `attempts` includes retries.
    Completed {
        /// The run record.
        run: Box<RunRecord>,
        /// Attempts used, at least 1.
        attempts: u8,
    },
    /// Every attempt panicked. No run record exists.
    Interrupted {
        /// The scenario that was running.
        scenario_id: String,
        /// Attempts used.
        attempts: u8,
        /// The panic message, when it was a string.
        reason: String,
    },
    /// Cancellation was observed before this scenario started.
    NotStarted {
        /// The scenario that did not run.
        scenario_id: String,
    },
}

/// The result of an isolated run. Slots are in scenario order, whatever the scheduling.
#[derive(Debug, Clone, PartialEq)]
pub struct IsolatedCampaign {
    /// One slot per scenario, in input order.
    pub slots: Vec<Slot>,
    /// Whether cancellation was set when the run ended.
    pub cancelled: bool,
}

impl IsolatedCampaign {
    /// Every completed run, in scenario order. Interruption and cancellation never discard these.
    pub fn completed(&self) -> impl Iterator<Item = &RunRecord> {
        self.slots.iter().filter_map(|slot| match slot {
            Slot::Completed { run, .. } => Some(run.as_ref()),
            _ => None,
        })
    }

    /// Scenario IDs that were interrupted or never started.
    pub fn incomplete(&self) -> Vec<&str> {
        self.slots
            .iter()
            .filter_map(|slot| match slot {
                Slot::Interrupted { scenario_id, .. } | Slot::NotStarted { scenario_id } => {
                    Some(scenario_id.as_str())
                }
                Slot::Completed { .. } => None,
            })
            .collect()
    }

    /// A campaign only when every scenario completed. A partial result is never presented as a
    /// complete campaign.
    pub fn into_campaign(self, target: &str, seed: u64) -> Result<Campaign, Self> {
        if self.incomplete().is_empty() {
            let runs = self
                .slots
                .into_iter()
                .filter_map(|slot| match slot {
                    Slot::Completed { run, .. } => Some(*run),
                    _ => None,
                })
                .collect();
            Ok(Campaign::new(target.to_string(), seed, runs))
        } else {
            Err(self)
        }
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".to_string())
}

/// Run `scenarios` on up to `jobs` workers. A panic inside one scenario is caught, retried up to
/// `max_attempts` (clamped to `1..=MAX_ATTEMPTS`) and then recorded as interrupted, and the other
/// scenarios continue. Cancellation stops workers before their next scenario. The result is the same
/// for any number of workers when no scenario is interrupted.
pub fn run_isolated(
    engine: &Engine,
    scenarios: &[Scenario],
    jobs: NonZeroUsize,
    cancelled: &AtomicBool,
    max_attempts: u8,
) -> IsolatedCampaign {
    let attempts_allowed = max_attempts.clamp(1, MAX_ATTEMPTS);
    let run_one = |scenario: &Scenario| -> Slot {
        let mut last = String::new();
        for attempt in 1..=attempts_allowed {
            match catch_unwind(AssertUnwindSafe(|| engine.run_scenario(scenario))) {
                Ok(run) => {
                    return Slot::Completed {
                        run: Box::new(run),
                        attempts: attempt,
                    };
                }
                Err(payload) => last = panic_text(payload.as_ref()),
            }
        }
        Slot::Interrupted {
            scenario_id: scenario.id(),
            attempts: attempts_allowed,
            reason: last,
        }
    };
    let plan = partition(scenarios.len(), jobs.get());
    let mut slots: Vec<Option<Slot>> = vec![None; scenarios.len()];
    let run_worker = |indices: &[usize]| -> Vec<(usize, Slot)> {
        let mut done = Vec::new();
        for &index in indices {
            if cancelled.load(Ordering::Relaxed) {
                break;
            }
            done.push((index, run_one(&scenarios[index])));
        }
        done
    };
    if plan.len() <= 1 {
        for (index, slot) in run_worker(plan.first().map_or(&[][..], Vec::as_slice)) {
            slots[index] = Some(slot);
        }
    } else {
        let results: Vec<Vec<(usize, Slot)>> = thread::scope(|scope| {
            let handles: Vec<_> = plan
                .iter()
                .map(|indices| scope.spawn(|| run_worker(indices)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or_default())
                .collect()
        });
        for (index, slot) in results.into_iter().flatten() {
            slots[index] = Some(slot);
        }
    }
    IsolatedCampaign {
        slots: slots
            .into_iter()
            .enumerate()
            .map(|(index, slot)| {
                slot.unwrap_or_else(|| Slot::NotStarted {
                    scenario_id: scenarios[index].id(),
                })
            })
            .collect(),
        cancelled: cancelled.load(Ordering::Relaxed),
    }
}

/// Findings grouped by what they report, with one representative each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupReport {
    /// One finding ID per distinct fingerprint, the first in run order.
    pub representatives: Vec<String>,
    /// `(duplicate finding id, representative finding id)`, in run order.
    pub duplicates: Vec<(String, String)>,
}

/// The fingerprint two findings share when they report the same defect: target, invariant,
/// outcome class, what was expected and the sorted names of the state that changed. The scenario,
/// seed and observed amounts are not part of it.
pub fn finding_fingerprint(finding: &Finding) -> String {
    let deltas: BTreeSet<&str> = finding.deltas.iter().map(|d| d.label.as_str()).collect();
    format!(
        "{}|{}|{:?}|{}|{}",
        finding.target,
        finding.invariant_id,
        finding.class,
        finding.expected,
        deltas.into_iter().collect::<Vec<_>>().join(",")
    )
}

/// Group the findings of `runs` (in the given order) by [`finding_fingerprint`]. Nothing is
/// removed from the runs: this reports which findings repeat another.
pub fn deduplicate_findings(runs: &[RunRecord]) -> DedupReport {
    let mut first: BTreeMap<String, String> = BTreeMap::new();
    let mut representatives = Vec::new();
    let mut duplicates = Vec::new();
    for finding in runs.iter().flat_map(|run| &run.findings) {
        match first.get(&finding_fingerprint(finding)) {
            Some(representative) => duplicates.push((finding.id.clone(), representative.clone())),
            None => {
                first.insert(finding_fingerprint(finding), finding.id.clone());
                representatives.push(finding.id.clone());
            }
        }
    }
    DedupReport {
        representatives,
        duplicates,
    }
}

/// Merge scenario sets from several workers into one corpus. The result holds each scenario ID once
/// and is sorted by ID, so it is the same for any input order or grouping. When two sets hold the
/// same ID the scenarios are identical by construction, because the ID is derived from content.
pub fn sync_corpus(sets: &[&[Scenario]]) -> Vec<Scenario> {
    let mut by_id: BTreeMap<String, Scenario> = BTreeMap::new();
    for scenario in sets.iter().flat_map(|set| set.iter()) {
        by_id
            .entry(scenario.id())
            .or_insert_with(|| scenario.clone());
    }
    by_id.into_values().collect()
}

/// How much more compute a run may use than its baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeBudget {
    /// Largest accepted increase of a scenario's total compute units, in percent of the baseline.
    pub max_increase_percent: u32,
    /// Absolute cap on any scenario's total, if any.
    pub absolute_cap: Option<u64>,
}

/// A scenario that exceeded its budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeRegression {
    /// Scenario ID.
    pub scenario_id: String,
    /// Baseline total compute units.
    pub baseline: u64,
    /// Current total compute units.
    pub current: u64,
}

/// The outcome of a baseline comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineComparison {
    /// The two campaigns cannot be compared, and no regression is reported.
    Incomparable {
        /// Why.
        reason: String,
    },
    /// Compared scenario by scenario. Empty means every scenario was within budget.
    Compared {
        /// Scenarios over budget.
        regressions: Vec<ComputeRegression>,
    },
}

fn total_compute(run: &RunRecord) -> Option<u64> {
    run.trace
        .as_ref()
        .map(|trace| trace.steps.iter().map(|step| step.compute_units).sum())
}

fn runtime_of(run: &RunRecord) -> Option<RuntimeIdentity> {
    let trace = run.trace.as_ref()?;
    let environment = trace.environment.as_ref()?.runtime.value()?;
    let lock = trace
        .provenance
        .as_ref()
        .map(|p| p.runtime_dependency_lock_sha256.as_str());
    RuntimeIdentity::from_environment(environment, lock.filter(|d| d.len() == 64)).ok()
}

/// Compare `current` with `baseline` against `budget`. Compute units are exact for a pinned runtime,
/// so the baseline is comparable only when it has the same scenarios and the same, fully recorded
/// runtime identity. Otherwise the answer is `Incomparable`, never a pass.
pub fn compare_compute(
    baseline: &Campaign,
    current: &Campaign,
    budget: ComputeBudget,
) -> BaselineComparison {
    let ids = |campaign: &Campaign| -> BTreeSet<String> {
        campaign
            .runs
            .iter()
            .map(|r| r.scenario_id.clone())
            .collect()
    };
    if ids(baseline) != ids(current) || baseline.runs.len() != current.runs.len() {
        return BaselineComparison::Incomparable {
            reason: "the campaigns do not run the same scenarios".into(),
        };
    }
    let identity = |campaign: &Campaign| campaign.runs.first().and_then(runtime_of);
    match (identity(baseline), identity(current)) {
        (Some(a), Some(b)) => {
            if relate(&a, &b) != RuntimeRelation::Identical {
                return BaselineComparison::Incomparable {
                    reason: format!("runtime identities differ: {} and {}", a.key(), b.key()),
                };
            }
        }
        _ => {
            return BaselineComparison::Incomparable {
                reason: "a runtime identity with a recorded lock is missing".into(),
            };
        }
    }
    let by_id: BTreeMap<&str, &RunRecord> = baseline
        .runs
        .iter()
        .map(|r| (r.scenario_id.as_str(), r))
        .collect();
    let mut regressions = Vec::new();
    for run in &current.runs {
        let (Some(now), Some(before)) = (
            total_compute(run),
            by_id
                .get(run.scenario_id.as_str())
                .and_then(|r| total_compute(r)),
        ) else {
            return BaselineComparison::Incomparable {
                reason: format!("scenario {} has no trace to measure", run.scenario_id),
            };
        };
        let allowed = u128::from(before) * (100 + u128::from(budget.max_increase_percent)) / 100;
        let over_cap = budget.absolute_cap.is_some_and(|cap| now > cap);
        if u128::from(now) > allowed || over_cap {
            regressions.push(ComputeRegression {
                scenario_id: run.scenario_id.clone(),
                baseline: before,
                current: now,
            });
        }
    }
    BaselineComparison::Compared { regressions }
}
