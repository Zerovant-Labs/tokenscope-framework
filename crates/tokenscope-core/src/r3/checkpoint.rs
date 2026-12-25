//! R3 F16: run a CAMPAIGN-1 campaign in isolated workers and keep enough on disk to resume it.
//!
//! A campaign directory holds `plan.json`, `checkpoint.json` (both CAMPAIGN-1 envelopes),
//! `runs/` (the worker journal of [`crate::isolated`]), `rounds/<n>.json` (results of each folded
//! round), `corpus/` and `lock`. The campaign state of [`Feedback`] is not saved: a resume rebuilds
//! it from the saved runs and refuses a round that no longer matches.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use tokenscope_model::r3::execution_v2::OutcomeKind;
use tokenscope_model::r3::{ContractError, DecimalU64, Digest, Id};
use tokenscope_model::{RunRecord, Scenario};
use tokenscope_scenarios::r3::campaign_v1::{
    CampaignEnvelope, CampaignPlan, CampaignRecord, CampaignScheduler, CaseRef, CaseResult,
    CaseStanding, CaseState, Checkpoint, RoundPlan,
};

use super::feedback::{
    CampaignCorpus, Feedback, FeedbackError, Round, case_result, io_error, refused, unrun_case,
    write_atomic,
};
use crate::isolated::{
    ProcessSlot, ScenarioWorker, WorkerFailure, WorkerLimits, journal_path, read_journal,
    run_isolated_with,
};
use crate::{MAX_CAMPAIGN_JOBS, read_document};

/// Where every allocated case of a campaign stands. A round is allocated as a whole.
#[derive(Debug, Clone)]
pub struct Ledger {
    plan: CampaignPlan,
    round_sha256: Option<Digest>,
    cases: Vec<CaseState>,
    corpus_sha256: Digest,
    corpus_bytes: u64,
    elapsed_ms: u64,
}

impl Ledger {
    /// Allocated cases, in allocation order. `Lost` ones are the campaign's recorded losses.
    pub fn cases(&self) -> &[CaseState] {
        &self.cases
    }

    fn state(&mut self, case: &CaseRef) -> Option<&mut CaseState> {
        let at =
            u64::from(case.round) * u64::from(self.plan.limits.round_cases) + u64::from(case.index);
        self.cases
            .get_mut(usize::try_from(at).ok()?)
            .filter(|state| state.case == *case)
    }

    fn allocate(&mut self, round: &RoundPlan) -> Result<(), FeedbackError> {
        let first = u64::from(round.round) * u64::from(self.plan.limits.round_cases);
        let end = first + round.cases.len() as u64;
        let allocated = self.cases.len() as u64;
        if first == allocated {
            self.cases
                .extend(round.cases.iter().map(|planned| CaseState {
                    case: planned.case.clone(),
                    standing: match planned.rejection {
                        Some(_) => CaseStanding::Rejected {},
                        None => CaseStanding::Pending { attempts: 0 },
                    },
                }));
            self.round_sha256 = Some(round.digest());
        } else if end > allocated || (end == allocated && self.round_sha256 != Some(round.digest()))
        {
            return Err(refused("the checkpoint was written for another round"));
        }
        Ok(())
    }
}

impl CampaignScheduler for Ledger {
    /// Lease up to `limit` pending cases of the allocated round.
    fn next_batch(&mut self, limit: usize) -> Vec<CaseRef> {
        let mut batch = Vec::new();
        for state in &mut self.cases {
            if batch.len() == limit {
                break;
            }
            let CaseStanding::Pending { attempts } = state.standing else {
                continue;
            };
            let attempt = attempts + 1;
            let lease = format!("lease-{}-{}-{attempt}", state.case.round, state.case.index);
            state.standing = CaseStanding::Leased {
                attempt,
                lease: Id::try_from(lease).expect("digits and hyphens form an ID"),
            };
            batch.push(state.case.clone());
        }
        batch
    }

    /// Settle one leased case. `Cancelled` returns the attempt, `Interrupted` uses it. A result for
    /// a case that is not leased is late and ignored.
    fn record(&mut self, result: &CaseResult) {
        let max = self.plan.limits.max_attempts;
        let Some(state) = self.state(&result.case) else {
            return;
        };
        let CaseStanding::Leased { attempt, .. } = state.standing else {
            return;
        };
        state.standing = match result.outcome.kind {
            OutcomeKind::Cancelled => CaseStanding::Pending {
                attempts: attempt - 1,
            },
            OutcomeKind::Interrupted => interrupted(attempt, max),
            _ => CaseStanding::Completed {
                attempts: attempt,
                result_sha256: result_digest(result),
            },
        };
    }

    fn checkpoint(&self) -> Result<Checkpoint, ContractError> {
        let checkpoint = Checkpoint {
            plan_sha256: self.plan.digest(),
            round_sha256: self.round_sha256.clone(),
            next_case: self.cases.len() as u32,
            cases: self.cases.clone(),
            corpus_sha256: self.corpus_sha256.clone(),
            elapsed_ms: DecimalU64(self.elapsed_ms),
            corpus_bytes: DecimalU64(self.corpus_bytes),
        };
        checkpoint.check(&self.plan)?;
        Ok(checkpoint)
    }

    /// Continue after a restart: a leased case counts as an interrupted attempt.
    fn restore(&mut self, checkpoint: Checkpoint) -> Result<(), ContractError> {
        checkpoint.check(&self.plan)?;
        self.round_sha256 = checkpoint.round_sha256;
        self.cases = checkpoint.cases;
        self.corpus_sha256 = checkpoint.corpus_sha256;
        self.corpus_bytes = checkpoint.corpus_bytes.0;
        self.elapsed_ms = checkpoint.elapsed_ms.0;
        for state in &mut self.cases {
            if let CaseStanding::Leased { attempt, .. } = state.standing {
                state.standing = interrupted(attempt, self.plan.limits.max_attempts);
            }
        }
        Ok(())
    }
}

fn interrupted(attempt: u8, max: u8) -> CaseStanding {
    if attempt < max {
        CaseStanding::Pending { attempts: attempt }
    } else {
        CaseStanding::Lost { attempts: attempt }
    }
}

fn result_digest(result: &CaseResult) -> Digest {
    Digest::of_record("tokenscope.campaign.v1/result", result)
}

/// Why [`DurableCampaign::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Every round of the plan is folded. Lost cases are in the ledger.
    Completed,
    /// The cancellation flag was set.
    Cancelled,
    /// The plan's `elapsed_ms` is used up.
    OutOfTime,
}

/// A guided campaign kept in a directory. Opening the directory again resumes it.
#[derive(Debug)]
pub struct DurableCampaign {
    dir: PathBuf,
    ledger: Ledger,
    feedback: Feedback,
    corpus: CampaignCorpus,
    rounds: Vec<Round>,
    // Held for the life of the value: one process per directory.
    _lock: fs::File,
}

impl DurableCampaign {
    /// Start a campaign in `dir`, or load the one there. A directory of another plan, budget
    /// included, or one that another process has open, is refused.
    pub fn open(dir: impl Into<PathBuf>, plan: &CampaignPlan) -> Result<Self, FeedbackError> {
        let dir = dir.into();
        plan.validate()?;
        for sub in ["runs", "rounds"] {
            let path = dir.join(sub);
            fs::create_dir_all(&path).map_err(|e| io_error(&path, e))?;
        }
        let path = dir.join("lock");
        let lock = fs::File::options()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        lock.try_lock()
            .map_err(|e| refused(format!("the campaign directory cannot be locked: {e}")))?;

        let path = dir.join("plan.json");
        match read_record(&path)? {
            None => save_record(&path, CampaignRecord::Plan(Box::new(plan.clone())))?,
            Some(CampaignRecord::Plan(saved)) if *saved == *plan => {}
            Some(_) => return Err(refused("the directory belongs to another plan")),
        }
        let corpus = CampaignCorpus::open(dir.join("corpus"), plan)?;
        let mut ledger = Ledger {
            plan: plan.clone(),
            round_sha256: None,
            cases: Vec::new(),
            corpus_sha256: corpus.manifest().digest(),
            corpus_bytes: 0,
            elapsed_ms: 0,
        };
        match read_record(&dir.join("checkpoint.json"))? {
            None => {}
            Some(CampaignRecord::Checkpoint(saved)) => {
                if saved.corpus_bytes.0 > 0 && corpus.manifest().entries.is_empty() {
                    return Err(refused("the corpus of the checkpoint is missing"));
                }
                ledger.restore(saved)?;
            }
            Some(_) => return Err(refused("checkpoint.json is not a checkpoint")),
        }
        Ok(Self {
            feedback: Feedback::new(plan.clone(), true)?,
            dir,
            ledger,
            corpus,
            rounds: Vec::new(),
            _lock: lock,
        })
    }

    /// Where every allocated case stands.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// The campaign corpus.
    pub fn corpus(&mut self) -> &mut CampaignCorpus {
        &mut self.corpus
    }

    /// Rounds folded so far by this value, including the ones rebuilt from disk.
    pub fn rounds(&self) -> &[Round] {
        &self.rounds
    }

    /// Run the remaining rounds on `worker`. Saved runs are not executed again. A cancelled or
    /// out-of-time campaign keeps every completed run and continues on the next call.
    pub fn run<W: ScenarioWorker>(
        &mut self,
        worker: &W,
        cancelled: &AtomicBool,
    ) -> Result<Stop, FeedbackError> {
        while !self.feedback.done() {
            if cancelled.load(Ordering::Relaxed) {
                return Ok(Stop::Cancelled);
            }
            let path = self
                .dir
                .join("rounds")
                .join(format!("{}.json", self.rounds.len()));
            let saved = match read_record(&path)? {
                None => None,
                Some(CampaignRecord::Results(results)) => Some(results),
                Some(_) => return Err(refused("a round file does not hold results")),
            };
            let mut stop = Stop::Cancelled;
            let (ledger, dir) = (&mut self.ledger, &self.dir);
            let round = self.feedback.run_round_with(
                saved.is_none().then_some(&mut self.corpus),
                false,
                |round, scenarios| {
                    execute(ledger, dir, worker, cancelled, round, scenarios)
                        .map(|done| done.map_err(|why| stop = why).ok())
                },
            )?;
            let Some(round) = round else {
                return Ok(stop);
            };
            match saved {
                Some(saved) if saved != round.results => {
                    return Err(refused("the replay does not match the saved round"));
                }
                Some(_) => {}
                None => save_record(&path, CampaignRecord::Results(round.results.clone()))?,
            }
            self.rounds.push(round);
            let manifest = self.corpus.manifest();
            self.ledger.corpus_sha256 = manifest.digest();
            self.ledger.corpus_bytes = manifest.entries.iter().map(|e| e.size_bytes.0).sum();
            save_checkpoint(&self.dir, &self.ledger)?;
        }
        Ok(Stop::Completed)
    }
}

type Settled = Result<Vec<Option<RunRecord>>, Stop>;

/// Settle every dispatched case of one round. `None` entries are lost cases.
fn execute<W: ScenarioWorker>(
    ledger: &mut Ledger,
    dir: &Path,
    worker: &W,
    cancelled: &AtomicBool,
    round: &RoundPlan,
    scenarios: &[Scenario],
) -> Result<Settled, FeedbackError> {
    ledger.allocate(round)?;
    let registry = ledger.plan.identity.registry_sha256.clone();
    let cases: Vec<&CaseRef> = round.dispatched().map(|c| &c.case).collect();
    let journal = dir.join("runs");
    let mut runs: Vec<Option<RunRecord>> = vec![None; cases.len()];

    // Completed evidence first. A run saved after the last checkpoint also counts.
    for ((case, scenario), slot) in cases.iter().zip(scenarios).zip(&mut runs) {
        let saved = read_journal(&journal, &scenario.id());
        let Some(state) = ledger.state(case) else {
            return Err(refused("the checkpoint does not list a case of its round"));
        };
        let (attempts, expected) = match &state.standing {
            CaseStanding::Completed {
                attempts,
                result_sha256,
            } => (*attempts, Some(result_sha256.clone())),
            CaseStanding::Pending { attempts } | CaseStanding::Lost { attempts }
                if saved.is_some() =>
            {
                ((*attempts).max(1), None)
            }
            _ => continue,
        };
        let run = saved.ok_or_else(|| {
            refused(format!(
                "the run of completed case {} is missing or unreadable",
                scenario.name
            ))
        })?;
        let digest = result_digest(&case_result(case, &run, &registry)?);
        if expected.is_some_and(|expected| expected != digest) {
            return Err(refused(format!(
                "the run of completed case {} does not match the checkpoint",
                scenario.name
            )));
        }
        state.standing = CaseStanding::Completed {
            attempts,
            result_sha256: digest,
        };
        *slot = Some(run);
    }
    save_checkpoint(dir, ledger)?;

    let execution = ledger.plan.limits.execution.clone();
    let limits = WorkerLimits {
        max_workers: usize::from(execution.max_workers),
        scenario_timeout: Duration::from_millis(execution.case_timeout_ms.into()),
        max_result_bytes: execution.max_response_bytes as usize,
        // Attempts are counted in the ledger, so that they survive a restart.
        max_attempts: 1,
    };
    // shortcut: a batch waits for its slowest case, so only running cases are ever leased; use a
    // work queue if uneven case times matter.
    let width = usize::from(execution.max_workers)
        .min(ledger.plan.limits.checkpoint_cases as usize)
        .clamp(1, MAX_CAMPAIGN_JOBS);
    // Only the last allocated round can have pending cases; an earlier one being replayed has none.
    while ledger
        .cases
        .iter()
        .any(|s| s.case.round == round.round && matches!(s.standing, CaseStanding::Pending { .. }))
    {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(Err(Stop::Cancelled));
        }
        if ledger.elapsed_ms >= ledger.plan.limits.elapsed_ms.0 {
            return Ok(Err(Stop::OutOfTime));
        }
        let batch = ledger.next_batch(width);
        let positions = batch
            .iter()
            .map(|case| cases.iter().position(|c| *c == case))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| refused("a pending case is not in the current round"))?;
        let todo: Vec<Scenario> = positions.iter().map(|&i| scenarios[i].clone()).collect();
        // The leases are durable before a worker starts, so a crash counts the attempt.
        save_checkpoint(dir, ledger)?;
        let started = Instant::now();
        let done = run_isolated_with(worker, &todo, limits, cancelled, Some(&journal));
        ledger.elapsed_ms += started.elapsed().as_millis() as u64;
        // A worker that cannot start is a setup error, not a loss: no attempt is used.
        let mut broken = done.refused;
        for (&at, slot) in positions.iter().zip(done.slots) {
            let case = cases[at];
            let result = match slot {
                ProcessSlot::Completed { run, .. } => {
                    // The journal does not sync; the checkpoint must not get ahead of the run.
                    let path = journal_path(&journal, &run.scenario_id);
                    let bytes = serde_json::to_vec(&run).map_err(|e| refused(e.to_string()))?;
                    write_atomic(&path, &bytes)?;
                    let result = case_result(case, &run, &registry)?;
                    runs[at] = Some(*run);
                    result
                }
                ProcessSlot::Interrupted {
                    failure: WorkerFailure::StartFailed { reason },
                    ..
                } => {
                    broken = Some(reason);
                    unrun_case(case, OutcomeKind::Cancelled, "the worker did not start")
                }
                ProcessSlot::Interrupted {
                    failure: WorkerFailure::Cancelled,
                    ..
                }
                | ProcessSlot::NotStarted { .. } => {
                    unrun_case(case, OutcomeKind::Cancelled, "cancelled")
                }
                ProcessSlot::Interrupted { .. } => {
                    unrun_case(case, OutcomeKind::Interrupted, "the worker was interrupted")
                }
            };
            ledger.record(&result);
        }
        save_checkpoint(dir, ledger)?;
        if let Some(reason) = broken {
            return Err(refused(format!("a worker cannot be started: {reason}")));
        }
    }
    Ok(Ok(runs))
}

fn read_record(path: &Path) -> Result<Option<CampaignRecord>, FeedbackError> {
    if !path.try_exists().map_err(|e| io_error(path, e))? {
        return Ok(None);
    }
    let text = read_document(path).map_err(|e| io_error(path, e))?;
    Ok(Some(CampaignEnvelope::from_json(&text)?.body))
}

fn save_record(path: &Path, record: CampaignRecord) -> Result<(), FeedbackError> {
    let envelope = CampaignEnvelope::new(record);
    envelope.validate()?;
    write_atomic(path, envelope.to_json().as_bytes())
}

fn save_checkpoint(dir: &Path, ledger: &Ledger) -> Result<(), FeedbackError> {
    save_record(
        &dir.join("checkpoint.json"),
        CampaignRecord::Checkpoint(ledger.checkpoint()?),
    )
}
