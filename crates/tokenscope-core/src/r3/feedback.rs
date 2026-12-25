//! R3 F15: feed executor observations into deterministic campaign rounds and keep a bounded corpus.
//!
//! Locations come from the trace that `Harness` records (build with `sbf-coverage` and use
//! `observed::observing_engine`); EXEC-1 has no field for them. Without them every case is recorded
//! as unavailable and selection falls back to input dimensions. No denominator is established, so
//! no record of this module ever supports a percentage.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use thiserror::Error;
use tokenscope_model::r3::execution_v2::{Outcome, OutcomeKind};
use tokenscope_model::r3::{ContractError, DecimalU64, Digest, Id, SafeText};
use tokenscope_model::trace::{ObservedBinaryLocations, RequiredPropertyOutcome, StepStatus};
use tokenscope_model::{CorpusCase, Expectation, OutcomeClass, RunRecord, Scenario};
use tokenscope_scenarios::Coverage;
use tokenscope_scenarios::r3::campaign_v1::{
    CampaignEnvelope, CampaignPlan, CampaignRecord, CaseRef, CaseResult, CorpusDisposition,
    CorpusEntry, CorpusManifest, CorpusOrigin, InterestReason, LocationObservation,
    ProgramCoverage, PropertyResult, PropertyStatus, RoundPlan, RoundResults, SelectionBasis,
    input_digest,
};

use crate::{Engine, read_document};

/// Why a round or a corpus operation failed.
#[derive(Debug, Error)]
pub enum FeedbackError {
    /// A CAMPAIGN-1 record is invalid or unsupported.
    #[error(transparent)]
    Contract(#[from] ContractError),
    /// Filesystem failure.
    #[error("campaign corpus I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// The evidence or the corpus does not allow the operation.
    #[error("{0}")]
    Refused(String),
}

pub(crate) fn refused(reason: impl Into<String>) -> FeedbackError {
    FeedbackError::Refused(reason.into())
}

// Corpus -----------------------------------------------------------------------------------------

/// What an import did with each entry of the source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Imported {
    /// Kept and usable.
    pub added: usize,
    /// Kept as evidence only, because it belongs to another target, executable or runtime, or was
    /// already quarantined.
    pub quarantined: usize,
    /// The input was already in the corpus.
    pub duplicates: usize,
    /// No room within the plan's corpus limits.
    pub dropped: usize,
}

/// A corpus directory for one target, executable and runtime: `manifest.json` (a CAMPAIGN-1
/// envelope) and `cases/<file digest>.json`. Copying the directory exports it.
// shortcut: one writer per directory and the whole manifest is rewritten per change. F16 workers never
// write it; add a lock and a journal if several processes must share one corpus.
#[derive(Debug)]
pub struct CampaignCorpus {
    dir: PathBuf,
    manifest: CorpusManifest,
    max_entries: usize,
    max_bytes: u64,
}

impl CampaignCorpus {
    /// Open or start the corpus of `plan` in `dir`. A corpus of another target, executable or
    /// runtime, or with a missing or altered case file, is refused.
    pub fn open(dir: impl Into<PathBuf>, plan: &CampaignPlan) -> Result<Self, FeedbackError> {
        let identity = &plan.identity;
        let mut corpus = Self {
            dir: dir.into(),
            manifest: CorpusManifest {
                target: identity.target.clone(),
                target_sha256: identity.target_sha256.clone(),
                runtime_sha256: identity.runtime_sha256.clone(),
                entries: Vec::new(),
            },
            max_entries: plan.limits.corpus_entries as usize,
            max_bytes: plan.limits.corpus_bytes.0,
        };
        if corpus
            .dir
            .join("manifest.json")
            .try_exists()
            .map_err(|e| io_error(&corpus.dir, e))?
        {
            let (saved, _) = read_manifest(&corpus.dir)?;
            if (&saved.target, &saved.target_sha256, &saved.runtime_sha256)
                != (
                    &identity.target,
                    &identity.target_sha256,
                    &identity.runtime_sha256,
                )
            {
                return Err(refused(
                    "the corpus belongs to another target, executable or runtime",
                ));
            }
            for entry in &saved.entries {
                load_case(&corpus.dir, entry)?;
            }
            corpus.manifest = saved;
        }
        Ok(corpus)
    }

    /// The versioned manifest, sorted by input digest.
    pub fn manifest(&self) -> &CorpusManifest {
        &self.manifest
    }

    /// Cases that may run again. Quarantined cases never do.
    pub fn runnable(&self) -> Result<Vec<CorpusCase>, FeedbackError> {
        self.manifest
            .entries
            .iter()
            .filter(|e| !matches!(e.disposition, CorpusDisposition::Quarantined { .. }))
            .map(|e| load_case(&self.dir, e))
            .collect()
    }

    /// Accept a case that produced a finding as a regression. It is never evicted afterwards.
    pub fn accept_regression(&mut self, input: &Digest) -> Result<(), FeedbackError> {
        let mut next = self.manifest.clone();
        let entry = next
            .entries
            .iter_mut()
            .find(|e| e.input_sha256 == *input)
            .filter(|e| {
                e.finding_sha256.is_some()
                    && !matches!(e.disposition, CorpusDisposition::Quarantined { .. })
            })
            .ok_or_else(|| refused("only a usable case with a finding can be a regression"))?;
        entry.disposition = CorpusDisposition::AcceptedRegression {};
        if !entry.reasons.contains(&InterestReason::Regression) {
            entry.reasons.push(InterestReason::Regression);
            entry.reasons.sort_unstable();
        }
        save_manifest(&self.dir, &next)?;
        self.manifest = next;
        Ok(())
    }

    /// Import another corpus directory. Every source file is checked before anything is written.
    pub fn import(&mut self, from: &Path) -> Result<Imported, FeedbackError> {
        let (source, text) = read_manifest(from)?;
        let source_sha256 = Digest::of_bytes(text.as_bytes());
        let cases = source
            .entries
            .iter()
            .map(|e| load_case(from, e))
            .collect::<Result<Vec<_>, _>>()?;
        let mut done = Imported::default();
        for (mut entry, case) in source.entries.into_iter().zip(cases) {
            let compatible = entry.target_sha256 == self.manifest.target_sha256
                && entry.runtime_sha256 == self.manifest.runtime_sha256
                && case.scenario.target == self.manifest.target.as_str();
            entry.origin = CorpusOrigin::Imported {
                source_sha256: source_sha256.clone(),
            };
            if !compatible && !matches!(entry.disposition, CorpusDisposition::Quarantined { .. }) {
                entry.disposition = CorpusDisposition::Quarantined {
                    reason: SafeText::sanitize("another target, executable or runtime"),
                };
            }
            let quarantined = matches!(entry.disposition, CorpusDisposition::Quarantined { .. });
            if self.position(&entry).is_none() {
                done.duplicates += 1;
            } else if !self.insert(entry, &case_bytes(&case))? {
                done.dropped += 1;
            } else if quarantined {
                done.quarantined += 1;
            } else {
                done.added += 1;
            }
        }
        Ok(done)
    }

    /// Where `entry` would go: `None` for a duplicate input. A usable case replaces a quarantined
    /// one of the same input.
    fn position(&self, entry: &CorpusEntry) -> Option<Result<usize, usize>> {
        let quarantined =
            |e: &CorpusEntry| matches!(e.disposition, CorpusDisposition::Quarantined { .. });
        match self
            .manifest
            .entries
            .binary_search_by(|e| e.input_sha256.cmp(&entry.input_sha256))
        {
            Err(at) => Some(Err(at)),
            Ok(at) if quarantined(&self.manifest.entries[at]) && !quarantined(entry) => {
                Some(Ok(at))
            }
            Ok(_) => None,
        }
    }

    /// Add one entry within the limits. A usable newcomer evicts candidates that have fewer reasons
    /// (then more bytes). `false` when the input is known or there is no room.
    fn insert(&mut self, entry: CorpusEntry, bytes: &[u8]) -> Result<bool, FeedbackError> {
        fn rank(e: &CorpusEntry) -> (usize, Reverse<u64>, Reverse<&Digest>) {
            (
                e.reasons.len(),
                Reverse(e.size_bytes.0),
                Reverse(&e.input_sha256),
            )
        }
        let Some(at) = self.position(&entry) else {
            return Ok(false);
        };
        let mut next = self.manifest.clone();
        let mut removed = Vec::new();
        if let Ok(at) = at {
            removed.push(next.entries.remove(at));
        }
        let mut size: u64 = next.entries.iter().map(|e| e.size_bytes.0).sum();
        let mut victims: Vec<&CorpusEntry> = self
            .manifest
            .entries
            .iter()
            .filter(|e| matches!(e.disposition, CorpusDisposition::Candidate {}))
            .filter(|_| !matches!(entry.disposition, CorpusDisposition::Quarantined { .. }))
            .filter(|e| rank(e) < rank(&entry))
            .collect();
        victims.sort_by_key(|e| rank(e));
        let mut victims = victims.into_iter();
        while next.entries.len() >= self.max_entries
            || size.saturating_add(entry.size_bytes.0) > self.max_bytes
        {
            let Some(victim) = victims.next() else {
                return Ok(false);
            };
            next.entries
                .retain(|e| e.input_sha256 != victim.input_sha256);
            size -= victim.size_bytes.0;
            removed.push(victim.clone());
        }
        let at = next
            .entries
            .partition_point(|e| e.input_sha256 < entry.input_sha256);
        let file = case_path(&self.dir, &entry.case_file_sha256);
        let cases = self.dir.join("cases");
        fs::create_dir_all(&cases).map_err(|e| io_error(&cases, e))?;
        write_atomic(&file, bytes)?;
        let kept = entry.case_file_sha256.clone();
        next.entries.insert(at, entry);
        save_manifest(&self.dir, &next)?;
        self.manifest = next;
        for old in removed {
            if old.case_file_sha256 != kept {
                // An orphan file is harmless: only the manifest says what the corpus holds.
                let _ = fs::remove_file(case_path(&self.dir, &old.case_file_sha256));
            }
        }
        Ok(true)
    }
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> FeedbackError {
    FeedbackError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn case_path(dir: &Path, file: &Digest) -> PathBuf {
    dir.join("cases").join(format!("{file}.json"))
}

fn case_bytes(case: &CorpusCase) -> Vec<u8> {
    (case.to_json() + "\n").into_bytes()
}

fn read_manifest(dir: &Path) -> Result<(CorpusManifest, String), FeedbackError> {
    let path = dir.join("manifest.json");
    let text = read_document(&path).map_err(|e| io_error(&path, e))?;
    match CampaignEnvelope::from_json(&text)?.body {
        CampaignRecord::Corpus(manifest) => Ok((manifest, text)),
        _ => Err(refused("manifest.json is not a corpus manifest")),
    }
}

fn save_manifest(dir: &Path, manifest: &CorpusManifest) -> Result<(), FeedbackError> {
    let envelope = CampaignEnvelope::new(CampaignRecord::Corpus(manifest.clone()));
    envelope.validate()?;
    write_atomic(&dir.join("manifest.json"), envelope.to_json().as_bytes())
}

fn load_case(dir: &Path, entry: &CorpusEntry) -> Result<CorpusCase, FeedbackError> {
    let path = case_path(dir, &entry.case_file_sha256);
    let text = read_document(&path).map_err(|e| io_error(&path, e))?;
    let altered = || refused(format!("{} does not match the manifest", path.display()));
    if text.len() as u64 != entry.size_bytes.0
        || Digest::of_bytes(text.as_bytes()) != entry.case_file_sha256
    {
        return Err(altered());
    }
    let case = CorpusCase::from_json(&text).map_err(|_| altered())?;
    if input_digest(&case.scenario) != entry.input_sha256 {
        return Err(altered());
    }
    Ok(case)
}

/// Replace `path` so that a crash leaves the old or the new content.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), FeedbackError> {
    let temporary = path.with_extension("tmp");
    let write = || {
        let mut file = fs::File::create(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        match path.parent() {
            Some(parent) => fs::File::open(parent)?.sync_all(),
            None => Ok(()),
        }
    };
    write().map_err(|e| io_error(path, e))
}

// Rounds -----------------------------------------------------------------------------------------

/// One completed round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    /// The cases and what their parents were chosen on.
    pub plan: RoundPlan,
    /// Their results and the cumulative coverage.
    pub results: RoundResults,
}

/// A campaign's rounds and what they have observed so far. `guided: false` is the unguided control:
/// the same positions, seeds and budget, never a parent.
#[derive(Debug, Clone)]
pub struct Feedback {
    plan: CampaignPlan,
    guided: bool,
    round: u32,
    previous: Option<Digest>,
    parents: Vec<Scenario>,
    without_observed: u32,
    locations: BTreeSet<(String, String, u64)>,
    transitions: BTreeSet<Id>,
    properties: BTreeSet<(Id, u8)>,
    dimensions: Coverage,
    programs: BTreeMap<Digest, BTreeSet<u64>>,
    gaps: bool,
}

/// What one case added.
struct Candidate {
    locations: usize,
    semantic: usize,
    cells: usize,
    input: Digest,
    scenario: Scenario,
}

impl Feedback {
    /// Start a campaign at round 0.
    pub fn new(plan: CampaignPlan, guided: bool) -> Result<Self, FeedbackError> {
        plan.validate()?;
        Ok(Self {
            plan,
            guided,
            round: 0,
            previous: None,
            parents: Vec::new(),
            without_observed: 0,
            locations: BTreeSet::new(),
            transitions: BTreeSet::new(),
            properties: BTreeSet::new(),
            dimensions: Coverage::new(),
            programs: BTreeMap::new(),
            gaps: false,
        })
    }

    /// Whether every round of the plan has run.
    pub fn done(&self) -> bool {
        self.plan.round_size(self.round) == 0
    }

    /// Run the next round on `engine` and keep its interesting cases in `corpus`. Even positions
    /// mutate the best parents of an earlier round, odd positions stay fresh. The number of `jobs`
    /// does not change the result. `None` when the campaign is done or cancelled; cancellation
    /// discards the round.
    pub fn run_round(
        &mut self,
        engine: &Engine,
        corpus: &mut CampaignCorpus,
        jobs: NonZeroUsize,
        cancelled: &AtomicBool,
    ) -> Result<Option<Round>, FeedbackError> {
        let extended = engine.registry().len() > tokenscope_invariants::catalog().len();
        let (target, seed) = (
            self.plan.identity.target.clone(),
            self.plan.identity.root_seed.0,
        );
        self.run_round_with(Some(corpus), extended, |_, scenarios| {
            Ok(engine
                .run_campaign_parallel(target.as_str(), seed, scenarios, jobs, cancelled)
                .map(|campaign| campaign.runs.into_iter().map(Some).collect()))
        })
    }

    /// [`run_round`](Self::run_round) over any executor. `execute` returns one entry per dispatched
    /// case, `None` for a case that was lost, or `None` overall to discard the round. Without a
    /// `corpus` the round was folded before and only the campaign state is rebuilt.
    pub(crate) fn run_round_with(
        &mut self,
        mut corpus: Option<&mut CampaignCorpus>,
        extended: bool,
        execute: impl FnOnce(
            &RoundPlan,
            &[Scenario],
        ) -> Result<Option<Vec<Option<RunRecord>>>, FeedbackError>,
    ) -> Result<Option<Round>, FeedbackError> {
        if self.done() {
            return Ok(None);
        }
        let identity = &self.plan.identity;
        if let Some(corpus) = corpus.as_deref()
            && (
                &corpus.manifest.target,
                &corpus.manifest.target_sha256,
                &corpus.manifest.runtime_sha256,
            ) != (
                &identity.target,
                &identity.target_sha256,
                &identity.runtime_sha256,
            )
        {
            return Err(refused("the corpus belongs to another campaign"));
        }
        let generated = (0..self.plan.round_size(self.round))
            .map(|index| {
                let parent = (index % 2 == 0 && !self.parents.is_empty())
                    .then(|| &self.parents[(index / 2) as usize % self.parents.len()]);
                self.plan.generate(self.round, index, parent)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let basis = if self.parents.is_empty() {
            SelectionBasis::Unguided {}
        } else if self.without_observed > 0 {
            SelectionBasis::DimensionsOnly {
                without_observed: self.without_observed,
            }
        } else {
            SelectionBasis::Observed {}
        };
        let round = RoundPlan::new(
            &self.plan,
            self.round,
            self.previous.clone(),
            basis,
            generated.iter().map(|c| c.planned.clone()).collect(),
        )?;
        let dispatched: Vec<_> = generated
            .iter()
            .filter(|c| c.planned.rejection.is_none())
            .collect();
        let scenarios: Vec<_> = dispatched.iter().map(|c| c.scenario.clone()).collect();
        let Some(runs) = execute(&round, &scenarios)? else {
            return Ok(None);
        };
        if runs.len() != dispatched.len() {
            return Err(refused("the executor did not settle every dispatched case"));
        }

        // Refuse another executable before anything is saved. A truncated set cannot show this.
        let complete_binaries: Vec<_> = runs
            .iter()
            .flatten()
            .filter_map(|r| r.trace.as_ref()?.instruction_coverage.as_ref())
            .filter(|c| !c.truncated)
            .flat_map(|c| &c.binaries)
            .collect();
        if !complete_binaries.is_empty()
            && complete_binaries
                .iter()
                .all(|b| b.elf_sha256 != identity.target_sha256.as_str())
        {
            return Err(refused(
                "the runs did not execute the plan's target executable",
            ));
        }

        // All state changes go to a copy, so a refused or failed round can be run again. Corpus
        // writes repeat safely, because a known input adds nothing.
        let mut next = self.clone();
        let mut results = Vec::new();
        let mut candidates = Vec::new();
        let mut without_observed = 0;
        for (case, run) in dispatched.iter().zip(&runs) {
            let Some(run) = run else {
                next.gaps = true;
                results.push(unrun_case(
                    &case.planned.case,
                    OutcomeKind::Interrupted,
                    "lost: every attempt was interrupted",
                ));
                continue;
            };
            let result = case_result(&case.planned.case, run, &identity.registry_sha256)?;
            let (_, binaries) = observe_locations(run);
            let complete = matches!(result.locations, LocationObservation::Observed { .. });
            next.gaps |= !complete;
            let mut new_locations = 0;
            for binary in binaries {
                next.programs
                    .entry(Digest::try_from(binary.elf_sha256.as_str())?)
                    .or_default()
                    .extend(&binary.instruction_indices);
                // A truncated set is a lower bound: it counts as observed and never ranks a case.
                if complete {
                    for &pc in &binary.instruction_indices {
                        new_locations += usize::from(next.locations.insert((
                            binary.program_id.clone(),
                            binary.elf_sha256.clone(),
                            pc,
                        )));
                    }
                }
            }

            // A case whose setup failed tested nothing.
            if run.trace.is_some() {
                let mut reasons = Vec::new();
                if new_locations > 0 {
                    reasons.push(InterestReason::NewLocation);
                }
                let new_transitions = result
                    .transitions
                    .iter()
                    .filter(|t| next.transitions.insert((*t).clone()))
                    .count();
                if new_transitions > 0 {
                    reasons.push(InterestReason::NewTransition);
                }
                let new_properties = result
                    .properties
                    .iter()
                    .filter(|p| {
                        next.properties
                            .insert((p.property_id.clone(), p.status as u8))
                    })
                    .count();
                if new_properties > 0 {
                    reasons.push(InterestReason::NewPropertyOutcome);
                }
                let cells = next.dimensions.add(&case.scenario);
                let input = case.planned.input_sha256.clone();
                if !reasons.is_empty()
                    && let Some(corpus) = corpus.as_deref_mut()
                {
                    let saved = CorpusCase::new(
                        format!("campaign {}", case.scenario.name),
                        case.scenario.clone(),
                        Expectation::from_run(run),
                    )
                    .with_extended(
                        extended
                            || run.findings.iter().any(|f| {
                                tokenscope_invariants::catalog()
                                    .iter()
                                    .all(|d| d.id != f.invariant_id)
                            }),
                    );
                    let bytes = case_bytes(&saved);
                    let violations = &saved.expect.violated;
                    corpus.insert(
                        CorpusEntry {
                            input_sha256: input.clone(),
                            case_file_sha256: Digest::of_bytes(&bytes),
                            size_bytes: DecimalU64(bytes.len() as u64),
                            seed: case.planned.seed,
                            target_sha256: identity.target_sha256.clone(),
                            runtime_sha256: identity.runtime_sha256.clone(),
                            origin: CorpusOrigin::Campaign {
                                campaign_sha256: identity.digest(),
                                profile_sha256: identity.profile.digest(),
                                case: case.planned.case.clone(),
                            },
                            reasons,
                            finding_sha256: (!violations.is_empty()).then(|| {
                                Digest::of_record("tokenscope.campaign.v1/finding", violations)
                            }),
                            minimized_from: None,
                            disposition: CorpusDisposition::Candidate {},
                        },
                        &bytes,
                    )?;
                }
                if new_locations + new_transitions + new_properties + cells > 0 {
                    without_observed += u32::from(!complete);
                    candidates.push(Candidate {
                        locations: new_locations,
                        semantic: new_transitions + new_properties,
                        cells,
                        input,
                        scenario: case.scenario.clone(),
                    });
                }
            }
            results.push(result);
        }
        let results = RoundResults {
            campaign_sha256: identity.digest(),
            round_sha256: round.digest(),
            results,
            coverage: next
                .programs
                .iter()
                .map(|(elf, pcs)| ProgramCoverage {
                    executable_sha256: elf.clone(),
                    observed: u32::try_from(pcs.len()).unwrap_or(u32::MAX),
                    executable: None,
                    complete: !next.gaps,
                })
                .collect(),
        };
        results.check(&round)?;

        // Keep the earlier parents when this round added nothing.
        if next.guided && !candidates.is_empty() {
            if without_observed == 0 {
                candidates.sort_by(|a, b| {
                    (b.locations, b.semantic, b.cells, &a.input).cmp(&(
                        a.locations,
                        a.semantic,
                        a.cells,
                        &b.input,
                    ))
                });
            } else {
                candidates.sort_by(|a, b| (b.cells, &a.input).cmp(&(a.cells, &b.input)));
            }
            next.parents = candidates.into_iter().map(|c| c.scenario).collect();
            next.without_observed = without_observed;
        }
        next.previous = Some(results.digest());
        next.round += 1;
        *self = next;
        Ok(Some(Round {
            plan: round,
            results,
        }))
    }
}

/// The stable result of one case that ran.
pub(crate) fn case_result(
    case: &CaseRef,
    run: &RunRecord,
    registry: &Digest,
) -> Result<CaseResult, FeedbackError> {
    let properties = observe_properties(run, registry)?;
    let violated = properties
        .iter()
        .any(|p| p.status == PropertyStatus::Violated);
    let failed = run.trace.iter().any(|t| {
        t.steps
            .iter()
            .any(|s| matches!(s.status, StepStatus::Failed { .. }))
    });
    let execution = match run.outcome {
        OutcomeClass::SetupError => OutcomeKind::SetupError,
        _ if failed => OutcomeKind::ExecutionFailed,
        _ => OutcomeKind::Executed,
    };
    let run_sha256 = match &run.trace {
        Some(_) => Some(Digest::of_bytes(
            &serde_json::to_vec(run).map_err(|e| refused(e.to_string()))?,
        )),
        None => None,
    };
    Ok(CaseResult {
        case: case.clone(),
        outcome: if violated {
            Outcome {
                kind: OutcomeKind::InvariantViolated,
                execution: Some(execution),
            }
        } else {
            Outcome::of(execution)
        },
        run_sha256,
        locations: observe_locations(run).0,
        transitions: observe_transitions(run)?,
        properties,
    })
}

/// The result of a case that has no run.
pub(crate) fn unrun_case(case: &CaseRef, kind: OutcomeKind, reason: &str) -> CaseResult {
    CaseResult {
        case: case.clone(),
        outcome: Outcome::of(kind),
        run_sha256: None,
        locations: LocationObservation::Unavailable {
            reason: SafeText::sanitize(reason),
        },
        transitions: Vec::new(),
        properties: Vec::new(),
    }
}

fn observe_locations(run: &RunRecord) -> (LocationObservation, &[ObservedBinaryLocations]) {
    let unavailable = |reason| {
        let reason = SafeText::sanitize(reason);
        (LocationObservation::Unavailable { reason }, &[][..])
    };
    let Some(coverage) = run
        .trace
        .as_ref()
        .and_then(|t| t.instruction_coverage.as_ref())
    else {
        return unavailable("no instruction locations were collected");
    };
    if coverage.validate().is_err() {
        return unavailable("the instruction location record is malformed");
    }
    let count = u32::try_from(coverage.location_count()).unwrap_or(u32::MAX);
    let sha256 = Digest::of_record("tokenscope.campaign.v1/locations", &coverage.binaries);
    let observation = if coverage.truncated {
        LocationObservation::Truncated { count, sha256 }
    } else {
        LocationObservation::Observed { count, sha256 }
    };
    (observation, &coverage.binaries)
}

/// Which action kinds succeeded or were refused.
fn observe_transitions(run: &RunRecord) -> Result<Vec<Id>, ContractError> {
    let mut out = BTreeSet::new();
    for step in run.trace.iter().flat_map(|t| &t.steps) {
        let status = match step.status {
            StepStatus::Ok => "ok",
            StepStatus::Failed { .. } => "failed",
        };
        out.insert(Id::try_from(format!(
            "{}:{status}",
            step.action.kind_name()
        ))?);
    }
    Ok(out.into_iter().collect())
}

/// Violations from the findings, and held or unestablished properties from the required-property
/// ledger. A property without a finding and without a ledger record is not reported as held.
fn observe_properties(
    run: &RunRecord,
    registry: &Digest,
) -> Result<Vec<PropertyResult>, ContractError> {
    let mut status = BTreeMap::new();
    let ledger = run
        .trace
        .as_ref()
        .and_then(|t| t.required_property_evidence.as_ref());
    for property in ledger.iter().flat_map(|l| &l.properties) {
        let outcomes = || property.positions.iter().map(|p| &p.outcome);
        let held = |o: &RequiredPropertyOutcome| matches!(o, RequiredPropertyOutcome::Held);
        let value = if outcomes().any(|o| matches!(o, RequiredPropertyOutcome::Violated { .. })) {
            PropertyStatus::Violated
        } else if outcomes().any(held)
            && outcomes()
                .all(|o| held(o) || matches!(o, RequiredPropertyOutcome::Inapplicable { .. }))
        {
            PropertyStatus::Held
        } else {
            PropertyStatus::NotEstablished
        };
        status.insert(property.property_id.as_str(), value);
    }
    for finding in &run.findings {
        status.insert(finding.invariant_id.as_str(), PropertyStatus::Violated);
    }
    status
        .into_iter()
        .map(|(id, status)| {
            Ok(PropertyResult {
                property_id: Id::try_from(id)?,
                definition_sha256: Digest::of_record(
                    "tokenscope.campaign.v1/property",
                    &(id, registry),
                ),
                status,
            })
        })
        .collect()
}
