//! Campaign-level analysis: observed coverage across a campaign, deterministic differential
//! comparison of two campaigns, and the record of a stateful multi-target chain.
//!
//! Everything here is a pure function of saved campaigns, with no clock and no randomness, so the
//! same inputs give byte-identical JSON. Unknown and unavailable are explicit values, never zero.
//! Coverage states which locations ran. It states no denominator and no percentage.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::surface::{SURFACE_VERSION, envelope, printable};
use crate::{Campaign, OutcomeClass, RunRecord, Snapshot};

/// Schema identifier of [`CampaignCoverage::to_json`].
pub const CAMPAIGN_COVERAGE_SCHEMA: &str = "tokenscope.campaign-coverage";
/// Schema identifier of [`DifferentialComparison::to_json`].
pub const DIFFERENTIAL_COMPARISON_SCHEMA: &str = "tokenscope.differential-comparison";
/// Schema identifier of [`StatefulChain::to_json`].
pub const STATEFUL_CHAIN_SCHEMA: &str = "tokenscope.stateful-chain";

fn hex8(bytes: &[u8]) -> String {
    Digest::finalize(Sha256::new_with_prefix(bytes))
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn outcome_name(outcome: OutcomeClass) -> String {
    serde_json::to_value(outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

// ---- observed campaign coverage -------------------------------------------------------------

/// What coverage collection achieved across a campaign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// Every run carries complete (not truncated) observed coverage.
    Observed,
    /// Some runs carry coverage and the rest are unavailable or truncated. The union is a lower bound.
    Partial,
    /// No run carries coverage. Nothing is said about what executed.
    Unavailable,
}

/// Unique executed locations of one program binary across the campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BinaryCoverage {
    /// Base58 program ID.
    pub program_id: String,
    /// Lowercase SHA-256 of the loaded ELF.
    pub elf_sha256: String,
    /// Unique instruction indices seen in any run.
    pub locations: u64,
}

/// One run's contribution, in campaign order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageStep {
    /// The run's scenario ID.
    pub scenario_id: String,
    /// `observed`, `truncated` (collected but incomplete, not counted) or `unavailable`.
    pub collection: &'static str,
    /// New unique locations this run added. `None` when the run contributed nothing countable.
    pub new_locations: Option<u64>,
    /// Unique locations seen up to and including this run.
    pub cumulative_locations: u64,
}

/// Observed instruction coverage aggregated over a campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CampaignCoverage {
    /// Campaign ID.
    pub campaign_id: String,
    /// Overall status.
    pub status: CoverageStatus,
    /// Runs in the campaign.
    pub runs: u64,
    /// Runs with complete observed coverage.
    pub runs_observed: u64,
    /// Runs whose collection hit its limit. Their locations are not counted.
    pub runs_truncated: u64,
    /// Runs without any coverage record.
    pub runs_unavailable: u64,
    /// Unique locations per binary, sorted.
    pub binaries: Vec<BinaryCoverage>,
    /// Unique locations over all binaries.
    pub total_locations: u64,
    /// Per-run growth, in campaign order.
    pub steps: Vec<CoverageStep>,
}

impl CampaignCoverage {
    /// Aggregate the coverage records of `campaign`'s runs.
    pub fn from_campaign(campaign: &Campaign) -> Self {
        let mut union: BTreeMap<(String, String), BTreeSet<u64>> = BTreeMap::new();
        let (mut observed, mut truncated, mut unavailable) = (0u64, 0u64, 0u64);
        let mut steps = Vec::with_capacity(campaign.runs.len());
        let mut total = 0u64;
        for run in &campaign.runs {
            let record = run
                .trace
                .as_ref()
                .and_then(|t| t.instruction_coverage.as_ref());
            let (collection, new) = match record {
                None => {
                    unavailable += 1;
                    ("unavailable", None)
                }
                Some(c) if c.truncated => {
                    truncated += 1;
                    ("truncated", None)
                }
                Some(c) => {
                    observed += 1;
                    let mut added = 0u64;
                    for binary in &c.binaries {
                        let set = union
                            .entry((binary.program_id.clone(), binary.elf_sha256.clone()))
                            .or_default();
                        for index in &binary.instruction_indices {
                            if set.insert(*index) {
                                added += 1;
                            }
                        }
                    }
                    total += added;
                    ("observed", Some(added))
                }
            };
            steps.push(CoverageStep {
                scenario_id: run.scenario_id.clone(),
                collection,
                new_locations: new,
                cumulative_locations: total,
            });
        }
        let runs = campaign.runs.len() as u64;
        let status = if runs > 0 && observed == runs {
            CoverageStatus::Observed
        } else if observed == 0 {
            CoverageStatus::Unavailable
        } else {
            CoverageStatus::Partial
        };
        Self {
            campaign_id: campaign.id.clone(),
            status,
            runs,
            runs_observed: observed,
            runs_truncated: truncated,
            runs_unavailable: unavailable,
            binaries: union
                .into_iter()
                .map(|((program_id, elf_sha256), set)| BinaryCoverage {
                    program_id,
                    elf_sha256,
                    locations: set.len() as u64,
                })
                .collect(),
            total_locations: total,
            steps,
        }
    }

    /// JSON view.
    pub fn to_json(&self) -> String {
        envelope(
            CAMPAIGN_COVERAGE_SCHEMA,
            SURFACE_VERSION,
            json!({
                "campaign_id": self.campaign_id,
                "status": self.status,
                "runs": self.runs,
                "runs_observed": self.runs_observed,
                "runs_truncated": self.runs_truncated,
                "runs_unavailable": self.runs_unavailable,
                "binaries": self.binaries,
                "total_locations": self.total_locations,
                "steps": self.steps,
                "denominator": "not established",
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Observed coverage of {}: {:?} ({} of {} runs observed, {} truncated, {} unavailable)",
            printable(&self.campaign_id),
            self.status,
            self.runs_observed,
            self.runs,
            self.runs_truncated,
            self.runs_unavailable
        );
        let _ = writeln!(
            out,
            "  {} unique locations (no denominator: this is not a percentage)",
            self.total_locations
        );
        for b in &self.binaries {
            let _ = writeln!(
                out,
                "  {} {}: {}",
                printable(&b.program_id),
                &b.elf_sha256[..12.min(b.elf_sha256.len())],
                b.locations
            );
        }
        out
    }
}

// ---- differential comparison ----------------------------------------------------------------

/// How the executed locations of one scenario compare on the two sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LocationComparison {
    /// One side has no usable coverage record.
    Unavailable,
    /// The two sides ran different binaries, so instruction indices do not correspond.
    Incomparable {
        /// Why.
        reason: String,
    },
    /// At least one binary (same program ID and ELF digest) ran on both sides. Locations are
    /// compared only within such binaries.
    Compared {
        /// Binaries present on both sides.
        binaries_compared: u64,
        /// Binaries present on one side only. Their locations are not counted below.
        binaries_unmatched: u64,
        /// Locations only the left side ran.
        only_left: u64,
        /// Locations only the right side ran.
        only_right: u64,
        /// Locations both ran.
        shared: u64,
    },
}

/// One scenario paired across the two campaigns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DifferentialEntry {
    /// The pairing key (scenario name, then occurrence).
    pub case: String,
    /// `same`, `outcome_differs`, `findings_differ`, `only_left` or `only_right`.
    pub difference: &'static str,
    /// Left outcome, absent when the case is only on the right.
    pub left_outcome: Option<String>,
    /// Right outcome, absent when the case is only on the left.
    pub right_outcome: Option<String>,
    /// Sorted invariant IDs violated on the left.
    pub left_invariants: Vec<String>,
    /// Sorted invariant IDs violated on the right.
    pub right_invariants: Vec<String>,
    /// Names of final-state fields that differ. `None` when either final state is unavailable.
    pub differing_state: Option<Vec<String>>,
    /// Coverage comparison.
    pub locations: LocationComparison,
}

/// A deterministic comparison of two campaigns, paired by scenario name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DifferentialComparison {
    /// Content-derived ID (`dc_` + 16 hex) over the two campaign IDs and the entries.
    pub id: String,
    /// Left campaign ID.
    pub left_campaign: String,
    /// Left target.
    pub left_target: String,
    /// Right campaign ID.
    pub right_campaign: String,
    /// Right target.
    pub right_target: String,
    /// Paired cases, in the left campaign's order, then right-only cases.
    pub entries: Vec<DifferentialEntry>,
}

fn invariants(run: &RunRecord) -> Vec<String> {
    let mut ids: Vec<String> = run
        .findings
        .iter()
        .map(|f| f.invariant_id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn final_snapshot(run: &RunRecord) -> Option<Snapshot> {
    let trace = run.trace.as_ref()?;
    Some(trace.steps.last().map_or(trace.initial, |s| s.after))
}

fn differing_fields(a: &Snapshot, b: &Snapshot) -> Vec<String> {
    let (Ok(Value::Object(a)), Ok(Value::Object(b))) =
        (serde_json::to_value(a), serde_json::to_value(b))
    else {
        return Vec::new();
    };
    let mut names: Vec<String> = a
        .iter()
        .filter(|(k, v)| b.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();
    names.sort();
    names
}

fn compare_locations(left: &RunRecord, right: &RunRecord) -> LocationComparison {
    fn record(r: &RunRecord) -> Option<&crate::InstructionCoverageObservation> {
        r.trace
            .as_ref()
            .and_then(|t| t.instruction_coverage.as_ref())
            .filter(|c| !c.truncated)
    }
    let (Some(l), Some(r)) = (record(left), record(right)) else {
        return LocationComparison::Unavailable;
    };
    let index =
        |c: &crate::InstructionCoverageObservation| -> BTreeMap<(String, String), BTreeSet<u64>> {
            c.binaries
                .iter()
                .map(|b| {
                    (
                        (b.program_id.clone(), b.elf_sha256.clone()),
                        b.instruction_indices.iter().copied().collect(),
                    )
                })
                .collect()
        };
    let (a, b) = (index(l), index(r));
    let matched: Vec<&(String, String)> = a.keys().filter(|k| b.contains_key(*k)).collect();
    if matched.is_empty() {
        return LocationComparison::Incomparable {
            reason: "the runs share no binary (same program ID and ELF digest)".into(),
        };
    }
    let (mut only_left, mut only_right, mut shared) = (0u64, 0u64, 0u64);
    for key in &matched {
        let (x, y) = (&a[*key], &b[*key]);
        only_left += x.difference(y).count() as u64;
        only_right += y.difference(x).count() as u64;
        shared += x.intersection(y).count() as u64;
    }
    LocationComparison::Compared {
        binaries_compared: matched.len() as u64,
        binaries_unmatched: (a.len() + b.len() - 2 * matched.len()) as u64,
        only_left,
        only_right,
        shared,
    }
}

impl DifferentialComparison {
    /// Compare two campaigns, pairing runs by scenario name (the n-th run of a repeated name pairs
    /// with the n-th on the other side). The comparison does not execute anything.
    pub fn compare(left: &Campaign, right: &Campaign) -> Self {
        let key = |runs: &[RunRecord]| -> Vec<(String, usize)> {
            let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
            runs.iter()
                .map(|r| {
                    let n = seen.entry(r.scenario.name.as_str()).or_insert(0);
                    *n += 1;
                    (r.scenario.name.clone(), *n)
                })
                .collect()
        };
        let (lk, rk) = (key(&left.runs), key(&right.runs));
        let right_by_key: BTreeMap<&(String, usize), &RunRecord> =
            rk.iter().zip(&right.runs).collect();
        let label = |k: &(String, usize)| {
            if k.1 > 1 {
                format!("{}#{}", k.0, k.1)
            } else {
                k.0.clone()
            }
        };
        let mut entries = Vec::new();
        let left_keys: BTreeSet<&(String, usize)> = lk.iter().collect();
        for (k, l) in lk.iter().zip(&left.runs) {
            match right_by_key.get(k) {
                None => entries.push(DifferentialEntry {
                    case: label(k),
                    difference: "only_left",
                    left_outcome: Some(outcome_name(l.outcome)),
                    right_outcome: None,
                    left_invariants: invariants(l),
                    right_invariants: Vec::new(),
                    differing_state: None,
                    locations: LocationComparison::Unavailable,
                }),
                Some(r) => {
                    let (li, ri) = (invariants(l), invariants(r));
                    let difference = if l.outcome != r.outcome {
                        "outcome_differs"
                    } else if li != ri {
                        "findings_differ"
                    } else {
                        "same"
                    };
                    let differing_state = match (final_snapshot(l), final_snapshot(r)) {
                        (Some(a), Some(b)) => Some(differing_fields(&a, &b)),
                        _ => None,
                    };
                    entries.push(DifferentialEntry {
                        case: label(k),
                        difference,
                        left_outcome: Some(outcome_name(l.outcome)),
                        right_outcome: Some(outcome_name(r.outcome)),
                        left_invariants: li,
                        right_invariants: ri,
                        differing_state,
                        locations: compare_locations(l, r),
                    });
                }
            }
        }
        for (k, r) in rk.iter().zip(&right.runs) {
            if !left_keys.contains(k) {
                entries.push(DifferentialEntry {
                    case: label(k),
                    difference: "only_right",
                    left_outcome: None,
                    right_outcome: Some(outcome_name(r.outcome)),
                    left_invariants: Vec::new(),
                    right_invariants: invariants(r),
                    differing_state: None,
                    locations: LocationComparison::Unavailable,
                });
            }
        }
        let body = serde_json::to_vec(&json!([left.id, right.id, entries])).unwrap_or_default();
        Self {
            id: format!("dc_{}", hex8(&body)),
            left_campaign: left.id.clone(),
            left_target: left.target.clone(),
            right_campaign: right.id.clone(),
            right_target: right.target.clone(),
            entries,
        }
    }

    /// Entries whose difference is not `same`.
    pub fn differing(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.difference != "same")
            .count()
    }

    /// JSON view.
    pub fn to_json(&self) -> String {
        envelope(
            DIFFERENTIAL_COMPARISON_SCHEMA,
            SURFACE_VERSION,
            json!({
                "comparison_id": self.id,
                "left": { "campaign_id": self.left_campaign, "target": self.left_target },
                "right": { "campaign_id": self.right_campaign, "target": self.right_target },
                "cases": self.entries.len(),
                "differing": self.differing(),
                "entries": self.entries,
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Differential {}: {} vs {}: {} of {} cases differ",
            self.id,
            printable(&self.left_target),
            printable(&self.right_target),
            self.differing(),
            self.entries.len()
        );
        for e in &self.entries {
            let _ = writeln!(
                out,
                "  {} {}: {} / {}",
                printable(&e.case),
                e.difference,
                e.left_outcome.as_deref().unwrap_or("absent"),
                e.right_outcome.as_deref().unwrap_or("absent")
            );
        }
        out
    }
}

// ---- stateful multi-target chain ------------------------------------------------------------

/// The state one link carried into the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedState {
    /// Index of the link whose final state was carried.
    pub from_link: usize,
    /// The depositor's token balance at the end of that link.
    pub depositor_balance: u64,
}

/// One executed link of a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    /// Position in the chain.
    pub index: usize,
    /// Target the link ran on.
    pub target: String,
    /// The scenario that ran, with the carried balance applied as its initial balance.
    pub scenario_id: String,
    /// The state carried in, absent for the first link.
    pub carried_in: Option<CarriedState>,
    /// Run classification.
    pub outcome: OutcomeClass,
    /// Invariants violated, sorted.
    pub violated_invariants: Vec<String>,
    /// The depositor's balance at the end of the link, if the run produced a trace.
    pub final_depositor_balance: Option<u64>,
}

/// An ordered chain of runs over several targets in which each link starts from the balance the
/// previous link ended with. Each link executes in a fresh harness: only the recorded balance is
/// carried, not account state, and the record says so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatefulChain {
    /// Content-derived ID (`ch_` + 16 hex).
    pub id: String,
    /// Executed links in order.
    pub links: Vec<ChainLink>,
    /// Why the chain stopped before its last planned link, if it did.
    pub stopped: Option<String>,
}

impl StatefulChain {
    /// Build a chain record, deriving its ID.
    pub fn new(links: Vec<ChainLink>, stopped: Option<String>) -> Self {
        let body = serde_json::to_vec(&json!([links, stopped])).unwrap_or_default();
        Self {
            id: format!("ch_{}", hex8(&body)),
            links,
            stopped,
        }
    }

    /// Distinct targets the chain touched, sorted.
    pub fn targets(&self) -> Vec<&str> {
        let set: BTreeSet<&str> = self.links.iter().map(|l| l.target.as_str()).collect();
        set.into_iter().collect()
    }

    /// JSON view.
    pub fn to_json(&self) -> String {
        envelope(
            STATEFUL_CHAIN_SCHEMA,
            SURFACE_VERSION,
            json!({
                "chain_id": self.id,
                "targets": self.targets(),
                "links": self.links,
                "complete": self.stopped.is_none(),
                "stopped": self.stopped,
                "carried": "depositor token balance only; every link starts a fresh harness",
            }),
        )
    }

    /// Text view.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Chain {}: {} links over {} targets{}",
            self.id,
            self.links.len(),
            self.targets().len(),
            self.stopped
                .as_deref()
                .map(|s| format!(", stopped: {}", printable(s)))
                .unwrap_or_default()
        );
        for l in &self.links {
            let carried = l
                .carried_in
                .as_ref()
                .map(|c| format!("from link {} balance {}", c.from_link, c.depositor_balance))
                .unwrap_or_else(|| "initial".into());
            let _ = writeln!(
                out,
                "  {} {} [{}] {}; final balance {}",
                l.index,
                printable(&l.target),
                outcome_name(l.outcome),
                carried,
                l.final_depositor_balance
                    .map_or("unavailable".to_string(), |b| b.to_string())
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ExecutionTrace, InstructionCoverageObservation, MintSpec, ObservedBinaryLocations,
        SCHEMA_VERSION, Scenario, evidence_view::Evidence,
    };

    fn run(name: &str, target: &str, indices: Option<(&[u64], bool)>) -> RunRecord {
        let scenario = Scenario {
            schema_version: SCHEMA_VERSION,
            name: name.into(),
            seed: 1,
            target: target.into(),
            mint: MintSpec {
                decimals: 0,
                transfer_fee: None,
            },
            initial_balance: 10,
            extensions: vec![],
            actions: vec![],
        };
        let mut trace = ExecutionTrace::new(
            scenario.id(),
            target.into(),
            Snapshot::default(),
            Vec::new(),
        );
        trace.instruction_coverage = indices.map(|(i, truncated)| InstructionCoverageObservation {
            schema_version: crate::INSTRUCTION_COVERAGE_VERSION,
            runtime: Evidence::Unavailable,
            location_limit: i.len() as u64,
            truncated,
            binaries: vec![ObservedBinaryLocations {
                program_id: "P".into(),
                elf_sha256: "a".repeat(64),
                instruction_indices: i.to_vec(),
            }],
        });
        RunRecord {
            scenario_id: scenario.id(),
            scenario,
            outcome: OutcomeClass::Pass,
            setup_error: None,
            trace: Some(trace),
            findings: vec![],
        }
    }

    #[test]
    fn coverage_counts_only_complete_observations_and_says_what_is_missing() {
        let campaign = Campaign::new(
            "t".into(),
            0,
            vec![
                run("a", "t", Some((&[1, 2, 3], false))),
                run("b", "t", Some((&[3, 4], false))),
                run("c", "t", Some((&[9, 10], true))),
                run("d", "t", None),
            ],
        );
        let c = CampaignCoverage::from_campaign(&campaign);
        assert_eq!(c.status, CoverageStatus::Partial);
        assert_eq!(
            (c.runs_observed, c.runs_truncated, c.runs_unavailable),
            (2, 1, 1)
        );
        assert_eq!(c.total_locations, 4);
        let news: Vec<_> = c.steps.iter().map(|s| s.new_locations).collect();
        assert_eq!(news, [Some(3), Some(1), None, None]);
        let json: Value = serde_json::from_str(&c.to_json()).unwrap();
        assert_eq!(json["schema"], CAMPAIGN_COVERAGE_SCHEMA);
        assert_eq!(json["denominator"], "not established");
        let none = CampaignCoverage::from_campaign(&Campaign::new(
            "t".into(),
            0,
            vec![run("d", "t", None)],
        ));
        assert_eq!(none.status, CoverageStatus::Unavailable);
    }

    #[test]
    fn a_comparison_pairs_by_name_and_is_reproducible() {
        let left = Campaign::new(
            "l".into(),
            0,
            vec![
                run("x", "l", Some((&[1, 2], false))),
                run("only-left", "l", None),
            ],
        );
        let right = Campaign::new("r".into(), 0, vec![run("x", "r", Some((&[2, 3], false)))]);
        let diff = DifferentialComparison::compare(&left, &right);
        assert_eq!(diff.entries.len(), 2);
        assert_eq!(diff.entries[0].difference, "same");
        assert_eq!(
            diff.entries[0].locations,
            LocationComparison::Compared {
                binaries_compared: 1,
                binaries_unmatched: 0,
                only_left: 1,
                only_right: 1,
                shared: 1
            }
        );
        assert_eq!(diff.entries[1].difference, "only_left");
        assert_eq!(
            diff.to_json(),
            DifferentialComparison::compare(&left, &right).to_json()
        );
    }

    #[test]
    fn a_chain_record_names_why_it_stopped() {
        let chain = StatefulChain::new(
            vec![],
            Some("link 0 ended with a zero balance to carry".into()),
        );
        let json: Value = serde_json::from_str(&chain.to_json()).unwrap();
        assert_eq!(json["schema"], STATEFUL_CHAIN_SCHEMA);
        assert_eq!(json["complete"], false);
        assert!(chain.id.starts_with("ch_"));
    }
}
