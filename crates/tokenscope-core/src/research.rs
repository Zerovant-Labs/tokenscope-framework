//! Research-platform building blocks over the existing engine: campaigns across several programs,
//! an invariant that relates accounts owned by different programs, and a portable corpus bundle.
//!
//! All of it is additive and deterministic. Nothing here changes how a single campaign runs.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;

use tokenscope_model::trace::evidence_sha256;
use tokenscope_model::{
    Campaign, CorpusCase, ObservedValueFlow, Scenario, UNOBSERVABLE_BALANCE_KIND,
};

use crate::Engine;

/// Campaigns for several targets (programs), keyed and ordered by target ID.
#[derive(Debug, Clone, PartialEq)]
pub struct MultiCampaign {
    /// One campaign per target, in target order.
    pub campaigns: BTreeMap<String, Campaign>,
}

impl MultiCampaign {
    /// Whether any run in any campaign has a finding.
    pub fn has_findings(&self) -> bool {
        self.campaigns
            .values()
            .any(|c| c.runs.iter().any(|r| !r.findings.is_empty()))
    }
}

/// Run one campaign per `(target, seed, scenarios)` plan. Targets are run in sorted order and each
/// campaign keeps scenario order, so the result does not depend on the order of `plans`. A target
/// listed twice is an error, because two seeds would silently share one key. Cancellation discards
/// everything, as for a single campaign.
pub fn run_targets(
    engine: &Engine,
    plans: &[(&str, u64, &[Scenario])],
    jobs: NonZeroUsize,
    cancelled: &AtomicBool,
) -> Result<Option<MultiCampaign>, String> {
    let mut sorted: Vec<&(&str, u64, &[Scenario])> = plans.iter().collect();
    sorted.sort_by_key(|plan| plan.0);
    if let Some(pair) = sorted.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(format!("target `{}` appears more than once", pair[0].0));
    }
    let mut campaigns = BTreeMap::new();
    for (target, seed, scenarios) in sorted {
        match engine.run_campaign_parallel(target, *seed, scenarios, jobs, cancelled) {
            Some(campaign) => {
                campaigns.insert((*target).to_string(), campaign);
            }
            None => return Ok(None),
        }
    }
    Ok(Some(MultiCampaign { campaigns }))
}

/// Result of the cross-program conservation check on one step's value flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conservation {
    /// Every asset's balances and withheld fees net to zero across all accounts, whichever
    /// programs own them.
    Held {
        /// Assets checked, sorted.
        assets: Vec<String>,
    },
    /// An asset does not net to zero.
    Violated {
        /// The asset.
        asset: String,
        /// The net change across all accounts (`sum of balance deltas + sum of fee deltas`).
        net: i128,
    },
    /// The check cannot say, and does not say `Held`.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// Whether a step that only moves existing tokens conserves each asset across every account in its
/// flows, including accounts owned by other programs. A mint or burn legitimately changes the total,
/// so a caller applies this to steps that are neither. A step with no balance flows, or with an
/// account whose amount is unobservable (a confidential balance), is `Unavailable`, never `Held`.
pub fn cross_program_conservation(flows: &[ObservedValueFlow]) -> Conservation {
    if flows.iter().any(|f| f.kind == UNOBSERVABLE_BALANCE_KIND) {
        return Conservation::Unavailable {
            reason: "an account amount in this step is not observable".into(),
        };
    }
    let mut net: BTreeMap<&str, i128> = BTreeMap::new();
    for flow in flows
        .iter()
        .filter(|f| f.kind == "balance" || f.kind == "fee")
    {
        *net.entry(flow.asset.as_str()).or_default() += flow.delta;
    }
    if net.is_empty() {
        return Conservation::Unavailable {
            reason: "the step has no balance flows".into(),
        };
    }
    if let Some((asset, total)) = net.iter().find(|(_, total)| **total != 0) {
        return Conservation::Violated {
            asset: (*asset).to_string(),
            net: *total,
        };
    }
    Conservation::Held {
        assets: net.keys().map(|a| (*a).to_string()).collect(),
    }
}

/// A corpus in a form that moves between hosts and runs: cases sorted by ID with duplicates
/// removed, and a digest over their canonical JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusBundle {
    /// Cases, sorted by ID.
    pub cases: Vec<CorpusCase>,
    /// SHA-256 over the concatenated canonical JSON of the cases in order.
    pub sha256: String,
}

/// Why a bundle cannot be built or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Two different cases share an ID.
    IdConflict(String),
    /// The recorded digest does not match the cases.
    DigestMismatch,
    /// A case could not be encoded or decoded.
    Format(String),
}

impl CorpusBundle {
    /// Build a bundle from cases in any order. Identical duplicates collapse. Different cases with
    /// the same ID are an error.
    pub fn new(cases: impl IntoIterator<Item = CorpusCase>) -> Result<Self, BundleError> {
        let mut by_id: BTreeMap<String, CorpusCase> = BTreeMap::new();
        for case in cases {
            match by_id.get(&case.id) {
                Some(existing) if *existing == case => {}
                Some(_) => return Err(BundleError::IdConflict(case.id)),
                None => {
                    by_id.insert(case.id.clone(), case);
                }
            }
        }
        let cases: Vec<CorpusCase> = by_id.into_values().collect();
        let sha256 = digest(&cases)?;
        Ok(Self { cases, sha256 })
    }

    /// Serialize as text: a first line `sha256 <digest>`, then one compact case JSON per line in
    /// ID order. Equal bundles give equal bytes.
    pub fn to_text(&self) -> String {
        let mut out = format!("sha256 {}\n", self.sha256);
        for case in &self.cases {
            out.push_str(&case.to_json().replace('\n', ""));
            out.push('\n');
        }
        out
    }

    /// Read a bundle and verify its digest against its cases.
    pub fn from_text(text: &str) -> Result<Self, BundleError> {
        let mut lines = text.lines();
        let recorded = lines
            .next()
            .and_then(|line| line.strip_prefix("sha256 "))
            .ok_or_else(|| BundleError::Format("missing the sha256 line".into()))?
            .to_string();
        let cases = lines
            .filter(|line| !line.trim().is_empty())
            .map(|line| CorpusCase::from_json(line).map_err(|e| BundleError::Format(e.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        let rebuilt = Self::new(cases)?;
        if rebuilt.sha256 != recorded {
            return Err(BundleError::DigestMismatch);
        }
        Ok(rebuilt)
    }

    /// Case IDs, sorted.
    pub fn ids(&self) -> BTreeSet<&str> {
        self.cases.iter().map(|c| c.id.as_str()).collect()
    }
}

fn digest(cases: &[CorpusCase]) -> Result<String, BundleError> {
    let mut canonical = String::new();
    for case in cases {
        canonical.push_str(&case.to_json().replace('\n', ""));
        canonical.push('\n');
    }
    Ok(evidence_sha256(canonical.as_bytes()))
}
