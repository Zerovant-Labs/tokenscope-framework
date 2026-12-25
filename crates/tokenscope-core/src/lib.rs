//! Orchestration of the TokenScope pipeline:
//! `scenario -> real SVM execution -> invariant checking -> findings`.

use std::{
    collections::BTreeMap,
    io,
    io::Read,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use tokenscope_adapter::{EscrowAdapter, EscrowFlavor, ExecError};
pub use tokenscope_adapter::{GenericBatchSpec, GenericSbfAdapter, TargetAdapter};
use tokenscope_invariants::classify;
pub use tokenscope_invariants::{
    FnInvariant, Invariant, InvariantDef, InvariantRegistry, PropertyRequirements,
    RequiredProperty, has_applicable_verdicts,
};
use tokenscope_model::compatibility_profile::VersionedId;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::trace::{
    IdentityMatch, RESOURCE_OBSERVATION_VERSION, ResourceCollectionPoint, ResourceObservation,
};
use tokenscope_model::{
    Campaign, Finding, IdentityBinding, ObservationModel, OutcomeClass, RequiredPropertyRecord,
    RunRecord, Scenario,
};
use tokenscope_shrinker::{ShrinkConfig, ShrinkError, ShrinkReport, shrink};

pub mod cgroup;
pub mod chain;
pub mod corpus;
pub mod isolated;
#[cfg(feature = "sbf-coverage")]
pub mod observed;
pub mod r3;
pub mod research;
pub mod workers;

/// Largest JSON document (scenario, finding, campaign, trace, corpus case, run config) the tool
/// will read: 32 MiB. Larger inputs are rejected before parsing to bound memory use.
pub const MAX_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;

/// Read a UTF-8 document, refusing files larger than [`MAX_DOCUMENT_BYTES`] (checked both from
/// metadata and while reading, so a growing or non-regular file cannot bypass the limit).
pub fn read_document(path: &Path) -> io::Result<String> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_DOCUMENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds the {MAX_DOCUMENT_BYTES}-byte document limit"),
        ));
    }
    let mut text = String::new();
    file.take(MAX_DOCUMENT_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds the {MAX_DOCUMENT_BYTES}-byte document limit"),
        ));
    }
    Ok(text)
}

/// Target identifiers this build can run.
pub const TARGETS: [&str; 2] = ["demo-escrow-vulnerable", "demo-escrow-corrected"];

/// Upper bound on workers for a local campaign.
pub const MAX_CAMPAIGN_JOBS: usize = 16;

/// Result of replaying a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replay {
    /// Whether the finding's invariant was violated again.
    pub reproduced: bool,
    /// Whether this engine's registry contains the finding's invariant. When `false`,
    /// `reproduced == false` means the invariant was never evaluated, not that the
    /// finding no longer occurs. Replay with the catalog the finding was recorded under.
    pub invariant_registered: bool,
    /// The replayed run.
    pub run: RunRecord,
}

/// Distinguishes a recurring finding from matched scope and equal measured evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEvidenceComparison {
    /// Whether a previously recorded finding ID's property recurs in the second run.
    /// A false value describes recorded findings, independently of coverage.
    pub recorded_recurrence: Evidence<bool>,
    /// Independent scope and provenance checks.
    pub identity: BTreeMap<&'static str, IdentityMatch>,
    /// Comparison of the bound property outcomes and measured steps.
    pub measured_evidence: IdentityMatch,
}

/// Compare the saved and replayed run records without starting an execution.
pub fn compare_replay_evidence(
    saved: &RunRecord,
    replayed: &RunRecord,
    property_id: &str,
) -> ReplayEvidenceComparison {
    use IdentityMatch::{Different, Equal, Unavailable};
    let recorded_recurrence = if saved
        .findings
        .iter()
        .any(|finding| finding.invariant_id == property_id)
    {
        Evidence::optional(
            replayed.trace.as_ref().map(|_| {
                replayed
                    .findings
                    .iter()
                    .any(|finding| finding.invariant_id == property_id)
            }),
            Evidence::Unavailable,
        )
    } else {
        Evidence::Unknown
    };
    let mut comparison = ReplayEvidenceComparison {
        recorded_recurrence,
        identity: BTreeMap::new(),
        measured_evidence: Unavailable,
    };
    let Some((left, right)) = saved.trace.as_ref().zip(replayed.trace.as_ref()) else {
        comparison.identity.insert("trace", Unavailable);
        return comparison;
    };
    if left.schema_version != tokenscope_model::SCHEMA_VERSION
        || right.schema_version != tokenscope_model::SCHEMA_VERSION
    {
        comparison.identity.insert("trace_schema", Unavailable);
        return comparison;
    }
    comparison.identity = left.identity_checks(right);
    comparison.identity.insert(
        "scenario",
        if saved.scenario == replayed.scenario
            && saved.scenario_id == saved.scenario.id()
            && replayed.scenario_id == replayed.scenario.id()
            && left.scenario_id == saved.scenario_id
            && right.scenario_id == replayed.scenario_id
            && left.target == saved.scenario.target
            && right.target == replayed.scenario.target
        {
            Equal
        } else {
            Different
        },
    );
    let declarations = left.compare_required_property_declarations(right);
    if declarations != Equal {
        comparison.identity.insert("property_scope", declarations);
        return comparison;
    }
    fn property<'a>(
        trace: &'a tokenscope_model::ExecutionTrace,
        id: &str,
    ) -> Option<&'a RequiredPropertyRecord> {
        let ledger = trace.required_property_evidence.as_ref()?;
        if ledger.observation_sha256 != trace.observation_sha256() {
            return None;
        }
        let mut records = ledger
            .properties
            .iter()
            .filter(|property| property.property_id == id);
        let property = records.next()?;
        let positions: std::collections::BTreeSet<_> = property
            .positions
            .iter()
            .map(|position| position.step_index)
            .collect();
        (records.next().is_none()
            && !property.definition_version.trim().is_empty()
            && property.expected.is_some()
            && !positions.is_empty()
            && positions.len() == property.positions.len())
        .then_some(property)
    }
    let Some((a, b)) = property(left, property_id).zip(property(right, property_id)) else {
        comparison.identity.insert("property_scope", Unavailable);
        return comparison;
    };
    let right_positions: BTreeMap<_, _> = b
        .positions
        .iter()
        .map(|position| (position.step_index, &position.outcome))
        .collect();
    let same_scope = a.definition_version == b.definition_version
        && a.allow_inapplicable == b.allow_inapplicable
        && a.expected == b.expected
        && a.preconditions == b.preconditions
        && a.positions.len() == b.positions.len()
        && a.positions
            .iter()
            .all(|p| right_positions.contains_key(&p.step_index));
    comparison
        .identity
        .insert("property_scope", if same_scope { Equal } else { Different });
    if comparison.identity.values().any(|&field| field != Equal) {
        return comparison;
    }
    let mut equal = true;
    for position in &a.positions {
        use tokenscope_model::RequiredPropertyOutcome::{Held, Violated};
        let other = right_positions[&position.step_index];
        if !matches!(position.outcome, Held | Violated { .. })
            || !matches!(other, Held | Violated { .. })
        {
            return comparison;
        }
        let Some((first, second)) = left
            .steps
            .get(position.step_index)
            .zip(right.steps.get(position.step_index))
        else {
            return comparison;
        };
        equal &= &position.outcome == other
            && first.action == second.action
            && first.status == second.status;
        match left.observation_model {
            ObservationModel::Escrow => {
                equal &= first.before == second.before && first.after == second.after
            }
            ObservationModel::Generic => {
                if first.observation.is_none()
                    || second.observation.is_none()
                    || first.raw_before.is_none()
                    || second.raw_before.is_none()
                    || first.raw_after.is_none()
                    || second.raw_after.is_none()
                {
                    return comparison;
                }
                equal &= first.observation == second.observation
                    && first.raw_before == second.raw_before
                    && first.raw_after == second.raw_after;
            }
        }
    }
    comparison.measured_evidence = if equal { Equal } else { Different };
    comparison
}

/// Runs scenarios and campaigns.
#[derive(Clone)]
pub struct Engine {
    program_dir: Option<PathBuf>,
    registry: Arc<InvariantRegistry>,
    property_requirements: Option<Arc<PropertyRequirements>>,
    observe_resources: bool,
    adapters: BTreeMap<String, Arc<dyn TargetAdapter>>,
    /// Collect executed instruction locations in built-in escrow runs.
    #[cfg(feature = "sbf-coverage")]
    observed_coverage: Option<std::num::NonZeroUsize>,
}

/// A checked campaign was refused before any scenario started.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CheckedCampaignError {
    /// Checked execution is available only for the built-in escrow targets.
    #[error("checked campaigns do not support target `{0}`")]
    UnsupportedTarget(String),
    /// A scenario failed validation or a required executable could not be read.
    #[error("escrow campaign preparation failed: {0}")]
    Preparation(#[from] ExecError),
    /// The prepared identity differs from the original declaration.
    #[error("declaration {field} mismatch: expected `{expected}`, prepared `{actual}`")]
    IdentityMismatch {
        /// Declaration field with a known difference.
        field: &'static str,
        /// Value in the declaration.
        expected: String,
        /// Value observed during preparation.
        actual: String,
    },
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            program_dir: None,
            registry: Arc::new(InvariantRegistry::default()),
            property_requirements: None,
            observe_resources: false,
            adapters: BTreeMap::new(),
            #[cfg(feature = "sbf-coverage")]
            observed_coverage: None,
        }
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("program_dir", &self.program_dir)
            .field("invariants", &self.registry.len())
            .field(
                "registered_targets",
                &self.adapters.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Engine {
    /// Engine that locates built programs automatically and checks the 6 core invariants.
    pub fn new() -> Self {
        Self::default()
    }

    /// Engine configured with all 13 extended invariants (core 6 + ZERO/DILUT/SYMM + PAUSE/FREEZE/CPI/HOOK).
    pub fn with_extended_invariants() -> Self {
        Self {
            program_dir: None,
            registry: Arc::new(InvariantRegistry::with_extended_invariants()),
            property_requirements: None,
            observe_resources: false,
            adapters: BTreeMap::new(),
            #[cfg(feature = "sbf-coverage")]
            observed_coverage: None,
        }
    }

    /// Engine using a caller-supplied [`InvariantRegistry`].
    pub fn with_invariants(registry: InvariantRegistry) -> Self {
        Self {
            program_dir: None,
            registry: Arc::new(registry),
            property_requirements: None,
            observe_resources: false,
            adapters: BTreeMap::new(),
            #[cfg(feature = "sbf-coverage")]
            observed_coverage: None,
        }
    }

    /// Engine that reads built programs from `dir`.
    pub fn with_program_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            program_dir: Some(dir.into()),
            registry: Arc::new(InvariantRegistry::default()),
            property_requirements: None,
            observe_resources: false,
            adapters: BTreeMap::new(),
            #[cfg(feature = "sbf-coverage")]
            observed_coverage: None,
        }
    }

    /// Engine that reads built programs from `dir` and uses `registry`.
    pub fn with_program_dir_and_invariants(
        dir: impl Into<PathBuf>,
        registry: InvariantRegistry,
    ) -> Self {
        Self {
            program_dir: Some(dir.into()),
            registry: Arc::new(registry),
            property_requirements: None,
            observe_resources: false,
            adapters: BTreeMap::new(),
            #[cfg(feature = "sbf-coverage")]
            observed_coverage: None,
        }
    }

    /// Include nondeterministic adapter timing and observed output size in traces.
    pub fn with_resource_observations(mut self) -> Self {
        self.observe_resources = true;
        self
    }

    /// The attached required-property declaration, if any.
    pub fn property_requirements(&self) -> Option<&PropertyRequirements> {
        self.property_requirements.as_deref()
    }

    /// Record evidence for a versioned required-property declaration on matching runs.
    pub fn with_property_requirements(mut self, requirements: PropertyRequirements) -> Self {
        self.property_requirements = Some(Arc::new(requirements));
        self
    }

    /// Register a target adapter under every target identifier it supports.
    pub fn register_target(&mut self, adapter: impl TargetAdapter + 'static) -> &mut Self {
        let shared: Arc<dyn TargetAdapter> = Arc::new(adapter);
        let ids: Vec<String> = shared
            .supported_targets()
            .into_iter()
            .map(str::to_string)
            .collect();
        for id in ids {
            self.adapters.insert(id, Arc::clone(&shared));
        }
        self
    }

    /// Builder variant of [`Engine::register_target`].
    pub fn with_target(mut self, adapter: impl TargetAdapter + 'static) -> Self {
        self.register_target(adapter);
        self
    }

    /// Register a declarative SBF batch specification as a scenario-driven target adapter.
    pub fn register_sbf_target(&mut self, batch: GenericBatchSpec) -> &mut Self {
        self.register_target(GenericSbfAdapter::with_scenario_mint(batch))
    }

    /// Register an additional invariant on this engine.
    pub fn register_invariant(&mut self, invariant: impl Invariant + 'static) -> &mut Self {
        Arc::make_mut(&mut self.registry).register(invariant);
        self
    }

    /// Deterministic list of built-in and registered target identifiers.
    pub fn known_targets(&self) -> Vec<String> {
        let mut names: Vec<String> = TARGETS.iter().map(|t| (*t).to_string()).collect();
        for id in self.adapters.keys() {
            if !names.iter().any(|n| n == id) {
                names.push(id.clone());
            }
        }
        names
    }

    /// Resolve a target identifier to a registered adapter or built-in escrow adapter.
    pub fn resolve_adapter(&self, target_id: &str) -> Option<Arc<dyn TargetAdapter>> {
        if let Some(adapter) = self.adapters.get(target_id) {
            return Some(Arc::clone(adapter));
        }
        EscrowFlavor::from_target_id(target_id)
            .map(|flavor| Arc::new(self.adapter(flavor)) as Arc<dyn TargetAdapter>)
    }

    /// Definitions of invariants currently enforced by this engine.
    pub fn catalog(&self) -> Vec<InvariantDef> {
        self.registry.catalog()
    }

    /// Borrow the underlying invariant registry.
    pub fn registry(&self) -> &InvariantRegistry {
        &self.registry
    }

    fn adapter(&self, flavor: EscrowFlavor) -> EscrowAdapter {
        let adapter = match &self.program_dir {
            Some(d) => EscrowAdapter::with_program_dir(flavor, d.clone()),
            None => EscrowAdapter::new(flavor),
        };
        #[cfg(feature = "sbf-coverage")]
        let adapter = match self.observed_coverage {
            Some(limit) => adapter.with_observed_coverage(limit),
            None => adapter,
        };
        adapter
    }

    /// Collect the executed instruction locations of every built-in escrow run, including through
    /// [`run_campaign_checked`](Self::run_campaign_checked), retaining at most `limit` per run.
    #[cfg(feature = "sbf-coverage")]
    pub fn with_observed_coverage(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.observed_coverage = Some(limit);
        self
    }

    /// Check the declared identity of the attached requirements, if any, against a prepared escrow.
    fn check_declared_identity(
        &self,
        target: &str,
        prepared: &tokenscope_adapter::PreparedEscrow,
    ) -> Result<(), CheckedCampaignError> {
        if let Some((declared, lock_sha256)) = self
            .property_requirements
            .as_deref()
            .and_then(PropertyRequirements::declared_identity)
        {
            let program_id = prepared.primary_program_id();
            for (field, expected, actual) in [
                ("target_id", declared.target_id.as_str(), Some(target)),
                (
                    "program_id",
                    declared.program_id.as_str(),
                    Some(program_id.as_str()),
                ),
                (
                    "elf_sha256",
                    declared.elf_sha256.as_str(),
                    Some(prepared.primary_elf_sha256()),
                ),
                (
                    "dependency_lock_sha256",
                    lock_sha256,
                    prepared.runtime_dependency_lock_sha256(),
                ),
            ] {
                if let Some(actual) = actual.filter(|&actual| actual != expected) {
                    return Err(CheckedCampaignError::IdentityMismatch {
                        field,
                        expected: expected.to_owned(),
                        actual: actual.to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Run only the identity check of a checked campaign: validate and prepare `scenarios` for
    /// `target`, then compare the attached declaration with the bytes that would execute. Nothing
    /// runs. Process-isolated runs call this before dispatching workers.
    pub fn verify_declared_identity(
        &self,
        target: &str,
        scenarios: &[Scenario],
    ) -> Result<(), CheckedCampaignError> {
        let flavor = EscrowFlavor::from_target_id(target)
            .ok_or_else(|| CheckedCampaignError::UnsupportedTarget(target.to_owned()))?;
        let prepared = self.adapter(flavor).prepare_campaign(scenarios)?;
        self.check_declared_identity(target, &prepared)
    }

    /// Run one scenario using a custom target adapter.
    pub fn run_scenario_with_adapter(
        &self,
        scenario: &Scenario,
        adapter: &dyn TargetAdapter,
    ) -> RunRecord {
        let scenario_id = scenario.id();
        let setup_error = |detail: String| RunRecord {
            scenario: scenario.clone(),
            scenario_id: scenario_id.clone(),
            outcome: OutcomeClass::SetupError,
            setup_error: Some(detail),
            trace: None,
            findings: vec![],
        };
        let started = self.observe_resources.then(std::time::Instant::now);
        let executed = adapter.run_with_provenance(scenario);
        let elapsed = started.map(|start| start.elapsed());
        match executed {
            Err(e) => setup_error(e.to_string()),
            Ok(mut trace) => {
                if let Some(elapsed) = elapsed {
                    let bytes = trace
                        .steps
                        .iter()
                        .flat_map(|step| &step.logs)
                        .try_fold(0u64, |bytes, line| bytes.checked_add(line.len() as u64));
                    trace.resources = Some(ResourceObservation {
                        schema_version: RESOURCE_OBSERVATION_VERSION,
                        collection_point: ResourceCollectionPoint::AdapterRun,
                        wall_time_ns: Evidence::optional(
                            elapsed.as_nanos().try_into().ok(),
                            Evidence::Unavailable,
                        ),
                        user_cpu_time_ns: Evidence::Unavailable,
                        system_cpu_time_ns: Evidence::Unavailable,
                        peak_rss_bytes: Evidence::Unavailable,
                        output_bytes: Evidence::optional(bytes, Evidence::Unavailable),
                    });
                }
                let evaluations = self
                    .registry
                    .evaluate_with_requirements(&mut trace, self.property_requirements.as_deref());
                let outcome = classify(&trace, &evaluations);
                let findings = self.registry.findings(scenario, &trace, &evaluations);
                trace.has_applicable_verdicts = Some(has_applicable_verdicts(&evaluations));
                if let Some(environment) = &mut trace.environment {
                    environment.profile = match &trace.required_property_evidence {
                        Some(evidence) => Evidence::observed(VersionedId {
                            id: evidence.profile_id.clone(),
                            version: evidence.profile_version.clone(),
                        }),
                        None if self.property_requirements.is_none() => Evidence::Absent,
                        None => Evidence::Unknown,
                    };
                }

                RunRecord {
                    scenario: scenario.clone(),
                    scenario_id,
                    outcome,
                    setup_error: None,
                    findings,
                    trace: Some(trace),
                }
            }
        }
    }

    /// Run one scenario. Setup problems (unknown target, missing program, invalid scenario) are
    /// classified as [`OutcomeClass::SetupError`] and never produce findings.
    pub fn run_scenario(&self, scenario: &Scenario) -> RunRecord {
        let Some(adapter) = self.resolve_adapter(&scenario.target) else {
            return RunRecord {
                scenario: scenario.clone(),
                scenario_id: scenario.id(),
                outcome: OutcomeClass::SetupError,
                setup_error: Some(format!(
                    "unknown target `{}` (known: {})",
                    scenario.target,
                    self.known_targets().join(", ")
                )),
                trace: None,
                findings: vec![],
            };
        };
        self.run_scenario_with_adapter(scenario, adapter.as_ref())
    }

    /// Re-run a finding's reproduction scenario and report whether the same invariant is still
    /// violated. Replay is deterministic: identical inputs give identical runs.
    pub fn replay_finding(&self, finding: &Finding) -> Replay {
        let run = self.run_scenario(&finding.reproduction.scenario);
        let reproduced = run
            .findings
            .iter()
            .any(|f| f.invariant_id == finding.invariant_id);
        let invariant_registered = self
            .registry
            .catalog()
            .iter()
            .any(|def| def.id == finding.invariant_id);
        Replay {
            reproduced,
            invariant_registered,
            run,
        }
    }

    /// Explicitly replay a finding and compare with its saved source run.
    pub fn replay_finding_with_evidence(
        &self,
        finding: &Finding,
        saved: &RunRecord,
    ) -> (Replay, ReplayEvidenceComparison) {
        let replay = self.replay_finding(finding);
        let comparison = compare_replay_evidence(saved, &replay.run, &finding.invariant_id);
        (replay, comparison)
    }

    /// Minimize a finding's scenario while the same invariant stays violated, validating every
    /// accepted reduction by real execution. Returns the finding with `minimized` populated plus
    /// shrink statistics.
    pub fn minimize(
        &self,
        finding: &Finding,
        config: ShrinkConfig,
    ) -> Result<(Finding, ShrinkReport), ShrinkError> {
        let invariant = finding.invariant_id.clone();
        let original = &finding.reproduction.scenario;
        let target = original.target.clone();
        let report = shrink(original, config, |candidate| {
            candidate.target == target
                && self
                    .run_scenario(candidate)
                    .findings
                    .iter()
                    .any(|f| f.invariant_id == invariant)
        })?;
        let mut out = finding.clone();
        out.minimized = Some(report.minimized.clone());
        Ok((out, report))
    }

    /// Run every scenario in order using a custom target adapter and bundle the results.
    pub fn run_campaign_with_adapter(
        &self,
        target: &str,
        seed: u64,
        scenarios: &[Scenario],
        adapter: &dyn TargetAdapter,
    ) -> Campaign {
        let runs = scenarios
            .iter()
            .map(|s| self.run_scenario_with_adapter(s, adapter))
            .collect();
        Campaign::new(target.to_string(), seed, runs)
    }

    /// Run every scenario in order and bundle the results.
    pub fn run_campaign(&self, target: &str, seed: u64, scenarios: &[Scenario]) -> Campaign {
        let runs = scenarios.iter().map(|s| self.run_scenario(s)).collect();
        Campaign::new(target.to_string(), seed, runs)
    }

    /// Validate and prepare a built-in escrow campaign, then check its attached byte-derived
    /// declaration before any setup instruction or worker dispatch. Registered adapter overrides
    /// are only used by the unchecked entry points.
    ///
    /// A known mismatch returns an error. Missing identity can execute with the evidence still
    /// unestablished. Assess declared scope and campaign disposition after execution.
    /// `Ok(None)` represents cancellation and discards partial results.
    pub fn run_campaign_checked(
        &self,
        target: &str,
        seed: u64,
        scenarios: &[Scenario],
        jobs: NonZeroUsize,
        cancelled: &AtomicBool,
    ) -> Result<Option<Campaign>, CheckedCampaignError> {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let flavor = EscrowFlavor::from_target_id(target)
            .ok_or_else(|| CheckedCampaignError::UnsupportedTarget(target.to_owned()))?;
        let prepared = self.adapter(flavor).prepare_campaign(scenarios);
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let prepared = prepared?;
        self.check_declared_identity(target, &prepared)?;
        Ok(Self::run_campaign_ordered(
            target,
            seed,
            scenarios,
            jobs,
            cancelled,
            |scenario| {
                let mut run = self.run_scenario_with_adapter(scenario, &prepared);
                if let Some(evidence) = run
                    .trace
                    .as_mut()
                    .and_then(|trace| trace.required_property_evidence.as_mut())
                {
                    // A checked run with in-memory requirements cannot inherit the historical
                    // interpretation reserved for ledgers without an identity claim.
                    evidence
                        .identity
                        .get_or_insert(IdentityBinding::Unestablished);
                }
                run
            },
        ))
    }

    /// Run a campaign with bounded local workers, preserving serial result order.
    ///
    /// A set cancellation flag stops workers before their next scenario. Running scenarios
    /// finish normally, and a cancelled campaign returns no partial artifact.
    pub fn run_campaign_parallel(
        &self,
        target: &str,
        seed: u64,
        scenarios: &[Scenario],
        jobs: NonZeroUsize,
        cancelled: &AtomicBool,
    ) -> Option<Campaign> {
        Self::run_campaign_ordered(target, seed, scenarios, jobs, cancelled, |scenario| {
            self.run_scenario(scenario)
        })
    }

    fn run_campaign_ordered(
        target: &str,
        seed: u64,
        scenarios: &[Scenario],
        jobs: NonZeroUsize,
        cancelled: &AtomicBool,
        run: impl Fn(&Scenario) -> RunRecord + Sync,
    ) -> Option<Campaign> {
        if cancelled.load(Ordering::Relaxed) {
            return None;
        }
        let run_chunk = |chunk: &[Scenario]| {
            chunk
                .iter()
                .take_while(|_| !cancelled.load(Ordering::Relaxed))
                .map(&run)
                .collect::<Vec<_>>()
        };
        let workers = jobs.get().min(MAX_CAMPAIGN_JOBS).min(scenarios.len());
        let runs = if workers <= 1 {
            run_chunk(scenarios)
        } else {
            thread::scope(|scope| {
                let handles: Vec<_> = scenarios
                    .chunks(scenarios.len().div_ceil(workers))
                    .map(|chunk| scope.spawn(move || run_chunk(chunk)))
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|handle| {
                        handle
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .collect()
            })
        };
        if cancelled.load(Ordering::Relaxed) || runs.len() != scenarios.len() {
            return None;
        }
        Some(Campaign::new(target.to_string(), seed, runs))
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    struct SavedAdapter(tokenscope_model::ExecutionTrace);

    impl TargetAdapter for SavedAdapter {
        fn target_id(&self) -> &str {
            &self.0.target
        }
        fn run(
            &self,
            _: &Scenario,
        ) -> Result<tokenscope_model::ExecutionTrace, tokenscope_executor::ExecError> {
            Ok(self.0.clone())
        }
    }
    #[test]
    fn resource_capture_is_opt_in_with_explicit_unavailable_channels() {
        let source = Campaign::from_json(include_str!(
            "../../../fixtures/saved-evidence/campaign-v1.json"
        ))
        .unwrap();
        let saved = &source.runs[0];
        let mut trace = saved.trace.clone().unwrap();
        trace.steps[0].logs = vec!["abc".into(), "é".into()];
        let adapter = SavedAdapter(trace);
        let ordinary = Engine::new().run_scenario_with_adapter(&saved.scenario, &adapter);
        let observed = Engine::new()
            .with_resource_observations()
            .run_scenario_with_adapter(&saved.scenario, &adapter);
        let a = ordinary.trace.unwrap();
        let b = observed.trace.unwrap();
        assert!(a.resources.is_none());
        let resources = b.resources.as_ref().unwrap();
        assert_eq!(
            resources.collection_point,
            ResourceCollectionPoint::AdapterRun
        );
        assert!(resources.wall_time_ns.value().is_some());
        assert_eq!(resources.output_bytes, Evidence::observed(5));
        assert_eq!(resources.user_cpu_time_ns, Evidence::Unavailable);
        assert_eq!(resources.peak_rss_bytes, Evidence::Unavailable);
        assert_eq!(a.observation_sha256(), b.observation_sha256());
        assert_eq!(
            tokenscope_model::ExecutionTrace::from_json(&b.to_json()).unwrap(),
            b
        );
    }
}
