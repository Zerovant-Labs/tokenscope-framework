//! CAMPAIGN-1: what a bounded campaign generates, in which rounds, and what must survive a restart.
//!
//! A case depends only on the generator, profile, root seed, target, round, index and parent. Worker
//! count and order never change it. Generation reuses the v1 generators and [`mutate`]. A
//! [`StateModel`] describes a target that has no built-in reference model. A case whose
//! preconditions do not hold is recorded in its round and is never dispatched.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{
    EvidenceRef, ExecutionLimits, MAX_ACCOUNTS, MAX_EVIDENCE, Outcome, OutcomeKind, Producer,
};
use tokenscope_model::r3::{
    ContractError, DecimalU64, Digest, Id, SafeText, canonical_json, parse_strict,
};
use tokenscope_model::{
    Action, MAX_ACTIONS, MintSpec, ReferenceError, SCHEMA_VERSION, Scenario, TokenReferenceModel,
    TransitionSupport,
};

use crate::guided::extended_one;
use crate::stateful::stateful_one;
use crate::{SplitMix64, mutate};

/// Schema identifier of every record except a checkpoint.
pub const CAMPAIGN_SCHEMA: &str = "tokenscope.campaign.v1";
/// Schema identifier of a [`Checkpoint`] record.
pub const CHECKPOINT_SCHEMA: &str = "tokenscope.checkpoint.v1";
/// Version of both schemas.
pub const CAMPAIGN_VERSION: u16 = 1;
/// Manifest digest of the frozen CAMPAIGN-1 schema and fixtures.
pub const CAMPAIGN_1_SHA256: &str =
    "3b54af0002bc9a7317f59eaa372ef418c400e81b1901b9014d5dbaa641ec6958";
/// Name of the generator in this crate.
pub const GENERATOR_NAME: &str = "tokenscope-scenarios";
/// Version of the generator. Raise it with any change that alters a generated case.
pub const GENERATOR_VERSION: &str = "1";
/// Longest serialized envelope in bytes.
pub const MAX_CAMPAIGN_BYTES: usize = 64 * 1024 * 1024;
/// Most cases in one campaign.
pub const MAX_CASES: u32 = 100_000;
/// Most cases in one round.
pub const MAX_ROUND_CASES: u32 = 10_000;
/// Most corpus entries.
pub const MAX_CORPUS_ENTRIES: u32 = 10_000;
/// Most attempts for one case.
pub const MAX_ATTEMPTS: u8 = 3;
/// Most variables, transitions, bindings, conditions, effects or boundary values in one list of a
/// [`StateModel`].
pub const MAX_MODEL_ITEMS: usize = 64;

const DECLARED_MINT: MintSpec = MintSpec {
    decimals: 0,
    transfer_fee: None,
};

fn ensure(holds: bool, field: &'static str, reason: &str) -> Result<(), ContractError> {
    if holds {
        Ok(())
    } else {
        Err(ContractError::Invalid {
            field,
            reason: reason.into(),
        })
    }
}

/// Strictly ascending by `key`, which also makes the items unique.
fn ascending<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}

macro_rules! record_digest {
    ($($name:ident = $domain:literal),+ $(,)?) => {$(
        impl $name {
            /// Digest of the record: its domain name and canonical JSON.
            pub fn digest(&self) -> Digest {
                Digest::of_record(concat!("tokenscope.campaign.v1/", $domain), self)
            }
        }
    )+};
}

record_digest!(
    CampaignIdentity = "campaign",
    GenerationProfile = "profile",
    CampaignPlan = "plan",
    RoundPlan = "round",
    RoundResults = "results",
    CorpusManifest = "corpus",
);

// Tagged enums use empty struct variants, because serde ignores unknown fields next to a unit variant.

// Generation profile -----------------------------------------------------------------------------

/// How the steps of a case are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseMode {
    /// One step from the initial state.
    Stateless,
    /// Several steps, drawn without looking at the state.
    Sequence,
    /// Several steps, each chosen for the state that the earlier ones leave.
    Stateful,
}

/// What a campaign generates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum GenerationProfile {
    /// The built-in escrow generators and [`TokenReferenceModel`].
    Escrow {
        /// Step selection.
        mode: CaseMode,
        /// Most steps in one case.
        max_steps: u8,
    },
    /// A declared state model of any target with a call catalog.
    Declared {
        /// Step selection.
        mode: CaseMode,
        /// Most steps in one case.
        max_steps: u8,
        /// The model.
        model: StateModel,
    },
}

/// A declared model: numeric state and the transitions that read and change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateModel {
    /// Starting balance passed to the target adapter.
    pub initial_balance: DecimalU64,
    /// State variables, sorted by name.
    pub variables: Vec<StateVariable>,
    /// Transitions, sorted by name.
    pub transitions: Vec<Transition>,
}

/// One tracked quantity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateVariable {
    /// Name.
    pub name: Id,
    /// Starting value.
    pub initial: DecimalU64,
}

/// One step that a case can take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Name.
    pub name: Id,
    /// Values of the numeric argument. Null when the call takes none.
    pub argument: Option<ArgumentDomain>,
    /// Account choices, sorted by slot.
    pub bindings: Vec<AccountBinding>,
    /// What must hold before the step.
    pub preconditions: Vec<Condition>,
    /// What an accepted step changes, sorted by variable.
    pub effects: Vec<Effect>,
}

/// Where argument values come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentDomain {
    /// Fixed values, sorted.
    pub boundaries: Vec<DecimalU64>,
    /// Also draw from 1 to the current value of this variable.
    pub up_to: Option<Id>,
}

/// The accounts of one call template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBinding {
    /// Index of the call template in the catalog of the target adapter. Unique in the model.
    pub slot: u16,
    /// Account names, in instruction order.
    pub accounts: Vec<Id>,
    /// Whether the target must reject these accounts. Such a step changes no state.
    pub rejected: bool,
}

/// A value in a condition or an effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operand {
    /// The argument of the step.
    Argument {},
    /// The current value of a variable.
    Variable {
        /// Its name.
        name: Id,
    },
    /// A fixed value.
    Constant {
        /// The value.
        value: DecimalU64,
    },
}

/// A comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// Left equals right.
    Equal,
    /// Left differs from right.
    NotEqual,
    /// Left is at least right.
    AtLeast,
    /// Left is at most right.
    AtMost,
}

/// A precondition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// Left side.
    pub left: Operand,
    /// Comparison.
    pub relation: Relation,
    /// Right side.
    pub right: Operand,
}

/// How an effect changes its variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    /// Add the operand.
    Add,
    /// Subtract the operand.
    Subtract,
    /// Replace the value.
    Set,
}

/// One state change. Every operand is read before any effect applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    /// Changed variable.
    pub variable: Id,
    /// Change.
    pub kind: EffectKind,
    /// Value.
    pub operand: Operand,
}

type State<'a> = BTreeMap<&'a Id, u64>;

impl StateModel {
    fn validate(&self) -> Result<(), ContractError> {
        let bounded = |len: usize| len <= MAX_MODEL_ITEMS;
        ensure(
            bounded(self.variables.len()) && ascending(&self.variables, |v| v.name.clone()),
            "variables",
            "too many, or not sorted and unique",
        )?;
        ensure(
            !self.transitions.is_empty()
                && bounded(self.transitions.len())
                && ascending(&self.transitions, |t| t.name.clone()),
            "transitions",
            "none, too many, or not sorted and unique",
        )?;
        let known = |name: &Id| self.variables.iter().any(|v| v.name == *name);
        let mut slots = BTreeSet::new();
        for t in &self.transitions {
            let resolves = |operand: &Operand| match operand {
                Operand::Argument {} => t.argument.is_some(),
                Operand::Variable { name } => known(name),
                Operand::Constant { .. } => true,
            };
            if let Some(domain) = &t.argument {
                ensure(
                    bounded(domain.boundaries.len())
                        && ascending(&domain.boundaries, |v| *v)
                        && domain
                            .up_to
                            .as_ref()
                            .map_or(!domain.boundaries.is_empty(), known),
                    "argument",
                    "no values, too many, not sorted and unique, or an unknown variable",
                )?;
            }
            ensure(
                !t.bindings.is_empty()
                    && bounded(t.bindings.len())
                    && ascending(&t.bindings, |b| b.slot)
                    && t.bindings.iter().all(|b| b.accounts.len() <= MAX_ACCOUNTS)
                    && t.bindings.iter().all(|b| slots.insert(b.slot)),
                "bindings",
                "none, too many, not sorted, or a slot is used twice",
            )?;
            ensure(
                bounded(t.preconditions.len())
                    && t.preconditions
                        .iter()
                        .all(|c| resolves(&c.left) && resolves(&c.right)),
                "preconditions",
                "too many, an unknown variable, or a missing argument",
            )?;
            ensure(
                bounded(t.effects.len())
                    && ascending(&t.effects, |e| e.variable.clone())
                    && t.effects
                        .iter()
                        .all(|e| known(&e.variable) && resolves(&e.operand)),
                "effects",
                "too many, not sorted and unique, an unknown variable, or a missing argument",
            )?;
        }
        Ok(())
    }

    fn initial_state(&self) -> State<'_> {
        let values = self.variables.iter();
        values.map(|v| (&v.name, v.initial.0)).collect()
    }

    fn draw(&self, transition: &Transition, state: &State<'_>, rng: &mut SplitMix64) -> Action {
        let binding = &transition.bindings[rng.below(transition.bindings.len() as u64) as usize];
        let amount = transition.argument.as_ref().map(|domain| {
            let limit = domain.up_to.as_ref().map_or(0, |name| state[name]);
            let boundaries = &domain.boundaries;
            if limit > 0 && (boundaries.is_empty() || rng.below(2) == 0) {
                match rng.below(4) {
                    0 => limit,
                    1 => (limit / 2).max(1),
                    _ => 1 + rng.below(limit),
                }
            } else if boundaries.is_empty() {
                0
            } else {
                boundaries[rng.below(boundaries.len() as u64) as usize].0
            }
        });
        Action::Generic {
            slot: binding.slot,
            amount,
            expects_rejection: binding.rejected,
        }
    }

    /// Apply one step, or say why its preconditions do not hold. A refused step changes nothing.
    fn step(&self, state: &mut State<'_>, action: Action) -> Result<(), Refusal> {
        let unknown = || refusal("unsupported_action", "the model does not declare this call");
        let Action::Generic {
            slot,
            amount,
            expects_rejection,
        } = action
        else {
            return Err(unknown());
        };
        let (transition, binding) = self
            .transitions
            .iter()
            .find_map(|t| {
                let binding = t.bindings.iter().find(|b| b.slot == slot)?;
                Some((t, binding))
            })
            .ok_or_else(unknown)?;
        if amount.is_some() != transition.argument.is_some()
            || expects_rejection != binding.rejected
        {
            return Err(unknown());
        }
        let value = |operand: &Operand, state: &State<'_>| match operand {
            Operand::Argument {} => amount.unwrap_or(0),
            Operand::Variable { name } => state[name],
            Operand::Constant { value } => value.0,
        };
        for (index, c) in transition.preconditions.iter().enumerate() {
            let (left, right) = (value(&c.left, state), value(&c.right, state));
            let holds = match c.relation {
                Relation::Equal => left == right,
                Relation::NotEqual => left != right,
                Relation::AtLeast => left >= right,
                Relation::AtMost => left <= right,
            };
            if !holds {
                return Err(refusal(
                    "precondition_failed",
                    &format!("condition {index} does not hold for {left} and {right}"),
                ));
            }
        }
        if binding.rejected {
            return Ok(());
        }
        let mut next = state.clone();
        for effect in &transition.effects {
            let operand = value(&effect.operand, state);
            let current = next
                .get_mut(&effect.variable)
                .expect("a validated effect names a known variable");
            *current = match effect.kind {
                EffectKind::Add => current.checked_add(operand),
                EffectKind::Subtract => current.checked_sub(operand),
                EffectKind::Set => Some(operand),
            }
            .ok_or_else(|| {
                refusal(
                    "effect_out_of_range",
                    &format!("{} leaves the range of a u64", effect.variable),
                )
            })?;
        }
        *state = next;
        Ok(())
    }

    fn generate(&self, seed: u64, mode: CaseMode, max_steps: u8) -> Vec<Action> {
        let mut rng = SplitMix64::new(seed);
        let mut state = self.initial_state();
        let count = self.transitions.len() as u64;
        let steps = match mode {
            CaseMode::Stateless => 1,
            _ => 1 + rng.below(max_steps.into()),
        };
        let mut actions = Vec::new();
        for _ in 0..steps {
            let start = rng.below(count);
            if mode != CaseMode::Stateful {
                let transition = &self.transitions[start as usize];
                actions.push(self.draw(transition, &state, &mut rng));
                // An unmet precondition leaves the state as it was. The round records it.
                let _ = self.step(&mut state, actions[actions.len() - 1]);
                continue;
            }
            let mut drawn = None;
            let mut accepted = false;
            for offset in 0..count {
                let transition = &self.transitions[((start + offset) % count) as usize];
                let action = self.draw(transition, &state, &mut rng);
                drawn = Some(action);
                accepted = self.step(&mut state, action).is_ok();
                if accepted {
                    break;
                }
            }
            // A state with no possible step ends the case. An empty case keeps its refused step.
            if accepted || actions.is_empty() {
                actions.extend(drawn);
            }
            if !accepted {
                break;
            }
        }
        actions
    }
}

struct Refusal {
    code: &'static str,
    reason: String,
}

fn refusal(code: &'static str, reason: &str) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

fn escrow_step(model: &mut TokenReferenceModel, action: Action) -> Result<(), Refusal> {
    if let TransitionSupport::Unsupported(reason) = model.transition_support(&action) {
        return Err(refusal("unsupported_action", reason));
    }
    if action.expects_rejection() {
        return Ok(());
    }
    // Always the intended accounting. The defective one would hide the cases that show the defect.
    model.step(action, true).map(drop).map_err(|error| {
        let code = match &error {
            ReferenceError::AccountFrozen => "account_frozen",
            ReferenceError::MintPaused => "mint_paused",
            ReferenceError::InsufficientFunds { .. } => "insufficient_funds",
            ReferenceError::InsufficientAllowance { .. } => "insufficient_allowance",
            ReferenceError::Unauthorized | ReferenceError::NoAuthorityExists => "unauthorized",
            ReferenceError::CpiGuardBlocked => "cpi_guard_blocked",
            ReferenceError::PreconditionFailed(_)
            | ReferenceError::TransferFeeExceedsMaximum { .. } => "precondition_failed",
        };
        refusal(code, &error.to_string())
    })
}

impl GenerationProfile {
    fn parts(&self) -> (CaseMode, u8) {
        match self {
            Self::Escrow { mode, max_steps }
            | Self::Declared {
                mode, max_steps, ..
            } => (*mode, *max_steps),
        }
    }

    fn validate(&self) -> Result<(), ContractError> {
        let (_, max_steps) = self.parts();
        ensure(
            (1..=MAX_ACTIONS).contains(&max_steps.into()),
            "max_steps",
            "expected 1 to 64",
        )?;
        match self {
            Self::Escrow { .. } => Ok(()),
            Self::Declared { model, .. } => model.validate(),
        }
    }

    fn fresh(&self, seed: u64, target: &str) -> Scenario {
        match self {
            Self::Escrow {
                mode: CaseMode::Stateful,
                ..
            } => stateful_one(seed, 0, target),
            Self::Escrow { .. } => extended_one(seed, 0, target),
            Self::Declared {
                mode,
                max_steps,
                model,
            } => Scenario {
                schema_version: SCHEMA_VERSION,
                name: String::new(),
                seed,
                target: target.into(),
                mint: DECLARED_MINT,
                extensions: Vec::new(),
                initial_balance: model.initial_balance.0,
                actions: model.generate(seed, *mode, *max_steps),
            },
        }
    }

    fn derived(&self, seed: u64, parent: &Scenario) -> Scenario {
        let mut rng = SplitMix64::new(seed);
        let mut scenario = parent.clone();
        for _ in 0..(1 + rng.below(3)) {
            scenario = mutate(&scenario, &mut rng);
        }
        // A declared target has no mint and one starting state, so only its steps may change.
        if let Self::Declared { model, .. } = self {
            scenario.mint = DECLARED_MINT;
            scenario.extensions.clear();
            scenario.initial_balance = model.initial_balance.0;
        }
        scenario
    }

    /// The first step whose preconditions do not hold, if any. Nothing is executed.
    pub fn check_preconditions(&self, scenario: &Scenario) -> Option<CaseRejection> {
        let mut escrow = TokenReferenceModel::from_scenario(scenario);
        let mut declared = match self {
            Self::Escrow { .. } => None,
            Self::Declared { model, .. } => Some((model, model.initial_state())),
        };
        scenario
            .actions
            .iter()
            .enumerate()
            .find_map(|(step, action)| {
                let refused = match &mut declared {
                    Some((model, state)) => model.step(state, *action),
                    None => escrow_step(&mut escrow, *action),
                }
                .err()?;
                Some(CaseRejection {
                    step: step as u32,
                    code: id(refused.code),
                    reason: SafeText::sanitize(&refused.reason),
                })
            })
    }
}

fn id(text: &str) -> Id {
    Id::try_from(text).expect("a short ASCII identifier")
}

// Plan -------------------------------------------------------------------------------------------

/// A named, versioned component that decides what a campaign runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    /// Name.
    pub name: Id,
    /// Version.
    pub version: Id,
}

impl Component {
    /// The generator in this crate.
    pub fn generator() -> Self {
        Self {
            name: id(GENERATOR_NAME),
            version: id(GENERATOR_VERSION),
        }
    }
}

/// Everything that makes two campaigns the same campaign. Its digest is the campaign ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignIdentity {
    /// Target adapter.
    pub target: Id,
    /// Digest of the target executable.
    pub target_sha256: Digest,
    /// EXEC-1 fixture digest, or the digest of the adapter's setup when it builds its own fixture.
    pub fixture_sha256: Digest,
    /// EXEC-1 runtime digest.
    pub runtime_sha256: Digest,
    /// Digest of the property registry.
    pub registry_sha256: Digest,
    /// Case generator.
    pub generator: Component,
    /// Round scheduler.
    pub scheduler: Component,
    /// Root seed.
    pub root_seed: DecimalU64,
    /// What is generated.
    pub profile: GenerationProfile,
}

/// What a campaign may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignLimits {
    /// Cases in the campaign, including those rejected before dispatch.
    pub cases: u32,
    /// Cases in every round but the last, which may be shorter.
    pub round_cases: u32,
    /// Total active time.
    pub elapsed_ms: DecimalU64,
    /// Time, memory, compute and workers of the executions.
    pub execution: ExecutionLimits,
    /// Corpus entries.
    pub corpus_entries: u32,
    /// Corpus size.
    pub corpus_bytes: DecimalU64,
    /// Attempts per case.
    pub max_attempts: u8,
    /// Settled cases between checkpoints.
    pub checkpoint_cases: u32,
}

impl CampaignLimits {
    fn validate(&self) -> Result<(), ContractError> {
        self.execution.validate()?;
        ensure(
            (1..=MAX_CASES).contains(&self.cases)
                && (1..=MAX_ROUND_CASES.min(self.cases)).contains(&self.round_cases)
                && (1..=self.cases).contains(&self.checkpoint_cases)
                && (1..=MAX_CORPUS_ENTRIES).contains(&self.corpus_entries)
                && (1..=MAX_ATTEMPTS).contains(&self.max_attempts)
                && self.elapsed_ms.0 > 0
                && self.corpus_bytes.0 > 0,
            "limits",
            "a limit is zero or over its bound",
        )
    }
}

/// The plan of one campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignPlan {
    /// Identity.
    pub identity: CampaignIdentity,
    /// Budget. It is not part of the campaign ID.
    pub limits: CampaignLimits,
}

/// The position of a case and the ID that the position gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRef {
    /// Round, from 0.
    pub round: u32,
    /// Index in the round, from 0.
    pub index: u32,
    /// Digest of the seed namespace. It names the position. `input_sha256` names the content.
    pub case_sha256: Digest,
}

/// Why a case must not be dispatched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRejection {
    /// Zero-based step.
    pub step: u32,
    /// Stable code.
    pub code: Id,
    /// Explanation.
    pub reason: SafeText,
}

/// One case of a round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCase {
    /// Position.
    pub case: CaseRef,
    /// Seed of the case, from its namespace.
    pub seed: DecimalU64,
    /// Input digest of the case it was mutated from. Null for a fresh case.
    pub parent: Option<Digest>,
    /// [`input_digest`] of the scenario.
    pub input_sha256: Digest,
    /// Why it is not dispatched. Null when it is.
    pub rejection: Option<CaseRejection>,
}

/// A case with its scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCase {
    /// The record for the round.
    pub planned: PlannedCase,
    /// The scenario to run.
    pub scenario: Scenario,
}

/// Digest of what a scenario does. Its name, seed and target are not part of it, so two seeds that
/// give the same inputs are duplicates.
pub fn input_digest(scenario: &Scenario) -> Digest {
    let inputs = (
        &scenario.mint,
        scenario.initial_balance,
        &scenario.extensions,
        &scenario.actions,
    );
    Digest::of_record("tokenscope.campaign.v1/input", &inputs)
}

impl CampaignPlan {
    /// Check the rules that the field types do not express.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.identity.profile.validate()?;
        self.limits.validate()
    }

    /// Number of cases in `round`. Zero for a round that the campaign does not have.
    pub fn round_size(&self, round: u32) -> u32 {
        let before = u64::from(round) * u64::from(self.limits.round_cases);
        u64::from(self.limits.cases)
            .saturating_sub(before)
            .min(self.limits.round_cases.into()) as u32
    }

    /// The case at a position. The scheduler is not in the namespace, so an unguided control has
    /// the same seeds. Neither are the executables or the limits.
    pub fn case_ref(&self, round: u32, index: u32) -> CaseRef {
        let identity = &self.identity;
        CaseRef {
            round,
            index,
            case_sha256: Digest::framed(&[
                b"tokenscope.campaign.v1/case",
                identity.target.as_str().as_bytes(),
                &identity.root_seed.0.to_be_bytes(),
                identity.generator.name.as_str().as_bytes(),
                identity.generator.version.as_str().as_bytes(),
                identity.profile.digest().as_str().as_bytes(),
                &round.to_be_bytes(),
                &index.to_be_bytes(),
            ]),
        }
    }

    /// Generate one case. It depends on nothing but the plan, the position and the parent.
    pub fn generate(
        &self,
        round: u32,
        index: u32,
        parent: Option<&Scenario>,
    ) -> Result<GeneratedCase, ContractError> {
        self.validate()?;
        if self.identity.generator != Component::generator() {
            return Err(ContractError::Unsupported {
                capability: "generator".into(),
                reason: format!("this build has version {GENERATOR_VERSION} of {GENERATOR_NAME}"),
            });
        }
        ensure(
            index < self.round_size(round),
            "case",
            "the campaign has no such position",
        )?;
        let case = self.case_ref(round, index);
        let seed = case_seed(&case);
        let profile = &self.identity.profile;
        let mut scenario = match parent {
            None => profile.fresh(seed, self.identity.target.as_str()),
            Some(parent) => {
                parent
                    .validate()
                    .map_err(|e| ContractError::Malformed(e.to_string()))?;
                profile.derived(seed, parent)
            }
        };
        scenario.actions.truncate(match profile.parts() {
            (CaseMode::Stateless, _) => 1,
            (_, max_steps) => max_steps.into(),
        });
        scenario.name = format!("case-{round}-{index}");
        scenario.seed = seed;
        scenario.target = self.identity.target.as_str().into();
        Ok(GeneratedCase {
            planned: PlannedCase {
                case,
                seed: DecimalU64(seed),
                parent: parent.map(input_digest),
                input_sha256: input_digest(&scenario),
                rejection: profile.check_preconditions(&scenario),
            },
            scenario,
        })
    }
}

fn case_seed(case: &CaseRef) -> u64 {
    u64::from_str_radix(&case.case_sha256.as_str()[..16], 16).expect("a digest is hexadecimal")
}

// Rounds -----------------------------------------------------------------------------------------

/// What the parents of a round were chosen on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SelectionBasis {
    /// No feedback: the first round, or an unguided control.
    Unguided {},
    /// Observed locations first, then input dimensions.
    Observed {},
    /// Input dimensions only, because some candidates had no complete observation.
    DimensionsOnly {
        /// Number of those candidates.
        without_observed: u32,
    },
}

/// The cases of one round, in index order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundPlan {
    /// [`CampaignIdentity::digest`].
    pub campaign_sha256: Digest,
    /// Round, from 0.
    pub round: u32,
    /// [`RoundResults::digest`] of the round before. Null for round 0.
    pub previous_results_sha256: Option<Digest>,
    /// What the parents were chosen on.
    pub basis: SelectionBasis,
    /// Cases.
    pub cases: Vec<PlannedCase>,
}

impl RoundPlan {
    /// Assemble a round from cases that any number of workers generated in any order.
    pub fn new(
        plan: &CampaignPlan,
        round: u32,
        previous_results_sha256: Option<Digest>,
        basis: SelectionBasis,
        mut cases: Vec<PlannedCase>,
    ) -> Result<Self, ContractError> {
        cases.sort_by_key(|c| c.case.index);
        let assembled = Self {
            campaign_sha256: plan.identity.digest(),
            round,
            previous_results_sha256,
            basis,
            cases,
        };
        assembled.check(plan)?;
        Ok(assembled)
    }

    fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.cases.len() <= MAX_ROUND_CASES as usize
                && self
                    .cases
                    .iter()
                    .enumerate()
                    .all(|(i, c)| (c.case.round, c.case.index as usize) == (self.round, i)),
            "cases",
            "too many, or not one case per index in order",
        )?;
        ensure(
            self.cases.iter().all(|c| c.seed.0 == case_seed(&c.case)),
            "seed",
            "it is not the seed of its case",
        )?;
        ensure(
            (self.round == 0) == self.previous_results_sha256.is_none(),
            "previous_results_sha256",
            "every round but the first follows completed results",
        )?;
        ensure(
            self.round > 0 || matches!(self.basis, SelectionBasis::Unguided {}),
            "basis",
            "the first round has nothing to select on",
        )
    }

    /// Check that the round belongs to `plan` and is complete.
    pub fn check(&self, plan: &CampaignPlan) -> Result<(), ContractError> {
        self.validate()?;
        check_campaign(&self.campaign_sha256, plan)?;
        ensure(
            !self.cases.is_empty() && self.cases.len() == plan.round_size(self.round) as usize,
            "cases",
            "the round is not complete",
        )?;
        self.cases
            .iter()
            .try_for_each(|c| check_case(&c.case, plan))
    }

    /// The cases to dispatch.
    pub fn dispatched(&self) -> impl Iterator<Item = &PlannedCase> {
        self.cases.iter().filter(|c| c.rejection.is_none())
    }
}

fn check_campaign(found: &Digest, plan: &CampaignPlan) -> Result<(), ContractError> {
    ensure(
        *found == plan.identity.digest(),
        "campaign_sha256",
        "it belongs to another campaign",
    )
}

fn check_case(case: &CaseRef, plan: &CampaignPlan) -> Result<(), ContractError> {
    ensure(
        *case == plan.case_ref(case.round, case.index),
        "case_sha256",
        "it is not the ID of its position in this campaign",
    )
}

/// Program locations one case ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocationObservation {
    /// Complete.
    Observed {
        /// Distinct locations.
        count: u32,
        /// Digest of the saved location set.
        sha256: Digest,
    },
    /// Collection hit its limit. The set is a lower bound and never ranks a case.
    Truncated {
        /// Distinct locations kept.
        count: u32,
        /// Digest of the saved location set.
        sha256: Digest,
    },
    /// Nothing was collected.
    Unavailable {
        /// Why.
        reason: SafeText,
    },
}

/// What a case established about one property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyStatus {
    /// It held.
    Held,
    /// It did not hold.
    Violated,
    /// The evidence does not say.
    NotEstablished,
}

/// The result of one required property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyResult {
    /// Property.
    pub property_id: Id,
    /// Digest of its definition.
    pub definition_sha256: Digest,
    /// Result.
    pub status: PropertyStatus,
}

/// The stable result of one case. It has no attempt, worker or clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    /// Position.
    pub case: CaseRef,
    /// How it ended.
    pub outcome: Outcome,
    /// Digest of the saved run. Null when the case has none.
    pub run_sha256: Option<Digest>,
    /// Locations.
    pub locations: LocationObservation,
    /// Semantic transitions that were observed, sorted.
    pub transitions: Vec<Id>,
    /// Required properties, sorted by ID.
    pub properties: Vec<PropertyResult>,
}

impl CaseResult {
    fn validate(&self) -> Result<(), ContractError> {
        let verdict = |kind| {
            matches!(
                kind,
                OutcomeKind::InvariantViolated | OutcomeKind::NotComparable
            )
        };
        let (outcome, execution) = (self.outcome, self.outcome.effective());
        ensure(
            verdict(outcome.kind) == outcome.execution.is_some() && !verdict(execution),
            "outcome",
            "a verdict, and only a verdict, keeps an execution outcome",
        )?;
        ensure(
            !matches!(
                execution,
                OutcomeKind::Executed | OutcomeKind::ExecutionFailed
            ) || self.run_sha256.is_some(),
            "run_sha256",
            "an executed case has a saved run",
        )?;
        ensure(
            ascending(&self.transitions, |t| t.clone())
                && ascending(&self.properties, |p| p.property_id.clone()),
            "results",
            "transitions or properties are not sorted and unique",
        )?;
        ensure(
            (outcome.kind == OutcomeKind::InvariantViolated)
                == self
                    .properties
                    .iter()
                    .any(|p| p.status == PropertyStatus::Violated),
            "properties",
            "a violated property and the outcome disagree",
        )
    }
}

/// Locations of one executable that a campaign observed up to the end of a round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramCoverage {
    /// Digest of the executable.
    pub executable_sha256: Digest,
    /// Distinct locations.
    pub observed: u32,
    /// Executable locations in the program. Null when unknown.
    pub executable: Option<u32>,
    /// Whether every dispatched case has a complete observation.
    pub complete: bool,
}

impl ProgramCoverage {
    /// Observed and executable locations. `None` when a percentage would not be justified.
    pub fn ratio(&self) -> Option<(u32, u32)> {
        let total = self.executable.filter(|_| self.complete)?;
        Some((self.observed, total))
    }
}

/// The results of a completed round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundResults {
    /// [`CampaignIdentity::digest`].
    pub campaign_sha256: Digest,
    /// [`RoundPlan::digest`].
    pub round_sha256: Digest,
    /// Every dispatched case, in index order.
    pub results: Vec<CaseResult>,
    /// Cumulative coverage, sorted by executable.
    pub coverage: Vec<ProgramCoverage>,
}

impl RoundResults {
    fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.results.len() <= MAX_ROUND_CASES as usize
                && ascending(&self.results, |r| (r.case.round, r.case.index))
                && self
                    .results
                    .windows(2)
                    .all(|r| r[0].case.round == r[1].case.round),
            "results",
            "too many, not sorted and unique, or from several rounds",
        )?;
        self.results.iter().try_for_each(CaseResult::validate)?;
        ensure(
            ascending(&self.coverage, |c| c.executable_sha256.clone())
                && self.coverage.iter().all(|c| {
                    c.executable
                        .is_none_or(|total| total > 0 && c.observed <= total)
                }),
            "coverage",
            "not sorted and unique, or over its executable locations",
        )?;
        let gaps = self
            .results
            .iter()
            .any(|r| !matches!(r.locations, LocationObservation::Observed { .. }));
        ensure(
            !gaps || self.coverage.iter().all(|c| !c.complete),
            "coverage",
            "it is called complete although a case has no complete observation",
        )
    }

    /// Check that the results are exactly the dispatched cases of `round`.
    pub fn check(&self, round: &RoundPlan) -> Result<(), ContractError> {
        self.validate()?;
        ensure(
            self.campaign_sha256 == round.campaign_sha256 && self.round_sha256 == round.digest(),
            "round_sha256",
            "it belongs to another round",
        )?;
        ensure(
            self.results
                .iter()
                .map(|r| &r.case)
                .eq(round.dispatched().map(|c| &c.case)),
            "results",
            "not exactly the dispatched cases",
        )
    }
}

// Corpus -----------------------------------------------------------------------------------------

/// Why a case is worth keeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterestReason {
    /// It ran a location that no earlier case ran.
    NewLocation,
    /// It showed a new semantic transition.
    NewTransition,
    /// It gave a new required-property outcome.
    NewPropertyOutcome,
    /// It reproduces a known failure.
    Regression,
}

/// Where a corpus case came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CorpusOrigin {
    /// A campaign generated it.
    Campaign {
        /// [`CampaignIdentity::digest`].
        campaign_sha256: Digest,
        /// [`GenerationProfile::digest`].
        profile_sha256: Digest,
        /// Position.
        case: CaseRef,
    },
    /// It was imported.
    Imported {
        /// Digest of the imported manifest or file.
        source_sha256: Digest,
    },
}

/// What a corpus case may be used for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CorpusDisposition {
    /// It can be a parent and can be evicted.
    Candidate {},
    /// An accepted regression. It is never evicted.
    AcceptedRegression {},
    /// Kept as evidence and never run.
    Quarantined {
        /// Why.
        reason: SafeText,
    },
}

/// One content-addressed corpus case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusEntry {
    /// [`input_digest`]. Two entries never share it.
    pub input_sha256: Digest,
    /// Digest of the saved case file.
    pub case_file_sha256: Digest,
    /// Size of that file.
    pub size_bytes: DecimalU64,
    /// Seed of the scenario.
    pub seed: DecimalU64,
    /// Executable it was observed on.
    pub target_sha256: Digest,
    /// Runtime it was observed on.
    pub runtime_sha256: Digest,
    /// Origin.
    pub origin: CorpusOrigin,
    /// Why it was kept, sorted.
    pub reasons: Vec<InterestReason>,
    /// Finding fingerprint, separate from the input identity.
    pub finding_sha256: Option<Digest>,
    /// Input digest of the case it was minimized from.
    pub minimized_from: Option<Digest>,
    /// Use.
    pub disposition: CorpusDisposition,
}

/// A corpus for one executable and runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusManifest {
    /// Target adapter.
    pub target: Id,
    /// Digest of the target executable.
    pub target_sha256: Digest,
    /// EXEC-1 runtime digest.
    pub runtime_sha256: Digest,
    /// Entries, sorted by input digest.
    pub entries: Vec<CorpusEntry>,
}

impl CorpusManifest {
    /// Check the rules that the field types do not express.
    pub fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.entries.len() <= MAX_CORPUS_ENTRIES as usize
                && ascending(&self.entries, |e| e.input_sha256.clone()),
            "entries",
            "too many, or not sorted and unique by input",
        )?;
        for entry in &self.entries {
            ensure(
                !entry.reasons.is_empty() && ascending(&entry.reasons, |r| *r),
                "reasons",
                "none, or not sorted and unique",
            )?;
            ensure(
                entry.minimized_from.as_ref() != Some(&entry.input_sha256),
                "minimized_from",
                "a case is its own original",
            )?;
            ensure(
                matches!(entry.disposition, CorpusDisposition::Quarantined { .. })
                    || (entry.target_sha256 == self.target_sha256
                        && entry.runtime_sha256 == self.runtime_sha256),
                "disposition",
                "a case of another executable or runtime is not quarantined",
            )?;
            ensure(
                !matches!(entry.disposition, CorpusDisposition::AcceptedRegression {})
                    || entry.reasons.contains(&InterestReason::Regression),
                "disposition",
                "an accepted regression does not say that it is one",
            )?;
        }
        Ok(())
    }
}

// Workers and checkpoints ------------------------------------------------------------------------

/// One attempt of one case, as given to a worker. The worker generates the scenario from the plan
/// and parent, or receives it separately, and compares its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseAssignment {
    /// [`CampaignIdentity::digest`].
    pub campaign_sha256: Digest,
    /// Position.
    pub case: CaseRef,
    /// [`input_digest`] of the scenario.
    pub input_sha256: Digest,
    /// Attempt, from 1.
    pub attempt: u8,
    /// Lease. A result under another lease is late and is not recorded.
    pub lease: Id,
}

/// Where one allocated case stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaseStanding {
    /// Its preconditions did not hold, so it was never dispatched.
    Rejected {},
    /// It waits for a worker.
    Pending {
        /// Attempts already used.
        attempts: u8,
    },
    /// A worker has it. After a restart the attempt counts as interrupted.
    Leased {
        /// Current attempt.
        attempt: u8,
        /// Lease.
        lease: Id,
    },
    /// Its result is durable.
    Completed {
        /// Attempts used.
        attempts: u8,
        /// Digest of the saved [`CaseResult`].
        result_sha256: Digest,
    },
    /// Every attempt was interrupted. The loss is recorded and not hidden.
    Lost {
        /// Attempts used.
        attempts: u8,
    },
}

/// One allocated case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseState {
    /// Position.
    pub case: CaseRef,
    /// Standing.
    pub standing: CaseStanding,
}

/// What a campaign needs to continue. Every allocated case is listed once, so nothing can be both
/// complete and pending, or be missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// [`CampaignPlan::digest`]. Another plan, budget included, cannot use this checkpoint.
    pub plan_sha256: Digest,
    /// [`RoundPlan::digest`] of the round of the last allocated case. Null before the first.
    pub round_sha256: Option<Digest>,
    /// Cursor: the number of allocated cases.
    pub next_case: u32,
    /// Allocated cases, in allocation order.
    pub cases: Vec<CaseState>,
    /// [`CorpusManifest::digest`].
    pub corpus_sha256: Digest,
    /// Active time used.
    pub elapsed_ms: DecimalU64,
    /// Corpus size.
    pub corpus_bytes: DecimalU64,
}

impl Checkpoint {
    fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.cases.len() == self.next_case as usize
                && self.next_case <= MAX_CASES
                && ascending(&self.cases, |c| (c.case.round, c.case.index)),
            "cases",
            "the cursor is not the number of cases, or they are not sorted and unique",
        )?;
        ensure(
            self.round_sha256.is_some() == (self.next_case > 0),
            "round_sha256",
            "it is null exactly when no case is allocated",
        )?;
        ensure(
            self.cases.iter().all(|c| match &c.standing {
                CaseStanding::Rejected {} => true,
                CaseStanding::Pending { attempts } => *attempts < MAX_ATTEMPTS,
                CaseStanding::Leased { attempt: n, .. }
                | CaseStanding::Completed { attempts: n, .. }
                | CaseStanding::Lost { attempts: n } => (1..=MAX_ATTEMPTS).contains(n),
            }),
            "attempts",
            "out of range for the standing",
        )
    }

    /// Check that `plan` can continue from here: the same plan, and exactly the first cases it
    /// allocates, within its attempts.
    pub fn check(&self, plan: &CampaignPlan) -> Result<(), ContractError> {
        self.validate()?;
        ensure(
            self.plan_sha256 == plan.digest(),
            "plan_sha256",
            "the checkpoint belongs to another plan",
        )?;
        ensure(
            self.next_case <= plan.limits.cases,
            "next_case",
            "over the case limit",
        )?;
        for (ordinal, state) in (0u32..).zip(&self.cases) {
            let size = plan.limits.round_cases;
            ensure(
                (state.case.round, state.case.index) == (ordinal / size, ordinal % size),
                "cases",
                "an allocated case is missing",
            )?;
            check_case(&state.case, plan)?;
            let limit = plan.limits.max_attempts;
            ensure(
                match &state.standing {
                    CaseStanding::Rejected {} => true,
                    CaseStanding::Pending { attempts } => *attempts < limit,
                    CaseStanding::Leased { attempt: n, .. }
                    | CaseStanding::Completed { attempts: n, .. }
                    | CaseStanding::Lost { attempts: n } => *n <= limit,
                },
                "attempts",
                "over the attempt limit",
            )?;
        }
        Ok(())
    }
}

/// Chooses the cases of a campaign. Implementations live in the campaign engine.
pub trait CampaignScheduler {
    /// Allocate up to `limit` cases. Empty when nothing can start now.
    fn next_batch(&mut self, limit: usize) -> Vec<CaseRef>;
    /// Record one durable result.
    fn record(&mut self, result: &CaseResult);
    /// State to persist.
    fn checkpoint(&self) -> Result<Checkpoint, ContractError>;
    /// Continue from a checkpoint. Refuse one that [`Checkpoint::check`] refuses.
    fn restore(&mut self, checkpoint: Checkpoint) -> Result<(), ContractError>;
}

// Envelope ---------------------------------------------------------------------------------------

/// The one record an envelope carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub enum CampaignRecord {
    /// Plan.
    Plan(Box<CampaignPlan>),
    /// Cases of a round.
    Round(RoundPlan),
    /// Results of a round.
    Results(RoundResults),
    /// Corpus.
    Corpus(CorpusManifest),
    /// Work for one worker.
    Assignment(CaseAssignment),
    /// Resume state.
    Checkpoint(Checkpoint),
}

/// One CAMPAIGN-1 record with its provenance. Target, input, configuration and runtime digests are in
/// the campaign identity, which every other record names by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignEnvelope {
    /// [`CHECKPOINT_SCHEMA`] for a checkpoint, [`CAMPAIGN_SCHEMA`] for every other record.
    pub schema: String,
    /// [`CAMPAIGN_VERSION`].
    pub schema_version: u16,
    /// Producer.
    pub producer: Producer,
    /// Saved evidence, sorted by ID.
    pub evidence: Vec<EvidenceRef>,
    /// What the record does not establish.
    pub limitations: Vec<SafeText>,
    /// The record.
    pub body: CampaignRecord,
}

impl CampaignEnvelope {
    /// Wrap a record produced by this crate.
    pub fn new(body: CampaignRecord) -> Self {
        Self {
            schema: schema_of(&body).into(),
            schema_version: CAMPAIGN_VERSION,
            producer: Producer {
                name: id(GENERATOR_NAME),
                version: id(env!("CARGO_PKG_VERSION")),
                revision: Evidence::Unknown,
            },
            evidence: Vec::new(),
            limitations: Vec::new(),
            body,
        }
    }

    /// Parse and validate one envelope of at most [`MAX_CAMPAIGN_BYTES`].
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let read = |schema| parse_strict(text, MAX_CAMPAIGN_BYTES, schema, CAMPAIGN_VERSION);
        let envelope: Self = match read(CAMPAIGN_SCHEMA) {
            Err(ContractError::UnsupportedSchema { schema, .. }) if schema == CHECKPOINT_SCHEMA => {
                read(CHECKPOINT_SCHEMA)?
            }
            other => other?,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// Validate the envelope and its record.
    pub fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.schema == schema_of(&self.body),
            "schema",
            "it is not the schema of this record",
        )?;
        ensure(
            self.evidence.len() <= MAX_EVIDENCE && ascending(&self.evidence, |e| e.id.clone()),
            "evidence",
            "too many, or not sorted and unique",
        )?;
        match &self.body {
            CampaignRecord::Plan(plan) => plan.validate(),
            CampaignRecord::Round(round) => round.validate(),
            CampaignRecord::Results(results) => results.validate(),
            CampaignRecord::Corpus(corpus) => corpus.validate(),
            CampaignRecord::Assignment(assignment) => ensure(
                (1..=MAX_ATTEMPTS).contains(&assignment.attempt),
                "attempt",
                "expected 1 to 3",
            ),
            CampaignRecord::Checkpoint(checkpoint) => checkpoint.validate(),
        }
    }
}

fn schema_of(body: &CampaignRecord) -> &'static str {
    match body {
        CampaignRecord::Checkpoint(_) => CHECKPOINT_SCHEMA,
        _ => CAMPAIGN_SCHEMA,
    }
}
