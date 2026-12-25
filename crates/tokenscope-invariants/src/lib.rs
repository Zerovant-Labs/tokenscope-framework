//! Invariant engine.
//!
//! Each invariant has an identifier, preconditions, an expected behavior, and documented
//! legitimate exceptions (see `docs/invariants.md`). Invariants are pure functions over an
//! [`ExecutionTrace`]; they never execute programs and never edit state.
//!
//! A verdict of [`Verdict::NotApplicable`] means the preconditions were not met, which is never
//! evidence of a bug. Setup problems never reach this crate: the adapter reports them separately.

#[cfg(feature = "r3")]
pub mod r3;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use tokenscope_model::compatibility_profile::{
    CompatibilityProfile, DECLARABLE_EXTENSIONS, ExtensionStance, IssuerPolicyProfile,
    ProfileScope, ProfileTarget, PropertyIdentity, PropertyProducer, UnlistedExtensions,
};
use tokenscope_model::{
    Action, ExecutionTrace, Finding, ModelError, ObservationModel, OutcomeClass, Reproduction,
    SCHEMA_VERSION, Scenario, Severity, StateDelta, StepObservation, StepRecord, StepStatus,
};

/// Documentation of one invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvariantDef {
    /// Stable identifier, e.g. `INV-ACCT-001`.
    pub id: &'static str,
    /// Short name.
    pub name: &'static str,
    /// What the property states.
    pub description: &'static str,
    /// Conditions under which the invariant is evaluated.
    pub preconditions: &'static [&'static str],
    /// Required behavior.
    pub expected: &'static str,
    /// Cases deliberately not treated as violations.
    pub exceptions: &'static [&'static str],
    /// Invariant level in the hierarchy.
    pub level: InvariantLevel,
}

/// Classification of invariants by their scope in the verification hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantLevel {
    /// Global Solana VM invariants (lamport conservation, signer privileges, read-only).
    GlobalSvm,
    /// Token-2022 program invariants (transfer fees, freeze, CPI guard).
    Token2022,
    /// Target-program-specific invariants (escrow accounting, solvency).
    TargetSpecific,
    /// Developer-defined custom invariants.
    Custom,
}

/// Transfer accounting: credit equals actual receipt.
pub const ACCT_001: InvariantDef = InvariantDef {
    id: "INV-ACCT-001",
    name: "Deposit credit equals amount received",
    description: "After a successful deposit, the escrow's recorded balance must increase by exactly the amount the vault actually received.",
    preconditions: &[
        "the step is a deposit",
        "the step succeeded",
        "the vault is a Token-2022 account observed from real account data",
    ],
    expected: "delta(escrow_recorded) == delta(vault_amount)",
    exceptions: &[
        "none in P0: the demo escrow has no fee of its own and no other path credits the vault",
    ],
    level: InvariantLevel::TargetSpecific,
};

/// Solvency: liabilities never exceed assets.
pub const SOLV_001: InvariantDef = InvariantDef {
    id: "INV-SOLV-001",
    name: "Recorded liability does not exceed vault assets",
    description: "After every successful step, the amount the escrow owes the depositor must not exceed the vault's token balance.",
    preconditions: &["the step succeeded"],
    expected: "escrow_recorded <= vault_amount",
    exceptions: &["transient states inside a single instruction are not observed"],
    level: InvariantLevel::TargetSpecific,
};

/// Failure atomicity.
pub const ATOM_001: InvariantDef = InvariantDef {
    id: "INV-ATOM-001",
    name: "Failed instructions leave no partial state",
    description: "If an instruction fails, every observed quantity must equal its value before the instruction.",
    preconditions: &["the step failed"],
    expected: "after == before for all observed quantities",
    exceptions: &["lamport fees and compute use are not observed"],
    level: InvariantLevel::GlobalSvm,
};

/// Conservation under documented transfer-fee semantics.
pub const CONS_001: InvariantDef = InvariantDef {
    id: "INV-CONS-001",
    name: "Deposit conserves tokens under transfer-fee semantics",
    description: "On a successful deposit of `amount`, the depositor is debited exactly `amount`, and the vault's balance gain plus its withheld-fee gain equals `amount`.",
    preconditions: &["the step is a deposit", "the step succeeded"],
    expected: "depositor_debit == amount && delta(vault_amount) + delta(vault_withheld) == amount",
    exceptions: &["a missing transfer-fee extension counts as withheld = 0"],
    level: InvariantLevel::Token2022,
};

/// Authorization: unauthorized actors cause no prohibited transition.
pub const AUTH_001: InvariantDef = InvariantDef {
    id: "INV-AUTH-001",
    name: "Adversarial operations are rejected and change nothing",
    description: "An operation that must be rejected (a withdrawal signed by a non-depositor, a deposit or withdrawal with a substituted mint, vault, token program or vault authority, or re-initialization of the escrow) must fail, must leave every observed quantity unchanged, and must not credit the attacker.",
    preconditions: &[
        "the step's action is one the escrow is required to reject (Action::expects_rejection)",
    ],
    expected: "step failed && after == before && attacker_balance unchanged",
    exceptions: &[
        "only the depositor-signature, account-identity and initialization checks are modeled; other authority paths (delegates, forged PDAs) are not exercised",
    ],
    level: InvariantLevel::TargetSpecific,
};

/// Custody: only the depositor's withdrawal may reduce the vault.
pub const CUST_001: InvariantDef = InvariantDef {
    id: "INV-CUST-001",
    name: "The vault only shrinks through an authorized withdrawal",
    description: "A successful step other than the depositor's Withdraw must not decrease the vault's token balance. This encodes the escrow's assumption that only its PDA can move vault tokens; mint extensions such as PermanentDelegate break that assumption.",
    preconditions: &["the step succeeded", "the step's action is not Withdraw"],
    expected: "vault_amount_after >= vault_amount_before",
    exceptions: &[
        "Withdraw by the depositor is the authorized path and is excluded",
        "interest-bearing or scaled amounts are not modeled; only raw token amounts are compared",
    ],
    level: InvariantLevel::Token2022,
};

/// Truncation and zero-rounding: non-zero inputs must not yield zero tokens or zero credits.
pub const ZERO_001: InvariantDef = InvariantDef {
    id: "INV-ZERO-001",
    name: "Non-zero operation does not truncate to zero value",
    description: "A successful step with a non-zero input amount must not result in 0 tokens credited, transferred, or received, which leads to share burning with zero payout or unbacked state mutations.",
    preconditions: &["the step succeeded", "the step has a non-zero input amount"],
    expected: "delta(credited_or_transferred) > 0",
    exceptions: &["steps that are intentionally zero-amount no-ops"],
    level: InvariantLevel::TargetSpecific,
};

/// Share dilution: the ratio of vault assets to recorded liabilities must never decrease.
pub const DILUT_001: InvariantDef = InvariantDef {
    id: "INV-DILUT-001",
    name: "Asset-to-liability exchange rate does not decrease",
    description: "After every successful step, the ratio of vault assets to recorded liabilities must not decrease, ensuring existing participants are never diluted.",
    preconditions: &["the step succeeded", "prior recorded liability is positive"],
    expected: "vault_amount_after * recorded_before >= vault_amount_before * recorded_after",
    exceptions: &["authorized admin fee extractions with explicit governance parameters"],
    level: InvariantLevel::TargetSpecific,
};

/// Symmetric path safety: parallel state-reducing methods must maintain equivalent balance clamp rules.
pub const SYMM_001: InvariantDef = InvariantDef {
    id: "INV-SYMM-001",
    name: "Symmetric state-reducing operations maintain equivalent clamps",
    description: "Any reduction in recorded liabilities must not exceed the reduction in real vault holdings, preventing one-sided bounds clamps and desynchronized accounting.",
    preconditions: &["the step succeeded", "recorded liabilities decreased"],
    expected: "delta(vault_amount) matches or bounds delta(escrow_recorded)",
    exceptions: &["none: symmetric operations must adhere to conservative bounds"],
    level: InvariantLevel::TargetSpecific,
};

/// Pausable enforcement: paused mints reject token movement and mutate no state.
pub const PAUSE_001: InvariantDef = InvariantDef {
    id: "INV-PAUSE-001",
    name: "Paused mint rejects token transfers without state mutation",
    description: "While a Pausable mint is paused, deposits, withdrawals, delegate transfers, and permanent-delegate drains must fail atomically without moving tokens or altering state.",
    preconditions: &[
        "the mint's paused flag before the step is true",
        "the step is a deposit, withdraw, delegate transfer, or permanent-delegate drain",
    ],
    expected: "step fails and before == after",
    exceptions: &[
        "ApproveDelegate, FreezeAccount, Pause, and Resume remain callable per Token-2022 semantics",
    ],
    level: InvariantLevel::Token2022,
};

/// Freeze enforcement: frozen token accounts reject transfers involving them.
pub const FREEZE_001: InvariantDef = InvariantDef {
    id: "INV-FREEZE-001",
    name: "Frozen account cannot transfer or receive tokens",
    description: "Transfers sourcing from or targeting a frozen depositor source or frozen vault must fail atomically without moving tokens or updating escrow accounting.",
    preconditions: &[
        "depositor_source is frozen (for deposit or delegate transfer) OR vault is frozen (for deposit, withdraw, or permanent-delegate drain)",
    ],
    expected: "step fails and before == after",
    exceptions: &[
        "withdrawals to withdraw_destination remain valid when only depositor_source is frozen and vault is thawed",
    ],
    level: InvariantLevel::Token2022,
};

/// CPI Guard enforcement: owner-signed CPI transfers from a guarded source are blocked.
pub const CPI_001: InvariantDef = InvariantDef {
    id: "INV-CPI-001",
    name: "CPI Guard blocks owner-signed CPI transfers",
    description: "When CPI Guard is enabled on the depositor source account, non-zero owner-signed deposits through an escrow CPI must be rejected with zero state mutation.",
    preconditions: &[
        "source_cpi_guard is true before the step",
        "the step is a non-zero Deposit through the escrow CPI",
    ],
    expected: "step fails and before == after",
    exceptions: &["direct owner instructions and approved delegate transfers remain allowed"],
    level: InvariantLevel::Token2022,
};

/// Transfer Hook integrity: active TransferHook mints execute hooks on successful transfers and never increment on failure.
pub const HOOK_001: InvariantDef = InvariantDef {
    id: "INV-HOOK-001",
    name: "TransferHook mint invokes hook on transfer and reverts on failure",
    description: "On mints with TransferHook enabled, successful non-zero token movements must invoke the hook (hook_invocations increases), and failed or non-transfer steps must leave hook_invocations unchanged.",
    preconditions: &["the mint has a configured TransferHook observer (hook_invocations is Some)"],
    expected: "hook_invocations increases on successful non-zero transfers and is unchanged otherwise",
    exceptions: &["zero-amount no-ops that return before invoking token transfer"],
    level: InvariantLevel::Token2022,
};

/// Privilege integrity across transactions and CPIs on generic traces.
pub const PRIV_001: InvariantDef = InvariantDef {
    id: "INV-PRIV-001",
    name: "Transaction and CPI privilege boundaries are respected",
    description: "No readonly account may be mutated across a transaction or CPI, and an attacker-role caller must not alter protocol, vault, or mint authorities on an accepted step.",
    preconditions: &["the trace uses the generic observation model with StepObservation captured"],
    expected: "privilege_violations is empty && no unexpected attacker-role authority mutations",
    exceptions: &[
        "legitimate admin/owner/depositor authority rotations and actions marked expects_rejection",
    ],
    level: InvariantLevel::GlobalSvm,
};

struct PrivilegeInvariant;

impl Invariant for PrivilegeInvariant {
    fn def(&self) -> InvariantDef {
        PRIV_001
    }

    fn is_applicable(&self, trace: &ExecutionTrace) -> bool {
        trace.observation_model == ObservationModel::Generic
            && trace.steps.iter().any(|s| s.observation.is_some())
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        let Some(obs) = &step.observation else {
            return Verdict::NotApplicable;
        };
        if let Some(violation) = obs.privilege_violations.first() {
            return Verdict::Violated {
                observed: format!("privilege violation on {:?}: {violation}", step.action),
            };
        }
        if step.status == StepStatus::Ok
            && !step.action.expects_rejection()
            && let Some(change) = obs
                .privilege_changes
                .iter()
                .find(|c| c.actor_role == "attacker" && c.target != "attacker")
        {
            return Verdict::Violated {
                observed: format!(
                    "attacker `{}` mutated `{}` ({}: {})",
                    change.actor, change.subject, change.action, change.detail
                ),
            };
        }
        Verdict::Held
    }
}

/// Reusable generic-trace invariant verifying transaction and CPI privilege boundaries.
pub fn privilege_invariant() -> impl Invariant {
    PrivilegeInvariant
}

/// Token supply and holder balances stay consistent through lifecycle steps.
pub const LIFE_001: InvariantDef = InvariantDef {
    id: "INV-LIFE-001",
    name: "Declared token supply is conserved across lifecycle steps",
    description: "For an asset the scenario declares fully tracked, an accepted step changes supply by exactly the change in tracked balances plus withheld fees, no tracked quantity goes negative, and a failed step changes none of them.",
    preconditions: &[
        "the trace uses the generic observation model with StepObservation captured",
        "the asset is declared complete in the LifecycleScope",
        "the step has at least one balance, supply or fee flow for that asset",
    ],
    expected: "sum(balance delta) + sum(fee delta) == sum(supply delta) on accepted steps, and every delta is zero on failed steps",
    exceptions: &[
        "assets not declared complete, because untracked holders make the sum unobservable",
        "steps with no flow for a declared asset",
    ],
    level: InvariantLevel::Token2022,
};

/// The assets whose every holder the scenario tracks. Only these assets are checked by
/// [`lifecycle_invariant`]. Any other asset is not applicable, which is not evidence of safety.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleScope {
    complete_assets: BTreeSet<String>,
}

impl LifecycleScope {
    /// Declare the fully tracked assets.
    pub fn new<S: Into<String>>(complete_assets: impl IntoIterator<Item = S>) -> Self {
        Self {
            complete_assets: complete_assets.into_iter().map(Into::into).collect(),
        }
    }

    fn declares(&self, asset: &str) -> bool {
        self.complete_assets.contains(asset)
    }
}

struct LifecycleInvariant {
    scope: LifecycleScope,
}

impl LifecycleInvariant {
    fn declared_flows<'a>(
        &self,
        obs: &'a StepObservation,
    ) -> Vec<&'a tokenscope_model::ObservedValueFlow> {
        obs.value_flows
            .iter()
            .filter(|f| {
                self.scope.declares(&f.asset)
                    && matches!(f.kind.as_str(), "balance" | "supply" | "fee")
            })
            .collect()
    }
}

impl Invariant for LifecycleInvariant {
    fn def(&self) -> InvariantDef {
        LIFE_001
    }

    fn is_applicable(&self, trace: &ExecutionTrace) -> bool {
        trace.observation_model == ObservationModel::Generic
            && trace.steps.iter().any(|s| {
                s.observation
                    .as_ref()
                    .is_some_and(|o| !self.declared_flows(o).is_empty())
            })
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        let Some(obs) = &step.observation else {
            return Verdict::NotApplicable;
        };
        let flows = self.declared_flows(obs);
        if flows.is_empty() {
            return Verdict::NotApplicable;
        }
        if let Some(f) = flows.iter().find(|f| f.after < 0 || f.before < 0) {
            return Verdict::Violated {
                observed: format!(
                    "{} `{}` of asset `{}` was negative ({} -> {})",
                    f.kind, f.account, f.asset, f.before, f.after
                ),
            };
        }
        if let Some(f) = flows.iter().find(|f| f.delta != f.after - f.before) {
            return Verdict::Violated {
                observed: format!(
                    "flow `{}` of asset `{}` reports delta {} but {} -> {}",
                    f.account, f.asset, f.delta, f.before, f.after
                ),
            };
        }
        if step.status != StepStatus::Ok {
            return match flows.iter().find(|f| f.delta != 0) {
                Some(f) => Verdict::Violated {
                    observed: format!(
                        "failed step changed {} `{}` of asset `{}` by {}",
                        f.kind, f.account, f.asset, f.delta
                    ),
                },
                None => Verdict::Held,
            };
        }
        let assets: BTreeSet<&str> = flows.iter().map(|f| f.asset.as_str()).collect();
        for asset in assets {
            let sum = |kinds: &[&str]| -> i128 {
                flows
                    .iter()
                    .filter(|f| f.asset == asset && kinds.contains(&f.kind.as_str()))
                    .map(|f| f.delta)
                    .sum()
            };
            let held = sum(&["balance", "fee"]);
            let supply = sum(&["supply"]);
            if held != supply {
                return Verdict::Violated {
                    observed: format!(
                        "asset `{asset}`: tracked balances plus fees changed by {held} but supply changed by {supply}"
                    ),
                };
            }
        }
        Verdict::Held
    }
}

/// Opt-in lifecycle invariant for the assets in `scope`. It is not part of the default or
/// extended registries, so registering it is a deliberate scenario decision.
pub fn lifecycle_invariant(scope: LifecycleScope) -> impl Invariant {
    LifecycleInvariant { scope }
}

/// Declared administrative transitions respect the scenario's role boundaries.
pub const GOV_001: InvariantDef = InvariantDef {
    id: "INV-GOV-001",
    name: "Administrative transitions follow the declared governance policy",
    description: "Every authority, owner or delegate change on an accepted step matches a declared rule for its action and target, is performed by an allowed role, goes to an allowed new value when the rule restricts it, and is performed by the declared owner when the target has one. Failed and expected-rejection steps change nothing.",
    preconditions: &[
        "the trace uses the generic observation model with StepObservation captured",
        "the scenario declares a GovernancePolicy",
    ],
    expected: "every privilege change is declared, role-allowed and owner-conformant, and steps that fail or must be rejected record none",
    exceptions: &[
        "approvals are explicit `approval` records, which the current adapters do not emit, so cross-step accumulation applies to hand-built observations",
        "an approval that is never followed by an executed transition is not judged",
        "a trace with no approval record at all cannot show a missing approval, so an under-approved execution is not applicable there",
        "a change of policy or policy version mid-trace is not observable and voids nothing",
        "an owner is followed only through authority changes whose new value is `Some(<actor label>)` or `None`",
    ],
    level: InvariantLevel::TargetSpecific,
};

/// One declared role boundary for an administrative transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRule {
    /// Observed action tag, such as `authority_change` or `token_owner_change`.
    pub action: String,
    /// Observed target account label.
    pub target: String,
    /// Roles that may perform the transition.
    pub allowed_roles: Vec<String>,
    /// When set, the new value after `->` in the observed detail must be one of these.
    pub allowed_new_values: Option<Vec<String>>,
}

/// A scenario's declared governance policy. It scopes what the invariant judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernancePolicy {
    /// Policy identifier, reported in verdicts.
    pub id: String,
    /// Policy version, reported in verdicts.
    pub version: String,
    /// Declared role boundaries. A transition no rule names is undeclared.
    pub rules: Vec<RoleRule>,
    /// Target label to the actor label that owns it. Only the owner may change that target.
    pub owners: BTreeMap<String, String>,
    /// Required distinct authorized approvers per transition. `0` and `1` need one authorized actor.
    /// Above `1`, that many distinct actors must record the same action, target and new value on one
    /// step, and the declared owner must be one of them.
    pub required_approvals: u8,
}

/// Why a governance policy cannot be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceError {
    /// Retained for compatibility. Thresholds above one are now evaluated, so this is never returned.
    ApprovalsUnobservable {
        /// The declared count.
        required: u8,
    },
    /// Two rules name the same action and target.
    DuplicateRule {
        /// Rule action.
        action: String,
        /// Rule target.
        target: String,
    },
    /// A rule allows no role.
    EmptyRoles {
        /// Rule action.
        action: String,
        /// Rule target.
        target: String,
    },
    /// The policy has no identifier or version.
    MissingIdentity,
}

impl GovernancePolicy {
    fn validate(&self) -> Result<(), GovernanceError> {
        if self.id.is_empty() || self.version.is_empty() {
            return Err(GovernanceError::MissingIdentity);
        }
        let mut seen = BTreeSet::new();
        for rule in &self.rules {
            if rule.allowed_roles.is_empty() {
                return Err(GovernanceError::EmptyRoles {
                    action: rule.action.clone(),
                    target: rule.target.clone(),
                });
            }
            if !seen.insert((&rule.action, &rule.target)) {
                return Err(GovernanceError::DuplicateRule {
                    action: rule.action.clone(),
                    target: rule.target.clone(),
                });
            }
        }
        Ok(())
    }
}

struct GovernanceInvariant {
    policy: GovernancePolicy,
}

/// Why a step does not conform, or why it cannot be judged.
enum GovOutcome {
    /// The step breaks the declared policy.
    Violated(String),
    /// Evidence the policy needs is not observable, so no claim is made either way.
    Unavailable,
}

type Owners = BTreeMap<String, String>;
/// A proposed transition: action, target and new value.
type Transition = (String, String, String);
/// Distinct approvers recorded so far for each transition that has not yet executed.
type Pending = BTreeMap<Transition, BTreeSet<String>>;

/// Action tag of explicit approval evidence. Its `detail` names the proposed transition as
/// `<action> -> <new value>`. It records consent and changes no authority.
const APPROVAL: &str = "approval";

fn new_value(detail: &str) -> &str {
    detail.rsplit("->").next().unwrap_or("").trim()
}

impl GovernanceInvariant {
    /// The transition a record belongs to: an approval names its proposal in `detail`, and an
    /// executed change is its own action.
    fn transition(change: &tokenscope_model::ObservedPrivilegeChange) -> Transition {
        let action = if change.action == APPROVAL {
            change.detail.split("->").next().unwrap_or("").trim()
        } else {
            &change.action
        };
        (
            action.to_string(),
            change.target.clone(),
            new_value(&change.detail).to_string(),
        )
    }

    /// Judge one step against the policy with `owners` in force and `pending` approvals recorded
    /// on earlier steps. `Err` carries the violation text. Approvals for a transition are the
    /// distinct actors in allowed roles who recorded it on earlier steps, as explicit `approval`
    /// records on this step, or as the executed change itself.
    fn check(
        &self,
        step: &StepRecord,
        owners: &Owners,
        pending: &Pending,
        channel: bool,
    ) -> Result<(), GovOutcome> {
        let Some(obs) = &step.observation else {
            return Ok(());
        };
        let policy = &self.policy;
        let tag = format!("{}@{}", policy.id, policy.version);
        if (step.status != StepStatus::Ok || step.action.expects_rejection())
            && let Some(change) = obs.privilege_changes.first()
        {
            return Err(GovOutcome::Violated(format!(
                "{tag}: {:?} step must change no authority but `{}` changed {} on `{}`",
                step.status, change.actor, change.action, change.target
            )));
        }
        let multi = policy.required_approvals > 1;
        let mut approvals: Pending = pending.clone();
        let mut executed: BTreeSet<Transition> = BTreeSet::new();
        for change in &obs.privilege_changes {
            let key = Self::transition(change);
            let rule = policy
                .rules
                .iter()
                .find(|r| r.action == key.0 && r.target == change.target);
            let Some(rule) = rule else {
                return Err(GovOutcome::Violated(format!(
                    "{tag}: undeclared transition {} on `{}` by `{}`",
                    key.0, change.target, change.actor
                )));
            };
            if !rule.allowed_roles.contains(&change.actor_role) {
                return Err(GovOutcome::Violated(format!(
                    "{tag}: role `{}` may not perform {} on `{}`",
                    change.actor_role, key.0, change.target
                )));
            }
            if let Some(allowed) = &rule.allowed_new_values
                && !allowed.contains(&key.2)
            {
                return Err(GovOutcome::Violated(format!(
                    "{tag}: {} on `{}` moved to `{}`, which the policy does not allow",
                    key.0, change.target, key.2
                )));
            }
            let is_approval = change.action == APPROVAL;
            if !is_approval
                && !multi
                && let Some(owner) = owners.get(&change.target)
                && owner != &change.actor
            {
                return Err(GovOutcome::Violated(format!(
                    "{tag}: `{}` changed `{}`, which is owned by `{owner}`",
                    change.actor, change.target
                )));
            }
            approvals
                .entry(key.clone())
                .or_default()
                .insert(change.actor.clone());
            if !is_approval {
                executed.insert(key);
            }
        }
        if multi {
            for key in &executed {
                let (action, target, value) = key;
                let actors = &approvals[key];
                if (actors.len() as u64) < u64::from(policy.required_approvals) {
                    if !channel {
                        // No approval record exists anywhere in the trace, so this observer does
                        // not report approvals. Their absence proves nothing either way.
                        return Err(GovOutcome::Unavailable);
                    }
                    return Err(GovOutcome::Violated(format!(
                        "{tag}: {action} on `{target}` to `{value}` has {} distinct authorized approver(s), {} required",
                        actors.len(),
                        policy.required_approvals
                    )));
                }
                if let Some(owner) = owners.get(target)
                    && !actors.contains(owner)
                {
                    return Err(GovOutcome::Violated(format!(
                        "{tag}: {action} on `{target}` lacks approval from its owner `{owner}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn has_approvals(step: &StepRecord) -> bool {
        step.observation
            .as_ref()
            .is_some_and(|o| o.privilege_changes.iter().any(|c| c.action == APPROVAL))
    }

    fn verdict(result: Result<(), GovOutcome>) -> Verdict {
        match result {
            Ok(()) => Verdict::Held,
            Err(GovOutcome::Violated(observed)) => Verdict::Violated { observed },
            Err(GovOutcome::Unavailable) => Verdict::NotApplicable,
        }
    }

    /// Carry a conforming step forward: executed transitions leave the pending set, approvals
    /// recorded on it join the set, and a transfer of an owned authority changes its owner. The
    /// new value `Some(x)` makes `x` the owner and `None` leaves the target with no owner.
    fn advance(&self, step: &StepRecord, owners: &mut Owners, pending: &mut Pending) {
        let Some(obs) = &step.observation else {
            return;
        };
        let mut executed = Vec::new();
        for change in &obs.privilege_changes {
            let key = Self::transition(change);
            if change.action == APPROVAL {
                pending.entry(key).or_default().insert(change.actor.clone());
                continue;
            }
            executed.push(key.clone());
            if change.action == "authority_change" && owners.contains_key(&change.target) {
                if let Some(inner) = key
                    .2
                    .strip_prefix("Some(")
                    .and_then(|v| v.strip_suffix(')'))
                {
                    owners.insert(change.target.clone(), inner.to_string());
                } else if key.2 == "None" {
                    // No actor label is empty, so a renounced target has no owner who can act.
                    owners.insert(change.target.clone(), String::new());
                }
            }
        }
        // An executed change on a target also voids every approval still pending for it: they
        // were given against an authority state that no longer holds.
        for (_, target, _) in &executed {
            pending.retain(|key, _| &key.1 != target);
        }
    }
}

impl Invariant for GovernanceInvariant {
    fn def(&self) -> InvariantDef {
        GOV_001
    }

    fn is_applicable(&self, trace: &ExecutionTrace) -> bool {
        trace.observation_model == ObservationModel::Generic
            && trace.steps.iter().any(|s| s.observation.is_some())
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        if step.observation.is_none() {
            return Verdict::NotApplicable;
        }
        let channel = Self::has_approvals(step);
        Self::verdict(self.check(step, &self.policy.owners, &Pending::new(), channel))
    }

    /// Owners follow the trace: a conforming transfer of an owned authority in an earlier step
    /// changes who may act on it later. A step that violated the policy transfers nothing.
    fn evaluate_in_trace(&self, trace: &ExecutionTrace, step: &StepRecord) -> Verdict {
        if !self.is_applicable(trace) {
            return Verdict::NotApplicable;
        }
        if step.observation.is_none() {
            return Verdict::NotApplicable;
        }
        let channel = trace.steps.iter().any(Self::has_approvals);
        let mut owners = self.policy.owners.clone();
        let mut pending = Pending::new();
        for earlier in trace.steps.iter().take_while(|s| s.index < step.index) {
            if self.check(earlier, &owners, &pending, channel).is_ok() {
                self.advance(earlier, &mut owners, &mut pending);
            }
        }
        Self::verdict(self.check(step, &owners, &pending, channel))
    }
}

/// Opt-in governance invariant. Fails closed on a policy it cannot evaluate. A threshold above
/// one counts distinct authorized actors who recorded the transition on the same step or, as
/// explicit `approval` records, on earlier steps of the trace since it last executed. An executed
/// change on a target voids that target's pending approvals. When a trace holds no `approval`
/// record at all, an under-approved execution is not applicable (evidence unavailable), because
/// the observer does not report approvals. It is a violation once the trace reports any.
pub fn governance_invariant(policy: GovernancePolicy) -> Result<impl Invariant, GovernanceError> {
    policy.validate()?;
    Ok(GovernanceInvariant { policy })
}

/// How an observed mint extension set differs from a declared issuer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConformanceKind {
    /// The policy requires the extension and the mint lacks it. A violation.
    RequiredMissing,
    /// The policy prohibits the extension and the mint has it. A violation.
    ProhibitedPresent,
    /// The policy does not name the extension, treats unnamed ones as prohibited and the mint has it.
    /// A violation.
    UnlistedProhibited,
    /// The policy does not name the extension and leaves unnamed ones out of scope. No claim is made.
    UnlistedOutOfScope,
    /// The observed name is not in the pinned declarable list. No claim is made.
    UnknownName,
}

impl ConformanceKind {
    /// Whether the difference breaks the declared policy.
    pub fn is_violation(self) -> bool {
        matches!(
            self,
            Self::RequiredMissing | Self::ProhibitedPresent | Self::UnlistedProhibited
        )
    }
}

/// One difference between an observed extension set and an issuer policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConformance {
    /// The extension name.
    pub extension: String,
    /// The kind of difference.
    pub kind: ConformanceKind,
}

/// Compare observed mint extension names with a declared issuer policy's stances. An empty
/// result means the observed set conforms. It does not assess the issuer's deployment, and
/// names outside the policy's scope are reported, not judged.
pub fn issuer_policy_conformance(
    policy: &IssuerPolicyProfile,
    observed_extensions: &[&str],
) -> Vec<PolicyConformance> {
    let observed: BTreeSet<&str> = observed_extensions.iter().copied().collect();
    let mut out = Vec::new();
    for declared in &policy.declared_extensions {
        let present = observed.contains(declared.extension.as_str());
        let kind = match (declared.stance, present) {
            (ExtensionStance::Required, false) => Some(ConformanceKind::RequiredMissing),
            (ExtensionStance::Prohibited, true) => Some(ConformanceKind::ProhibitedPresent),
            _ => None,
        };
        if let Some(kind) = kind {
            out.push(PolicyConformance {
                extension: declared.extension.clone(),
                kind,
            });
        }
    }
    let named: BTreeSet<&str> = policy
        .declared_extensions
        .iter()
        .map(|d| d.extension.as_str())
        .collect();
    for name in observed.difference(&named) {
        let kind = if !DECLARABLE_EXTENSIONS.contains(name) {
            ConformanceKind::UnknownName
        } else if policy.unlisted_extensions == UnlistedExtensions::Prohibited {
            ConformanceKind::UnlistedProhibited
        } else {
            ConformanceKind::UnlistedOutOfScope
        };
        out.push(PolicyConformance {
            extension: (*name).to_string(),
            kind,
        });
    }
    out
}

/// Reserves keep covering liabilities and accrued protocol fees.
pub const RECON_001: InvariantDef = InvariantDef {
    id: "INV-RECON-001",
    name: "Reserves are not drawn below liabilities plus protocol fees",
    description: "For an asset the scenario declares fully tracked, an accepted step must not reduce surplus: the change in reserve is at least the change in liabilities plus accrued protocol fees. A failed step changes none of them.",
    preconditions: &[
        "the trace uses the generic observation model with StepObservation captured",
        "the asset is declared complete in the ReconciliationScope",
        "the step has a reserve, liability or protocol_fee flow for that asset",
    ],
    expected: "delta(reserve) >= delta(liability) + delta(protocol_fee) on accepted steps, and every delta is zero on failed steps",
    exceptions: &[
        "surplus may rise, for example through an unsolicited donation or rounding in the reserve's favor",
        "assets not declared complete",
    ],
    level: InvariantLevel::TargetSpecific,
};

/// The assets whose reserves, liabilities and protocol fees the scenario tracks completely.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconciliationScope {
    complete_assets: BTreeSet<String>,
}

impl ReconciliationScope {
    /// Declare the fully tracked assets.
    pub fn new<S: Into<String>>(complete_assets: impl IntoIterator<Item = S>) -> Self {
        Self {
            complete_assets: complete_assets.into_iter().map(Into::into).collect(),
        }
    }
}

struct ReconciliationInvariant {
    scope: ReconciliationScope,
}

impl ReconciliationInvariant {
    fn flows<'a>(&self, obs: &'a StepObservation) -> Vec<&'a tokenscope_model::ObservedValueFlow> {
        obs.value_flows
            .iter()
            .filter(|f| {
                self.scope.complete_assets.contains(&f.asset)
                    && matches!(f.kind.as_str(), "reserve" | "liability" | "protocol_fee")
            })
            .collect()
    }
}

impl Invariant for ReconciliationInvariant {
    fn def(&self) -> InvariantDef {
        RECON_001
    }

    fn is_applicable(&self, trace: &ExecutionTrace) -> bool {
        trace.observation_model == ObservationModel::Generic
            && trace.steps.iter().any(|s| {
                s.observation
                    .as_ref()
                    .is_some_and(|o| !self.flows(o).is_empty())
            })
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        let Some(obs) = &step.observation else {
            return Verdict::NotApplicable;
        };
        let flows = self.flows(obs);
        if flows.is_empty() {
            return Verdict::NotApplicable;
        }
        if let Some(f) = flows.iter().find(|f| f.before < 0 || f.after < 0) {
            return Verdict::Violated {
                observed: format!(
                    "{} `{}` of asset `{}` was negative ({} -> {})",
                    f.kind, f.account, f.asset, f.before, f.after
                ),
            };
        }
        if step.status != StepStatus::Ok {
            return match flows.iter().find(|f| f.after != f.before) {
                Some(f) => Verdict::Violated {
                    observed: format!(
                        "failed step changed {} `{}` of asset `{}` by {}",
                        f.kind,
                        f.account,
                        f.asset,
                        f.after - f.before
                    ),
                },
                None => Verdict::Held,
            };
        }
        let assets: BTreeSet<&str> = flows.iter().map(|f| f.asset.as_str()).collect();
        for asset in assets {
            let sum = |kind: &str| -> i128 {
                flows
                    .iter()
                    .filter(|f| f.asset == asset && f.kind == kind)
                    .map(|f| f.after - f.before)
                    .sum()
            };
            let (reserve, claims) = (sum("reserve"), sum("liability") + sum("protocol_fee"));
            if reserve < claims {
                return Verdict::Violated {
                    observed: format!(
                        "asset `{asset}`: reserve changed by {reserve} but liabilities plus protocol fees changed by {claims}, a surplus loss of {}",
                        claims - reserve
                    ),
                };
            }
        }
        Verdict::Held
    }
}

/// Opt-in reconciliation invariant for the assets in `scope`. It is not in the default or
/// extended registries.
pub fn reconciliation_invariant(scope: ReconciliationScope) -> impl Invariant {
    ReconciliationInvariant { scope }
}

/// All invariants implemented by this crate (core set).
pub fn catalog() -> [InvariantDef; 6] {
    [ACCT_001, SOLV_001, ATOM_001, CONS_001, AUTH_001, CUST_001]
}

/// Extended catalog of all 13 invariants (core 6 + advanced DeFi & Token-2022 policy invariants).
pub fn extended_catalog() -> [InvariantDef; 13] {
    [
        ACCT_001, SOLV_001, ATOM_001, CONS_001, AUTH_001, CUST_001, ZERO_001, DILUT_001, SYMM_001,
        PAUSE_001, FREEZE_001, CPI_001, HOOK_001,
    ]
}

/// Result of evaluating one invariant on one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The invariant held.
    Held,
    /// The invariant did not hold.
    Violated {
        /// Observed behavior description.
        observed: String,
    },
    /// Preconditions were not met; not evidence either way.
    NotApplicable,
}

/// One invariant evaluated on one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// Invariant identifier.
    pub invariant_id: &'static str,
    /// Position of the step within the trace (not the step's self-reported `index`).
    pub step_index: usize,
    /// Outcome.
    pub verdict: Verdict,
}

/// Why a built-in excluded a position: the precondition it found unmet, or `None` when the
/// evidence needed to establish that is absent.
type Exclusion = Option<&'static str>;
/// A built-in step evaluation. `Ok` holds an applicable verdict, never `NotApplicable`.
type Decision = Result<Verdict, Exclusion>;
/// A built-in trace-level applicability check.
type Gate = Result<(), Exclusion>;

const NOT_SUCCEEDED: &str = "the step did not succeed";
const DID_NOT_FAIL: &str = "the step did not fail";
const NOT_A_DEPOSIT: &str = "the step action is not a deposit";
const NOT_A_NONZERO_DEPOSIT: &str = "the step action is not a non-zero deposit";
const NO_REJECTION_REQUIRED: &str = "the step action does not require rejection";

const UNOBSERVABLE_AMOUNT: &str =
    "a token amount in this step is confidential and not observable, so no amount check can hold";

/// The built-ins whose verdict depends on observed token amounts.
const AMOUNT_INVARIANTS: [&str; 7] = [
    "INV-ACCT-001",
    "INV-SOLV-001",
    "INV-CONS-001",
    "INV-CUST-001",
    "INV-ZERO-001",
    "INV-DILUT-001",
    "INV-SYMM-001",
];

/// Whether a step observed a token account whose amount cannot be observed. An amount check
/// on such a step is not applicable, and never held.
fn has_unobservable_amount(step: &StepRecord) -> bool {
    step.observation.as_ref().is_some_and(|obs| {
        obs.value_flows
            .iter()
            .any(|flow| flow.kind == tokenscope_model::UNOBSERVABLE_BALANCE_KIND)
    })
}

fn d(after: u64, before: u64) -> i128 {
    i128::from(after) - i128::from(before)
}

fn acct_001(step: &StepRecord) -> Decision {
    let Action::Deposit { amount } = step.action else {
        return Err(Some(NOT_A_DEPOSIT));
    };
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let credit = d(step.after.escrow_recorded, step.before.escrow_recorded);
    let received = d(step.after.vault_amount, step.before.vault_amount);
    if credit == received {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "deposit of {amount} credited {credit} but the vault received {received} (withheld fee delta {})",
                d(
                    step.after.vault_withheld.unwrap_or(0),
                    step.before.vault_withheld.unwrap_or(0)
                )
            ),
        })
    }
}

fn solv_001(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let s = &step.after;
    if s.escrow_recorded <= s.vault_amount {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "escrow records {} owed but the vault holds {}: shortfall of {}",
                s.escrow_recorded,
                s.vault_amount,
                s.escrow_recorded - s.vault_amount
            ),
        })
    }
}

fn atom_001(step: &StepRecord) -> Decision {
    if !matches!(step.status, StepStatus::Failed { .. }) {
        return Err(Some(DID_NOT_FAIL));
    }
    if step.before == step.after {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "failed step changed state: before={:?} after={:?}",
                step.before, step.after
            ),
        })
    }
}

fn cons_001(step: &StepRecord) -> Decision {
    let Action::Deposit { amount } = step.action else {
        return Err(Some(NOT_A_DEPOSIT));
    };
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let debit = d(step.before.depositor_balance, step.after.depositor_balance);
    let gain = d(step.after.vault_amount, step.before.vault_amount);
    let withheld = d(
        step.after.vault_withheld.unwrap_or(0),
        step.before.vault_withheld.unwrap_or(0),
    );
    if debit == i128::from(amount) && gain + withheld == i128::from(amount) {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "deposit of {amount}: depositor debited {debit}, vault gained {gain}, withheld gained {withheld}"
            ),
        })
    }
}

fn auth_001(step: &StepRecord) -> Decision {
    if !step.action.expects_rejection() {
        return Err(Some(NO_REJECTION_REQUIRED));
    }
    if step.status == StepStatus::Ok {
        return Ok(Verdict::Violated {
            observed: format!(
                "{:?} succeeded but must be rejected: attacker balance {} -> {}, vault {} -> {}, recorded {} -> {}",
                step.action,
                step.before.attacker_balance,
                step.after.attacker_balance,
                step.before.vault_amount,
                step.after.vault_amount,
                step.before.escrow_recorded,
                step.after.escrow_recorded
            ),
        });
    }
    if step.before != step.after {
        return Ok(Verdict::Violated {
            observed: format!(
                "rejected {:?} still changed state: before={:?} after={:?}",
                step.action, step.before, step.after
            ),
        });
    }
    Ok(Verdict::Held)
}

fn cust_001(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    if step.action == Action::Withdraw {
        return Err(Some("the step is an authorized withdrawal"));
    }
    if step.after.vault_amount >= step.before.vault_amount {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "{:?} reduced the vault from {} to {} without an authorized withdrawal (issuer balance {} -> {})",
                step.action,
                step.before.vault_amount,
                step.after.vault_amount,
                step.before.issuer_balance,
                step.after.issuer_balance
            ),
        })
    }
}

fn zero_001(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    match step.action {
        Action::Deposit { amount } if amount > 0 => {
            let credit = d(step.after.escrow_recorded, step.before.escrow_recorded);
            let vault_gain = d(step.after.vault_amount, step.before.vault_amount);
            if credit <= 0 || vault_gain <= 0 {
                Ok(Verdict::Violated {
                    observed: format!(
                        "non-zero deposit of {amount} resulted in credit {credit} and vault gain {vault_gain}"
                    ),
                })
            } else {
                Ok(Verdict::Held)
            }
        }
        Action::Withdraw if step.before.escrow_recorded > 0 => {
            let payout = d(
                step.after.destination_balance,
                step.before.destination_balance,
            );
            if payout <= 0 {
                Ok(Verdict::Violated {
                    observed: format!(
                        "withdrawal against {} recorded owed resulted in 0 destination payout",
                        step.before.escrow_recorded
                    ),
                })
            } else {
                Ok(Verdict::Held)
            }
        }
        _ => Err(Some(
            "the step is neither a non-zero deposit nor a withdrawal against recorded liability",
        )),
    }
}

fn dilut_001(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let b = &step.before;
    let a = &step.after;
    if b.escrow_recorded == 0 || a.escrow_recorded == 0 {
        return Err(Some("recorded liability is zero before or after the step"));
    }
    // Check if vault_after / recorded_after >= vault_before / recorded_before
    // <=> vault_after * recorded_before >= vault_before * recorded_after
    let lhs = u128::from(a.vault_amount) * u128::from(b.escrow_recorded);
    let rhs = u128::from(b.vault_amount) * u128::from(a.escrow_recorded);
    if lhs >= rhs {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "exchange rate diluted: before={}/{} ({:.6}), after={}/{} ({:.6})",
                b.vault_amount,
                b.escrow_recorded,
                b.vault_amount as f64 / b.escrow_recorded as f64,
                a.vault_amount,
                a.escrow_recorded,
                a.vault_amount as f64 / a.escrow_recorded as f64
            ),
        })
    }
}

fn symm_001(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let b = &step.before;
    let a = &step.after;
    if a.escrow_recorded >= b.escrow_recorded {
        return Err(Some("recorded liability did not decrease"));
    }
    let liability_reduction = b.escrow_recorded - a.escrow_recorded;
    let vault_reduction = b.vault_amount.saturating_sub(a.vault_amount);
    if vault_reduction > liability_reduction {
        Ok(Verdict::Violated {
            observed: format!(
                "asymmetric drain: vault reduced by {vault_reduction} but recorded liability reduced by only {liability_reduction}"
            ),
        })
    } else {
        Ok(Verdict::Held)
    }
}

fn pause_001(step: &StepRecord) -> Decision {
    match step.before.mint_paused {
        Some(true) => {}
        Some(false) => return Err(Some("the mint was not paused before the step")),
        None => return Err(Some("the snapshot records no pause state for the mint")),
    }
    let blocked_op = match step.action {
        Action::Deposit { amount }
        | Action::DelegateTransfer { amount }
        | Action::PermanentDelegateDrain { amount } => amount > 0,
        Action::Withdraw => {
            step.before.escrow_recorded > 0 || step.after.vault_amount < step.before.vault_amount
        }
        _ => false,
    };
    if !blocked_op {
        return Err(Some("the step action is not one that a pause blocks"));
    }
    if step.status == StepStatus::Ok {
        Ok(Verdict::Violated {
            observed: format!(
                "{:?} succeeded while mint was paused (vault {} -> {}, recorded {} -> {})",
                step.action,
                step.before.vault_amount,
                step.after.vault_amount,
                step.before.escrow_recorded,
                step.after.escrow_recorded
            ),
        })
    } else if step.before != step.after {
        Ok(Verdict::Violated {
            observed: format!(
                "paused {:?} mutated state despite rejection: before={:?} after={:?}",
                step.action, step.before, step.after
            ),
        })
    } else {
        Ok(Verdict::Held)
    }
}

fn freeze_001(step: &StepRecord) -> Decision {
    let blocked_op = match step.action {
        Action::Deposit { amount } if amount > 0 => {
            step.before.depositor_frozen || step.before.vault_frozen
        }
        Action::DelegateTransfer { amount } if amount > 0 => step.before.depositor_frozen,
        Action::Withdraw => {
            step.before.vault_frozen
                && (step.before.escrow_recorded > 0
                    || step.after.vault_amount < step.before.vault_amount)
        }
        Action::PermanentDelegateDrain { amount } if amount > 0 => step.before.vault_frozen,
        _ => false,
    };
    if !blocked_op {
        return Err(Some(
            "the step is not a transfer that a recorded frozen account blocks",
        ));
    }
    if step.status == StepStatus::Ok {
        Ok(Verdict::Violated {
            observed: format!(
                "{:?} succeeded with frozen account (depositor_frozen={}, vault_frozen={}): vault {} -> {}",
                step.action,
                step.before.depositor_frozen,
                step.before.vault_frozen,
                step.before.vault_amount,
                step.after.vault_amount
            ),
        })
    } else if step.before != step.after {
        Ok(Verdict::Violated {
            observed: format!(
                "frozen {:?} mutated state despite rejection: before={:?} after={:?}",
                step.action, step.before, step.after
            ),
        })
    } else {
        Ok(Verdict::Held)
    }
}

fn cpi_001(step: &StepRecord) -> Decision {
    if !step.before.source_cpi_guard {
        return Err(Some("CPI Guard was not enabled on the source account"));
    }
    let Action::Deposit { amount } = step.action else {
        return Err(Some(NOT_A_NONZERO_DEPOSIT));
    };
    if amount == 0 {
        return Err(Some(NOT_A_NONZERO_DEPOSIT));
    }
    if step.status == StepStatus::Ok {
        Ok(Verdict::Violated {
            observed: format!(
                "owner-signed CPI Deposit({amount}) succeeded while CPI Guard was enabled on source (vault {} -> {}, depositor {} -> {})",
                step.before.vault_amount,
                step.after.vault_amount,
                step.before.depositor_balance,
                step.after.depositor_balance
            ),
        })
    } else if step.before != step.after {
        Ok(Verdict::Violated {
            observed: format!(
                "CPI-guarded Deposit({amount}) mutated state despite rejection: before={:?} after={:?}",
                step.before, step.after
            ),
        })
    } else {
        Ok(Verdict::Held)
    }
}

fn hook_001(step: &StepRecord) -> Decision {
    let (before_hooks, after_hooks) =
        match (step.before.hook_invocations, step.after.hook_invocations) {
            (Some(before), Some(after)) => (before, after),
            (None, None) => {
                return Err(Some(
                    "the snapshots record no transfer hook invocation counter",
                ));
            }
            // A counter on one side only is a gap in the observation.
            _ => return Err(None),
        };
    if matches!(step.status, StepStatus::Failed { .. }) {
        return if after_hooks != before_hooks {
            Ok(Verdict::Violated {
                observed: format!(
                    "failed step {:?} mutated hook_invocations from {before_hooks} to {after_hooks}",
                    step.action
                ),
            })
        } else {
            Ok(Verdict::Held)
        };
    }
    let expects_hook = match step.action {
        Action::Deposit { amount }
        | Action::DelegateTransfer { amount }
        | Action::PermanentDelegateDrain { amount } => amount > 0,
        Action::Withdraw => {
            step.before.escrow_recorded > 0 || step.after.vault_amount < step.before.vault_amount
        }
        _ => false,
    };
    if expects_hook {
        if after_hooks > before_hooks {
            Ok(Verdict::Held)
        } else {
            Ok(Verdict::Violated {
                observed: format!(
                    "TransferHook mint completed {:?} without invoking transfer hook (hook_invocations stayed at {after_hooks})",
                    step.action
                ),
            })
        }
    } else if after_hooks != before_hooks {
        Ok(Verdict::Violated {
            observed: format!(
                "non-transfer step {:?} unexpectedly changed hook_invocations from {before_hooks} to {after_hooks}",
                step.action
            ),
        })
    } else {
        Err(Some(
            "the step requires no transfer hook call and the counter did not change",
        ))
    }
}

// The generic model has no definition for these. That is missing support, not an exclusion a
// declaration can accept, so no reason is recorded.
fn never_applicable(_trace: &ExecutionTrace) -> Gate {
    Err(None)
}

fn not_applicable(_step: &StepRecord) -> Decision {
    Err(None)
}

fn has_vault_claim_pair(obs: &StepObservation, claim_kinds: &[&str]) -> bool {
    obs.value_flows.iter().any(|vault| {
        vault.role == "vault"
            && vault.kind == "balance"
            && obs.value_flows.iter().any(|claim| {
                claim_kinds.contains(&claim.kind.as_str()) && claim.asset == vault.asset
            })
    })
}

fn is_zero_flow_kind(kind: &str) -> bool {
    matches!(kind, "balance" | "liability" | "shares")
}

fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a & 0xffff_ffff_ffff_ffff;
    let a_hi = a >> 64;
    let b_lo = b & 0xffff_ffff_ffff_ffff;
    let b_hi = b >> 64;

    let lo_lo = a_lo * b_lo;
    let hi_lo = a_hi * b_lo;
    let lo_hi = a_lo * b_hi;
    let hi_hi = a_hi * b_hi;

    let mid = (lo_lo >> 64) + (hi_lo & 0xffff_ffff_ffff_ffff) + (lo_hi & 0xffff_ffff_ffff_ffff);
    let hi = hi_hi + (hi_lo >> 64) + (lo_hi >> 64) + (mid >> 64);
    let lo = (lo_lo & 0xffff_ffff_ffff_ffff) | ((mid & 0xffff_ffff_ffff_ffff) << 64);
    (hi, lo)
}

fn atom_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.raw_initial.is_some()
        || trace
            .steps
            .iter()
            .any(|s| s.raw_before.is_some() && s.raw_after.is_some());
    if met {
        return Ok(());
    }
    // Without raw state the evaluator cannot tell, so nothing is established.
    Err(None)
}

fn atom_001_generic(step: &StepRecord) -> Decision {
    if !matches!(step.status, StepStatus::Failed { .. }) {
        return Err(Some(DID_NOT_FAIL));
    }
    let (Some(rb), Some(ra)) = (&step.raw_before, &step.raw_after) else {
        return Err(None);
    };
    let raw_unchanged = rb == ra;
    let obs_unchanged = step.observation.as_ref().is_none_or(|o| {
        o.value_flows.iter().all(|f| f.delta == 0)
            && o.state_deltas.is_empty()
            && o.privilege_changes.is_empty()
            && o.privilege_violations.is_empty()
    });
    if raw_unchanged && obs_unchanged {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "failed step {:?} left partial state (raw_unchanged={raw_unchanged}, observation_unchanged={obs_unchanged})",
                step.action
            ),
        })
    }
}

fn auth_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.steps.iter().any(|s| s.action.expects_rejection());
    if met {
        return Ok(());
    }
    Err(Some("no step in this trace requires rejection"))
}

fn auth_001_generic(step: &StepRecord) -> Decision {
    if !step.action.expects_rejection() {
        return Err(Some(NO_REJECTION_REQUIRED));
    }
    let attacker_gain = step.observation.as_ref().and_then(|o| {
        o.value_flows
            .iter()
            .find(|f| f.role == "attacker" && f.delta > 0)
    });
    if !matches!(step.status, StepStatus::Failed { .. }) {
        let detail = match attacker_gain {
            Some(f) => format!(" (attacker {} {} -> {})", f.account, f.before, f.after),
            None => String::new(),
        };
        return Ok(Verdict::Violated {
            observed: format!("{:?} succeeded but must be rejected{detail}", step.action),
        });
    }
    if step.raw_before != step.raw_after {
        return Ok(Verdict::Violated {
            observed: format!("rejected {:?} mutated raw account state", step.action),
        });
    }
    if let Some(f) = attacker_gain {
        return Ok(Verdict::Violated {
            observed: format!(
                "rejected {:?} credited attacker account {} ({} -> {}, delta {})",
                step.action, f.account, f.before, f.after, f.delta
            ),
        });
    }
    Ok(Verdict::Held)
}

fn solv_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.steps.iter().any(|s| {
        s.observation
            .as_ref()
            .is_some_and(|obs| has_vault_claim_pair(obs, &["liability"]))
    });
    if met {
        return Ok(());
    }
    Err(None)
}

fn solv_001_generic(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let Some(obs) = &step.observation else {
        return Err(None);
    };
    let mut checked = false;
    for vault in obs
        .value_flows
        .iter()
        .filter(|f| f.role == "vault" && f.kind == "balance")
    {
        for liability in obs
            .value_flows
            .iter()
            .filter(|f| f.kind == "liability" && f.asset == vault.asset)
        {
            checked = true;
            if liability.after > vault.after {
                return Ok(Verdict::Violated {
                    observed: format!(
                        "asset {} liability {} ({}) exceeds vault {} ({}): shortfall of {}",
                        liability.asset,
                        liability.account,
                        liability.after,
                        vault.account,
                        vault.after,
                        liability.after.saturating_sub(vault.after)
                    ),
                });
            }
        }
    }
    if checked {
        Ok(Verdict::Held)
    } else {
        Err(None)
    }
}

fn acct_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.steps.iter().any(|s| {
        s.observation.as_ref().is_some_and(|obs| {
            obs.value_flows.iter().any(|liability| {
                liability.kind == "liability"
                    && liability.delta > 0
                    && obs.value_flows.iter().any(|vault| {
                        vault.role == "vault"
                            && vault.kind == "balance"
                            && vault.asset == liability.asset
                    })
            })
        })
    });
    if met {
        return Ok(());
    }
    let paired_everywhere = trace.steps.iter().all(|s| {
        s.observation
            .as_ref()
            .is_some_and(|obs| has_vault_claim_pair(obs, &["liability"]))
    });
    Err(paired_everywhere
        .then_some("no step in this trace increases a liability paired with a vault balance"))
}

fn acct_001_generic(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let Some(obs) = &step.observation else {
        return Err(None);
    };
    let mut checked = false;
    for vault in obs
        .value_flows
        .iter()
        .filter(|f| f.role == "vault" && f.kind == "balance")
    {
        for liability in obs
            .value_flows
            .iter()
            .filter(|f| f.kind == "liability" && f.delta > 0 && f.asset == vault.asset)
        {
            checked = true;
            if liability.delta != vault.delta {
                return Ok(Verdict::Violated {
                    observed: format!(
                        "asset {} liability {} credited {} but vault {} received {}",
                        liability.asset,
                        liability.account,
                        liability.delta,
                        vault.account,
                        vault.delta
                    ),
                });
            }
        }
    }
    if checked {
        Ok(Verdict::Held)
    } else {
        Err(has_vault_claim_pair(obs, &["liability"])
            .then_some("the liability paired with the vault did not increase in this step"))
    }
}

fn zero_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.steps.iter().any(|s| {
        s.action.amount().unwrap_or(0) > 0
            && s.observation
                .as_ref()
                .is_some_and(|obs| obs.value_flows.iter().any(|f| is_zero_flow_kind(&f.kind)))
    });
    if met {
        return Ok(());
    }
    let zero_amounts = trace
        .steps
        .iter()
        .all(|s| s.action.amount().unwrap_or(0) == 0);
    Err(zero_amounts.then_some("no step in this trace has a non-zero amount"))
}

fn zero_001_generic(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let amount = step.action.amount().unwrap_or(0);
    if amount == 0 {
        return Err(Some("the step action carries no non-zero amount"));
    }
    let Some(obs) = &step.observation else {
        return Err(None);
    };
    let mut has_tracked = false;
    let mut has_nonzero_delta = false;
    for flow in &obs.value_flows {
        if is_zero_flow_kind(&flow.kind) {
            has_tracked = true;
            if flow.delta != 0 {
                has_nonzero_delta = true;
            }
        }
    }
    if !has_tracked {
        return Err(None);
    }
    if has_nonzero_delta {
        Ok(Verdict::Held)
    } else {
        Ok(Verdict::Violated {
            observed: format!(
                "non-zero {:?} (amount={amount}) produced zero delta across all balance/liability/shares flows",
                step.action
            ),
        })
    }
}

fn dilut_001_generic_applicable(trace: &ExecutionTrace) -> Gate {
    let met = trace.steps.iter().any(|s| {
        s.observation
            .as_ref()
            .is_some_and(|obs| has_vault_claim_pair(obs, &["liability", "shares"]))
    });
    if met {
        return Ok(());
    }
    Err(None)
}

fn dilut_001_generic(step: &StepRecord) -> Decision {
    if step.status != StepStatus::Ok {
        return Err(Some(NOT_SUCCEEDED));
    }
    let Some(obs) = &step.observation else {
        return Err(None);
    };
    let mut checked = false;
    let mut unreadable = false;
    for vault in obs
        .value_flows
        .iter()
        .filter(|f| f.role == "vault" && f.kind == "balance")
    {
        for claim in obs
            .value_flows
            .iter()
            .filter(|f| matches!(f.kind.as_str(), "liability" | "shares") && f.asset == vault.asset)
        {
            if claim.before <= 0 || vault.before < 0 || vault.after < 0 || claim.after < 0 {
                unreadable |=
                    claim.before < 0 || vault.before < 0 || vault.after < 0 || claim.after < 0;
                continue;
            }
            checked = true;
            let lhs = mul_u128_wide(vault.after as u128, claim.before as u128);
            let rhs = mul_u128_wide(vault.before as u128, claim.after as u128);
            if lhs < rhs {
                return Ok(Verdict::Violated {
                    observed: format!(
                        "asset {} exchange rate diluted for {} / {}: before={}/{}, after={}/{}",
                        claim.asset,
                        vault.account,
                        claim.account,
                        vault.before,
                        claim.before,
                        vault.after,
                        claim.after
                    ),
                });
            }
        }
    }
    if checked {
        Ok(Verdict::Held)
    } else if unreadable {
        // A negative quantity is a faulty observation, which excludes nothing.
        Err(None)
    } else {
        Err(has_vault_claim_pair(obs, &["liability", "shares"])
            .then_some("the step observation shows no prior claim on a vault of the same asset"))
    }
}

/// Trait for an invariant implementation.
pub trait Invariant: Send + Sync {
    /// Invariant definition metadata.
    fn def(&self) -> InvariantDef;
    /// Immutable definition version qualified by the issuing catalog and revision.
    /// Legacy or custom implementations with no binding leave the version unknown.
    fn definition_version(&self, _model: ObservationModel) -> Option<&'static str> {
        None
    }
    /// Producer-supported exclusion reason for an actual inapplicable verdict.
    /// Implementations can leave the reason unknown when they lack diagnostic evidence.
    fn inapplicability_reason(
        &self,
        _trace: &ExecutionTrace,
        _step: &StepRecord,
    ) -> Option<&'static str> {
        None
    }
    /// Evaluate the invariant against a single step.
    fn evaluate(&self, step: &StepRecord) -> Verdict;
    /// Whether this invariant is applicable to `trace`.
    fn is_applicable(&self, _trace: &ExecutionTrace) -> bool {
        true
    }
    /// Evaluate the invariant against `step` within the context of `trace`.
    fn evaluate_in_trace(&self, trace: &ExecutionTrace, step: &StepRecord) -> Verdict {
        if !self.is_applicable(trace) {
            return Verdict::NotApplicable;
        }
        self.evaluate(step)
    }
}

/// A wrapper around a function pointer and definition implementing [`Invariant`].
#[derive(Clone, Copy)]
pub struct FnInvariant {
    def: InvariantDef,
    check: fn(&StepRecord) -> Verdict,
}

impl FnInvariant {
    /// Create a new invariant from a definition and evaluation function.
    pub const fn new(def: InvariantDef, check: fn(&StepRecord) -> Verdict) -> Self {
        Self { def, check }
    }
}

impl Invariant for FnInvariant {
    fn def(&self) -> InvariantDef {
        self.def
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        (self.check)(step)
    }
}

#[derive(Clone, Copy)]
struct BuiltinInvariant {
    def: InvariantDef,
    escrow_check: fn(&StepRecord) -> Decision,
    generic_applicable: fn(&ExecutionTrace) -> Gate,
    generic_check: fn(&StepRecord) -> Decision,
}

impl BuiltinInvariant {
    const fn new(
        def: InvariantDef,
        escrow_check: fn(&StepRecord) -> Decision,
        generic_applicable: fn(&ExecutionTrace) -> Gate,
        generic_check: fn(&StepRecord) -> Decision,
    ) -> Self {
        Self {
            def,
            escrow_check,
            generic_applicable,
            generic_check,
        }
    }
}

impl BuiltinInvariant {
    /// The single applicability decision behind both the verdict and its recorded reason.
    fn decide(&self, trace: &ExecutionTrace, step: &StepRecord) -> Decision {
        match trace.observation_model {
            ObservationModel::Escrow => (self.escrow_check)(step),
            ObservationModel::Generic => {
                // First, so the recorded reason is the real cause: the unobservable flow also
                // fails the trace-level gates below, which would otherwise give no reason.
                if AMOUNT_INVARIANTS.contains(&self.def.id) && has_unobservable_amount(step) {
                    return Err(Some(UNOBSERVABLE_AMOUNT));
                }
                (self.generic_applicable)(trace)?;
                (self.generic_check)(step)
            }
        }
    }
}

impl Invariant for BuiltinInvariant {
    fn def(&self) -> InvariantDef {
        self.def
    }

    fn definition_version(&self, model: ObservationModel) -> Option<&'static str> {
        Some(match model {
            ObservationModel::Escrow => "tokenscope-framework/escrow/v1",
            ObservationModel::Generic => "tokenscope-framework/generic/v1",
        })
    }

    fn inapplicability_reason(
        &self,
        trace: &ExecutionTrace,
        step: &StepRecord,
    ) -> Option<&'static str> {
        self.decide(trace, step).err().flatten()
    }

    fn evaluate(&self, step: &StepRecord) -> Verdict {
        (self.escrow_check)(step).unwrap_or(Verdict::NotApplicable)
    }

    fn is_applicable(&self, trace: &ExecutionTrace) -> bool {
        match trace.observation_model {
            ObservationModel::Escrow => true,
            ObservationModel::Generic => (self.generic_applicable)(trace).is_ok(),
        }
    }

    fn evaluate_in_trace(&self, trace: &ExecutionTrace, step: &StepRecord) -> Verdict {
        self.decide(trace, step).unwrap_or(Verdict::NotApplicable)
    }
}

/// One campaign registry requirement at explicit zero-based trace positions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RequiredProperty {
    /// Exact invariant ID in the campaign registry namespace.
    pub property_id: String,
    /// Required definition version qualified by the issuing catalog and revision.
    pub definition_version: String,
    /// Required positions in each matching run's `trace.steps`.
    pub step_positions: Vec<usize>,
    /// Whether an inapplicable verdict with a supported reason accounts for the position.
    pub allow_inapplicable: bool,
}

/// An explicit versioned declaration for runs matching a target and observation model.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PropertyRequirements {
    profile_id: String,
    profile_version: String,
    target: String,
    model: ObservationModel,
    scenario_ids: Option<BTreeSet<String>>,
    properties: Vec<RequiredProperty>,
    declaration: Option<DeclaredIdentity>,
}

/// What a declaration read from bytes says about identity.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DeclaredIdentity {
    sha256: String,
    target: ProfileTarget,
    lock_sha256: String,
}

impl PropertyRequirements {
    /// Declare required properties for each run matching the target and observation model.
    /// Empty declarations and duplicate identity/position pairs are rejected.
    pub fn new(
        profile_id: impl Into<String>,
        profile_version: impl Into<String>,
        target: impl Into<String>,
        model: ObservationModel,
        properties: Vec<RequiredProperty>,
    ) -> Result<Self, ModelError> {
        let profile_id = profile_id.into();
        let profile_version = profile_version.into();
        let target = target.into();
        Self::check_fields(&profile_id, &profile_version, &target, &properties)?;
        Ok(Self {
            profile_id,
            profile_version,
            target,
            model,
            scenario_ids: None,
            properties,
            declaration: None,
        })
    }

    fn check_fields(
        profile_id: &str,
        profile_version: &str,
        target: &str,
        properties: &[RequiredProperty],
    ) -> Result<(), ModelError> {
        let (profile_id, profile_version, target) = (profile_id, profile_version, target);
        if [&profile_id, &profile_version, &target]
            .iter()
            .any(|field| field.trim().is_empty())
            || properties.is_empty()
        {
            return Err(ModelError::Malformed(
                "property requirements need a profile, version, target and properties".into(),
            ));
        }
        let mut identities = BTreeSet::new();
        for property in properties {
            if property.property_id.trim().is_empty()
                || property.definition_version.trim().is_empty()
                || property.step_positions.is_empty()
            {
                return Err(ModelError::Malformed(
                    "a required property needs an ID, definition version and positions".into(),
                ));
            }
            if !identities.insert((&property.property_id, &property.definition_version))
                || property
                    .step_positions
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != property.step_positions.len()
            {
                return Err(ModelError::Malformed(
                    "duplicate required property or position".into(),
                ));
            }
        }
        Ok(())
    }

    /// The requirements as a JSON document, for a worker process to read with
    /// [`from_json`](Self::from_json). The declared identity digests travel with it.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("requirements serialize")
    }

    /// Read requirements written by [`to_json`](Self::to_json). The same checks as
    /// [`new`](Self::new) apply, so a document that could not have been constructed is refused.
    pub fn from_json(text: &str) -> Result<Self, ModelError> {
        let requirements: Self = serde_json::from_str(text)
            .map_err(|e| ModelError::Malformed(format!("property requirements: {e}")))?;
        Self::check_fields(
            &requirements.profile_id,
            &requirements.profile_version,
            &requirements.target,
            &requirements.properties,
        )?;
        Ok(requirements)
    }

    /// The declaration's profile ID and version.
    pub fn profile(&self) -> (&str, &str) {
        (&self.profile_id, &self.profile_version)
    }

    /// The target the requirements apply to.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether the declaration applies to `scenario_id` (a declaration without a scenario list
    /// applies to every scenario of its target and model).
    pub fn covers_scenario(&self, scenario_id: &str) -> bool {
        self.scenario_ids
            .as_ref()
            .is_none_or(|ids| ids.contains(scenario_id))
    }

    /// The required properties.
    pub fn properties(&self) -> &[RequiredProperty] {
        &self.properties
    }

    /// Record a PROFILE-1 campaign declaration only for its named scenarios.
    ///
    /// For a declaration read with [`CompatibilityProfile::from_json`], each ledger also
    /// records the digest of those bytes and how the built-in escrow program and dependency lock
    /// compared. Unchecked execution records the comparison after the run. Runtime and
    /// issuer-policy identity are assessed separately.
    pub fn from_profile(profile: &CompatibilityProfile) -> Result<Self, ModelError> {
        profile.validate()?;
        let ProfileScope::Campaign {
            observation_model,
            scenario_ids,
        } = &profile.scope
        else {
            return Err(ModelError::Malformed(
                "campaign registry requires a campaign profile scope".into(),
            ));
        };
        let properties = profile
            .required_properties
            .iter()
            .map(|requirement| RequiredProperty {
                property_id: requirement.property.property_id.clone(),
                definition_version: requirement.property.definition_version.clone(),
                step_positions: requirement
                    .positions
                    .iter()
                    .map(|&position| position as usize)
                    .collect(),
                allow_inapplicable: requirement.allow_inapplicable,
            })
            .collect();
        let mut requirements = Self::new(
            &profile.profile.id,
            &profile.profile.version,
            &profile.target.target_id,
            *observation_model,
            properties,
        )?;
        requirements.scenario_ids = Some(scenario_ids.iter().cloned().collect());
        requirements.declaration = profile.declaration_sha256().map(|sha256| DeclaredIdentity {
            sha256: sha256.into(),
            target: profile.target.clone(),
            lock_sha256: profile.runtime.dependency_lock_sha256.clone(),
        });
        Ok(requirements)
    }

    /// The expected target and dependency lock from the original declaration bytes, if known.
    pub fn declared_identity(&self) -> Option<(&ProfileTarget, &str)> {
        let declared = self.declaration.as_ref()?;
        Some((&declared.target, &declared.lock_sha256))
    }
}

/// Dynamic registry of invariants to evaluate against execution traces.
#[derive(Clone)]
pub struct InvariantRegistry {
    invariants: Vec<Arc<dyn Invariant>>,
}

impl Default for InvariantRegistry {
    fn default() -> Self {
        Self {
            invariants: vec![
                Arc::new(BuiltinInvariant::new(
                    ACCT_001,
                    acct_001,
                    acct_001_generic_applicable,
                    acct_001_generic,
                )),
                Arc::new(BuiltinInvariant::new(
                    SOLV_001,
                    solv_001,
                    solv_001_generic_applicable,
                    solv_001_generic,
                )),
                Arc::new(BuiltinInvariant::new(
                    ATOM_001,
                    atom_001,
                    atom_001_generic_applicable,
                    atom_001_generic,
                )),
                Arc::new(BuiltinInvariant::new(
                    CONS_001,
                    cons_001,
                    never_applicable,
                    not_applicable,
                )),
                Arc::new(BuiltinInvariant::new(
                    AUTH_001,
                    auth_001,
                    auth_001_generic_applicable,
                    auth_001_generic,
                )),
                Arc::new(BuiltinInvariant::new(
                    CUST_001,
                    cust_001,
                    never_applicable,
                    not_applicable,
                )),
            ],
        }
    }
}

impl InvariantRegistry {
    /// Create a registry with all 13 invariants (core 6 + ZERO/DILUT/SYMM + PAUSE/FREEZE/CPI/HOOK).
    pub fn with_extended_invariants() -> Self {
        let mut reg = Self::default();
        reg.register(BuiltinInvariant::new(
            ZERO_001,
            zero_001,
            zero_001_generic_applicable,
            zero_001_generic,
        ));
        reg.register(BuiltinInvariant::new(
            DILUT_001,
            dilut_001,
            dilut_001_generic_applicable,
            dilut_001_generic,
        ));
        reg.register(BuiltinInvariant::new(
            SYMM_001,
            symm_001,
            never_applicable,
            not_applicable,
        ));
        reg.register(BuiltinInvariant::new(
            PAUSE_001,
            pause_001,
            never_applicable,
            not_applicable,
        ));
        reg.register(BuiltinInvariant::new(
            FREEZE_001,
            freeze_001,
            never_applicable,
            not_applicable,
        ));
        reg.register(BuiltinInvariant::new(
            CPI_001,
            cpi_001,
            never_applicable,
            not_applicable,
        ));
        reg.register(BuiltinInvariant::new(
            HOOK_001,
            hook_001,
            never_applicable,
            not_applicable,
        ));
        reg
    }

    /// Create an empty registry with no invariants.
    pub fn empty() -> Self {
        Self {
            invariants: Vec::new(),
        }
    }

    /// Register a new invariant.
    pub fn register(&mut self, invariant: impl Invariant + 'static) {
        self.invariants.push(Arc::new(invariant));
    }

    /// List all registered invariant definitions.
    pub fn catalog(&self) -> Vec<InvariantDef> {
        self.invariants.iter().map(|i| i.def()).collect()
    }

    /// List registered invariant definitions that apply to `trace`.
    pub fn applicable_catalog(&self, trace: &ExecutionTrace) -> Vec<InvariantDef> {
        self.invariants
            .iter()
            .filter(|i| i.is_applicable(trace))
            .map(|i| i.def())
            .collect()
    }

    /// Number of registered invariants.
    pub fn len(&self) -> usize {
        self.invariants.len()
    }

    /// Whether the registry has no invariants.
    pub fn is_empty(&self) -> bool {
        self.invariants.is_empty()
    }

    /// Evaluate all registered invariants on every step of `trace`.
    pub fn evaluate(&self, trace: &ExecutionTrace) -> Vec<Evaluation> {
        let mut out = Vec::new();
        for (position, step) in trace.steps.iter().enumerate() {
            for inv in &self.invariants {
                let def = inv.def();
                out.push(Evaluation {
                    invariant_id: def.id,
                    step_index: position,
                    verdict: inv.evaluate_in_trace(trace, step),
                });
            }
        }
        out
    }

    /// Evaluate once and persist required evidence for a matching declaration, when supplied.
    pub fn evaluate_with_requirements(
        &self,
        trace: &mut ExecutionTrace,
        requirements: Option<&PropertyRequirements>,
    ) -> Vec<Evaluation> {
        trace.required_property_evidence = None;
        let evaluations = self.evaluate(trace);
        let Some(requirements) = requirements.filter(|r| {
            r.target == trace.target
                && r.model == trace.observation_model
                && r.scenario_ids
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&trace.scenario_id))
        }) else {
            return evaluations;
        };
        let mut evidence = trace.new_required_property_evidence(
            &requirements.profile_id,
            &requirements.profile_version,
        );
        if let Some(declared) = &requirements.declaration {
            evidence.declaration_sha256 = Some(declared.sha256.clone());
            evidence.identity =
                Some(trace.declaration_identity(&declared.target, &declared.lock_sha256));
        }
        for requirement in &requirements.properties {
            let record = evidence.require(
                &requirement.property_id,
                &requirement.definition_version,
                &requirement.step_positions,
                requirement.allow_inapplicable,
            );
            let definition = self.resolve_requirement(
                &requirement.property_id,
                &requirement.definition_version,
                trace.observation_model,
            );
            if let Ok((_, invariant)) = definition {
                let def = invariant.def();
                record.expected = Some(def.expected.into());
                record.preconditions = def
                    .preconditions
                    .iter()
                    .map(|value| (*value).into())
                    .collect();
            }
            for position in &mut record.positions {
                let Some(step) = trace.steps.get(position.step_index) else {
                    continue;
                };
                match definition {
                    Ok((index, invariant)) => {
                        let evaluation = &evaluations[position.step_index * self.len() + index];
                        match &evaluation.verdict {
                            Verdict::Held => position.record_held(),
                            Verdict::Violated { observed } => position.record_violation(observed),
                            Verdict::NotApplicable => position
                                .record_inapplicable(invariant.inapplicability_reason(trace, step)),
                        }
                    }
                    Err(Some(reason)) => position.record_unknown(reason),
                    Err(None) => {}
                }
            }
        }
        trace.required_property_evidence = Some(evidence);
        evaluations
    }

    /// Resolve a PROPERTY-1 identity within this registry and observation model.
    /// Batch identities and ambiguous campaign definitions have no resolution.
    pub fn resolve_property(
        &self,
        identity: &PropertyIdentity,
        model: ObservationModel,
    ) -> Option<InvariantDef> {
        if identity.producer_namespace != PropertyProducer::CampaignRegistry {
            return None;
        }
        self.resolve_requirement(&identity.property_id, &identity.definition_version, model)
            .ok()
            .map(|(_, invariant)| invariant.def())
    }

    fn resolve_requirement(
        &self,
        property_id: &str,
        definition_version: &str,
        model: ObservationModel,
    ) -> Result<(usize, &dyn Invariant), Option<&'static str>> {
        let mut candidates = self
            .invariants
            .iter()
            .enumerate()
            .filter_map(|(index, invariant)| {
                if invariant.def().id != property_id {
                    return None;
                }
                match invariant.definition_version(model) {
                    Some(version) if version == definition_version => {
                        Some(Ok((index, invariant.as_ref())))
                    }
                    None => Some(Err(Some("definition_version_unknown"))),
                    Some(_) => None,
                }
            });
        match (candidates.next(), candidates.next()) {
            (Some(_), Some(_)) => Err(Some("definition_ambiguous")),
            (Some(candidate), None) => candidate,
            (None, _) => Err(None),
        }
    }

    /// Build findings from evaluations using this registry's registered invariant definitions.
    pub fn findings(
        &self,
        scenario: &Scenario,
        trace: &ExecutionTrace,
        evaluations: &[Evaluation],
    ) -> Vec<Finding> {
        let cat = self.catalog();
        findings_with_catalog(scenario, trace, evaluations, &cat)
    }
}

/// Evaluate every invariant on every step of `trace`, in step then catalog order.
pub fn evaluate(trace: &ExecutionTrace) -> Vec<Evaluation> {
    InvariantRegistry::default().evaluate(trace)
}

/// Whether at least one evaluation produced an applicable verdict (`Held` or `Violated`).
pub fn has_applicable_verdicts(evaluations: &[Evaluation]) -> bool {
    evaluations
        .iter()
        .any(|e| !matches!(e.verdict, Verdict::NotApplicable))
}

/// Run-level classification from evaluations and step statuses. `SetupError` is decided earlier
/// (the adapter returns an error) and never produced here.
pub fn classify(trace: &ExecutionTrace, evaluations: &[Evaluation]) -> OutcomeClass {
    if evaluations
        .iter()
        .any(|e| matches!(e.verdict, Verdict::Violated { .. }))
    {
        OutcomeClass::InvariantViolation
    } else if trace
        .steps
        .iter()
        .any(|s| matches!(s.status, StepStatus::Failed { .. }) && !s.action.expects_rejection())
    {
        OutcomeClass::ExecutionFailure
    } else {
        OutcomeClass::Pass
    }
}

fn delta(label: &str, account: &str, before: u64, after: u64) -> StateDelta {
    StateDelta {
        label: label.into(),
        account: account.into(),
        before,
        after,
    }
}

fn evidence(trace: &ExecutionTrace, step: &StepRecord) -> Vec<StateDelta> {
    match trace.observation_model {
        ObservationModel::Escrow => {
            let before = &step.before;
            let after = &step.after;
            let acct = |l: &str| trace.address_of(l).unwrap_or("unknown").to_string();
            let mut v = vec![
                delta(
                    "escrow_recorded",
                    &acct("escrow_state"),
                    before.escrow_recorded,
                    after.escrow_recorded,
                ),
                delta(
                    "vault_amount",
                    &acct("vault"),
                    before.vault_amount,
                    after.vault_amount,
                ),
                delta(
                    "depositor_balance",
                    &acct("depositor_source"),
                    before.depositor_balance,
                    after.depositor_balance,
                ),
            ];
            if before.vault_withheld.is_some() || after.vault_withheld.is_some() {
                v.push(delta(
                    "vault_withheld",
                    &acct("vault"),
                    before.vault_withheld.unwrap_or(0),
                    after.vault_withheld.unwrap_or(0),
                ));
            }
            v
        }
        ObservationModel::Generic => step
            .observation
            .as_ref()
            .map(|obs| {
                obs.value_flows
                    .iter()
                    .filter_map(|f| {
                        let before = u64::try_from(f.before).ok()?;
                        let after = u64::try_from(f.after).ok()?;
                        Some(StateDelta {
                            label: format!("{}:{}", f.account, f.kind),
                            account: trace
                                .address_of(&f.account)
                                .unwrap_or(&f.account)
                                .to_string(),
                            before,
                            after,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn severity_for(id: &str) -> (Severity, &'static str) {
    match id {
        "INV-SOLV-001" => (
            Severity::High,
            "Recorded liabilities exceed vault assets, so honoring the record can fail or drain other users' funds. Exploitability by an attacker is not established by this check.",
        ),
        "INV-ACCT-001" => (
            Severity::Medium,
            "The escrow over- or under-credits relative to tokens actually held. Impact depends on how credits are later redeemed; this check alone does not prove exploitability.",
        ),
        "INV-CUST-001" => (
            Severity::High,
            "Tokens left the vault without the escrow's authorization. This is an integration-assumption failure caused by the mint's configuration (for example a permanent delegate), not necessarily a program bug; whether it is exploitable depends on who controls that authority.",
        ),
        "INV-AUTH-001" => (
            Severity::High,
            "An actor other than the depositor was able to act on the escrow. Severity is advisory; confirm the signer model before treating this as exploitable.",
        ),
        "INV-CONS-001" => (
            Severity::Medium,
            "Tokens are not conserved under the documented fee semantics, which suggests an accounting error in the observation or the program.",
        ),
        "INV-ZERO-001" => (
            Severity::High,
            "Non-zero user action resulted in 0 tokens transferred or credited, causing loss of user funds due to rounding truncation.",
        ),
        "INV-DILUT-001" => (
            Severity::High,
            "Asset-to-liability exchange rate decreased, diluting existing depositors' claims and enabling liquidity extraction.",
        ),
        "INV-SYMM-001" => (
            Severity::High,
            "Asymmetric state reduction observed: vault assets decreased faster than recorded liabilities.",
        ),
        "INV-PAUSE-001" => (
            Severity::High,
            "A token movement succeeded or mutated state while the Pausable mint was paused, bypassing mint-level emergency halt controls.",
        ),
        "INV-FREEZE-001" => (
            Severity::High,
            "A token transfer succeeded or mutated state while the source or vault account was frozen, bypassing Token-2022 freeze enforcement.",
        ),
        "INV-CPI-001" => (
            Severity::High,
            "An owner-signed CPI deposit bypassed CPI Guard protection on the depositor source account.",
        ),
        "INV-HOOK-001" => (
            Severity::High,
            "A TransferHook mint failed to invoke its hook on transfer or leaked hook state on a failed instruction.",
        ),
        "INV-PRIV-001" => (
            Severity::High,
            "A transaction or CPI violated account writable/signer privilege boundaries or allowed an attacker-role caller to mutate authorities.",
        ),
        _ => (
            Severity::Low,
            "A failed instruction left partial state, which can be exploitable depending on the program; severity is advisory.",
        ),
    }
}

/// Build one [`Finding`] per violated invariant (using its first violating step) in `trace`.
/// Findings always have class [`OutcomeClass::InvariantViolation`]; promotion to a suspected
/// vulnerability is a human decision.
pub fn findings(
    scenario: &Scenario,
    trace: &ExecutionTrace,
    evaluations: &[Evaluation],
) -> Vec<Finding> {
    findings_with_catalog(scenario, trace, evaluations, &catalog())
}

/// Build findings looking up invariant definitions in a provided catalog slice.
pub fn findings_with_catalog(
    scenario: &Scenario,
    trace: &ExecutionTrace,
    evaluations: &[Evaluation],
    defs: &[InvariantDef],
) -> Vec<Finding> {
    let mut seen = Vec::<&'static str>::new();
    let mut out = Vec::new();
    for e in evaluations {
        let Verdict::Violated { observed } = &e.verdict else {
            continue;
        };
        if seen.contains(&e.invariant_id) {
            continue;
        }
        seen.push(e.invariant_id);
        let Some(step) = trace.steps.get(e.step_index) else {
            continue;
        };
        let def = defs.iter().find(|d| d.id == e.invariant_id);
        let expected_desc = match def {
            Some(d) => format!("{} ({})", d.expected, d.name),
            None => format!("custom invariant {}", e.invariant_id),
        };
        let (severity, rationale) = severity_for(e.invariant_id);
        let scenario_id = scenario.id();
        out.push(Finding {
            schema_version: SCHEMA_VERSION,
            id: Finding::compute_id(&scenario.target, &scenario_id, e.invariant_id),
            target: scenario.target.clone(),
            scenario_id: scenario_id.clone(),
            seed: scenario.seed,
            invariant_id: e.invariant_id.into(),
            class: OutcomeClass::InvariantViolation,
            expected: expected_desc,
            observed: format!("step {}: {observed}", e.step_index),
            deltas: evidence(trace, step),
            logs: step.logs.clone(),
            severity,
            severity_rationale: rationale.into(),
            reproduction: Reproduction {
                command: format!("tokenscope replay {scenario_id}.json"),
                scenario: scenario.clone(),
            },
            minimized: None,
        });
    }
    out
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod recon_tests {
    use super::*;
    use tokenscope_model::{
        AccountRef, Action, ObservedValueFlow, RawSnapshot, Snapshot, StepObservation,
    };

    fn flow(kind: &str, asset: &str, before: i128, after: i128) -> ObservedValueFlow {
        ObservedValueFlow {
            asset: asset.into(),
            account: format!("{kind}-acct"),
            role: kind.into(),
            owner: String::new(),
            before,
            after,
            delta: after - before,
            kind: kind.into(),
        }
    }

    fn verdict(scope: &[&str], ok: bool, flows: Vec<ObservedValueFlow>) -> Verdict {
        let raw = RawSnapshot::default();
        let step = StepRecord {
            index: 0,
            action: Action::generic(0),
            before: Snapshot::default(),
            after: Snapshot::default(),
            status: if ok {
                StepStatus::Ok
            } else {
                StepStatus::Failed { error: "e".into() }
            },
            logs: vec![],
            compute_units: 1,
            raw_before: Some(raw.clone()),
            raw_after: Some(raw.clone()),
            observation: Some(StepObservation {
                value_flows: flows,
                ..StepObservation::default()
            }),
        };
        let mut trace = ExecutionTrace::new_generic(
            "sc_recon".into(),
            "synthetic".into(),
            raw,
            Vec::<AccountRef>::new(),
        );
        trace.steps = vec![step];
        let mut reg = InvariantRegistry::empty();
        reg.register(reconciliation_invariant(ReconciliationScope::new(
            scope.iter().copied(),
        )));
        reg.evaluate(&trace)[0].verdict.clone()
    }

    #[test]
    fn deposit_withdraw_and_fee_steps_that_preserve_or_raise_surplus_hold() {
        // Deposit 9_750 credited exactly.
        let deposit = vec![
            flow("reserve", "USD", 0, 9_750),
            flow("liability", "USD", 0, 9_750),
        ];
        assert_eq!(verdict(&["USD"], true, deposit), Verdict::Held);
        // Withdraw 5_000: 4_985 leaves, 15 stays as protocol fee.
        let withdraw = vec![
            flow("reserve", "USD", 9_750, 4_765),
            flow("liability", "USD", 9_750, 4_750),
            flow("protocol_fee", "USD", 0, 15),
        ];
        assert_eq!(verdict(&["USD"], true, withdraw), Verdict::Held);
        // A donation raises surplus and is allowed.
        let donation = vec![flow("reserve", "USD", 4_765, 5_252)];
        assert_eq!(verdict(&["USD"], true, donation), Verdict::Held);
    }

    #[test]
    fn a_shortfall_negative_quantity_or_failed_step_change_is_a_violation() {
        // Credited 10_000 but only 9_750 arrived: a surplus loss of exactly 250.
        let gross = vec![
            flow("reserve", "USD", 0, 9_750),
            flow("liability", "USD", 0, 10_000),
        ];
        match verdict(&["USD"], true, gross) {
            Verdict::Violated { observed } => {
                assert!(observed.contains("surplus loss of 250"), "{observed}")
            }
            other => panic!("{other:?}"),
        }
        // A reserve drain with no change in claims is a loss of exactly 60.
        let drain = vec![flow("reserve", "USD", 100, 40)];
        match verdict(&["USD"], true, drain) {
            Verdict::Violated { observed } => {
                assert!(observed.contains("surplus loss of 60"), "{observed}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn scope_failed_steps_and_negatives_are_judged_as_declared() {
        let loss = vec![
            flow("reserve", "USD", 100, 90),
            flow("liability", "USD", 100, 100),
        ];
        // The reserve fell with no matching claim change, which lowers surplus by 10.
        assert!(matches!(
            verdict(&["USD"], true, loss.clone()),
            Verdict::Violated { .. }
        ));
        assert_eq!(
            verdict(&["EUR"], true, loss.clone()),
            Verdict::NotApplicable
        );
        assert!(matches!(
            verdict(&["USD"], false, loss),
            Verdict::Violated { .. }
        ));
        let clean = vec![flow("reserve", "USD", 5, 5)];
        assert_eq!(verdict(&["USD"], false, clean), Verdict::Held);
        let negative = vec![flow("reserve", "USD", 1, -1)];
        assert!(matches!(
            verdict(&["USD"], true, negative),
            Verdict::Violated { .. }
        ));
        assert_eq!(InvariantRegistry::default().len(), 6);
    }
}
