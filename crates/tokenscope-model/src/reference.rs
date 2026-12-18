//! Independent reference model for Token-2022 accounting and state transitions.
//!
//! This model provides a pure, non-SVM reference implementation for expected account
//! and fee transitions. It is completely independent of Mollusk, Solana SDK, and the
//! program under test.
//!
//! # Supported model (Q10)
//!
//! The model covers the escrow-centred scenario `Action` set on one mint with at most these
//! mint configurations: an optional transfer fee, `DefaultAccountState { frozen: true }`,
//! `Pausable`, `PermanentDelegate` and `TransferHook`. It tracks the depositor, vault,
//! destination, issuer and delegate-destination balances, withheld fees, freeze and pause
//! flags, CPI Guard, the delegate allowance and total supply. A failed action leaves every
//! field unchanged.
//!
//! [`TokenReferenceModel::transition_support`] states, per action and configuration, whether
//! the model predicts the resulting state ([`TransitionSupport::Modeled`]), predicts only
//! that the action is rejected without a state change ([`TransitionSupport::RejectionOnly`]),
//! or is outside the model ([`TransitionSupport::Unsupported`]). Extension interactions not
//! listed here, target-agnostic `Generic` actions, confidential or interest-bearing amounts,
//! and multi-mint scenarios are unsupported.

use thiserror::Error;

use crate::{
    Action, MAX_BASIS_POINTS, MintExtension, MintSpec, Scenario, Snapshot, TransferFeeParams,
};

/// Default authority actor label matching the harness fee payer.
const DEFAULT_AUTHORITY: &str = "payer";
/// Default owner label for the depositor source token account.
const DEFAULT_SOURCE_OWNER: &str = "depositor";

/// Errors representing expected rejection in the reference model.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReferenceError {
    /// The source or destination account is frozen.
    #[error("account is frozen")]
    AccountFrozen,
    /// The mint is paused.
    #[error("mint is paused")]
    MintPaused,
    /// Insufficient token balance to complete the operation.
    #[error("insufficient funds: required {required}, available {available}")]
    InsufficientFunds {
        /// Tokens needed.
        required: u64,
        /// Current account balance.
        available: u64,
    },
    /// Insufficient delegate allowance.
    #[error("insufficient allowance: required {required}, allowance {allowance}")]
    InsufficientAllowance {
        /// Allowance needed.
        required: u64,
        /// Current delegate allowance.
        allowance: u64,
    },
    /// Action expected to be rejected by authorization policy.
    #[error("operation rejected by authorization policy")]
    Unauthorized,
    /// Unsupported action or mismatch precondition.
    #[error("precondition or mismatch rejected: {0}")]
    PreconditionFailed(String),
    /// CPI transfer or account owner change blocked by CPI Guard.
    #[error("CPI transfer or owner change blocked by CPI Guard")]
    CpiGuardBlocked,
    /// Authority has been renounced and is `None`.
    #[error("authority has been renounced (None)")]
    NoAuthorityExists,
    /// Requested transfer fee exceeds the 10,000 bps (100%) maximum.
    #[error("transfer fee {basis_points} bps exceeds 10000 maximum")]
    TransferFeeExceedsMaximum {
        /// Rejected basis points value.
        basis_points: u16,
    },
}

/// Authority slots tracked by [`TokenReferenceModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceAuthorityKind {
    /// Mint supply authority (`MintTokens`).
    MintTokens,
    /// Freeze/thaw authority (`FreezeAccount`).
    FreezeAccount,
    /// Pausable extension pause/resume authority (`Pause`).
    Pause,
    /// Transfer-fee configuration authority (`TransferFeeConfig`).
    TransferFeeConfig,
    /// Withheld transfer-fee withdrawal authority (`WithheldWithdraw`).
    WithheldWithdraw,
    /// Depositor source token account owner (`AccountOwner`).
    SourceOwner,
}

/// How the reference model treats one action in one mint configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionSupport {
    /// The model predicts success or rejection and the full resulting state.
    Modeled,
    /// The model predicts only rejection with no state change, for the stated reason.
    RejectionOnly(&'static str),
    /// Outside the model. `step` rejects it and changes nothing, which is not a prediction
    /// about the program under test.
    Unsupported(&'static str),
}

/// Independent state machine modeling expected Token-2022 and target behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenReferenceModel {
    /// Mint specification (decimals, transfer fee configuration).
    pub mint: MintSpec,
    /// Active mint extensions.
    pub extensions: Vec<MintExtension>,
    /// Simulated account snapshots.
    pub snapshot: Snapshot,
    source_cpi_guard_allocated: bool,
    current_epoch: u64,
    pending_transfer_fee: Option<(u64, TransferFeeParams)>,
    destination_withheld: Option<u64>,
    delegate_destination_balance: u64,
    delegate_destination_withheld: Option<u64>,
    issuer_destination_withheld: Option<u64>,
    mint_withheld: Option<u64>,
    fee_recipient_balance: u64,
    total_supply: u64,
    mint_authority: Option<String>,
    freeze_authority: Option<String>,
    pause_authority: Option<String>,
    transfer_fee_authority: Option<String>,
    withheld_withdraw_authority: Option<String>,
    source_owner: String,
}

impl TokenReferenceModel {
    /// Initialize a reference model from a scenario's initial specification.
    pub fn from_scenario(scenario: &Scenario) -> Self {
        let has_transfer_fee = scenario.mint.transfer_fee.is_some();
        let has_pausable = scenario.extensions.contains(&MintExtension::Pausable);
        let has_default_frozen = scenario
            .extensions
            .iter()
            .any(|e| matches!(e, MintExtension::DefaultAccountState { frozen: true }));
        let has_hook = scenario.extensions.contains(&MintExtension::TransferHook);
        let zero_withheld = if has_transfer_fee { Some(0) } else { None };

        let snapshot = Snapshot {
            vault_amount: 0,
            vault_withheld: zero_withheld,
            escrow_recorded: 0,
            depositor_balance: scenario.initial_balance,
            destination_balance: 0,
            // EscrowAdapter setup thaws every account except the vault.
            depositor_frozen: false,
            attacker_balance: 0,
            // Vault account starts frozen when DefaultAccountState { frozen: true } is enabled.
            vault_frozen: has_default_frozen,
            mint_paused: if has_pausable { Some(false) } else { None },
            source_cpi_guard: false,
            delegate_allowance: 0,
            hook_invocations: if has_hook { Some(0) } else { None },
            issuer_balance: 0,
        };

        Self {
            mint: scenario.mint,
            extensions: scenario.extensions.clone(),
            snapshot,
            source_cpi_guard_allocated: false,
            current_epoch: 0,
            pending_transfer_fee: None,
            destination_withheld: zero_withheld,
            delegate_destination_balance: 0,
            delegate_destination_withheld: zero_withheld,
            issuer_destination_withheld: zero_withheld,
            mint_withheld: zero_withheld,
            fee_recipient_balance: 0,
            total_supply: scenario.initial_balance,
            mint_authority: Some(DEFAULT_AUTHORITY.into()),
            freeze_authority: Some(DEFAULT_AUTHORITY.into()),
            pause_authority: if has_pausable {
                Some(DEFAULT_AUTHORITY.into())
            } else {
                None
            },
            transfer_fee_authority: if has_transfer_fee {
                Some(DEFAULT_AUTHORITY.into())
            } else {
                None
            },
            withheld_withdraw_authority: if has_transfer_fee {
                Some(DEFAULT_AUTHORITY.into())
            } else {
                None
            },
            source_owner: DEFAULT_SOURCE_OWNER.into(),
        }
    }

    /// Calculate the transfer fee according to Token-2022 ceiling division and maximum fee cap.
    pub fn calculate_fee(&self, amount: u64) -> u64 {
        match self.mint.transfer_fee {
            Some(f) => {
                if f.basis_points == 0 || amount == 0 {
                    0
                } else {
                    let raw = (amount as u128 * f.basis_points as u128).div_ceil(10_000);
                    std::cmp::min(raw, f.maximum_fee as u128) as u64
                }
            }
            None => 0,
        }
    }

    /// Access the current simulated snapshot.
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
    }

    /// Advance the simulated clock to `epoch`, activating any scheduled transfer-fee update
    /// whose activation epoch has been reached.
    pub fn warp_to_epoch(&mut self, epoch: u64) {
        self.current_epoch = epoch;
        if let Some((activation_epoch, params)) = self.pending_transfer_fee
            && activation_epoch <= epoch
        {
            self.mint.transfer_fee = Some(params);
            self.pending_transfer_fee = None;
        }
    }

    /// Schedule a transfer-fee configuration change taking effect two epochs later
    /// (`current_epoch + 2`), enforcing `TransferFeeConfig` authority and the 10,000 bps cap.
    pub fn set_transfer_fee(
        &mut self,
        caller: &str,
        basis_points: u16,
        maximum_fee: u64,
    ) -> Result<(), ReferenceError> {
        if self.mint.transfer_fee.is_none() {
            return Err(ReferenceError::PreconditionFailed(
                "mint lacks TransferFeeConfig extension".into(),
            ));
        }
        Self::check_optional_authority(self.transfer_fee_authority.as_deref(), caller)?;
        if basis_points > MAX_BASIS_POINTS {
            return Err(ReferenceError::TransferFeeExceedsMaximum { basis_points });
        }
        self.pending_transfer_fee = Some((
            self.current_epoch.saturating_add(2),
            TransferFeeParams {
                basis_points,
                maximum_fee,
            },
        ));
        Ok(())
    }

    /// Permissionlessly sweep withheld transfer fees from all tracked token accounts into the mint.
    ///
    /// Succeeds even if accounts are frozen or authorities have been renounced.
    pub fn harvest_withheld_to_mint(&mut self) -> Result<u64, ReferenceError> {
        if self.mint.transfer_fee.is_none() {
            return Err(ReferenceError::PreconditionFailed(
                "mint lacks TransferFeeConfig extension".into(),
            ));
        }
        let vault_w = self.snapshot.vault_withheld.unwrap_or(0);
        let dest_w = self.destination_withheld.unwrap_or(0);
        let delegate_w = self.delegate_destination_withheld.unwrap_or(0);
        let issuer_w = self.issuer_destination_withheld.unwrap_or(0);

        let harvested = vault_w
            .checked_add(dest_w)
            .and_then(|acc| acc.checked_add(delegate_w))
            .and_then(|acc| acc.checked_add(issuer_w))
            .ok_or_else(|| ReferenceError::PreconditionFailed("arithmetic overflow".into()))?;
        let next_mint_withheld = self
            .mint_withheld
            .unwrap_or(0)
            .checked_add(harvested)
            .ok_or_else(|| ReferenceError::PreconditionFailed("arithmetic overflow".into()))?;

        if let Some(w) = self.snapshot.vault_withheld.as_mut() {
            *w = 0;
        }
        if let Some(w) = self.destination_withheld.as_mut() {
            *w = 0;
        }
        if let Some(w) = self.delegate_destination_withheld.as_mut() {
            *w = 0;
        }
        if let Some(w) = self.issuer_destination_withheld.as_mut() {
            *w = 0;
        }
        self.mint_withheld = Some(next_mint_withheld);
        Ok(harvested)
    }

    /// Withdraw all withheld fees currently held on the mint into the fee recipient account,
    /// enforcing the `WithheldWithdraw` authority.
    pub fn withdraw_withheld_from_mint(&mut self, caller: &str) -> Result<u64, ReferenceError> {
        if self.mint.transfer_fee.is_none() {
            return Err(ReferenceError::PreconditionFailed(
                "mint lacks TransferFeeConfig extension".into(),
            ));
        }
        Self::check_optional_authority(self.withheld_withdraw_authority.as_deref(), caller)?;
        let amount = self.mint_withheld.unwrap_or(0);
        let next_recipient = self
            .fee_recipient_balance
            .checked_add(amount)
            .ok_or_else(|| ReferenceError::PreconditionFailed("arithmetic overflow".into()))?;
        self.mint_withheld = Some(0);
        self.fee_recipient_balance = next_recipient;
        Ok(amount)
    }

    /// Rotate or renounce one of the tracked authorities.
    pub fn set_authority(
        &mut self,
        kind: ReferenceAuthorityKind,
        caller: &str,
        new_authority: Option<&str>,
    ) -> Result<(), ReferenceError> {
        match kind {
            ReferenceAuthorityKind::MintTokens => {
                Self::check_optional_authority(self.mint_authority.as_deref(), caller)?;
                self.mint_authority = new_authority.map(str::to_string);
            }
            ReferenceAuthorityKind::FreezeAccount => {
                Self::check_optional_authority(self.freeze_authority.as_deref(), caller)?;
                self.freeze_authority = new_authority.map(str::to_string);
            }
            ReferenceAuthorityKind::Pause => {
                if self.snapshot.mint_paused.is_none() {
                    return Err(ReferenceError::PreconditionFailed(
                        "mint lacks Pausable extension".into(),
                    ));
                }
                Self::check_optional_authority(self.pause_authority.as_deref(), caller)?;
                self.pause_authority = new_authority.map(str::to_string);
            }
            ReferenceAuthorityKind::TransferFeeConfig => {
                if self.mint.transfer_fee.is_none() {
                    return Err(ReferenceError::PreconditionFailed(
                        "mint lacks TransferFeeConfig extension".into(),
                    ));
                }
                Self::check_optional_authority(self.transfer_fee_authority.as_deref(), caller)?;
                self.transfer_fee_authority = new_authority.map(str::to_string);
            }
            ReferenceAuthorityKind::WithheldWithdraw => {
                if self.mint.transfer_fee.is_none() {
                    return Err(ReferenceError::PreconditionFailed(
                        "mint lacks TransferFeeConfig extension".into(),
                    ));
                }
                Self::check_optional_authority(
                    self.withheld_withdraw_authority.as_deref(),
                    caller,
                )?;
                self.withheld_withdraw_authority = new_authority.map(str::to_string);
            }
            ReferenceAuthorityKind::SourceOwner => {
                if caller != self.source_owner {
                    return Err(ReferenceError::Unauthorized);
                }
                if self.snapshot.source_cpi_guard {
                    return Err(ReferenceError::CpiGuardBlocked);
                }
                let Some(owner) = new_authority else {
                    return Err(ReferenceError::PreconditionFailed(
                        "source account owner cannot be renounced".into(),
                    ));
                };
                self.source_owner = owner.to_string();
            }
        }
        Ok(())
    }

    /// Freeze or thaw the depositor source account (`target_vault = false`) or vault
    /// (`target_vault = true`) on behalf of `caller`.
    pub fn freeze_account_by(
        &mut self,
        caller: &str,
        target_vault: bool,
        freeze: bool,
    ) -> Result<Snapshot, ReferenceError> {
        Self::check_optional_authority(self.freeze_authority.as_deref(), caller)?;
        if target_vault {
            self.snapshot.vault_frozen = freeze;
        } else {
            self.snapshot.depositor_frozen = freeze;
        }
        Ok(self.snapshot)
    }

    /// Pause (`pause = true`) or resume (`pause = false`) the mint on behalf of `caller`.
    pub fn pause_by(&mut self, caller: &str, pause: bool) -> Result<Snapshot, ReferenceError> {
        if self.snapshot.mint_paused.is_none() {
            return Err(ReferenceError::PreconditionFailed(
                "mint lacks Pausable extension".into(),
            ));
        }
        Self::check_optional_authority(self.pause_authority.as_deref(), caller)?;
        self.snapshot.mint_paused = Some(pause);
        Ok(self.snapshot)
    }

    /// Withheld fees currently held on the mint, if transfer fees are configured.
    pub fn mint_withheld(&self) -> Option<u64> {
        self.mint_withheld
    }

    /// Total fees withdrawn from the mint into the fee recipient account.
    pub fn fee_recipient_balance(&self) -> u64 {
        self.fee_recipient_balance
    }

    /// Spendable balance received by the delegate destination account.
    pub fn delegate_destination_balance(&self) -> u64 {
        self.delegate_destination_balance
    }

    /// Initial minted supply tracked by this model.
    pub fn total_supply(&self) -> u64 {
        self.total_supply
    }

    /// Sum of all tracked spendable balances, account withheld fees, and mint withheld fees.
    pub fn total_accounted_supply(&self) -> u64 {
        self.snapshot
            .depositor_balance
            .saturating_add(self.snapshot.vault_amount)
            .saturating_add(self.snapshot.destination_balance)
            .saturating_add(self.snapshot.attacker_balance)
            .saturating_add(self.snapshot.issuer_balance)
            .saturating_add(self.delegate_destination_balance)
            .saturating_add(self.fee_recipient_balance)
            .saturating_add(self.snapshot.vault_withheld.unwrap_or(0))
            .saturating_add(self.destination_withheld.unwrap_or(0))
            .saturating_add(self.delegate_destination_withheld.unwrap_or(0))
            .saturating_add(self.issuer_destination_withheld.unwrap_or(0))
            .saturating_add(self.mint_withheld.unwrap_or(0))
    }

    fn check_optional_authority(
        authority: Option<&str>,
        caller: &str,
    ) -> Result<(), ReferenceError> {
        match authority {
            None => Err(ReferenceError::NoAuthorityExists),
            Some(current) if current != caller => Err(ReferenceError::Unauthorized),
            Some(_) => Ok(()),
        }
    }

    fn has_transfer_hook(&self) -> bool {
        self.extensions.contains(&MintExtension::TransferHook)
    }

    /// Declare how this model treats `action` for the model's mint configuration. The match is
    /// exhaustive, so a new `Action` kind needs an explicit decision here.
    pub fn transition_support(&self, action: &Action) -> TransitionSupport {
        const HOOK: &str = "a transfer-hook mint needs extra accounts the escrow does not forward";
        let hook = self.has_transfer_hook();
        match action {
            Action::Deposit { .. }
            | Action::Withdraw
            | Action::DelegateTransfer { .. }
            | Action::PermanentDelegateDrain { .. }
                if hook =>
            {
                TransitionSupport::RejectionOnly(HOOK)
            }
            Action::Deposit { .. }
            | Action::Withdraw
            | Action::FreezeDepositor
            | Action::ThawDepositor
            | Action::Pause
            | Action::Resume
            | Action::EnableCpiGuard
            | Action::DisableCpiGuard
            | Action::ThawVault
            | Action::ApproveDelegate { .. }
            | Action::RevokeDelegate
            | Action::DelegateTransfer { .. }
            | Action::PermanentDelegateDrain { .. } => TransitionSupport::Modeled,
            Action::UnauthorizedWithdraw => {
                TransitionSupport::RejectionOnly("an attacker signature must be rejected")
            }
            Action::MismatchedDeposit { .. } | Action::MismatchedWithdraw { .. } => {
                TransitionSupport::RejectionOnly("a substituted account must be rejected")
            }
            Action::ReinitEscrow => {
                TransitionSupport::RejectionOnly("re-initializing the escrow must be rejected")
            }
            Action::Generic { .. } => TransitionSupport::Unsupported(
                "target-agnostic generic actions are outside the escrow model",
            ),
        }
    }

    /// Apply an action against the reference state.
    ///
    /// If the action fails, the internal state is NOT updated and the error is returned
    /// (preserving atomic rollback).
    pub fn step(
        &mut self,
        action: Action,
        is_corrected_escrow: bool,
    ) -> Result<Snapshot, ReferenceError> {
        let mut next = self.snapshot;
        let mut next_cpi_guard_allocated = self.source_cpi_guard_allocated;
        let mut next_destination_withheld = self.destination_withheld;
        let mut next_delegate_destination_balance = self.delegate_destination_balance;
        let mut next_delegate_destination_withheld = self.delegate_destination_withheld;
        let mut next_issuer_destination_withheld = self.issuer_destination_withheld;

        match action {
            Action::Deposit { amount } => {
                if self.has_transfer_hook() {
                    return Err(ReferenceError::PreconditionFailed(
                        "transfer hook requires extra accounts".into(),
                    ));
                }
                if next.mint_paused == Some(true) {
                    return Err(ReferenceError::MintPaused);
                }
                if next.depositor_frozen || next.vault_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }
                if next.source_cpi_guard {
                    return Err(ReferenceError::CpiGuardBlocked);
                }
                if next.depositor_balance < amount {
                    return Err(ReferenceError::InsufficientFunds {
                        required: amount,
                        available: next.depositor_balance,
                    });
                }

                let fee = self.calculate_fee(amount);
                let net = amount - fee;

                next.depositor_balance -= amount;
                next.vault_amount = next.vault_amount.checked_add(net).ok_or_else(|| {
                    ReferenceError::PreconditionFailed("arithmetic overflow".into())
                })?;
                if let Some(w) = next.vault_withheld.as_mut() {
                    *w = w.checked_add(fee).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                }
                let credit = if is_corrected_escrow { net } else { amount };
                next.escrow_recorded =
                    next.escrow_recorded.checked_add(credit).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
            }

            Action::Withdraw => {
                if self.has_transfer_hook() {
                    return Err(ReferenceError::PreconditionFailed(
                        "transfer hook requires extra accounts".into(),
                    ));
                }
                if next.mint_paused == Some(true) {
                    return Err(ReferenceError::MintPaused);
                }
                if next.vault_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }

                let withdraw_amount = next.escrow_recorded;
                if next.vault_amount < withdraw_amount {
                    return Err(ReferenceError::InsufficientFunds {
                        required: withdraw_amount,
                        available: next.vault_amount,
                    });
                }

                let fee = self.calculate_fee(withdraw_amount);
                let net = withdraw_amount - fee;

                next.vault_amount -= withdraw_amount;
                next.destination_balance =
                    next.destination_balance.checked_add(net).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                if let Some(w) = next_destination_withheld.as_mut() {
                    *w = w.checked_add(fee).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                }
                next.escrow_recorded = 0;
            }

            Action::FreezeDepositor => {
                Self::check_optional_authority(
                    self.freeze_authority.as_deref(),
                    DEFAULT_AUTHORITY,
                )?;
                next.depositor_frozen = true;
            }

            Action::ThawDepositor => {
                Self::check_optional_authority(
                    self.freeze_authority.as_deref(),
                    DEFAULT_AUTHORITY,
                )?;
                next.depositor_frozen = false;
            }

            Action::ThawVault => {
                Self::check_optional_authority(
                    self.freeze_authority.as_deref(),
                    DEFAULT_AUTHORITY,
                )?;
                next.vault_frozen = false;
            }

            Action::Pause => {
                if next.mint_paused.is_none() {
                    return Err(ReferenceError::PreconditionFailed(
                        "mint lacks Pausable extension".into(),
                    ));
                }
                Self::check_optional_authority(self.pause_authority.as_deref(), DEFAULT_AUTHORITY)?;
                next.mint_paused = Some(true);
            }

            Action::Resume => {
                if next.mint_paused.is_none() {
                    return Err(ReferenceError::PreconditionFailed(
                        "mint lacks Pausable extension".into(),
                    ));
                }
                Self::check_optional_authority(self.pause_authority.as_deref(), DEFAULT_AUTHORITY)?;
                next.mint_paused = Some(false);
            }

            Action::EnableCpiGuard => {
                next_cpi_guard_allocated = true;
                next.source_cpi_guard = true;
            }

            Action::DisableCpiGuard => {
                if !self.source_cpi_guard_allocated {
                    return Err(ReferenceError::PreconditionFailed(
                        "source lacks CpiGuard extension".into(),
                    ));
                }
                next.source_cpi_guard = false;
            }

            Action::ApproveDelegate { amount } => {
                if next.depositor_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }
                next.delegate_allowance = amount;
            }

            Action::RevokeDelegate => {
                if next.depositor_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }
                next.delegate_allowance = 0;
            }

            Action::DelegateTransfer { amount } => {
                if self.has_transfer_hook() {
                    return Err(ReferenceError::PreconditionFailed(
                        "transfer hook requires extra accounts".into(),
                    ));
                }
                if next.mint_paused == Some(true) {
                    return Err(ReferenceError::MintPaused);
                }
                if next.depositor_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }
                if next.delegate_allowance < amount {
                    return Err(ReferenceError::InsufficientAllowance {
                        required: amount,
                        allowance: next.delegate_allowance,
                    });
                }
                if next.depositor_balance < amount {
                    return Err(ReferenceError::InsufficientFunds {
                        required: amount,
                        available: next.depositor_balance,
                    });
                }

                let fee = self.calculate_fee(amount);
                let net = amount - fee;

                next.delegate_allowance -= amount;
                next.depositor_balance -= amount;
                next_delegate_destination_balance = next_delegate_destination_balance
                    .checked_add(net)
                    .ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                if let Some(w) = next_delegate_destination_withheld.as_mut() {
                    *w = w.checked_add(fee).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                }
            }

            Action::PermanentDelegateDrain { amount } => {
                if !self.extensions.contains(&MintExtension::PermanentDelegate) {
                    return Err(ReferenceError::Unauthorized);
                }
                if self.has_transfer_hook() {
                    return Err(ReferenceError::PreconditionFailed(
                        "transfer hook requires extra accounts".into(),
                    ));
                }
                if next.mint_paused == Some(true) {
                    return Err(ReferenceError::MintPaused);
                }
                if next.vault_frozen {
                    return Err(ReferenceError::AccountFrozen);
                }
                if next.vault_amount < amount {
                    return Err(ReferenceError::InsufficientFunds {
                        required: amount,
                        available: next.vault_amount,
                    });
                }

                let fee = self.calculate_fee(amount);
                let net = amount - fee;

                next.vault_amount -= amount;
                next.issuer_balance = next.issuer_balance.checked_add(net).ok_or_else(|| {
                    ReferenceError::PreconditionFailed("arithmetic overflow".into())
                })?;
                if let Some(w) = next_issuer_destination_withheld.as_mut() {
                    *w = w.checked_add(fee).ok_or_else(|| {
                        ReferenceError::PreconditionFailed("arithmetic overflow".into())
                    })?;
                }
            }

            Action::UnauthorizedWithdraw => {
                return Err(ReferenceError::Unauthorized);
            }

            Action::MismatchedDeposit { mismatch, .. } => {
                return Err(ReferenceError::PreconditionFailed(format!("{mismatch:?}")));
            }

            Action::MismatchedWithdraw { mismatch } => {
                return Err(ReferenceError::PreconditionFailed(format!("{mismatch:?}")));
            }

            Action::ReinitEscrow => {
                return Err(ReferenceError::Unauthorized);
            }

            Action::Generic { .. } => {
                return Err(ReferenceError::PreconditionFailed(
                    "generic action is outside the escrow reference model".into(),
                ));
            }
        }

        self.snapshot = next;
        self.source_cpi_guard_allocated = next_cpi_guard_allocated;
        self.destination_withheld = next_destination_withheld;
        self.delegate_destination_balance = next_delegate_destination_balance;
        self.delegate_destination_withheld = next_delegate_destination_withheld;
        self.issuer_destination_withheld = next_issuer_destination_withheld;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scenario(
        transfer_fee: Option<TransferFeeParams>,
        initial_balance: u64,
        extensions: Vec<MintExtension>,
    ) -> Scenario {
        Scenario {
            schema_version: 1,
            name: "ref-test".into(),
            seed: 1,
            target: "demo-escrow-corrected".into(),
            mint: MintSpec {
                decimals: 2,
                transfer_fee,
            },
            initial_balance,
            extensions,
            actions: vec![],
        }
    }

    #[test]
    fn fee_ceiling_division_and_cap() {
        let scenario = test_scenario(
            Some(TransferFeeParams {
                basis_points: 250, // 2.5%
                maximum_fee: 50,
            }),
            10_000,
            vec![],
        );

        let model = TokenReferenceModel::from_scenario(&scenario);

        // 0 units always has 0 fee
        assert_eq!(model.calculate_fee(0), 0);
        // 1 unit at 250 bp = 1 * 250 / 10000 = 0.025 -> rounds up to 1
        assert_eq!(model.calculate_fee(1), 1);
        // 1000 units at 250 bp = 25
        assert_eq!(model.calculate_fee(1000), 25);
        // 4000 units at 250 bp = 100 -> capped at 50
        assert_eq!(model.calculate_fee(4000), 50);
    }

    #[test]
    fn fee_rounding_boundaries_and_epoch_delay() {
        let scenario = test_scenario(
            Some(TransferFeeParams {
                basis_points: 1,
                maximum_fee: 100,
            }),
            50_000,
            vec![],
        );
        let mut model = TokenReferenceModel::from_scenario(&scenario);

        assert_eq!(model.calculate_fee(0), 0);
        assert_eq!(model.calculate_fee(1), 1);
        assert_eq!(model.calculate_fee(10_000), 1);
        assert_eq!(model.calculate_fee(10_001), 2);
        assert_eq!(model.calculate_fee(2_000_000), 100);

        // Unauthorized caller rejected; invalid >10_000 bps rejected.
        assert_eq!(
            model.set_transfer_fee("attacker", 500, 500),
            Err(ReferenceError::Unauthorized)
        );
        assert_eq!(
            model.set_transfer_fee("payer", 10_001, 500),
            Err(ReferenceError::TransferFeeExceedsMaximum {
                basis_points: 10_001
            })
        );

        // Schedule 100% fee (10_000 bps, capped at 250) at epoch 0 -> activates at epoch 2.
        model.set_transfer_fee("payer", 10_000, 250).unwrap();
        assert_eq!(model.calculate_fee(100), 1);

        model.warp_to_epoch(1);
        assert_eq!(model.calculate_fee(100), 1);

        model.warp_to_epoch(2);
        assert_eq!(model.calculate_fee(100), 100);
        assert_eq!(model.calculate_fee(500), 250);
    }

    #[test]
    fn withheld_harvest_withdraw_and_supply_conservation() {
        let scenario = test_scenario(
            Some(TransferFeeParams {
                basis_points: 200,
                maximum_fee: 10_000,
            }),
            10_000,
            vec![MintExtension::PermanentDelegate],
        );
        let mut model = TokenReferenceModel::from_scenario(&scenario);

        model.step(Action::Deposit { amount: 2_000 }, true).unwrap();
        // Vault gets 1960, withheld 40.
        model
            .step(Action::PermanentDelegateDrain { amount: 500 }, true)
            .unwrap();
        // Issuer gets 490, issuer_destination_withheld 10, vault_withheld stays 40.
        assert_eq!(model.snapshot().vault_withheld, Some(40));
        model
            .step(Action::ApproveDelegate { amount: 1_000 }, true)
            .unwrap();
        model
            .step(Action::DelegateTransfer { amount: 1_000 }, true)
            .unwrap();
        // Delegate destination gets 980, withheld 20.
        assert_eq!(model.delegate_destination_balance(), 980);
        assert_eq!(model.total_accounted_supply(), model.total_supply());

        // Freeze depositor and renounce authorities: harvest remains permissionless.
        model.step(Action::FreezeDepositor, true).unwrap();
        model
            .set_authority(ReferenceAuthorityKind::TransferFeeConfig, "payer", None)
            .unwrap();
        assert_eq!(
            model.set_transfer_fee("payer", 100, 100),
            Err(ReferenceError::NoAuthorityExists)
        );

        let harvested = model.harvest_withheld_to_mint().unwrap();
        assert_eq!(harvested, 40 + 10 + 20);
        assert_eq!(model.snapshot().vault_withheld, Some(0));
        assert_eq!(model.mint_withheld(), Some(70));
        assert_eq!(model.total_accounted_supply(), 10_000);

        // Unauthorized withdraw fails and leaves state untouched.
        let before_withdraw = model.clone();
        assert_eq!(
            model.withdraw_withheld_from_mint("attacker"),
            Err(ReferenceError::Unauthorized)
        );
        assert_eq!(model, before_withdraw);

        // Authorized withdraw moves mint withheld to fee recipient.
        assert_eq!(model.withdraw_withheld_from_mint("payer"), Ok(70));
        assert_eq!(model.mint_withheld(), Some(0));
        assert_eq!(model.fee_recipient_balance(), 70);
        assert_eq!(model.total_accounted_supply(), 10_000);

        // Renouncing withdraw authority blocks subsequent withdrawals.
        model
            .set_authority(ReferenceAuthorityKind::WithheldWithdraw, "payer", None)
            .unwrap();
        assert_eq!(
            model.withdraw_withheld_from_mint("payer"),
            Err(ReferenceError::NoAuthorityExists)
        );
    }

    #[test]
    fn authority_rotation_renunciation_and_cpi_guard_owner_lock() {
        let scenario = test_scenario(
            Some(TransferFeeParams {
                basis_points: 100,
                maximum_fee: 1_000,
            }),
            5_000,
            vec![MintExtension::Pausable],
        );
        let mut model = TokenReferenceModel::from_scenario(&scenario);

        // Rotate TransferFeeConfig and WithheldWithdraw authorities.
        assert_eq!(
            model.set_authority(
                ReferenceAuthorityKind::TransferFeeConfig,
                "attacker",
                Some("attacker"),
            ),
            Err(ReferenceError::Unauthorized)
        );
        model
            .set_authority(
                ReferenceAuthorityKind::TransferFeeConfig,
                "payer",
                Some("admin"),
            )
            .unwrap();
        assert_eq!(
            model.set_transfer_fee("payer", 300, 1_000),
            Err(ReferenceError::Unauthorized)
        );
        model.set_transfer_fee("admin", 300, 1_000).unwrap();

        // SourceOwner change is blocked while CPI Guard is enabled.
        assert_eq!(
            model.step(Action::DisableCpiGuard, true),
            Err(ReferenceError::PreconditionFailed(
                "source lacks CpiGuard extension".into()
            ))
        );
        model.step(Action::EnableCpiGuard, true).unwrap();
        assert_eq!(
            model.step(Action::Deposit { amount: 100 }, true),
            Err(ReferenceError::CpiGuardBlocked)
        );
        assert_eq!(
            model.set_authority(
                ReferenceAuthorityKind::SourceOwner,
                "depositor",
                Some("new_owner"),
            ),
            Err(ReferenceError::CpiGuardBlocked)
        );

        // Disabling CPI Guard re-enables owner rotation and deposits.
        model.step(Action::DisableCpiGuard, true).unwrap();
        model
            .set_authority(
                ReferenceAuthorityKind::SourceOwner,
                "depositor",
                Some("new_owner"),
            )
            .unwrap();
        assert_eq!(
            model.set_authority(
                ReferenceAuthorityKind::SourceOwner,
                "depositor",
                Some("attacker"),
            ),
            Err(ReferenceError::Unauthorized)
        );
    }

    #[test]
    fn freeze_and_pause_authority_checks_and_rollback() {
        let scenario = test_scenario(
            None,
            1_000,
            vec![
                MintExtension::Pausable,
                MintExtension::DefaultAccountState { frozen: true },
            ],
        );
        let mut model = TokenReferenceModel::from_scenario(&scenario);

        // DefaultAccountState leaves only the vault frozen initially.
        assert!(!model.snapshot().depositor_frozen);
        assert!(model.snapshot().vault_frozen);
        assert_eq!(
            model.step(Action::Deposit { amount: 100 }, true),
            Err(ReferenceError::AccountFrozen)
        );

        // Unauthorized freeze/pause rejected with atomic rollback.
        let before = model.clone();
        assert_eq!(
            model.freeze_account_by("attacker", true, false),
            Err(ReferenceError::Unauthorized)
        );
        assert_eq!(
            model.pause_by("attacker", true),
            Err(ReferenceError::Unauthorized)
        );
        assert_eq!(model, before);

        // Rotate pause authority and renounce freeze authority.
        model
            .set_authority(ReferenceAuthorityKind::Pause, "payer", Some("pauser"))
            .unwrap();
        assert_eq!(
            model.pause_by("payer", true),
            Err(ReferenceError::Unauthorized)
        );
        model.pause_by("pauser", true).unwrap();
        assert_eq!(model.snapshot().mint_paused, Some(true));
        model.pause_by("pauser", false).unwrap();

        model.freeze_account_by("payer", true, false).unwrap();
        assert!(!model.snapshot().vault_frozen);
        model
            .set_authority(ReferenceAuthorityKind::FreezeAccount, "payer", None)
            .unwrap();
        assert_eq!(
            model.step(Action::FreezeDepositor, true),
            Err(ReferenceError::NoAuthorityExists)
        );
        assert_eq!(
            model.freeze_account_by("payer", false, true),
            Err(ReferenceError::NoAuthorityExists)
        );
    }

    #[test]
    fn atomic_rollback_on_insufficient_funds() {
        let scenario = test_scenario(None, 100, vec![]);

        let mut model = TokenReferenceModel::from_scenario(&scenario);
        let before = model.snapshot();

        let res = model.step(Action::Deposit { amount: 500 }, true);
        assert!(matches!(res, Err(ReferenceError::InsufficientFunds { .. })));
        assert_eq!(model.snapshot(), before);
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_fee_never_exceeds_cap_or_amount(
            amount in 0u64..=1_000_000_000_000,
            bps in 0u16..=10_000,
            max_fee in 0u64..=1_000_000_000,
        ) {
            let scenario = Scenario {
                schema_version: 1,
                name: "prop-fee".into(),
                seed: 1,
                target: "demo-escrow-corrected".into(),
                mint: MintSpec {
                    decimals: 2,
                    transfer_fee: Some(TransferFeeParams {
                        basis_points: bps,
                        maximum_fee: max_fee,
                    }),
                },
                initial_balance: amount,
                extensions: vec![],
                actions: vec![],
            };
            let model = TokenReferenceModel::from_scenario(&scenario);
            let fee = model.calculate_fee(amount);
            prop_assert!(fee <= max_fee);
            prop_assert!(fee <= amount);
            if bps == 0 || amount == 0 {
                prop_assert_eq!(fee, 0);
            }
        }

        #[test]
        fn prop_state_transitions_preserve_atomicity(
            initial_balance in 100u64..=10_000,
            excess_amount in 10_001u64..=100_000,
        ) {
            let scenario = Scenario {
                schema_version: 1,
                name: "prop-atomicity".into(),
                seed: 1,
                target: "demo-escrow-corrected".into(),
                mint: MintSpec {
                    decimals: 0,
                    transfer_fee: None,
                },
                initial_balance,
                extensions: vec![],
                actions: vec![],
            };
            let mut model = TokenReferenceModel::from_scenario(&scenario);
            let before = model.snapshot();
            let res = model.step(Action::Deposit { amount: excess_amount }, true);
            prop_assert!(res.is_err());
            prop_assert_eq!(model.snapshot(), before);
        }
    }

    use crate::Mismatch;

    fn every_action_kind() -> Vec<Action> {
        vec![
            Action::Deposit { amount: 1 },
            Action::Withdraw,
            Action::FreezeDepositor,
            Action::ThawDepositor,
            Action::UnauthorizedWithdraw,
            Action::Pause,
            Action::Resume,
            Action::EnableCpiGuard,
            Action::DisableCpiGuard,
            Action::ThawVault,
            Action::ApproveDelegate { amount: 1 },
            Action::RevokeDelegate,
            Action::DelegateTransfer { amount: 1 },
            Action::PermanentDelegateDrain { amount: 1 },
            Action::MismatchedDeposit {
                mismatch: Mismatch::WrongMint,
                amount: 1,
            },
            Action::MismatchedWithdraw {
                mismatch: Mismatch::WrongVault,
            },
            Action::ReinitEscrow,
            Action::generic(0),
        ]
    }

    #[test]
    fn declared_support_matches_what_step_does_without_a_program() {
        let plain = test_scenario(None, 100, vec![]);
        let hook = test_scenario(None, 100, vec![MintExtension::TransferHook]);
        let mut kinds = std::collections::BTreeSet::new();
        for scenario in [&plain, &hook] {
            for action in every_action_kind() {
                kinds.insert(action.kind_name());
                let mut model = TokenReferenceModel::from_scenario(scenario);
                let before = model.clone();
                let support = model.transition_support(&action);
                let result = model.step(action, true);
                match support {
                    TransitionSupport::Modeled => {}
                    TransitionSupport::RejectionOnly(reason) => {
                        assert!(!reason.is_empty());
                        assert!(result.is_err(), "{action:?} must be rejected");
                        assert_eq!(model, before, "{action:?} must not change state");
                    }
                    TransitionSupport::Unsupported(reason) => {
                        assert!(!reason.is_empty());
                        assert!(matches!(result, Err(ReferenceError::PreconditionFailed(_))));
                        assert_eq!(model, before);
                    }
                }
            }
        }
        assert_eq!(kinds.len(), 18, "every action kind has a declaration");
    }

    #[test]
    fn transfer_hook_turns_transfer_actions_into_rejection_only() {
        let hook = TokenReferenceModel::from_scenario(&test_scenario(
            None,
            100,
            vec![MintExtension::TransferHook],
        ));
        let plain = TokenReferenceModel::from_scenario(&test_scenario(None, 100, vec![]));
        for action in [
            Action::Deposit { amount: 1 },
            Action::Withdraw,
            Action::DelegateTransfer { amount: 1 },
            Action::PermanentDelegateDrain { amount: 1 },
        ] {
            assert!(matches!(
                hook.transition_support(&action),
                TransitionSupport::RejectionOnly(_)
            ));
            assert_eq!(
                plain.transition_support(&action),
                TransitionSupport::Modeled
            );
        }
        assert_eq!(
            hook.transition_support(&Action::Pause),
            TransitionSupport::Modeled
        );
    }
}

/// Synthetic accounting reference models with exact integer arithmetic.
///
/// These models state explicit economic assumptions and predict exact outcomes for owned
/// synthetic fixtures. They are independent of the SVM and of any program under test.
///
/// **Scope.** They verify the declared synthetic model only. They are not a certification of
/// any production protocol, vault, lending market or share token, and a program that agrees
/// with a model here has shown agreement with that model's stated assumptions and nothing more.
/// Interest accrual, oracles, time, close factors and multi-step liquidation are out of scope.
pub mod accounting {
    use std::collections::BTreeMap;

    use thiserror::Error;

    /// Rejections and unsupported cases in the accounting models.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum AccountingError {
        /// A divisor was zero.
        #[error("division by zero")]
        DivisionByZero,
        /// A result does not fit in 128 bits.
        #[error("result exceeds 128 bits")]
        Overflow,
        /// A quantity is below what the operation needs.
        #[error("insufficient {what}: have {have}, need {need}")]
        Insufficient {
            /// What was short.
            what: &'static str,
            /// Available quantity.
            have: u128,
            /// Required quantity.
            need: u128,
        },
        /// A non-zero deposit would mint no shares.
        #[error("deposit would mint zero shares")]
        ZeroShares,
        /// A non-zero redemption would return no assets.
        #[error("redemption would return zero assets")]
        ZeroAssets,
        /// The operation would leave the position above its borrowing limit.
        #[error("position would exceed its borrowing limit")]
        Unhealthy,
        /// A liquidation was attempted on a position within its threshold.
        #[error("position is not liquidatable")]
        NotLiquidatable,
        /// An asset or position is not declared.
        #[error("unknown {0}")]
        Unknown(String),
        /// A parameter is outside the model's supported range.
        #[error("invalid parameter: {0}")]
        Invalid(&'static str),
    }

    /// How an inexact quotient becomes an integer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Rounding {
        /// Toward zero.
        Down,
        /// Away from zero.
        Up,
        /// To nearest, halves up.
        Nearest,
    }

    /// Basis-point denominator.
    pub const BPS: u128 = 10_000;

    fn mul_wide(a: u128, b: u128) -> (u128, u128) {
        const MASK: u128 = (1 << 64) - 1;
        let (a_hi, a_lo) = (a >> 64, a & MASK);
        let (b_hi, b_lo) = (b >> 64, b & MASK);
        let ll = a_lo * b_lo;
        let lh = a_lo * b_hi;
        let hl = a_hi * b_lo;
        let hh = a_hi * b_hi;
        let mid = (ll >> 64) + (lh & MASK) + (hl & MASK);
        let lo = (ll & MASK) | (mid << 64);
        let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
        (hi, lo)
    }

    /// Divide the 256-bit value `hi:lo` by `d`. Returns `(quotient_hi, quotient_lo, remainder)`.
    fn div_wide(hi: u128, lo: u128, d: u128) -> (u128, u128, u128) {
        let (mut q_hi, mut q_lo, mut rem) = (0u128, 0u128, 0u128);
        for i in (0..256u32).rev() {
            let bit = if i >= 128 {
                (hi >> (i - 128)) & 1
            } else {
                (lo >> i) & 1
            };
            let carry = rem >> 127;
            rem = (rem << 1) | bit;
            if carry == 1 || rem >= d {
                rem = rem.wrapping_sub(d);
                if i >= 128 {
                    q_hi |= 1 << (i - 128);
                } else {
                    q_lo |= 1 << i;
                }
            }
        }
        (q_hi, q_lo, rem)
    }

    /// `a * b / d` computed exactly with a 256-bit intermediate and the stated rounding.
    pub fn mul_div(a: u128, b: u128, d: u128, rounding: Rounding) -> Result<u128, AccountingError> {
        if d == 0 {
            return Err(AccountingError::DivisionByZero);
        }
        let (hi, lo) = mul_wide(a, b);
        let (q_hi, q_lo, rem) = div_wide(hi, lo, d);
        if q_hi != 0 {
            return Err(AccountingError::Overflow);
        }
        let bump = match rounding {
            Rounding::Down => false,
            Rounding::Up => rem > 0,
            Rounding::Nearest => rem >= d - rem,
        };
        if bump {
            q_lo.checked_add(1).ok_or(AccountingError::Overflow)
        } else {
            Ok(q_lo)
        }
    }

    /// Transfer fee: `min(ceil(amount * bps / 10_000), maximum_fee)`, zero for a zero amount or rate.
    pub fn transfer_fee(amount: u64, basis_points: u16, maximum_fee: u64) -> u64 {
        if amount == 0 || basis_points == 0 {
            return 0;
        }
        let raw = mul_div(
            u128::from(amount),
            u128::from(basis_points),
            BPS,
            Rounding::Up,
        )
        .unwrap_or(u128::MAX);
        u64::try_from(raw.min(u128::from(maximum_fee))).unwrap_or(maximum_fee)
    }

    /// A decimal string for `value / 10^decimals` with trailing zeros and a bare point trimmed.
    pub fn format_units(value: u128, decimals: u8) -> String {
        let scale = 10u128.pow(u32::from(decimals.min(38)));
        let (whole, frac) = (value / scale, value % scale);
        if decimals == 0 || frac == 0 {
            return whole.to_string();
        }
        let digits = format!("{frac:0>width$}", width = usize::from(decimals));
        format!("{whole}.{}", digits.trim_end_matches('0'))
    }

    /// Display amount for a scaled mint: `trunc(raw * numerator / denominator)` shown with
    /// `decimals`. The multiplier `numerator / denominator` is exact, so there is no float error.
    pub fn scaled_display(
        raw: u64,
        numerator: u128,
        denominator: u128,
        decimals: u8,
    ) -> Result<String, AccountingError> {
        let scaled = mul_div(u128::from(raw), numerator, denominator, Rounding::Down)?;
        Ok(format_units(scaled, decimals))
    }

    /// Convert an amount between decimal precisions with explicit rounding when precision drops.
    pub fn convert_decimals(
        amount: u128,
        from: u8,
        to: u8,
        rounding: Rounding,
    ) -> Result<u128, AccountingError> {
        if from.max(to) > 38 {
            return Err(AccountingError::Invalid("decimals above 38"));
        }
        if to >= from {
            amount
                .checked_mul(10u128.pow(u32::from(to - from)))
                .ok_or(AccountingError::Overflow)
        } else {
            mul_div(amount, 1, 10u128.pow(u32::from(from - to)), rounding)
        }
    }

    /// A share vault: shares are minted for assets and redeemed for assets. Assumptions: all
    /// conversions round in the vault's favor (shares minted round down, assets returned round
    /// down, shares burned for a withdrawal round up), and optional virtual offsets
    /// `virtual_assets` and `virtual_shares` dampen first-depositor price manipulation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShareVault {
        assets: u128,
        shares: u128,
        virtual_assets: u128,
        virtual_shares: u128,
    }

    impl ShareVault {
        /// A vault with the given virtual offsets (use `0, 0` for none).
        pub fn new(virtual_assets: u128, virtual_shares: u128) -> Self {
            Self {
                assets: 0,
                shares: 0,
                virtual_assets,
                virtual_shares,
            }
        }

        /// Total assets held.
        pub fn assets(&self) -> u128 {
            self.assets
        }

        /// Total shares outstanding.
        pub fn shares(&self) -> u128 {
            self.shares
        }

        fn denominators(&self) -> (u128, u128) {
            (
                self.shares + self.virtual_shares,
                self.assets + self.virtual_assets,
            )
        }

        /// Shares a deposit of `assets` would mint (rounded down).
        pub fn preview_deposit(&self, assets: u128) -> Result<u128, AccountingError> {
            let (s, a) = self.denominators();
            if s == 0 || a == 0 {
                return Ok(assets);
            }
            mul_div(assets, s, a, Rounding::Down)
        }

        /// Assets a redemption of `shares` would return (rounded down).
        pub fn preview_redeem(&self, shares: u128) -> Result<u128, AccountingError> {
            let (s, a) = self.denominators();
            if s == 0 || a == 0 {
                return Ok(shares);
            }
            mul_div(shares, a, s, Rounding::Down)
        }

        /// Shares burned to withdraw exactly `assets` (rounded up).
        pub fn preview_withdraw(&self, assets: u128) -> Result<u128, AccountingError> {
            let (s, a) = self.denominators();
            if s == 0 || a == 0 {
                return Ok(assets);
            }
            mul_div(assets, s, a, Rounding::Up)
        }

        /// Deposit `assets` and mint shares. A non-zero deposit that would mint nothing is rejected.
        pub fn deposit(&mut self, assets: u128) -> Result<u128, AccountingError> {
            let minted = self.preview_deposit(assets)?;
            if assets > 0 && minted == 0 {
                return Err(AccountingError::ZeroShares);
            }
            self.assets = self
                .assets
                .checked_add(assets)
                .ok_or(AccountingError::Overflow)?;
            self.shares += minted;
            Ok(minted)
        }

        /// Redeem `shares` for assets. A non-zero redemption that returns nothing is rejected.
        pub fn redeem(&mut self, shares: u128) -> Result<u128, AccountingError> {
            if shares > self.shares {
                return Err(AccountingError::Insufficient {
                    what: "shares",
                    have: self.shares,
                    need: shares,
                });
            }
            let returned = self.preview_redeem(shares)?;
            if shares > 0 && returned == 0 {
                return Err(AccountingError::ZeroAssets);
            }
            self.shares -= shares;
            self.assets -= returned.min(self.assets);
            Ok(returned)
        }

        /// An unsolicited transfer of assets into the vault. Raises the price of every share.
        pub fn donate(&mut self, assets: u128) {
            self.assets += assets;
        }
    }

    /// Per-asset parameters of the collateral pool. Prices are integer quote units per raw unit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AssetParams {
        /// Quote units per raw unit.
        pub price: u128,
        /// Maximum borrow against this collateral in basis points of its value.
        pub ltv_bps: u16,
        /// Liquidation threshold in basis points of its value.
        pub liquidation_threshold_bps: u16,
        /// Extra collateral value a liquidator receives in basis points.
        pub liquidation_bonus_bps: u16,
        /// Token transfer fee rate in basis points on every transfer into the pool.
        pub transfer_fee_bps: u16,
        /// Token transfer fee cap.
        pub transfer_fee_max: u64,
    }

    /// One borrower position.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Position {
        collateral: BTreeMap<String, u128>,
        debt: BTreeMap<String, u128>,
    }

    /// Exact per-asset reconciliation of the pool.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AssetReconciliation {
        /// Asset name.
        pub asset: String,
        /// Tokens the pool holds.
        pub cash: u128,
        /// Sum of position collateral.
        pub collateral: u128,
        /// Sum of position debt.
        pub debt: u128,
        /// Liquidity supplied by lenders.
        pub lender_supply: u128,
        /// `cash + debt - collateral - lender_supply`. Zero when reconciled.
        pub difference: i128,
    }

    /// A multi-asset collateral pool. Assumptions: no interest, integer prices fixed by the
    /// caller, health is judged on whole positions, a liquidation repays one debt asset and
    /// seizes one collateral asset in a single step with no close factor, and every transfer
    /// into the pool pays the asset's token transfer fee, so only the received amount is credited.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CollateralPool {
        assets: BTreeMap<String, AssetParams>,
        cash: BTreeMap<String, u128>,
        lender_supply: BTreeMap<String, u128>,
        positions: BTreeMap<String, Position>,
    }

    impl CollateralPool {
        /// A pool over the declared assets.
        pub fn new(assets: impl IntoIterator<Item = (String, AssetParams)>) -> Self {
            let assets: BTreeMap<_, _> = assets.into_iter().collect();
            let zero =
                |m: &BTreeMap<String, AssetParams>| m.keys().map(|k| (k.clone(), 0)).collect();
            Self {
                cash: zero(&assets),
                lender_supply: zero(&assets),
                assets,
                positions: BTreeMap::new(),
            }
        }

        fn params(&self, asset: &str) -> Result<AssetParams, AccountingError> {
            self.assets
                .get(asset)
                .copied()
                .ok_or_else(|| AccountingError::Unknown(format!("asset {asset}")))
        }

        /// What reaches the pool when `gross` is sent, after the token transfer fee.
        pub fn received(&self, asset: &str, gross: u64) -> Result<u64, AccountingError> {
            let p = self.params(asset)?;
            Ok(gross - transfer_fee(gross, p.transfer_fee_bps, p.transfer_fee_max))
        }

        /// A lender supplies `gross`. Returns the credited amount.
        pub fn supply_liquidity(
            &mut self,
            asset: &str,
            gross: u64,
        ) -> Result<u128, AccountingError> {
            let got = u128::from(self.received(asset, gross)?);
            *self.cash.get_mut(asset).unwrap() += got;
            *self.lender_supply.get_mut(asset).unwrap() += got;
            Ok(got)
        }

        /// A borrower posts `gross` collateral. Returns the credited amount.
        pub fn deposit_collateral(
            &mut self,
            position: &str,
            asset: &str,
            gross: u64,
        ) -> Result<u128, AccountingError> {
            let got = u128::from(self.received(asset, gross)?);
            *self.cash.get_mut(asset).unwrap() += got;
            *self
                .positions
                .entry(position.to_string())
                .or_default()
                .collateral
                .entry(asset.to_string())
                .or_default() += got;
            Ok(got)
        }

        fn limits(
            &self,
            position: &Position,
            threshold: bool,
        ) -> Result<(u128, u128), AccountingError> {
            let mut capacity = 0u128;
            for (asset, amount) in &position.collateral {
                let p = self.params(asset)?;
                let bps = if threshold {
                    p.liquidation_threshold_bps
                } else {
                    p.ltv_bps
                };
                let value = amount
                    .checked_mul(p.price)
                    .ok_or(AccountingError::Overflow)?;
                capacity += mul_div(value, u128::from(bps), BPS, Rounding::Down)?;
            }
            let mut debt_value = 0u128;
            for (asset, amount) in &position.debt {
                let p = self.params(asset)?;
                debt_value += amount
                    .checked_mul(p.price)
                    .ok_or(AccountingError::Overflow)?;
            }
            Ok((capacity, debt_value))
        }

        /// Borrowing capacity and debt value of a position, in quote units.
        pub fn borrow_limit_and_debt(
            &self,
            position: &str,
        ) -> Result<(u128, u128), AccountingError> {
            let pos = self
                .positions
                .get(position)
                .ok_or_else(|| AccountingError::Unknown(format!("position {position}")))?;
            self.limits(pos, false)
        }

        /// Borrow `amount` of `asset`. The pool pays the full amount out.
        pub fn borrow(
            &mut self,
            position: &str,
            asset: &str,
            amount: u128,
        ) -> Result<(), AccountingError> {
            self.params(asset)?;
            let cash = self.cash[asset];
            if cash < amount {
                return Err(AccountingError::Insufficient {
                    what: "pool cash",
                    have: cash,
                    need: amount,
                });
            }
            let mut next = self
                .positions
                .get(position)
                .cloned()
                .ok_or_else(|| AccountingError::Unknown(format!("position {position}")))?;
            *next.debt.entry(asset.to_string()).or_default() += amount;
            let (capacity, debt) = self.limits(&next, false)?;
            if debt > capacity {
                return Err(AccountingError::Unhealthy);
            }
            self.positions.insert(position.to_string(), next);
            *self.cash.get_mut(asset).unwrap() -= amount;
            Ok(())
        }

        /// Repay with `gross` sent. The credited amount must not exceed the debt.
        pub fn repay(
            &mut self,
            position: &str,
            asset: &str,
            gross: u64,
        ) -> Result<u128, AccountingError> {
            let got = u128::from(self.received(asset, gross)?);
            let pos = self
                .positions
                .get_mut(position)
                .ok_or_else(|| AccountingError::Unknown(format!("position {position}")))?;
            let debt = pos.debt.get(asset).copied().unwrap_or(0);
            if got > debt {
                return Err(AccountingError::Invalid("repayment above debt"));
            }
            pos.debt.insert(asset.to_string(), debt - got);
            *self.cash.get_mut(asset).unwrap() += got;
            Ok(got)
        }

        /// Withdraw collateral if the position stays within its borrowing limit.
        pub fn withdraw_collateral(
            &mut self,
            position: &str,
            asset: &str,
            amount: u128,
        ) -> Result<(), AccountingError> {
            let mut next = self
                .positions
                .get(position)
                .cloned()
                .ok_or_else(|| AccountingError::Unknown(format!("position {position}")))?;
            let have = next.collateral.get(asset).copied().unwrap_or(0);
            if have < amount {
                return Err(AccountingError::Insufficient {
                    what: "collateral",
                    have,
                    need: amount,
                });
            }
            next.collateral.insert(asset.to_string(), have - amount);
            let (capacity, debt) = self.limits(&next, false)?;
            if debt > capacity {
                return Err(AccountingError::Unhealthy);
            }
            self.positions.insert(position.to_string(), next);
            *self.cash.get_mut(asset).unwrap() -= amount;
            Ok(())
        }

        /// Whether the position exceeds its liquidation threshold.
        pub fn is_liquidatable(&self, position: &str) -> Result<bool, AccountingError> {
            let pos = self
                .positions
                .get(position)
                .ok_or_else(|| AccountingError::Unknown(format!("position {position}")))?;
            let (threshold, debt) = self.limits(pos, true)?;
            Ok(debt > threshold)
        }

        /// Liquidate: the liquidator repays `repay_gross` of `repay_asset` and receives
        /// `seize_asset` collateral worth the repaid value plus the seized asset's bonus, rounded
        /// up against the borrower. Returns `(repaid, seized)`.
        pub fn liquidate(
            &mut self,
            position: &str,
            repay_asset: &str,
            repay_gross: u64,
            seize_asset: &str,
        ) -> Result<(u128, u128), AccountingError> {
            if !self.is_liquidatable(position)? {
                return Err(AccountingError::NotLiquidatable);
            }
            let (repay_p, seize_p) = (self.params(repay_asset)?, self.params(seize_asset)?);
            let repaid = u128::from(self.received(repay_asset, repay_gross)?);
            let pos = self.positions.get(position).unwrap();
            let debt = pos.debt.get(repay_asset).copied().unwrap_or(0);
            if repaid > debt {
                return Err(AccountingError::Invalid("repayment above debt"));
            }
            let repay_value = repaid * repay_p.price;
            let seize_value = mul_div(
                repay_value,
                BPS + u128::from(seize_p.liquidation_bonus_bps),
                BPS,
                Rounding::Up,
            )?;
            let seized = mul_div(seize_value, 1, seize_p.price, Rounding::Up)?;
            let have = pos.collateral.get(seize_asset).copied().unwrap_or(0);
            if have < seized {
                return Err(AccountingError::Insufficient {
                    what: "collateral",
                    have,
                    need: seized,
                });
            }
            let pos = self.positions.get_mut(position).unwrap();
            pos.debt.insert(repay_asset.to_string(), debt - repaid);
            pos.collateral
                .insert(seize_asset.to_string(), have - seized);
            *self.cash.get_mut(repay_asset).unwrap() += repaid;
            *self.cash.get_mut(seize_asset).unwrap() -= seized;
            Ok((repaid, seized))
        }

        /// Replace an asset's price. Prices are caller-declared and the model has no oracle.
        pub fn set_price(&mut self, asset: &str, price: u128) -> Result<(), AccountingError> {
            if price == 0 {
                return Err(AccountingError::Invalid("zero price"));
            }
            self.assets
                .get_mut(asset)
                .ok_or_else(|| AccountingError::Unknown(format!("asset {asset}")))?
                .price = price;
            Ok(())
        }

        /// Tokens the pool holds of `asset`.
        pub fn cash(&self, asset: &str) -> u128 {
            self.cash.get(asset).copied().unwrap_or(0)
        }

        /// One position's collateral of `asset`.
        pub fn collateral_of(&self, position: &str, asset: &str) -> u128 {
            self.positions
                .get(position)
                .and_then(|p| p.collateral.get(asset).copied())
                .unwrap_or(0)
        }

        /// One position's debt in `asset`.
        pub fn debt_of(&self, position: &str, asset: &str) -> u128 {
            self.positions
                .get(position)
                .and_then(|p| p.debt.get(asset).copied())
                .unwrap_or(0)
        }

        /// Exact reconciliation for every declared asset.
        pub fn reconcile(&self) -> Vec<AssetReconciliation> {
            self.assets
                .keys()
                .map(|asset| {
                    let cash = self.cash[asset];
                    let collateral: u128 = self
                        .positions
                        .values()
                        .map(|p| p.collateral.get(asset).copied().unwrap_or(0))
                        .sum();
                    let debt: u128 = self
                        .positions
                        .values()
                        .map(|p| p.debt.get(asset).copied().unwrap_or(0))
                        .sum();
                    let lender_supply = self.lender_supply[asset];
                    let left = i128::try_from(cash + debt).unwrap_or(i128::MAX);
                    let right = i128::try_from(collateral + lender_supply).unwrap_or(i128::MAX);
                    AssetReconciliation {
                        asset: asset.clone(),
                        cash,
                        collateral,
                        debt,
                        lender_supply,
                        difference: left - right,
                    }
                })
                .collect()
        }
    }
    /// One asset's reserve ledger. Assumptions: the vault holds exactly the received amounts,
    /// the protocol charges `withdraw_fee_bps` (rounded up) on each withdrawal and leaves that fee
    /// in the vault as protocol revenue, and the token's own transfer fee is a separate cost
    /// that never reaches the vault balance.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReserveLedger {
        assets: u128,
        liabilities: BTreeMap<String, u128>,
        protocol_fees: u128,
        withdraw_fee_bps: u16,
    }

    /// Exact reconciliation of one ledger.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Reconciliation {
        /// Spendable vault assets.
        pub assets: u128,
        /// Sum of per-account liabilities.
        pub liabilities: u128,
        /// Accrued protocol fees still in the vault.
        pub protocol_fees: u128,
        /// `assets - liabilities - protocol_fees`. Negative means insolvent.
        pub surplus: i128,
    }

    impl ReserveLedger {
        /// A ledger with a protocol withdrawal fee in basis points.
        pub fn new(withdraw_fee_bps: u16) -> Result<Self, AccountingError> {
            if u128::from(withdraw_fee_bps) > BPS {
                return Err(AccountingError::Invalid("fee above 100%"));
            }
            Ok(Self {
                withdraw_fee_bps,
                ..Self::default()
            })
        }

        /// Credit `received` (what reached the vault, after any token transfer fee).
        pub fn deposit(&mut self, account: &str, received: u128) -> Result<(), AccountingError> {
            let assets = self
                .assets
                .checked_add(received)
                .ok_or(AccountingError::Overflow)?;
            let liability = self.liabilities.entry(account.to_string()).or_default();
            *liability = liability
                .checked_add(received)
                .ok_or(AccountingError::Overflow)?;
            self.assets = assets;
            Ok(())
        }

        /// Withdraw `requested` of an account's liability. Returns `(payout, protocol_fee)`.
        /// The payout leaves the vault and the protocol fee stays as revenue.
        pub fn withdraw(
            &mut self,
            account: &str,
            requested: u128,
        ) -> Result<(u128, u128), AccountingError> {
            let have = self.liabilities.get(account).copied().unwrap_or(0);
            if have < requested {
                return Err(AccountingError::Insufficient {
                    what: "liability",
                    have,
                    need: requested,
                });
            }
            let fee = mul_div(
                requested,
                u128::from(self.withdraw_fee_bps),
                BPS,
                Rounding::Up,
            )?;
            let payout = requested - fee;
            self.liabilities
                .insert(account.to_string(), have - requested);
            self.assets -= payout;
            self.protocol_fees += fee;
            Ok((payout, fee))
        }

        /// Move liability between accounts with no asset movement.
        pub fn settle(
            &mut self,
            from: &str,
            to: &str,
            amount: u128,
        ) -> Result<(), AccountingError> {
            let have = self.liabilities.get(from).copied().unwrap_or(0);
            if have < amount {
                return Err(AccountingError::Insufficient {
                    what: "liability",
                    have,
                    need: amount,
                });
            }
            self.liabilities.insert(from.to_string(), have - amount);
            *self.liabilities.entry(to.to_string()).or_default() += amount;
            Ok(())
        }

        /// Pay accrued protocol fees out of the vault.
        pub fn collect_fees(&mut self, amount: u128) -> Result<(), AccountingError> {
            if self.protocol_fees < amount {
                return Err(AccountingError::Insufficient {
                    what: "protocol fees",
                    have: self.protocol_fees,
                    need: amount,
                });
            }
            self.protocol_fees -= amount;
            self.assets -= amount;
            Ok(())
        }

        /// An unsolicited transfer into the vault. It raises surplus and credits nobody.
        pub fn donate(&mut self, amount: u128) {
            self.assets += amount;
        }

        /// One account's liability.
        pub fn liability_of(&self, account: &str) -> u128 {
            self.liabilities.get(account).copied().unwrap_or(0)
        }

        /// The exact reconciliation against the ledger's own asset total.
        pub fn reconcile(&self) -> Reconciliation {
            self.reconcile_against(self.assets)
        }

        /// The exact reconciliation against assets observed elsewhere, for example a decoded vault
        /// balance. A ledger that credited more than reached the vault shows a negative surplus.
        pub fn reconcile_against(&self, observed_assets: u128) -> Reconciliation {
            let liabilities: u128 = self.liabilities.values().sum();
            let claimed = liabilities + self.protocol_fees;
            let surplus = if observed_assets >= claimed {
                i128::try_from(observed_assets - claimed).unwrap_or(i128::MAX)
            } else {
                -i128::try_from(claimed - observed_assets).unwrap_or(i128::MAX)
            };
            Reconciliation {
                assets: observed_assets,
                liabilities,
                protocol_fees: self.protocol_fees,
                surplus,
            }
        }
    }
}

/// A generic, customer-independent declaration of an economic model, with checks that compare
/// observed quantities against what the declaration states.
///
/// **Scope.** A declaration states assumptions; a check reports agreement with those assumptions
/// and nothing more. Synthetic declarations are controls for owned fixtures. A declaration
/// attributed to a customer has no assurance until it cites the supplied model it transcribes,
/// and even then no accuracy of the transcription is claimed. A missing observation is reported
/// as `Unavailable`, never as `Held`.
pub mod economic {
    use super::accounting::{
        AccountingError, BPS, Reconciliation, Rounding, convert_decimals, mul_div,
    };

    /// Where the declared assumptions come from.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ModelOrigin {
        /// Written by this project for owned synthetic fixtures.
        Synthetic,
        /// Transcribed from a model a customer supplied. `source_ref` must identify that model.
        CustomerSupplied {
            /// Reference to the supplied model document, or `None` while none has been supplied.
            source_ref: Option<String>,
        },
    }

    /// How far a declaration may be relied on.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Assurance {
        /// Valid as a synthetic control only. Not a certification of any production program.
        SyntheticControlOnly,
        /// Cites a supplied customer model. The declaration is checkable; its fidelity to that
        /// model is not asserted here.
        DeclaredFromSuppliedModel,
        /// No customer model has been supplied, so no customer-specific assurance exists.
        Blocked {
            /// Why assurance is blocked.
            reason: &'static str,
        },
    }

    /// An asset and its decimal precision.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AssetDeclaration {
        /// Asset identifier.
        pub asset: String,
        /// Decimal places of the raw amount.
        pub decimals: u8,
    }

    /// A fee charged on an amount: `min(round(amount * basis_points / 10_000), maximum)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FeeDeclaration {
        /// Rate in basis points, at most 10 000.
        pub basis_points: u16,
        /// Cap on one fee, in raw units.
        pub maximum: u128,
        /// Rounding of the uncapped fee.
        pub rounding: Rounding,
    }

    /// Declared accounting expectation for a vault or ledger.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AccountingDeclaration {
        /// Whether assets above liabilities plus fees are allowed (donations, dust).
        pub allow_surplus: bool,
    }

    /// A declared economic model. Every rule is optional; a rule that is not declared is not
    /// checked and reports `Unavailable`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EconomicModelDeclaration {
        /// Stable model identifier.
        pub model_id: String,
        /// Declaration version.
        pub version: String,
        /// Provenance of the assumptions.
        pub origin: ModelOrigin,
        /// Declared assets.
        pub assets: Vec<AssetDeclaration>,
        /// Asset/liability accounting rule.
        pub accounting: Option<AccountingDeclaration>,
        /// Whether supply must be conserved: `before + minted - burned == after`.
        pub supply_conserved: bool,
        /// Rounding of conversions and ratio calculations.
        pub rounding: Option<Rounding>,
        /// Fee rule.
        pub fee: Option<FeeDeclaration>,
    }

    /// A declaration that cannot be used.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum DeclarationError {
        /// Identifier or version is empty.
        #[error("model_id and version must be non-empty")]
        MissingIdentity,
        /// An asset is declared twice or has unsupported precision.
        #[error("invalid asset declaration: {0}")]
        InvalidAsset(String),
        /// The fee rate is above 100%.
        #[error("fee above 100%")]
        FeeAboveFull,
        /// The declaration states no rule at all.
        #[error("declaration states no rule")]
        NoRules,
        /// A customer-attributed declaration does not cite a supplied model.
        #[error("customer model not supplied: no source reference")]
        CustomerModelNotSupplied,
    }

    /// The kind of rule a check evaluates.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CheckKind {
        /// Assets cover liabilities and fees.
        Accounting,
        /// Supply is conserved across an operation.
        SupplyConservation,
        /// A conversion or ratio matches the declared rounding.
        Rounding,
        /// A fee matches the declared fee rule.
        Fee,
    }

    impl CheckKind {
        /// Stable identifier.
        pub fn id(self) -> &'static str {
            match self {
                Self::Accounting => "ECON-ACCT",
                Self::SupplyConservation => "ECON-SUPPLY",
                Self::Rounding => "ECON-ROUND",
                Self::Fee => "ECON-FEE",
            }
        }
    }

    /// Result of one check.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CheckOutcome {
        /// Observed values agree with the declaration.
        Held,
        /// Observed values disagree with the declaration.
        Violated {
            /// Expected and observed values.
            detail: String,
        },
        /// The check could not run: the rule is undeclared or an observation is missing.
        Unavailable {
            /// What is missing.
            reason: &'static str,
        },
    }

    /// One check with its stable kind.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ModelCheck {
        /// Rule evaluated.
        pub kind: CheckKind,
        /// Result.
        pub outcome: CheckOutcome,
    }

    fn check(kind: CheckKind, outcome: CheckOutcome) -> ModelCheck {
        ModelCheck { kind, outcome }
    }

    fn unavailable(kind: CheckKind, reason: &'static str) -> ModelCheck {
        check(kind, CheckOutcome::Unavailable { reason })
    }

    fn compare(kind: CheckKind, label: &str, expected: u128, observed: u128) -> ModelCheck {
        if expected == observed {
            check(kind, CheckOutcome::Held)
        } else {
            check(
                kind,
                CheckOutcome::Violated {
                    detail: format!("{label}: expected {expected}, observed {observed}"),
                },
            )
        }
    }

    impl EconomicModelDeclaration {
        /// A placeholder for a customer whose model has not been supplied. It validates as an
        /// error and reports blocked assurance.
        pub fn awaiting_customer_model(model_id: &str, version: &str) -> Self {
            Self {
                model_id: model_id.into(),
                version: version.into(),
                origin: ModelOrigin::CustomerSupplied { source_ref: None },
                assets: Vec::new(),
                accounting: None,
                supply_conserved: false,
                rounding: None,
                fee: None,
            }
        }

        /// Check the declaration is internally usable.
        pub fn validate(&self) -> Result<(), DeclarationError> {
            if self.model_id.trim().is_empty() || self.version.trim().is_empty() {
                return Err(DeclarationError::MissingIdentity);
            }
            let mut seen = std::collections::BTreeSet::new();
            for asset in &self.assets {
                if asset.asset.trim().is_empty() || asset.decimals > 38 {
                    return Err(DeclarationError::InvalidAsset(asset.asset.clone()));
                }
                if !seen.insert(asset.asset.as_str()) {
                    return Err(DeclarationError::InvalidAsset(format!(
                        "{} declared twice",
                        asset.asset
                    )));
                }
            }
            if self
                .fee
                .is_some_and(|fee| u128::from(fee.basis_points) > BPS)
            {
                return Err(DeclarationError::FeeAboveFull);
            }
            if let ModelOrigin::CustomerSupplied { source_ref } = &self.origin
                && source_ref
                    .as_deref()
                    .is_none_or(|text| text.trim().is_empty())
            {
                return Err(DeclarationError::CustomerModelNotSupplied);
            }
            if self.accounting.is_none()
                && !self.supply_conserved
                && self.rounding.is_none()
                && self.fee.is_none()
            {
                return Err(DeclarationError::NoRules);
            }
            Ok(())
        }

        /// How far this declaration may be relied on.
        pub fn assurance(&self) -> Assurance {
            match (&self.origin, self.validate()) {
                (
                    ModelOrigin::CustomerSupplied { .. },
                    Err(DeclarationError::CustomerModelNotSupplied),
                ) => Assurance::Blocked {
                    reason: "no customer economic model has been supplied",
                },
                (_, Err(_)) => Assurance::Blocked {
                    reason: "the declaration is not valid",
                },
                (ModelOrigin::Synthetic, Ok(())) => Assurance::SyntheticControlOnly,
                (ModelOrigin::CustomerSupplied { .. }, Ok(())) => {
                    Assurance::DeclaredFromSuppliedModel
                }
            }
        }

        /// The fee the declaration expects on `amount`, or `None` when no fee rule is declared.
        pub fn expected_fee(&self, amount: u128) -> Result<Option<u128>, AccountingError> {
            let Some(fee) = self.fee else {
                return Ok(None);
            };
            let raw = mul_div(amount, u128::from(fee.basis_points), BPS, fee.rounding)?;
            Ok(Some(raw.min(fee.maximum)))
        }

        /// Compare an observed vault/ledger reconciliation with the accounting rule.
        pub fn check_accounting(&self, observed: Option<Reconciliation>) -> ModelCheck {
            let kind = CheckKind::Accounting;
            let Some(rule) = self.accounting else {
                return unavailable(kind, "no accounting rule is declared");
            };
            let Some(observed) = observed else {
                return unavailable(kind, "no reconciliation was observed");
            };
            let held = observed.surplus == 0 || (rule.allow_surplus && observed.surplus > 0);
            if held {
                check(kind, CheckOutcome::Held)
            } else {
                check(
                    kind,
                    CheckOutcome::Violated {
                        detail: format!(
                            "assets {} against liabilities {} and fees {}: surplus {}",
                            observed.assets,
                            observed.liabilities,
                            observed.protocol_fees,
                            observed.surplus
                        ),
                    },
                )
            }
        }

        /// Compare supply before and after an operation: `before + minted - burned == after`.
        pub fn check_supply(
            &self,
            before: Option<u128>,
            minted: u128,
            burned: u128,
            after: Option<u128>,
        ) -> ModelCheck {
            let kind = CheckKind::SupplyConservation;
            if !self.supply_conserved {
                return unavailable(kind, "supply conservation is not declared");
            }
            let (Some(before), Some(after)) = (before, after) else {
                return unavailable(
                    kind,
                    "supply was not observed on both sides of the operation",
                );
            };
            match before
                .checked_add(minted)
                .and_then(|sum| sum.checked_sub(burned))
            {
                Some(expected) => compare(kind, "supply", expected, after),
                None => check(
                    kind,
                    CheckOutcome::Violated {
                        detail: format!(
                            "burned {burned} exceeds supply {before} plus minted {minted}"
                        ),
                    },
                ),
            }
        }

        /// Compare an observed `amount * numerator / denominator` with the declared rounding.
        pub fn check_ratio(
            &self,
            amount: u128,
            numerator: u128,
            denominator: u128,
            observed: Option<u128>,
        ) -> ModelCheck {
            let kind = CheckKind::Rounding;
            let Some(rounding) = self.rounding else {
                return unavailable(kind, "no rounding rule is declared");
            };
            let Some(observed) = observed else {
                return unavailable(kind, "the result was not observed");
            };
            match mul_div(amount, numerator, denominator, rounding) {
                Ok(expected) => compare(kind, "ratio", expected, observed),
                Err(_) => unavailable(kind, "the expected value is not representable"),
            }
        }

        /// Compare an observed decimal conversion with the declared rounding.
        pub fn check_conversion(
            &self,
            amount: u128,
            from: u8,
            to: u8,
            observed: Option<u128>,
        ) -> ModelCheck {
            let kind = CheckKind::Rounding;
            let Some(rounding) = self.rounding else {
                return unavailable(kind, "no rounding rule is declared");
            };
            let Some(observed) = observed else {
                return unavailable(kind, "the result was not observed");
            };
            match convert_decimals(amount, from, to, rounding) {
                Ok(expected) => compare(kind, "conversion", expected, observed),
                Err(_) => unavailable(kind, "the expected value is not representable"),
            }
        }

        /// Compare an observed fee with the declared fee rule.
        pub fn check_fee(&self, amount: u128, observed: Option<u128>) -> ModelCheck {
            let kind = CheckKind::Fee;
            let Some(observed) = observed else {
                return unavailable(kind, "the fee was not observed");
            };
            match self.expected_fee(amount) {
                Ok(Some(expected)) => compare(kind, "fee", expected, observed),
                Ok(None) => unavailable(kind, "no fee rule is declared"),
                Err(_) => unavailable(kind, "the expected value is not representable"),
            }
        }
    }

    /// Synthetic example declarations used as controls. They state assumptions for owned
    /// fixtures and certify no program.
    pub mod examples {
        use super::*;

        fn synthetic(id: &str) -> EconomicModelDeclaration {
            EconomicModelDeclaration {
                model_id: id.into(),
                version: "1".into(),
                origin: ModelOrigin::Synthetic,
                assets: vec![AssetDeclaration {
                    asset: "USD".into(),
                    decimals: 6,
                }],
                accounting: None,
                supply_conserved: false,
                rounding: None,
                fee: None,
            }
        }

        /// Matches [`super::super::accounting::ReserveLedger`]: a withdrawal fee rounded up,
        /// retained in the vault, with exact reconciliation.
        pub fn reserve_ledger(withdraw_fee_bps: u16) -> EconomicModelDeclaration {
            EconomicModelDeclaration {
                accounting: Some(AccountingDeclaration {
                    allow_surplus: true,
                }),
                fee: Some(FeeDeclaration {
                    basis_points: withdraw_fee_bps,
                    maximum: u128::MAX,
                    rounding: Rounding::Up,
                }),
                ..synthetic("synthetic-reserve-ledger")
            }
        }

        /// Matches [`super::super::accounting::ShareVault`]: floor rounding and conserved share
        /// supply.
        pub fn share_vault() -> EconomicModelDeclaration {
            EconomicModelDeclaration {
                supply_conserved: true,
                rounding: Some(Rounding::Down),
                accounting: Some(AccountingDeclaration {
                    allow_surplus: true,
                }),
                ..synthetic("synthetic-share-vault")
            }
        }
    }
}

#[cfg(test)]
mod accounting_tests {
    use super::accounting::*;

    #[test]
    fn mul_div_is_exact_across_the_128_bit_boundary_and_rounds_as_stated() {
        // 7 / 2 = 3.5
        assert_eq!(mul_div(7, 1, 2, Rounding::Down), Ok(3));
        assert_eq!(mul_div(7, 1, 2, Rounding::Up), Ok(4));
        assert_eq!(mul_div(7, 1, 2, Rounding::Nearest), Ok(4));
        assert_eq!(mul_div(5, 1, 3, Rounding::Nearest), Ok(2));
        assert_eq!(mul_div(4, 1, 3, Rounding::Nearest), Ok(1));
        // Exact results never round.
        for r in [Rounding::Down, Rounding::Up, Rounding::Nearest] {
            assert_eq!(mul_div(12, 5, 6, r), Ok(10));
        }
        // The product exceeds 128 bits but the quotient fits.
        assert_eq!(
            mul_div(u128::MAX, u128::MAX, u128::MAX, Rounding::Down),
            Ok(u128::MAX)
        );
        assert_eq!(mul_div(u128::MAX, 2, 4, Rounding::Down), Ok(u128::MAX / 2));
        assert_eq!(
            mul_div(u128::MAX, 2, 4, Rounding::Up),
            Ok(u128::MAX / 2 + 1)
        );
        // The quotient does not fit.
        assert_eq!(
            mul_div(u128::MAX, 2, 1, Rounding::Down),
            Err(AccountingError::Overflow)
        );
        assert_eq!(
            mul_div(1, 1, 0, Rounding::Down),
            Err(AccountingError::DivisionByZero)
        );
        // Rounding up the largest quotient overflows instead of wrapping.
        assert_eq!(mul_div(u128::MAX, 1, 1, Rounding::Up), Ok(u128::MAX));
        assert_eq!(
            mul_div(u128::MAX, u128::MAX - 1, u128::MAX - 2, Rounding::Up),
            Err(AccountingError::Overflow)
        );
    }

    #[test]
    fn reserve_ledger_reconciles_exactly_through_deposit_withdraw_settle_fees_and_donation() {
        let mut l = ReserveLedger::new(30).unwrap();
        l.deposit("alice", 9_750).unwrap();
        l.deposit("bob", 757).unwrap();
        assert_eq!(
            l.reconcile(),
            Reconciliation {
                assets: 10_507,
                liabilities: 10_507,
                protocol_fees: 0,
                surplus: 0
            }
        );
        // 30 bps of 5_000 is exactly 15.
        assert_eq!(l.withdraw("alice", 5_000), Ok((4_985, 15)));
        let r = l.reconcile();
        assert_eq!(
            (r.assets, r.liabilities, r.protocol_fees, r.surplus),
            (5_522, 5_507, 15, 0)
        );
        // 30 bps of 1 rounds up to 1: the whole unit is fee and the payout is zero.
        assert_eq!(l.withdraw("bob", 1), Ok((0, 1)));
        l.settle("alice", "bob", 1_000).unwrap();
        assert_eq!(
            (l.liability_of("alice"), l.liability_of("bob")),
            (3_750, 1_756)
        );
        l.collect_fees(16).unwrap();
        l.donate(487);
        let r = l.reconcile();
        assert_eq!(
            (r.assets, r.liabilities, r.protocol_fees, r.surplus),
            (5_993, 5_506, 0, 487)
        );
    }

    #[test]
    fn reserve_ledger_denies_overdraws_and_exposes_gross_crediting_as_insolvency() {
        let mut l = ReserveLedger::new(0).unwrap();
        l.deposit("alice", 100).unwrap();
        let before = l.clone();
        assert!(matches!(
            l.withdraw("alice", 101),
            Err(AccountingError::Insufficient { .. })
        ));
        assert!(matches!(
            l.settle("bob", "alice", 1),
            Err(AccountingError::Insufficient { .. })
        ));
        assert!(matches!(
            l.collect_fees(1),
            Err(AccountingError::Insufficient { .. })
        ));
        assert_eq!(l, before);
        assert!(ReserveLedger::new(10_001).is_err());
        // Crediting the nominal 100 when only 98 reached the vault leaves a shortfall of exactly 2.
        let mut gross = ReserveLedger::new(0).unwrap();
        gross.deposit("alice", 100).unwrap();
        assert_eq!(gross.reconcile().surplus, 0);
        assert_eq!(gross.reconcile_against(98).surplus, -2);
    }
}

#[cfg(test)]
mod numeric_tests {
    use super::accounting::*;

    #[test]
    fn transfer_fee_rounds_up_caps_and_handles_zero_and_extremes() {
        // ceil(1 * 1 / 10_000) = 1, so a one-unit transfer at 1 bp still pays one.
        assert_eq!(transfer_fee(1, 1, u64::MAX), 1);
        assert_eq!(transfer_fee(9_999, 1, u64::MAX), 1);
        assert_eq!(transfer_fee(10_000, 1, u64::MAX), 1);
        assert_eq!(transfer_fee(10_001, 1, u64::MAX), 2);
        assert_eq!(transfer_fee(777, 250, u64::MAX), 20);
        assert_eq!(transfer_fee(1_000_000, 250, 10_000), 10_000);
        assert_eq!(transfer_fee(0, 250, 10), 0);
        assert_eq!(transfer_fee(500, 0, 10), 0);
        assert_eq!(transfer_fee(500, 10_000, u64::MAX), 500);
        // The cap binds and the 128-bit path holds at u64::MAX.
        assert_eq!(transfer_fee(u64::MAX, 100, 7), 7);
        assert_eq!(
            u128::from(transfer_fee(u64::MAX, 100, u64::MAX)),
            mul_div(u128::from(u64::MAX), 100, 10_000, Rounding::Up).unwrap()
        );
    }

    #[test]
    fn format_units_and_scaled_display_are_exact_decimal_strings() {
        assert_eq!(format_units(0, 6), "0");
        assert_eq!(format_units(1, 6), "0.000001");
        assert_eq!(format_units(1_500_000, 6), "1.5");
        assert_eq!(format_units(123, 0), "123");
        assert_eq!(format_units(u128::MAX, 0), u128::MAX.to_string());
        // Multiplier 3/2: truncation toward zero at each half boundary.
        let shown = |raw| scaled_display(raw, 3, 2, 6).unwrap();
        assert_eq!(shown(1), "0.000001");
        assert_eq!(shown(2), "0.000003");
        assert_eq!(shown(3), "0.000004");
        assert_eq!(shown(5), "0.000007");
        assert_eq!(shown(333_333), "0.499999");
        // Exact where an f64 display is not: u64::MAX * 3 / 2 truncated is 27670116110564327422.
        assert_eq!(shown(u64::MAX), "27670116110564.327422");
        assert_eq!(
            scaled_display(1, 1, 0, 6),
            Err(AccountingError::DivisionByZero)
        );
    }

    #[test]
    fn decimal_conversion_is_exact_upward_and_rounds_as_stated_downward() {
        assert_eq!(
            convert_decimals(1_234_567, 6, 9, Rounding::Down),
            Ok(1_234_567_000)
        );
        // 9 -> 6: 1_234_567_500 / 1000 = 1_234_567.5
        assert_eq!(
            convert_decimals(1_234_567_500, 9, 6, Rounding::Down),
            Ok(1_234_567)
        );
        assert_eq!(
            convert_decimals(1_234_567_500, 9, 6, Rounding::Up),
            Ok(1_234_568)
        );
        assert_eq!(
            convert_decimals(1_234_567_500, 9, 6, Rounding::Nearest),
            Ok(1_234_568)
        );
        assert_eq!(
            convert_decimals(1_234_567_499, 9, 6, Rounding::Nearest),
            Ok(1_234_567)
        );
        assert_eq!(convert_decimals(5, 6, 6, Rounding::Up), Ok(5));
        assert_eq!(
            convert_decimals(1, 0, 38, Rounding::Down),
            Ok(10u128.pow(38))
        );
        assert_eq!(
            convert_decimals(u128::MAX, 0, 1, Rounding::Down),
            Err(AccountingError::Overflow)
        );
        assert!(convert_decimals(1, 0, 39, Rounding::Down).is_err());
        // A down-then-up round trip never gains value.
        for x in [0u128, 1, 999, 1_000, 1_001, 123_456_789] {
            let down = convert_decimals(x, 9, 6, Rounding::Down).unwrap();
            assert!(convert_decimals(down, 6, 9, Rounding::Down).unwrap() <= x);
        }
    }
}

#[cfg(test)]
mod share_tests {
    use super::accounting::*;

    #[test]
    fn deposit_and_redeem_round_in_the_vaults_favor_and_never_lower_the_share_price() {
        for (va, vs) in [(0u128, 0u128), (1_000, 1_000), (1, 1_000_000)] {
            for (assets, shares) in [
                (0u128, 0u128),
                (1, 1),
                (10_000, 1),
                (29_999, 2),
                (1_000_003, 999_983),
            ] {
                let mut v = ShareVault::new(va, vs);
                v.donate(assets);
                if shares > 0 {
                    // Create the starting state by a first deposit that mints `shares`.
                    v = ShareVault::new(va, vs);
                    v.deposit(shares).unwrap();
                    v.donate(assets - shares.min(assets));
                }
                for x in [1u128, 2, 3, 7, 999, 10_000, 123_457] {
                    let mut w = v.clone();
                    let (a0, s0) = (w.assets() + va, w.shares() + vs);
                    let minted = match w.deposit(x) {
                        Ok(m) => m,
                        Err(AccountingError::ZeroShares) => continue,
                        Err(e) => panic!("{e}"),
                    };
                    // Price per share (assets + va) / (shares + vs) never falls on a deposit.
                    let (a1, s1) = (w.assets() + va, w.shares() + vs);
                    assert!(
                        a1 * s0 >= a0 * s1,
                        "price fell: {va} {vs} {assets} {shares} {x}"
                    );
                    // Redeeming the minted shares never returns more than was paid.
                    let back = w.clone().redeem(minted).unwrap_or(0);
                    assert!(back <= x, "round trip gained: {back} > {x}");
                }
            }
        }
    }

    #[test]
    fn previews_round_in_the_stated_directions_and_zero_conversions_are_rejected() {
        let mut v = ShareVault::new(0, 0);
        assert_eq!(v.deposit(10), Ok(10));
        v.donate(5); // 15 assets for 10 shares
        assert_eq!(v.preview_deposit(7), Ok(4)); // floor(7 * 10 / 15) = 4
        assert_eq!(v.preview_redeem(3), Ok(4)); // floor(3 * 15 / 10) = 4
        assert_eq!(v.preview_withdraw(4), Ok(3)); // ceil(4 * 10 / 15) = 3
        assert_eq!(v.preview_withdraw(15), Ok(10));
        // A deposit worth less than one share is refused and nothing changes.
        let before = v.clone();
        assert_eq!(v.deposit(1), Err(AccountingError::ZeroShares));
        assert_eq!(v, before);
        assert!(matches!(
            v.redeem(11),
            Err(AccountingError::Insufficient { .. })
        ));
        assert_eq!(v, before);
        // Redeeming shares worth nothing is refused.
        let mut tiny = ShareVault::new(0, 0);
        tiny.deposit(10).unwrap();
        tiny.redeem(10).unwrap();
        assert_eq!((tiny.assets(), tiny.shares()), (0, 0));
    }

    #[test]
    fn first_depositor_donation_attack_is_exact_without_offsets_and_bounded_with_them() {
        // No offsets: the attacker's 1 share plus a 9_999 donation makes the price 10_000 per share.
        let mut v = ShareVault::new(0, 0);
        assert_eq!(v.deposit(1), Ok(1));
        v.donate(9_999);
        assert_eq!(v.clone().deposit(9_999), Err(AccountingError::ZeroShares));
        // A victim who deposits 19_999 gets one share and the rounding transfers value.
        assert_eq!(v.deposit(19_999), Ok(1));
        let attacker = v.redeem(1).unwrap();
        let victim = v.redeem(1).unwrap();
        assert_eq!((attacker, victim), (14_999, 15_000));
        assert_eq!(19_999 - victim, 4_999, "victim loss");
        assert_eq!(
            attacker - 10_000,
            4_999,
            "attacker profit equals the victim's loss"
        );

        // Virtual offsets of 1_000 bound the same attack: the victim loses 3 and the attacker loses 9_990.
        let mut safe = ShareVault::new(1_000, 1_000);
        assert_eq!(safe.deposit(1), Ok(1));
        safe.donate(9_999);
        assert_eq!(safe.deposit(19_999), Ok(1_819));
        let attacker = safe.redeem(1).unwrap();
        let victim = safe.redeem(1_819).unwrap();
        assert_eq!((attacker, victim), (10, 19_996));
        assert_eq!(19_999 - victim, 3);
        assert_eq!(10_000 - attacker, 9_990);
    }
}

#[cfg(test)]
mod collateral_tests {
    use super::accounting::*;

    fn params(price: u128, ltv: u16, thr: u16, bonus: u16, fee_bps: u16) -> AssetParams {
        AssetParams {
            price,
            ltv_bps: ltv,
            liquidation_threshold_bps: thr,
            liquidation_bonus_bps: bonus,
            transfer_fee_bps: fee_bps,
            transfer_fee_max: u64::MAX,
        }
    }

    fn pool() -> CollateralPool {
        CollateralPool::new([
            ("AAA".to_string(), params(2, 7_500, 8_000, 500, 100)),
            ("BBB".to_string(), params(1, 5_000, 6_000, 800, 0)),
        ])
    }

    fn assert_reconciled(p: &CollateralPool, label: &str) {
        for r in p.reconcile() {
            assert_eq!(r.difference, 0, "{label}: {r:?}");
        }
    }

    #[test]
    fn collateral_lifecycle_reconciles_exactly_per_asset_with_a_fee_bearing_asset() {
        let mut p = pool();
        assert_eq!(p.supply_liquidity("BBB", 1_000_000), Ok(1_000_000));
        // 10_000 AAA sent pays 1% (100) and credits 9_900.
        assert_eq!(p.deposit_collateral("p1", "AAA", 10_000), Ok(9_900));
        assert_reconciled(&p, "deposit");
        // Value 9_900 * 2 = 19_800. Capacity is 75% = 14_850. One more unit is refused.
        assert_eq!(p.borrow_limit_and_debt("p1"), Ok((14_850, 0)));
        assert_eq!(
            p.borrow("p1", "BBB", 14_851),
            Err(AccountingError::Unhealthy)
        );
        assert_eq!(p.debt_of("p1", "BBB"), 0);
        assert_eq!(p.borrow("p1", "BBB", 14_850), Ok(()));
        assert_reconciled(&p, "borrow");
        assert_eq!(p.cash("BBB"), 985_150);
        // Collateral cannot leave while it backs the debt, even by one unit.
        assert_eq!(
            p.withdraw_collateral("p1", "AAA", 1),
            Err(AccountingError::Unhealthy)
        );
        assert_reconciled(&p, "denied withdrawal");
        // Not liquidatable at the declared price: 80% of 19_800 = 15_840 >= 14_850.
        assert_eq!(p.is_liquidatable("p1"), Ok(false));
        assert_eq!(
            p.liquidate("p1", "BBB", 1_000, "AAA"),
            Err(AccountingError::NotLiquidatable)
        );
        // The AAA price falls to 1: threshold 80% of 9_900 = 7_920 < 14_850.
        p.set_price("AAA", 1).unwrap();
        assert_eq!(p.is_liquidatable("p1"), Ok(true));
        // Repay 5_000 BBB. The seized asset's 500 bps bonus gives ceil(5_000 * 10_500 / 10_000) =
        // 5_250 AAA at price 1.
        assert_eq!(p.liquidate("p1", "BBB", 5_000, "AAA"), Ok((5_000, 5_250)));
        assert_reconciled(&p, "liquidation");
        assert_eq!(
            (p.debt_of("p1", "BBB"), p.collateral_of("p1", "AAA")),
            (9_850, 4_650)
        );
        // Overpaying the remaining debt is refused with no change.
        let before = p.clone();
        assert!(p.repay("p1", "BBB", 9_851).is_err());
        assert_eq!(p, before);
        assert_eq!(p.repay("p1", "BBB", 9_850), Ok(9_850));
        assert_eq!(p.debt_of("p1", "BBB"), 0);
        assert_reconciled(&p, "repaid");
        // With the debt gone the remaining collateral can leave.
        assert_eq!(p.withdraw_collateral("p1", "AAA", 4_650), Ok(()));
        assert_reconciled(&p, "withdrawn");
        assert_eq!(p.cash("AAA"), 0);
    }

    #[test]
    fn collateral_errors_leave_the_pool_unchanged() {
        let mut p = pool();
        p.supply_liquidity("BBB", 100).unwrap();
        p.deposit_collateral("p1", "AAA", 1_000).unwrap();
        let before = p.clone();
        assert!(matches!(
            p.borrow("p1", "BBB", 101),
            Err(AccountingError::Insufficient { .. })
        ));
        assert!(matches!(
            p.borrow("nobody", "BBB", 1),
            Err(AccountingError::Unknown(_))
        ));
        assert!(matches!(
            p.borrow("p1", "CCC", 1),
            Err(AccountingError::Unknown(_))
        ));
        assert!(matches!(
            p.withdraw_collateral("p1", "AAA", 10_000),
            Err(AccountingError::Insufficient { .. })
        ));
        assert!(p.set_price("AAA", 0).is_err());
        assert_eq!(p, before);
    }
}

#[cfg(test)]
mod economic_tests {
    use super::accounting::{ReserveLedger, Rounding, ShareVault};
    use super::economic::examples::{reserve_ledger, share_vault};
    use super::economic::*;

    fn violated(check: &ModelCheck) -> bool {
        matches!(check.outcome, CheckOutcome::Violated { .. })
    }

    #[test]
    fn synthetic_declarations_are_valid_controls_only() {
        for declaration in [reserve_ledger(250), share_vault()] {
            assert_eq!(declaration.validate(), Ok(()));
            assert_eq!(declaration.assurance(), Assurance::SyntheticControlOnly);
        }
    }

    #[test]
    fn customer_assurance_stays_blocked_until_a_model_is_supplied() {
        let mut declaration = EconomicModelDeclaration::awaiting_customer_model("acme", "1");
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::CustomerModelNotSupplied)
        );
        assert!(matches!(declaration.assurance(), Assurance::Blocked { .. }));
        // Rules alone do not supply a model.
        declaration.rounding = Some(Rounding::Down);
        assert!(matches!(declaration.assurance(), Assurance::Blocked { .. }));
        declaration.origin = ModelOrigin::CustomerSupplied {
            source_ref: Some("  ".into()),
        };
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::CustomerModelNotSupplied)
        );
        declaration.origin = ModelOrigin::CustomerSupplied {
            source_ref: Some("customer-model-doc-7".into()),
        };
        assert_eq!(
            declaration.assurance(),
            Assurance::DeclaredFromSuppliedModel
        );
    }

    #[test]
    fn invalid_declarations_are_rejected_and_blocked() {
        let mut d = reserve_ledger(250);
        d.model_id = " ".into();
        assert_eq!(d.validate(), Err(DeclarationError::MissingIdentity));
        let mut d = reserve_ledger(250);
        d.assets.push(d.assets[0].clone());
        assert!(matches!(
            d.validate(),
            Err(DeclarationError::InvalidAsset(_))
        ));
        let mut d = reserve_ledger(250);
        d.assets[0].decimals = 39;
        assert!(matches!(
            d.validate(),
            Err(DeclarationError::InvalidAsset(_))
        ));
        assert_eq!(
            reserve_ledger(10_001).validate(),
            Err(DeclarationError::FeeAboveFull)
        );
        let mut d = reserve_ledger(250);
        d.accounting = None;
        d.fee = None;
        assert_eq!(d.validate(), Err(DeclarationError::NoRules));
        assert!(matches!(d.assurance(), Assurance::Blocked { .. }));
    }

    #[test]
    fn fee_and_accounting_agree_with_the_reserve_ledger_model() {
        let declaration = reserve_ledger(250);
        let mut ledger = ReserveLedger::new(250).unwrap();
        ledger.deposit("alice", 1_001).unwrap();
        let (payout, fee) = ledger.withdraw("alice", 1_001).unwrap();
        assert_eq!(payout + fee, 1_001);
        assert_eq!(
            declaration.check_fee(1_001, Some(fee)).outcome,
            CheckOutcome::Held
        );
        // A program that rounds the fee down is caught: 1001 * 2.5% = 25.025, up is 26.
        assert!(violated(&declaration.check_fee(1_001, Some(25))));
        assert_eq!(
            declaration
                .check_accounting(Some(ledger.reconcile()))
                .outcome,
            CheckOutcome::Held
        );
        // A vault that holds less than was credited is insolvent.
        let short = ledger.reconcile_against(0);
        let mut other = ReserveLedger::new(250).unwrap();
        other.deposit("bob", 500).unwrap();
        assert!(violated(
            &declaration.check_accounting(Some(other.reconcile_against(400)))
        ));
        assert_eq!(
            short.surplus,
            0 - i128::try_from(short.protocol_fees).unwrap()
        );
        // Surplus from a donation is allowed here and rejected when the declaration forbids it.
        other.donate(10);
        assert_eq!(
            declaration
                .check_accounting(Some(other.reconcile()))
                .outcome,
            CheckOutcome::Held
        );
        let mut strict = declaration.clone();
        strict.accounting = Some(AccountingDeclaration {
            allow_surplus: false,
        });
        assert!(violated(&strict.check_accounting(Some(other.reconcile()))));
    }

    #[test]
    fn fee_cap_and_zero_amounts() {
        let mut d = reserve_ledger(100);
        d.fee = Some(FeeDeclaration {
            basis_points: 100,
            maximum: 5,
            rounding: Rounding::Up,
        });
        assert_eq!(d.expected_fee(1_000_000), Ok(Some(5)));
        assert_eq!(d.expected_fee(0), Ok(Some(0)));
        assert_eq!(share_vault().expected_fee(10), Ok(None));
    }

    #[test]
    fn supply_and_rounding_agree_with_the_share_vault_model() {
        let declaration = share_vault();
        let mut vault = ShareVault::new(0, 0);
        let first = vault.deposit(1_000).unwrap();
        let before = vault.shares();
        let preview = vault.preview_deposit(333).unwrap();
        let minted = vault.deposit(333).unwrap();
        assert_eq!(minted, preview);
        assert_eq!(
            declaration
                .check_supply(Some(before), minted, 0, Some(vault.shares()))
                .outcome,
            CheckOutcome::Held
        );
        assert!(violated(&declaration.check_supply(
            Some(before),
            minted,
            0,
            Some(vault.shares() + 1)
        )));
        assert!(violated(&declaration.check_supply(Some(1), 0, 2, Some(0))));
        // 333 assets at the current ratio, floor rounded.
        assert_eq!(
            declaration
                .check_ratio(333, first, 1_000, Some(minted))
                .outcome,
            CheckOutcome::Held
        );
        // 333 / 7 = 47.57: floor is 47, so a ceiling-rounded 48 is a violation.
        assert_eq!(
            declaration.check_ratio(333, 1, 7, Some(47)).outcome,
            CheckOutcome::Held
        );
        assert!(violated(&declaration.check_ratio(333, 1, 7, Some(48))));
        // Conversion drops precision with the declared floor.
        assert_eq!(
            declaration.check_conversion(1_999, 6, 3, Some(1)).outcome,
            CheckOutcome::Held
        );
        assert!(violated(&declaration.check_conversion(
            1_999,
            6,
            3,
            Some(2)
        )));
    }

    #[test]
    fn missing_observations_and_undeclared_rules_are_never_held() {
        let d = share_vault();
        for check in [
            d.check_supply(None, 1, 0, Some(1)),
            d.check_supply(Some(0), 1, 0, None),
            d.check_ratio(1, 1, 2, None),
            d.check_conversion(1, 6, 3, None),
            d.check_accounting(None),
            d.check_fee(10, Some(0)),
        ] {
            assert!(
                matches!(check.outcome, CheckOutcome::Unavailable { .. }),
                "{:?}",
                check.kind
            );
        }
        let mut bare = reserve_ledger(0);
        bare.rounding = None;
        bare.supply_conserved = false;
        assert!(matches!(
            bare.check_supply(Some(1), 0, 0, Some(1)).outcome,
            CheckOutcome::Unavailable { .. }
        ));
        assert!(matches!(
            bare.check_ratio(1, 1, 1, Some(1)).outcome,
            CheckOutcome::Unavailable { .. }
        ));
        let ids: Vec<_> = [
            CheckKind::Accounting,
            CheckKind::SupplyConservation,
            CheckKind::Rounding,
            CheckKind::Fee,
        ]
        .iter()
        .map(|k| k.id())
        .collect();
        assert_eq!(ids, ["ECON-ACCT", "ECON-SUPPLY", "ECON-ROUND", "ECON-FEE"]);
    }
}
