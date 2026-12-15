//! Mint plans with Token-2022 extensions, initialized with real instructions.
//!
//! The plan only decides *which* instructions to build and in what order; every accept/reject
//! decision (valid combinations, initialization order, required account space) comes from the real
//! Token-2022 program when the instructions run.

use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::{
        BaseStateWithExtensions, ExtensionType, default_account_state, group_member_pointer,
        group_pointer, interest_bearing_mint, metadata_pointer, mint_close_authority, pausable,
        scaled_ui_amount, transfer_fee, transfer_hook,
    },
    instruction as token_ix,
    state::{AccountState, Mint},
};

use crate::{ExecError, Harness, derive_address};

/// One mint extension to initialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintExt {
    /// `TransferFeeConfig` (config and withdraw authorities are the harness payer).
    TransferFee {
        /// Fee in basis points.
        basis_points: u16,
        /// Maximum fee per transfer.
        maximum_fee: u64,
    },
    /// `TransferHook` pointing at `program_id` (hook authority is the harness payer).
    TransferHook {
        /// The hook program.
        program_id: Pubkey,
    },
    /// `DefaultAccountState`: new token accounts start frozen or initialized.
    DefaultAccountState {
        /// `true` for frozen by default.
        frozen: bool,
    },
    /// `Pausable` (pause authority is the harness payer).
    Pausable,
    /// `PermanentDelegate` with the given delegate.
    PermanentDelegate {
        /// The permanent delegate.
        delegate: Pubkey,
    },
    /// `NonTransferable`.
    NonTransferable,
    /// `MintCloseAuthority` (the harness payer).
    MintCloseAuthority,
    /// `InterestBearingConfig` with a rate in basis points (rate authority: the harness payer).
    InterestBearing {
        /// Rate in basis points.
        rate: i16,
    },
    /// `ScaledUiAmount` with multiplier `multiplier_milli / 1000` (authority: the harness payer).
    ScaledUiAmount {
        /// Multiplier in thousandths.
        multiplier_milli: u32,
    },
    /// `MetadataPointer` with an optional authority and metadata address.
    MetadataPointer {
        /// Authority that can update the metadata address.
        authority: Option<Pubkey>,
        /// Address holding the metadata.
        metadata_address: Option<Pubkey>,
    },
    /// `GroupPointer` with an optional authority and group address.
    GroupPointer {
        /// Authority that can update the group address.
        authority: Option<Pubkey>,
        /// Address holding the group.
        group_address: Option<Pubkey>,
    },
    /// `GroupMemberPointer` with an optional authority and member address.
    GroupMemberPointer {
        /// Authority that can update the member address.
        authority: Option<Pubkey>,
        /// Address holding the member.
        member_address: Option<Pubkey>,
    },
}

impl MintExt {
    /// The `ExtensionType` this adds to the mint account.
    pub fn extension_type(&self) -> ExtensionType {
        match self {
            Self::TransferFee { .. } => ExtensionType::TransferFeeConfig,
            Self::TransferHook { .. } => ExtensionType::TransferHook,
            Self::DefaultAccountState { .. } => ExtensionType::DefaultAccountState,
            Self::Pausable => ExtensionType::Pausable,
            Self::PermanentDelegate { .. } => ExtensionType::PermanentDelegate,
            Self::NonTransferable => ExtensionType::NonTransferable,
            Self::MintCloseAuthority => ExtensionType::MintCloseAuthority,
            Self::InterestBearing { .. } => ExtensionType::InterestBearingConfig,
            Self::ScaledUiAmount { .. } => ExtensionType::ScaledUiAmount,
            Self::MetadataPointer { .. } => ExtensionType::MetadataPointer,
            Self::GroupPointer { .. } => ExtensionType::GroupPointer,
            Self::GroupMemberPointer { .. } => ExtensionType::GroupMemberPointer,
        }
    }

    fn init_ix(&self, mint: &Pubkey, payer: &Pubkey) -> Result<Instruction, ExecError> {
        let token = spl_token_2022_interface::id();
        let ix = match self {
            Self::TransferFee {
                basis_points,
                maximum_fee,
            } => transfer_fee::instruction::initialize_transfer_fee_config(
                &token,
                mint,
                Some(payer),
                Some(payer),
                *basis_points,
                *maximum_fee,
            ),
            Self::TransferHook { program_id } => transfer_hook::instruction::initialize(
                &token,
                mint,
                Some(*payer),
                Some(*program_id),
            ),
            Self::DefaultAccountState { frozen } => {
                default_account_state::instruction::initialize_default_account_state(
                    &token,
                    mint,
                    if *frozen {
                        &AccountState::Frozen
                    } else {
                        &AccountState::Initialized
                    },
                )
            }
            Self::Pausable => pausable::instruction::initialize(&token, mint, payer),
            Self::PermanentDelegate { delegate } => {
                token_ix::initialize_permanent_delegate(&token, mint, delegate)
            }
            Self::NonTransferable => token_ix::initialize_non_transferable_mint(&token, mint),
            Self::MintCloseAuthority => {
                token_ix::initialize_mint_close_authority(&token, mint, Some(payer))
            }
            Self::InterestBearing { rate } => {
                interest_bearing_mint::instruction::initialize(&token, mint, Some(*payer), *rate)
            }
            Self::ScaledUiAmount { multiplier_milli } => scaled_ui_amount::instruction::initialize(
                &token,
                mint,
                Some(*payer),
                f64::from(*multiplier_milli) / 1000.0,
            ),
            Self::MetadataPointer {
                authority,
                metadata_address,
            } => metadata_pointer::instruction::initialize(
                &token,
                mint,
                *authority,
                *metadata_address,
            ),
            Self::GroupPointer {
                authority,
                group_address,
            } => group_pointer::instruction::initialize(&token, mint, *authority, *group_address),
            Self::GroupMemberPointer {
                authority,
                member_address,
            } => group_member_pointer::instruction::initialize(
                &token,
                mint,
                *authority,
                *member_address,
            ),
        };
        ix.map_err(|e| ExecError::Setup {
            step: "extension-init-ix".into(),
            detail: e.to_string(),
        })
    }
}

/// A mint to create: decimals, freeze authority and extensions (initialized in this order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintPlan {
    /// Mint decimals.
    pub decimals: u8,
    /// Whether the harness payer is the freeze authority.
    pub freeze_authority: bool,
    /// Extensions, initialized in order before `InitializeMint2`.
    pub extensions: Vec<MintExt>,
}

impl MintPlan {
    /// Plan with the payer as freeze authority and the given extensions.
    pub fn new(decimals: u8, extensions: Vec<MintExt>) -> Self {
        Self {
            decimals,
            freeze_authority: true,
            extensions,
        }
    }
}

impl Harness {
    /// Build (but do not run) the instructions that create and initialize the mint for `plan`:
    /// `CreateAccount`, each extension initializer in plan order, then `InitializeMint2`.
    pub fn mint_init_instructions(
        &self,
        label: &str,
        plan: &MintPlan,
    ) -> Result<(Pubkey, Vec<Instruction>), ExecError> {
        let mint = derive_address(&format!("mint/{label}"));
        let token = spl_token_2022_interface::id();
        let types: Vec<ExtensionType> = plan
            .extensions
            .iter()
            .map(MintExt::extension_type)
            .collect();
        let space = ExtensionType::try_calculate_account_len::<Mint>(&types).map_err(|e| {
            ExecError::Setup {
                step: "mint-size".into(),
                detail: e.to_string(),
            }
        })?;
        let payer = self.payer();
        let mut ixs = vec![solana_system_interface::instruction::create_account(
            &payer,
            &mint,
            self.rent_exempt_balance(space),
            space as u64,
            &token,
        )];
        for ext in &plan.extensions {
            ixs.push(ext.init_ix(&mint, &payer)?);
        }
        let freeze = plan.freeze_authority.then_some(&payer);
        ixs.push(
            token_ix::initialize_mint2(&token, &mint, &payer, freeze, plan.decimals).map_err(
                |e| ExecError::Setup {
                    step: "init-mint-ix".into(),
                    detail: e.to_string(),
                },
            )?,
        );
        Ok((mint, ixs))
    }

    /// Create and initialize a mint for `plan` with real instructions. A rejected combination or
    /// ordering surfaces as `ExecError::Setup` carrying the runtime's error and logs context.
    pub fn create_mint_ext(&self, label: &str, plan: &MintPlan) -> Result<Pubkey, ExecError> {
        let (mint, ixs) = self.mint_init_instructions(label, plan)?;
        for ix in &ixs {
            let rep = self.execute_logged(ix);
            if let Some(e) = rep.error {
                return Err(ExecError::Setup {
                    step: "create-mint-ext".into(),
                    detail: format!("{e}; logs: {:?}", rep.logs),
                });
            }
        }
        Ok(mint)
    }
}

/// Decoders for the freeze, default-state and pause configuration that X03 to X05 verify.
impl Harness {
    fn decode_mint<T>(
        &self,
        mint: &Pubkey,
        read: impl FnOnce(&spl_token_2022_interface::extension::StateWithExtensions<Mint>) -> T,
    ) -> Result<T, ExecError> {
        let account = self.raw_account(mint)?;
        let state =
            spl_token_2022_interface::extension::StateWithExtensions::<Mint>::unpack(&account.data)
                .map_err(|e| ExecError::Decode {
                    account: mint.to_string(),
                    detail: e.to_string(),
                })?;
        Ok(read(&state))
    }

    /// The mint's freeze authority, or `None` when the mint has none (or it was renounced).
    pub fn mint_freeze_authority(&self, mint: &Pubkey) -> Result<Option<Pubkey>, ExecError> {
        self.decode_mint(mint, |state| {
            Option::<Pubkey>::from(state.base.freeze_authority)
        })
    }

    /// The `DefaultAccountState` extension value, or `None` without the extension.
    pub fn mint_default_account_state(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<AccountState>, ExecError> {
        self.decode_mint(mint, |state| {
            state
                .get_extension::<default_account_state::DefaultAccountState>()
                .ok()
                .and_then(|extension| AccountState::try_from(extension.state).ok())
        })
    }

    /// The `Pausable` extension's pause authority. The outer `None` means no extension. The inner
    /// `None` means the authority was renounced.
    pub fn mint_pause_authority(&self, mint: &Pubkey) -> Result<Option<Option<Pubkey>>, ExecError> {
        self.decode_mint(mint, |state| {
            state
                .get_extension::<pausable::PausableConfig>()
                .ok()
                .map(|config| Option::<Pubkey>::from(config.authority))
        })
    }
}

/// Decoders for the account-lifecycle controls that X15 to X18 verify.
impl Harness {
    /// The `MintCloseAuthority` extension's authority. The outer `None` means no extension. The
    /// inner `None` means the authority was cleared.
    pub fn mint_close_authority(&self, mint: &Pubkey) -> Result<Option<Option<Pubkey>>, ExecError> {
        self.decode_mint(mint, |state| {
            state
                .get_extension::<mint_close_authority::MintCloseAuthority>()
                .ok()
                .map(|extension| Option::<Pubkey>::from(extension.close_authority))
        })
    }

    /// Lamports held by `address`, or `None` when the account no longer exists. A closed account
    /// is reported as absent whether the store removed it or left a zero-lamport husk.
    pub fn lamports_of(&self, address: &Pubkey) -> Option<u64> {
        self.raw_account(address)
            .ok()
            .map(|account| account.lamports)
            .filter(|lamports| *lamports > 0)
    }
}

/// Decoded `InterestBearingConfig` fields, with raw integer rates and timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterestBearingView {
    /// Authority that can update the rate, or `None` when fixed.
    pub rate_authority: Option<Pubkey>,
    /// Unix timestamp at initialization.
    pub initialization_timestamp: i64,
    /// Time-weighted average rate before the last update, in basis points.
    pub pre_update_average_rate: i16,
    /// Unix timestamp of the last rate update.
    pub last_update_timestamp: i64,
    /// Current rate in basis points.
    pub current_rate: i16,
}

/// Decoded `ScaledUiAmountConfig` fields. Multipliers keep their exact `f64` bit patterns.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScaledUiAmountView {
    /// Authority that can update the multiplier, or `None` when fixed.
    pub authority: Option<Pubkey>,
    /// Multiplier in force before `new_multiplier_effective_timestamp`.
    pub multiplier: f64,
    /// Unix timestamp from which `new_multiplier` applies.
    pub new_multiplier_effective_timestamp: i64,
    /// Multiplier in force from the effective timestamp.
    pub new_multiplier: f64,
}

/// Decoders and runtime conversions for the display-amount controls that X19 and X20 verify.
impl Harness {
    /// The `InterestBearingConfig` of `mint`, or `None` without the extension.
    pub fn mint_interest_config(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<InterestBearingView>, ExecError> {
        self.decode_mint(mint, |state| {
            state
                .get_extension::<interest_bearing_mint::InterestBearingConfig>()
                .ok()
                .map(|c| InterestBearingView {
                    rate_authority: Option::<Pubkey>::from(c.rate_authority),
                    initialization_timestamp: i64::from(c.initialization_timestamp),
                    pre_update_average_rate: i16::from(c.pre_update_average_rate),
                    last_update_timestamp: i64::from(c.last_update_timestamp),
                    current_rate: i16::from(c.current_rate),
                })
        })
    }

    /// The `ScaledUiAmountConfig` of `mint`, or `None` without the extension.
    pub fn mint_scaled_ui_config(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<ScaledUiAmountView>, ExecError> {
        self.decode_mint(mint, |state| {
            state
                .get_extension::<scaled_ui_amount::ScaledUiAmountConfig>()
                .ok()
                .map(|c| ScaledUiAmountView {
                    authority: Option::<Pubkey>::from(c.authority),
                    multiplier: f64::from(c.multiplier),
                    new_multiplier_effective_timestamp: i64::from(
                        c.new_multiplier_effective_timestamp,
                    ),
                    new_multiplier: f64::from(c.new_multiplier),
                })
        })
    }

    /// The runtime's `AmountToUiAmount` answer for `raw` at the current clock, read from the
    /// instruction's return data. The mint's decimals come from the mint account.
    pub fn runtime_ui_amount(&self, mint: &Pubkey, raw: u64) -> Result<String, ExecError> {
        let ix = token_ix::amount_to_ui_amount(&spl_token_2022_interface::id(), mint, raw)
            .map_err(|e| ExecError::Setup {
                step: "amount-to-ui-ix".into(),
                detail: e.to_string(),
            })?;
        let result = self.context().process_instruction(&ix);
        if !result.program_result.is_ok() {
            return Err(ExecError::Instruction(format!(
                "{:?}",
                result.program_result
            )));
        }
        String::from_utf8(result.return_data).map_err(|e| ExecError::Decode {
            account: mint.to_string(),
            detail: e.to_string(),
        })
    }

    /// The runtime's `UiAmountToAmount` answer for `ui` at the current clock.
    pub fn runtime_raw_amount(&self, mint: &Pubkey, ui: &str) -> Result<u64, ExecError> {
        let ix = token_ix::ui_amount_to_amount(&spl_token_2022_interface::id(), mint, ui).map_err(
            |e| ExecError::Setup {
                step: "ui-to-amount-ix".into(),
                detail: e.to_string(),
            },
        )?;
        let result = self.context().process_instruction(&ix);
        if !result.program_result.is_ok() {
            return Err(ExecError::Instruction(format!(
                "{:?}",
                result.program_result
            )));
        }
        let bytes: [u8; 8] =
            result
                .return_data
                .as_slice()
                .try_into()
                .map_err(|_| ExecError::Decode {
                    account: mint.to_string(),
                    detail: format!("expected 8 return bytes, got {}", result.return_data.len()),
                })?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// The interface crate's `amount_to_ui_amount` for the mint's stored configuration at an
    /// explicit timestamp, for comparison with the runtime. `None` without either extension.
    pub fn interface_ui_amount(
        &self,
        mint: &Pubkey,
        raw: u64,
        decimals: u8,
        unix_timestamp: i64,
    ) -> Result<Option<String>, ExecError> {
        self.decode_mint(mint, |state| {
            if let Ok(c) = state.get_extension::<interest_bearing_mint::InterestBearingConfig>() {
                return c.amount_to_ui_amount(raw, decimals, unix_timestamp);
            }
            state
                .get_extension::<scaled_ui_amount::ScaledUiAmountConfig>()
                .ok()
                .and_then(|c| c.amount_to_ui_amount(raw, decimals, unix_timestamp))
        })
    }
}
