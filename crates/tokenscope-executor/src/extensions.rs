//! Mint plans with Token-2022 extensions, initialized with real instructions.
//!
//! The plan only decides *which* instructions to build and in what order; every accept/reject
//! decision (valid combinations, initialization order, required account space) comes from the real
//! Token-2022 program when the instructions run.

use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::{
        BaseStateWithExtensions, ExtensionType, confidential_transfer, default_account_state,
        group_member_pointer, group_pointer, interest_bearing_mint, metadata_pointer,
        mint_close_authority, pausable, scaled_ui_amount, transfer_fee, transfer_hook,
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
    /// `ConfidentialTransferMint` with the harness payer as authority and no auditor key. This
    /// only initializes the mint configuration. It generates no proof and enables no
    /// confidential transfer.
    ConfidentialTransferMint {
        /// Whether newly configured accounts need no authority approval.
        auto_approve_new_accounts: bool,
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
            Self::ConfidentialTransferMint { .. } => ExtensionType::ConfidentialTransferMint,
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
            Self::ConfidentialTransferMint {
                auto_approve_new_accounts,
            } => confidential_transfer::instruction::initialize_mint(
                &token,
                mint,
                Some(*payer),
                *auto_approve_new_accounts,
                None,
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

/// Decoded `TokenMetadata` stored on the mint account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMetadataView {
    /// Update authority, or `None` when the metadata is immutable.
    pub update_authority: Option<Pubkey>,
    /// The mint the metadata describes.
    pub mint: Pubkey,
    /// Token name.
    pub name: String,
    /// Token symbol.
    pub symbol: String,
    /// Metadata URI.
    pub uri: String,
    /// Additional key and value pairs in insertion order.
    pub additional: Vec<(String, String)>,
}

/// Decoded `TokenGroup` stored on the mint account. Sizes are exact integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenGroupView {
    /// Update authority, or `None` when the group is immutable.
    pub update_authority: Option<Pubkey>,
    /// The mint that is the group.
    pub mint: Pubkey,
    /// Current member count.
    pub size: u64,
    /// Maximum member count.
    pub max_size: u64,
}

/// Decoded `TokenGroupMember` stored on the mint account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenGroupMemberView {
    /// The member mint.
    pub mint: Pubkey,
    /// The group mint.
    pub group: Pubkey,
    /// Sequence number assigned at membership.
    pub member_number: u64,
}

fn interface_discriminator(namespace: &str) -> [u8; 8] {
    let digest = Sha256::digest(namespace.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn borsh_string(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn read_borsh_string(data: &[u8], at: &mut usize) -> Option<String> {
    let len = u32::from_le_bytes(data.get(*at..*at + 4)?.try_into().ok()?) as usize;
    *at += 4;
    let bytes = data.get(*at..*at + len)?;
    *at += len;
    String::from_utf8(bytes.to_vec()).ok()
}

fn optional_key(bytes: &[u8]) -> Option<Pubkey> {
    let key = Pubkey::try_from(bytes).ok()?;
    (key != Pubkey::default()).then_some(key)
}

/// Offset of the first TLV entry on a mint: the base account padded to 165 bytes plus the
/// account-type byte.
const TLV_START: usize = 166;

/// Value bytes of the first TLV entry of `extension` on raw mint data.
fn tlv_value(data: &[u8], extension: ExtensionType) -> Option<&[u8]> {
    let want = u16::from(extension);
    let mut at = TLV_START;
    while at + 4 <= data.len() {
        let kind = u16::from_le_bytes(data[at..at + 2].try_into().ok()?);
        let len = u16::from_le_bytes(data[at + 2..at + 4].try_into().ok()?) as usize;
        let value = data.get(at + 4..at + 4 + len)?;
        if kind == want {
            return Some(value);
        }
        if kind == 0 {
            return None;
        }
        at += 4 + len;
    }
    None
}

/// Builders and decoders for `TokenMetadata`, `TokenGroup` and `TokenGroupMember`. The Token-2022
/// program processes these interface instructions. They are encoded here from the published
/// interface wire format, and the real program accepts or rejects every one.
impl Harness {
    fn metadata_ix(&self, namespace: &str, accounts: Vec<AccountMeta>, body: &[u8]) -> Instruction {
        let mut data = interface_discriminator(namespace).to_vec();
        data.extend_from_slice(body);
        Instruction {
            program_id: spl_token_2022_interface::id(),
            accounts,
            data,
        }
    }

    /// `TokenMetadata::Initialize` with the mint as the metadata account.
    pub fn token_metadata_initialize_ix(
        &self,
        mint: &Pubkey,
        update_authority: &Pubkey,
        mint_authority: &Pubkey,
        name: &str,
        symbol: &str,
        uri: &str,
    ) -> Instruction {
        let mut body = Vec::new();
        borsh_string(&mut body, name);
        borsh_string(&mut body, symbol);
        borsh_string(&mut body, uri);
        self.metadata_ix(
            "spl_token_metadata_interface:initialize_account",
            vec![
                AccountMeta::new(*mint, false),
                AccountMeta::new_readonly(*update_authority, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new_readonly(*mint_authority, true),
            ],
            &body,
        )
    }

    /// `TokenMetadata::UpdateField` for a built-in field: `0` name, `1` symbol, `2` URI.
    pub fn token_metadata_update_builtin_ix(
        &self,
        mint: &Pubkey,
        authority: &Pubkey,
        field: u8,
        value: &str,
    ) -> Instruction {
        let mut body = vec![field];
        borsh_string(&mut body, value);
        self.update_field_ix(mint, authority, &body)
    }

    /// `TokenMetadata::UpdateField` for a custom key in the additional metadata list.
    pub fn token_metadata_update_key_ix(
        &self,
        mint: &Pubkey,
        authority: &Pubkey,
        key: &str,
        value: &str,
    ) -> Instruction {
        let mut body = vec![3];
        borsh_string(&mut body, key);
        borsh_string(&mut body, value);
        self.update_field_ix(mint, authority, &body)
    }

    fn update_field_ix(&self, mint: &Pubkey, authority: &Pubkey, body: &[u8]) -> Instruction {
        self.metadata_ix(
            "spl_token_metadata_interface:updating_field",
            vec![
                AccountMeta::new(*mint, false),
                AccountMeta::new_readonly(*authority, true),
            ],
            body,
        )
    }

    /// `TokenMetadata::RemoveKey`.
    pub fn token_metadata_remove_key_ix(
        &self,
        mint: &Pubkey,
        authority: &Pubkey,
        key: &str,
        idempotent: bool,
    ) -> Instruction {
        let mut body = vec![u8::from(idempotent)];
        borsh_string(&mut body, key);
        self.metadata_ix(
            "spl_token_metadata_interface:remove_key_ix",
            vec![
                AccountMeta::new(*mint, false),
                AccountMeta::new_readonly(*authority, true),
            ],
            &body,
        )
    }

    /// `TokenMetadata::UpdateAuthority`. `None` makes the metadata immutable.
    pub fn token_metadata_update_authority_ix(
        &self,
        mint: &Pubkey,
        current: &Pubkey,
        new: Option<&Pubkey>,
    ) -> Instruction {
        let body = new.copied().unwrap_or_default().to_bytes();
        self.metadata_ix(
            "spl_token_metadata_interface:update_the_authority",
            vec![
                AccountMeta::new(*mint, false),
                AccountMeta::new_readonly(*current, true),
            ],
            &body,
        )
    }

    /// The `TokenMetadata` stored on `mint`, or `None` when there is none.
    pub fn mint_token_metadata(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<TokenMetadataView>, ExecError> {
        let data = self.raw_account(mint)?.data;
        let Some(v) = tlv_value(&data, ExtensionType::TokenMetadata) else {
            return Ok(None);
        };
        let decode = || -> Option<TokenMetadataView> {
            let mut at = 64;
            let name = read_borsh_string(v, &mut at)?;
            let symbol = read_borsh_string(v, &mut at)?;
            let uri = read_borsh_string(v, &mut at)?;
            let count = u32::from_le_bytes(v.get(at..at + 4)?.try_into().ok()?);
            at += 4;
            let mut additional = Vec::new();
            for _ in 0..count {
                let key = read_borsh_string(v, &mut at)?;
                let value = read_borsh_string(v, &mut at)?;
                additional.push((key, value));
            }
            Some(TokenMetadataView {
                update_authority: optional_key(v.get(..32)?),
                mint: Pubkey::try_from(v.get(32..64)?).ok()?,
                name,
                symbol,
                uri,
                additional,
            })
        };
        decode().map(Some).ok_or_else(|| ExecError::Decode {
            account: mint.to_string(),
            detail: "malformed TokenMetadata".into(),
        })
    }

    /// `TokenGroup::InitializeGroup` with the mint as the group account.
    pub fn token_group_initialize_ix(
        &self,
        mint: &Pubkey,
        mint_authority: &Pubkey,
        update_authority: Option<&Pubkey>,
        max_size: u64,
    ) -> Instruction {
        let mut body = update_authority
            .copied()
            .unwrap_or_default()
            .to_bytes()
            .to_vec();
        body.extend_from_slice(&max_size.to_le_bytes());
        self.metadata_ix(
            "spl_token_group_interface:initialize_token_group",
            vec![
                AccountMeta::new(*mint, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new_readonly(*mint_authority, true),
            ],
            &body,
        )
    }

    /// `TokenGroup::UpdateGroupMaxSize`.
    pub fn token_group_update_max_size_ix(
        &self,
        group: &Pubkey,
        update_authority: &Pubkey,
        max_size: u64,
    ) -> Instruction {
        self.metadata_ix(
            "spl_token_group_interface:update_group_max_size",
            vec![
                AccountMeta::new(*group, false),
                AccountMeta::new_readonly(*update_authority, true),
            ],
            &max_size.to_le_bytes(),
        )
    }

    /// `TokenGroup::UpdateGroupAuthority`. `None` makes the group immutable.
    pub fn token_group_update_authority_ix(
        &self,
        group: &Pubkey,
        current: &Pubkey,
        new: Option<&Pubkey>,
    ) -> Instruction {
        self.metadata_ix(
            "spl_token_group_interface:update_authority",
            vec![
                AccountMeta::new(*group, false),
                AccountMeta::new_readonly(*current, true),
            ],
            &new.copied().unwrap_or_default().to_bytes(),
        )
    }

    /// `TokenGroup::InitializeMember` with the member mint as the member account.
    pub fn token_group_initialize_member_ix(
        &self,
        member_mint: &Pubkey,
        member_mint_authority: &Pubkey,
        group: &Pubkey,
        group_update_authority: &Pubkey,
    ) -> Instruction {
        self.metadata_ix(
            "spl_token_group_interface:initialize_member",
            vec![
                AccountMeta::new(*member_mint, false),
                AccountMeta::new_readonly(*member_mint, false),
                AccountMeta::new_readonly(*member_mint_authority, true),
                AccountMeta::new(*group, false),
                AccountMeta::new_readonly(*group_update_authority, true),
            ],
            &[],
        )
    }

    /// The `TokenGroup` stored on `mint`, or `None` when there is none.
    pub fn mint_token_group(&self, mint: &Pubkey) -> Result<Option<TokenGroupView>, ExecError> {
        let data = self.raw_account(mint)?.data;
        let Some(v) = tlv_value(&data, ExtensionType::TokenGroup) else {
            return Ok(None);
        };
        let decode = || -> Option<TokenGroupView> {
            Some(TokenGroupView {
                update_authority: optional_key(v.get(..32)?),
                mint: Pubkey::try_from(v.get(32..64)?).ok()?,
                size: u64::from_le_bytes(v.get(64..72)?.try_into().ok()?),
                max_size: u64::from_le_bytes(v.get(72..80)?.try_into().ok()?),
            })
        };
        decode().map(Some).ok_or_else(|| ExecError::Decode {
            account: mint.to_string(),
            detail: "malformed TokenGroup".into(),
        })
    }

    /// The `TokenGroupMember` stored on `mint`, or `None` when there is none.
    pub fn mint_token_group_member(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<TokenGroupMemberView>, ExecError> {
        let data = self.raw_account(mint)?.data;
        let Some(v) = tlv_value(&data, ExtensionType::TokenGroupMember) else {
            return Ok(None);
        };
        let decode = || -> Option<TokenGroupMemberView> {
            Some(TokenGroupMemberView {
                mint: Pubkey::try_from(v.get(..32)?).ok()?,
                group: Pubkey::try_from(v.get(32..64)?).ok()?,
                member_number: u64::from_le_bytes(v.get(64..72)?.try_into().ok()?),
            })
        };
        decode().map(Some).ok_or_else(|| ExecError::Decode {
            account: mint.to_string(),
            detail: "malformed TokenGroupMember".into(),
        })
    }

    /// Add lamports from the payer so `address` is rent exempt at `new_len` bytes.
    pub fn top_up_rent_ix(&self, address: &Pubkey, new_len: usize) -> Instruction {
        let have = self.lamports_of(address).unwrap_or(0);
        let need = self.rent_exempt_balance(new_len).saturating_sub(have);
        solana_system_interface::instruction::transfer(&self.payer(), address, need)
    }
}

/// Public configuration of a `ConfidentialTransferMint`. Only plain configuration fields are
/// decoded. Nothing here reads, derives or recovers an encrypted amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfidentialMintView {
    /// Authority that can change the configuration and approve accounts, if any.
    pub authority: Option<Pubkey>,
    /// Whether newly configured accounts need no approval.
    pub auto_approve_new_accounts: bool,
    /// Whether an auditor ElGamal public key is set.
    pub auditor_elgamal_pubkey_set: bool,
}

/// Public configuration of a `ConfidentialTransferAccount`. Encrypted balances and the
/// decryptable balance are deliberately not decoded. The token account's `amount` is only the
/// public balance and does not include them, so the account's total amount is unobservable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfidentialAccountView {
    /// Whether the mint authority has approved the account for confidential use.
    pub approved: bool,
    /// Whether an ElGamal public key is set (non-zero bytes).
    pub elgamal_pubkey_set: bool,
    /// Whether the account accepts confidential credits.
    pub allow_confidential_credits: bool,
    /// Whether the account accepts non-confidential credits.
    pub allow_non_confidential_credits: bool,
    /// Pending confidential credits received so far.
    pub pending_balance_credit_counter: u64,
    /// Credits allowed before the pending balance must be applied.
    pub maximum_pending_balance_credit_counter: u64,
}

/// Decode a mint's `ConfidentialTransferMint` configuration. `Ok(None)` means the extension is
/// absent. `Err` means the data could not be decoded, which is not the same as absent.
pub fn confidential_mint_view(data: &[u8]) -> Result<Option<ConfidentialMintView>, String> {
    use spl_token_2022_interface::extension::StateWithExtensions;
    let state = StateWithExtensions::<Mint>::unpack(data).map_err(|e| e.to_string())?;
    // A mint with no extension area reports no types. Lookup by type alone would call that
    // "invalid data", so absence is decided from the listed types, and only a listed extension
    // that fails to decode is an error.
    let types = state.get_extension_types().map_err(|e| e.to_string())?;
    if !types.contains(&ExtensionType::ConfidentialTransferMint) {
        return Ok(None);
    }
    let config = state
        .get_extension::<confidential_transfer::ConfidentialTransferMint>()
        .map_err(|e| e.to_string())?;
    Ok(Some(ConfidentialMintView {
        authority: Option::<Pubkey>::from(config.authority),
        auto_approve_new_accounts: bool::from(config.auto_approve_new_accounts),
        auditor_elgamal_pubkey_set: config.auditor_elgamal_pubkey.get().is_some(),
    }))
}

/// Decode a token account's `ConfidentialTransferAccount` configuration. `Ok(None)` means the
/// extension is absent. `Err` means the data could not be decoded and must not be read as absent.
pub fn confidential_account_view(data: &[u8]) -> Result<Option<ConfidentialAccountView>, String> {
    use spl_token_2022_interface::{extension::StateWithExtensions, state::Account};
    let state = StateWithExtensions::<Account>::unpack(data).map_err(|e| e.to_string())?;
    let types = state.get_extension_types().map_err(|e| e.to_string())?;
    if !types.contains(&ExtensionType::ConfidentialTransferAccount) {
        return Ok(None);
    }
    let config = state
        .get_extension::<confidential_transfer::ConfidentialTransferAccount>()
        .map_err(|e| e.to_string())?;
    Ok(Some(ConfidentialAccountView {
        approved: bool::from(config.approved),
        elgamal_pubkey_set: config.elgamal_pubkey.0.iter().any(|b| *b != 0),
        allow_confidential_credits: bool::from(config.allow_confidential_credits),
        allow_non_confidential_credits: bool::from(config.allow_non_confidential_credits),
        pending_balance_credit_counter: u64::from(config.pending_balance_credit_counter),
        maximum_pending_balance_credit_counter: u64::from(
            config.maximum_pending_balance_credit_counter,
        ),
    }))
}

impl Harness {
    /// The mint's confidential-transfer configuration, or `None` without the extension.
    pub fn mint_confidential_transfer(
        &self,
        mint: &Pubkey,
    ) -> Result<Option<ConfidentialMintView>, ExecError> {
        let account = self.raw_account(mint)?;
        confidential_mint_view(&account.data).map_err(|detail| ExecError::Decode {
            account: mint.to_string(),
            detail,
        })
    }

    /// The token account's confidential-transfer configuration, or `None` without the extension.
    pub fn account_confidential_transfer(
        &self,
        account: &Pubkey,
    ) -> Result<Option<ConfidentialAccountView>, ExecError> {
        let raw = self.raw_account(account)?;
        confidential_account_view(&raw.data).map_err(|detail| ExecError::Decode {
            account: account.to_string(),
            detail,
        })
    }
}
