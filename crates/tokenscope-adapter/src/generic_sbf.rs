//! Generic Solana SBF target adapter and interactive stateful SVM session.
//!
//! Loads arbitrary compiled `.so` SBF programs into Mollusk (`tokenscope_executor::Harness`),
//! provisions Token-2022 mints, PDAs, and program/system accounts from declarative specs, and
//! observes objective account deltas (`RawSnapshot`, lamports, SPL balances, watched byte offsets,
//! and authority slots) without hardcoding protocol-specific logic.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::{MAX_SEED_LEN, MAX_SEEDS, Pubkey};
use tokenscope_executor::{
    AccountInspection, ExecError, Harness, MintExt, MintPlan, SvmSnapshot, derive_address,
    sha256_hex, token_2022_elf_sha256,
};
use tokenscope_model::{
    Action, ExecutionProvenance, MintExtension, RawSnapshot, Scenario, StepObservation, StepStatus,
};
pub use tokenscope_model::{
    ObservedPrivilegeChange, ObservedProgramInvocation, ObservedStateDelta, ObservedValueFlow,
};

use crate::{
    AdapterCapabilities, AdapterVersion, TargetAdapter,
    generic_checks::{CheckFinding, CheckSpec, evaluate_checks},
    runtime_dependency_lock_sha256,
};

/// Extra companion ELF program to load alongside the primary target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraProgramSpec {
    /// Logical label used when referencing this program in calls or PDAs.
    pub label: String,
    /// Optional explicit Base58 program ID; deterministically derived if omitted.
    #[serde(default)]
    pub program_id: Option<String>,
    /// Filesystem path to the compiled `.so` SBF ELF.
    pub elf_path: PathBuf,
}

/// Declarative Token-2022 mint provisioning specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintSetupSpec {
    /// Logical mint label referenced by token accounts.
    pub label: String,
    /// Optional address derivation seed label (defaults to `label` when `None`).
    #[serde(default)]
    pub seed_label: Option<String>,
    /// Token decimals.
    #[serde(default = "default_decimals")]
    pub decimals: u8,
    /// Optional transfer-fee basis points (Token-2022 `TransferFeeConfig`).
    #[serde(default)]
    pub transfer_fee_bp: Option<u16>,
    /// Optional transfer-fee maximum cap in base units.
    #[serde(default)]
    pub maximum_fee: Option<u64>,
    /// Enable the `Pausable` Token-2022 mint extension.
    #[serde(default)]
    pub pausable: bool,
    /// Enable the `DefaultAccountState` Token-2022 mint extension.
    #[serde(default)]
    pub default_frozen: Option<bool>,
    /// Whether the harness payer is set as the mint's freeze authority (`None` keeps freeze authority only if `default_frozen` is set).
    #[serde(default)]
    pub freeze_authority: Option<bool>,
    /// Optional label or pubkey of a `PermanentDelegate` extension.
    #[serde(default)]
    pub permanent_delegate: Option<String>,
    /// Optional label or pubkey of a `TransferHook` program (`demo-hook` compatible).
    #[serde(default)]
    pub hook_program_label: Option<String>,
}

fn default_decimals() -> u8 {
    6
}

/// Single seed component for declarative PDA resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SeedSpec {
    /// Literal UTF-8 string seed (e.g. `"escrow"`).
    Utf8 {
        /// UTF-8 seed bytes.
        value: String,
    },
    /// Raw hex-encoded seed bytes.
    Hex {
        /// Hex-encoded bytes.
        hex: String,
    },
    /// 32-byte public key of another resolved account or program label.
    Account {
        /// Account or program label already defined earlier in the spec.
        label: String,
    },
}

/// Objective byte-offset watcher for an unsigned 64-bit little-endian counter in raw account data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct U64FieldSpec {
    /// Field name recorded in state deltas (e.g. `escrow_recorded`, `total_shares`).
    pub name: String,
    /// Byte offset where the 8-byte little-endian integer starts.
    pub offset: usize,
    /// Economic classification: `liability`, `reserve`, `shares`, or `state`.
    #[serde(default = "default_field_kind")]
    pub kind: String,
    /// Optional asset label when `kind` maps to a value flow (`liability`/`reserve`/`shares`).
    #[serde(default)]
    pub asset: Option<String>,
}

fn default_field_kind() -> String {
    "state".to_string()
}

/// Declarative account setup entry for a generic SBF session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSetupSpec {
    /// Logical label (also used in call account lists).
    pub label: String,
    /// Optional explicit Base58 pubkey (deterministically derived if omitted).
    #[serde(default)]
    pub pubkey: Option<String>,
    /// Economic role (`attacker`, `user`, `depositor`, `vault`, `protocol`, `admin`, `fee_recipient`).
    #[serde(default = "default_role")]
    pub role: String,
    /// Provisioning kind: `system`, `program_owned`, `pda`, or `token`.
    #[serde(default = "default_acct_kind")]
    pub kind: String,
    /// Mint label for `token` accounts.
    #[serde(default)]
    pub mint: Option<String>,
    /// Owner label/pubkey (`system` by default for `system`, primary target for `program_owned`, authority for `token`).
    #[serde(default)]
    pub owner_label: Option<String>,
    /// For `token` accounts: create it at the owner's associated token account address
    /// (programs using `associated_token::` constraints verify the address).
    #[serde(default)]
    pub associated: bool,
    /// Initial SPL token amount minted into this `token` account.
    #[serde(default)]
    pub initial_amount: Option<u64>,
    /// Explicit lamport balance (defaults to rent-exempt minimum or funded system balance).
    #[serde(default)]
    pub lamports: Option<u64>,
    /// Account data byte length for `program_owned`/`pda` accounts.
    #[serde(default)]
    pub space: Option<usize>,
    /// Optional initial account bytes in hex (zero-padded up to `space`).
    #[serde(default)]
    pub data_hex: Option<String>,
    /// Optional PDA derivation seeds (`kind == "pda"`).
    #[serde(default)]
    pub pda_seeds: Vec<SeedSpec>,
    /// Program label whose ID derives the PDA (defaults to primary target program).
    #[serde(default)]
    pub pda_program_label: Option<String>,
    /// Generic 64-bit integer watchers inside this account's byte buffer.
    #[serde(default)]
    pub u64_fields: Vec<U64FieldSpec>,
    /// Byte offsets storing 32-byte authority pubkeys watched for unauthorized mutations.
    #[serde(default)]
    pub authority_offsets: Vec<usize>,
}

fn default_role() -> String {
    "protocol".to_string()
}

fn default_acct_kind() -> String {
    "system".to_string()
}

/// Reference to one account inside a single SBF instruction invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbfAccountMetaSpec {
    /// Resolved account or program label (or `"payer"`, `"token2022"`, `"system"`, `"target"`).
    #[serde(default)]
    pub label: String,
    /// Optional explicit Base58 pubkey override.
    #[serde(default)]
    pub pubkey: Option<String>,
    /// Whether this account signs the instruction.
    #[serde(default)]
    pub is_signer: bool,
    /// Whether this account is marked writable.
    #[serde(default)]
    pub is_writable: bool,
}

/// Generic SBF instruction invocation specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbfCallSpec {
    /// Program label (default: primary target program, `"token2022"`, `"system"`, or extra program label).
    #[serde(default)]
    pub program_label: Option<String>,
    /// Raw instruction payload bytes in hex (e.g. `01e803000000000000` for `[1, 1000u64 LE]`).
    #[serde(default)]
    pub data_hex: String,
    /// Ordered account metas passed to the instruction.
    #[serde(default)]
    pub accounts: Vec<SbfAccountMetaSpec>,
    /// Caller account label for normalized trace metadata.
    #[serde(default)]
    pub caller_label: Option<String>,
    /// Caller economic role (`attacker`, `user`, `depositor`, `admin`).
    #[serde(default)]
    pub caller_role: Option<String>,
    /// Logical entrypoint function name for normalized trace metadata.
    #[serde(default)]
    pub fn_name: Option<String>,
}

impl SbfCallSpec {
    /// The signer and writable account labels this call declares, each sorted. These are the
    /// observed top-level privileges for an invocation graph (see
    /// `tokenscope_model::invocation_graph`). A CPI's metas are not recorded anywhere.
    pub fn declared_privileges(&self) -> (Vec<String>, Vec<String>) {
        let pick = |keep: fn(&SbfAccountMetaSpec) -> bool| {
            let mut labels: Vec<String> = self
                .accounts
                .iter()
                .filter(|meta| keep(meta))
                .map(|meta| meta.label.clone())
                .collect();
            labels.sort();
            labels.dedup();
            labels
        };
        (pick(|m| m.is_signer), pick(|m| m.is_writable))
    }
}

/// Complete configuration for provisioning a [`GenericSbfSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenericSbfConfig {
    /// Target identifier.
    pub target_id: String,
    /// Optional explicit Base58 program ID (derived from `target_id` if omitted).
    #[serde(default)]
    pub program_id: Option<String>,
    /// Primary compiled `.so` SBF ELF path.
    pub elf_path: PathBuf,
    /// Companion ELF programs to load in the same Mollusk instance.
    #[serde(default)]
    pub extra_programs: Vec<ExtraProgramSpec>,
    /// Mints to provision before creating token accounts.
    #[serde(default)]
    pub mints: Vec<MintSetupSpec>,
    /// Accounts to provision and track for raw/token/field diffs.
    #[serde(default)]
    pub accounts: Vec<AccountSetupSpec>,
    /// Optional initial instructions executed after account provisioning (e.g. `init`).
    #[serde(default)]
    pub setup_calls: Vec<SbfCallSpec>,
}

fn default_one() -> usize {
    1
}

/// Normalized outcome of executing one [`SbfCallSpec`] or multi-instruction sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbfCallObservation {
    /// `"ok"` when the instruction succeeded, `"reverted"` when rejected.
    pub status: String,
    /// Error message when rejected.
    pub revert_reason: String,
    /// Compute units consumed.
    pub compute_units: u64,
    /// Runtime log lines emitted.
    pub logs: Vec<String>,
    /// Objective balance/supply/liability/reserve deltas across tracked accounts.
    pub value_flows: Vec<ObservedValueFlow>,
    /// Watched byte fields and raw data digests that changed.
    pub state_deltas: Vec<ObservedStateDelta>,
    /// Observed authority pubkey or token ownership mutations.
    pub privilege_changes: Vec<ObservedPrivilegeChange>,
    /// Optional raw SVM snapshot before execution.
    pub raw_before: RawSnapshot,
    /// Optional raw SVM snapshot after execution.
    pub raw_after: RawSnapshot,
    /// Number of top-level instructions executed in this transaction step.
    #[serde(default = "default_one")]
    pub instruction_count: usize,
    /// Top-level and CPI program invocations parsed from runtime logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<ObservedProgramInvocation>,
    /// Detected transaction or CPI privilege/atomicity violations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privilege_violations: Vec<String>,
}

/// Spec accepted by `tokenscope sbf-run` and [`GenericSbfAdapter`] for batch trace execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenericBatchSpec {
    /// Generic program + mint + account provisioning configuration.
    pub config: GenericSbfConfig,
    /// Scenario descriptor used for metadata and identification.
    #[serde(default)]
    pub scenario: Option<Scenario>,
    /// Sequence of SBF instructions to execute after `config.setup_calls`.
    #[serde(default)]
    pub calls: Vec<SbfCallSpec>,
    /// Declarative checks evaluated against the observed steps.
    #[serde(default)]
    pub checks: Vec<CheckSpec>,
}

fn validate_deployment_limits(config: &GenericSbfConfig) -> Result<(), ExecError> {
    const TOTAL_DATA_LIMIT: usize = 32 * 1024 * 1024;
    let account_limit = solana_system_interface::MAX_PERMITTED_DATA_LENGTH as usize;
    if config.accounts.len() > 256
        || config.mints.len() > 64
        || config.extra_programs.len() > 32
        || config.setup_calls.len() > 256
    {
        return Err(ExecError::Setup {
            step: "deployment-limits".into(),
            detail:
                "expected at most 256 accounts, 64 mints, 32 extra programs, and 256 setup calls"
                    .into(),
        });
    }

    let mut total = 0;
    for account in &config.accounts {
        let hex = account.data_hex.as_deref().unwrap_or("").trim();
        let data_len = hex.strip_prefix("0x").unwrap_or(hex).len().div_ceil(2);
        let size = account.space.unwrap_or_default().max(data_len);
        if size > account_limit {
            return Err(ExecError::Setup {
                step: "account-data-limit".into(),
                detail: format!(
                    "account `{}` exceeds the {account_limit}-byte limit",
                    account.label
                ),
            });
        }
        total += size;
        if total > TOTAL_DATA_LIMIT {
            return Err(ExecError::Setup {
                step: "account-data-limit".into(),
                detail: format!(
                    "account data exceeds the {TOTAL_DATA_LIMIT}-byte deployment limit"
                ),
            });
        }
        if account.kind == "pda"
            && (account.pda_seeds.len() >= MAX_SEEDS
                || account.pda_seeds.iter().any(|seed| match seed {
                    SeedSpec::Utf8 { value } => value.len() > MAX_SEED_LEN,
                    SeedSpec::Hex { hex } => {
                        let hex = hex.trim();
                        hex.strip_prefix("0x").unwrap_or(hex).len() > 2 * MAX_SEED_LEN
                    }
                    SeedSpec::Account { .. } => false,
                }))
        {
            return Err(ExecError::Setup {
                step: "pda-seed-limit".into(),
                detail: format!(
                    "PDA `{}` needs fewer than {MAX_SEEDS} seeds of at most {MAX_SEED_LEN} bytes each",
                    account.label
                ),
            });
        }
    }
    Ok(())
}

/// Persistent interactive Mollusk SVM session over arbitrary compiled SBF `.so` programs.
pub struct GenericSbfSession {
    config: GenericSbfConfig,
    harness: Harness,
    target_program_id: Pubkey,
    program_elf_sha256: BTreeMap<String, String>,
    programs: HashMap<String, Pubkey>,
    accounts: HashMap<String, Pubkey>,
    account_specs: Vec<AccountSetupSpec>,
    mint_specs: HashMap<String, MintSetupSpec>,
    snapshots: BTreeMap<u64, SvmSnapshot>,
    next_snap_id: u64,
}

pub(crate) fn decode_hex(raw: &str) -> Result<Vec<u8>, ExecError> {
    let s = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    if !s.len().is_multiple_of(2) {
        return Err(ExecError::Setup {
            step: "decode-hex".into(),
            detail: format!("odd hex length {}", s.len()),
        });
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|e| ExecError::Setup {
            step: "decode-hex".into(),
            detail: e.to_string(),
        })?;
        let byte = u8::from_str_radix(pair, 16).map_err(|e| ExecError::Setup {
            step: "decode-hex".into(),
            detail: format!("invalid hex `{pair}`: {e}"),
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_or_derive(explicit: Option<&str>, label: &str) -> Result<Pubkey, ExecError> {
    match explicit {
        Some(s) if !s.trim().is_empty() => {
            Pubkey::from_str(s.trim()).map_err(|e| ExecError::Setup {
                step: "parse-pubkey".into(),
                detail: format!("invalid pubkey `{s}` for `{label}`: {e}"),
            })
        }
        _ => Ok(derive_address(label)),
    }
}

/// Empty counterpart of `present` for an account that does not exist on the other side of a call:
/// zero lamports, zero-filled data of the same length, and a zero token balance (with zero withheld
/// fees when the present side tracks them).
fn absent_like(present: &AccountInspection) -> AccountInspection {
    AccountInspection {
        owner: present.owner,
        lamports: 0,
        executable: false,
        data: vec![0; present.data.len()],
        token: present
            .token
            .map(|t| tokenscope_executor::TokenAccountView {
                amount: 0,
                withheld: t.withheld.map(|_| 0),
                delegate: None,
                delegated_amount: 0,
                frozen: false,
                owner: t.owner,
            }),
        mint_supply: None,
        mint_paused: None,
    }
}

/// Flow kind for a token account's balance. An account that carries a confidential-transfer
/// extension has a total amount that cannot be observed, because its encrypted balances are not
/// decoded, so its public amount is reported as `balance_unobservable` rather than `balance`.
/// Data that cannot be decoded is treated the same way: only a decoded account without the
/// extension, or an absent (all-zero) side, is an ordinary balance. No proof is generated and no encrypted amount is read.
pub fn balance_flow_kind(before: &[u8], after: &[u8]) -> &'static str {
    // All-zero data is an account that does not exist on that side of the call (not yet created,
    // or closed, which zeroes it). It carries no extension, so it hides no amount. The adapter's
    // own placeholder for an absent side is zero-filled data of the same length.
    let observable = |data: &[u8]| {
        (!data.is_empty() && data.iter().all(|b| *b == 0))
            || matches!(
                tokenscope_executor::confidential_account_view(data),
                Ok(None)
            )
    };
    if observable(before) && observable(after) {
        "balance"
    } else {
        tokenscope_model::UNOBSERVABLE_BALANCE_KIND
    }
}

fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let slice = data.get(offset..offset.checked_add(8)?)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Some(u64::from_le_bytes(buf))
}

fn read_pubkey32(data: &[u8], offset: usize) -> Option<Pubkey> {
    let slice = data.get(offset..offset.checked_add(32)?)?;
    let mut buf = [0u8; 32];
    buf.copy_from_slice(slice);
    Some(Pubkey::new_from_array(buf))
}

fn unpack_token_cpi_guard(data: &[u8]) -> Option<bool> {
    use spl_token_2022_interface::{
        extension::{BaseStateWithExtensions, StateWithExtensions, cpi_guard::CpiGuard},
        state::Account as TokenAccount,
    };
    let state = StateWithExtensions::<TokenAccount>::unpack(data).ok()?;
    state
        .get_extension::<CpiGuard>()
        .ok()
        .map(|ext| bool::from(ext.lock_cpi))
}

fn unpack_token_close_authority(data: &[u8]) -> Option<Option<Pubkey>> {
    use spl_token_2022_interface::{
        extension::StateWithExtensions, state::Account as TokenAccount,
    };
    let state = StateWithExtensions::<TokenAccount>::unpack(data).ok()?;
    Some(Option::<Pubkey>::from(state.base.close_authority))
}

struct MintDecoded {
    supply: u64,
    paused: Option<bool>,
    withheld_amount: Option<u64>,
    authorities: [(&'static str, Option<Pubkey>); 8],
}

fn decode_mint_state(data: &[u8]) -> Option<MintDecoded> {
    use spl_token_2022_interface::{
        extension::{
            BaseStateWithExtensions, StateWithExtensions, group_member_pointer::GroupMemberPointer,
            group_pointer::GroupPointer, metadata_pointer::MetadataPointer,
            pausable::PausableConfig, transfer_fee::TransferFeeConfig,
        },
        state::Mint,
    };
    let state = StateWithExtensions::<Mint>::unpack(data).ok()?;
    let fee_cfg = state.get_extension::<TransferFeeConfig>().ok();
    let pausable_cfg = state.get_extension::<PausableConfig>().ok();
    let meta_ptr = state.get_extension::<MetadataPointer>().ok();
    let group_ptr = state.get_extension::<GroupPointer>().ok();
    let member_ptr = state.get_extension::<GroupMemberPointer>().ok();

    Some(MintDecoded {
        supply: state.base.supply,
        paused: pausable_cfg.map(|c| bool::from(c.paused)),
        withheld_amount: fee_cfg.map(|c| u64::from(c.withheld_amount)),
        authorities: [
            (
                "mint_authority",
                Option::<Pubkey>::from(state.base.mint_authority),
            ),
            (
                "freeze_authority",
                Option::<Pubkey>::from(state.base.freeze_authority),
            ),
            (
                "transfer_fee_config_authority",
                fee_cfg.and_then(|c| {
                    c.transfer_fee_config_authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
            (
                "withdraw_withheld_authority",
                fee_cfg.and_then(|c| {
                    c.withdraw_withheld_authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
            (
                "pausable_authority",
                pausable_cfg.and_then(|c| {
                    c.authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
            (
                "metadata_pointer_authority",
                meta_ptr.and_then(|p| {
                    p.authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
            (
                "group_pointer_authority",
                group_ptr.and_then(|p| {
                    p.authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
            (
                "group_member_pointer_authority",
                member_ptr.and_then(|p| {
                    p.authority
                        .get()
                        .map(|a| Pubkey::new_from_array(a.to_bytes()))
                }),
            ),
        ],
    })
}

impl GenericSbfSession {
    /// Provision a fresh Mollusk VM from `config`, load ELFs, create mints/accounts, and run `setup_calls`.
    pub fn deploy(config: GenericSbfConfig) -> Result<Self, ExecError> {
        Self::deploy_inner(config, None)
    }

    /// Like [`deploy`](Self::deploy), collecting the executed instruction locations of every
    /// program loaded in the session (at most `limit` unique locations). Read them with
    /// [`observed_coverage`](Self::observed_coverage).
    #[cfg(feature = "sbf-coverage")]
    pub fn deploy_observed(
        config: GenericSbfConfig,
        limit: std::num::NonZeroUsize,
    ) -> Result<Self, ExecError> {
        Self::deploy_inner(config, Some(limit))
    }

    /// The executed locations observed since deployment, or `None` when collection was not enabled.
    #[cfg(feature = "sbf-coverage")]
    pub fn observed_coverage(&self) -> Option<tokenscope_model::InstructionCoverageObservation> {
        self.harness
            .sbf_coverage()
            .map(|c| c.to_observation(tokenscope_model::evidence_view::Evidence::Unavailable))
    }

    fn deploy_inner(
        config: GenericSbfConfig,
        coverage: Option<std::num::NonZeroUsize>,
    ) -> Result<Self, ExecError> {
        validate_deployment_limits(&config)?;
        let _ = &coverage;
        #[cfg(feature = "sbf-coverage")]
        let mut h = match coverage {
            Some(limit) => {
                let stem = config.elf_path.with_extension("");
                let stem = std::path::absolute(&stem).unwrap_or(stem);
                Harness::new_with_sbf_coverage(
                    &parse_or_derive(
                        config.program_id.as_deref(),
                        &format!("program/{}", config.target_id),
                    )?,
                    &stem.to_string_lossy(),
                    limit,
                )
            }
            None => Harness::new(),
        };
        #[cfg(not(feature = "sbf-coverage"))]
        let mut h = Harness::new();
        let target_program_id = parse_or_derive(
            config.program_id.as_deref(),
            &format!("program/{}", config.target_id),
        )?;
        let elf = std::fs::read(&config.elf_path).map_err(|e| ExecError::Setup {
            step: "load-program".into(),
            detail: format!("{}: {e}", config.elf_path.display()),
        })?;
        h.load_program(&target_program_id, &elf);
        let mut program_elf_sha256 = BTreeMap::from([
            (target_program_id.to_string(), sha256_hex(&elf)),
            (
                spl_token_2022_interface::id().to_string(),
                token_2022_elf_sha256(),
            ),
        ]);
        h.load_associated_token_program();
        h.load_spl_token_program();
        h.load_memo_programs();

        let mut programs: HashMap<String, Pubkey> = HashMap::new();
        programs.insert("target".to_string(), target_program_id);
        programs.insert(config.target_id.clone(), target_program_id);
        programs.insert("token2022".to_string(), spl_token_2022_interface::id());
        programs.insert("token_legacy".to_string(), Harness::spl_token_program_id());
        programs.insert("system".to_string(), solana_system_interface::program::ID);
        programs.insert(
            "associated_token".to_string(),
            Harness::associated_token_program_id(),
        );

        for ep in &config.extra_programs {
            let pid = parse_or_derive(ep.program_id.as_deref(), &format!("program/{}", ep.label))?;
            let extra_elf = std::fs::read(&ep.elf_path).map_err(|e| ExecError::Setup {
                step: "load-extra-program".into(),
                detail: format!("{}: {e}", ep.elf_path.display()),
            })?;
            h.load_program(&pid, &extra_elf);
            program_elf_sha256.insert(pid.to_string(), sha256_hex(&extra_elf));
            programs.insert(ep.label.clone(), pid);
        }

        let mut accounts: HashMap<String, Pubkey> = HashMap::new();
        accounts.insert("payer".to_string(), h.payer());
        accounts.insert("target".to_string(), target_program_id);
        accounts.insert("token2022".to_string(), spl_token_2022_interface::id());
        accounts.insert("system".to_string(), solana_system_interface::program::ID);
        for (lbl, pid) in &programs {
            accounts.entry(lbl.clone()).or_insert(*pid);
        }

        // Pre-seed system addresses referenced by mint extensions or PDAs cleanly in two passes
        let mut mint_specs: HashMap<String, MintSetupSpec> = HashMap::new();
        for ms in &config.mints {
            let mut exts = Vec::new();
            if let Some(bp) = ms.transfer_fee_bp {
                exts.push(MintExt::TransferFee {
                    basis_points: bp,
                    maximum_fee: ms.maximum_fee.unwrap_or(u64::MAX),
                });
            }
            if ms.pausable {
                exts.push(MintExt::Pausable);
            }
            if let Some(frozen) = ms.default_frozen {
                exts.push(MintExt::DefaultAccountState { frozen });
            }
            if let Some(del_lbl) = &ms.permanent_delegate {
                let del_pk = parse_or_derive(None, &format!("account/{del_lbl}"))?;
                accounts.entry(del_lbl.clone()).or_insert(del_pk);
                exts.push(MintExt::PermanentDelegate { delegate: del_pk });
            }
            if let Some(hook_lbl) = &ms.hook_program_label {
                let hook_pid = programs
                    .get(hook_lbl)
                    .copied()
                    .ok_or_else(|| ExecError::Setup {
                        step: "mint-hook".into(),
                        detail: format!("unknown hook program label `{hook_lbl}`"),
                    })?;
                exts.push(MintExt::TransferHook {
                    program_id: hook_pid,
                });
            }
            let mut plan = MintPlan::new(ms.decimals, exts);
            plan.freeze_authority = ms
                .freeze_authority
                .unwrap_or_else(|| ms.default_frozen.is_some());
            let seed = ms.seed_label.as_deref().unwrap_or(&ms.label);
            let mint_pk = h.create_mint_ext(seed, &plan)?;
            accounts.insert(ms.label.clone(), mint_pk);
            mint_specs.insert(ms.label.clone(), ms.clone());
        }

        let mut account_specs = Vec::with_capacity(config.accounts.len());
        for acct in &config.accounts {
            let pk = match acct.kind.as_str() {
                "pda" => {
                    let pid = match acct.pda_program_label.as_deref() {
                        Some(lbl) => {
                            programs.get(lbl).copied().ok_or_else(|| ExecError::Setup {
                                step: "pda-program".into(),
                                detail: format!("unknown PDA program `{lbl}`"),
                            })?
                        }
                        None => target_program_id,
                    };
                    let mut raw_seeds: Vec<Vec<u8>> = Vec::with_capacity(acct.pda_seeds.len());
                    for seed in &acct.pda_seeds {
                        match seed {
                            SeedSpec::Utf8 { value } => raw_seeds.push(value.as_bytes().to_vec()),
                            SeedSpec::Hex { hex } => raw_seeds.push(decode_hex(hex)?),
                            SeedSpec::Account { label } => {
                                let dep = accounts.get(label).copied().ok_or_else(|| {
                                    ExecError::Setup {
                                        step: "pda-seed-account".into(),
                                        detail: format!(
                                            "PDA `{}` references `{label}` before it was defined",
                                            acct.label
                                        ),
                                    }
                                })?;
                                raw_seeds.push(dep.as_ref().to_vec());
                            }
                        }
                    }
                    let slices: Vec<&[u8]> = raw_seeds.iter().map(Vec::as_slice).collect();
                    let (pda, _) =
                        Pubkey::try_find_program_address(&slices, &pid).ok_or_else(|| {
                            ExecError::Setup {
                                step: "pda-address".into(),
                                detail: format!("no derived address for PDA `{}`", acct.label),
                            }
                        })?;
                    if acct.space.is_some() || acct.data_hex.is_some() || acct.owner_label.is_some()
                    {
                        let owner_pk = match acct.owner_label.as_deref() {
                            Some(lbl) => programs
                                .get(lbl)
                                .copied()
                                .or_else(|| accounts.get(lbl).copied())
                                .ok_or_else(|| ExecError::Setup {
                                    step: "pda-owner".into(),
                                    detail: format!(
                                        "unknown owner `{lbl}` for PDA `{}`",
                                        acct.label
                                    ),
                                })?,
                            None => pid,
                        };
                        let mut buf = match acct.data_hex.as_deref() {
                            Some(hx) => decode_hex(hx)?,
                            None => Vec::new(),
                        };
                        let target_len = acct.space.unwrap_or(buf.len());
                        if buf.len() < target_len {
                            buf.resize(target_len, 0);
                        }
                        h.set_account(&pda, &owner_pk, &buf, acct.lamports, false);
                    }
                    pda
                }
                "token" => {
                    let mint_lbl = acct.mint.as_deref().ok_or_else(|| ExecError::Setup {
                        step: "token-account".into(),
                        detail: format!("token account `{}` missing `mint`", acct.label),
                    })?;
                    let mint_pk =
                        accounts
                            .get(mint_lbl)
                            .copied()
                            .ok_or_else(|| ExecError::Setup {
                                step: "token-account".into(),
                                detail: format!("unknown mint `{mint_lbl}` for `{}`", acct.label),
                            })?;
                    let owner_pk = match acct.owner_label.as_deref() {
                        Some(lbl) => accounts
                            .get(lbl)
                            .copied()
                            .unwrap_or_else(|| derive_address(&format!("account/{lbl}"))),
                        None => h.payer(),
                    };
                    let ta_pk = if acct.associated {
                        let ata = Harness::associated_token_address(&owner_pk, &mint_pk);
                        h.create_token_account_at(&ata, &mint_pk, &owner_pk)?
                    } else {
                        h.create_token_account(&acct.label, &mint_pk, &owner_pk)?
                    };
                    if let Some(amt) = acct.initial_amount.filter(|v| *v > 0) {
                        h.mint_to(&mint_pk, &ta_pk, amt)?;
                    }
                    if let Some(ms) = mint_specs.get(mint_lbl)
                        && ms.default_frozen == Some(true)
                        && acct.role != "vault"
                    {
                        h.execute(&h.freeze_ix(&ta_pk, &mint_pk, false)?)?;
                    }
                    ta_pk
                }
                "program_owned" => {
                    let owner_pk = match acct.owner_label.as_deref() {
                        Some(lbl) => programs
                            .get(lbl)
                            .copied()
                            .or_else(|| accounts.get(lbl).copied())
                            .or_else(|| Pubkey::from_str(lbl).ok())
                            .ok_or_else(|| ExecError::Setup {
                                step: "program-owned-owner".into(),
                                detail: format!("unknown owner `{lbl}` for `{}`", acct.label),
                            })?,
                        None => target_program_id,
                    };
                    let mut buf = match acct.data_hex.as_deref() {
                        Some(hx) => decode_hex(hx)?,
                        None => Vec::new(),
                    };
                    let space = acct.space.unwrap_or(buf.len());
                    if buf.len() < space {
                        buf.resize(space, 0);
                    }
                    let pk = parse_or_derive(
                        acct.pubkey.as_deref(),
                        &format!("account/{}", acct.label),
                    )?;
                    h.set_account(&pk, &owner_pk, &buf, acct.lamports, false);
                    pk
                }
                _ => {
                    // System account (wallets, signers, attackers, depositor EOA)
                    let pk = if let Some(explicit) =
                        acct.pubkey.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        parse_or_derive(Some(explicit), &acct.label)?
                    } else {
                        accounts
                            .get(&acct.label)
                            .copied()
                            .unwrap_or_else(|| derive_address(&format!("account/{}", acct.label)))
                    };
                    let mut buf = match acct.data_hex.as_deref() {
                        Some(hx) => decode_hex(hx)?,
                        None => Vec::new(),
                    };
                    let space = acct.space.unwrap_or(buf.len());
                    if buf.len() < space {
                        buf.resize(space, 0);
                    }
                    let lam = acct.lamports.unwrap_or(1_000_000_000);
                    h.set_account(
                        &pk,
                        &solana_system_interface::program::ID,
                        &buf,
                        Some(lam),
                        false,
                    );
                    pk
                }
            };
            accounts.insert(acct.label.clone(), pk);
            account_specs.push(acct.clone());
        }

        let mut sess = Self {
            config: config.clone(),
            harness: h,
            target_program_id,
            program_elf_sha256,
            programs,
            accounts,
            account_specs,
            mint_specs,
            snapshots: BTreeMap::new(),
            next_snap_id: 1,
        };
        for setup_call in &config.setup_calls {
            let obs = sess.call(setup_call)?;
            if obs.status != "ok" {
                return Err(ExecError::Setup {
                    step: "setup-call".into(),
                    detail: format!("{}; logs={:?}", obs.revert_reason, obs.logs),
                });
            }
        }
        Ok(sess)
    }

    /// Return resolved `{ label -> Base58 address }` mapping.
    pub fn resolved_accounts(&self) -> HashMap<String, String> {
        self.accounts
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect()
    }

    /// Capture raw & decoded balances across all tracked accounts right now.
    pub fn raw_snapshot(&self) -> RawSnapshot {
        let tracked: Vec<(&str, Pubkey)> = self
            .account_specs
            .iter()
            .filter_map(|s| {
                self.accounts
                    .get(&s.label)
                    .map(|pk| (s.label.as_str(), *pk))
            })
            .collect();
        self.harness.raw_snapshot(&tracked)
    }

    /// Inspect a single account by label.
    pub fn inspect_label(&self, label: &str) -> Option<AccountInspection> {
        let pk = self.accounts.get(label)?;
        self.harness.inspect_account(pk)
    }

    /// Inspect an account, treating a zero-lamport account as nonexistent: the runtime garbage
    /// collects it, and a program that closed it (`close = ...`) left only an empty shell.
    fn live_account(&self, pk: &Pubkey) -> Option<AccountInspection> {
        self.harness
            .inspect_account(pk)
            .filter(|acct| acct.lamports > 0)
    }

    /// Capture a deterministic checkpoint identifier.
    pub fn snapshot(&mut self) -> u64 {
        let id = self.next_snap_id;
        self.next_snap_id += 1;
        self.snapshots.insert(id, self.harness.snapshot_state());
        id
    }

    /// Rewind VM accounts and clock sysvar to `snapshot_id`.
    pub fn restore(&mut self, snapshot_id: u64) -> Result<(), ExecError> {
        let snap = self
            .snapshots
            .get(&snapshot_id)
            .cloned()
            .ok_or_else(|| ExecError::Setup {
                step: "restore".into(),
                detail: format!("unknown snapshot id {snapshot_id}"),
            })?;
        self.harness.restore_state(&snap);
        Ok(())
    }

    /// Advance Mollusk clock slot and unix timestamp.
    pub fn advance_time(&mut self, slots: u64, seconds: i64) {
        self.harness.advance_clock(slots, seconds);
    }

    fn resolve_program_id(&self, label: Option<&str>) -> Result<Pubkey, ExecError> {
        match label {
            None => Ok(self.target_program_id),
            Some(l) if l.trim().is_empty() => Ok(self.target_program_id),
            Some(l) => self
                .programs
                .get(l)
                .copied()
                .or_else(|| Pubkey::from_str(l).ok())
                .ok_or_else(|| ExecError::Setup {
                    step: "resolve-program".into(),
                    detail: format!("unknown program `{l}`"),
                }),
        }
    }

    fn resolve_meta(&self, meta: &SbfAccountMetaSpec) -> Result<AccountMeta, ExecError> {
        let pk = if let Some(raw_pk) = meta.pubkey.as_deref().filter(|s| !s.trim().is_empty()) {
            Pubkey::from_str(raw_pk.trim()).map_err(|e| ExecError::Setup {
                step: "resolve-account-pubkey".into(),
                detail: format!("invalid pubkey `{raw_pk}`: {e}"),
            })?
        } else {
            self.accounts
                .get(&meta.label)
                .copied()
                .ok_or_else(|| ExecError::Setup {
                    step: "resolve-account-label".into(),
                    detail: format!("unknown account label `{}`", meta.label),
                })?
        };
        Ok(if meta.is_writable {
            AccountMeta::new(pk, meta.is_signer)
        } else {
            AccountMeta::new_readonly(pk, meta.is_signer)
        })
    }

    fn build_instruction(&self, call: &SbfCallSpec) -> Result<Instruction, ExecError> {
        let program_id = self.resolve_program_id(call.program_label.as_deref())?;
        let data = decode_hex(&call.data_hex)?;
        let mut accounts = Vec::with_capacity(call.accounts.len());
        for m in &call.accounts {
            accounts.push(self.resolve_meta(m)?);
        }
        Ok(Instruction {
            program_id,
            accounts,
            data,
        })
    }

    fn resolve_program_label(&self, pid_str: &str) -> String {
        if let Ok(pk) = Pubkey::from_str(pid_str) {
            if pk == self.target_program_id {
                return "target".to_string();
            }
            if pk == spl_token_2022_interface::id() {
                return "token2022".to_string();
            }
            if pk == Harness::spl_token_program_id() {
                return "spl_token".to_string();
            }
            if pid_str == "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr" {
                return "memo".to_string();
            }
            if pid_str == "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo" {
                return "memo_v1".to_string();
            }
            if pk == solana_system_interface::program::ID {
                return "system".to_string();
            }
            if pk == Harness::associated_token_program_id() {
                return "ata".to_string();
            }
            for ep in &self.config.extra_programs {
                if self.programs.get(&ep.label) == Some(&pk) {
                    return ep.label.clone();
                }
            }
        }
        pid_str.to_string()
    }

    /// Parse top-level and CPI program invocations from Agave/Mollusk runtime log lines.
    pub fn parse_program_invocations(&self, logs: &[String]) -> Vec<ObservedProgramInvocation> {
        let mut invocations = Vec::new();
        let mut stack: Vec<(String, usize)> = Vec::new();
        for line in logs {
            let Some(rest) = line.strip_prefix("Program ") else {
                continue;
            };
            if let Some((pid, tail)) = rest.split_once(" invoke [")
                && !pid.contains(' ')
                && let Some(depth_str) = tail.strip_suffix(']')
                && let Ok(depth) = depth_str.parse::<u32>()
            {
                let idx = invocations.len();
                invocations.push(ObservedProgramInvocation {
                    program_id: pid.to_string(),
                    program_label: self.resolve_program_label(pid),
                    depth,
                    succeeded: false,
                });
                stack.push((pid.to_string(), idx));
                continue;
            }
            if let Some(pid) = rest.strip_suffix(" success")
                && !pid.contains(' ')
            {
                if let Some(pos) = stack.iter().rposition(|(p, _)| p == pid) {
                    let (_, idx) = stack.remove(pos);
                    invocations[idx].succeeded = true;
                }
                continue;
            }
            if let Some((pid, _)) = rest
                .split_once(" failed:")
                .or_else(|| rest.split_once(" failed "))
                && !pid.contains(' ')
                && let Some(pos) = stack.iter().rposition(|(p, _)| p == pid)
            {
                let (_, idx) = stack.remove(pos);
                invocations[idx].succeeded = false;
            }
        }
        invocations
    }

    /// Execute one SBF instruction in the live SVM and capture objective before/after deltas.
    pub fn call(&mut self, call: &SbfCallSpec) -> Result<SbfCallObservation, ExecError> {
        self.call_many(std::slice::from_ref(call))
    }

    /// Execute a sequence of instructions (single instruction if len==1, atomic tx if len>1).
    pub fn call_many(&mut self, calls: &[SbfCallSpec]) -> Result<SbfCallObservation, ExecError> {
        if calls.is_empty() {
            return Err(ExecError::Setup {
                step: "call".into(),
                detail: "at least one instruction is required".into(),
            });
        }
        let mut ixs = Vec::with_capacity(calls.len());
        for c in calls {
            ixs.push(self.build_instruction(c)?);
        }
        let writable_pks: HashSet<Pubkey> = ixs
            .iter()
            .flat_map(|ix| ix.accounts.iter())
            .filter(|meta| meta.is_writable)
            .map(|meta| meta.pubkey)
            .collect();
        let caller_label = calls[0]
            .caller_label
            .clone()
            .unwrap_or_else(|| "attacker".to_string());
        let caller_role = calls[0]
            .caller_role
            .clone()
            .unwrap_or_else(|| "attacker".to_string());

        let tracked: Vec<(&str, Pubkey)> = self
            .account_specs
            .iter()
            .filter_map(|s| {
                self.accounts
                    .get(&s.label)
                    .map(|pk| (s.label.as_str(), *pk))
            })
            .collect();
        let before_ins: Vec<Option<AccountInspection>> = tracked
            .iter()
            .map(|(_, pk)| self.live_account(pk))
            .collect();
        let mut mint_labels: Vec<String> = self.mint_specs.keys().cloned().collect();
        mint_labels.sort();
        let mint_before_data: Vec<(String, Option<Vec<u8>>)> = mint_labels
            .into_iter()
            .map(|mlbl| {
                let data = self
                    .accounts
                    .get(&mlbl)
                    .and_then(|mpk| self.harness.inspect_account(mpk))
                    .map(|ins| ins.data);
                (mlbl, data)
            })
            .collect();
        let raw_before = self.harness.raw_snapshot(&tracked);

        let report = if ixs.len() == 1 {
            self.harness.execute_logged(&ixs[0])
        } else {
            self.harness.execute_transaction_logged(&ixs)
        };

        let after_ins: Vec<Option<AccountInspection>> = tracked
            .iter()
            .map(|(_, pk)| self.live_account(pk))
            .collect();
        let raw_after = self.harness.raw_snapshot(&tracked);

        let mut value_flows = Vec::new();
        let mut state_deltas = Vec::new();
        let mut privilege_changes = Vec::new();
        let mut privilege_violations = Vec::new();

        if report.error.is_some() && raw_before != raw_after {
            privilege_violations.push("failed transaction mutated raw account state".to_string());
        }

        for (idx, spec) in self.account_specs.iter().enumerate() {
            // An account the call created (or closed) is compared against an empty account of the
            // same shape, so vaults opened and closed inside one instruction still show their flows.
            let (b_owned, a_owned);
            let (b, a) = match (
                before_ins.get(idx).and_then(Option::as_ref),
                after_ins.get(idx).and_then(Option::as_ref),
            ) {
                (Some(b), Some(a)) => (b, a),
                (None, Some(a)) => {
                    b_owned = absent_like(a);
                    (&b_owned, a)
                }
                (Some(b), None) => {
                    a_owned = absent_like(b);
                    (b, &a_owned)
                }
                (None, None) => continue,
            };

            if report.error.is_none()
                && spec.label != "payer"
                && let Some(pk) = self.accounts.get(&spec.label)
                && !writable_pks.contains(pk)
                && (b.lamports, &b.owner, &b.data) != (a.lamports, &a.owner, &a.data)
            {
                privilege_violations.push(format!(
                    "readonly account `{}` mutated during transaction",
                    spec.label
                ));
            }

            if let (Some(bt), Some(at)) = (b.token, a.token) {
                let asset = spec.mint.clone().unwrap_or_else(|| "SPL_TOKEN".to_string());
                let owner_lbl = self
                    .accounts
                    .iter()
                    .find(|(_, pk)| **pk == at.owner)
                    .map(|(k, _)| k.clone())
                    .unwrap_or_else(|| {
                        spec.owner_label
                            .clone()
                            .unwrap_or_else(|| at.owner.to_string())
                    });
                value_flows.push(ObservedValueFlow {
                    asset: asset.clone(),
                    account: spec.label.clone(),
                    role: spec.role.clone(),
                    owner: owner_lbl.clone(),
                    before: i128::from(bt.amount),
                    after: i128::from(at.amount),
                    delta: i128::from(at.amount) - i128::from(bt.amount),
                    kind: balance_flow_kind(&b.data, &a.data).to_string(),
                });
                if let (Some(bw), Some(aw)) = (bt.withheld, at.withheld)
                    && bw != aw
                {
                    value_flows.push(ObservedValueFlow {
                        asset: asset.clone(),
                        account: spec.label.clone(),
                        role: "fee_recipient".to_string(),
                        owner: owner_lbl,
                        before: i128::from(bw),
                        after: i128::from(aw),
                        delta: i128::from(aw) - i128::from(bw),
                        kind: "fee".to_string(),
                    });
                }
                if bt.owner != at.owner {
                    privilege_changes.push(ObservedPrivilegeChange {
                        subject: format!("{}.owner", spec.label),
                        action: "token_owner_change".to_string(),
                        actor: caller_label.clone(),
                        actor_role: caller_role.clone(),
                        target: spec.label.clone(),
                        detail: format!("{} -> {}", bt.owner, at.owner),
                    });
                }
                if bt.delegate != at.delegate {
                    privilege_changes.push(ObservedPrivilegeChange {
                        subject: format!("{}.delegate", spec.label),
                        action: "delegate_change".to_string(),
                        actor: caller_label.clone(),
                        actor_role: caller_role.clone(),
                        target: spec.label.clone(),
                        detail: format!("{:?} -> {:?}", bt.delegate, at.delegate),
                    });
                }
                if bt.frozen != at.frozen {
                    state_deltas.push(ObservedStateDelta {
                        var_name: "frozen".to_string(),
                        contract: spec.label.clone(),
                        before: serde_json::json!(bt.frozen),
                        after: serde_json::json!(at.frozen),
                    });
                }
                let b_cpi_guard = unpack_token_cpi_guard(&b.data).unwrap_or(false);
                let a_cpi_guard = unpack_token_cpi_guard(&a.data).unwrap_or(false);
                if b_cpi_guard != a_cpi_guard {
                    state_deltas.push(ObservedStateDelta {
                        var_name: "cpi_guard".to_string(),
                        contract: spec.label.clone(),
                        before: serde_json::json!(b_cpi_guard),
                        after: serde_json::json!(a_cpi_guard),
                    });
                }
                let b_close_auth = unpack_token_close_authority(&b.data).flatten();
                let a_close_auth = unpack_token_close_authority(&a.data).flatten();
                if b_close_auth != a_close_auth {
                    privilege_changes.push(ObservedPrivilegeChange {
                        subject: format!("{}.close_authority", spec.label),
                        action: "close_authority_change".to_string(),
                        actor: caller_label.clone(),
                        actor_role: caller_role.clone(),
                        target: spec.label.clone(),
                        detail: format!("{b_close_auth:?} -> {a_close_auth:?}"),
                    });
                }
            }

            if (b.lamports != a.lamports) && spec.label != "payer" {
                value_flows.push(ObservedValueFlow {
                    asset: "SOL".to_string(),
                    account: spec.label.clone(),
                    role: spec.role.clone(),
                    owner: spec.label.clone(),
                    before: i128::from(b.lamports),
                    after: i128::from(a.lamports),
                    delta: i128::from(a.lamports) - i128::from(b.lamports),
                    kind: "balance".to_string(),
                });
            }

            let mut watched_changed = false;
            for f in &spec.u64_fields {
                if let (Some(vb), Some(va)) = (
                    read_u64_le(&b.data, f.offset),
                    read_u64_le(&a.data, f.offset),
                ) {
                    let flow_kind = f.kind.as_str();
                    if matches!(flow_kind, "liability" | "reserve" | "shares") {
                        let default_asset = self
                            .mint_specs
                            .keys()
                            .next()
                            .cloned()
                            .unwrap_or_else(|| "SPL_TOKEN".to_string());
                        value_flows.push(ObservedValueFlow {
                            asset: f.asset.clone().unwrap_or(default_asset),
                            account: spec.label.clone(),
                            role: spec.role.clone(),
                            owner: spec.label.clone(),
                            before: i128::from(vb),
                            after: i128::from(va),
                            delta: i128::from(va) - i128::from(vb),
                            kind: flow_kind.to_string(),
                        });
                    }
                    if vb != va {
                        watched_changed = true;
                        state_deltas.push(ObservedStateDelta {
                            var_name: f.name.clone(),
                            contract: spec.label.clone(),
                            before: serde_json::json!(vb),
                            after: serde_json::json!(va),
                        });
                    }
                }
            }

            for &off in &spec.authority_offsets {
                if let (Some(pb), Some(pa)) =
                    (read_pubkey32(&b.data, off), read_pubkey32(&a.data, off))
                    && pb != pa
                {
                    watched_changed = true;
                    privilege_changes.push(ObservedPrivilegeChange {
                        subject: format!("{}@{}", spec.label, off),
                        action: "authority_change".to_string(),
                        actor: caller_label.clone(),
                        actor_role: caller_role.clone(),
                        target: spec.label.clone(),
                        detail: format!("{pb} -> {pa}"),
                    });
                }
            }

            if b.data != a.data && !watched_changed {
                state_deltas.push(ObservedStateDelta {
                    var_name: "raw_data_digest".to_string(),
                    contract: spec.label.clone(),
                    before: serde_json::json!(sha256_hex(&b.data)),
                    after: serde_json::json!(sha256_hex(&a.data)),
                });
            }
        }

        // Track mint supply, pause state, withheld fees, and authority transitions across configured mints
        for (mlbl, before_bytes_opt) in &mint_before_data {
            if let Some(before_bytes) = before_bytes_opt
                && let Some(mpk) = self.accounts.get(mlbl)
                && let Some(after_ins) = self.harness.inspect_account(mpk)
                && let (Some(mb), Some(ma)) = (
                    decode_mint_state(before_bytes),
                    decode_mint_state(&after_ins.data),
                )
            {
                if mb.supply != ma.supply {
                    value_flows.push(ObservedValueFlow {
                        asset: mlbl.clone(),
                        account: mlbl.clone(),
                        role: "protocol".to_string(),
                        owner: mlbl.clone(),
                        before: i128::from(mb.supply),
                        after: i128::from(ma.supply),
                        delta: i128::from(ma.supply) - i128::from(mb.supply),
                        kind: "supply".to_string(),
                    });
                }
                if mb.paused != ma.paused
                    && let (Some(pb), Some(pa)) = (mb.paused, ma.paused)
                {
                    state_deltas.push(ObservedStateDelta {
                        var_name: "mint_paused".to_string(),
                        contract: mlbl.clone(),
                        before: serde_json::json!(pb),
                        after: serde_json::json!(pa),
                    });
                }
                if let (Some(wb), Some(wa)) = (mb.withheld_amount, ma.withheld_amount)
                    && wb != wa
                {
                    value_flows.push(ObservedValueFlow {
                        asset: mlbl.clone(),
                        account: mlbl.clone(),
                        role: "protocol".to_string(),
                        owner: mlbl.clone(),
                        before: i128::from(wb),
                        after: i128::from(wa),
                        delta: i128::from(wa) - i128::from(wb),
                        kind: "withheld".to_string(),
                    });
                }
                for ((slot, before_auth), (_, after_auth)) in
                    mb.authorities.iter().zip(ma.authorities.iter())
                {
                    if before_auth != after_auth {
                        privilege_changes.push(ObservedPrivilegeChange {
                            subject: format!("{mlbl}.{slot}"),
                            action: "mint_authority_change".to_string(),
                            actor: caller_label.clone(),
                            actor_role: caller_role.clone(),
                            target: mlbl.clone(),
                            detail: format!("{before_auth:?} -> {after_auth:?}"),
                        });
                    }
                }
            }
        }

        let invocations = self.parse_program_invocations(&report.logs);

        Ok(SbfCallObservation {
            status: if report.error.is_none() {
                "ok".to_string()
            } else {
                "reverted".to_string()
            },
            revert_reason: report.error.unwrap_or_default(),
            compute_units: report.compute_units,
            logs: report.logs,
            value_flows,
            state_deltas,
            privilege_changes,
            raw_before,
            raw_after,
            instruction_count: ixs.len(),
            invocations,
            privilege_violations,
        })
    }

    /// Return the underlying [`GenericSbfConfig`].
    pub fn config(&self) -> &GenericSbfConfig {
        &self.config
    }
}

/// Interactive stdio JSON-RPC request packet accepted by `tokenscope sbf-session`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SbfRpcRequest {
    /// Provision or reset the SVM session from `config`.
    Deploy {
        /// Request ID echoed in response.
        id: u64,
        /// Full provisioning spec.
        config: GenericSbfConfig,
    },
    /// Execute one SBF instruction (or atomic sequence if `calls` provided).
    Call {
        /// Request ID echoed in response.
        id: u64,
        /// Single call payload.
        call: Option<SbfCallSpec>,
        /// Multi-instruction atomic transaction payload.
        #[serde(default)]
        calls: Vec<SbfCallSpec>,
    },
    /// Read raw/decoded account state by label.
    ReadAccount {
        /// Request ID echoed in response.
        id: u64,
        /// Account label.
        label: String,
    },
    /// Advance slot and clock timestamp.
    AdvanceTime {
        /// Request ID echoed in response.
        id: u64,
        /// Slots to warp ahead.
        #[serde(default = "default_one_u64")]
        blocks: u64,
        /// Seconds to add to `clock.unix_timestamp`.
        #[serde(default)]
        seconds: i64,
    },
    /// Capture deterministic SVM checkpoint.
    Snapshot {
        /// Request ID echoed in response.
        id: u64,
    },
    /// Restore previously captured checkpoint.
    Restore {
        /// Request ID echoed in response.
        id: u64,
        /// Checkpoint ID returned by `snapshot`.
        snapshot_id: u64,
    },
    /// Cleanly exit the worker loop.
    Shutdown {
        /// Request ID echoed in response.
        id: u64,
    },
}

fn default_one_u64() -> u64 {
    1
}

/// Stateful dispatcher handling interactive JSON-RPC commands over a live [`GenericSbfSession`].
#[derive(Default)]
pub struct SbfRpcHandler {
    session: Option<GenericSbfSession>,
}

impl SbfRpcHandler {
    /// Create an uninitialized RPC handler awaiting `deploy`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Process one [`SbfRpcRequest`]; returns `(response_json, should_exit)`.
    pub fn handle(&mut self, req: SbfRpcRequest) -> (serde_json::Value, bool) {
        match req {
            SbfRpcRequest::Deploy { id, config } => match GenericSbfSession::deploy(config) {
                Ok(sess) => {
                    let resolved = sess.resolved_accounts();
                    let raw = sess.raw_snapshot();
                    self.session = Some(sess);
                    (
                        serde_json::json!({
                            "id": id,
                            "ok": true,
                            "result": {
                                "accounts": resolved,
                                "raw_initial": raw,
                            }
                        }),
                        false,
                    )
                }
                Err(e) => (
                    serde_json::json!({
                        "id": id,
                        "ok": false,
                        "error": e.to_string(),
                    }),
                    false,
                ),
            },
            SbfRpcRequest::Call { id, call, calls } => {
                let Some(sess) = self.session.as_mut() else {
                    return (
                        serde_json::json!({ "id": id, "ok": false, "error": "session not deployed" }),
                        false,
                    );
                };
                let seq = if !calls.is_empty() {
                    calls
                } else if let Some(c) = call {
                    vec![c]
                } else {
                    vec![]
                };
                match sess.call_many(&seq) {
                    Ok(obs) => (
                        serde_json::json!({ "id": id, "ok": true, "result": obs }),
                        false,
                    ),
                    Err(e) => (
                        serde_json::json!({ "id": id, "ok": false, "error": e.to_string() }),
                        false,
                    ),
                }
            }
            SbfRpcRequest::ReadAccount { id, label } => {
                let Some(sess) = self.session.as_ref() else {
                    return (
                        serde_json::json!({ "id": id, "ok": false, "error": "session not deployed" }),
                        false,
                    );
                };
                match sess.inspect_label(&label) {
                    Some(ins) => (
                        serde_json::json!({
                            "id": id,
                            "ok": true,
                            "result": {
                                "owner": ins.owner.to_string(),
                                "lamports": ins.lamports,
                                "data_hex": ins.data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                "token_amount": ins.token.map(|t| t.amount),
                                "token_withheld": ins.token.and_then(|t| t.withheld),
                                "token_owner": ins.token.map(|t| t.owner.to_string()),
                                "mint_supply": ins.mint_supply,
                                "mint_paused": ins.mint_paused,
                            }
                        }),
                        false,
                    ),
                    None => (
                        serde_json::json!({ "id": id, "ok": false, "error": format!("unknown account `{label}`") }),
                        false,
                    ),
                }
            }
            SbfRpcRequest::AdvanceTime {
                id,
                blocks,
                seconds,
            } => {
                let Some(sess) = self.session.as_mut() else {
                    return (
                        serde_json::json!({ "id": id, "ok": false, "error": "session not deployed" }),
                        false,
                    );
                };
                sess.advance_time(blocks, seconds);
                (
                    serde_json::json!({ "id": id, "ok": true, "result": {} }),
                    false,
                )
            }
            SbfRpcRequest::Snapshot { id } => {
                let Some(sess) = self.session.as_mut() else {
                    return (
                        serde_json::json!({ "id": id, "ok": false, "error": "session not deployed" }),
                        false,
                    );
                };
                let snap_id = sess.snapshot();
                (
                    serde_json::json!({ "id": id, "ok": true, "result": { "snapshot_id": snap_id } }),
                    false,
                )
            }
            SbfRpcRequest::Restore { id, snapshot_id } => {
                let Some(sess) = self.session.as_mut() else {
                    return (
                        serde_json::json!({ "id": id, "ok": false, "error": "session not deployed" }),
                        false,
                    );
                };
                match sess.restore(snapshot_id) {
                    Ok(()) => (
                        serde_json::json!({ "id": id, "ok": true, "result": {} }),
                        false,
                    ),
                    Err(e) => (
                        serde_json::json!({ "id": id, "ok": false, "error": e.to_string() }),
                        false,
                    ),
                }
            }
            SbfRpcRequest::Shutdown { id } => (
                serde_json::json!({ "id": id, "ok": true, "result": {} }),
                true,
            ),
        }
    }
}

fn encode_u64_le_hex(value: u64) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(16);
    for b in value.to_le_bytes() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn patch_generic_amount_hex(data_hex: &str, amount: u64) -> Result<String, ExecError> {
    let cleaned: String = data_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let hex_body = cleaned.strip_prefix("0x").unwrap_or(&cleaned);
    if !hex_body.is_ascii() {
        return Err(ExecError::Setup {
            step: "parameterize-call".into(),
            detail: "call data_hex contains non-ASCII characters".into(),
        });
    }
    let amt_hex = encode_u64_le_hex(amount);
    match hex_body.len() {
        18 => Ok(format!("{}{amt_hex}", &hex_body[..2])),
        16 => Ok(amt_hex),
        len => Err(ExecError::Setup {
            step: "parameterize-call".into(),
            detail: format!(
                "cannot patch u64 amount into call data_hex of length {len} (expected 16 or 18 hex chars)"
            ),
        }),
    }
}

/// [`TargetAdapter`] implementation executing arbitrary `.so` ELF batch specs in Mollusk.
pub struct GenericSbfAdapter {
    batch: GenericBatchSpec,
    apply_scenario_mint: bool,
    transaction_steps: Vec<Vec<SbfCallSpec>>,
    #[cfg(feature = "sbf-coverage")]
    coverage_limit: Option<std::num::NonZeroUsize>,
}

impl GenericSbfAdapter {
    /// Wrap a [`GenericBatchSpec`] into a [`TargetAdapter`].
    pub fn new(batch: GenericBatchSpec) -> Self {
        Self {
            batch,
            apply_scenario_mint: false,
            transaction_steps: Vec::new(),
            #[cfg(feature = "sbf-coverage")]
            coverage_limit: None,
        }
    }

    /// Wrap a [`GenericBatchSpec`] into a [`TargetAdapter`] that applies `Scenario` mint,
    /// extension, and depositor initial-balance overrides before deployment.
    pub fn with_scenario_mint(batch: GenericBatchSpec) -> Self {
        Self {
            batch,
            apply_scenario_mint: true,
            transaction_steps: Vec::new(),
            #[cfg(feature = "sbf-coverage")]
            coverage_limit: None,
        }
    }

    /// Configure multi-instruction atomic transaction steps indexed by `Action::Generic { slot, .. }`.
    pub fn with_transaction_steps(mut self, steps: Vec<Vec<SbfCallSpec>>) -> Self {
        self.transaction_steps = steps;
        self
    }

    /// Attach the executed instruction locations of every run to its trace (see
    /// [`GenericSbfSession::deploy_observed`]).
    #[cfg(feature = "sbf-coverage")]
    pub fn with_observed_coverage(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.coverage_limit = Some(limit);
        self
    }

    /// Return the underlying [`GenericBatchSpec`].
    pub fn batch(&self) -> &GenericBatchSpec {
        &self.batch
    }

    /// Execute `self.batch` cleanly, producing raw observations paired with optional [`Scenario`].
    pub fn execute_batch(&self) -> Result<GenericBatchOutput, ExecError> {
        #[cfg(feature = "sbf-coverage")]
        let mut sess = match self.coverage_limit {
            Some(limit) => GenericSbfSession::deploy_observed(self.batch.config.clone(), limit)?,
            None => GenericSbfSession::deploy(self.batch.config.clone())?,
        };
        #[cfg(not(feature = "sbf-coverage"))]
        let mut sess = GenericSbfSession::deploy(self.batch.config.clone())?;
        let raw_initial = sess.raw_snapshot();
        let accounts = sess.resolved_accounts();
        let mut steps = Vec::with_capacity(self.batch.calls.len());
        for c in &self.batch.calls {
            steps.push(sess.call(c)?);
        }
        let findings = evaluate_checks(&self.batch.checks, &self.batch.calls, &steps);
        #[cfg(feature = "sbf-coverage")]
        let instruction_coverage = sess.observed_coverage();
        Ok(GenericBatchOutput {
            target_id: self.batch.config.target_id.clone(),
            #[cfg(feature = "sbf-coverage")]
            instruction_coverage,
            accounts,
            raw_initial,
            steps,
            findings,
        })
    }
}

/// Result returned by [`GenericSbfAdapter::execute_batch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenericBatchOutput {
    /// Target program ID / label.
    pub target_id: String,
    /// Resolved `{ label -> Pubkey }` map.
    pub accounts: HashMap<String, String>,
    /// Initial raw account state after provisioning and `setup_calls`.
    pub raw_initial: RawSnapshot,
    /// Per-call observed diffs and raw snapshots.
    pub steps: Vec<SbfCallObservation>,
    /// Failed checks declared in the batch spec.
    #[serde(default)]
    pub findings: Vec<CheckFinding>,
    /// Executed instruction locations, when the adapter collected them (feature `sbf-coverage`).
    /// Absent means unavailable.
    #[cfg(feature = "sbf-coverage")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_coverage: Option<tokenscope_model::InstructionCoverageObservation>,
}

impl TargetAdapter for GenericSbfAdapter {
    fn target_id(&self) -> &str {
        &self.batch.config.target_id
    }

    fn run(&self, scenario: &Scenario) -> Result<tokenscope_model::ExecutionTrace, ExecError> {
        scenario.validate().map_err(|e| ExecError::Setup {
            step: "validate-scenario".into(),
            detail: e.to_string(),
        })?;
        if scenario.target != self.batch.config.target_id {
            return Err(ExecError::Setup {
                step: "target-mismatch".into(),
                detail: format!(
                    "scenario target `{}` does not match adapter target `{}`",
                    scenario.target, self.batch.config.target_id
                ),
            });
        }

        let has_legacy_action = scenario
            .actions
            .iter()
            .any(|a| !matches!(a, Action::Generic { .. }));
        if has_legacy_action && scenario.actions.len() != self.batch.calls.len() {
            return Err(ExecError::Setup {
                step: "action-call-count-mismatch".into(),
                detail: format!(
                    "scenario has {} actions but generic batch spec defines {} calls",
                    scenario.actions.len(),
                    self.batch.calls.len()
                ),
            });
        }

        let mut resolved_steps: Vec<(Action, Vec<SbfCallSpec>)> =
            Vec::with_capacity(scenario.actions.len());
        for (idx, &act) in scenario.actions.iter().enumerate() {
            match act {
                Action::Generic { slot, amount, .. } => {
                    if !self.transaction_steps.is_empty() {
                        let mut tx_calls = self
                            .transaction_steps
                            .get(usize::from(slot))
                            .cloned()
                            .ok_or_else(|| ExecError::Setup {
                                step: "action-slot-out-of-bounds".into(),
                                detail: format!(
                                    "generic action slot {slot} is out of bounds for {} configured transaction steps",
                                    self.transaction_steps.len()
                                ),
                            })?;
                        if let Some(amt) = amount
                            && let Some(last) = tx_calls.last_mut()
                        {
                            last.data_hex = patch_generic_amount_hex(&last.data_hex, amt)?;
                        }
                        resolved_steps.push((act, tx_calls));
                    } else {
                        let mut call = self
                            .batch
                            .calls
                            .get(usize::from(slot))
                            .cloned()
                            .ok_or_else(|| ExecError::Setup {
                                step: "action-slot-out-of-bounds".into(),
                                detail: format!(
                                    "generic action slot {slot} is out of bounds for {} configured calls",
                                    self.batch.calls.len()
                                ),
                            })?;
                        if let Some(amt) = amount {
                            call.data_hex = patch_generic_amount_hex(&call.data_hex, amt)?;
                        }
                        resolved_steps.push((act, vec![call]));
                    }
                }
                other => {
                    let mut call = self.batch.calls.get(idx).cloned().ok_or_else(|| {
                        ExecError::Setup {
                            step: "action-call-count-mismatch".into(),
                            detail: format!(
                                "scenario has {} actions but generic batch spec defines {} calls",
                                scenario.actions.len(),
                                self.batch.calls.len()
                            ),
                        }
                    })?;
                    if call.fn_name.as_deref() != Some(other.kind_name()) {
                        return Err(ExecError::Setup {
                            step: "action-kind-mismatch".into(),
                            detail: format!(
                                "action {idx} is `{}` but batch call {idx} has fn_name `{:?}`",
                                other.kind_name(),
                                call.fn_name
                            ),
                        });
                    }
                    if let Some(amt) = other.amount() {
                        let trimmed = call.data_hex.trim();
                        if trimmed.is_ascii() && trimmed.len() == 18 {
                            call.data_hex = format!("{}{}", &trimmed[..2], encode_u64_le_hex(amt));
                        }
                    }
                    resolved_steps.push((other, vec![call]));
                }
            }
        }

        let mut config = self.batch.config.clone();
        if self.apply_scenario_mint {
            if let Some(mint) = config.mints.first_mut() {
                mint.decimals = scenario.mint.decimals;
                mint.transfer_fee_bp = scenario.mint.transfer_fee.map(|f| f.basis_points);
                mint.maximum_fee = scenario.mint.transfer_fee.map(|f| f.maximum_fee);
                mint.pausable = false;
                mint.default_frozen = None;
                for ext in &scenario.extensions {
                    match ext {
                        MintExtension::DefaultAccountState { frozen } => {
                            mint.default_frozen = Some(*frozen);
                        }
                        MintExtension::Pausable => {
                            mint.pausable = true;
                        }
                        MintExtension::PermanentDelegate => {
                            if mint.permanent_delegate.is_none() {
                                mint.permanent_delegate = Some("issuer".into());
                            }
                        }
                        MintExtension::TransferHook => {
                            if mint.hook_program_label.is_none() {
                                return Err(ExecError::Setup {
                                    step: "scenario-extension".into(),
                                    detail: "TransferHook requested but generic spec has no hook_program_label".into(),
                                });
                            }
                        }
                    }
                }
            }
            for acct in &mut config.accounts {
                if acct.kind == "token"
                    && (acct.role == "depositor" || acct.role == "user")
                    && acct.initial_amount.is_some()
                {
                    acct.initial_amount = Some(scenario.initial_balance);
                }
            }
        }

        let adapter_config_sha256 = serde_json::to_vec(&(&config, &resolved_steps))
            .ok()
            .map(|config| sha256_hex(&config));
        #[cfg(feature = "sbf-coverage")]
        let mut sess = match self.coverage_limit {
            Some(limit) => GenericSbfSession::deploy_observed(config, limit)?,
            None => GenericSbfSession::deploy(config)?,
        };
        #[cfg(not(feature = "sbf-coverage"))]
        let mut sess = GenericSbfSession::deploy(config)?;
        let raw_initial = sess.raw_snapshot();
        let mut accounts: Vec<tokenscope_model::AccountRef> = sess
            .resolved_accounts()
            .into_iter()
            .map(|(label, address)| tokenscope_model::AccountRef { label, address })
            .collect();
        accounts.sort_by(|a, b| a.label.cmp(&b.label));
        let mut trace = tokenscope_model::ExecutionTrace::new_generic(
            scenario.id(),
            self.batch.config.target_id.clone(),
            raw_initial,
            accounts,
        );
        trace.provenance = Some(ExecutionProvenance {
            program_elf_sha256: std::mem::take(&mut sess.program_elf_sha256),
            scenario_config_sha256: sha256_hex(scenario.to_json().as_bytes()),
            adapter_config_sha256,
            runtime_dependency_lock_sha256: runtime_dependency_lock_sha256(),
        });
        for (index, (act, tx_calls)) in resolved_steps.into_iter().enumerate() {
            let obs = sess.call_many(&tx_calls)?;
            trace.steps.push(tokenscope_model::StepRecord {
                index,
                action: act,
                before: tokenscope_model::Snapshot::default(),
                after: tokenscope_model::Snapshot::default(),
                status: if obs.status == "ok" {
                    StepStatus::Ok
                } else {
                    StepStatus::Failed {
                        error: obs.revert_reason,
                    }
                },
                logs: obs.logs,
                compute_units: obs.compute_units,
                raw_before: Some(obs.raw_before),
                raw_after: Some(obs.raw_after),
                observation: Some(StepObservation {
                    value_flows: obs.value_flows,
                    state_deltas: obs.state_deltas,
                    privilege_changes: obs.privilege_changes,
                    instruction_count: obs.instruction_count,
                    invocations: obs.invocations,
                    privilege_violations: obs.privilege_violations,
                }),
            });
        }
        #[cfg(feature = "sbf-coverage")]
        if self.coverage_limit.is_some() {
            trace.instruction_coverage = sess.observed_coverage();
        }
        Ok(trace)
    }

    fn version(&self) -> AdapterVersion {
        AdapterVersion {
            name: "GenericSbfAdapter".to_string(),
            version: "0.1.0".to_string(),
            schema_version: tokenscope_model::SCHEMA_VERSION,
        }
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            raw_state_capture: true,
            multi_instruction: true,
            cpi_tracing: false,
            multi_program: true,
            custom_decoders: true,
        }
    }

    fn description(&self) -> &str {
        "Target-agnostic Mollusk SBF ELF adapter with RawSnapshot, SPL, and offset field observation"
    }
}

/// Convert [`tokenscope_model::MintExtension`] helper list cleanly for tests.
pub fn extension_names(exts: &[MintExtension]) -> Vec<&'static str> {
    exts.iter()
        .map(|e| match e {
            MintExtension::DefaultAccountState { .. } => "default_account_state",
            MintExtension::Pausable => "pausable",
            MintExtension::PermanentDelegate => "permanent_delegate",
            MintExtension::TransferHook => "transfer_hook",
        })
        .collect()
}
