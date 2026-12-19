//! Adapter for the demo escrow (vulnerable and corrected flavors).

use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};

use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{extension::pausable, instruction as token_ix};
use tokenscope_executor::{
    ExecError, Harness, HookFixture, MintExt, MintPlan, demo_hook_program_id, derive_address,
    sha256_hex, token_2022_elf_sha256,
};
use tokenscope_model::{
    AccountRef, Action, ExecutionProvenance, ExecutionTrace, MintExtension, Mismatch, Scenario,
    Snapshot, StepRecord, StepStatus,
};

use crate::{registered_runtime_dependency_lock_sha256, runtime_dependency_lock_sha256};

/// Escrow state account size; must match `demo_escrow::STATE_LEN`.
const STATE_LEN: usize = 105;
const OFF_RECORDED: usize = 97;
const ESCROW_SEED: &[u8] = b"escrow";
const HOOK_ELF: &str = "demo_hook.so";

/// Accounts of a withdraw instruction (overridden one at a time by adversarial variants).
#[derive(Clone, Copy)]
struct WithdrawAccounts {
    signer: Pubkey,
    vault: Pubkey,
    dest: Pubkey,
    mint: Pubkey,
    token: Pubkey,
    auth: Pubkey,
}

/// Which build of the demo escrow to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowFlavor {
    /// Credits the nominal deposit amount (the bug).
    Vulnerable,
    /// Credits the amount that actually arrived in the vault.
    Corrected,
}

impl EscrowFlavor {
    /// Target identifier used in scenarios.
    pub fn target_id(self) -> &'static str {
        match self {
            Self::Vulnerable => "demo-escrow-vulnerable",
            Self::Corrected => "demo-escrow-corrected",
        }
    }

    /// Parse a target identifier.
    pub fn from_target_id(id: &str) -> Option<Self> {
        match id {
            "demo-escrow-vulnerable" => Some(Self::Vulnerable),
            "demo-escrow-corrected" => Some(Self::Corrected),
            _ => None,
        }
    }

    fn elf_name(self) -> &'static str {
        match self {
            Self::Vulnerable => "demo_escrow_vulnerable.so",
            Self::Corrected => "demo_escrow_corrected.so",
        }
    }

    fn program_id(self) -> Pubkey {
        derive_address(&format!("program/{}", self.target_id()))
    }

    fn validate_scenario(self, scenario: &Scenario) -> Result<(), ExecError> {
        scenario
            .validate()
            .map_err(|e| EscrowAdapter::setup_err("validate-scenario", e))?;
        if scenario.target != self.target_id() {
            return Err(EscrowAdapter::setup_err(
                "select-target",
                format!(
                    "scenario targets `{}` but adapter runs `{}`",
                    scenario.target,
                    self.target_id()
                ),
            ));
        }
        Ok(())
    }
}

/// Locate the directory holding built programs: `$TOKENSCOPE_PROGRAM_DIR`, else
/// `target/sbf-programs` in the current directory or one of its ancestors. If none exists,
/// return the path relative to the current directory for a missing fixture diagnostic.
pub fn default_program_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("TOKENSCOPE_PROGRAM_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(mut dir) = std::env::current_dir() {
        loop {
            let candidate = dir.join("target/sbf-programs");
            if candidate.is_dir() {
                return candidate;
            }
            if !dir.pop() {
                break;
            }
        }
    }
    PathBuf::from("target/sbf-programs")
}

/// Runs scenarios against one flavor of the demo escrow.
pub struct EscrowAdapter {
    flavor: EscrowFlavor,
    program_dir: PathBuf,
    /// Maximum unique instruction locations to retain per run, when coverage is collected.
    #[cfg(feature = "sbf-coverage")]
    coverage_limit: Option<std::num::NonZeroUsize>,
}

/// A built-in escrow and any required hook, snapshotted for campaign execution.
pub struct PreparedEscrow {
    flavor: EscrowFlavor,
    program_id: Pubkey,
    primary_elf: Box<[u8]>,
    primary_elf_sha256: String,
    hook_elf: Option<Box<[u8]>>,
    lock_sha256: Option<&'static str>,
    /// Program stem and location limit, when observed coverage is collected.
    #[cfg(feature = "sbf-coverage")]
    coverage: Option<(PathBuf, std::num::NonZeroUsize)>,
}

impl PreparedEscrow {
    pub(crate) fn flavor(&self) -> EscrowFlavor {
        self.flavor
    }

    /// The primary program address used by this escrow.
    pub fn primary_program_id(&self) -> String {
        self.program_id.to_string()
    }

    /// SHA-256 of the primary ELF that will execute.
    pub fn primary_elf_sha256(&self) -> &str {
        &self.primary_elf_sha256
    }

    /// The host's effective dependency lock digest at preparation time, if registered.
    pub fn runtime_dependency_lock_sha256(&self) -> Option<&str> {
        self.lock_sha256
    }

    pub(crate) fn run_prepared(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError> {
        self.flavor.validate_scenario(scenario)?;
        if scenario.extensions.contains(&MintExtension::TransferHook) && self.hook_elf.is_none() {
            return Err(EscrowAdapter::setup_err(
                "load-program",
                "transfer hook was not included in campaign preparation",
            ));
        }
        EscrowAdapter::run_loaded(
            scenario,
            self.program_id,
            &self.primary_elf,
            &self.primary_elf_sha256,
            || {
                self.hook_elf.as_deref().map(Cow::Borrowed).ok_or_else(|| {
                    EscrowAdapter::setup_err("load-program", "prepared transfer hook unavailable")
                })
            },
            || self.lock_sha256.unwrap_or("unavailable").to_owned(),
            {
                #[cfg(feature = "sbf-coverage")]
                let coverage = self.coverage.clone();
                #[cfg(not(feature = "sbf-coverage"))]
                let coverage = None;
                coverage
            },
        )
    }
}

/// Addresses and fixed instructions of one escrow setup. Everything needed to run further actions
/// against the same harness.
struct EscrowCtx {
    program_id: Pubkey,
    mint: Pubkey,
    state: Pubkey,
    authority: Pubkey,
    depositor: Pubkey,
    source: Pubkey,
    destination: Pubkey,
    attacker: Pubkey,
    attacker_dst: Pubkey,
    vault: Pubkey,
    issuer: Pubkey,
    issuer_dst: Option<Pubkey>,
    delegate: Pubkey,
    delegate_dst: Option<Pubkey>,
    other_mint: Option<Pubkey>,
    token_program: Pubkey,
    decimals: u8,
    init: Instruction,
    hook: Option<HookFixture>,
}

impl EscrowCtx {
    /// The scenario-level observation of the escrow's accounts.
    fn snapshot(&self, h: &Harness) -> Result<Snapshot, ExecError> {
        let EscrowCtx {
            vault,
            state,
            source,
            destination,
            attacker_dst,
            mint,
            delegate,
            issuer_dst,
            ..
        } = *self;
        let hook = &self.hook;
        let v = h.token_account(&vault)?;
        let raw = h.raw_account(&state)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw.data[OFF_RECORDED..OFF_RECORDED + 8]);
        let src = h.token_account(&source)?;
        Ok(Snapshot {
            vault_amount: v.amount,
            vault_withheld: v.withheld,
            escrow_recorded: u64::from_le_bytes(b),
            depositor_balance: src.amount,
            destination_balance: h.token_account(&destination)?.amount,
            depositor_frozen: src.frozen,
            attacker_balance: h.token_account(&attacker_dst)?.amount,
            vault_frozen: v.frozen,
            mint_paused: h.mint_paused(&mint)?,
            source_cpi_guard: h.token_cpi_guard(&source)?.unwrap_or(false),
            delegate_allowance: if src.delegate == Some(delegate) {
                src.delegated_amount
            } else {
                0
            },
            hook_invocations: match &hook {
                Some(f) => Some(h.hook_counter(f)?.invocations),
                None => None,
            },
            issuer_balance: match issuer_dst {
                Some(a) => h.token_account(&a)?.amount,
                None => 0,
            },
        })
    }

    /// The instructions one action runs as (one transaction when there are several).
    fn instructions(&self, h: &Harness, action: &Action) -> Result<Vec<Instruction>, ExecError> {
        let EscrowCtx {
            program_id,
            mint,
            state,
            authority,
            depositor,
            source,
            destination,
            attacker,
            attacker_dst,
            vault,
            issuer,
            issuer_dst,
            delegate,
            delegate_dst,
            other_mint,
            token_program,
            decimals,
            ..
        } = *self;
        let init = &self.init;
        let deposit_ix = |amount: u64, mint_key: Pubkey, vault_key: Pubkey, token_key: Pubkey| {
            let mut data = vec![1];
            data.extend_from_slice(&amount.to_le_bytes());
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(state, false),
                    AccountMeta::new_readonly(depositor, true),
                    AccountMeta::new(source, false),
                    AccountMeta::new(vault_key, false),
                    AccountMeta::new_readonly(mint_key, false),
                    AccountMeta::new_readonly(token_key, false),
                ],
                data,
            }
        };
        let base_w = WithdrawAccounts {
            signer: depositor,
            vault,
            dest: destination,
            mint,
            token: token_program,
            auth: authority,
        };
        let withdraw_ix = |w: WithdrawAccounts| Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(w.signer, true),
                AccountMeta::new(w.vault, false),
                AccountMeta::new(w.dest, false),
                AccountMeta::new_readonly(w.mint, false),
                AccountMeta::new_readonly(w.token, false),
                AccountMeta::new_readonly(w.auth, false),
            ],
            data: vec![2],
        };

        let ixs: Vec<Instruction> = match *action {
            Action::Deposit { amount } => vec![deposit_ix(amount, mint, vault, token_program)],
            Action::Withdraw => vec![withdraw_ix(base_w)],
            Action::FreezeDepositor => vec![h.freeze_ix(&source, &mint, true)?],
            Action::ThawDepositor => vec![h.freeze_ix(&source, &mint, false)?],
            Action::ThawVault => vec![h.freeze_ix(&vault, &mint, false)?],
            // The attacker signs in the depositor's position.
            Action::UnauthorizedWithdraw => {
                vec![withdraw_ix(WithdrawAccounts {
                    signer: attacker,
                    dest: attacker_dst,
                    ..base_w
                })]
            }
            Action::Pause => vec![
                pausable::instruction::pause(&token_program, &mint, &h.payer(), &[])
                    .map_err(|e| EscrowAdapter::setup_err("pause-ix", e))?,
            ],
            Action::Resume => vec![
                pausable::instruction::resume(&token_program, &mint, &h.payer(), &[])
                    .map_err(|e| EscrowAdapter::setup_err("resume-ix", e))?,
            ],
            Action::EnableCpiGuard => h.cpi_guard_instructions(&source, &depositor, true)?,
            Action::DisableCpiGuard => h.cpi_guard_instructions(&source, &depositor, false)?,
            Action::ApproveDelegate { amount } => vec![
                token_ix::approve(&token_program, &source, &delegate, &depositor, &[], amount)
                    .map_err(|e| EscrowAdapter::setup_err("approve-ix", e))?,
            ],
            Action::RevokeDelegate => vec![
                token_ix::revoke(&token_program, &source, &depositor, &[])
                    .map_err(|e| EscrowAdapter::setup_err("revoke-ix", e))?,
            ],
            Action::DelegateTransfer { amount } => {
                let to = delegate_dst.ok_or_else(|| {
                    EscrowAdapter::setup_err("delegate-transfer", "no delegate account")
                })?;
                vec![h.transfer_checked_ix(&source, &mint, &to, &delegate, amount, decimals)?]
            }
            Action::PermanentDelegateDrain { amount } => {
                let to = issuer_dst
                    .ok_or_else(|| EscrowAdapter::setup_err("drain", "no issuer account"))?;
                vec![h.transfer_checked_ix(&vault, &mint, &to, &issuer, amount, decimals)?]
            }
            Action::MismatchedDeposit { mismatch, amount } => vec![match mismatch {
                Mismatch::WrongMint => {
                    deposit_ix(amount, other_mint.unwrap_or(mint), vault, token_program)
                }
                Mismatch::WrongVault => deposit_ix(amount, mint, attacker_dst, token_program),
                Mismatch::WrongTokenProgram => {
                    deposit_ix(amount, mint, vault, solana_system_interface::program::ID)
                }
                // Deposits have no separate authority account; substitute the vault instead.
                Mismatch::WrongAuthority => deposit_ix(amount, mint, attacker_dst, token_program),
            }],
            Action::MismatchedWithdraw { mismatch } => vec![match mismatch {
                Mismatch::WrongMint => withdraw_ix(WithdrawAccounts {
                    mint: other_mint.unwrap_or(mint),
                    ..base_w
                }),
                Mismatch::WrongVault => withdraw_ix(WithdrawAccounts {
                    vault: attacker_dst,
                    ..base_w
                }),
                Mismatch::WrongTokenProgram => withdraw_ix(WithdrawAccounts {
                    token: solana_system_interface::program::ID,
                    ..base_w
                }),
                Mismatch::WrongAuthority => withdraw_ix(WithdrawAccounts {
                    auth: attacker,
                    ..base_w
                }),
            }],
            Action::ReinitEscrow => vec![init.clone()],
            Action::Generic { .. } => {
                return Err(ExecError::Setup {
                    step: "escrow-action".into(),
                    detail: "generic action is not valid on EscrowAdapter".into(),
                });
            }
        };
        Ok(ixs)
    }

    /// Run one action and record it.
    fn step(&self, h: &Harness, index: usize, action: &Action) -> Result<StepRecord, ExecError> {
        let ixs = self.instructions(h, action)?;
        let before = self.snapshot(h)?;
        let rep = if ixs.len() == 1 {
            h.execute_logged(&ixs[0])
        } else {
            h.execute_transaction_logged(&ixs)
        };
        let after = self.snapshot(h)?;
        Ok(StepRecord {
            index,
            action: *action,
            before,
            after,
            status: match rep.error {
                None => StepStatus::Ok,
                Some(error) => StepStatus::Failed { error },
            },
            logs: rep.logs,
            compute_units: rep.compute_units,
            raw_before: None,
            raw_after: None,
            observation: None,
        })
    }
}

/// A persistent escrow harness: the setup of one scenario (mint, extensions, accounts, initialized
/// escrow) is built once, and any number of action batches then run against the same accounts.
/// Every account's state, not only a balance, is therefore the next batch's starting state, and
/// [`state_digest`](Self::state_digest) shows it.
pub struct EscrowSession {
    harness: Harness,
    ctx: EscrowCtx,
    trace: ExecutionTrace,
    #[cfg(feature = "sbf-coverage")]
    observing: bool,
}

impl EscrowSession {
    /// Run `actions` in order against the persistent state. Returns the new step records, whose
    /// indices continue those of earlier batches. A rejected instruction is a failed step, as in a
    /// normal run, and the session stays usable.
    pub fn run_actions(&mut self, actions: &[Action]) -> Result<Vec<StepRecord>, ExecError> {
        let start = self.trace.steps.len();
        for (offset, action) in actions.iter().enumerate() {
            let step = self.ctx.step(&self.harness, start + offset, action)?;
            self.trace.steps.push(step);
        }
        Ok(self.trace.steps[start..].to_vec())
    }

    /// SHA-256 over the complete relevant account state: for every account the escrow involves
    /// (mint, escrow state, vault, depositor and destination token accounts, attacker, issuer and
    /// delegate accounts, other mint, payer and hook accounts), its label, address, lamports,
    /// owner, executable flag and data, or `absent`. Equal digests mean equal state.
    pub fn state_digest(&self) -> String {
        let c = &self.ctx;
        let mut labeled: Vec<(&str, Pubkey)> = vec![
            ("mint", c.mint),
            ("escrow_state", c.state),
            ("depositor_source", c.source),
            ("withdraw_destination", c.destination),
            ("attacker_destination", c.attacker_dst),
            ("vault", c.vault),
            ("payer", self.harness.payer()),
        ];
        for (label, account) in [
            ("permanent_delegate_destination", c.issuer_dst),
            ("delegate_destination", c.delegate_dst),
            ("other_mint", c.other_mint),
        ] {
            if let Some(account) = account {
                labeled.push((label, account));
            }
        }
        if let Some(hook) = &c.hook {
            labeled.push(("hook_validation", hook.validation));
            labeled.push(("hook_counter", hook.counter));
        }
        labeled.sort_by_key(|(label, _)| *label);
        let mut text = String::new();
        for (label, address) in labeled {
            match self.harness.raw_account(&address) {
                Ok(account) => text.push_str(&format!(
                    "{label}|{address}|{}|{}|{}|{}\n",
                    account.lamports,
                    account.owner,
                    account.executable,
                    sha256_hex(&account.data)
                )),
                Err(_) => text.push_str(&format!("{label}|{address}|absent\n")),
            }
        }
        sha256_hex(text.as_bytes())
    }

    /// The scenario-level observation of the escrow right now.
    pub fn snapshot(&self) -> Result<Snapshot, ExecError> {
        self.ctx.snapshot(&self.harness)
    }

    /// The trace so far: setup observations and every step run in the session.
    pub fn trace(&self) -> &ExecutionTrace {
        &self.trace
    }

    /// The trace, with executed instruction locations attached when the adapter collects them.
    #[cfg_attr(not(feature = "sbf-coverage"), allow(unused_mut))]
    pub fn into_trace(mut self) -> ExecutionTrace {
        #[cfg(feature = "sbf-coverage")]
        if self.observing {
            self.trace.instruction_coverage = self.harness.sbf_coverage().map(|collected| {
                collected.to_observation(tokenscope_model::evidence_view::Evidence::Unavailable)
            });
        }
        self.trace
    }
}

impl EscrowAdapter {
    /// Adapter using [`default_program_dir`].
    pub fn new(flavor: EscrowFlavor) -> Self {
        Self {
            flavor,
            program_dir: default_program_dir(),
            #[cfg(feature = "sbf-coverage")]
            coverage_limit: None,
        }
    }

    /// Adapter reading built programs from `dir`.
    pub fn with_program_dir(flavor: EscrowFlavor, dir: impl Into<PathBuf>) -> Self {
        Self {
            flavor,
            program_dir: dir.into(),
            #[cfg(feature = "sbf-coverage")]
            coverage_limit: None,
        }
    }

    /// Collect the executed instruction locations of the escrow program on every run and attach
    /// them to the trace as [`tokenscope_model::InstructionCoverageObservation`]. Locations beyond
    /// `limit` are dropped and the record says so (`truncated`). Collection traces every
    /// instruction, so it is slower than an uninstrumented run.
    #[cfg(feature = "sbf-coverage")]
    pub fn with_observed_coverage(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.coverage_limit = Some(limit);
        self
    }

    /// The flavor this adapter runs.
    pub fn flavor(&self) -> EscrowFlavor {
        self.flavor
    }

    /// Validate all scenarios and snapshot the required executable bytes and effective lock.
    /// Preparation does not create a harness or run any SVM instructions.
    pub fn prepare_campaign(&self, scenarios: &[Scenario]) -> Result<PreparedEscrow, ExecError> {
        for scenario in scenarios {
            self.flavor.validate_scenario(scenario)?;
        }
        let primary_elf = self.read_elf(self.flavor.elf_name())?;
        let hook_elf = scenarios
            .iter()
            .any(|scenario| scenario.extensions.contains(&MintExtension::TransferHook))
            .then(|| self.read_elf(HOOK_ELF).map(Vec::into_boxed_slice))
            .transpose()?;
        Ok(PreparedEscrow {
            flavor: self.flavor,
            program_id: self.flavor.program_id(),
            primary_elf_sha256: sha256_hex(&primary_elf),
            primary_elf: primary_elf.into_boxed_slice(),
            hook_elf,
            lock_sha256: registered_runtime_dependency_lock_sha256(),
            #[cfg(feature = "sbf-coverage")]
            coverage: self.coverage_limit.map(|limit| {
                let stem = self
                    .program_dir
                    .join(self.flavor.elf_name().trim_end_matches(".so"));
                (std::path::absolute(&stem).unwrap_or(stem), limit)
            }),
        })
    }

    fn setup_err(step: &str, detail: impl ToString) -> ExecError {
        ExecError::Setup {
            step: step.into(),
            detail: detail.to_string(),
        }
    }

    /// Execute `scenario` and return the observed trace. `Err` always means a *setup* problem
    /// (never a finding): the scenario was invalid, a program was missing, or the harness could
    /// not establish the initial state.
    pub fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError> {
        self.flavor.validate_scenario(scenario)?;
        let elf = self.read_elf(self.flavor.elf_name())?;
        #[cfg(feature = "sbf-coverage")]
        let coverage = self.coverage_limit.map(|limit| {
            let stem = self
                .program_dir
                .join(self.flavor.elf_name().trim_end_matches(".so"));
            // Mollusk resolves the stem itself, so give it a path that does not depend on cwd.
            (std::path::absolute(&stem).unwrap_or(stem), limit)
        });
        #[cfg(not(feature = "sbf-coverage"))]
        let coverage = None;
        Self::run_loaded(
            scenario,
            self.flavor.program_id(),
            &elf,
            &sha256_hex(&elf),
            || self.read_elf(HOOK_ELF).map(Cow::Owned),
            runtime_dependency_lock_sha256,
            coverage,
        )
    }

    /// Open a persistent session from `scenario`'s mint, extensions and initial balance. The
    /// scenario's own actions are not run: drive the session with
    /// [`EscrowSession::run_actions`].
    pub fn open_session(&self, scenario: &Scenario) -> Result<EscrowSession, ExecError> {
        self.flavor.validate_scenario(scenario)?;
        let elf = self.read_elf(self.flavor.elf_name())?;
        #[cfg(feature = "sbf-coverage")]
        let coverage = self.coverage_limit.map(|limit| {
            let stem = self
                .program_dir
                .join(self.flavor.elf_name().trim_end_matches(".so"));
            (std::path::absolute(&stem).unwrap_or(stem), limit)
        });
        #[cfg(not(feature = "sbf-coverage"))]
        let coverage = None;
        #[cfg(feature = "sbf-coverage")]
        let observing = coverage.is_some();
        let (harness, ctx, trace) = Self::setup_loaded(
            scenario,
            self.flavor.program_id(),
            &elf,
            &sha256_hex(&elf),
            || self.read_elf(HOOK_ELF).map(Cow::Owned),
            runtime_dependency_lock_sha256,
            coverage,
        )?;
        Ok(EscrowSession {
            harness,
            ctx,
            trace,
            #[cfg(feature = "sbf-coverage")]
            observing,
        })
    }

    fn read_elf(&self, name: &str) -> Result<Vec<u8>, ExecError> {
        let path = self.program_dir.join(name);
        std::fs::read(&path).map_err(|e| {
            Self::setup_err(
                "load-program",
                format!(
                    "{}: {e} (build with scripts/build-programs.sh)",
                    path.display()
                ),
            )
        })
    }

    fn run_loaded<'elf>(
        scenario: &Scenario,
        program_id: Pubkey,
        elf: &[u8],
        elf_sha256: &str,
        hook_elf: impl FnOnce() -> Result<Cow<'elf, [u8]>, ExecError>,
        lock_sha256: impl FnOnce() -> String,
        coverage: Option<(PathBuf, std::num::NonZeroUsize)>,
    ) -> Result<ExecutionTrace, ExecError> {
        #[cfg(feature = "sbf-coverage")]
        let observe = coverage.is_some();
        let (h, ctx, mut trace) = Self::setup_loaded(
            scenario,
            program_id,
            elf,
            elf_sha256,
            hook_elf,
            lock_sha256,
            coverage,
        )?;
        for (index, action) in scenario.actions.iter().enumerate() {
            trace.steps.push(ctx.step(&h, index, action)?);
        }
        #[cfg(feature = "sbf-coverage")]
        if observe {
            trace.instruction_coverage = h.sbf_coverage().map(|collected| {
                collected.to_observation(tokenscope_model::evidence_view::Evidence::Unavailable)
            });
        }
        Ok(trace)
    }

    fn setup_loaded<'elf>(
        scenario: &Scenario,
        program_id: Pubkey,
        elf: &[u8],
        elf_sha256: &str,
        hook_elf: impl FnOnce() -> Result<Cow<'elf, [u8]>, ExecError>,
        lock_sha256: impl FnOnce() -> String,
        coverage: Option<(PathBuf, std::num::NonZeroUsize)>,
    ) -> Result<(Harness, EscrowCtx, ExecutionTrace), ExecError> {
        #[cfg(feature = "sbf-coverage")]
        let mut h = match &coverage {
            Some((stem, limit)) => {
                Harness::new_with_sbf_coverage(&program_id, &stem.to_string_lossy(), *limit)
            }
            None => {
                let mut h = Harness::new();
                h.load_program(&program_id, elf);
                h
            }
        };
        #[cfg(not(feature = "sbf-coverage"))]
        let mut h = {
            let _ = &coverage;
            let mut h = Harness::new();
            h.load_program(&program_id, elf);
            h
        };

        // Mint with the requested extensions, initialized by real instructions.
        let token_program = spl_token_2022_interface::id();
        let issuer = derive_address("issuer");
        let delegate = derive_address("delegate");
        let mut ext_plan: Vec<MintExt> = Vec::new();
        if let Some(fee) = scenario.mint.transfer_fee {
            ext_plan.push(MintExt::TransferFee {
                basis_points: fee.basis_points,
                maximum_fee: fee.maximum_fee,
            });
        }
        let (mut default_frozen, mut hooked) = (false, false);
        for e in &scenario.extensions {
            match *e {
                MintExtension::DefaultAccountState { frozen } => {
                    default_frozen = frozen;
                    ext_plan.push(MintExt::DefaultAccountState { frozen });
                }
                MintExtension::Pausable => ext_plan.push(MintExt::Pausable),
                MintExtension::PermanentDelegate => {
                    ext_plan.push(MintExt::PermanentDelegate { delegate: issuer })
                }
                MintExtension::TransferHook => {
                    hooked = true;
                    ext_plan.push(MintExt::TransferHook {
                        program_id: demo_hook_program_id(),
                    });
                }
            }
        }
        let decimals = scenario.mint.decimals;
        let mint = h.create_mint_ext("mint", &MintPlan::new(decimals, ext_plan))?;
        let mut loaded_programs = BTreeMap::from([
            (program_id.to_string(), elf_sha256.to_owned()),
            (token_program.to_string(), token_2022_elf_sha256()),
        ]);
        let hook = if hooked {
            let hook_elf = hook_elf()?;
            let fixture = h.install_demo_hook(&hook_elf, &mint)?;
            loaded_programs.insert(fixture.program_id.to_string(), sha256_hex(&hook_elf));
            Some(fixture)
        } else {
            None
        };

        let uses = |f: fn(&Action) -> bool| scenario.actions.iter().any(f);
        let needs_issuer = uses(|a| matches!(a, Action::PermanentDelegateDrain { .. }));
        let needs_delegate = uses(|a| matches!(a, Action::DelegateTransfer { .. }));
        let needs_other_mint = uses(|a| {
            matches!(
                a,
                Action::MismatchedDeposit {
                    mismatch: Mismatch::WrongMint,
                    ..
                } | Action::MismatchedWithdraw {
                    mismatch: Mismatch::WrongMint
                }
            )
        });

        let state = h.create_owned_account("escrow-state", STATE_LEN, &program_id)?;
        let (authority, _bump) =
            Pubkey::find_program_address(&[ESCROW_SEED, state.as_ref()], &program_id);
        let depositor = derive_address("depositor");
        let source = h.create_token_account("depositor-src", &mint, &depositor)?;
        let destination = h.create_token_account("withdraw-dst", &mint, &depositor)?;
        let attacker = derive_address("attacker");
        let attacker_dst = h.create_token_account("attacker-dst", &mint, &attacker)?;
        let vault = h.create_token_account("vault", &mint, &authority)?;
        let issuer_dst = if needs_issuer {
            Some(h.create_token_account("issuer-dst", &mint, &issuer)?)
        } else {
            None
        };
        let delegate_dst = if needs_delegate {
            Some(h.create_token_account("delegate-dst", &mint, &delegate)?)
        } else {
            None
        };
        let other_mint = if needs_other_mint {
            Some(h.create_mint_ext("other-mint", &MintPlan::new(decimals, vec![]))?)
        } else {
            None
        };
        if default_frozen {
            // Setup thaws every account except the vault, so only the vault starts frozen.
            for a in [
                Some(source),
                Some(destination),
                Some(attacker_dst),
                issuer_dst,
                delegate_dst,
            ]
            .into_iter()
            .flatten()
            {
                h.execute(&h.freeze_ix(&a, &mint, false)?)?;
            }
        }
        h.mint_to(&mint, &source, scenario.initial_balance)?;

        let init = Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(depositor, true),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(vault, false),
            ],
            data: vec![0],
        };
        let rep = h.execute_logged(&init);
        if let Some(e) = rep.error {
            return Err(Self::setup_err(
                "init-escrow",
                format!("{e}; logs: {:?}", rep.logs),
            ));
        }

        let ctx = EscrowCtx {
            program_id,
            mint,
            state,
            authority,
            depositor,
            source,
            destination,
            attacker,
            attacker_dst,
            vault,
            issuer,
            issuer_dst,
            delegate,
            delegate_dst,
            other_mint,
            token_program,
            decimals,
            init,
            hook,
        };
        let snapshot = |h: &Harness| ctx.snapshot(h);

        let mut labeled = vec![
            ("program", program_id),
            ("mint", mint),
            ("escrow_state", state),
            ("escrow_authority", authority),
            ("depositor", depositor),
            ("depositor_source", source),
            ("withdraw_destination", destination),
            ("attacker", attacker),
            ("attacker_destination", attacker_dst),
            ("vault", vault),
        ];
        if let Some(a) = issuer_dst {
            labeled.push(("permanent_delegate", issuer));
            labeled.push(("permanent_delegate_destination", a));
        }
        if let Some(a) = delegate_dst {
            labeled.push(("delegate", delegate));
            labeled.push(("delegate_destination", a));
        }
        if let Some(f) = &hook {
            labeled.push(("hook_program", f.program_id));
            labeled.push(("hook_validation", f.validation));
            labeled.push(("hook_counter", f.counter));
        }
        let accounts = labeled
            .into_iter()
            .map(|(l, a)| AccountRef {
                label: l.into(),
                address: a.to_string(),
            })
            .collect();
        let mut trace = ExecutionTrace::new(
            scenario.id(),
            scenario.target.clone(),
            snapshot(&h)?,
            accounts,
        );

        trace.provenance = Some(ExecutionProvenance {
            program_elf_sha256: loaded_programs,
            scenario_config_sha256: sha256_hex(scenario.to_json().as_bytes()),
            adapter_config_sha256: None,
            runtime_dependency_lock_sha256: lock_sha256(),
        });

        Ok((h, ctx, trace))
    }
}
