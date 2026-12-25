//! TOKEN-1: the pinned token inventory, the observed legacy lifecycle and the compatibility
//! disposition that both support.
//!
//! [`lifecycle_checks`] runs SPL Token, Token-2022 without mint extensions and the associated token
//! account program on owned accounts in Mollusk. [`TokenReport::new`] derives the disposition of a
//! token profile inside a declared scope. A reader derives it again, so a consumer never decides it.

use serde::{Deserialize, Serialize};
use solana_instruction::{AccountMeta, Instruction};
use solana_program_pack::Pack;
use solana_pubkey::Pubkey;
use spl_token_2022_interface::{
    extension::{AccountType, ExtensionType, StateWithExtensions},
    instruction as token_ix,
    state::{Account as TokenAccount, Mint},
};
use tokenscope_model::r3::progress::{OperationKind, OperationState, ProgressSink, ProgressStage};
use tokenscope_model::r3::{
    ContractError, Digest, Id, Key32, SafeText, canonical_json, parse_strict,
};

use super::progress::ProgressEmitter;
use crate::{ExecError, Harness, MintExt, MintPlan, derive_address, sha256_hex};

/// Schema name of a TOKEN-1 record.
pub const TOKEN_SCHEMA: &str = "tokenscope.compatibility.v2";
/// Schema version of a TOKEN-1 record.
pub const TOKEN_VERSION: u16 = 2;
/// Longest accepted record in bytes.
pub const MAX_TOKEN_BYTES: usize = 262_144;

/// The requirement of each facet. A check names one pair.
const FACETS: [(&str, &str); 10] = [
    ("R3-P4-01.01", "mint"),
    ("R3-P4-01.02", "ata"),
    ("R3-P4-01.03", "transfer"),
    ("R3-P4-01.04", "delegate"),
    ("R3-P4-01.05", "authority"),
    ("R3-P4-01.06", "close"),
    ("R3-P4-02.01", "inventory"),
    ("R3-P4-02.02", "create"),
    ("R3-P4-02.03", "invalid"),
    ("R3-P4-02.04", "lifecycle"),
];

/// What the evidence does not cover. Every record carries these.
const LIMITATIONS: [&str; 4] = [
    "Owned accounts and bundled programs in Mollusk only. Signatures and blockhashes are not checked.",
    "Lifecycle evidence covers mints without extensions. Another extension set is indeterminate.",
    "Token-2022 reallocation is observed for MemoTransfer only.",
    "No claim about mainnet deployments, wallets, issuer policy or combinations that were not run.",
];

/// A token program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TokenProgram {
    /// Legacy SPL Token.
    #[serde(rename = "spl_token")]
    SplToken,
    /// Token-2022.
    #[serde(rename = "token_2022")]
    Token2022,
}

impl TokenProgram {
    /// The program address.
    pub fn id(self) -> Pubkey {
        match self {
            Self::SplToken => Harness::spl_token_program_id(),
            Self::Token2022 => spl_token_2022_interface::id(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::SplToken => "spl_token",
            Self::Token2022 => "token_2022",
        }
    }
}

/// An operation of the token lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Operation {
    CreateMint,
    CreateAta,
    Mint,
    Transfer,
    Approve,
    DelegatedTransfer,
    Revoke,
    SetAuthority,
    Reallocate,
    Close,
}

impl Operation {
    /// Every operation, in record order.
    pub const ALL: [Self; 10] = [
        Self::CreateMint,
        Self::CreateAta,
        Self::Mint,
        Self::Transfer,
        Self::Approve,
        Self::DelegatedTransfer,
        Self::Revoke,
        Self::SetAuthority,
        Self::Reallocate,
        Self::Close,
    ];
}

/// Which account an extension type belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Side {
    Padding,
    Mint,
    Account,
}

/// What the Framework harness can do with an extension type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// Sentinel 0.
    Reserved,
    /// Tested within the scope that `docs/supported-extensions.md` states.
    Scoped,
    /// Only the checked-in fixture programs.
    FixtureSubset,
    /// No harness. This says nothing about what the program accepts.
    Unsupported,
}

/// One pinned `ExtensionType`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionEntry {
    /// Discriminant.
    pub id: u16,
    /// Interface name.
    pub name: Id,
    /// Mint or token account.
    pub side: Side,
    /// Harness support.
    pub support: Support,
    /// Derived token-account types that a mint with this type requires.
    pub requires: Vec<u16>,
}

/// Every `ExtensionType` of the pinned interface, in discriminant order.
pub fn inventory() -> Vec<ExtensionEntry> {
    (0u16..)
        .map_while(|id| ExtensionType::try_from(id).ok())
        .map(|kind| {
            let id = u16::from(kind);
            // The replacement API reads mint bytes. This table is per type.
            #[allow(deprecated)]
            let required = ExtensionType::get_required_init_account_extensions(&[kind]);
            let mut requires: Vec<u16> = required.into_iter().map(u16::from).collect();
            requires.sort_unstable();
            ExtensionEntry {
                id,
                name: Id::try_from(format!("{kind:?}")).expect("interface names are ASCII"),
                side: match kind.get_account_type() {
                    AccountType::Uninitialized => Side::Padding,
                    AccountType::Mint => Side::Mint,
                    AccountType::Account => Side::Account,
                },
                support: match id {
                    0 => Support::Reserved,
                    4 | 5 | 16 | 17 | 24 | 28 => Support::Unsupported,
                    14 | 15 => Support::FixtureSubset,
                    _ => Support::Scoped,
                },
                requires,
            }
        })
        .collect()
}

/// A bundled program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramIdentity {
    /// `spl_token`, `token_2022` or `associated_token`.
    pub name: Id,
    /// Program address.
    pub address: Key32,
    /// SHA-256 of the executed ELF.
    pub elf_sha256: Digest,
}

/// The programs that the lifecycle executes.
pub fn pinned_programs() -> Vec<ProgramIdentity> {
    [
        (
            "spl_token",
            Harness::spl_token_program_id(),
            mollusk_svm_programs_token::token::ELF,
        ),
        (
            "token_2022",
            spl_token_2022_interface::id(),
            mollusk_svm_programs_token_2022::ELF,
        ),
        (
            "associated_token",
            Harness::associated_token_program_id(),
            mollusk_svm_programs_token::associated_token::ELF,
        ),
    ]
    .map(|(name, address, elf)| ProgramIdentity {
        name: id(name),
        address: Key32::from_bytes(address.to_bytes()),
        elf_sha256: Digest::try_from(sha256_hex(elf)).expect("sha256 is 64 hex characters"),
    })
    .to_vec()
}

/// What the program is expected to do with the action of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// The action works.
    Accepted,
    /// The configuration is invalid and the program refuses it.
    Rejected,
}

/// What a check established. It follows from the observations, the control and [`Expect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The action works and the control was denied.
    Supported,
    /// The program refused the configuration as expected.
    Rejected,
    /// An observation or the control differs from the expectation.
    Violated,
}

/// One observed value and the value that the expected relation requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// What was read.
    pub name: Id,
    /// Required value.
    pub expected: SafeText,
    /// Value read from the execution.
    pub observed: SafeText,
}

/// The negative control of a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// What was attempted.
    pub action: SafeText,
    /// Required result.
    pub expected: SafeText,
    /// Actual result.
    pub observed: SafeText,
}

/// Retained evidence for one facet on one program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Unique ID, which is also the stable evidence reference.
    pub id: Id,
    /// Requirement ID.
    pub requirement: Id,
    /// Facet name.
    pub facet: Id,
    /// Program.
    pub program: TokenProgram,
    /// Operations that the check covers.
    pub operations: Vec<Operation>,
    /// Extension types of the configuration that was run.
    pub extensions: Vec<u16>,
    /// Expected behavior.
    pub expect: Expect,
    /// Values and relations. Empty never passes.
    pub observations: Vec<Observation>,
    /// Negative control.
    pub control: Control,
    /// Derived from the fields above.
    pub outcome: Outcome,
}

impl Check {
    /// The outcome that the retained values support.
    pub fn derived_outcome(&self) -> Outcome {
        let holds = !self.observations.is_empty()
            && self.observations.iter().all(|o| o.expected == o.observed)
            && self.control.expected == self.control.observed;
        match (holds, self.expect) {
            (false, _) => Outcome::Violated,
            (true, Expect::Accepted) => Outcome::Supported,
            (true, Expect::Rejected) => Outcome::Rejected,
        }
    }
}

/// What an assessment declares it covers. All lists are sorted and unique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenScope {
    /// Programs.
    pub programs: Vec<TokenProgram>,
    /// Extension types.
    pub extensions: Vec<u16>,
    /// Operations.
    pub operations: Vec<Operation>,
}

/// The token profile under comparison. Both lists are sorted and unique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenProfile {
    /// Program.
    pub program: TokenProgram,
    /// Extension types of the mint and its accounts.
    pub extensions: Vec<u16>,
    /// Operations that the user needs.
    pub operations: Vec<Operation>,
}

/// Compatibility of one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Every declared operation has supporting evidence for this exact configuration.
    Compatible,
    /// Evidence contradicts the profile.
    Incompatible,
    /// Evidence is missing.
    Indeterminate,
    /// The profile asks for something outside the declared scope.
    OutOfScope,
}

/// The disposition of `subject` and its reasons. Order: scope, contradiction, missing evidence.
pub fn assess(
    scope: &TokenScope,
    subject: &TokenProfile,
    checks: &[Check],
) -> (Disposition, Vec<SafeText>) {
    let text = SafeText::sanitize;
    let mut outside = Vec::new();
    if !scope.programs.contains(&subject.program) {
        outside.push(text(&format!(
            "program {} is outside the declared scope",
            subject.program.name()
        )));
    }
    for extension in &subject.extensions {
        if !scope.extensions.contains(extension) {
            outside.push(text(&format!(
                "extension {extension} is outside the declared scope"
            )));
        }
    }
    for operation in &subject.operations {
        if !scope.operations.contains(operation) {
            outside.push(text(&format!(
                "operation {} is outside the declared scope",
                wire(operation)
            )));
        }
    }
    if !outside.is_empty() {
        return (Disposition::OutOfScope, outside);
    }

    let contradictions: Vec<SafeText> = checks
        .iter()
        .filter(|check| {
            check.program == subject.program
                && check.outcome != Outcome::Supported
                && check.extensions.iter().all(|e| subject.extensions.contains(e))
                // A mint that cannot be created rules out every operation on it. A check of no
                // single operation concerns them all.
                && (check.operations.is_empty()
                    || check.operations.contains(&Operation::CreateMint)
                    || check.operations.iter().any(|o| subject.operations.contains(o)))
        })
        .map(|check| text(&format!("{} {}", check.id, wire(&check.outcome))))
        .collect();
    if !contradictions.is_empty() {
        return (Disposition::Incompatible, contradictions);
    }

    let mut missing: Vec<SafeText> = subject
        .operations
        .iter()
        .filter(|operation| {
            !checks.iter().any(|check| {
                check.program == subject.program
                    && check.outcome == Outcome::Supported
                    && check.extensions == subject.extensions
                    && check.operations.contains(operation)
            })
        })
        .map(|operation| text(&format!("no evidence for {}", wire(operation))))
        .collect();
    if subject.operations.is_empty() {
        missing.push(text("no operation is declared"));
    }
    if !missing.is_empty() {
        return (Disposition::Indeterminate, missing);
    }
    (
        Disposition::Compatible,
        vec![text("every declared operation has supporting evidence")],
    )
}

/// Who produced a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Producer {
    /// Crate.
    pub name: Id,
    /// Crate version.
    pub version: Id,
    /// Source revision that the caller states.
    pub revision: Id,
}

/// A TOKEN-1 record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenReport {
    /// [`TOKEN_SCHEMA`].
    pub schema: String,
    /// [`TOKEN_VERSION`].
    pub schema_version: u16,
    /// Producer.
    pub producer: Producer,
    /// Digest of `programs`.
    pub target_sha256: Digest,
    /// Digest of `subject`.
    pub input_sha256: Digest,
    /// Digest of `scope`.
    pub configuration_sha256: Digest,
    /// Digest of the SVM feature set, when the producer recorded it.
    pub runtime_sha256: Option<Digest>,
    /// [`pinned_programs`].
    pub programs: Vec<ProgramIdentity>,
    /// [`inventory`].
    pub inventory: Vec<ExtensionEntry>,
    /// Declared scope.
    pub scope: TokenScope,
    /// Profile under comparison.
    pub subject: TokenProfile,
    /// Evidence, sorted by ID.
    pub checks: Vec<Check>,
    /// Result of [`assess`].
    pub disposition: Disposition,
    /// Reasons from [`assess`].
    pub reasons: Vec<SafeText>,
    /// What the evidence does not cover.
    pub limitations: Vec<SafeText>,
}

impl TokenReport {
    /// Assess `subject` inside `scope` against `checks`.
    pub fn new(
        revision: Id,
        scope: TokenScope,
        subject: TokenProfile,
        mut checks: Vec<Check>,
    ) -> Result<Self, ContractError> {
        checks.sort_by(|a, b| a.id.cmp(&b.id));
        let programs = pinned_programs();
        let (disposition, reasons) = assess(&scope, &subject, &checks);
        let report = Self {
            schema: TOKEN_SCHEMA.into(),
            schema_version: TOKEN_VERSION,
            producer: Producer {
                name: id(env!("CARGO_PKG_NAME")),
                version: id(env!("CARGO_PKG_VERSION")),
                revision,
            },
            target_sha256: Digest::of_record("TOKEN-1 target", &programs),
            input_sha256: Digest::of_record("TOKEN-1 subject", &subject),
            configuration_sha256: Digest::of_record("TOKEN-1 scope", &scope),
            runtime_sha256: Some(Digest::of_record(
                "TOKEN-1 runtime",
                &Harness::new().svm_feature_identity(),
            )),
            programs,
            inventory: inventory(),
            scope,
            subject,
            checks,
            disposition,
            reasons,
            limitations: LIMITATIONS.map(SafeText::sanitize).to_vec(),
        };
        report.validate()?;
        Ok(report)
    }

    /// Read strict JSON and check every derived field.
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let report: Self = parse_strict(text, MAX_TOKEN_BYTES, TOKEN_SCHEMA, TOKEN_VERSION)?;
        report.validate()?;
        Ok(report)
    }

    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    fn validate(&self) -> Result<(), ContractError> {
        let types = self.inventory.len() as u16;
        let known = |list: &[u16]| ascending(list) && list.iter().all(|e| (1..types).contains(e));
        ensure(self.inventory == inventory(), "inventory")?;
        ensure(self.programs == pinned_programs(), "programs")?;
        ensure(
            self.target_sha256 == Digest::of_record("TOKEN-1 target", &self.programs),
            "target_sha256",
        )?;
        ensure(
            self.input_sha256 == Digest::of_record("TOKEN-1 subject", &self.subject),
            "input_sha256",
        )?;
        ensure(
            self.configuration_sha256 == Digest::of_record("TOKEN-1 scope", &self.scope),
            "configuration_sha256",
        )?;
        ensure(
            ascending(&self.scope.programs)
                && ascending(&self.scope.operations)
                && known(&self.scope.extensions),
            "scope",
        )?;
        ensure(
            ascending(&self.subject.operations) && known(&self.subject.extensions),
            "subject",
        )?;
        ensure(
            self.checks.windows(2).all(|pair| pair[0].id < pair[1].id),
            "checks",
        )?;
        for check in &self.checks {
            let facet = (check.requirement.as_str(), check.facet.as_str());
            ensure(FACETS.contains(&facet), "facet")?;
            ensure(
                ascending(&check.operations) && known(&check.extensions),
                "check",
            )?;
            ensure(check.outcome == check.derived_outcome(), "outcome")?;
        }
        let (disposition, reasons) = assess(&self.scope, &self.subject, &self.checks);
        ensure(self.disposition == disposition, "disposition")?;
        ensure(self.reasons == reasons, "reasons")?;
        ensure(
            self.limitations == LIMITATIONS.map(SafeText::sanitize),
            "limitations",
        )
    }
}

fn ensure(holds: bool, field: &'static str) -> Result<(), ContractError> {
    if holds {
        Ok(())
    } else {
        Err(ContractError::Invalid {
            field,
            reason: "differs from the pinned or derived value".into(),
        })
    }
}

fn ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn id(text: &str) -> Id {
    Id::try_from(text).expect("a constant ID")
}

/// The wire name of a unit variant.
fn wire<T: Serialize>(value: &T) -> String {
    canonical_json(value).trim_matches('"').to_string()
}

fn setup(step: &str, detail: impl ToString) -> ExecError {
    ExecError::Setup {
        step: step.into(),
        detail: detail.to_string(),
    }
}

/// Run one instruction: `accepted` or the runtime's error.
fn run<E: ToString>(h: &Harness, ix: Result<Instruction, E>) -> Result<String, ExecError> {
    let ix = ix.map_err(|e| setup("token-instruction", e.to_string()))?;
    Ok(h.execute_logged(&ix)
        .error
        .unwrap_or_else(|| "accepted".into()))
}

struct Checks(Vec<Check>);

impl Checks {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        program: TokenProgram,
        (facet, suffix): (usize, &str),
        operations: &[Operation],
        extensions: &[u16],
        expect: Expect,
        observations: &[(&str, String, String)],
        (action, expected, observed): (&str, &str, String),
    ) {
        let (requirement, name) = FACETS[facet];
        let text = SafeText::sanitize;
        let mut check = Check {
            id: id(&format!("{requirement}.{}{suffix}", program.name())),
            requirement: id(requirement),
            facet: id(name),
            program,
            operations: operations.to_vec(),
            extensions: extensions.to_vec(),
            expect,
            observations: observations
                .iter()
                .map(|(name, expected, observed)| Observation {
                    name: id(name),
                    expected: text(expected),
                    observed: text(observed),
                })
                .collect(),
            control: Control {
                action: text(action),
                expected: text(expected),
                observed: text(&observed),
            },
            outcome: Outcome::Violated,
        };
        check.outcome = check.derived_outcome();
        self.0.push(check);
    }
}

fn ata_address(owner: &Pubkey, mint: &Pubkey, token: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[owner.as_ref(), token.as_ref(), mint.as_ref()],
        &Harness::associated_token_program_id(),
    )
    .0
}

/// `Create` (tag 0) or `CreateIdempotent` (tag 1) of the associated token account program.
fn ata_ix(
    tag: u8,
    payer: Pubkey,
    address: Pubkey,
    owner: Pubkey,
    mint: Pubkey,
    token: Pubkey,
) -> Result<Instruction, ExecError> {
    Ok(Instruction {
        program_id: Harness::associated_token_program_id(),
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(address, false),
            AccountMeta::new_readonly(owner, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(solana_system_interface::program::ID, false),
            AccountMeta::new_readonly(token, false),
        ],
        data: vec![tag],
    })
}

/// Execute the lifecycle on both token programs and return the evidence, sorted by ID.
///
/// `sink` receives PROGRESS-1 updates of kind `compatibility`. A failure to prepare owned accounts
/// is an [`ExecError`]. A behavior that differs from the expectation is a violated check.
pub fn lifecycle_checks(sink: &dyn ProgressSink) -> Result<Vec<Check>, ExecError> {
    let mut progress = ProgressEmitter::new(OperationKind::Compatibility, sink);
    let contract = |e: ContractError| setup("progress", e);
    for (state, stage) in [
        (OperationState::Preparing, ProgressStage::Prepare),
        (OperationState::Running, ProgressStage::Execute),
    ] {
        progress.enter(state, stage).map_err(contract)?;
    }
    let mut checks = Checks(Vec::new());
    for program in [TokenProgram::SplToken, TokenProgram::Token2022] {
        let before = checks.0.len();
        lifecycle(program, &mut checks)?;
        let run = (checks.0.len() - before) as u64;
        progress
            .count("checks", "count", run, None)
            .map_err(contract)?;
    }
    progress
        .enter(OperationState::Completed, ProgressStage::Cleanup)
        .map_err(contract)?;
    checks.0.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(checks.0)
}

fn lifecycle(program: TokenProgram, checks: &mut Checks) -> Result<(), ExecError> {
    use Operation as Op;
    const DECIMALS: u8 = 6;
    let modern = program == TokenProgram::Token2022;
    let token = program.id();
    let mut h = Harness::new();
    h.load_spl_token_program();
    h.load_associated_token_program();
    let payer = h.payer();
    let [alice, bob, delegate, successor, stranger] =
        ["alice", "bob", "delegate", "successor", "stranger"]
            .map(|label| derive_address(&format!("token-1/{label}")));
    let mint = derive_address(&format!("token-1/mint/{}", program.name()));
    let [a, b] = [alice, bob].map(|owner| ata_address(&owner, &mint, &token));
    let ok = || "accepted".to_string();
    let none = || "none".to_string();
    let key = |key: Option<Pubkey>| key.map_or_else(none, |k| k.to_string());
    let amount = |h: &Harness, account: &Pubkey| -> Result<String, ExecError> {
        Ok(h.token_account(account)?.amount.to_string())
    };

    // Create the mint and both associated accounts.
    let initialize_mint =
        || token_ix::initialize_mint2(&token, &mint, &payer, Some(&payer), DECIMALS);
    let allocate = solana_system_interface::instruction::create_account(
        &payer,
        &mint,
        h.rent_exempt_balance(Mint::LEN),
        Mint::LEN as u64,
        &token,
    );
    let created = run(&h, Ok::<_, ExecError>(allocate))?;
    let initialized = run(&h, initialize_mint())?;
    let ata = |tag, address, owner| ata_ix(tag, payer, address, owner, mint, token);
    let first = run(&h, ata(0, a, alice))?;
    let second = run(&h, ata(0, b, bob))?;
    let mint_len = h.raw_account(&mint)?.data.len();
    let account_len = h.raw_account(&a)?.data.len();
    checks.push(
        program,
        (7, ""),
        &[Op::CreateMint, Op::CreateAta],
        &[],
        Expect::Accepted,
        &[
            ("allocate_mint", ok(), created),
            ("initialize_mint", ok(), initialized),
            ("create_first", ok(), first),
            ("create_second", ok(), second),
            ("mint_bytes", "82".into(), mint_len.to_string()),
            // Token-2022 adds ImmutableOwner to every associated account.
            (
                "account_bytes",
                if modern { "170" } else { "165" }.into(),
                account_len.to_string(),
            ),
        ],
        (
            "initialize the same mint again",
            "Failure(Custom(6))",
            run(&h, initialize_mint())?,
        ),
    );

    // Associated account identity.
    let raw = h.raw_account(&a)?;
    let held = StateWithExtensions::<TokenAccount>::unpack(&raw.data)
        .map_err(|e| setup("decode-account", e))?
        .base;
    let repeat = run(&h, ata(1, a, alice))?;
    let wrong = derive_address(&format!("token-1/not-an-ata/{}", program.name()));
    checks.push(
        program,
        (1, ""),
        &[Op::CreateAta],
        &[],
        Expect::Accepted,
        &[
            ("token_program", token.to_string(), raw.owner.to_string()),
            ("mint", mint.to_string(), held.mint.to_string()),
            ("owner", alice.to_string(), held.owner.to_string()),
            ("idempotent_create", ok(), repeat),
        ],
        (
            "create an associated account at an underived address",
            "Failure(InvalidSeeds)",
            run(&h, ata(0, wrong, alice))?,
        ),
    );

    // Mint.
    let mint_to = |to: &Pubkey, authority: &Pubkey, value| {
        token_ix::mint_to(&token, &mint, to, authority, &[], value)
    };
    let minted = run(&h, mint_to(&a, &payer, 1000))?;
    checks.push(
        program,
        (0, ""),
        &[Op::Mint],
        &[],
        Expect::Accepted,
        &[
            ("mint_to", ok(), minted),
            ("supply", "1000".into(), h.mint_supply(&mint)?.to_string()),
            ("balance", "1000".into(), amount(&h, &a)?),
        ],
        (
            "mint with a signer that is not the mint authority",
            "Failure(Custom(4))",
            run(&h, mint_to(&a, &stranger, 1))?,
        ),
    );

    // Transfer.
    let transfer = |from: &Pubkey, to: &Pubkey, authority: &Pubkey, value| {
        token_ix::transfer_checked(&token, from, &mint, to, authority, &[], value, DECIMALS)
    };
    let sent = run(&h, transfer(&a, &b, &alice, 300))?;
    checks.push(
        program,
        (2, ""),
        &[Op::Transfer],
        &[],
        Expect::Accepted,
        &[
            ("transfer", ok(), sent),
            ("source", "700".into(), amount(&h, &a)?),
            ("destination", "300".into(), amount(&h, &b)?),
            ("supply", "1000".into(), h.mint_supply(&mint)?.to_string()),
        ],
        (
            "transfer more than the balance",
            "Failure(Custom(1))",
            run(&h, transfer(&a, &b, &alice, 701))?,
        ),
    );

    // Approve, spend as delegate and revoke.
    let approved = run(
        &h,
        token_ix::approve_checked(&token, &a, &mint, &delegate, &alice, &[], 200, DECIMALS),
    )?;
    let granted = h.token_account(&a)?;
    let over = run(&h, transfer(&a, &b, &delegate, 201))?;
    let spent = run(&h, transfer(&a, &b, &delegate, 50))?;
    let remaining = h.token_account(&a)?;
    let revoked = run(&h, token_ix::revoke(&token, &a, &alice, &[]))?;
    let cleared = h.token_account(&a)?;
    checks.push(
        program,
        (3, ""),
        &[Op::Approve, Op::DelegatedTransfer, Op::Revoke],
        &[],
        Expect::Accepted,
        &[
            ("approve", ok(), approved),
            ("delegate", delegate.to_string(), key(granted.delegate)),
            (
                "allowance",
                "200".into(),
                granted.delegated_amount.to_string(),
            ),
            ("over_allowance", "Failure(Custom(1))".into(), over),
            ("delegated_transfer", ok(), spent),
            (
                "allowance_after_spend",
                "150".into(),
                remaining.delegated_amount.to_string(),
            ),
            ("source", "650".into(), remaining.amount.to_string()),
            ("destination", "350".into(), amount(&h, &b)?),
            ("revoke", ok(), revoked),
            ("delegate_after_revoke", none(), key(cleared.delegate)),
            (
                "allowance_after_revoke",
                "0".into(),
                cleared.delegated_amount.to_string(),
            ),
        ],
        (
            "spend as the revoked delegate",
            "Failure(Custom(4))",
            run(&h, transfer(&a, &b, &delegate, 1))?,
        ),
    );

    // Rotate the mint authority.
    let rotated = run(
        &h,
        token_ix::set_authority(
            &token,
            &mint,
            Some(&successor),
            token_ix::AuthorityType::MintTokens,
            &payer,
            &[],
        ),
    )?;
    let data = h.raw_account(&mint)?.data;
    let authority = StateWithExtensions::<Mint>::unpack(&data)
        .map_err(|e| setup("decode-mint", e))?
        .base
        .mint_authority;
    let by_successor = run(&h, mint_to(&b, &successor, 5))?;
    checks.push(
        program,
        (4, ""),
        &[Op::SetAuthority],
        &[],
        Expect::Accepted,
        &[
            ("set_authority", ok(), rotated),
            (
                "mint_authority",
                successor.to_string(),
                key(authority.into()),
            ),
            ("mint_by_successor", ok(), by_successor),
            ("supply", "1005".into(), h.mint_supply(&mint)?.to_string()),
        ],
        (
            "mint with the replaced authority",
            "Failure(Custom(4))",
            run(&h, mint_to(&b, &payer, 1))?,
        ),
    );

    // Reallocation. The interface builder refuses the legacy ID, so it is set afterwards.
    let spl_2022 = spl_token_2022_interface::id();
    let reallocate = token_ix::reallocate(
        &spl_2022,
        &a,
        &payer,
        &alice,
        &[],
        &[ExtensionType::MemoTransfer],
    )
    .map(|mut ix| {
        ix.program_id = token;
        ix
    });
    let reallocated = run(&h, reallocate)?;
    let reallocated_len = h.raw_account(&a)?.data.len().to_string();
    let balances = [amount(&h, &a)?, amount(&h, &b)?];
    let supply = h.mint_supply(&mint)?.to_string();
    let still_usable = run(&h, transfer(&a, &b, &alice, 0))?;
    if !modern {
        checks.push(
            program,
            (8, ".reallocate"),
            &[Op::Reallocate],
            &[],
            Expect::Rejected,
            &[
                (
                    "reallocate",
                    "Failure(Custom(12))".into(),
                    reallocated.clone(),
                ),
                ("account_bytes", "165".into(), reallocated_len.clone()),
            ],
            (
                "transfer from the unchanged account",
                "accepted",
                still_usable.clone(),
            ),
        );
    }
    let mut observations = vec![
        ("source", "650".to_string(), balances[0].clone()),
        ("destination", "355".into(), balances[1].clone()),
        ("supply_equals_balances", "1005".into(), supply),
    ];
    if modern {
        observations.push(("reallocate", ok(), reallocated));
        observations.push(("account_bytes", "175".into(), reallocated_len));
        observations.push(("transfer_after", ok(), still_usable));
    }
    // The legacy program refuses every reallocation, so only a transfer is a control there.
    let control = if modern {
        let foreign = token_ix::reallocate(
            &spl_2022,
            &b,
            &payer,
            &stranger,
            &[],
            &[ExtensionType::MemoTransfer],
        );
        (
            "reallocate an account of another owner",
            "Failure(Custom(4))",
            run(&h, foreign)?,
        )
    } else {
        (
            "transfer with a signer that is not the owner",
            "Failure(Custom(4))",
            run(&h, transfer(&a, &b, &stranger, 1))?,
        )
    };
    checks.push(
        program,
        (9, ""),
        if modern { &[Op::Reallocate] } else { &[] },
        &[],
        Expect::Accepted,
        &observations,
        control,
    );

    // Empty and close the first account.
    let close = || token_ix::close_account(&token, &a, &bob, &alice, &[]);
    let with_balance = run(&h, close())?;
    let emptied = run(&h, transfer(&a, &b, &alice, 650))?;
    let lamports = |h: &Harness, address: &Pubkey| h.lamports_of(address).unwrap_or(0);
    let expected = lamports(&h, &a) + lamports(&h, &bob);
    let closed = run(&h, close())?;
    checks.push(
        program,
        (5, ""),
        &[Op::Close],
        &[],
        Expect::Accepted,
        &[
            ("empty", ok(), emptied),
            ("close", ok(), closed),
            ("closed_lamports", "0".into(), lamports(&h, &a).to_string()),
            (
                "recipient_lamports",
                expected.to_string(),
                lamports(&h, &bob).to_string(),
            ),
            ("destination", "1005".into(), amount(&h, &b)?),
        ],
        ("close with a balance", "Failure(Custom(11))", with_balance),
    );

    if modern {
        inventory_check(checks);
        invalid_pair(&h, checks)?;
    } else {
        legacy_extension(&h, checks)?;
    }
    Ok(())
}

fn inventory_check(checks: &mut Checks) {
    let entries = inventory();
    let derived = entries
        .iter()
        .flat_map(|e| &e.requires)
        .filter(|id| {
            entries
                .get(usize::from(**id))
                .is_some_and(|e| e.side == Side::Account)
        })
        .count();
    let next = entries.len() as u16;
    checks.push(
        TokenProgram::Token2022,
        (6, ""),
        &[],
        &[],
        Expect::Accepted,
        &[
            ("types", "29".into(), next.to_string()),
            ("derived_account_types", "5".into(), derived.to_string()),
        ],
        (
            "read the discriminant after the last pinned type",
            "unknown",
            match ExtensionType::try_from(next) {
                Ok(kind) => format!("{kind:?}"),
                Err(_) => "unknown".into(),
            },
        ),
    );
}

/// `InterestBearingConfig` with `ScaledUiAmount` is prohibited.
fn invalid_pair(h: &Harness, checks: &mut Checks) -> Result<(), ExecError> {
    let interest = MintExt::InterestBearing { rate: 100 };
    let scaled = MintExt::ScaledUiAmount {
        multiplier_milli: 2000,
    };
    let (mint, instructions) = h.mint_init_instructions(
        "token-1/invalid",
        &MintPlan::new(6, vec![interest.clone(), scaled.clone()]),
    )?;
    let report = h.execute_transaction_logged(&instructions);
    let mut alone = "accepted".to_string();
    for (label, extension) in [("interest", interest), ("scaled", scaled)] {
        let plan = MintPlan::new(6, vec![extension]);
        if let Err(e) = h.create_mint_ext(&format!("token-1/{label}"), &plan) {
            alone = e.to_string();
        }
    }
    checks.push(
        TokenProgram::Token2022,
        (8, ""),
        &[Operation::CreateMint],
        &[10, 25],
        Expect::Rejected,
        &[
            (
                "create_mint",
                "Failure(3, Custom(51))".into(),
                report.error.unwrap_or_else(|| "accepted".into()),
            ),
            (
                "mint_account",
                "absent".into(),
                if h.lamports_of(&mint).unwrap_or(0) == 0 {
                    "absent".into()
                } else {
                    "present".into()
                },
            ),
        ],
        ("create each extension alone", "accepted", alone),
    );
    Ok(())
}

/// The legacy program has no extension instructions.
fn legacy_extension(h: &Harness, checks: &mut Checks) -> Result<(), ExecError> {
    let token = TokenProgram::SplToken.id();
    let payer = h.payer();
    let mint = derive_address("token-1/legacy-extension");
    let allocate = solana_system_interface::instruction::create_account(
        &payer,
        &mint,
        h.rent_exempt_balance(Mint::LEN),
        Mint::LEN as u64,
        &token,
    );
    run(h, Ok::<_, ExecError>(allocate))?;
    let extension = token_ix::initialize_mint_close_authority(
        &spl_token_2022_interface::id(),
        &mint,
        Some(&payer),
    )
    .map(|mut ix| {
        ix.program_id = token;
        ix
    });
    let refused = run(h, extension)?;
    let plain = run(
        h,
        token_ix::initialize_mint2(&token, &mint, &payer, None, 6),
    )?;
    checks.push(
        TokenProgram::SplToken,
        (8, ".extension"),
        &[Operation::CreateMint],
        &[3],
        Expect::Rejected,
        &[(
            "initialize_close_authority",
            "Failure(Custom(12))".into(),
            refused,
        )],
        ("initialize the same account without it", "accepted", plain),
    );
    Ok(())
}
