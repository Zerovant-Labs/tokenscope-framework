//! EXEC-1: runtime identity, capabilities, fixtures, requests, observations and migration.
//!
//! One [`ExecutionEnvelope`] carries one record. A record states what was observed and leaves the
//! rest [`Evidence::Unknown`] or [`Evidence::Unavailable`]. It never predicts another runtime.

use serde::{Deserialize, Serialize};

use super::progress::ProgressSink;
use super::{
    ContractError, DecimalI128, DecimalU64, Digest, HexBytes, Id, Key32, SafeText, ascending,
    canonical_json, ensure,
};
use crate::evidence_view::Evidence;
use crate::invocation_graph::InvocationGraph;
use crate::raw_state::{RawAccount, RawSnapshot};
use crate::runtime_identity::RuntimeIdentity;
use crate::trace::{ExecutionTrace, StepRecord, StepStatus};

/// Schema identifier of [`ExecutionEnvelope`].
pub const EXECUTION_SCHEMA: &str = "tokenscope.execution.v2";
/// Version of [`ExecutionEnvelope`].
pub const EXECUTION_VERSION: u16 = 2;
/// Manifest digest of the frozen EXEC-1 schema and fixtures.
pub const EXEC_1_SHA256: &str = "eaac4ab1b475325f0ac42207335aebe0b6773cc064a3644d335257b4cfebc032";
/// Longest serialized envelope in bytes.
pub const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
/// Most accounts in one fixture, request or observation.
pub const MAX_ACCOUNTS: usize = 256;
/// Most evidence references in one envelope.
pub const MAX_EVIDENCE: usize = 16;
/// Version of the v1 trace transform recorded in a [`MigrationSidecar`].
pub const TRACE_V1_TRANSFORM: u16 = 1;

// Identity ---------------------------------------------------------------------------------------

/// A program and the digest of its executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramIdentity {
    /// Program address.
    pub address: Key32,
    /// SHA-256 of the executable, when it can be read.
    pub executable_sha256: Evidence<Digest>,
}

/// A v1 identity extended with everything that can change an execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentityV2 {
    /// The unchanged v1 identity: name, version, features and dependency lock digest.
    pub runtime: RuntimeIdentity,
    /// Backend that drives the runtime.
    pub backend: Evidence<Id>,
    /// Backend version.
    pub backend_version: Evidence<Id>,
    /// Host triple.
    pub host_triple: Evidence<Id>,
    /// SHA-256 of the worker executable. Absent for an in-process backend.
    pub worker_sha256: Evidence<Digest>,
    /// Active on-chain feature IDs, sorted.
    pub active_features: Evidence<Vec<Key32>>,
    /// Built-in programs, sorted by address.
    pub builtins: Evidence<Vec<ProgramIdentity>>,
    /// Loaded programs, sorted by address.
    pub programs: Evidence<Vec<ProgramIdentity>>,
    /// Digest of the effective sysvars and configuration.
    pub config_sha256: Evidence<Digest>,
}

impl RuntimeIdentityV2 {
    /// Carry a v1 identity over. Everything v1 did not record is unknown.
    pub fn from_v1(runtime: RuntimeIdentity) -> Self {
        Self {
            runtime,
            backend: Evidence::Unknown,
            backend_version: Evidence::Unknown,
            host_triple: Evidence::Unknown,
            worker_sha256: Evidence::Unknown,
            active_features: Evidence::Unknown,
            builtins: Evidence::Unknown,
            programs: Evidence::Unknown,
            config_sha256: Evidence::Unknown,
        }
    }

    /// Digest of the whole identity.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.execution.v2/runtime", self)
    }

    /// Key for records of this identity. It can never equal a v1 [`RuntimeIdentity::key`].
    pub fn key(&self) -> String {
        format!("tokenscope.execution.v2/runtime:{}", self.digest())
    }

    /// The fields that differ or do not establish equality. Empty means the same runtime.
    pub fn differences(&self, other: &Self) -> Vec<&'static str> {
        fn same<T: PartialEq>(a: &Evidence<T>, b: &Evidence<T>) -> bool {
            a == b && matches!(a, Evidence::Observed { .. } | Evidence::Absent)
        }
        let mut out = self.runtime.differences(&other.runtime);
        let fields = [
            ("backend", same(&self.backend, &other.backend)),
            (
                "backend_version",
                same(&self.backend_version, &other.backend_version),
            ),
            ("host_triple", same(&self.host_triple, &other.host_triple)),
            (
                "worker_sha256",
                same(&self.worker_sha256, &other.worker_sha256),
            ),
            (
                "active_features",
                same(&self.active_features, &other.active_features),
            ),
            ("builtins", same(&self.builtins, &other.builtins)),
            ("programs", same(&self.programs, &other.programs)),
            (
                "config_sha256",
                same(&self.config_sha256, &other.config_sha256),
            ),
        ];
        out.extend(fields.iter().filter(|(_, same)| !same).map(|(n, _)| *n));
        out
    }

    /// Check the rules that the field types do not express.
    pub fn validate(&self) -> Result<(), ContractError> {
        let v1 = &self.runtime;
        let features: Vec<&str> = v1.features.iter().map(String::as_str).collect();
        let rebuilt =
            RuntimeIdentity::new(&v1.name, &v1.version, &features, v1.lock_sha256.as_deref());
        ensure(
            rebuilt.as_ref() == Ok(v1),
            "runtime",
            "not a valid v1 runtime identity",
        )?;
        ensure(
            self.active_features
                .value()
                .is_none_or(|f| ascending(f, |k| k.clone())),
            "active_features",
            "not sorted and unique",
        )?;
        for (field, programs) in [("builtins", &self.builtins), ("programs", &self.programs)] {
            ensure(
                programs
                    .value()
                    .is_none_or(|p| ascending(p, |p| p.address.clone())),
                field,
                "not sorted and unique",
            )?;
        }
        Ok(())
    }
}

// Capabilities -----------------------------------------------------------------------------------

/// Something a backend may be able to do or enforce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityId {
    /// Legacy transactions.
    TransactionLegacy,
    /// Version 0 transactions.
    TransactionV0,
    /// Address lookup tables.
    LookupTables,
    /// Transaction signing with ephemeral keys.
    Signing,
    /// Enforced signature verification.
    SignatureVerification,
    /// Enforced recent blockhash checks.
    BlockhashCheck,
    /// Durable nonce lifetimes.
    DurableNonce,
    /// Fee collection.
    Fees,
    /// Selecting the active feature set.
    FeatureControl,
    /// Selecting the compute limit.
    ComputeLimit,
    /// Selecting the clock.
    ClockControl,
    /// Selecting other sysvars.
    SysvarControl,
    /// Nested invocation evidence.
    CpiDetail,
    /// Signer and writable evidence for nested invocations.
    CpiPrivileges,
    /// Executed instruction locations.
    InstructionTracing,
    /// Restoring a snapshot in the same session.
    SnapshotRestore,
    /// Use as reference evidence.
    ReferenceMode,
}

impl CapabilityId {
    /// Every capability, in wire order.
    pub const ALL: [Self; 17] = [
        Self::TransactionLegacy,
        Self::TransactionV0,
        Self::LookupTables,
        Self::Signing,
        Self::SignatureVerification,
        Self::BlockhashCheck,
        Self::DurableNonce,
        Self::Fees,
        Self::FeatureControl,
        Self::ComputeLimit,
        Self::ClockControl,
        Self::SysvarControl,
        Self::CpiDetail,
        Self::CpiPrivileges,
        Self::InstructionTracing,
        Self::SnapshotRestore,
        Self::ReferenceMode,
    ];

    /// Wire name.
    pub fn wire_name(self) -> String {
        canonical_json(&self).trim_matches('"').to_string()
    }
}

/// Whether a capability can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    /// Available and enforced.
    Supported,
    /// Not available.
    Unavailable,
    /// Available under the condition that the reason states.
    Conditional,
}

/// One capability of a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    /// Which one.
    pub id: CapabilityId,
    /// Its status.
    pub status: CapabilityStatus,
    /// Why it is unavailable, or the condition. Null exactly when supported.
    pub reason: Option<SafeText>,
}

/// The complete capability set: every [`CapabilityId`] once, in wire order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackendCapabilities(pub Vec<Capability>);

impl BackendCapabilities {
    /// Digest that a request binds to.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.execution.v2/capabilities", self)
    }

    /// One entry. `None` only when the set was not validated.
    pub fn get(&self, id: CapabilityId) -> Option<&Capability> {
        self.0.iter().find(|c| c.id == id)
    }

    /// Check completeness, order and reasons.
    pub fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.0.iter().map(|c| c.id).eq(CapabilityId::ALL),
            "capabilities",
            "expected every capability once, in order",
        )?;
        ensure(
            self.0
                .iter()
                .all(|c| c.reason.is_none() == (c.status == CapabilityStatus::Supported)),
            "capabilities",
            "a reason is null exactly when the capability is supported",
        )
    }
}

// Limits -----------------------------------------------------------------------------------------

/// Bounds of one execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLimits {
    /// Separate startup deadline, for a reference service.
    pub startup_timeout_ms: Option<u32>,
    /// Deadline per case.
    pub case_timeout_ms: u32,
    /// Memory per worker.
    pub worker_memory_bytes: DecimalU64,
    /// Longest response.
    pub max_response_bytes: u32,
    /// Most accounts.
    pub max_accounts: u16,
    /// Most child workers.
    pub max_workers: u8,
    /// Pinned compute ceiling. There is no default.
    pub compute_unit_ceiling: DecimalU64,
}

impl ExecutionLimits {
    /// Limits of a local backend: 10 s per case.
    pub fn local(compute_unit_ceiling: u64) -> Self {
        Self {
            startup_timeout_ms: None,
            case_timeout_ms: 10_000,
            worker_memory_bytes: DecimalU64(1 << 30),
            max_response_bytes: MAX_ENVELOPE_BYTES as u32,
            max_accounts: MAX_ACCOUNTS as u16,
            max_workers: 4,
            compute_unit_ceiling: DecimalU64(compute_unit_ceiling),
        }
    }

    /// Limits of a reference service: 120 s startup and 60 s per case.
    pub fn reference(compute_unit_ceiling: u64) -> Self {
        Self {
            startup_timeout_ms: Some(120_000),
            case_timeout_ms: 60_000,
            ..Self::local(compute_unit_ceiling)
        }
    }

    /// Check that every bound is set and within the contract.
    pub fn validate(&self) -> Result<(), ContractError> {
        let max_case = match self.startup_timeout_ms {
            Some(_) => 60_000,
            None => 10_000,
        };
        let bounds = [
            (
                "startup_timeout_ms",
                self.startup_timeout_ms.unwrap_or(1).into(),
                120_000,
            ),
            ("case_timeout_ms", self.case_timeout_ms.into(), max_case),
            ("worker_memory_bytes", self.worker_memory_bytes.0, 1 << 30),
            (
                "max_response_bytes",
                self.max_response_bytes.into(),
                MAX_ENVELOPE_BYTES as u64,
            ),
            (
                "max_accounts",
                self.max_accounts.into(),
                MAX_ACCOUNTS as u64,
            ),
            ("max_workers", self.max_workers.into(), 4),
            (
                "compute_unit_ceiling",
                self.compute_unit_ceiling.0,
                u64::MAX,
            ),
        ];
        for (field, value, max) in bounds {
            ensure(
                (1..=max).contains(&value),
                field,
                format!("expected 1 to {max}"),
            )?;
        }
        Ok(())
    }
}

// Fixture ----------------------------------------------------------------------------------------

/// A program to load, in dependency order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureProgram {
    /// Program address.
    pub address: Key32,
    /// Loader that owns it.
    pub loader: Key32,
    /// SHA-256 of the executable.
    pub executable_sha256: Digest,
    /// Scoped reference to the executable. Never a filesystem path.
    pub blob: Id,
}

/// An account to materialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureAccount {
    /// Address.
    pub address: Key32,
    /// Owning program.
    pub owner: Key32,
    /// Balance.
    pub lamports: DecimalU64,
    /// Rent epoch.
    pub rent_epoch: DecimalU64,
    /// Executable flag.
    pub executable: bool,
    /// Data length in bytes.
    pub data_len: u32,
    /// SHA-256 of the data.
    pub data_sha256: Digest,
    /// Scoped reference to the data. Null exactly when the data is empty.
    pub blob: Option<Id>,
}

/// Clock values the fixture was captured with or declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureClock {
    /// Slot.
    pub slot: DecimalU64,
    /// Epoch.
    pub epoch: DecimalU64,
    /// Unix timestamp in seconds.
    pub unix_timestamp: DecimalI128,
}

/// Commitment that account data was read at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Commitment {
    /// Processed.
    Processed,
    /// Confirmed.
    Confirmed,
    /// Finalized.
    Finalized,
}

/// A sysvar and the digest of its data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysvarIdentity {
    /// Sysvar address.
    pub address: Key32,
    /// SHA-256 of its data.
    pub data_sha256: Digest,
}

/// An address the fixture needs and does not have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingAccount {
    /// Address.
    pub address: Key32,
    /// Why it is missing.
    pub reason: SafeText,
}

/// Everything needed to materialize one starting state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureManifest {
    /// Programs, dependencies first.
    pub programs: Vec<FixtureProgram>,
    /// Accounts, sorted by address.
    pub accounts: Vec<FixtureAccount>,
    /// Clock.
    pub clock: Evidence<FixtureClock>,
    /// Sysvars other than the clock, sorted by address.
    pub sysvars: Evidence<Vec<SysvarIdentity>>,
    /// Slot the accounts were read at. Absent for a synthetic fixture.
    pub slot: Evidence<DecimalU64>,
    /// Commitment the accounts were read at. Absent for a synthetic fixture.
    pub commitment: Evidence<Commitment>,
    /// Known gaps, sorted by address.
    pub missing: Vec<MissingAccount>,
}

impl FixtureManifest {
    /// Digest that a request and a snapshot bind to.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.execution.v2/fixture", self)
    }

    /// Check order, uniqueness and bounds.
    pub fn validate(&self) -> Result<(), ContractError> {
        let mut addresses: Vec<&Key32> = self
            .programs
            .iter()
            .map(|p| &p.address)
            .chain(self.accounts.iter().map(|a| &a.address))
            .chain(self.missing.iter().map(|m| &m.address))
            .collect();
        addresses.sort();
        ensure(
            addresses.len() <= MAX_ACCOUNTS && ascending(&addresses, |a| *a),
            "accounts",
            format!("expected at most {MAX_ACCOUNTS} addresses, each listed once"),
        )?;
        ensure(
            ascending(&self.accounts, |a| a.address.clone())
                && ascending(&self.missing, |m| m.address.clone())
                && self
                    .sysvars
                    .value()
                    .is_none_or(|s| ascending(s, |s| s.address.clone())),
            "accounts",
            "accounts, missing or sysvars are not sorted by address",
        )?;
        ensure(
            self.accounts.iter().all(|a| {
                (a.data_len == 0) == a.blob.is_none()
                    && (a.data_len != 0 || a.data_sha256 == Digest::of_bytes(&[]))
            }),
            "accounts",
            "empty data has no blob and the digest of no bytes, other data has a blob",
        )
    }
}

// Request ----------------------------------------------------------------------------------------

/// Transaction format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionVersion {
    /// Legacy.
    Legacy,
    /// Version 0.
    V0,
}

/// An account used by an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRole {
    /// Address.
    pub address: Key32,
    /// Declared signer.
    pub signer: bool,
    /// Declared writable.
    pub writable: bool,
}

/// One top-level instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionSpec {
    /// Program.
    pub program: Key32,
    /// Accounts in instruction order.
    pub accounts: Vec<AccountRole>,
    /// Instruction data.
    pub data_hex: HexBytes,
}

/// What to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransactionInput {
    /// Instructions that the backend builds into one transaction.
    Declared {
        /// Instructions in order.
        instructions: Vec<InstructionSpec>,
    },
    /// Serialized transaction bytes, executed as they are.
    Serialized {
        /// The bytes.
        transaction_hex: HexBytes,
    },
}

/// A reference to an ephemeral fixture key. The secret never enters a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRef {
    /// Public key.
    pub address: Key32,
    /// Session-scoped key reference.
    pub key_ref: Id,
}

/// What bounds the transaction's lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransactionLifetime {
    /// Nothing: the backend executes without a blockhash.
    NotEnforced,
    /// A recent blockhash.
    RecentBlockhash {
        /// The hash.
        blockhash: Key32,
    },
    /// A durable nonce.
    DurableNonce {
        /// Nonce account.
        account: Key32,
        /// Nonce authority, which must sign.
        authority: Key32,
        /// Nonce value.
        value: Key32,
    },
}

/// One case to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    /// Case.
    pub case_id: Id,
    /// [`FixtureManifest::digest`] of the starting state.
    pub fixture_sha256: Digest,
    /// [`RuntimeIdentityV2::digest`] the case was prepared for.
    pub runtime_sha256: Digest,
    /// [`BackendCapabilities::digest`] the case was prepared for.
    pub capabilities_sha256: Digest,
    /// Transaction format.
    pub version: TransactionVersion,
    /// Content.
    pub transaction: TransactionInput,
    /// Fee payer.
    pub payer: Key32,
    /// Ephemeral signers, sorted by address.
    pub signers: Vec<SignerRef>,
    /// Lifetime.
    pub lifetime: TransactionLifetime,
    /// Address lookup tables, in message order.
    pub lookup_tables: Vec<Key32>,
    /// Compute limit of the case.
    pub compute_unit_limit: DecimalU64,
    /// Capabilities the case needs, in [`CapabilityId`] order.
    pub required_capabilities: Vec<CapabilityId>,
}

impl ExecutionRequest {
    /// Digest that an observation binds to.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.execution.v2/request", self)
    }

    /// Check the rules that the field types do not express.
    pub fn validate(&self) -> Result<(), ContractError> {
        let signs = |key: &Key32| self.signers.iter().any(|s| s.address == *key);
        ensure(
            ascending(&self.signers, |s| s.address.clone()),
            "signers",
            "not sorted and unique",
        )?;
        ensure(
            self.compute_unit_limit.0 > 0,
            "compute_unit_limit",
            "expected a positive limit",
        )?;
        let mut needed = vec![match self.version {
            TransactionVersion::Legacy => CapabilityId::TransactionLegacy,
            TransactionVersion::V0 => CapabilityId::TransactionV0,
        }];
        if !self.lookup_tables.is_empty() {
            ensure(
                self.version == TransactionVersion::V0,
                "lookup_tables",
                "a legacy transaction has no lookup tables",
            )?;
            needed.push(CapabilityId::LookupTables);
        }
        match &self.lifetime {
            TransactionLifetime::NotEnforced => {}
            TransactionLifetime::RecentBlockhash { .. } => {
                needed.push(CapabilityId::BlockhashCheck);
            }
            TransactionLifetime::DurableNonce { .. } => needed.push(CapabilityId::DurableNonce),
        }
        match &self.transaction {
            TransactionInput::Declared { instructions } => {
                let roles = || instructions.iter().flat_map(|i| &i.accounts);
                let mut accounts: Vec<&Key32> = roles()
                    .map(|r| &r.address)
                    .chain(instructions.iter().map(|i| &i.program))
                    .chain([&self.payer])
                    .collect();
                accounts.sort();
                accounts.dedup();
                ensure(
                    !instructions.is_empty() && accounts.len() <= MAX_ACCOUNTS,
                    "transaction",
                    format!("expected an instruction and at most {MAX_ACCOUNTS} accounts"),
                )?;
                // A deliberate missing-signature control sends serialized bytes instead.
                let nonce_signs = match &self.lifetime {
                    TransactionLifetime::DurableNonce { authority, .. } => signs(authority),
                    _ => true,
                };
                ensure(
                    nonce_signs
                        && signs(&self.payer)
                        && roles().all(|r| !r.signer || signs(&r.address)),
                    "signers",
                    "the payer, nonce authority or a declared signer has no key reference",
                )?;
            }
            TransactionInput::Serialized { transaction_hex } => ensure(
                !transaction_hex.as_str().is_empty(),
                "transaction",
                "no bytes",
            )?,
        }
        ensure(
            ascending(&self.required_capabilities, |c| *c),
            "required_capabilities",
            "not in order and unique",
        )?;
        for id in needed {
            ensure(
                self.required_capabilities.contains(&id),
                "required_capabilities",
                format!("{} is used and not listed", id.wire_name()),
            )?;
        }
        Ok(())
    }

    /// Decide before setup whether a backend may run this request. Returns the required
    /// capabilities that are conditional, which the observation must list as limitations.
    pub fn admit(
        &self,
        identity: &RuntimeIdentityV2,
        capabilities: &BackendCapabilities,
    ) -> Result<Vec<CapabilityId>, ContractError> {
        self.validate()?;
        capabilities.validate()?;
        if self.runtime_sha256 != identity.digest() {
            return Err(ContractError::RuntimeMismatch);
        }
        if self.capabilities_sha256 != capabilities.digest() {
            return Err(ContractError::CapabilityMismatch);
        }
        let mut conditional = Vec::new();
        for found in &capabilities.0 {
            if !self.required_capabilities.contains(&found.id) {
                continue;
            }
            match found.status {
                CapabilityStatus::Supported => {}
                CapabilityStatus::Conditional => conditional.push(found.id),
                CapabilityStatus::Unavailable => {
                    return Err(ContractError::Unsupported {
                        capability: found.id.wire_name(),
                        reason: found
                            .reason
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_default(),
                    });
                }
            }
        }
        Ok(conditional)
    }
}

// Observation ------------------------------------------------------------------------------------

/// Where an execution ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStage {
    /// Preparing the session.
    Setup,
    /// Transaction validation, before any program runs.
    Validation,
    /// Program execution.
    Execution,
    /// Finished.
    Complete,
}

/// How a case ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    /// The backend cannot do what the case needs.
    Unsupported,
    /// Setup failed, so nothing was tested.
    SetupError,
    /// The transaction was rejected before execution.
    ValidationRejected,
    /// A program or the runtime failed the transaction.
    ExecutionFailed,
    /// Every instruction succeeded.
    Executed,
    /// A property does not hold. `execution` keeps the execution outcome.
    InvariantViolated,
    /// The evidence cannot be compared. `execution` keeps the execution outcome.
    NotComparable,
    /// Ended without acknowledgment.
    Interrupted,
    /// Ended by cancellation.
    Cancelled,
}

/// An outcome, with the execution outcome kept beneath a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    /// How the case ended.
    pub kind: OutcomeKind,
    /// The execution outcome under `invariant_violated` or `not_comparable`. Null otherwise.
    pub execution: Option<OutcomeKind>,
}

impl Outcome {
    /// An execution outcome with no verdict on top.
    pub fn of(kind: OutcomeKind) -> Self {
        Self {
            kind,
            execution: None,
        }
    }

    /// Put a verdict over this outcome. The execution outcome is preserved.
    pub fn with_verdict(self, verdict: OutcomeKind) -> Self {
        Self {
            kind: verdict,
            execution: Some(self.effective()),
        }
    }

    /// The execution outcome, with or without a verdict.
    pub fn effective(self) -> OutcomeKind {
        self.execution.unwrap_or(self.kind)
    }

    fn validate(self) -> Result<(), ContractError> {
        let verdict = |kind: OutcomeKind| {
            matches!(
                kind,
                OutcomeKind::InvariantViolated | OutcomeKind::NotComparable
            )
        };
        ensure(
            verdict(self.kind) == self.execution.is_some() && !verdict(self.effective()),
            "outcome",
            "a verdict, and only a verdict, keeps an execution outcome",
        )
    }
}

/// The result of transaction validation or of the programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum StageResult {
    /// It succeeded.
    Succeeded,
    /// It failed.
    Failed {
        /// Sanitized runtime error.
        error: SafeText,
    },
}

/// The state of one account, by reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    /// Owning program.
    pub owner: Key32,
    /// Balance.
    pub lamports: DecimalU64,
    /// Executable flag.
    pub executable: bool,
    /// Rent epoch.
    pub rent_epoch: Evidence<DecimalU64>,
    /// Data length in bytes.
    pub data_len: u32,
    /// SHA-256 of the data.
    pub data_sha256: Digest,
}

/// One account before and after. `absent` means that it did not exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountObservation {
    /// Address.
    pub address: Key32,
    /// Before the transaction.
    pub before: Evidence<AccountState>,
    /// After it.
    pub after: Evidence<AccountState>,
    /// Signed balance change. Observed exactly when both sides are observed or absent.
    pub lamports_delta: Evidence<DecimalI128>,
}

impl AccountObservation {
    /// Build an entry with the balance change that its two sides establish.
    pub fn new(
        address: Key32,
        before: Evidence<AccountState>,
        after: Evidence<AccountState>,
    ) -> Self {
        let lamports_delta = delta(&before, &after);
        Self {
            address,
            before,
            after,
            lamports_delta,
        }
    }
}

fn delta(before: &Evidence<AccountState>, after: &Evidence<AccountState>) -> Evidence<DecimalI128> {
    let lamports = |side: &Evidence<AccountState>| match side {
        Evidence::Observed { value } => Some(i128::from(value.lamports.0)),
        Evidence::Absent => Some(0),
        _ => None,
    };
    match (lamports(before), lamports(after)) {
        (Some(b), Some(a)) => Evidence::observed(DecimalI128(a - b)),
        _ => Evidence::Unknown,
    }
}

/// A durable nonce before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonceObservation {
    /// Nonce account.
    pub account: Key32,
    /// Value before.
    pub before: Key32,
    /// Value after.
    pub after: Key32,
}

/// What one execution showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionObservation {
    /// Case.
    pub case_id: Id,
    /// [`ExecutionRequest::digest`]. Unknown for a migrated record.
    pub request_sha256: Evidence<Digest>,
    /// [`RuntimeIdentityV2::digest`] of the runtime that executed it.
    pub runtime_sha256: Digest,
    /// Where it ended.
    pub stage: ExecutionStage,
    /// Transaction validation.
    pub validation: Evidence<StageResult>,
    /// Program execution. Absent when no program ran.
    pub program: Evidence<StageResult>,
    /// Accounts, sorted by address.
    pub accounts: Evidence<Vec<AccountObservation>>,
    /// Fee charged to the payer.
    pub fee_lamports: Evidence<DecimalU64>,
    /// Durable nonce. Absent when the case uses none.
    pub nonce: Evidence<NonceObservation>,
    /// Compute units consumed.
    pub compute_units: Evidence<DecimalU64>,
    /// Nested invocations, with the availability of each privilege.
    pub invocations: Evidence<InvocationGraph>,
    /// Digest of the ordered log lines, length-framed.
    pub logs_sha256: Evidence<Digest>,
    /// Whether the logs were cut.
    pub logs_truncated: Evidence<bool>,
    /// How it ended.
    pub outcome: Outcome,
    /// What this observation does not establish.
    pub limitations: Vec<SafeText>,
}

impl ExecutionObservation {
    /// Digest of the observation. It contains no clock or telemetry value.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.execution.v2/observation", self)
    }

    /// Check that stage, results, outcome and balance changes agree.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.outcome.validate()?;
        let failed =
            |r: &Evidence<StageResult>| matches!(r.value(), Some(StageResult::Failed { .. }));
        let ran = self.program.value().is_some();
        let (stage, consistent) = match self.outcome.effective() {
            OutcomeKind::Executed => (
                ExecutionStage::Complete,
                self.program.value() == Some(&StageResult::Succeeded) && !failed(&self.validation),
            ),
            OutcomeKind::ExecutionFailed => (
                ExecutionStage::Execution,
                failed(&self.program) && !failed(&self.validation),
            ),
            OutcomeKind::ValidationRejected => {
                (ExecutionStage::Validation, failed(&self.validation) && !ran)
            }
            OutcomeKind::Unsupported | OutcomeKind::SetupError => (
                ExecutionStage::Setup,
                !ran && self.validation.value().is_none(),
            ),
            // These can happen at any stage. Whatever was observed until then stays.
            _ => (self.stage, true),
        };
        ensure(
            consistent && stage == self.stage,
            "outcome",
            "the stage or a recorded result contradicts it",
        )?;
        if let Some(accounts) = self.accounts.value() {
            ensure(
                accounts.len() <= MAX_ACCOUNTS && ascending(accounts, |a| a.address.clone()),
                "accounts",
                format!("expected at most {MAX_ACCOUNTS}, sorted and unique"),
            )?;
            ensure(
                accounts
                    .iter()
                    .all(|a| a.lamports_delta == delta(&a.before, &a.after)),
                "lamports_delta",
                "it is not the difference of the two balances",
            )?;
        }
        Ok(())
    }
}

/// How a snapshot can be restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotScope {
    /// Restored inside the same session.
    Session,
    /// Replaced by a fresh genesis and the same deterministic setup.
    FreshGenesis,
}

/// A snapshot, bound to the runtime and fixture it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRef {
    /// [`RuntimeIdentityV2::digest`].
    pub runtime_sha256: Digest,
    /// [`FixtureManifest::digest`].
    pub fixture_sha256: Digest,
    /// Digest of the account and clock state.
    pub state_sha256: Digest,
    /// How it is restored.
    pub scope: SnapshotScope,
}

/// A failure that produced no observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendError {
    /// `unsupported`, `setup_error`, `validation_rejected`, `interrupted` or `cancelled`.
    pub outcome: OutcomeKind,
    /// Where it happened.
    pub stage: ExecutionStage,
    /// Stable code.
    pub code: Id,
    /// Sanitized reason.
    pub reason: SafeText,
}

/// A [`BackendError`] raised while preparing a session.
pub type SetupError = BackendError;

impl BackendError {
    fn validate(&self) -> Result<(), ContractError> {
        ensure(
            !matches!(
                self.outcome,
                OutcomeKind::Executed
                    | OutcomeKind::ExecutionFailed
                    | OutcomeKind::InvariantViolated
                    | OutcomeKind::NotComparable
            ),
            "outcome",
            "an execution result or a verdict needs an observation",
        )
    }
}

// Migration --------------------------------------------------------------------------------------

/// What a transform of a v1 document could not carry over. The document itself is kept unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationSidecar {
    /// SHA-256 of the exact v1 bytes.
    pub source_sha256: Digest,
    /// v1 document kind.
    pub source_kind: Id,
    /// v1 schema version.
    pub source_version: u32,
    /// Transform version.
    pub transform_version: u16,
    /// v2 fields that v1 does not resolve in every record, sorted. They are unknown, never assumed.
    pub field_losses: Vec<Id>,
    /// Why results may or may not be compared with v2 results.
    pub comparability: SafeText,
}

/// A v1 trace read as v2 records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratedTrace {
    /// The runtime, as far as v1 recorded it.
    pub runtime: RuntimeIdentityV2,
    /// One observation per step.
    pub observations: Vec<ExecutionObservation>,
    /// The losses.
    pub sidecar: MigrationSidecar,
}

/// Read a v1 trace as v2 records. The input is not changed. A field that v1 did not record is
/// unknown.
pub fn migrate_trace_v1(json: &str) -> Result<MigratedTrace, ContractError> {
    let trace =
        ExecutionTrace::from_json(json).map_err(|e| ContractError::Malformed(e.to_string()))?;
    let lock = trace
        .provenance
        .as_ref()
        .map(|p| p.runtime_dependency_lock_sha256.as_str())
        .filter(|lock| Digest::try_from(*lock).is_ok());
    let environment = trace.environment.as_ref().and_then(|e| e.runtime.value());
    let v1 = match environment {
        Some(runtime) => RuntimeIdentity::from_environment(runtime, lock),
        None => RuntimeIdentity::new("unrecorded", "unrecorded", &[], lock),
    }
    .map_err(|e| ContractError::Malformed(format!("runtime identity: {e:?}")))?;
    let runtime = RuntimeIdentityV2::from_v1(v1);
    let runtime_sha256 = runtime.digest();
    let observations = trace
        .steps
        .iter()
        .map(|step| migrate_step(&trace.scenario_id, &runtime_sha256, step))
        .collect::<Result<Vec<_>, _>>()?;

    let mut losses = vec![
        "accounts.rent_epoch",
        "fee_lamports",
        "logs_truncated",
        "nonce",
        "request_sha256",
        "runtime.active_features",
        "runtime.backend",
        "runtime.backend_version",
        "runtime.builtins",
        "runtime.config_sha256",
        "runtime.host_triple",
        "runtime.programs",
        "runtime.worker_sha256",
        "validation",
    ];
    if environment.is_none() {
        losses.push("runtime.runtime");
    }
    if lock.is_none() {
        losses.push("runtime.runtime.lock_sha256");
    }
    if observations.iter().any(|o| o.accounts.value().is_none()) {
        losses.push("accounts");
    }
    if observations.iter().any(|o| o.invocations.value().is_none()) {
        losses.push("invocations");
    }
    losses.sort_unstable();
    Ok(MigratedTrace {
        runtime,
        observations,
        sidecar: MigrationSidecar {
            source_sha256: Digest::of_bytes(json.as_bytes()),
            source_kind: Id::try_from("execution_trace")?,
            source_version: trace.schema_version,
            transform_version: TRACE_V1_TRANSFORM,
            field_losses: losses
                .into_iter()
                .map(Id::try_from)
                .collect::<Result<_, _>>()?,
            comparability: SafeText::try_from(
                "The v1 runtime identity is incomplete, so equality with a v2 runtime is not established.",
            )?,
        },
    })
}

fn migrate_step(
    scenario: &str,
    runtime_sha256: &Digest,
    step: &StepRecord,
) -> Result<ExecutionObservation, ContractError> {
    let (stage, program, outcome) = match &step.status {
        StepStatus::Ok => (
            ExecutionStage::Complete,
            StageResult::Succeeded,
            OutcomeKind::Executed,
        ),
        StepStatus::Failed { error } => (
            ExecutionStage::Execution,
            StageResult::Failed {
                error: SafeText::sanitize(error),
            },
            OutcomeKind::ExecutionFailed,
        ),
    };
    let logs: Vec<&[u8]> = step.logs.iter().map(|l| l.as_bytes()).collect();
    let observation = ExecutionObservation {
        case_id: Id::try_from(format!("{scenario}/{}", step.index))?,
        request_sha256: Evidence::Unknown,
        runtime_sha256: runtime_sha256.clone(),
        stage,
        validation: Evidence::Unknown,
        program: Evidence::observed(program),
        accounts: match (&step.raw_before, &step.raw_after) {
            (Some(before), Some(after)) => Evidence::observed(migrate_accounts(before, after)?),
            _ => Evidence::Unknown,
        },
        fee_lamports: Evidence::Unknown,
        nonce: Evidence::Unknown,
        compute_units: Evidence::observed(DecimalU64(step.compute_units)),
        invocations: Evidence::optional(
            step.observation
                .as_ref()
                .filter(|o| !o.invocations.is_empty())
                .map(|o| o.invocation_graph(&[])),
            Evidence::Unknown,
        ),
        logs_sha256: Evidence::observed(Digest::framed(&logs)),
        logs_truncated: Evidence::Unknown,
        outcome: Outcome::of(outcome),
        limitations: vec![SafeText::try_from(
            "Migrated from a v1 trace. Fields that v1 did not record are unknown.",
        )?],
    };
    observation.validate()?;
    Ok(observation)
}

fn migrate_accounts(
    before: &RawSnapshot,
    after: &RawSnapshot,
) -> Result<Vec<AccountObservation>, ContractError> {
    // An account missing from one v1 list was not listed. That does not say it did not exist.
    let side = |found: Option<&RawAccount>| -> Result<Evidence<AccountState>, ContractError> {
        Ok(Evidence::optional(
            found.map(migrate_account).transpose()?,
            Evidence::Unknown,
        ))
    };
    let mut addresses: Vec<&str> = before
        .accounts
        .iter()
        .chain(&after.accounts)
        .map(|a| a.address.as_str())
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
        .into_iter()
        .map(|address| {
            Ok(AccountObservation::new(
                Key32::try_from(address)?,
                side(before.by_address(address))?,
                side(after.by_address(address))?,
            ))
        })
        .collect()
}

fn migrate_account(raw: &RawAccount) -> Result<AccountState, ContractError> {
    let data = HexBytes::try_from(raw.data_hex.as_str())?.to_bytes();
    ensure(
        data.len() == raw.data_len,
        "data_len",
        "it is not the length of the recorded data",
    )?;
    Ok(AccountState {
        owner: Key32::try_from(raw.owner.as_str())?,
        lamports: DecimalU64(raw.lamports),
        executable: raw.executable,
        rent_epoch: Evidence::Unknown,
        data_len: u32::try_from(data.len()).map_err(|e| ContractError::Malformed(e.to_string()))?,
        data_sha256: Digest::of_bytes(&data),
    })
}

// Envelope ---------------------------------------------------------------------------------------

/// The build that produced a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    /// Component name.
    pub name: Id,
    /// Component version.
    pub version: Id,
    /// Source revision, when the build supplies it.
    pub revision: Evidence<Id>,
}

/// A scoped reference to a saved artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// Stable ID.
    pub id: Id,
    /// SHA-256 of the artifact bytes.
    pub sha256: Digest,
}

/// The one record an envelope carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub enum ExecutionRecord {
    /// First message of a backend, before any setup.
    Handshake {
        /// Runtime.
        identity: Box<RuntimeIdentityV2>,
        /// Capabilities.
        capabilities: BackendCapabilities,
    },
    /// Limits of a session.
    Limits(ExecutionLimits),
    /// Starting state.
    Fixture(FixtureManifest),
    /// Case to execute.
    Request(Box<ExecutionRequest>),
    /// Snapshot reference.
    Snapshot(SnapshotRef),
    /// Result of a case.
    Observation(Box<ExecutionObservation>),
    /// Failure without an observation.
    Failure(BackendError),
    /// Losses of a v1 document.
    Migration(MigrationSidecar),
}

impl ExecutionRecord {
    /// The runtime the record is bound to, if any.
    pub fn runtime_sha256(&self) -> Option<Digest> {
        match self {
            Self::Handshake { identity, .. } => Some(identity.digest()),
            Self::Request(request) => Some(request.runtime_sha256.clone()),
            Self::Snapshot(snapshot) => Some(snapshot.runtime_sha256.clone()),
            Self::Observation(observation) => Some(observation.runtime_sha256.clone()),
            Self::Limits(_) | Self::Fixture(_) | Self::Failure(_) | Self::Migration(_) => None,
        }
    }

    fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Handshake {
                identity,
                capabilities,
            } => {
                identity.validate()?;
                capabilities.validate()
            }
            Self::Limits(limits) => limits.validate(),
            Self::Fixture(fixture) => fixture.validate(),
            Self::Request(request) => request.validate(),
            Self::Snapshot(_) => Ok(()),
            Self::Observation(observation) => observation.validate(),
            Self::Failure(failure) => failure.validate(),
            Self::Migration(sidecar) => ensure(
                ascending(&sidecar.field_losses, |f| f.clone()),
                "field_losses",
                "not sorted and unique",
            ),
        }
    }
}

/// One EXEC-1 record with its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEnvelope {
    /// [`EXECUTION_SCHEMA`].
    pub schema: String,
    /// [`EXECUTION_VERSION`].
    pub schema_version: u16,
    /// Producer.
    pub producer: Producer,
    /// Digest of the assessed target. Absent when the record has none.
    pub target_sha256: Evidence<Digest>,
    /// Digest of the input the record was made from. Absent when it has none.
    pub input_sha256: Evidence<Digest>,
    /// Digest of the effective configuration. Absent when the record has none.
    pub configuration_sha256: Evidence<Digest>,
    /// [`RuntimeIdentityV2::digest`], when a runtime is involved.
    pub runtime_sha256: Option<Digest>,
    /// Saved evidence, sorted by ID.
    pub evidence: Vec<EvidenceRef>,
    /// What the record does not establish.
    pub limitations: Vec<SafeText>,
    /// The record.
    pub body: ExecutionRecord,
}

impl ExecutionEnvelope {
    /// Wrap a record. The runtime digest is taken from the record. The target, input and
    /// configuration digests start as unknown.
    pub fn new(producer: Producer, body: ExecutionRecord) -> Self {
        Self {
            schema: EXECUTION_SCHEMA.into(),
            schema_version: EXECUTION_VERSION,
            producer,
            target_sha256: Evidence::Unknown,
            input_sha256: Evidence::Unknown,
            configuration_sha256: Evidence::Unknown,
            runtime_sha256: body.runtime_sha256(),
            evidence: Vec::new(),
            limitations: Vec::new(),
            body,
        }
    }

    /// Parse and validate one envelope of at most [`MAX_ENVELOPE_BYTES`].
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let envelope: Self = super::parse_strict(
            text,
            MAX_ENVELOPE_BYTES,
            EXECUTION_SCHEMA,
            EXECUTION_VERSION,
        )?;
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
            self.evidence.len() <= MAX_EVIDENCE && ascending(&self.evidence, |e| e.id.clone()),
            "evidence",
            format!("expected at most {MAX_EVIDENCE}, sorted and unique"),
        )?;
        self.body.validate()?;
        let bound = self.body.runtime_sha256();
        ensure(
            bound.is_none() || bound == self.runtime_sha256,
            "runtime_sha256",
            "it is not the runtime of the record",
        )
    }
}

// Backend ----------------------------------------------------------------------------------------

/// A session, meaningful only in the process that opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub u64);

/// Cancellation and deadline of one execution.
pub trait ExecutionControl: Send + Sync {
    /// Whether to stop as soon as possible.
    fn cancellation_requested(&self) -> bool;
    /// Time left.
    fn remaining_ms(&self) -> u64;
}

/// A runtime that can execute requests.
pub trait ExecutionBackend {
    /// Measured identity.
    fn identity(&self) -> &RuntimeIdentityV2;
    /// What it can do and enforce.
    fn capabilities(&self) -> BackendCapabilities;
    /// Open a session on a fixture.
    fn prepare(
        &mut self,
        fixture: &FixtureManifest,
        limits: &ExecutionLimits,
    ) -> Result<SessionId, SetupError>;
    /// Record the current state.
    fn snapshot(&mut self, session: SessionId) -> Result<SnapshotRef, SetupError>;
    /// Return to a recorded state. Refuse a snapshot of another runtime or fixture.
    fn restore(&mut self, session: SessionId, snapshot: &SnapshotRef) -> Result<(), SetupError>;
    /// Execute one request. Implementations call [`ExecutionRequest::admit`] first.
    fn execute(
        &mut self,
        session: SessionId,
        request: &ExecutionRequest,
        control: &dyn ExecutionControl,
        progress: &dyn ProgressSink,
    ) -> Result<ExecutionObservation, BackendError>;
    /// Close a session. Closing it again does nothing.
    fn close(&mut self, session: SessionId);
}
