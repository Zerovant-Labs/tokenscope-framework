//! Target adapters.
//!
//! A program ID alone does not define behavior: an adapter says how to deploy the program, set up
//! its accounts, build its instructions, and observe its state. [`EscrowAdapter`] targets the demo
//! escrow in `programs/demo-escrow`; [`GenericSbfAdapter`] runs any compiled SBF program described
//! by a JSON spec and evaluates the spec's declarative checks.

mod escrow;
pub mod generic_checks;
pub mod generic_sbf;
pub mod r3;
pub mod strict_config;

pub use escrow::{EscrowAdapter, EscrowFlavor, EscrowSession, PreparedEscrow, default_program_dir};
pub use generic_checks::{
    CheckFinding, CheckLocation, CheckSpec, QuantitySpec, evaluate_checks, findings_to_sarif,
};
pub use generic_sbf::{
    AccountSetupSpec, ExtraProgramSpec, GenericBatchOutput, GenericBatchSpec, GenericSbfAdapter,
    GenericSbfConfig, GenericSbfSession, MintSetupSpec, ObservedPrivilegeChange,
    ObservedStateDelta, ObservedValueFlow, SbfAccountMetaSpec, SbfCallObservation, SbfCallSpec,
    SbfRpcHandler, SbfRpcRequest, SeedSpec, U64FieldSpec,
};
use std::sync::OnceLock;
pub use strict_config::{
    ConfigDiagnostic, ConfigError, ConfigErrorKind, MAX_CONFIG_DOCUMENT_BYTES, MAX_CONFIG_VALUES,
    MAX_PROGRAM_BYTES, MAX_TOTAL_PROGRAM_BYTES, ProgramByteBudget, parse_strict_config,
    read_strict_config,
};
pub use tokenscope_executor::ExecError;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::trace::{ExecutionEnvironment, PROVENANCE_VERSION, RuntimeEnvironment};
use tokenscope_model::{ExecutionTrace, Scenario};

static RUNTIME_ENVIRONMENT: OnceLock<RuntimeEnvironment> = OnceLock::new();

/// Supply the host's effective runtime identity once, before producing evidence.
/// Identical re-registration is allowed.
pub fn set_runtime_environment(mut environment: RuntimeEnvironment) -> Result<(), &'static str> {
    if environment.name.trim().is_empty()
        || environment.version.trim().is_empty()
        || environment
            .features
            .iter()
            .any(|feature| feature.trim().is_empty())
    {
        return Err("runtime name, version and feature names must be nonempty");
    }
    environment.features.sort();
    environment.features.dedup();
    if RUNTIME_ENVIRONMENT.get_or_init(|| environment.clone()) == &environment {
        Ok(())
    } else {
        Err("a different runtime environment has already been set")
    }
}

static RUNTIME_DEPENDENCY_LOCK_SHA256: OnceLock<&'static str> = OnceLock::new();

/// Configure the application's build-time Cargo.lock digest before starting execution.
/// Repeated calls with the same lowercase SHA-256 are accepted. Invalid or conflicting
/// digests return an error. Standalone callers may omit this and record `unavailable`.
pub fn set_runtime_dependency_lock_sha256(sha256: &'static str) -> Result<(), &'static str> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("expected a lowercase SHA-256 digest");
    }
    if *RUNTIME_DEPENDENCY_LOCK_SHA256.get_or_init(|| sha256) == sha256 {
        Ok(())
    } else {
        Err("a different runtime dependency lock digest has already been set")
    }
}

fn registered_runtime_dependency_lock_sha256() -> Option<&'static str> {
    RUNTIME_DEPENDENCY_LOCK_SHA256.get().copied()
}

fn runtime_dependency_lock_sha256() -> String {
    registered_runtime_dependency_lock_sha256()
        .unwrap_or("unavailable")
        .to_owned()
}

/// Declared capabilities of a target adapter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterCapabilities {
    /// Whether this adapter captures raw account state alongside domain snapshots.
    pub raw_state_capture: bool,
    /// Whether this adapter supports multi-instruction atomic transactions.
    pub multi_instruction: bool,
    /// Whether this adapter supports CPI tracing.
    pub cpi_tracing: bool,
    /// Whether this adapter supports multiple programs in one environment.
    pub multi_program: bool,
    /// Whether this adapter supports custom account decoders.
    pub custom_decoders: bool,
}

/// Version information for a target adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterVersion {
    /// Adapter name.
    pub name: String,
    /// Semantic version string.
    pub version: String,
    /// Schema version this adapter produces.
    pub schema_version: u32,
}

/// Common contract for program target adapters.
///
/// An adapter encapsulates program-specific deployment, account provisioning,
/// instruction encoding, and state observation over real Solana VM execution.
///
/// Required methods define the minimal contract. Default methods extend the
/// adapter with metadata and generic state capture that existing adapters get
/// for free without breaking changes.
pub trait TargetAdapter: Send + Sync {
    /// Target identifier matching [`Scenario::target`].
    fn target_id(&self) -> &str;

    /// Execute the scenario and produce an execution trace with before/after snapshots.
    fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError>;

    /// Execute and capture the available PROVENANCE-1 environment.
    fn run_with_provenance(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError> {
        let mut trace = self.run(scenario)?;
        if trace.environment.is_none() {
            let version = self.version();
            trace.environment = Some(ExecutionEnvironment {
                schema_version: PROVENANCE_VERSION,
                adapter_name: version.name,
                adapter_version: version.version,
                framework_version: env!("CARGO_PKG_VERSION").into(),
                producer_revision: Evidence::optional(
                    option_env!("TOKENSCOPE_FRAMEWORK_REVISION").map(str::to_owned),
                    Evidence::Unknown,
                ),
                runtime: Evidence::optional(
                    RUNTIME_ENVIRONMENT.get().cloned(),
                    Evidence::Unavailable,
                ),
                host_os: std::env::consts::OS.into(),
                host_arch: std::env::consts::ARCH.into(),
                max_scenario_actions: tokenscope_model::MAX_ACTIONS,
                profile: Evidence::Unknown,
                no_adapter_config: self.has_no_separate_adapter_config(),
            });
        }
        Ok(trace)
    }

    /// Whether absence of a separate adapter configuration is established.
    fn has_no_separate_adapter_config(&self) -> bool {
        false
    }

    /// Adapter version and metadata. Override to provide real values.
    fn version(&self) -> AdapterVersion {
        AdapterVersion {
            name: self.target_id().to_string(),
            version: "0.1.0".to_string(),
            schema_version: tokenscope_model::SCHEMA_VERSION,
        }
    }

    /// Declared capabilities of this adapter.
    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities::default()
    }

    /// Human-readable description of the target program this adapter tests.
    fn description(&self) -> &str {
        "No description provided"
    }

    /// List of supported target identifiers. For adapters that handle multiple
    /// flavors (e.g. vulnerable vs corrected), this returns all of them.
    fn supported_targets(&self) -> Vec<&str> {
        vec![self.target_id()]
    }
}

impl TargetAdapter for EscrowAdapter {
    fn has_no_separate_adapter_config(&self) -> bool {
        true
    }

    fn target_id(&self) -> &str {
        self.flavor().target_id()
    }

    fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError> {
        self.run(scenario)
    }

    fn version(&self) -> AdapterVersion {
        escrow_version()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        escrow_capabilities()
    }

    fn description(&self) -> &str {
        ESCROW_DESCRIPTION
    }

    fn supported_targets(&self) -> Vec<&str> {
        vec!["demo-escrow-vulnerable", "demo-escrow-corrected"]
    }
}

impl TargetAdapter for PreparedEscrow {
    fn has_no_separate_adapter_config(&self) -> bool {
        true
    }

    fn target_id(&self) -> &str {
        self.flavor().target_id()
    }

    fn run(&self, scenario: &Scenario) -> Result<ExecutionTrace, ExecError> {
        self.run_prepared(scenario)
    }

    fn version(&self) -> AdapterVersion {
        escrow_version()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        escrow_capabilities()
    }

    fn description(&self) -> &str {
        ESCROW_DESCRIPTION
    }
}

const ESCROW_DESCRIPTION: &str = "Demo escrow adapter for Token-2022 adversarial testing";

fn escrow_version() -> AdapterVersion {
    AdapterVersion {
        name: "EscrowAdapter".to_string(),
        version: "0.1.0".to_string(),
        schema_version: tokenscope_model::SCHEMA_VERSION,
    }
}

fn escrow_capabilities() -> AdapterCapabilities {
    AdapterCapabilities {
        multi_instruction: true,
        multi_program: true,
        ..AdapterCapabilities::default()
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;

    #[test]
    fn escrow_adapter_capabilities_are_declared() {
        let adapter = EscrowAdapter::new(EscrowFlavor::Corrected);
        let caps = adapter.capabilities();
        assert!(caps.multi_instruction);
        assert!(caps.multi_program);
        assert!(!caps.raw_state_capture);
        assert!(!caps.cpi_tracing);
    }

    #[test]
    fn escrow_adapter_version_is_valid() {
        let adapter = EscrowAdapter::new(EscrowFlavor::Vulnerable);
        let ver = adapter.version();
        assert_eq!(ver.name, "EscrowAdapter");
        assert_eq!(ver.schema_version, tokenscope_model::SCHEMA_VERSION);
    }

    #[test]
    fn escrow_adapter_lists_both_targets() {
        let adapter = EscrowAdapter::new(EscrowFlavor::Corrected);
        let targets = adapter.supported_targets();
        assert!(targets.contains(&"demo-escrow-vulnerable"));
        assert!(targets.contains(&"demo-escrow-corrected"));
    }

    #[test]
    fn default_capabilities_are_all_false() {
        let caps = AdapterCapabilities::default();
        assert!(!caps.raw_state_capture);
        assert!(!caps.multi_instruction);
        assert!(!caps.cpi_tracing);
        assert!(!caps.multi_program);
        assert!(!caps.custom_decoders);
    }
}
