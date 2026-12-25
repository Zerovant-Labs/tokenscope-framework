//! Typed data model shared by every TokenScope component.
//!
//! Nothing in this crate executes programs or touches the network; it only
//! defines serializable, validated data.

mod campaign;
pub mod campaign_analysis;
pub mod compatibility_profile;
mod corpus;
mod error;
pub mod evidence_view;
mod finding;
pub mod invocation_graph;
pub mod r3;
mod raw_state;
mod reference;
pub mod runtime_comparison;
pub mod runtime_identity;
mod scenario;
pub mod surface;
pub mod trace;

pub use campaign::{Campaign, RunRecord, Totals};
pub use corpus::{CorpusCase, Expectation};
pub use error::ModelError;
pub use finding::{Finding, OutcomeClass, Reproduction, Severity, StateDelta};
pub use raw_state::{RawAccount, RawSnapshot};
pub use reference::*;
pub use scenario::{
    Action, MAX_ACTIONS, MAX_BASIS_POINTS, MAX_EXTENSIONS, MAX_NAME_LEN, MintExtension, MintSpec,
    Mismatch, Scenario, TransferFeeParams,
};
pub use trace::{
    AccountRef, CampaignPropertyNamespace, DeclarationMatch, ExecutionProvenance, ExecutionTrace,
    INSTRUCTION_COVERAGE_VERSION, IdentityBinding, InstructionCoverageObservation,
    ObservationModel, ObservedBinaryLocations, ObservedPrivilegeChange, ObservedProgramInvocation,
    ObservedStateDelta, ObservedValueFlow, RequiredPropertyEvidence, RequiredPropertyOutcome,
    RequiredPropertyPosition, RequiredPropertyRecord, Snapshot, StepObservation, StepRecord,
    StepStatus, UNOBSERVABLE_BALANCE_KIND,
};

/// Version of the persisted JSON formats produced by this crate (see `FORMAT.md`).
pub const SCHEMA_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_is_one() {
        assert_eq!(SCHEMA_VERSION, 1);
    }
}
