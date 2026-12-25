//! PROGRESS-1: bounded semantic updates that an engine emits while it works.
//!
//! An update never carries raw cases, account bytes, logs or secrets, and nothing an engine
//! computes depends on it. The coordinator adds job identity, sequence, attempt and clocks (OPS-1).

use serde::{Deserialize, Serialize};

use super::{ContractError, DecimalU64, Id, SafeText, ascending, canonical_json, ensure};

/// Schema identifier of [`ProgressUpdate`].
pub const PROGRESS_SCHEMA: &str = "tokenscope.progress.v1";
/// Version of [`ProgressUpdate`].
pub const PROGRESS_VERSION: u16 = 1;
/// Manifest digest of the frozen PROGRESS-1 schema and fixtures.
pub const PROGRESS_1_SHA256: &str =
    "cd7d112f7a1a95f0bc2ea6a2106856ff1f018c7814850ea529c60f3602f11ac0";
/// Longest serialized update in bytes.
pub const MAX_PROGRESS_BYTES: usize = 16 * 1024;
/// Most metrics in one update.
pub const MAX_METRICS: usize = 64;

/// The operation an update belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// Backend and fixture setup.
    Setup,
    /// Target discovery.
    Discovery,
    /// Property assessment.
    Assessment,
    /// Generated campaign.
    Campaign,
    /// Differential comparison.
    Differential,
    /// Replay of a recorded case.
    Replay,
    /// Minimization of a failing case.
    Minimize,
    /// Token compatibility.
    Compatibility,
    /// Protocol pack.
    Pack,
    /// Analysis tools.
    Analysis,
    /// Upgrade comparison.
    Upgrade,
    /// Monitoring.
    Monitor,
    /// Evidence export.
    Export,
}

/// What the engine is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStage {
    /// Waiting to start.
    Queue,
    /// Version and capability handshake.
    Handshake,
    /// Fetching inputs.
    Fetch,
    /// Validating inputs.
    Validate,
    /// Materializing the fixture.
    Prepare,
    /// Executing cases.
    Execute,
    /// Evaluating properties or comparisons.
    Evaluate,
    /// Reducing a case.
    Minimize,
    /// Persisting evidence.
    Persist,
    /// Releasing resources.
    Cleanup,
}

/// Lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Accepted, not started.
    Queued,
    /// Setting up.
    Preparing,
    /// Working.
    Running,
    /// Stopped at a checkpoint by request.
    Paused,
    /// Restarting from a checkpoint.
    Resuming,
    /// Cancellation was requested.
    CancelRequested,
    /// Workers are stopping.
    Stopping,
    /// Ended by cancellation, after acknowledgment or recorded termination.
    Cancelled,
    /// Ended with a durable result.
    Completed,
    /// Ended with an error.
    Failed,
    /// Ended without acknowledgment. Can resume from a compatible checkpoint.
    Interrupted,
}

impl OperationState {
    /// Every state.
    pub const ALL: [Self; 11] = [
        Self::Queued,
        Self::Preparing,
        Self::Running,
        Self::Paused,
        Self::Resuming,
        Self::CancelRequested,
        Self::Stopping,
        Self::Cancelled,
        Self::Completed,
        Self::Failed,
        Self::Interrupted,
    ];

    /// Whether the state can never change again.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Cancelled | Self::Completed | Self::Failed)
    }

    /// Whether `next` is a permitted change of state. Staying in a state is not a change.
    pub fn can_become(self, next: Self) -> bool {
        use OperationState::*;
        let active = !self.is_terminal() && !matches!(self, Queued | Interrupted);
        match next {
            Queued => false,
            Preparing => self == Queued,
            Running => matches!(self, Preparing | Resuming),
            Paused | Completed => self == Running,
            Resuming => matches!(self, Paused | Interrupted),
            CancelRequested => {
                matches!(self, Queued | Preparing | Running | Paused | Resuming)
            }
            Stopping => self == CancelRequested,
            Cancelled => self == Stopping,
            Failed | Interrupted => active,
        }
    }

    /// Change state, or refuse without a change.
    pub fn transition(self, next: Self) -> Result<Self, ContractError> {
        if self.can_become(next) {
            Ok(next)
        } else {
            Err(ContractError::InvalidTransition {
                from: self.wire_name(),
                to: next.wire_name(),
            })
        }
    }

    fn wire_name(self) -> String {
        canonical_json(&self).trim_matches('"').to_string()
    }
}

/// How a metric accumulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    /// Never decreases.
    Counter,
    /// Replaces the earlier value.
    Gauge,
}

/// How a metric value was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricQuality {
    /// Counted exactly.
    Measured,
    /// Estimated from samples.
    Sampled,
    /// Not available, so `value` is null. Never reported as zero.
    Unavailable,
    /// A lower bound, because collection was capped.
    Truncated,
}

/// One counter or gauge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    /// Name, unique in the update.
    pub name: Id,
    /// Accumulation.
    pub kind: MetricKind,
    /// Unit, for example `cases` or `bytes`.
    pub unit: Id,
    /// Value. Null exactly when `quality` is `unavailable`.
    pub value: Option<DecimalU64>,
    /// Known amount of work. Null for open-ended work, which then has no percentage.
    pub total: Option<DecimalU64>,
    /// How the value was obtained.
    pub quality: MetricQuality,
}

/// A classified diagnostic with no raw payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressDiagnostic {
    /// Stable code.
    pub code: Id,
    /// Sanitized explanation.
    pub message: SafeText,
}

/// One engine update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressUpdate {
    /// [`PROGRESS_SCHEMA`].
    pub schema: String,
    /// [`PROGRESS_VERSION`].
    pub schema_version: u16,
    /// Operation.
    pub kind: OperationKind,
    /// Lifecycle state.
    pub state: OperationState,
    /// Current stage.
    pub stage: ProgressStage,
    /// Metrics, sorted by name.
    pub metrics: Vec<Metric>,
    /// Sanitized status text.
    pub message: Option<SafeText>,
    /// Diagnostic. Required when `state` is `failed`.
    pub error: Option<ProgressDiagnostic>,
}

impl ProgressUpdate {
    /// An update with no metrics, message or diagnostic.
    pub fn new(kind: OperationKind, state: OperationState, stage: ProgressStage) -> Self {
        Self {
            schema: PROGRESS_SCHEMA.into(),
            schema_version: PROGRESS_VERSION,
            kind,
            state,
            stage,
            metrics: Vec::new(),
            message: None,
            error: None,
        }
    }

    /// Parse and validate one update.
    pub fn from_json(text: &str) -> Result<Self, ContractError> {
        let update: Self =
            super::parse_strict(text, MAX_PROGRESS_BYTES, PROGRESS_SCHEMA, PROGRESS_VERSION)?;
        update.validate()?;
        Ok(update)
    }

    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// Check the rules that the field types do not express.
    pub fn validate(&self) -> Result<(), ContractError> {
        ensure(
            self.metrics.len() <= MAX_METRICS,
            "metrics",
            format!("more than {MAX_METRICS} entries"),
        )?;
        ensure(
            ascending(&self.metrics, |m| m.name.clone()),
            "metrics",
            "names are not sorted and unique",
        )?;
        for metric in &self.metrics {
            ensure(
                metric.value.is_none() == (metric.quality == MetricQuality::Unavailable),
                "metrics",
                "a value is null exactly when it is unavailable",
            )?;
            ensure(
                metric.total.is_none() || metric.value <= metric.total,
                "metrics",
                "a value exceeds its known total",
            )?;
        }
        ensure(
            self.state != OperationState::Failed || self.error.is_some(),
            "error",
            "a failed state needs a diagnostic",
        )
    }

    /// Check that `next` can follow this update: same operation, permitted state, no counter that
    /// goes down. Updates may be coalesced by the coordinator, so check at the producer.
    pub fn check_next(&self, next: &Self) -> Result<(), ContractError> {
        ensure(self.kind == next.kind, "kind", "the operation changed")?;
        if self.state != next.state {
            self.state.transition(next.state)?;
        }
        for metric in next
            .metrics
            .iter()
            .filter(|m| m.kind == MetricKind::Counter)
        {
            let earlier = self.metrics.iter().find(|m| m.name == metric.name);
            ensure(
                metric.value.is_none() || earlier.is_none_or(|e| e.value <= metric.value),
                "metrics",
                "a counter went down",
            )?;
        }
        Ok(())
    }
}

/// Receives updates. It returns nothing, so a sink cannot change an engine's result.
pub trait ProgressSink: Send + Sync {
    /// Take one update without blocking the engine.
    fn emit(&self, event: ProgressUpdate);
}
