//! Emits PROGRESS-1 updates at the executor call boundary.
//!
//! The emitter reads what a call returned. It never changes a transaction, an account or a report,
//! so the result is the same with any sink, including [`Discard`].

use solana_instruction::Instruction;
use tokenscope_model::r3::execution_v2::{
    BackendError, ExecutionControl, ExecutionStage, OutcomeKind,
};
use tokenscope_model::r3::progress::{
    Metric, MetricKind, MetricQuality, OperationKind, OperationState, ProgressDiagnostic,
    ProgressSink, ProgressStage, ProgressUpdate,
};
use tokenscope_model::r3::{ContractError, DecimalU64, Id, SafeText};

use crate::{ExecReport, Harness};

/// A sink that drops every update.
#[derive(Debug, Clone, Copy, Default)]
pub struct Discard;

impl ProgressSink for Discard {
    fn emit(&self, _: ProgressUpdate) {}
}

/// Tracks one operation and sends each change to a sink. Every update holds all counters, so a
/// consumer can lose intermediate updates.
pub struct ProgressEmitter<'a> {
    sink: &'a dyn ProgressSink,
    latest: ProgressUpdate,
}

impl<'a> ProgressEmitter<'a> {
    /// Start an operation in the queued state and emit it.
    pub fn new(kind: OperationKind, sink: &'a dyn ProgressSink) -> Self {
        let latest = ProgressUpdate::new(kind, OperationState::Queued, ProgressStage::Queue);
        sink.emit(latest.clone());
        Self { sink, latest }
    }

    /// The last emitted update.
    pub fn latest(&self) -> &ProgressUpdate {
        &self.latest
    }

    /// Change the state or stage. An invalid change is refused and emits nothing. A failure needs a
    /// reason, so it goes through [`stop`](Self::stop).
    pub fn enter(
        &mut self,
        state: OperationState,
        stage: ProgressStage,
    ) -> Result<(), ContractError> {
        self.advance(state, stage, None)
    }

    /// End the operation for `error`: through the cancellation states for `cancelled`, as
    /// interrupted for `interrupted`, and as failed for every other outcome.
    pub fn stop(&mut self, error: &BackendError) -> Result<(), ContractError> {
        let diagnostic = Some(ProgressDiagnostic {
            code: error.code.clone(),
            message: error.reason.clone(),
        });
        let states: &[OperationState] = match error.outcome {
            OutcomeKind::Cancelled => &[
                OperationState::CancelRequested,
                OperationState::Stopping,
                OperationState::Cancelled,
            ],
            OutcomeKind::Interrupted => &[OperationState::Interrupted],
            _ => &[OperationState::Failed],
        };
        for state in states {
            // The coordinator may already have announced the cancellation.
            if *state != self.latest.state {
                self.advance(*state, ProgressStage::Cleanup, diagnostic.clone())?;
            }
        }
        Ok(())
    }

    /// Add `by` to a counter and emit. `total` is the known amount of work, if there is one. It is
    /// dropped when the counter passes it, because it was then not the total.
    pub fn count(
        &mut self,
        name: &str,
        unit: &str,
        by: u64,
        total: Option<u64>,
    ) -> Result<(), ContractError> {
        let mut next = self.latest.clone();
        add(&mut next, name, unit, by, total)?;
        self.publish(next)
    }

    /// Execute `instructions` atomically, as the adapters do, and emit the updated counters.
    ///
    /// Cancellation and the deadline are read before the call. A started transaction always
    /// finishes: Mollusk has no safe way to stop it, and its report is returned.
    pub fn execute(
        &mut self,
        harness: &Harness,
        instructions: &[Instruction],
        control: &dyn ExecutionControl,
    ) -> Result<ExecReport, BackendError> {
        if control.cancellation_requested() {
            return Err(refused(
                OutcomeKind::Cancelled,
                "cancelled",
                "cancelled before the transaction started",
            ));
        }
        if control.remaining_ms() == 0 {
            return Err(refused(
                OutcomeKind::Interrupted,
                "deadline_exceeded",
                "no time was left before the transaction started",
            ));
        }
        let report = match instructions {
            [one] => harness.execute_logged(one),
            all => harness.execute_transaction_logged(all),
        };
        let mut next = self.latest.clone();
        let counted = add(&mut next, "transactions", "count", 1, None)
            .and_then(|()| {
                let failed = u64::from(report.error.is_some());
                add(&mut next, "transactions_failed", "count", failed, None)
            })
            .and_then(|()| {
                add(
                    &mut next,
                    "compute_units",
                    "units",
                    report.compute_units,
                    None,
                )
            });
        // Telemetry that does not fit the contract is lost. The result is not.
        if counted.is_ok() {
            let _ = self.publish(next);
        }
        Ok(report)
    }

    fn advance(
        &mut self,
        state: OperationState,
        stage: ProgressStage,
        error: Option<ProgressDiagnostic>,
    ) -> Result<(), ContractError> {
        self.publish(ProgressUpdate {
            state,
            stage,
            error,
            ..self.latest.clone()
        })
    }

    fn publish(&mut self, next: ProgressUpdate) -> Result<(), ContractError> {
        next.validate()?;
        self.latest.check_next(&next)?;
        self.latest = next;
        self.sink.emit(self.latest.clone());
        Ok(())
    }
}

fn add(
    update: &mut ProgressUpdate,
    name: &str,
    unit: &str,
    by: u64,
    total: Option<u64>,
) -> Result<(), ContractError> {
    let name = Id::try_from(name)?;
    let found = update.metrics.binary_search_by(|m| m.name.cmp(&name));
    let before = match found {
        Ok(i) => update.metrics[i].value.map_or(0, |v| v.0),
        Err(_) => 0,
    };
    let value = before.saturating_add(by);
    let metric = Metric {
        name,
        kind: MetricKind::Counter,
        unit: Id::try_from(unit)?,
        value: Some(DecimalU64(value)),
        total: total.filter(|t| value <= *t).map(DecimalU64),
        quality: if before.checked_add(by).is_some() {
            MetricQuality::Measured
        } else {
            MetricQuality::Truncated
        },
    };
    match found {
        Ok(i) => update.metrics[i] = metric,
        Err(i) => update.metrics.insert(i, metric),
    }
    Ok(())
}

fn refused(outcome: OutcomeKind, code: &str, reason: &str) -> BackendError {
    BackendError {
        outcome,
        stage: ExecutionStage::Validation,
        code: Id::try_from(code).expect("a literal ID"),
        reason: SafeText::sanitize(reason),
    }
}
