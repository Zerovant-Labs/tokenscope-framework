//! An engine that collects observed instruction coverage for one built-in escrow target.
//!
//! One engine per target: an escrow adapter registers under both escrow target IDs, so a single
//! engine cannot hold a vulnerable and a corrected observing adapter at once.

use std::num::NonZeroUsize;
use std::path::Path;

use tokenscope_adapter::{EscrowAdapter, EscrowFlavor, default_program_dir};

use crate::Engine;

/// An [`Engine`] whose runs of `target` carry `trace.instruction_coverage`, retaining at most
/// `limit` unique locations per run. `program_dir` defaults to the usual lookup. A target that is not
/// a built-in escrow is an error: coverage collection is not wired for other adapters.
pub fn observing_engine(
    target: &str,
    program_dir: Option<&Path>,
    limit: NonZeroUsize,
) -> Result<Engine, String> {
    let flavor = EscrowFlavor::from_target_id(target)
        .ok_or_else(|| format!("observed coverage is not available for target `{target}`"))?;
    let dir = program_dir.map_or_else(default_program_dir, Path::to_path_buf);
    let mut engine = Engine::new();
    engine.register_target(
        EscrowAdapter::with_program_dir(flavor, dir).with_observed_coverage(limit),
    );
    Ok(engine)
}
