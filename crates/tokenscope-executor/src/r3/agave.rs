//! The reference profile: a pinned local Agave `solana-test-validator`.
//!
//! The worker is the isolated `runtimes/agave-reference` workspace. It speaks the protocol of the
//! LiteSVM worker, so the same parent bounds it, stops it and checks what it sends. One session is
//! one fresh genesis, and a snapshot restores only the start state.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use tokenscope_model::r3::{
    Digest, Key32,
    execution_v2::{BackendError, SnapshotScope},
};

use super::{litesvm::LiteSvmBackend, mollusk::FixtureBlobs};

/// The parent of a reference worker. The protocol is the same, so it is the same type.
pub type ReferenceBackend = LiteSvmBackend;

/// `solana-test-validator` of official Anza release archives, by version and host triple. Agave
/// publishes no macOS archive from 4.5.0, so pin the digest of a source build there.
const OFFICIAL: [(&str, &str, &str); 3] = [
    (
        "4.4.2",
        "aarch64-apple-darwin",
        "fe328fd16dfbf679588f8cc8294da0dc847131daf9abd9c71a627161b12d1dfd",
    ),
    (
        "4.4.2",
        "x86_64-unknown-linux-gnu",
        "0aa5970730b3f085b2fc38b60a602f5650ad220f9352b4416b46109cb53d7864",
    ),
    (
        "4.5.1",
        "x86_64-unknown-linux-gnu",
        "ac329c2c5c059063d1fab39d334e40b6d7346ef0fc2310d2d650624d3e87a8e7",
    ),
];

/// The digest of an official validator, if this crate pins one for the version and host.
pub fn official_sha256(version: &str, host_triple: &str) -> Option<Digest> {
    let found = OFFICIAL
        .iter()
        .find(|(v, triple, _)| *v == version && *triple == host_triple)?;
    Digest::try_from(found.2.to_string()).ok()
}

/// Which validator a worker runs, and how.
#[derive(Debug, Clone)]
pub struct ReferenceProfile {
    /// The `solana-test-validator` binary.
    pub validator: PathBuf,
    /// The digest that the binary must have.
    pub validator_sha256: Digest,
    /// Features to deactivate in genesis. Each must be active in the default genesis.
    pub deactivate: Vec<Key32>,
    /// First port of the validator. `None` takes a free block. A fixed port serves one session, and a
    /// restore gives `port_in_use`.
    pub rpc_port: Option<u16>,
    /// Time for one validator to become ready.
    pub startup_ms: u32,
}

impl ReferenceProfile {
    /// The default genesis of a pinned binary, with the EXEC-1 reference startup deadline.
    pub fn new(validator: PathBuf, validator_sha256: Digest) -> Self {
        Self {
            validator,
            validator_sha256,
            deactivate: Vec::new(),
            rpc_port: None,
            startup_ms: 120_000,
        }
    }
}

/// Measure the reference that a worker binary runs. Build the worker with
/// `cargo build --release --locked` in `runtimes/agave-reference`.
pub fn reference_backend(
    worker: &Path,
    blobs: FixtureBlobs,
    profile: &ReferenceProfile,
) -> Result<ReferenceBackend, BackendError> {
    let path = profile.validator.to_string_lossy().into_owned();
    let mut args = vec![
        "--validator".to_string(),
        path,
        "--validator-sha256".to_string(),
        profile.validator_sha256.to_string(),
        "--startup-ms".to_string(),
        profile.startup_ms.to_string(),
    ];
    if let Some(port) = profile.rpc_port {
        args.extend(["--rpc-port".to_string(), port.to_string()]);
    }
    for id in &profile.deactivate {
        args.extend(["--deactivate".to_string(), id.to_string()]);
    }
    // A worker measures one genesis before it answers, and two when it deactivates features.
    let startup = Duration::from_millis(u64::from(profile.startup_ms) * 2 + 10_000);
    LiteSvmBackend::start(worker, blobs, args, startup, SnapshotScope::FreshGenesis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_official_pin_is_a_digest() {
        for (version, triple, _) in OFFICIAL {
            assert!(
                official_sha256(version, triple).is_some(),
                "{version} {triple}"
            );
        }
        assert!(official_sha256("4.5.1", "aarch64-apple-darwin").is_none());
    }
}
