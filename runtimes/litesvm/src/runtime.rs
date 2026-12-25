//! The configured runtime: what is active, measured from LiteSVM itself before any request.

use litesvm::LiteSVM;
use solana_account::ReadableAccount;
use solana_address::Address;
use solana_compute_budget::compute_budget::ComputeBudget;
use solana_hash::Hash;
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        Digest, Id, Key32, SafeText,
        execution_v2::{
            BackendCapabilities, BackendError, Capability, CapabilityId, CapabilityStatus,
            OutcomeKind, ProgramIdentity, RuntimeIdentityV2,
        },
    },
    runtime_identity::RuntimeIdentity,
};

use crate::{failure, refused, setup};

const LOCK: &str = include_str!("../Cargo.lock");
/// Transactions that the runtime remembers, so that a repeated one is rejected.
pub const HISTORY: usize = 1024;

/// Changes to the mainnet feature set of LiteSVM.
#[derive(Default)]
pub struct Profile {
    pub activate: Vec<String>,
    pub deactivate: Vec<String>,
}

pub struct Runtime {
    /// The state that every session starts from.
    pub base: LiteSVM,
    pub blockhash: Hash,
    pub compute_budget: ComputeBudget,
    pub identity: RuntimeIdentityV2,
    pub capabilities: BackendCapabilities,
}

pub fn key(address: &Address) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

pub fn address(key: &Key32) -> Address {
    Address::new_from_array(key.to_bytes())
}

/// The version of a package in the lock file that this binary was built from.
fn locked_version(package: &str) -> String {
    LOCK.split("[[package]]")
        .find_map(|entry| {
            let rest = entry
                .trim_start()
                .strip_prefix(&format!("name = \"{package}\"\n"))?;
            rest.strip_prefix("version = \"")?.split('"').next()
        })
        .expect("the package is locked")
        .to_string()
}

impl Runtime {
    pub fn measure(profile: &Profile) -> Result<Self, BackendError> {
        let mut features = LiteSVM::mainnet_feature_set();
        let changes = profile.activate.iter().map(|id| (id, true));
        for (id, active) in changes.chain(profile.deactivate.iter().map(|id| (id, false))) {
            let known = Address::try_from(id.as_str())
                .ok()
                .filter(|id| features.active().contains_key(id) || features.inactive().contains(id))
                .ok_or_else(|| {
                    failure(
                        OutcomeKind::Unsupported,
                        "unknown_feature",
                        "the runtime does not know a requested feature",
                    )
                })?;
            if active {
                features.activate(&known, 0);
            } else {
                features.deactivate(&known);
            }
        }
        let deep_cpi = features.is_active(&agave_feature_set::raise_cpi_nesting_limit_to_8::ID);
        let requested: Vec<Address> = features.active().keys().copied().collect();
        let known: Vec<Address> = requested
            .iter()
            .chain(features.inactive())
            .copied()
            .collect();

        // No airdrop account and no bundled programs: the fixture declares both.
        let mut base = LiteSVM::default()
            .with_feature_set(features)
            .with_builtins()
            .with_sysvars()
            .with_feature_accounts()
            .with_sigverify(true)
            .with_blockhash_check(true)
            .with_log_bytes_limit(None);
        // The first blockhash is now a real expired one, and the second is the recent one.
        base.expire_blockhash();

        let mut active: Vec<Key32> = known
            .iter()
            .filter(|id| base.get_account(id).is_some())
            .map(key)
            .collect();
        active.sort();
        if active.len() != requested.len() || !base.get_sigverify() {
            return Err(setup(
                "configuration_mismatch",
                "the runtime did not apply the requested configuration",
            ));
        }

        let compute_budget = ComputeBudget::new_with_defaults(deep_cpi);
        let blockhash = base.latest_blockhash();
        let budget = format!("{compute_budget:?}");
        let mut config: Vec<&[u8]> = vec![
            b"sigverify,blockhash_check",
            blockhash.as_ref(),
            budget.as_bytes(),
        ];
        let mut supplied: Vec<_> = base.accounts_db().inner.iter().collect();
        supplied.sort_by_key(|(address, _)| **address);
        let mut builtins = Vec::new();
        for (address, account) in supplied {
            config.extend([address.as_ref(), account.data()]);
            if account.executable() {
                builtins.push(ProgramIdentity {
                    address: key(address),
                    executable_sha256: Evidence::Absent, // It is part of the worker.
                });
            }
        }
        builtins.sort_by(|a, b| a.address.cmp(&b.address));

        let libraries = ["solana-program-runtime", "solana-sbpf"]
            .map(|package| format!("{package}@{}", locked_version(package)));
        let runtime = RuntimeIdentity::new(
            "litesvm",
            &locked_version("litesvm"),
            &libraries.each_ref().map(String::as_str),
            Some(Digest::of_bytes(LOCK.as_bytes()).as_str()),
        )
        .map_err(|e| setup("invalid_identity", &format!("{e:?}")))?;
        let worker = std::env::current_exe()
            .and_then(std::fs::read)
            .map_err(|_| setup("unreadable_worker", "the worker cannot read its own binary"))?;
        let id = |text: &str| Id::try_from(text).map_err(refused);
        let identity = RuntimeIdentityV2 {
            backend: Evidence::observed(id("tokenscope-litesvm")?),
            backend_version: Evidence::observed(id(env!("CARGO_PKG_VERSION"))?),
            host_triple: Evidence::observed(id(env!("TARGET"))?),
            worker_sha256: Evidence::observed(Digest::of_bytes(&worker)),
            active_features: Evidence::observed(active),
            builtins: Evidence::observed(builtins),
            programs: Evidence::observed(Vec::new()),
            config_sha256: Evidence::observed(Digest::framed(&config)),
            ..RuntimeIdentityV2::from_v1(runtime)
        };
        Ok(Self {
            base,
            blockhash,
            compute_budget,
            identity,
            capabilities: capabilities(),
        })
    }
}

fn capabilities() -> BackendCapabilities {
    use CapabilityId::*;
    use CapabilityStatus::{Conditional, Supported, Unavailable};
    let entry = |id| {
        let (status, reason) = match id {
            TransactionLegacy
            | TransactionV0
            | LookupTables
            | SignatureVerification
            | ComputeLimit
            | ClockControl
            | SnapshotRestore => (Supported, ""),
            Signing => (
                Conditional,
                "Test keys derived from key references only. Send other transactions signed.",
            ),
            BlockhashCheck => (
                Conditional,
                "Only the latest blockhash is valid. A cluster accepts 150 recent ones.",
            ),
            DurableNonce => (
                Conditional,
                "A failed transaction does not advance the nonce. On a cluster it does.",
            ),
            Fees => (
                Conditional,
                "The signature and priority fees are charged. The fee schedule cannot be changed.",
            ),
            FeatureControl => (
                Conditional,
                "Features are set when the worker starts, not for each request.",
            ),
            SysvarControl => (
                Conditional,
                "Rent, epoch schedule, epoch rewards, last restart slot and stake history only.",
            ),
            CpiDetail => (
                Conditional,
                "Read from runtime logs, without the accounts or data of nested calls.",
            ),
            CpiPrivileges => (
                Unavailable,
                "LiteSVM does not report the privileges of nested calls.",
            ),
            InstructionTracing => (Unavailable, "The worker is built without register tracing."),
            ReferenceMode => (
                Unavailable,
                "LiteSVM is a test runtime, not a reference validator.",
            ),
        };
        Capability {
            id,
            status,
            reason: (status != Supported).then(|| SafeText::sanitize(reason)),
        }
    };
    BackendCapabilities(CapabilityId::ALL.into_iter().map(entry).collect())
}
