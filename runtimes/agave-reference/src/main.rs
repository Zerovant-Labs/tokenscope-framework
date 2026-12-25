//! Reference worker: one pinned `solana-test-validator` behind EXEC-1 envelopes on inherited pipes.
//!
//! The record order is the one of the LiteSVM worker, so one parent drives both. A session is one
//! fresh genesis. Only the start state can be restored, by a new genesis.
//!
//! The validator runs in the process group of this worker. A watchdog shell in its own group kills it
//! and removes its directory when this worker closes the watchdog's input, however the worker ends.

#[path = "../../../crates/tokenscope-executor/src/r3/invocations.rs"]
mod invocations;

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio, exit},
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use solana_address::Address;
use solana_address_lookup_table_interface::state::AddressLookupTable;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{AddressLookupTableAccount, VersionedMessage, legacy, v0};
use solana_sdk_ids::{
    bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, compute_budget, native_loader,
    system_program, sysvar,
};
use solana_signer::Signer;
use solana_system_interface::instruction::advance_nonce_account;
use solana_transaction::versioned::VersionedTransaction;
use tokenscope_model::{
    evidence_view::Evidence,
    invocation_graph::InvocationGraph,
    r3::{
        ContractError, DecimalU64, Digest, HexBytes, Id, Key32, SafeText,
        execution_v2::{
            AccountObservation, AccountState, BackendCapabilities, BackendError, Capability,
            CapabilityId, CapabilityStatus, ExecutionEnvelope, ExecutionLimits,
            ExecutionObservation, ExecutionRecord, ExecutionRequest, ExecutionStage,
            FixtureManifest, MAX_ENVELOPE_BYTES, NonceObservation, Outcome, OutcomeKind, Producer,
            ProgramIdentity, RuntimeIdentityV2, SnapshotRef, SnapshotScope, StageResult,
            TransactionInput, TransactionLifetime, TransactionVersion,
        },
    },
    runtime_identity::RuntimeIdentity,
};

const LOCK: &str = include_str!("../Cargo.lock");
const MAX_TRANSACTION_BYTES: u64 = 1232;
const MAX_COMPUTE_UNITS: u64 = 1_400_000;
/// Slots after which a transaction that did not land counts as rejected.
const LANDING_SLOTS: u64 = 40;
/// How far the ledger clock may be from the host clock.
const CLOCK_WINDOW_SECONDS: i64 = 120;
const FEATURE_OWNER: &str = "Feature111111111111111111111111111111111111";
/// RPC, websocket, faucet and gossip, then the dynamic range.
const PORTS: u16 = 45;

type Result<T> = std::result::Result<T, BackendError>;

fn failure(outcome: OutcomeKind, code: &str, reason: &str) -> BackendError {
    BackendError {
        outcome,
        stage: ExecutionStage::Setup,
        code: Id::try_from(code).expect("codes are visible ASCII"),
        reason: SafeText::sanitize(reason),
    }
}

fn setup(code: &str, reason: &str) -> BackendError {
    failure(OutcomeKind::SetupError, code, reason)
}

fn unsupported(code: &str, reason: &str) -> BackendError {
    failure(OutcomeKind::Unsupported, code, reason)
}

fn interrupted(code: &str, reason: &str) -> BackendError {
    failure(OutcomeKind::Interrupted, code, reason)
}

fn rpc_failed(reason: &str) -> BackendError {
    interrupted("rpc_failed", reason)
}

fn refused(e: ContractError) -> BackendError {
    let outcome = match e {
        ContractError::Unsupported { .. } => OutcomeKind::Unsupported,
        _ => OutcomeKind::SetupError,
    };
    failure(outcome, e.code(), &e.to_string())
}

fn address(key: &Key32) -> Address {
    Address::new_from_array(key.to_bytes())
}

fn key(address: &Address) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

/// The same derivation as the LiteSVM worker, so a key reference names one address in both.
fn signing_key(key_ref: &Id) -> Keypair {
    let seed = Digest::of_bytes(format!("tokenscope.litesvm.test-key/{key_ref}").as_bytes());
    let seed = HexBytes::try_from(seed.to_string()).expect("a digest is hexadecimal");
    Keypair::new_from_array(seed.to_bytes().try_into().expect("a digest has 32 bytes"))
}

struct Config {
    validator: PathBuf,
    validator_sha256: String,
    rpc_port: Option<u16>,
    startup: Duration,
    deactivate: Vec<String>,
}

#[derive(PartialEq)]
struct Account {
    lamports: u64,
    owner: Address,
    executable: bool,
    rent_epoch: u64,
    data: Vec<u8>,
}

impl Account {
    fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            lamports: value["lamports"].as_u64()?,
            owner: value["owner"].as_str()?.parse().ok()?,
            executable: value["executable"].as_bool()?,
            rent_epoch: value["rentEpoch"].as_u64()?,
            data: BASE64.decode(value["data"][0].as_str()?).ok()?,
        })
    }
}

fn state(account: Option<&Account>) -> Evidence<AccountState> {
    Evidence::optional(
        account.map(|a| AccountState {
            owner: key(&a.owner),
            lamports: DecimalU64(a.lamports),
            executable: a.executable,
            rent_epoch: Evidence::observed(DecimalU64(a.rent_epoch)),
            data_len: a.data.len() as u32, // Solana limits an account to 10 MiB
            data_sha256: Digest::of_bytes(&a.data),
        }),
        Evidence::Absent,
    )
}

/// A directory with mode 0700 under the temporary directory.
fn private_dir() -> Result<PathBuf> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("tokenscope-agave-{}-{next}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| setup("private_directory", "the directory cannot be created"))?;
    Ok(path)
}

fn free(port: u16) -> bool {
    [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST]
        .into_iter()
        .all(|ip| TcpListener::bind((ip, port)).is_ok() && UdpSocket::bind((ip, port)).is_ok())
}

/// A free block of ports, and a lock that other workers respect until it is dropped.
fn ports(wanted: Option<u16>) -> Result<(u16, File)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let claim = |base: u16| {
        let name = format!("tokenscope-agave-ports-{base}.lock");
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(std::env::temp_dir().join(name))
            .ok()?;
        lock.try_lock().ok()?;
        (base.checked_add(PORTS).is_some() && (base..base + PORTS).all(free))
            .then_some((base, lock))
    };
    let found = match wanted {
        Some(base) => claim(base),
        None => (0..40).find_map(|_| {
            let n = std::process::id() + NEXT.fetch_add(1, Ordering::Relaxed);
            claim(20_000 + (n % 600) as u16 * 64)
        }),
    };
    found.ok_or_else(|| {
        setup(
            "port_in_use",
            "a loopback port of the validator is taken by another process",
        )
    })
}

fn resident_bytes(pid: u32) -> Option<u64> {
    let output = Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let kib: u64 = String::from_utf8(output.stdout).ok()?.trim().parse().ok()?;
    Some(kib * 1024)
}

/// Memory that the host can give without swapping.
fn available_bytes() -> Option<u64> {
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let line = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemAvailable:"))?;
        return Some(line.split_whitespace().next()?.parse::<u64>().ok()? * 1024);
    }
    let output = Command::new("/usr/bin/vm_stat").output().ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    let page: u64 = text
        .split("page size of ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()?;
    let pages: u64 = ["Pages free:", "Pages inactive:", "Pages speculative:"]
        .iter()
        .filter_map(|name| {
            let value = text.lines().find_map(|l| l.strip_prefix(name))?;
            value.trim().trim_end_matches('.').parse::<u64>().ok()
        })
        .sum();
    Some(pages * page)
}

/// One owned validator: a fresh ledger in a private directory.
struct Validator {
    child: Child,
    watchdog: Child,
    directory: PathBuf,
    port: u16,
    memory_bytes: u64,
    _ports: File,
}

impl Drop for Validator {
    fn drop(&mut self) {
        drop(self.watchdog.stdin.take()); // The watchdog kills the validator and removes the files.
        let _ = self.watchdog.wait();
        let _ = self.child.wait();
    }
}

impl Validator {
    /// Start a genesis with `files` in its directory and `args` that name them.
    fn start(
        config: &Config,
        files: &[(String, Vec<u8>)],
        args: &[String],
        startup: Duration,
        memory_bytes: u64,
    ) -> Result<Self> {
        let (port, lock) = ports(config.rpc_port)?;
        let directory = private_dir()?;
        match Self::spawn(config, files, args, &directory, port) {
            Ok((child, watchdog)) => {
                let mut validator = Self {
                    child,
                    watchdog,
                    directory,
                    port,
                    memory_bytes,
                    _ports: lock,
                };
                validator.ready(startup)?;
                Ok(validator)
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&directory);
                Err(e)
            }
        }
    }

    fn spawn(
        config: &Config,
        files: &[(String, Vec<u8>)],
        args: &[String],
        directory: &Path,
        port: u16,
    ) -> Result<(Child, Child)> {
        let unwritable = |_| setup("private_directory", "a genesis file cannot be written");
        for (name, bytes) in files {
            std::fs::write(directory.join(name), bytes).map_err(unwritable)?;
        }
        let log = File::create(directory.join("output.log")).map_err(unwritable)?;
        let mint = signing_key(&Id::try_from("genesis-mint").expect("valid")).pubkey();
        let mut child = Command::new(&config.validator)
            .current_dir(directory)
            .env("HOME", directory)
            .args(["--ledger", "ledger", "--reset", "--quiet"])
            .args(["--bind-address", "127.0.0.1"])
            .args(["--mint", &mint.to_string()])
            .args(["--rpc-port", &port.to_string()])
            .args(["--faucet-port", &(port + 2).to_string()])
            .args(["--gossip-port", &(port + 3).to_string()])
            .args([
                "--dynamic-port-range",
                &format!("{}-{}", port + 4, port + PORTS - 1),
            ])
            .args(args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(unwritable)?)
            .stderr(log)
            .spawn()
            .map_err(|_| setup("validator_not_started", "the validator cannot be started"))?;
        let watchdog = Command::new("/bin/sh")
            .args([
                "-c",
                r#"read -r _; kill -KILL "$1" 2>/dev/null; sleep 0.1; rm -rf -- "$2""#,
                "watchdog",
                &child.id().to_string(),
            ])
            .arg(directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn();
        match watchdog {
            Ok(watchdog) => Ok((child, watchdog)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(setup(
                    "validator_not_started",
                    "the watchdog cannot be started",
                ))
            }
        }
    }

    /// The process runs and is within its memory limit.
    fn check(&mut self) -> Result<()> {
        if !matches!(self.child.try_wait(), Ok(None)) {
            let log = std::fs::read(self.directory.join("output.log")).unwrap_or_default();
            let tail = &log[log.len().saturating_sub(600)..];
            return Err(setup(
                "validator_exited",
                &format!("the validator ended: {}", String::from_utf8_lossy(tail)),
            ));
        }
        if resident_bytes(self.child.id()).is_some_and(|used| used > self.memory_bytes) {
            return Err(interrupted(
                "memory_limit",
                "the validator is over its memory limit",
            ));
        }
        Ok(())
    }

    /// Wait until this validator, and no other, answers and its slot advances.
    fn ready(&mut self, startup: Duration) -> Result<()> {
        let started = Instant::now();
        let mut first = None;
        loop {
            self.check()?;
            let slot = self.rpc("getSlot", json!([{"commitment": "confirmed"}]));
            if let Some(slot) = slot.ok().and_then(|s| s.as_u64()).filter(|s| *s > 0)
                && slot > *first.get_or_insert(slot)
            {
                break;
            }
            if started.elapsed() >= startup {
                return Err(setup(
                    "startup_timeout",
                    "the validator was not ready before the deadline",
                ));
            }
            sleep(Duration::from_millis(100));
        }
        // The keypair is the lease: another validator on this port has another identity.
        let keypair = std::fs::read(self.directory.join("ledger/validator-keypair.json"));
        let owned = keypair
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<u8>>(&b).ok())
            .and_then(|b| Address::try_from(b.get(32..64)?).ok());
        let answered = self.rpc("getIdentity", json!([]))?;
        if owned.is_none_or(|k| answered["identity"].as_str() != Some(&k.to_string())) {
            return Err(setup(
                "validator_identity",
                "the RPC port answers for another validator",
            ));
        }
        Ok(())
    }

    /// One loopback JSON-RPC call. HTTP 1.0, so the body is not chunked and ends with the stream.
    fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let body = body.to_string();
        let exchange = || -> std::io::Result<Vec<u8>> {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            write!(
                stream,
                "POST / HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
            let mut answer = Vec::new();
            stream.take(64 << 20).read_to_end(&mut answer)?;
            Ok(answer)
        };
        let answer = exchange().map_err(|e| rpc_failed(&format!("{method}: {e}")))?;
        let start = answer.windows(4).position(|w| w == b"\r\n\r\n");
        let mut answer: Value = start
            .and_then(|at| serde_json::from_slice(&answer[at + 4..]).ok())
            .ok_or_else(|| rpc_failed(&format!("{method}: not a JSON answer")))?;
        match answer.get("error") {
            Some(error) => Err(failure(
                OutcomeKind::Interrupted,
                "rpc_error",
                &format!("{method}: {} {}", error["code"], error["message"]),
            )),
            None => Ok(answer["result"].take()),
        }
    }

    fn accounts(&self, keys: &[Address]) -> Result<Vec<Option<Account>>> {
        let mut found = Vec::new();
        for chunk in keys.chunks(100) {
            let chunk: Vec<String> = chunk.iter().map(ToString::to_string).collect();
            let answer = self.rpc(
                "getMultipleAccounts",
                json!([chunk, {"encoding": "base64", "commitment": "confirmed"}]),
            )?;
            let values = answer["value"]
                .as_array()
                .filter(|v| v.len() == chunk.len());
            for value in values.ok_or_else(|| rpc_failed("accounts are missing"))? {
                found.push(match value {
                    Value::Null => None,
                    value => {
                        Some(Account::parse(value).ok_or_else(|| rpc_failed("not an account"))?)
                    }
                });
            }
        }
        Ok(found)
    }

    fn owned_by(&self, owner: &str) -> Result<Vec<(Address, Account)>> {
        let answer = self.rpc(
            "getProgramAccounts",
            json!([owner, {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        answer
            .as_array()
            .ok_or_else(|| rpc_failed("not a list of accounts"))?
            .iter()
            .map(|entry| {
                let address = entry["pubkey"].as_str().and_then(|k| k.parse().ok());
                address
                    .zip(Account::parse(&entry["account"]))
                    .ok_or_else(|| rpc_failed("not an account"))
            })
            .collect()
    }

    fn active_features(&self) -> Result<BTreeSet<Address>> {
        let found = self.owned_by(FEATURE_OWNER)?;
        // A feature account is `Option<u64>`: the activation slot.
        let active = found
            .into_iter()
            .filter(|(_, a)| a.data.len() == 9 && a.data[0] == 1);
        Ok(active.map(|(address, _)| address).collect())
    }
}

/// What one measured genesis supplies, and the identity of it.
struct Reference {
    config: Config,
    identity: RuntimeIdentityV2,
    capabilities: BackendCapabilities,
    reserved: BTreeSet<Address>,
}

fn deactivation(config: &Config) -> Vec<String> {
    let flag = |id: &String| ["--deactivate-feature".to_string(), id.clone()];
    config.deactivate.iter().flat_map(flag).collect()
}

impl Reference {
    fn measure(config: Config) -> Result<Self> {
        let binary = std::fs::read(&config.validator)
            .map_err(|_| setup("validator_not_found", "the validator binary cannot be read"))?;
        let binary = Digest::of_bytes(&binary).to_string();
        if binary != config.validator_sha256 {
            return Err(setup(
                "validator_mismatch",
                "the validator binary differs from its pinned digest",
            ));
        }
        let memory = ExecutionLimits::reference(MAX_COMPUTE_UNITS)
            .worker_memory_bytes
            .0;
        if available_bytes().is_some_and(|free| free < memory) {
            return Err(setup(
                "host_memory",
                "the host has less free memory than a validator may use",
            ));
        }
        let start = |args: &[String]| Validator::start(&config, &[], args, config.startup, memory);
        let unknown = !config.deactivate.is_empty() && {
            let active = start(&[])?.active_features()?;
            let known = |id: &String| id.parse().is_ok_and(|id| active.contains(&id));
            !config.deactivate.iter().all(known)
        };
        if unknown {
            return Err(unsupported(
                "unknown_feature",
                "a feature to deactivate is not active in the default genesis",
            ));
        }

        let validator = start(&deactivation(&config))?;
        let version = validator.rpc("getVersion", json!([]))?;
        let version = version["solana-core"]
            .as_str()
            .ok_or_else(|| rpc_failed("no version"))?;
        let features = validator.active_features()?;
        if config
            .deactivate
            .iter()
            .any(|id| id.parse().is_ok_and(|id| features.contains(&id)))
        {
            return Err(setup(
                "configuration_mismatch",
                "the validator did not apply the requested configuration",
            ));
        }
        let mut reserved: BTreeSet<Address> = validator
            .owned_by(FEATURE_OWNER)?
            .into_iter()
            .map(|(address, _)| address)
            .collect();
        let mut builtins: Vec<ProgramIdentity> = validator
            .owned_by(&native_loader::ID.to_string())?
            .into_iter()
            .map(|(address, account)| ProgramIdentity {
                address: key(&address),
                executable_sha256: Evidence::observed(Digest::of_bytes(&account.data)),
            })
            .collect();
        let mut programs = Vec::new();
        for loader in [
            bpf_loader_deprecated::ID,
            bpf_loader::ID,
            bpf_loader_upgradeable::ID,
        ] {
            let owned: BTreeMap<_, _> = validator
                .owned_by(&loader.to_string())?
                .into_iter()
                .collect();
            for (address, account) in &owned {
                reserved.insert(*address);
                if !account.executable {
                    continue;
                }
                // An upgradeable program account holds the address of the account with its code.
                let code = (loader == bpf_loader_upgradeable::ID)
                    .then(|| account.data.get(4..36))
                    .flatten()
                    .and_then(|bytes| owned.get(&Address::try_from(bytes).ok()?))
                    .unwrap_or(account);
                programs.push(ProgramIdentity {
                    address: key(address),
                    executable_sha256: Evidence::observed(Digest::of_bytes(&code.data)),
                });
            }
        }
        builtins.sort_by(|a, b| a.address.cmp(&b.address));
        programs.sort_by(|a, b| a.address.cmp(&b.address));
        reserved.extend(builtins.iter().map(|p| address(&p.address)));
        let sysvars = validator.accounts(&[sysvar::rent::ID, sysvar::epoch_schedule::ID])?;
        let mut parts: Vec<&[u8]> = vec![b"sigverify,blockhash_check", binary.as_bytes()];
        for sysvar in &sysvars {
            let sysvar = sysvar.as_ref().ok_or_else(|| rpc_failed("no sysvar"))?;
            parts.push(&sysvar.data);
        }

        let pinned = format!("agave-validator@sha256:{binary}");
        let lock = Digest::of_bytes(LOCK.as_bytes()).to_string();
        let runtime = RuntimeIdentity::new("agave", version, &[&pinned], Some(&lock))
            .map_err(|e| setup("invalid_identity", &format!("{e:?}")))?;
        let worker = std::env::current_exe()
            .and_then(std::fs::read)
            .map_err(|_| setup("unreadable_worker", "the worker cannot read its own binary"))?;
        let id = |text: &str| Id::try_from(text).map_err(refused);
        let identity = RuntimeIdentityV2 {
            backend: Evidence::observed(id("agave-reference")?),
            backend_version: Evidence::observed(id(version)?),
            host_triple: Evidence::observed(id(env!("TARGET"))?),
            worker_sha256: Evidence::observed(Digest::of_bytes(&worker)),
            active_features: Evidence::observed({
                let mut active: Vec<Key32> = features.iter().map(key).collect();
                active.sort();
                active
            }),
            builtins: Evidence::observed(builtins),
            programs: Evidence::observed(programs),
            config_sha256: Evidence::observed(Digest::framed(&parts)),
            ..RuntimeIdentityV2::from_v1(runtime)
        };
        drop(validator);
        Ok(Self {
            config,
            identity,
            capabilities: capabilities(),
            reserved,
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
            | DurableNonce
            | ReferenceMode => (Supported, ""),
            Signing => (
                Conditional,
                "Test keys derived from key references only. Send other transactions signed.",
            ),
            BlockhashCheck => (
                Conditional,
                "The ledger blockhash is not exposed. A given one is checked. Use not_enforced to get the latest.",
            ),
            Fees => (
                Conditional,
                "The fee schedule of the local genesis is charged and cannot be changed.",
            ),
            FeatureControl => (
                Conditional,
                "Deactivation only, for a whole worker. A new genesis has every feature active.",
            ),
            ComputeLimit => (
                Conditional,
                "Only a SetComputeUnitLimit instruction limits compute. Without it the request limit must be 1400000.",
            ),
            CpiDetail => (
                Conditional,
                "Read from runtime logs, without the accounts or data of nested calls.",
            ),
            SnapshotRestore => (Conditional, "Only the start state, by a new genesis."),
            ClockControl => (Unavailable, "The ledger runs on the host clock."),
            SysvarControl => (Unavailable, "The validator sets its own sysvars."),
            CpiPrivileges => (
                Unavailable,
                "RPC does not report the privileges of nested calls.",
            ),
            InstructionTracing => (Unavailable, "RPC does not report register traces."),
        };
        Capability {
            id,
            status,
            reason: (status != Supported).then(|| SafeText::sanitize(reason)),
        }
    };
    BackendCapabilities(CapabilityId::ALL.into_iter().map(entry).collect())
}

struct Session {
    validator: Validator,
    files: Vec<(String, Vec<u8>)>,
    args: Vec<String>,
    /// The fixture accounts and programs, and every account that a transaction changed.
    tracked: BTreeSet<Address>,
    /// `tracked` of the start state.
    declared: BTreeSet<Address>,
    start: Digest,
    state: Digest,
    fixture_sha256: Digest,
    missing: HashSet<Address>,
    limits: ExecutionLimits,
}

/// The digest of the listed accounts. It leaves out the blockhash and the clock, which never repeat.
fn digest(validator: &Validator, tracked: &BTreeSet<Address>) -> Result<Digest> {
    let keys: Vec<Address> = tracked.iter().copied().collect();
    let mut parts = Vec::new();
    for (address, account) in keys.iter().zip(validator.accounts(&keys)?) {
        parts.push(address.to_bytes().to_vec());
        parts.push(format!("{:?}", state(account.as_ref()).value()).into_bytes());
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(Digest::framed(&parts))
}

impl Session {
    fn open(
        reference: &Reference,
        fixture: &FixtureManifest,
        limits: ExecutionLimits,
        inputs: &Path,
    ) -> Result<Self> {
        if fixture.accounts.len() + fixture.programs.len() > usize::from(limits.max_accounts) {
            return Err(too_many_accounts());
        }
        if fixture.clock.value().is_some() {
            return Err(unsupported(
                "clock_control",
                "the ledger runs on the host clock and cannot take a fixture clock",
            ));
        }
        let artifact = |sha256: &Digest| {
            let bytes = std::fs::read(inputs.join(sha256.as_str())).unwrap_or_default();
            if Digest::of_bytes(&bytes) != *sha256 {
                return Err(setup(
                    "artifact_mismatch",
                    "an artifact differs from its declared digest",
                ));
            }
            Ok(bytes)
        };
        let reserve = |address: Address| {
            // Every sysvar address starts so. A genesis account would replace it without a word.
            if reference.reserved.contains(&address) || address.to_string().starts_with("Sysvar") {
                return Err(setup(
                    "reserved_address",
                    "the fixture replaces an account of the genesis",
                ));
            }
            Ok(address.to_string())
        };
        let (mut files, mut args) = (Vec::new(), deactivation(&reference.config));
        let account_file = |address: &str,
                            lamports: u64,
                            owner: &Address,
                            executable,
                            rent_epoch: u64,
                            data: &[u8]| {
            json!({"pubkey": address, "account": {
                "lamports": lamports,
                "data": [BASE64.encode(data), "base64"],
                "owner": owner.to_string(),
                "executable": executable,
                "rentEpoch": rent_epoch,
                "space": data.len(),
            }})
            .to_string()
            .into_bytes()
        };
        let mut tracked = BTreeSet::new();
        for (index, program) in fixture.programs.iter().enumerate() {
            let loader = address(&program.loader);
            let elf = artifact(&program.executable_sha256)?;
            if !elf.starts_with(b"\x7fELF") {
                return Err(setup("invalid_executable", "a program is not an ELF file"));
            }
            let name = reserve(address(&program.address))?;
            tracked.insert(address(&program.address));
            if loader == bpf_loader_upgradeable::ID {
                let file = format!("program-{index}.so");
                let authority = system_program::ID.to_string();
                args.extend([
                    "--upgradeable-program".into(),
                    name,
                    file.clone(),
                    authority,
                ]);
                files.push((file, elf));
            } else if loader == bpf_loader::ID || loader == bpf_loader_deprecated::ID {
                let file = format!("program-{index}.json");
                let rent = 1_000_000_000; // Enough for any program that fits an envelope.
                let bytes = account_file(&name, rent, &loader, true, u64::MAX, &elf);
                args.extend(["--account".into(), name, file.clone()]);
                files.push((file, bytes));
            } else {
                return Err(unsupported(
                    "unsupported_loader",
                    "a program is not owned by BPF loader 1, 2 or 3",
                ));
            }
        }
        let mut expected = Vec::new();
        for (index, account) in fixture.accounts.iter().enumerate() {
            let name = reserve(address(&account.address))?;
            if account.lamports.0 == 0 {
                return Err(setup(
                    "invalid_account",
                    "an account without lamports does not exist",
                ));
            }
            let data = match &account.blob {
                Some(_) => artifact(&account.data_sha256)?,
                None => Vec::new(),
            };
            if data.len() != account.data_len as usize {
                return Err(setup(
                    "artifact_mismatch",
                    "account data differs from its declared length",
                ));
            }
            let file = format!("account-{index}.json");
            let owner = address(&account.owner);
            let (lamports, rent_epoch) = (account.lamports.0, account.rent_epoch.0);
            let bytes = account_file(
                &name,
                lamports,
                &owner,
                account.executable,
                rent_epoch,
                &data,
            );
            args.extend(["--account".into(), name, file.clone()]);
            files.push((file, bytes));
            expected.push((
                address(&account.address),
                Account {
                    lamports,
                    owner,
                    executable: account.executable,
                    rent_epoch,
                    data,
                },
            ));
        }
        let startup = limits
            .startup_timeout_ms
            .map_or(reference.config.startup, |ms| {
                Duration::from_millis(ms.into())
            });
        let memory = limits.worker_memory_bytes.0;
        let validator = Validator::start(&reference.config, &files, &args, startup, memory)?;

        let keys: Vec<Address> = expected.iter().map(|(a, _)| *a).collect();
        let loaded = validator.accounts(&keys)?;
        if loaded
            .iter()
            .zip(&expected)
            .any(|(l, (_, e))| l.as_ref() != Some(e))
        {
            return Err(setup(
                "fixture_not_loaded",
                "the ledger holds an account that differs from the fixture",
            ));
        }
        for declared in fixture.sysvars.value().into_iter().flatten() {
            let effective = validator.accounts(&[address(&declared.address)])?.remove(0);
            if effective.map(|a| Digest::of_bytes(&a.data)).as_ref() != Some(&declared.data_sha256)
            {
                return Err(unsupported(
                    "sysvar_mismatch",
                    "a declared sysvar differs from the effective one",
                ));
            }
        }
        tracked.extend(keys);
        let start = digest(&validator, &tracked)?;
        Ok(Self {
            validator,
            files,
            args,
            declared: tracked.clone(),
            tracked,
            state: start.clone(),
            start,
            fixture_sha256: fixture.digest(),
            missing: fixture
                .missing
                .iter()
                .map(|m| address(&m.address))
                .collect(),
            limits,
        })
    }

    fn current(&self, reference: &Reference) -> SnapshotRef {
        SnapshotRef {
            runtime_sha256: reference.identity.digest(),
            fixture_sha256: self.fixture_sha256.clone(),
            state_sha256: self.state.clone(),
            scope: SnapshotScope::FreshGenesis,
        }
    }

    fn keep_or_restore(
        &mut self,
        reference: &Reference,
        snapshot: &SnapshotRef,
    ) -> Result<SnapshotRef> {
        let current = self.current(reference);
        if *snapshot == current {
            return Ok(current);
        }
        let start = SnapshotRef {
            state_sha256: self.start.clone(),
            ..current
        };
        if *snapshot != start {
            return Err(unsupported(
                "snapshot_restore",
                "only the start state can be restored, by a new genesis",
            ));
        }
        let startup = self
            .limits
            .startup_timeout_ms
            .map_or(reference.config.startup, |ms| {
                Duration::from_millis(ms.into())
            });
        let memory = self.limits.worker_memory_bytes.0;
        let validator =
            Validator::start(&reference.config, &self.files, &self.args, startup, memory)?;
        if digest(&validator, &self.declared)? != self.start {
            return Err(interrupted(
                "state_changed",
                "the new genesis differs from the start state",
            ));
        }
        self.validator = validator;
        self.tracked = self.declared.clone();
        self.state = self.start.clone();
        Ok(self.current(reference))
    }

    fn lookup_table(&self, address: &Address) -> Result<Option<Vec<Address>>> {
        let account = self.validator.accounts(&[*address])?.remove(0);
        Ok(account.and_then(|account| {
            let table = AddressLookupTable::deserialize(&account.data).ok()?;
            Some(table.addresses.to_vec())
        }))
    }

    /// The ledger clock is within its window, and nobody else changed a tracked account.
    fn unchanged(&mut self) -> Result<()> {
        self.validator.check()?;
        let clock = self.validator.accounts(&[sysvar::clock::ID])?.remove(0);
        let ledger =
            clock.and_then(|c| Some(i64::from_le_bytes(c.data.get(32..40)?.try_into().ok()?)));
        let host = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64);
        let drift = ledger.zip(host.ok()).map(|(l, h)| l.abs_diff(h));
        if drift.is_none_or(|d| d > CLOCK_WINDOW_SECONDS as u64) {
            return Err(interrupted(
                "clock_window",
                "the ledger clock is outside its window of the host clock",
            ));
        }
        if digest(&self.validator, &self.tracked)? != self.state {
            return Err(interrupted(
                "state_changed",
                "a tracked account changed without a request of this session",
            ));
        }
        Ok(())
    }

    fn execute(
        &mut self,
        reference: &Reference,
        request: &ExecutionRequest,
    ) -> Result<ExecutionObservation> {
        let conditional = request
            .admit(&reference.identity, &reference.capabilities)
            .map_err(refused)?;
        if request.fixture_sha256 != self.fixture_sha256 {
            return Err(setup(
                "fixture_mismatch",
                "the request names another fixture",
            ));
        }
        if request.compute_unit_limit > self.limits.compute_unit_ceiling {
            return Err(setup(
                "compute_limit",
                "the request is over the compute ceiling of the session",
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(self.limits.case_timeout_ms.into());
        self.unchanged()?;

        let transaction = self.transaction(request)?;
        let message = transaction.message.clone();
        enforced_compute(&message, request.compute_unit_limit.0)?;
        let mut keys = message.static_account_keys().to_vec();
        let tables = message.address_table_lookups().unwrap_or_default();
        let mut loaded = Vec::new();
        for table in tables {
            loaded.push(self.lookup_table(&table.account_key)?.unwrap_or_default());
        }
        for writable in [true, false] {
            for (table, addresses) in tables.iter().zip(&loaded) {
                let indexes = match writable {
                    true => &table.writable_indexes,
                    false => &table.readonly_indexes,
                };
                keys.extend(
                    indexes
                        .iter()
                        .filter_map(|i| addresses.get(usize::from(*i))),
                );
            }
        }
        if keys.len() > usize::from(self.limits.max_accounts) {
            return Err(too_many_accounts());
        }
        if keys.iter().any(|k| self.missing.contains(k)) {
            return Err(setup(
                "missing_account",
                "the request uses an account that the fixture lists as missing",
            ));
        }
        let before = self.validator.accounts(&keys)?;
        let nonce_account = match &request.lifetime {
            TransactionLifetime::DurableNonce { account, .. } => Some(address(account)),
            _ => None,
        };
        let nonce = |validator: &Validator| -> Result<Option<Key32>> {
            let Some(account) = nonce_account else {
                return Ok(None);
            };
            let account = validator.accounts(&[account])?.remove(0);
            let value = account.and_then(|a| <[u8; 32]>::try_from(a.data.get(40..72)?).ok());
            Ok(value.map(Key32::from_bytes))
        };
        let nonce_before = nonce(&self.validator)?;

        let landed = self.submit(&transaction, deadline)?;
        let (error, meta) = match &landed {
            Ok(meta) => (Some(&meta["err"]).filter(|e| !e.is_null()), Some(meta)),
            Err(rejection) => (Some(rejection), None),
        };
        let included = meta.is_some();
        let number = |field: &str| meta.and_then(|m| m[field].as_u64());

        let after = self.validator.accounts(&keys)?;
        let mut accounts = BTreeMap::new();
        for ((address, before), after) in keys.iter().zip(&before).zip(&after) {
            let sysvar = address.to_string().starts_with("Sysvar");
            if before != after && !sysvar {
                self.tracked.insert(*address);
            }
            // The instructions sysvar exists only while the transaction runs.
            let (before, after) = match *address == sysvar::instructions::ID {
                true => (Evidence::Unavailable, Evidence::Unavailable),
                false => (state(before.as_ref()), state(after.as_ref())),
            };
            accounts.insert(
                key(address),
                AccountObservation::new(key(address), before, after),
            );
        }
        self.state = digest(&self.validator, &self.tracked)?;

        let failed = |e: &Value| StageResult::Failed {
            error: SafeText::sanitize(&e.to_string()),
        };
        let (stage, validation, program, outcome) = match (error, included) {
            (None, _) => (
                ExecutionStage::Complete,
                StageResult::Succeeded,
                Evidence::observed(StageResult::Succeeded),
                OutcomeKind::Executed,
            ),
            (Some(e), true) => (
                ExecutionStage::Execution,
                StageResult::Succeeded,
                Evidence::observed(failed(e)),
                OutcomeKind::ExecutionFailed,
            ),
            (Some(e), false) => (
                ExecutionStage::Validation,
                failed(e),
                Evidence::Absent,
                OutcomeKind::ValidationRejected,
            ),
        };
        let logs: Vec<String> = meta
            .and_then(|m| m["logMessages"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|line| line.as_str().map(str::to_string))
            .collect();
        let observed = |value: Option<u64>| match value {
            Some(value) => Evidence::observed(DecimalU64(value)),
            None if included => Evidence::Unavailable,
            None => Evidence::Absent,
        };
        let nonce = match (nonce_account, nonce_before, nonce(&self.validator)?) {
            (None, ..) => Evidence::Absent,
            (Some(account), Some(before), Some(after)) => Evidence::observed(NonceObservation {
                account: key(&account),
                before,
                after,
            }),
            _ => Evidence::Unavailable,
        };
        let mut limitations = vec![SafeText::sanitize(
            "Local single-node ledger. Its RPC and faucet listen on every interface. It predicts no cluster.",
        )];
        limitations.extend(
            conditional
                .into_iter()
                .filter_map(|id| reference.capabilities.get(id)?.reason.clone()),
        );
        let lines: Vec<&[u8]> = logs.iter().map(|line| line.as_bytes()).collect();
        let observation = ExecutionObservation {
            case_id: request.case_id.clone(),
            request_sha256: Evidence::observed(request.digest()),
            runtime_sha256: reference.identity.digest(),
            stage,
            validation: Evidence::observed(validation),
            program,
            accounts: Evidence::observed(accounts.into_values().collect()),
            fee_lamports: match included {
                true => observed(number("fee")),
                false => Evidence::observed(DecimalU64(0)),
            },
            nonce,
            compute_units: observed(number("computeUnitsConsumed")),
            invocations: match included {
                true => Evidence::observed(InvocationGraph::from_invocations(
                    &invocations::program_invocations(&logs, str::to_string),
                    &privileges(&message, &keys),
                )),
                false => Evidence::Absent,
            },
            logs_sha256: match included {
                true => Evidence::observed(Digest::framed(&lines)),
                false => Evidence::Absent,
            },
            logs_truncated: Evidence::observed(logs.iter().any(|l| l == "Log truncated")),
            outcome: Outcome::of(outcome),
            limitations,
        };
        observation.validate().map_err(refused)?;
        Ok(observation)
    }

    /// Send a transaction. `Ok` is the metadata of one that the ledger recorded, and `Err` is the
    /// reason why it did not. Some failures are recorded and pay a fee, so only the ledger says which.
    fn submit(
        &self,
        transaction: &VersionedTransaction,
        deadline: Instant,
    ) -> Result<std::result::Result<Value, Value>> {
        let validator = &self.validator;
        let bytes = wincode::serialize(transaction)
            .map_err(|_| setup("invalid_transaction", "the transaction has no encoding"))?;
        let encoded = BASE64.encode(bytes);
        let signature = transaction.signatures.first().copied().unwrap_or_default();
        let signature = signature.to_string();
        let status = || -> Result<Value> {
            let answer = validator.rpc(
                "getSignatureStatuses",
                json!([[signature], {"searchTransactionHistory": true}]),
            )?;
            Ok(answer["value"][0].clone())
        };
        if !status()?.is_null() {
            return Ok(Err(json!("AlreadyProcessed")));
        }
        let simulated = validator.rpc(
            "simulateTransaction",
            json!([encoded, {"encoding": "base64", "sigVerify": true, "commitment": "confirmed"}]),
        );
        let expected = match simulated {
            Ok(answer) => answer["value"]["err"].clone(),
            // The RPC refuses a bad signature or a malformed transaction before it simulates.
            Err(e) if e.reason.as_str().contains("-32003") => {
                return Ok(Err(json!("SignatureFailure")));
            }
            Err(e) if e.reason.as_str().contains("-32602") => {
                return Ok(Err(json!("SanitizeFailure")));
            }
            Err(e) => return Err(e),
        };
        if expected == json!("BlockhashNotFound") || expected == json!("AlreadyProcessed") {
            return Ok(Err(expected));
        }
        let slot = |validator: &Validator| {
            let slot = validator.rpc("getSlot", json!([{"commitment": "confirmed"}]))?;
            slot.as_u64().ok_or_else(|| rpc_failed("no slot"))
        };
        let sent_at = slot(validator)?;
        validator.rpc(
            "sendTransaction",
            json!([encoded, {"encoding": "base64", "skipPreflight": true}]),
        )?;
        loop {
            let status = status()?;
            let level = status["confirmationStatus"].as_str();
            if matches!(level, Some("confirmed" | "finalized")) {
                let recorded = validator.rpc(
                    "getTransaction",
                    json!([signature, {"commitment": "confirmed", "maxSupportedTransactionVersion": 0}]),
                )?;
                if recorded["meta"].is_object() {
                    return Ok(Ok(recorded["meta"].clone()));
                }
            } else if status.is_null()
                && !expected.is_null()
                && slot(validator)? > sent_at + LANDING_SLOTS
            {
                return Ok(Err(expected));
            }
            if Instant::now() >= deadline {
                return Err(interrupted(
                    "timeout",
                    "the ledger did not confirm the transaction before the deadline",
                ));
            }
            sleep(Duration::from_millis(100));
        }
    }

    fn transaction(&self, request: &ExecutionRequest) -> Result<VersionedTransaction> {
        let transaction = match &request.transaction {
            TransactionInput::Serialized { transaction_hex } => {
                let bytes = transaction_hex.to_bytes();
                let transaction: VersionedTransaction = wincode::deserialize_exact(&bytes)
                    .map_err(|_| setup("invalid_transaction", "the bytes are not a transaction"))?;
                same_as_declared(&transaction.message, request)?;
                transaction
            }
            TransactionInput::Declared { instructions } => {
                let mut built: Vec<Instruction> = instructions
                    .iter()
                    .map(|spec| Instruction {
                        program_id: address(&spec.program),
                        accounts: spec
                            .accounts
                            .iter()
                            .map(|role| AccountMeta {
                                pubkey: address(&role.address),
                                is_signer: role.signer,
                                is_writable: role.writable,
                            })
                            .collect(),
                        data: spec.data_hex.to_bytes(),
                    })
                    .collect();
                let blockhash = match &request.lifetime {
                    TransactionLifetime::NotEnforced => None,
                    TransactionLifetime::RecentBlockhash { blockhash } => {
                        Some(Hash::new_from_array(blockhash.to_bytes()))
                    }
                    TransactionLifetime::DurableNonce {
                        account,
                        authority,
                        value,
                    } => {
                        built.insert(
                            0,
                            advance_nonce_account(&address(account), &address(authority)),
                        );
                        Some(Hash::new_from_array(value.to_bytes()))
                    }
                };
                match blockhash {
                    Some(blockhash) => self.sign(request, &built, blockhash)?,
                    None => self.sign_fresh(request, &built)?,
                }
            }
        };
        let size = wincode::serialized_size(&transaction).unwrap_or(u64::MAX);
        if size > MAX_TRANSACTION_BYTES {
            return Err(setup(
                "transaction_too_large",
                "the transaction is larger than a cluster accepts",
            ));
        }
        Ok(transaction)
    }

    /// Sign with the latest blockhash. A repeat of the same case waits for another blockhash, or the
    /// ledger would take it for the transaction that it already has.
    fn sign_fresh(
        &self,
        request: &ExecutionRequest,
        instructions: &[Instruction],
    ) -> Result<VersionedTransaction> {
        for _ in 0..100 {
            let latest = self
                .validator
                .rpc("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
            let blockhash = latest["value"]["blockhash"].as_str();
            let blockhash = blockhash
                .and_then(|b| b.parse::<Hash>().ok())
                .ok_or_else(|| rpc_failed("no blockhash"))?;
            let transaction = self.sign(request, instructions, blockhash)?;
            let signature = transaction.signatures.first().copied().unwrap_or_default();
            let status = self.validator.rpc(
                "getSignatureStatuses",
                json!([[signature.to_string()], {"searchTransactionHistory": true}]),
            )?;
            if status["value"][0].is_null() {
                return Ok(transaction);
            }
            sleep(Duration::from_millis(100));
        }
        Err(rpc_failed("the blockhash does not advance"))
    }

    fn sign(
        &self,
        request: &ExecutionRequest,
        instructions: &[Instruction],
        blockhash: Hash,
    ) -> Result<VersionedTransaction> {
        let payer = address(&request.payer);
        let message = match request.version {
            TransactionVersion::Legacy => VersionedMessage::Legacy(
                legacy::Message::new_with_blockhash(instructions, Some(&payer), &blockhash),
            ),
            TransactionVersion::V0 => {
                let mut tables = Vec::new();
                for table in &request.lookup_tables {
                    let table = address(table);
                    let addresses = self.lookup_table(&table)?.ok_or_else(|| {
                        setup(
                            "missing_lookup_table",
                            "a lookup table does not exist in the session",
                        )
                    })?;
                    tables.push(AddressLookupTableAccount {
                        key: table,
                        addresses,
                    });
                }
                VersionedMessage::V0(
                    v0::Message::try_compile(&payer, instructions, &tables, blockhash)
                        .map_err(|e| setup("invalid_transaction", &e.to_string()))?,
                )
            }
        };
        let bytes = message.serialize();
        let required = usize::from(message.header().num_required_signatures);
        let signatures = message.static_account_keys()[..required]
            .iter()
            .map(|signer| {
                request
                    .signers
                    .iter()
                    .find(|s| address(&s.address) == *signer)
                    .map(|s| signing_key(&s.key_ref))
                    .filter(|pair| pair.pubkey() == *signer)
                    .map(|pair| pair.sign_message(&bytes))
                    .ok_or_else(|| {
                        setup(
                            "unknown_key",
                            "a signer address is not the test key of its reference",
                        )
                    })
            })
            .collect::<Result<_>>()?;
        Ok(VersionedTransaction {
            signatures,
            message,
        })
    }
}

/// The validator takes no limit from a request, so the message must carry one that is not higher.
fn enforced_compute(message: &VersionedMessage, limit: u64) -> Result<()> {
    let declared = message.instructions().iter().find_map(|ix| {
        let program = message
            .static_account_keys()
            .get(usize::from(ix.program_id_index));
        let units = ix.data.get(1..5).and_then(|b| b.try_into().ok())?;
        (program == Some(&compute_budget::ID) && ix.data[0] == 2)
            .then(|| u64::from(u32::from_le_bytes(units)))
    });
    if declared.unwrap_or(MAX_COMPUTE_UNITS) <= limit {
        return Ok(());
    }
    Err(unsupported(
        "compute_limit",
        "the reference cannot enforce a limit that the message does not set",
    ))
}

/// Check that serialized bytes are the transaction that the request describes.
fn same_as_declared(message: &VersionedMessage, request: &ExecutionRequest) -> Result<()> {
    let version = match message {
        VersionedMessage::Legacy(_) => TransactionVersion::Legacy,
        VersionedMessage::V0(_) => TransactionVersion::V0,
        VersionedMessage::V1(_) => {
            return Err(unsupported(
                "unsupported_capability",
                "EXEC-1 has legacy and v0 transactions",
            ));
        }
    };
    let lifetime = match &request.lifetime {
        TransactionLifetime::NotEnforced => None,
        TransactionLifetime::RecentBlockhash { blockhash } => Some(blockhash),
        TransactionLifetime::DurableNonce { value, .. } => Some(value),
    };
    let mut tables: Vec<Address> = message
        .address_table_lookups()
        .unwrap_or_default()
        .iter()
        .map(|lookup| lookup.account_key)
        .collect();
    let mut declared: Vec<Address> = request.lookup_tables.iter().map(address).collect();
    tables.sort();
    declared.sort();
    let same = version == request.version
        && message.static_account_keys().first() == Some(&address(&request.payer))
        && lifetime.is_none_or(|l| l.to_bytes() == message.recent_blockhash().to_bytes())
        && tables == declared;
    same.then_some(()).ok_or_else(|| {
        setup(
            "transaction_mismatch",
            "the bytes differ from the version, payer, lifetime or lookup tables of the request",
        )
    })
}

fn too_many_accounts() -> BackendError {
    setup("too_many_accounts", "the case is over the account limit")
}

/// Signer and writable accounts of each top-level instruction, as the message grants them.
fn privileges(message: &VersionedMessage, keys: &[Address]) -> Vec<(Vec<String>, Vec<String>)> {
    message
        .instructions()
        .iter()
        .map(|ix| {
            let with = |held: &dyn Fn(usize) -> bool| {
                let indexes = ix.accounts.iter().map(|i| usize::from(*i));
                indexes
                    .filter(|i| held(*i))
                    .filter_map(|i| keys.get(i).map(ToString::to_string))
                    .collect()
            };
            (
                with(&|i| message.is_signer(i)),
                with(&|i| {
                    message.is_maybe_writable_with_reserved_addresses(i, None::<&HashSet<Address>>)
                }),
            )
        })
        .collect()
}

fn read_frame(input: &mut impl Read) -> std::io::Result<Option<String>> {
    let mut length = [0u8; 4];
    if let Err(e) = input.read_exact(&mut length) {
        return match e.kind() {
            ErrorKind::UnexpectedEof => Ok(None),
            _ => Err(e),
        };
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_ENVELOPE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    String::from_utf8(body)
        .map(Some)
        .map_err(|_| ErrorKind::InvalidData.into())
}

fn write_frame(output: &mut impl Write, body: &str) -> std::io::Result<()> {
    let length = u32::try_from(body.len()).map_err(|_| ErrorKind::InvalidData)?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(body.as_bytes())?;
    output.flush()
}

/// `false` when the parent is gone.
fn send(record: ExecutionRecord) -> bool {
    let producer = Producer {
        name: Id::try_from("tokenscope-agave-reference").expect("valid"),
        version: Id::try_from(env!("CARGO_PKG_VERSION")).expect("valid"),
        revision: Evidence::Unknown,
    };
    let body = ExecutionEnvelope::new(producer, record).to_json();
    write_frame(&mut std::io::stdout().lock(), &body).is_ok()
}

fn usage() -> ! {
    eprintln!(
        "usage: serve INPUT_DIR --validator PATH --validator-sha256 HEX [--rpc-port N] \
         [--startup-ms N] [--deactivate ID]... | address KEY_REF"
    );
    exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["address", key_ref] => {
            let Ok(key_ref) = Id::try_from(key_ref) else {
                usage()
            };
            let address = signing_key(&key_ref).pubkey().to_string();
            let _ = write_frame(&mut std::io::stdout().lock(), &address);
        }
        ["serve", inputs, ref options @ ..] => {
            let mut config = Config {
                validator: PathBuf::new(),
                validator_sha256: String::new(),
                rpc_port: None,
                startup: Duration::from_secs(120),
                deactivate: Vec::new(),
            };
            for option in options.chunks(2) {
                match option {
                    ["--validator", path] => config.validator = path.into(),
                    ["--validator-sha256", hex] => config.validator_sha256 = hex.to_string(),
                    ["--rpc-port", port] => {
                        config.rpc_port = Some(port.parse().unwrap_or_else(|_| usage()));
                    }
                    ["--startup-ms", ms] => {
                        let ms = ms.parse().unwrap_or_else(|_| usage());
                        config.startup = Duration::from_millis(ms);
                    }
                    ["--deactivate", id] => config.deactivate.push(id.to_string()),
                    _ => usage(),
                }
            }
            serve(inputs.into(), config);
        }
        _ => usage(),
    }
}

fn serve(inputs: PathBuf, config: Config) {
    let (sender, frames) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        // Dropping the sender ends the loop of `serve`, which drops the session and its validator.
        while let Ok(Some(frame)) = read_frame(&mut input) {
            if sender.send(frame).is_err() {
                break;
            }
        }
    });

    let reference = match Reference::measure(config) {
        Ok(reference) => reference,
        Err(e) => {
            send(ExecutionRecord::Failure(e));
            return;
        }
    };
    send(ExecutionRecord::Handshake {
        identity: Box::new(reference.identity.clone()),
        capabilities: reference.capabilities.clone(),
    });

    let (mut limits, mut session) = (None, None::<Session>);
    for frame in frames {
        let record = match ExecutionEnvelope::from_json(&frame) {
            Ok(envelope) => envelope.body,
            Err(e) => {
                send(ExecutionRecord::Failure(refused(e)));
                continue;
            }
        };
        let answer = match (record, &mut session) {
            (ExecutionRecord::Limits(sent), None) => {
                limits = Some(sent);
                continue;
            }
            (ExecutionRecord::Fixture(fixture), None) => match limits.take() {
                Some(limits) => {
                    Session::open(&reference, &fixture, limits, &inputs).map(|opened| {
                        let start = opened.current(&reference);
                        session = Some(opened);
                        start
                    })
                }
                None => Err(setup("unexpected_record", "the session has no limits")),
            },
            (ExecutionRecord::Request(request), Some(session)) => {
                session.execute(&reference, &request).map(|observation| {
                    send(ExecutionRecord::Observation(Box::new(observation)));
                    session.current(&reference)
                })
            }
            (ExecutionRecord::Snapshot(snapshot), Some(session)) => {
                session.keep_or_restore(&reference, &snapshot)
            }
            _ => Err(setup(
                "unexpected_record",
                "the record does not fit the state of the session",
            )),
        };
        let sent = send(match answer {
            Ok(snapshot) => ExecutionRecord::Snapshot(snapshot),
            Err(e) => ExecutionRecord::Failure(e),
        });
        if !sent {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use solana_instruction::Instruction;

    use super::*;

    #[test]
    fn a_compute_limit_that_the_message_does_not_set_is_refused() {
        let payer = Address::new_from_array([1; 32]);
        let message = |instructions: &[Instruction]| {
            VersionedMessage::Legacy(legacy::Message::new(instructions, Some(&payer)))
        };
        let limit = Instruction {
            program_id: compute_budget::ID,
            accounts: Vec::new(),
            data: [vec![2], 5_000u32.to_le_bytes().to_vec()].concat(),
        };
        let with = message(&[limit]);
        assert!(enforced_compute(&with, 5_000).is_ok());
        assert!(enforced_compute(&with, 4_999).is_err());
        let without = message(&[]);
        assert!(enforced_compute(&without, MAX_COMPUTE_UNITS).is_ok());
        assert!(enforced_compute(&without, MAX_COMPUTE_UNITS - 1).is_err());
    }

    #[test]
    fn a_taken_port_block_is_refused() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let taken = listener.local_addr().unwrap().port();
        let refused = ports(Some(taken)).unwrap_err();
        assert_eq!(refused.code.to_string(), "port_in_use");
    }
}
