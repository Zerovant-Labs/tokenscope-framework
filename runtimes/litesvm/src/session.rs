//! One session: the fixture as LiteSVM state, and signed transactions against it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
};

use litesvm::LiteSVM;
use solana_account::{Account, ReadableAccount};
use solana_address::Address;
use solana_address_lookup_table_interface::state::AddressLookupTable;
use solana_clock::Clock;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{AddressLookupTableAccount, VersionedMessage, legacy, v0};
use solana_sdk_ids::{
    bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, compute_budget, sysvar,
};
use solana_signature::Signature;
use solana_signer::Signer;
use solana_system_interface::instruction::advance_nonce_account;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use tokenscope_model::{
    evidence_view::Evidence,
    invocation_graph::InvocationGraph,
    r3::{
        ContractError, DecimalU64, Digest, HexBytes, Id, SafeText,
        execution_v2::{
            AccountObservation, AccountState, BackendError, ExecutionLimits, ExecutionObservation,
            ExecutionRequest, ExecutionStage, FixtureManifest, NonceObservation, Outcome,
            OutcomeKind, SnapshotRef, SnapshotScope, StageResult, TransactionInput,
            TransactionLifetime, TransactionVersion,
        },
    },
};

use crate::{
    failure,
    invocations::program_invocations,
    refused,
    runtime::{HISTORY, Runtime, address, key},
    setup,
};

/// Largest serialized transaction that a cluster accepts in one packet.
const MAX_TRANSACTION_BYTES: usize = 1232;
/// Sysvars that a fixture may replace. The others follow the clock and the blockhash.
const SETTABLE_SYSVARS: [Address; 5] = [
    sysvar::rent::ID,
    sysvar::epoch_schedule::ID,
    sysvar::epoch_rewards::ID,
    sysvar::last_restart_slot::ID,
    sysvar::stake_history::ID,
];
const NOT_CHECKED: &str = "Built without precompiles: ed25519, secp256k1 and secp256r1 instructions fail. Without a SetComputeUnitLimit instruction, the compute limit is the one of the request.";

/// The key pair of a key reference. It is derived from public text, so it protects nothing. Test
/// accounts only.
pub fn signing_key(key_ref: &Id) -> Keypair {
    let seed = Digest::of_bytes(format!("tokenscope.litesvm.test-key/{key_ref}").as_bytes());
    let seed = HexBytes::try_from(seed.to_string()).expect("a digest is hexadecimal");
    Keypair::new_from_array(seed.to_bytes().try_into().expect("a digest has 32 bytes"))
}

struct State {
    svm: LiteSVM,
    /// Every account that the fixture set or a transaction changed.
    tracked: BTreeSet<Address>,
    /// Signatures that the runtime remembers.
    processed: Vec<Signature>,
}

/// Copy a VM. A plain clone keeps no spare history capacity, so it would forget new transactions and
/// accept them twice.
fn copy(svm: &LiteSVM) -> LiteSVM {
    svm.clone().with_transaction_history(HISTORY)
}

impl Clone for State {
    fn clone(&self) -> Self {
        Self {
            svm: copy(&self.svm),
            tracked: self.tracked.clone(),
            processed: self.processed.clone(),
        }
    }
}

impl State {
    fn account(&self, address: &Address) -> Evidence<AccountState> {
        if *address == sysvar::instructions::ID {
            return Evidence::Unavailable; // It exists only while the transaction runs.
        }
        Evidence::optional(
            self.svm.get_account(address).map(|account| AccountState {
                owner: key(&account.owner),
                lamports: DecimalU64(account.lamports),
                executable: account.executable,
                rent_epoch: Evidence::observed(DecimalU64(account.rent_epoch)),
                data_len: account.data.len() as u32, // Solana limits an account to 10 MiB
                data_sha256: Digest::of_bytes(&account.data),
            }),
            Evidence::Absent,
        )
    }

    fn digest(&self) -> Digest {
        let blockhash = self.svm.latest_blockhash();
        let accounts: Vec<(&Address, String)> = self
            .tracked
            .iter()
            .chain([&sysvar::clock::ID])
            .filter_map(|address| Some((address, format!("{:?}", self.account(address).value()?))))
            .collect();
        let mut parts: Vec<&[u8]> = vec![blockhash.as_ref()];
        for (address, state) in &accounts {
            parts.extend([address.as_ref(), state.as_bytes()]);
        }
        parts.push(b"processed");
        parts.extend(self.processed.iter().map(|s| s.as_ref()));
        Digest::framed(&parts)
    }

    fn nonce(&self, account: &Address) -> Option<Hash> {
        // Version, state, authority, then the nonce value.
        let data = self.svm.get_account(account)?.data;
        let value: [u8; 32] = data.get(40..72)?.try_into().ok()?;
        Some(Hash::new_from_array(value))
    }

    fn lookup_table(&self, address: &Address) -> Option<Vec<Address>> {
        let account = self.svm.get_account(address)?;
        let table = AddressLookupTable::deserialize(&account.data).ok()?;
        Some(table.addresses.to_vec())
    }
}

pub struct Session {
    state: State,
    kept: HashMap<Digest, State>,
    fixture_sha256: Digest,
    missing: HashSet<Address>,
    limits: ExecutionLimits,
}

impl Session {
    pub fn open(
        runtime: &Runtime,
        fixture: &FixtureManifest,
        limits: ExecutionLimits,
        inputs: &Path,
    ) -> Result<Self, BackendError> {
        if fixture.accounts.len() + fixture.programs.len() > usize::from(limits.max_accounts) {
            return Err(too_many_accounts());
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
        let mut svm = copy(&runtime.base);
        let mut tracked = BTreeSet::new();
        let mut reserve = |svm: &LiteSVM, address: Address| {
            // This covers built-ins, features and sysvars, and a program over another account.
            let taken = svm.get_account(&address).is_some() || address == sysvar::instructions::ID;
            if taken && !SETTABLE_SYSVARS.contains(&address) {
                return Err(setup(
                    "reserved_address",
                    "the fixture replaces an account of the runtime or of itself",
                ));
            }
            tracked.insert(address);
            Ok(())
        };

        for program in &fixture.programs {
            let (address, loader) = (address(&program.address), address(&program.loader));
            if ![
                bpf_loader_deprecated::ID,
                bpf_loader::ID,
                bpf_loader_upgradeable::ID,
            ]
            .contains(&loader)
            {
                return Err(failure(
                    OutcomeKind::Unsupported,
                    "unsupported_loader",
                    "a program is not owned by BPF loader 1, 2 or 3",
                ));
            }
            reserve(&svm, address)?;
            let elf = artifact(&program.executable_sha256)?;
            svm.add_program_with_loader(address, &elf, loader)
                .map_err(|e| setup("invalid_executable", &e.to_string()))?;
        }
        if let Some(clock) = fixture.clock.value() {
            let unix_timestamp = i64::try_from(clock.unix_timestamp.0)
                .map_err(|_| setup("invalid_clock", "the unix timestamp is out of range"))?;
            svm.set_sysvar(&Clock {
                slot: clock.slot.0,
                epoch: clock.epoch.0,
                leader_schedule_epoch: clock.epoch.0,
                unix_timestamp,
                epoch_start_timestamp: unix_timestamp,
            });
        }
        for account in &fixture.accounts {
            let address = address(&account.address);
            reserve(&svm, address)?;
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
            let state = Account {
                lamports: account.lamports.0,
                data,
                owner: crate::runtime::address(&account.owner),
                executable: account.executable,
                rent_epoch: account.rent_epoch.0,
            };
            svm.set_account(address, state)
                .map_err(|e| setup("invalid_account", &e.to_string()))?;
        }
        for declared in fixture.sysvars.value().into_iter().flatten() {
            let effective = svm.get_account(&address(&declared.address));
            if effective.map(|a| Digest::of_bytes(&a.data)).as_ref() != Some(&declared.data_sha256)
            {
                return Err(failure(
                    OutcomeKind::Unsupported,
                    "sysvar_mismatch",
                    "a declared sysvar differs from the effective one",
                ));
            }
        }
        Ok(Self {
            state: State {
                svm,
                tracked,
                processed: Vec::new(),
            },
            kept: HashMap::new(),
            fixture_sha256: fixture.digest(),
            missing: fixture
                .missing
                .iter()
                .map(|m| address(&m.address))
                .collect(),
            limits,
        })
    }

    pub fn current(&self, runtime: &Runtime) -> SnapshotRef {
        SnapshotRef {
            runtime_sha256: runtime.identity.digest(),
            fixture_sha256: self.fixture_sha256.clone(),
            state_sha256: self.state.digest(),
            scope: SnapshotScope::Session,
        }
    }

    /// Keep the current state when the snapshot names it, or return to a state that was kept.
    pub fn keep_or_restore(
        &mut self,
        runtime: &Runtime,
        snapshot: &SnapshotRef,
    ) -> Result<SnapshotRef, BackendError> {
        let current = self.current(runtime);
        if *snapshot == current {
            self.kept
                .insert(current.state_sha256.clone(), self.state.clone());
            return Ok(current);
        }
        let state = self
            .kept
            .get(&snapshot.state_sha256)
            .filter(|_| {
                snapshot.runtime_sha256 == current.runtime_sha256
                    && snapshot.fixture_sha256 == current.fixture_sha256
                    && snapshot.scope == current.scope
            })
            .ok_or_else(|| {
                setup(
                    "unknown_snapshot",
                    "this session did not record the snapshot",
                )
            })?;
        self.state = state.clone();
        Ok(self.current(runtime))
    }

    pub fn execute(
        &mut self,
        runtime: &Runtime,
        request: &ExecutionRequest,
    ) -> Result<ExecutionObservation, BackendError> {
        let conditional = request
            .admit(&runtime.identity, &runtime.capabilities)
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
        if self.state.processed.len() >= HISTORY / 2 {
            return Err(setup(
                "session_full",
                "the session cannot remember more transactions",
            ));
        }
        let transaction = self.transaction(runtime, request)?;
        let message = transaction.message.clone();
        let mut keys = message.static_account_keys().to_vec();
        let tables = message.address_table_lookups().unwrap_or_default();
        for indexes in [
            |l: &v0::MessageAddressTableLookup| l.writable_indexes.clone(),
            |l: &v0::MessageAddressTableLookup| l.readonly_indexes.clone(),
        ] {
            for table in tables {
                let addresses = self.state.lookup_table(&table.account_key);
                // The runtime rejects the transaction when a table or an index does not exist.
                let addresses = addresses.unwrap_or_default();
                keys.extend(
                    indexes(table)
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

        let before: BTreeMap<_, _> = keys
            .iter()
            .map(|k| (key(k), (*k, self.state.account(k))))
            .collect();
        let payer_before = lamports(&self.state, &keys[0]);
        let nonce_account = match &request.lifetime {
            TransactionLifetime::DurableNonce { account, .. } => Some(address(account)),
            _ => None,
        };
        let nonce_before = nonce_account.and_then(|a| self.state.nonce(&a));

        let mut budget = runtime.compute_budget;
        budget.compute_unit_limit = request.compute_unit_limit.0;
        for ix in message.instructions() {
            if message
                .static_account_keys()
                .get(usize::from(ix.program_id_index))
                != Some(&compute_budget::ID)
            {
                continue;
            }
            // The runtime rejects a malformed or repeated instruction before it uses the budget.
            let value = ix.data.get(1..5).and_then(|b| b.try_into().ok());
            match (ix.data.first(), value.map(u32::from_le_bytes)) {
                (Some(1), Some(bytes)) => budget.heap_size = bytes,
                (Some(2), Some(units)) => {
                    budget.compute_unit_limit = budget.compute_unit_limit.min(units.into());
                }
                _ => {}
            }
        }
        let svm = std::mem::take(&mut self.state.svm).with_compute_budget(budget);
        self.state.svm = svm;

        let signature = transaction.signatures.first().copied().unwrap_or_default();
        let repeated = self.state.svm.get_transaction(&signature).is_some();
        let result = self.state.svm.send_transaction(transaction);
        // LiteSVM remembers exactly the transactions that reached execution.
        let included = !repeated && self.state.svm.get_transaction(&signature).is_some();
        let (error, meta) = match result {
            Ok(meta) => (None, meta),
            Err(failed) => (Some(failed.err), failed.meta),
        };
        if included {
            self.state.processed.push(signature);
        } else if error.is_none() {
            return Err(failure(
                OutcomeKind::Interrupted,
                "history_mismatch",
                "the runtime did not record an executed transaction",
            ));
        }

        let accounts: Vec<AccountObservation> = before
            .into_iter()
            .map(|(id, (address, before))| {
                let after = self.state.account(&address);
                if before != after {
                    self.state.tracked.insert(address);
                }
                AccountObservation::new(id, before, after)
            })
            .collect();
        let fee = if included { meta.fee } else { 0 };
        if error.is_some() && payer_before - lamports(&self.state, &keys[0]) != u128::from(fee) {
            return Err(failure(
                OutcomeKind::Interrupted,
                "fee_mismatch",
                "the payer balance does not show the reported fee",
            ));
        }
        let failed = |e: &TransactionError| StageResult::Failed {
            error: SafeText::sanitize(&format!("{e:?}")),
        };
        let (stage, validation, program, outcome) = match (&error, included) {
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
        let nonce = nonce_account.map(|account| {
            Evidence::optional(
                nonce_before
                    .zip(self.state.nonce(&account))
                    .map(|(b, a)| NonceObservation {
                        account: key(&account),
                        before: tokenscope_model::r3::Key32::from_bytes(b.to_bytes()),
                        after: tokenscope_model::r3::Key32::from_bytes(a.to_bytes()),
                    }),
                Evidence::Unavailable,
            )
        });
        let ran = |value| if included { value } else { Evidence::Absent };
        let mut limitations = vec![SafeText::sanitize(NOT_CHECKED)];
        limitations.extend(
            conditional
                .into_iter()
                .filter_map(|id| runtime.capabilities.get(id)?.reason.clone()),
        );
        let lines: Vec<&[u8]> = meta.logs.iter().map(|line| line.as_bytes()).collect();
        let observation = ExecutionObservation {
            case_id: request.case_id.clone(),
            request_sha256: Evidence::observed(request.digest()),
            runtime_sha256: runtime.identity.digest(),
            stage,
            validation: Evidence::observed(validation),
            program,
            accounts: Evidence::observed(accounts),
            fee_lamports: Evidence::observed(DecimalU64(fee)),
            nonce: nonce.unwrap_or(Evidence::Absent),
            compute_units: if included {
                Evidence::observed(DecimalU64(meta.compute_units_consumed))
            } else {
                Evidence::Absent
            },
            invocations: if included {
                Evidence::observed(InvocationGraph::from_invocations(
                    &program_invocations(&meta.logs, str::to_string),
                    &privileges(&message, &keys),
                ))
            } else {
                Evidence::Absent
            },
            logs_sha256: ran(Evidence::observed(Digest::framed(&lines))),
            logs_truncated: Evidence::observed(false),
            outcome: Outcome::of(outcome),
            limitations,
        };
        observation.validate().map_err(refused)?;
        Ok(observation)
    }

    /// The signed transaction of a request. Serialized bytes are used as sent, valid or not.
    fn transaction(
        &self,
        runtime: &Runtime,
        request: &ExecutionRequest,
    ) -> Result<VersionedTransaction, BackendError> {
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
                    TransactionLifetime::NotEnforced => runtime.blockhash,
                    TransactionLifetime::RecentBlockhash { blockhash } => {
                        Hash::new_from_array(blockhash.to_bytes())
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
                        Hash::new_from_array(value.to_bytes())
                    }
                };
                self.sign(request, &built, blockhash)?
            }
        };
        let size = wincode::serialized_size(&transaction).unwrap_or(u64::MAX);
        if size > MAX_TRANSACTION_BYTES as u64 {
            return Err(setup(
                "transaction_too_large",
                "the transaction is larger than a cluster accepts",
            ));
        }
        Ok(transaction)
    }

    fn sign(
        &self,
        request: &ExecutionRequest,
        instructions: &[Instruction],
        blockhash: Hash,
    ) -> Result<VersionedTransaction, BackendError> {
        let payer = address(&request.payer);
        let message = match request.version {
            TransactionVersion::Legacy => VersionedMessage::Legacy(
                legacy::Message::new_with_blockhash(instructions, Some(&payer), &blockhash),
            ),
            TransactionVersion::V0 => {
                let tables = request
                    .lookup_tables
                    .iter()
                    .map(|table| {
                        let table = address(table);
                        let addresses = self.state.lookup_table(&table).ok_or_else(|| {
                            setup(
                                "missing_lookup_table",
                                "a lookup table does not exist in the session",
                            )
                        })?;
                        Ok(AddressLookupTableAccount {
                            key: table,
                            addresses,
                        })
                    })
                    .collect::<Result<Vec<_>, BackendError>>()?;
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
            .collect::<Result<_, _>>()?;
        Ok(VersionedTransaction {
            signatures,
            message,
        })
    }
}

/// Check that serialized bytes are the transaction that the request describes.
fn same_as_declared(
    message: &VersionedMessage,
    request: &ExecutionRequest,
) -> Result<(), BackendError> {
    let version = match message {
        VersionedMessage::Legacy(_) => TransactionVersion::Legacy,
        VersionedMessage::V0(_) => TransactionVersion::V0,
        VersionedMessage::V1(_) => {
            return Err(refused(ContractError::Unsupported {
                capability: "transaction_v1".into(),
                reason: "EXEC-1 has legacy and v0 transactions".into(),
            }));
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

fn lamports(state: &State, address: &Address) -> u128 {
    let account = state.svm.accounts_db().get_account_ref(address);
    account.map_or(0, |a| a.lamports().into())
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

#[cfg(test)]
mod tests {
    use solana_message::v0::MessageAddressTableLookup;
    use solana_system_interface::instruction::transfer;
    use tokenscope_model::r3::{
        Key32,
        execution_v2::{CapabilityId, FixtureAccount},
    };

    use super::*;
    use crate::runtime::Profile;

    /// The request for bytes signed by the caller.
    fn serialized(
        runtime: &Runtime,
        fixture: &FixtureManifest,
        transaction: &VersionedTransaction,
    ) -> ExecutionRequest {
        let bytes = wincode::serialize(transaction).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let message = &transaction.message;
        let tables = message.address_table_lookups().unwrap_or_default();
        let (version, capability) = match message {
            VersionedMessage::Legacy(_) => {
                (TransactionVersion::Legacy, CapabilityId::TransactionLegacy)
            }
            _ => (TransactionVersion::V0, CapabilityId::TransactionV0),
        };
        let mut required = vec![capability, CapabilityId::BlockhashCheck];
        if !tables.is_empty() {
            required.insert(1, CapabilityId::LookupTables);
        }
        ExecutionRequest {
            case_id: Id::try_from("case").unwrap(),
            fixture_sha256: fixture.digest(),
            runtime_sha256: runtime.identity.digest(),
            capabilities_sha256: runtime.capabilities.digest(),
            version,
            transaction: TransactionInput::Serialized {
                transaction_hex: HexBytes::try_from(hex).unwrap(),
            },
            payer: key(&message.static_account_keys()[0]),
            signers: vec![],
            lifetime: TransactionLifetime::RecentBlockhash {
                blockhash: Key32::from_bytes(message.recent_blockhash().to_bytes()),
            },
            lookup_tables: tables.iter().map(|t| key(&t.account_key)).collect(),
            compute_unit_limit: DecimalU64(1_400_000),
            required_capabilities: required,
        }
    }

    #[test]
    fn signed_bytes_pay_fees_and_the_runtime_rejects_a_missing_lookup_table() {
        let runtime = Runtime::measure(&Profile::default()).unwrap();
        let payer = Keypair::new_from_array([1; 32]); // Not a key that the worker derives.
        let recipient = Address::new_from_array([2; 32]);
        let funded = |address: Address| FixtureAccount {
            address: key(&address),
            owner: key(&solana_sdk_ids::system_program::ID),
            lamports: DecimalU64(1_000_000_000),
            rent_epoch: DecimalU64(u64::MAX),
            executable: false,
            data_len: 0,
            data_sha256: Digest::of_bytes(&[]),
            blob: None,
        };
        let mut accounts = vec![funded(payer.pubkey()), funded(recipient)];
        accounts.sort_by(|a, b| a.address.cmp(&b.address));
        let fixture = FixtureManifest {
            programs: vec![],
            accounts,
            clock: Evidence::Unknown,
            sysvars: Evidence::Unknown,
            slot: Evidence::Absent,
            commitment: Evidence::Absent,
            missing: vec![],
        };
        let limits = ExecutionLimits::local(1_400_000);
        let mut session = Session::open(&runtime, &fixture, limits, Path::new("/")).unwrap();
        let sign = |message: VersionedMessage| VersionedTransaction::try_new(message, &[&payer]);

        // 1,000 units at 2 lamports each on top of one signature. The limit of the message is lower
        // than the one of the request, so it applies.
        let compute =
            |data: Vec<u8>| Instruction::new_with_bytes(compute_budget::ID, &data, vec![]);
        let budget = |units: u32| {
            let limit = [&[2][..], &units.to_le_bytes()].concat();
            let price = [&[3][..], &2_000_000u64.to_le_bytes()].concat();
            [compute(limit), compute(price)]
        };
        let paid = |units: u32| {
            let mut all = budget(units).to_vec();
            all.push(transfer(&payer.pubkey(), &recipient, 1));
            let message = legacy::Message::new_with_blockhash(
                &all,
                Some(&payer.pubkey()),
                &runtime.blockhash,
            );
            sign(VersionedMessage::Legacy(message)).unwrap()
        };
        let request = serialized(&runtime, &fixture, &paid(1_000));
        let seen = session.execute(&runtime, &request).unwrap();
        assert_eq!(seen.outcome, Outcome::of(OutcomeKind::Executed));
        assert_eq!(seen.fee_lamports, Evidence::observed(DecimalU64(7_000)));
        let request = serialized(&runtime, &fixture, &paid(449));
        let seen = session.execute(&runtime, &request).unwrap();
        assert_eq!(seen.outcome, Outcome::of(OutcomeKind::ExecutionFailed));

        let mut message = v0::Message::try_compile(
            &payer.pubkey(),
            &[transfer(&payer.pubkey(), &recipient, 1)],
            &[],
            runtime.blockhash,
        )
        .unwrap();
        message
            .address_table_lookups
            .push(MessageAddressTableLookup {
                account_key: Address::new_from_array([3; 32]),
                writable_indexes: vec![0],
                readonly_indexes: vec![],
            });
        let before = session.current(&runtime);
        let transaction = sign(VersionedMessage::V0(message)).unwrap();
        let mut request = serialized(&runtime, &fixture, &transaction);
        let seen = session.execute(&runtime, &request).unwrap();
        assert_eq!(seen.outcome, Outcome::of(OutcomeKind::ValidationRejected));
        let StageResult::Failed { error } = seen.validation.value().unwrap() else {
            panic!("the lookup succeeded");
        };
        assert_eq!(error.to_string(), "AddressLookupTableNotFound");
        assert_eq!(session.current(&runtime), before);

        // The bytes must be the transaction that the request describes.
        request.payer = key(&recipient);
        let refused = session.execute(&runtime, &request).unwrap_err();
        assert_eq!(refused.code.to_string(), "transaction_mismatch");
    }
}
