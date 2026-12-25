//! What one transaction did: each account of its message, with where the address came from, what the
//! message grants it and its state before and after.
//!
//! [`record`] derives this from the fixture, the request and the observation of an EXEC-1 backend. It
//! runs nothing. Validation, program result, fee, nonce and compute are in the observation and are not
//! copied.

use std::collections::{BTreeSet, HashSet};

use solana_instruction::{AccountMeta, Instruction};
use solana_message::{Address, AddressLookupTableAccount, Hash, VersionedMessage, v0};
use solana_system_interface::instruction::advance_nonce_account;
use solana_transaction::versioned::VersionedTransaction;
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        ContractError, DecimalI128, Digest, Key32,
        execution_v2::{
            AccountObservation, ExecutionObservation, ExecutionRequest, FixtureManifest,
            StageResult, TransactionInput, TransactionLifetime,
        },
    },
};

use super::mollusk::FixtureBlobs;

/// Bytes of a lookup table account before its first address.
const LOOKUP_TABLE_META: usize = 56;

/// Where the address of an account comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// The message lists it.
    Message,
    /// The message names an entry of an address lookup table.
    LookupTable {
        /// The table.
        table: Key32,
        /// The entry.
        index: u8,
    },
}

/// One account of a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEffect {
    /// Where its address comes from.
    pub source: KeySource,
    /// The message requires its signature.
    pub signer: bool,
    /// The message grants it writing. A program that is called is not writable.
    pub writable: bool,
    /// Address and state before and after. `None` when a lookup entry could not be resolved, which
    /// happens only when no program ran.
    pub state: Option<AccountObservation>,
}

/// One top-level instruction. The numbers are positions in [`TransactionEffects::accounts`]. A
/// rejected message can name a position that does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionEffect {
    /// The program.
    pub program: usize,
    /// Its accounts, in instruction order.
    pub accounts: Vec<usize>,
}

/// The accounts and instructions of one executed or rejected transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionEffects {
    /// [`ExecutionObservation::digest`] of the observation this belongs to.
    pub observation_sha256: Digest,
    /// In message order: listed keys, writable lookups, read-only lookups. The first pays the fee.
    pub accounts: Vec<AccountEffect>,
    /// In message order. A durable nonce adds its advance instruction first.
    pub instructions: Vec<InstructionEffect>,
    /// The position in `instructions` of the one that failed.
    pub failed_instruction: Option<usize>,
    /// Balance change of the payer apart from the fee, such as a transfer or a rent deposit.
    pub payer_other_lamports: Evidence<DecimalI128>,
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}

fn address(key: &Key32) -> Address {
    Address::new_from_array(key.to_bytes())
}

fn key(address: &Address) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

/// The addresses of a lookup table of the fixture. `None` when the fixture has no data for it.
// shortcut: a table that the session itself changes is not followed. Read the table from the session
// when a case has to extend one.
fn table(
    fixture: &FixtureManifest,
    blobs: &FixtureBlobs,
    table: &Address,
) -> Result<Option<Vec<Address>>, ContractError> {
    let account = fixture.accounts.iter().find(|a| a.address == key(table));
    let Some((account, blob)) = account.and_then(|a| Some((a, a.blob.as_ref()?))) else {
        return Ok(None);
    };
    let data = blobs
        .get(blob)
        .filter(|data| Digest::of_bytes(data) == account.data_sha256)
        .ok_or_else(|| invalid("blobs", "a lookup table differs from the fixture"))?;
    Ok(data.get(LOOKUP_TABLE_META..).map(|entries| {
        let (entries, _) = entries.as_chunks();
        entries
            .iter()
            .map(|entry| Address::new_from_array(*entry))
            .collect()
    }))
}

/// The message of a request. Signatures and the blockhash do not change what is recorded.
fn message(
    fixture: &FixtureManifest,
    blobs: &FixtureBlobs,
    request: &ExecutionRequest,
) -> Result<VersionedMessage, ContractError> {
    let specs = match &request.transaction {
        TransactionInput::Serialized { transaction_hex } => {
            return wincode::deserialize_exact::<VersionedTransaction>(&transaction_hex.to_bytes())
                .map(|transaction| transaction.message)
                .map_err(|e| ContractError::Malformed(e.to_string()));
        }
        TransactionInput::Declared { instructions } => instructions,
    };
    let mut built: Vec<_> = specs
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
    if let TransactionLifetime::DurableNonce {
        account, authority, ..
    } = &request.lifetime
    {
        built.insert(
            0,
            advance_nonce_account(&address(account), &address(authority)),
        );
    }
    let tables = request
        .lookup_tables
        .iter()
        .map(|id| {
            let id = address(id);
            let addresses = table(fixture, blobs, &id)?
                .ok_or_else(|| invalid("lookup_tables", "the fixture does not have the table"))?;
            Ok(AddressLookupTableAccount { key: id, addresses })
        })
        .collect::<Result<Vec<_>, ContractError>>()?;
    // Without tables, this orders keys and sets the header as the legacy compiler does. It returns an
    // error where that one panics.
    v0::Message::try_compile(&address(&request.payer), &built, &tables, Hash::default())
        .map(VersionedMessage::V0)
        .map_err(|e| invalid("transaction", e.to_string()))
}

/// Record the effects that `observation` shows for `request` on `fixture`.
///
/// It fails when the three do not belong together, or when the fixture does not explain the accounts
/// that ran.
pub fn record(
    fixture: &FixtureManifest,
    blobs: &FixtureBlobs,
    request: &ExecutionRequest,
    observation: &ExecutionObservation,
) -> Result<TransactionEffects, ContractError> {
    request.validate()?;
    observation.validate()?;
    if observation.request_sha256 != Evidence::observed(request.digest())
        || fixture.digest() != request.fixture_sha256
    {
        return Err(invalid(
            "observation",
            "it belongs to another request or fixture",
        ));
    }
    let observed = observation
        .accounts
        .value()
        .ok_or_else(|| invalid("accounts", "the observation has none"))?;
    let message = message(fixture, blobs, request)?;

    let mut keys: Vec<(KeySource, Option<Address>)> = message
        .static_account_keys()
        .iter()
        .map(|a| (KeySource::Message, Some(*a)))
        .collect();
    let lookups = message.address_table_lookups().unwrap_or_default();
    let tables = lookups
        .iter()
        .map(|lookup| table(fixture, blobs, &lookup.account_key))
        .collect::<Result<Vec<_>, _>>()?;
    for writable in [true, false] {
        for (lookup, addresses) in lookups.iter().zip(&tables) {
            let indexes = if writable {
                &lookup.writable_indexes
            } else {
                &lookup.readonly_indexes
            };
            keys.extend(indexes.iter().map(|&index| {
                let source = KeySource::LookupTable {
                    table: key(&lookup.account_key),
                    index,
                };
                let found = addresses.as_ref().and_then(|a| a.get(usize::from(index)));
                (source, found.copied())
            }));
        }
    }

    let accounts: Vec<AccountEffect> = keys
        .into_iter()
        .enumerate()
        .map(|(position, (source, found))| AccountEffect {
            source,
            signer: message.is_signer(position),
            writable: message
                .is_maybe_writable_with_reserved_addresses(position, None::<&HashSet<Address>>),
            state: found.and_then(|found| {
                let found = key(&found);
                observed.iter().find(|o| o.address == found).cloned()
            }),
        })
        .collect();
    let claimed: BTreeSet<&Key32> = accounts
        .iter()
        .filter_map(|a| Some(&a.state.as_ref()?.address))
        .collect();
    let ran = observation.program.value().is_some();
    if claimed.len() != observed.len()
        || accounts
            .iter()
            .any(|a| a.state.is_none() && (ran || a.source == KeySource::Message))
    {
        return Err(invalid(
            "accounts",
            "the message and the fixture do not explain the observed accounts",
        ));
    }

    // The runtime names the instruction only in the text of its error.
    let failed_instruction = match observation.program.value() {
        Some(StageResult::Failed { error }) => error
            .to_string()
            .strip_prefix("InstructionError(")
            .and_then(|rest| rest.split(',').next()?.parse().ok()),
        _ => None,
    };
    let payer = accounts.first().and_then(|a| a.state.as_ref());
    let payer_other_lamports = match (
        payer.and_then(|p| p.lamports_delta.value()),
        observation.fee_lamports.value(),
    ) {
        (Some(delta), Some(fee)) => Evidence::observed(DecimalI128(delta.0 + i128::from(fee.0))),
        _ => Evidence::Unknown,
    };
    Ok(TransactionEffects {
        observation_sha256: observation.digest(),
        instructions: message
            .instructions()
            .iter()
            .map(|ix| InstructionEffect {
                program: ix.program_id_index.into(),
                accounts: ix.accounts.iter().map(|&i| i.into()).collect(),
            })
            .collect(),
        accounts,
        failed_instruction,
        payer_other_lamports,
    })
}
