//! Native and SDK workflows: decode a serialized transaction and compare it with what its signer
//! declared.
//!
//! Nothing here signs, executes or sends a transaction. An instruction that is not decoded in full is
//! an [`Omission`], and a transaction with one never [matches](Verdict::Matches).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use solana_message::{Address, VersionedMessage};
use solana_transaction::versioned::VersionedTransaction;
use tokenscope_model::r3::{ContractError, Digest, Key32, execution_v2::TransactionVersion};

/// Largest serialized transaction that a cluster accepts in one packet.
const MAX_TRANSACTION_BYTES: usize = 1232;

const SYSTEM: Address = Address::from_str_const("11111111111111111111111111111111");
const STAKE: Address = Address::from_str_const("Stake11111111111111111111111111111111111111");
const LOADER_V3: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const LOADER_V4: Address = Address::from_str_const("LoaderV411111111111111111111111111111111111");
const COMPUTE_BUDGET: Address =
    Address::from_str_const("ComputeBudget111111111111111111111111111111");
const MEMO: Address = Address::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const ASSOCIATED_TOKEN: Address =
    Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// `system`, `stake`, `loader_v3`, `compute_budget`, `memo` or `associated_token`.
    pub program: String,
    /// The instruction, such as `transfer`.
    pub name: String,
    /// Role and address of each account, in instruction order.
    pub accounts: Vec<(String, Key32)>,
    /// Name and value of each field of the data, in data order.
    pub args: Vec<(String, String)>,
}

/// What a signer is asked to authorize. It is declared before signing and decoded from the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningIntent {
    /// Message version.
    pub version: TransactionVersion,
    /// Who pays the fee: the user, or a sponsor.
    pub fee_payer: Key32,
    /// Every account whose signature the message requires.
    pub signers: BTreeSet<Key32>,
    /// Every account that the message grants writing.
    pub writable: BTreeSet<Key32>,
    /// The address lookup tables that the message reads.
    pub lookup_tables: BTreeSet<Key32>,
    /// The instructions, in message order.
    pub actions: Vec<Action>,
}

/// An instruction that is not decoded, so it cannot be compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Omission {
    /// Its position in the message.
    pub instruction: usize,
    /// The program that it calls.
    pub program: Key32,
    /// Why it is not decoded.
    pub reason: &'static str,
}

/// The content of one serialized transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decoded {
    /// SHA-256 of the bytes that were decoded.
    pub transaction_sha256: Digest,
    /// What the bytes ask for. `actions` leaves out the instructions in `omissions`.
    pub observed: SigningIntent,
    /// Instructions that are not decoded.
    pub omissions: Vec<Omission>,
}

/// A part of the intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Facet {
    /// [`SigningIntent::version`].
    Version,
    /// [`SigningIntent::fee_payer`].
    FeePayer,
    /// [`SigningIntent::signers`].
    Signers,
    /// [`SigningIntent::writable`].
    Writable,
    /// [`SigningIntent::lookup_tables`].
    LookupTables,
    /// [`SigningIntent::actions`].
    Actions,
}

/// The result of a review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The transaction is what was declared.
    Matches,
    /// At least one facet differs.
    Mismatch,
    /// No decoded facet differs, but an instruction is not decoded.
    Incomplete,
}

/// A declared intent next to what the bytes ask for. Each facet of the two must be equal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Review {
    /// What the signer declared.
    pub declared: SigningIntent,
    /// What the bytes contain.
    pub decoded: Decoded,
    /// The facets that are not equal.
    pub mismatches: Vec<Facet>,
}

impl Review {
    /// The result.
    pub fn verdict(&self) -> Verdict {
        if !self.mismatches.is_empty() {
            Verdict::Mismatch
        } else if !self.decoded.omissions.is_empty() {
            Verdict::Incomplete
        } else {
            Verdict::Matches
        }
    }
}

fn invalid(field: &'static str, reason: &str) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}

fn key(address: &Address) -> Key32 {
    Key32::from_bytes(address.to_bytes())
}

/// Compare a serialized transaction with the declared intent.
///
/// It fails like [`decode`].
pub fn review(
    declared: SigningIntent,
    transaction: &[u8],
    lookup_tables: &BTreeMap<Key32, Vec<Key32>>,
) -> Result<Review, ContractError> {
    let decoded = decode(transaction, lookup_tables)?;
    let seen = &decoded.observed;
    let mismatches = [
        (Facet::Version, declared.version != seen.version),
        (Facet::FeePayer, declared.fee_payer != seen.fee_payer),
        (Facet::Signers, declared.signers != seen.signers),
        (Facet::Writable, declared.writable != seen.writable),
        (
            Facet::LookupTables,
            declared.lookup_tables != seen.lookup_tables,
        ),
        (Facet::Actions, declared.actions != seen.actions),
    ]
    .into_iter()
    .filter_map(|(facet, differs)| differs.then_some(facet))
    .collect();
    Ok(Review {
        declared,
        decoded,
        mismatches,
    })
}

/// Decode a serialized transaction. `lookup_tables` holds the addresses of each table that it reads.
///
/// Signatures are not checked. It fails for bytes that are not one well-formed legacy or v0
/// transaction, and for a lookup that `lookup_tables` cannot resolve.
pub fn decode(
    transaction: &[u8],
    lookup_tables: &BTreeMap<Key32, Vec<Key32>>,
) -> Result<Decoded, ContractError> {
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(invalid("transaction", "larger than one packet"));
    }
    let parsed: VersionedTransaction = wincode::deserialize_exact(transaction)
        .map_err(|e| ContractError::Malformed(e.to_string()))?;
    parsed
        .sanitize()
        .map_err(|e| ContractError::Malformed(e.to_string()))?;
    let message = parsed.message;
    let version = match message {
        VersionedMessage::Legacy(_) => TransactionVersion::Legacy,
        VersionedMessage::V0(_) => TransactionVersion::V0,
        _ => return Err(invalid("version", "only legacy and v0 are decoded")),
    };

    // Message order: listed keys, writable lookups, read-only lookups.
    let mut keys: Vec<Key32> = message.static_account_keys().iter().map(key).collect();
    let lookups = message.address_table_lookups().unwrap_or_default();
    for writable in [true, false] {
        for lookup in lookups {
            let table = lookup_tables
                .get(&key(&lookup.account_key))
                .ok_or_else(|| invalid("lookup_tables", "a table is missing"))?;
            let indexes = if writable {
                &lookup.writable_indexes
            } else {
                &lookup.readonly_indexes
            };
            for &index in indexes {
                let address = table
                    .get(usize::from(index))
                    .ok_or_else(|| invalid("lookup_tables", "an index is out of range"))?;
                keys.push(address.clone());
            }
        }
    }
    if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
        return Err(invalid("accounts", "an account is loaded twice"));
    }

    let mut signers = BTreeSet::new();
    let mut writable = BTreeSet::new();
    for (position, address) in keys.iter().enumerate() {
        if message.is_signer(position) {
            signers.insert(address.clone());
        }
        if message.is_maybe_writable_with_reserved_addresses(
            position,
            None::<&std::collections::HashSet<Address>>,
        ) {
            writable.insert(address.clone());
        }
    }

    let mut actions = Vec::new();
    let mut omissions = Vec::new();
    for (position, instruction) in message.instructions().iter().enumerate() {
        // `sanitize` has checked the indexes.
        let program = &keys[usize::from(instruction.program_id_index)];
        let accounts: Vec<Key32> = instruction
            .accounts
            .iter()
            .map(|&index| keys[usize::from(index)].clone())
            .collect();
        let id = Address::new_from_array(program.to_bytes());
        match action(&id, &instruction.data, &accounts) {
            Ok(action) => actions.push(action),
            Err(reason) => omissions.push(Omission {
                instruction: position,
                program: program.clone(),
                reason,
            }),
        }
    }

    Ok(Decoded {
        transaction_sha256: Digest::of_bytes(transaction),
        observed: SigningIntent {
            version,
            fee_payer: keys[0].clone(),
            signers,
            writable,
            lookup_tables: lookups.iter().map(|l| key(&l.account_key)).collect(),
            actions,
        },
        omissions,
    })
}

/// Little-endian fields of instruction data.
struct Data<'a>(&'a [u8]);

impl Data<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        let (head, rest) = self.0.split_first_chunk().ok_or("truncated data")?;
        self.0 = rest;
        Ok(*head)
    }

    fn byte(&mut self) -> Result<u8, &'static str> {
        Ok(self.take::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.take()?))
    }

    fn i64(&mut self) -> Result<i64, &'static str> {
        Ok(i64::from_le_bytes(self.take()?))
    }

    fn key(&mut self) -> Result<Key32, &'static str> {
        Ok(Key32::from_bytes(self.take()?))
    }
}

/// Decode one instruction, or say why not. Data left over and an unexpected number of accounts are
/// refusals, so nothing that the program could read is dropped.
fn action(program: &Address, data: &[u8], accounts: &[Key32]) -> Result<Action, &'static str> {
    let mut data = Data(data);
    let mut args = Vec::new();
    let mut arg = |name: &str, value: String| args.push((name.to_string(), value));
    // Program, instruction, account roles, and how many of the last roles are optional.
    let (family, name, roles, optional): (&str, &str, Vec<&str>, usize) = match *program {
        SYSTEM => {
            let (name, roles) = match data.u32()? {
                0 => {
                    arg("lamports", data.u64()?.to_string());
                    arg("space", data.u64()?.to_string());
                    arg("owner", data.key()?.to_string());
                    ("create_account", vec!["funder", "account"])
                }
                1 => {
                    arg("owner", data.key()?.to_string());
                    ("assign", vec!["account"])
                }
                2 => {
                    arg("lamports", data.u64()?.to_string());
                    ("transfer", vec!["from", "to"])
                }
                4 => (
                    "advance_nonce",
                    vec!["nonce", "recent_blockhashes_sysvar", "authority"],
                ),
                5 => {
                    arg("lamports", data.u64()?.to_string());
                    (
                        "withdraw_nonce",
                        vec![
                            "nonce",
                            "recipient",
                            "recent_blockhashes_sysvar",
                            "rent_sysvar",
                            "authority",
                        ],
                    )
                }
                6 => {
                    arg("authority", data.key()?.to_string());
                    (
                        "initialize_nonce",
                        vec!["nonce", "recent_blockhashes_sysvar", "rent_sysvar"],
                    )
                }
                7 => {
                    arg("new_authority", data.key()?.to_string());
                    ("authorize_nonce", vec!["nonce", "authority"])
                }
                8 => {
                    arg("space", data.u64()?.to_string());
                    ("allocate", vec!["account"])
                }
                _ => return Err("unsupported system instruction"),
            };
            ("system", name, roles, 0)
        }
        STAKE => {
            let (name, roles, optional) = match data.u32()? {
                0 => {
                    arg("staker", data.key()?.to_string());
                    arg("withdrawer", data.key()?.to_string());
                    arg("lockup_unix_timestamp", data.i64()?.to_string());
                    arg("lockup_epoch", data.u64()?.to_string());
                    arg("lockup_custodian", data.key()?.to_string());
                    ("initialize", vec!["stake", "rent_sysvar"], 0)
                }
                1 => {
                    arg("new_authority", data.key()?.to_string());
                    let kind = match data.u32()? {
                        0 => "staker",
                        1 => "withdrawer",
                        _ => return Err("unknown stake authority kind"),
                    };
                    arg("kind", kind.into());
                    let roles = vec!["stake", "clock_sysvar", "authority", "custodian"];
                    ("authorize", roles, 1)
                }
                2 => (
                    "delegate",
                    vec![
                        "stake",
                        "vote",
                        "clock_sysvar",
                        "stake_history_sysvar",
                        "stake_config",
                        "authority",
                    ],
                    0,
                ),
                3 => {
                    arg("lamports", data.u64()?.to_string());
                    ("split", vec!["stake", "new_stake", "authority"], 0)
                }
                4 => {
                    arg("lamports", data.u64()?.to_string());
                    let roles = vec![
                        "stake",
                        "recipient",
                        "clock_sysvar",
                        "stake_history_sysvar",
                        "authority",
                        "custodian",
                    ];
                    ("withdraw", roles, 1)
                }
                5 => ("deactivate", vec!["stake", "clock_sysvar", "authority"], 0),
                _ => return Err("unsupported stake instruction"),
            };
            ("stake", name, roles, optional)
        }
        LOADER_V3 => {
            let (name, roles, optional) = match data.u32()? {
                3 => (
                    "upgrade",
                    vec![
                        "program_data",
                        "program",
                        "buffer",
                        "spill",
                        "rent_sysvar",
                        "clock_sysvar",
                        "authority",
                    ],
                    0,
                ),
                // Without a new authority, the program becomes immutable.
                4 => (
                    "set_authority",
                    vec!["account", "authority", "new_authority"],
                    1,
                ),
                5 => (
                    "close",
                    vec!["account", "recipient", "authority", "program"],
                    2,
                ),
                7 => (
                    "set_authority_checked",
                    vec!["account", "authority", "new_authority"],
                    0,
                ),
                _ => return Err("unsupported loader-v3 instruction"),
            };
            ("loader_v3", name, roles, optional)
        }
        LOADER_V4 => return Err("loader-v4 is not qualified"),
        COMPUTE_BUDGET => {
            let (name, field, value) = match data.byte()? {
                1 => ("request_heap_frame", "bytes", data.u32()?.into()),
                2 => ("set_compute_unit_limit", "units", data.u32()?.into()),
                3 => ("set_compute_unit_price", "micro_lamports", data.u64()?),
                4 => (
                    "set_loaded_accounts_data_size_limit",
                    "bytes",
                    data.u32()?.into(),
                ),
                _ => return Err("unsupported compute budget instruction"),
            };
            arg(field, u64::to_string(&value));
            ("compute_budget", name, vec![], 0)
        }
        MEMO => {
            let text = std::str::from_utf8(data.0).map_err(|_| "memo is not UTF-8")?;
            arg("text", text.into());
            data.0 = &[];
            ("memo", "memo", vec!["signer"; accounts.len()], 0)
        }
        ASSOCIATED_TOKEN => {
            // Empty data is the first form of `create`.
            let tag = if data.0.is_empty() { 0 } else { data.byte()? };
            let name = match tag {
                0 => "create",
                1 => "create_idempotent",
                _ => return Err("unsupported associated token instruction"),
            };
            let roles = vec![
                "funder",
                "token_account",
                "wallet",
                "mint",
                "system_program",
                "token_program",
            ];
            ("associated_token", name, roles, 0)
        }
        _ => return Err("unsupported program"),
    };
    if !data.0.is_empty() {
        return Err("data after the last field");
    }
    if !(roles.len() - optional..=roles.len()).contains(&accounts.len()) {
        return Err("unexpected number of accounts");
    }
    Ok(Action {
        program: family.into(),
        name: name.into(),
        accounts: roles
            .into_iter()
            .map(String::from)
            .zip(accounts.iter().cloned())
            .collect(),
        args,
    })
}
