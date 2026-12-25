//! F09: account and authority contracts.
//!
//! An [`AccountContract`] declares the identities, permissions, lifecycle and approval thresholds
//! that a program must keep. It compiles to PROPERTY-1 definitions and decodes the observed account
//! bytes and transaction roles into their fields. PROPERTY-1 gives every verdict, so a role that was
//! not observed is never held. A facet without a rule is listed as omitted, never passed.
//!
//! Guide: `docs/r3/f09.md`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;
use tokenscope_adapter::r3::properties::{
    AssessmentContext, Check, Comparison, Confidence, ConfidenceLevel, ExpectedOutcome, Expr,
    Impact, Need, ObservedState, PropertyDefinition, PropertyDescriptor, PropertyRegistry,
    PropertyReport, Value, ValueType,
};
use tokenscope_model::Severity;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::{ContractError, DecimalI128, Digest, HexBytes, Id, Key32, SafeText};

/// Unit of an approval count.
const SIGNERS: &str = "signers";
/// Unit of a data length, as in PROPERTY-1.
const BYTES: &str = "bytes";
/// Longest account prefix that a rule compares.
const MAX_PREFIX: usize = 1024;

/// One required facet of the account and authority contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Facet {
    Signer,
    Owner,
    Flags,
    Pda,
    Relationships,
    Type,
    Duplicates,
    Init,
    Close,
    Realloc,
    Admin,
    Delegate,
    Rotation,
    Withdraw,
    Custody,
    Upgrade,
}

impl Facet {
    /// Every facet, in requirement order.
    pub const ALL: [Self; 16] = [
        Self::Signer,
        Self::Owner,
        Self::Flags,
        Self::Pda,
        Self::Relationships,
        Self::Type,
        Self::Duplicates,
        Self::Init,
        Self::Close,
        Self::Realloc,
        Self::Admin,
        Self::Delegate,
        Self::Rotation,
        Self::Withdraw,
        Self::Custody,
        Self::Upgrade,
    ];

    /// Roadmap requirement identifier.
    pub fn requirement(self) -> &'static str {
        match self {
            Self::Signer => "R3-P2-04.01",
            Self::Owner => "R3-P2-04.02",
            Self::Flags => "R3-P2-04.03",
            Self::Pda => "R3-P2-04.04",
            Self::Relationships => "R3-P2-04.05",
            Self::Type => "R3-P2-04.06",
            Self::Duplicates => "R3-P2-04.07",
            Self::Init => "R3-P2-04.08",
            Self::Close => "R3-P2-04.09",
            Self::Realloc => "R3-P2-04.10",
            Self::Admin => "R3-P2-05.01",
            Self::Delegate => "R3-P2-05.02",
            Self::Rotation => "R3-P2-05.03",
            Self::Withdraw => "R3-P2-05.04",
            Self::Custody => "R3-P2-05.05",
            Self::Upgrade => "R3-P2-05.06",
        }
    }

    /// A rule of another shape would mark the facet as covered without checking it.
    fn allows(self, expect: &Expectation) -> bool {
        use Expectation as E;
        match expect {
            E::Signer { .. } => self == Self::Signer,
            E::Owner { .. } => self == Self::Owner,
            E::Flags { .. } => self == Self::Flags,
            E::Same { left, right } => match self {
                Self::Pda => [left, right]
                    .iter()
                    .any(|k| matches!(k, KeyRef::Pda { .. })),
                Self::Relationships | Self::Admin | Self::Custody | Self::Upgrade => true,
                _ => false,
            },
            E::Type { .. } => self == Self::Type,
            E::Distinct { .. } => self == Self::Duplicates,
            E::Init { .. } => self == Self::Init,
            E::Close { .. } => self == Self::Close,
            E::Realloc { .. } => self == Self::Realloc,
            E::Approval { .. } => matches!(
                self,
                Self::Admin | Self::Delegate | Self::Withdraw | Self::Custody | Self::Upgrade
            ),
            E::Rotation { .. } => self == Self::Rotation,
        }
    }
}

/// One seed of a program-derived address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "seed", rename_all = "snake_case", deny_unknown_fields)]
pub enum Seed {
    /// Constant bytes.
    Bytes {
        /// Lowercase hexadecimal.
        hex: HexBytes,
    },
    /// The address of an observed account.
    Account {
        /// Label.
        account: Id,
    },
}

/// An address in account data. An authority that is not set reads as the all-zero address, which
/// nobody can sign for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    /// Label.
    pub account: Id,
    /// Offset of the 32 address bytes.
    pub offset: u32,
    /// Offset of the byte that is 0 for no address and 1 for one. Null when there is none.
    pub option_tag: Option<u32>,
}

/// A declared identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyRef {
    /// A fixed address.
    Key {
        /// Base58.
        key: Key32,
    },
    /// The address of an observed account.
    Account {
        /// Label.
        account: Id,
    },
    /// An address stored in an account before the transaction.
    Stored {
        /// Where.
        slot: Slot,
    },
    /// A program-derived address with its canonical bump.
    Pda {
        /// Deriving program.
        program: Key32,
        /// Seeds in order, without the bump.
        seeds: Vec<Seed>,
    },
}

/// What a rule requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expectation {
    /// The account signed.
    Signer {
        /// Label.
        account: Id,
    },
    /// The account belonged to `owner` before the transaction.
    Owner {
        /// Label.
        account: Id,
        /// Owning program.
        owner: Key32,
    },
    /// The account had exactly these flags.
    Flags {
        /// Label.
        account: Id,
        /// Writable in the transaction.
        writable: bool,
        /// Executable before it.
        executable: bool,
    },
    /// Two identities are one address.
    Same {
        /// First.
        left: KeyRef,
        /// Second.
        right: KeyRef,
    },
    /// The account had this discriminator and size before the transaction.
    Type {
        /// Label.
        account: Id,
        /// First data bytes.
        discriminator: HexBytes,
        /// Data length.
        data_len: u32,
    },
    /// No two of these accounts are one address.
    Distinct {
        /// At least two labels.
        accounts: Vec<Id>,
    },
    /// The discriminator bytes were zero before an executed transaction and are set after it.
    Init {
        /// Label.
        account: Id,
        /// Value of an initialized account. Not all zero.
        discriminator: HexBytes,
    },
    /// The account has no lamports and no data afterwards.
    Close {
        /// Label.
        account: Id,
    },
    /// The data length afterwards is within bounds.
    Realloc {
        /// Label.
        account: Id,
        /// Smallest length.
        min: u32,
        /// Largest length.
        max: u32,
    },
    /// At least `threshold` distinct members signed.
    Approval {
        /// Who may approve.
        members: Vec<KeyRef>,
        /// At least 1 and at most the number of members.
        threshold: u32,
    },
    /// When a stored authority changes, the previous one signed.
    Rotation {
        /// Where the authority is.
        slot: Slot,
        /// The only permitted successor. Null for any.
        to: Option<Key32>,
    },
}

/// One declared rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Name, unique within its facet.
    pub name: Id,
    /// Requirement that it covers.
    pub facet: Facet,
    /// Only the step with this name. Null for every step.
    pub step: Option<SafeText>,
    /// Requirement.
    pub expect: Expectation,
}

/// The declared account and authority contracts of one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountContract {
    /// Rules.
    pub rules: Vec<Rule>,
}

/// One side of an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountImage {
    /// Owning program.
    pub owner: Key32,
    /// Balance.
    pub lamports: u64,
    /// Executable flag.
    pub executable: bool,
    /// Data.
    pub data: Vec<u8>,
}

/// What was observed about one account of the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFacts {
    /// Address.
    pub address: Key32,
    /// Signed the transaction.
    pub signer: Evidence<bool>,
    /// Writable in the transaction.
    pub writable: Evidence<bool>,
    /// Before. `Absent` when the account did not exist.
    pub before: Evidence<AccountImage>,
    /// After. `Absent` when it no longer exists.
    pub after: Evidence<AccountImage>,
}

/// Verdicts of the declared rules and the facets that no rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountReport {
    /// Facets without a rule. Nothing is known about them.
    pub omitted: Vec<Facet>,
    /// PROPERTY-1 results, one per rule.
    pub properties: PropertyReport,
}

/// Every account of the transaction by label.
pub type Accounts = BTreeMap<Id, AccountFacts>;

impl AccountContract {
    /// The PROPERTY-1 definitions of the rules. They depend on the contract only.
    pub fn definitions(&self) -> Result<Vec<PropertyDefinition>, ContractError> {
        self.rules.iter().map(define).collect()
    }

    /// Decode `accounts` into `context` and decide every rule. `accounts` holds every account of
    /// the transaction. A context from EXEC-1 keeps its bindings: bytes that do not match the
    /// observed digests decide nothing.
    pub fn assess(
        &self,
        mut context: AssessmentContext,
        accounts: &Accounts,
    ) -> Result<AccountReport, ContractError> {
        let mut registry = PropertyRegistry::default();
        for definition in self.definitions()? {
            definition
                .validate()
                .and_then(|()| registry.register(Box::new(definition)))
                .map_err(|e| invalid("rules", e.to_string()))?;
        }
        for (label, facts) in accounts {
            observe_account(label, facts, &mut context.state)?;
        }
        for rule in &self.rules {
            observe_rule(rule, accounts, &mut context.state)?;
        }
        let covered: BTreeSet<Facet> = self.rules.iter().map(|r| r.facet).collect();
        Ok(AccountReport {
            omitted: Facet::ALL
                .into_iter()
                .filter(|f| !covered.contains(f))
                .collect(),
            properties: registry.assess(&context),
        })
    }
}

// Compilation -------------------------------------------------------------------------------------

fn invalid(field: &'static str, reason: impl Into<String>) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}

fn rule_id(rule: &Rule) -> String {
    format!("{}.{}", rule.facet.requirement(), rule.name)
}

fn account_field(account: &Id, name: &str) -> String {
    format!("account.{account}.{name}")
}

fn slot_field(slot: &Slot, when: &str) -> String {
    let tag = slot
        .option_tag
        .map_or(String::new(), |t| format!(".tag{t}"));
    account_field(&slot.account, &format!("key{}{tag}.{when}", slot.offset))
}

#[derive(Default)]
struct Needs(BTreeMap<String, ValueType>);

impl Needs {
    fn field(&mut self, path: String, value: ValueType) -> Result<Expr, ContractError> {
        let expr = Expr::Field {
            path: Id::try_from(path.as_str())?,
        };
        self.0.insert(path, value);
        Ok(expr)
    }
}

fn constant(value: Value) -> Expr {
    Expr::Const { value }
}

fn boolean(value: bool) -> Expr {
    constant(Value::Boolean { value })
}

fn number(value: u32, unit: &str) -> Result<Value, ContractError> {
    Ok(Value::Integer {
        value: DecimalI128(value.into()),
        unit: Id::try_from(unit)?,
    })
}

fn integer_type(unit: &str) -> Result<ValueType, ContractError> {
    Ok(ValueType::Integer {
        unit: Id::try_from(unit)?,
    })
}

fn compare(operator: Comparison, left: Expr, right: Expr) -> Expr {
    Expr::Compare {
        operator,
        left: Box::new(left),
        right: Box::new(right),
    }
}

fn eq(left: Expr, right: Expr) -> Expr {
    compare(Comparison::Eq, left, right)
}

/// The first `len` bytes of `data`, padded with zeros.
fn prefix(data: &[u8], len: usize) -> Digest {
    let mut bytes = data[..data.len().min(len)].to_vec();
    bytes.resize(len, 0);
    Digest::of_bytes(&bytes)
}

fn discriminator(hex: &HexBytes) -> Result<Vec<u8>, ContractError> {
    let bytes = hex.to_bytes();
    if bytes.len() > MAX_PREFIX {
        return Err(invalid("discriminator", "is too long"));
    }
    Ok(bytes)
}

fn key_expr(
    key: &KeyRef,
    side: &str,
    rule: &Rule,
    needs: &mut Needs,
) -> Result<Expr, ContractError> {
    match key {
        KeyRef::Key { key } => Ok(constant(Value::Key { value: key.clone() })),
        KeyRef::Account { account } => {
            needs.field(account_field(account, "address"), ValueType::Key)
        }
        KeyRef::Stored { slot } => needs.field(slot_field(slot, "before"), ValueType::Key),
        KeyRef::Pda { .. } => needs.field(format!("rule.{}.{side}", rule_id(rule)), ValueType::Key),
    }
}

fn define(rule: &Rule) -> Result<PropertyDefinition, ContractError> {
    if !rule.facet.allows(&rule.expect) {
        return Err(invalid("expect", "does not check the facet of the rule"));
    }
    let id = rule_id(rule);
    let mut needs = Needs::default();
    let mut when = None;
    let approvals = |needs: &mut Needs, threshold: u32| -> Result<Expr, ContractError> {
        Ok(compare(
            Comparison::Ge,
            needs.field(format!("rule.{id}.approvals"), integer_type(SIGNERS)?)?,
            constant(number(threshold, SIGNERS)?),
        ))
    };
    let holds = match &rule.expect {
        Expectation::Signer { account } => eq(
            needs.field(account_field(account, "signer"), ValueType::Boolean)?,
            boolean(true),
        ),
        Expectation::Owner { account, owner } => eq(
            needs.field(account_field(account, "owner.before"), ValueType::Key)?,
            constant(Value::Key {
                value: owner.clone(),
            }),
        ),
        Expectation::Flags {
            account,
            writable,
            executable,
        } => Expr::All {
            args: vec![
                eq(
                    needs.field(account_field(account, "writable"), ValueType::Boolean)?,
                    boolean(*writable),
                ),
                eq(
                    needs.field(
                        account_field(account, "executable.before"),
                        ValueType::Boolean,
                    )?,
                    boolean(*executable),
                ),
            ],
        },
        Expectation::Same { left, right } => {
            let observed =
                |key: &KeyRef| matches!(key, KeyRef::Account { .. } | KeyRef::Stored { .. });
            if left == right || !(observed(left) || observed(right)) {
                return Err(invalid("expect", "compares nothing that is observed"));
            }
            eq(
                key_expr(left, "left", rule, &mut needs)?,
                key_expr(right, "right", rule, &mut needs)?,
            )
        }
        Expectation::Type {
            account,
            discriminator: hex,
            data_len,
        } => {
            let expected = discriminator(hex)?;
            Expr::All {
                args: vec![
                    eq(
                        needs.field(
                            account_field(account, "data_len.before"),
                            integer_type(BYTES)?,
                        )?,
                        constant(number(*data_len, BYTES)?),
                    ),
                    eq(
                        needs
                            .field(format!("rule.{id}.discriminator.before"), ValueType::Digest)?,
                        constant(Value::Digest {
                            value: Digest::of_bytes(&expected),
                        }),
                    ),
                ],
            }
        }
        Expectation::Distinct { accounts } => {
            let mut args = Vec::new();
            for (i, a) in accounts.iter().enumerate() {
                for b in &accounts[i + 1..] {
                    args.push(compare(
                        Comparison::Ne,
                        needs.field(account_field(a, "address"), ValueType::Key)?,
                        needs.field(account_field(b, "address"), ValueType::Key)?,
                    ));
                }
            }
            Expr::All { args }
        }
        Expectation::Init {
            discriminator: hex, ..
        } => {
            let expected = discriminator(hex)?;
            if expected.iter().all(|b| *b == 0) {
                return Err(invalid("discriminator", "is empty or all zero"));
            }
            let mut side = |when: &str, bytes: &[u8]| -> Result<Expr, ContractError> {
                Ok(eq(
                    needs.field(format!("rule.{id}.discriminator.{when}"), ValueType::Digest)?,
                    constant(Value::Digest {
                        value: Digest::of_bytes(bytes),
                    }),
                ))
            };
            Expr::All {
                args: vec![
                    side("before", &vec![0; expected.len()])?,
                    side("after", &expected)?,
                ],
            }
        }
        Expectation::Close { .. } => Expr::All {
            args: vec![
                eq(
                    needs.field(
                        format!("rule.{id}.lamports.after"),
                        integer_type("lamports")?,
                    )?,
                    constant(number(0, "lamports")?),
                ),
                eq(
                    needs.field(format!("rule.{id}.data_len.after"), integer_type(BYTES)?)?,
                    constant(number(0, BYTES)?),
                ),
            ],
        },
        Expectation::Realloc { account, min, max } => {
            let len = needs.field(
                account_field(account, "data_len.after"),
                integer_type(BYTES)?,
            )?;
            Expr::All {
                args: vec![
                    compare(Comparison::Ge, len.clone(), constant(number(*min, BYTES)?)),
                    compare(Comparison::Le, len, constant(number(*max, BYTES)?)),
                ],
            }
        }
        Expectation::Approval { members, threshold } => {
            if *threshold == 0 || *threshold as usize > members.len() {
                return Err(invalid("threshold", "is zero or more than the members"));
            }
            approvals(&mut needs, *threshold)?
        }
        Expectation::Rotation { slot, to } => {
            let before = needs.field(slot_field(slot, "before"), ValueType::Key)?;
            let after = needs.field(slot_field(slot, "after"), ValueType::Key)?;
            when = Some(compare(Comparison::Ne, before, after.clone()));
            let mut args = vec![approvals(&mut needs, 1)?];
            if let Some(to) = to {
                args.push(eq(after, constant(Value::Key { value: to.clone() })));
            }
            Expr::All { args }
        }
    };
    Ok(PropertyDefinition {
        descriptor: PropertyDescriptor {
            id: Id::try_from(id.as_str())?,
            version: Id::try_from("1")?,
            title: SafeText::sanitize(&format!("{:?} contract: {}", rule.facet, rule.name)),
            step: rule.step.clone(),
            expected_outcome: ExpectedOutcome::Executed,
            needs: needs
                .0
                .into_iter()
                .map(|(field, value)| {
                    Ok(Need {
                        field: Id::try_from(field)?,
                        value,
                    })
                })
                .collect::<Result<_, ContractError>>()?,
            capabilities: Vec::new(),
            severity: Impact {
                impact: Severity::High,
                rationale: SafeText::sanitize(
                    "A broken account or authority contract can move or lock custody.",
                ),
            },
            confidence: Confidence {
                level: ConfidenceLevel::High,
                rationale: SafeText::sanitize(
                    "Read from the transaction roles and the account bytes.",
                ),
            },
            limitations: vec![SafeText::sanitize(
                "Covers one observed transaction. Approvals of earlier transactions are not counted.",
            )],
        },
        check: Check::Expression { when, holds },
    })
}

// Decoding ----------------------------------------------------------------------------------------

fn put(state: &mut ObservedState, field: String, value: Value) {
    state.set(field, Evidence::observed(value));
}

fn put_key(state: &mut ObservedState, field: String, key: Key32) {
    put(state, field, Value::Key { value: key });
}

/// The fields that `AssessmentContext::from_execution` also reads have its names and types, so a
/// difference makes them unknown. Evidence that is not there is not recorded.
fn observe_account(
    label: &Id,
    facts: &AccountFacts,
    state: &mut ObservedState,
) -> Result<(), ContractError> {
    let field = |name: &str| account_field(label, name);
    put_key(state, field("address"), facts.address.clone());
    for (name, evidence) in [("signer", &facts.signer), ("writable", &facts.writable)] {
        if let Some(value) = evidence.value() {
            put(state, field(name), Value::Boolean { value: *value });
        }
    }
    for (when, side) in [("before", &facts.before), ("after", &facts.after)] {
        let at = |name: &str| field(&format!("{name}.{when}"));
        let exists = |value| Value::Boolean { value };
        let image = match side {
            Evidence::Observed { value } => value,
            Evidence::Absent => {
                for name in ["owner", "lamports", "executable", "data_len", "data_sha256"] {
                    state.set(at(name), Evidence::Absent);
                }
                put(state, at("exists"), exists(false));
                continue;
            }
            _ => continue,
        };
        put(state, at("exists"), exists(true));
        put_key(state, at("owner"), image.owner.clone());
        put(state, at("lamports"), lamports(image.lamports)?);
        let executable = Value::Boolean {
            value: image.executable,
        };
        put(state, at("executable"), executable);
        let len = u32::try_from(image.data.len()).map_err(|_| invalid("data", "is too long"))?;
        put(state, at("data_len"), number(len, BYTES)?);
        let value = Digest::of_bytes(&image.data);
        put(state, at("data_sha256"), Value::Digest { value });
    }
    Ok(())
}

fn lamports(value: u64) -> Result<Value, ContractError> {
    Ok(Value::Integer {
        value: DecimalI128(value.into()),
        unit: Id::try_from("lamports")?,
    })
}

/// The bytes of one side, only when they are the bytes that the context observed. An account that
/// does not exist has none.
fn data<'a>(
    accounts: &'a Accounts,
    label: &Id,
    when: &str,
    state: &ObservedState,
) -> Option<&'a [u8]> {
    let facts = accounts.get(label)?;
    let side = if when == "before" {
        &facts.before
    } else {
        &facts.after
    };
    let observed = state.get(&account_field(label, &format!("data_sha256.{when}")));
    match side {
        Evidence::Observed { value } => {
            let digest = Value::Digest {
                value: Digest::of_bytes(&value.data),
            };
            (observed == Evidence::observed(digest)).then_some(&value.data)
        }
        Evidence::Absent => (observed == Evidence::Absent).then_some(&[]),
        _ => None,
    }
}

fn stored(accounts: &Accounts, slot: &Slot, when: &str, state: &ObservedState) -> Option<Key32> {
    let bytes = data(accounts, &slot.account, when, state)?;
    if let Some(tag) = slot.option_tag {
        match bytes.get(tag as usize)? {
            0 => return Some(Key32::from_bytes([0; 32])),
            1 => {}
            _ => return None,
        }
    }
    let key = bytes.get(slot.offset as usize..)?.first_chunk::<32>()?;
    Some(Key32::from_bytes(*key))
}

fn resolve(accounts: &Accounts, key: &KeyRef, state: &ObservedState) -> Option<Key32> {
    match key {
        KeyRef::Key { key } => Some(key.clone()),
        KeyRef::Account { account } => Some(accounts.get(account)?.address.clone()),
        KeyRef::Stored { slot } => stored(accounts, slot, "before", state),
        KeyRef::Pda { program, seeds } => {
            let seeds = seeds
                .iter()
                .map(|seed| match seed {
                    Seed::Bytes { hex } => Some(hex.to_bytes()),
                    Seed::Account { account } => {
                        Some(accounts.get(account)?.address.to_bytes().to_vec())
                    }
                })
                .collect::<Option<Vec<_>>>()?;
            let seeds: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
            let program = Pubkey::new_from_array(program.to_bytes());
            let (address, _) = Pubkey::try_find_program_address(&seeds, &program)?;
            Some(Key32::from_bytes(address.to_bytes()))
        }
    }
}

/// Distinct members that signed. `None` when a role that could change the count was not observed.
fn approvals(accounts: &Accounts, members: &BTreeSet<Key32>) -> Option<u32> {
    // Without any observed role, "nobody signed" is not known.
    accounts.values().find(|a| a.signer.value().is_some())?;
    let mut count = 0;
    for member in members {
        let roles = || accounts.values().filter(|a| a.address == *member);
        if roles().any(|a| a.signer.value() == Some(&true)) {
            count += 1;
        } else if roles().any(|a| a.signer.value().is_none()) {
            return None;
        }
    }
    Some(count)
}

/// The fields of one rule. A value that cannot be read is left missing.
fn observe_rule(
    rule: &Rule,
    accounts: &Accounts,
    state: &mut ObservedState,
) -> Result<(), ContractError> {
    let id = rule_id(rule);
    let own = |name: &str| format!("rule.{id}.{name}");
    match &rule.expect {
        Expectation::Same { left, right } => {
            for (side, key) in [("left", left), ("right", right)] {
                let Some(found) = resolve(accounts, key, state) else {
                    continue;
                };
                match key {
                    KeyRef::Stored { slot } => put_key(state, slot_field(slot, "before"), found),
                    KeyRef::Pda { .. } => put_key(state, own(side), found),
                    KeyRef::Key { .. } | KeyRef::Account { .. } => {}
                }
            }
        }
        Expectation::Type {
            account,
            discriminator: hex,
            ..
        } => {
            if let Some(bytes) = data(accounts, account, "before", state) {
                let value = prefix(bytes, discriminator(hex)?.len());
                put(state, own("discriminator.before"), Value::Digest { value });
            }
        }
        Expectation::Init {
            account,
            discriminator: hex,
        } => {
            for when in ["before", "after"] {
                if let Some(bytes) = data(accounts, account, when, state) {
                    let value = prefix(bytes, discriminator(hex)?.len());
                    let field = own(&format!("discriminator.{when}"));
                    put(state, field, Value::Digest { value });
                }
            }
        }
        Expectation::Close { account } => {
            let Some(bytes) = data(accounts, account, "after", state) else {
                return Ok(());
            };
            let balance = match accounts.get(account).map(|a| &a.after) {
                Some(Evidence::Observed { value }) => lamports(value.lamports)?,
                _ => lamports(0)?,
            };
            let observed = state.get(&account_field(account, "lamports.after"));
            if observed != Evidence::Absent && observed != Evidence::observed(balance.clone()) {
                return Ok(());
            }
            let len = u32::try_from(bytes.len()).map_err(|_| invalid("data", "is too long"))?;
            put(state, own("lamports.after"), balance);
            put(state, own("data_len.after"), number(len, BYTES)?);
        }
        Expectation::Approval { members, .. } => {
            let resolved = members
                .iter()
                .map(|key| resolve(accounts, key, state))
                .collect::<Option<BTreeSet<_>>>();
            if let Some(count) = resolved.and_then(|m| approvals(accounts, &m)) {
                put(state, own("approvals"), number(count, SIGNERS)?);
            }
        }
        Expectation::Rotation { slot, .. } => {
            let before = stored(accounts, slot, "before", state);
            if let Some(key) = stored(accounts, slot, "after", state) {
                put_key(state, slot_field(slot, "after"), key);
            }
            if let Some(key) = before {
                put_key(state, slot_field(slot, "before"), key.clone());
                if let Some(count) = approvals(accounts, &BTreeSet::from([key])) {
                    put(state, own("approvals"), number(count, SIGNERS)?);
                }
            }
        }
        Expectation::Signer { .. }
        | Expectation::Owner { .. }
        | Expectation::Flags { .. }
        | Expectation::Distinct { .. }
        | Expectation::Realloc { .. } => {}
    }
    Ok(())
}
