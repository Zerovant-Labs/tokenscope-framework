//! PACK-1: protocol pack descriptors, the registry that resolves them and their reference models.
//!
//! A pack is data plus an independent model. Its properties are PROPERTY-1 descriptors, and the
//! registry, version negotiation, applicability and comparison are the same for every pack. The
//! owned demo escrow is the reference pack.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use tokenscope_executor::derive_address;
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{
    BackendCapabilities, CapabilityId, CapabilityStatus, FixtureManifest, MissingAccount,
};
use tokenscope_model::r3::{
    DecimalI128, Digest, Id, Key32, SafeText, canonical_json, parse_strict,
};
use tokenscope_model::{Action, Snapshot};

use super::properties::{
    Applicability, AssessmentContext, ConfidenceLevel, FieldRead, ObservedState,
    PropertyDescriptor, PropertyRef, PropertyRegistry, PropertyResult, Reason, ReasonCode,
    SecurityProperty, Value, Verdict,
};

/// The `schema` string of every PACK-1 record.
pub const PACK_SCHEMA: &str = "tokenscope.pack.v1";
/// The only `schema_version` this build accepts.
pub const PACK_VERSION: u16 = 1;
/// Manifest digest of the frozen PACK-1 schema and fixtures.
pub const PACK_1_SHA256: &str = "65576de524451d58e72dde20a4c615050a714e569645e659f46e630d0a9d0492";
/// Longest PACK-1 document in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Most entries in any list of a descriptor or a target.
pub const MAX_ENTRIES: usize = 64;

/// Why a pack or a target is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackError {
    /// A document breaks a rule of the contract.
    #[error("invalid pack document: {0}")]
    Invalid(String),
    /// The identifier is taken.
    #[error("pack `{0}` is already registered")]
    Duplicate(Id),
    /// A dependency is not registered. Register dependencies first.
    #[error("pack `{pack}` needs `{dependency}`, which is not registered")]
    MissingDependency {
        /// Pack that was refused.
        pack: Id,
        /// What it needs.
        dependency: Id,
    },
    /// The registered version does not satisfy the requirement.
    #[error("`{id}` {found} does not satisfy the required {required}")]
    Incompatible {
        /// Pack.
        id: Id,
        /// Lowest acceptable version.
        required: Version,
        /// Registered version.
        found: Version,
    },
    /// No pack has this identifier.
    #[error("no pack `{0}` is registered")]
    Unknown(Id),
    /// The pack does not cover this target.
    #[error("unsupported target: {0}")]
    Unsupported(String),
}

impl PackError {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid",
            Self::Duplicate(_) => "duplicate",
            Self::MissingDependency { .. } => "missing_dependency",
            Self::Incompatible { .. } => "incompatible",
            Self::Unknown(_) => "unknown_pack",
            Self::Unsupported(_) => "unsupported",
        }
    }
}

/// `major.minor.patch`, without pre-release or build parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Version {
    /// Incompatible changes.
    pub major: u32,
    /// Additions. Incompatible while `major` is 0.
    pub minor: u32,
    /// Corrections.
    pub patch: u32,
}

impl Version {
    /// Whether this version serves a consumer that asks for at least `required`.
    pub fn satisfies(self, required: Self) -> bool {
        self >= required
            && self.major == required.major
            && (required.major > 0 || self.minor == required.minor)
    }
}

impl TryFrom<String> for Version {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let mut parts = text.split('.').map(|p| p.parse::<u32>().ok());
        if let (Some(Some(major)), Some(Some(minor)), Some(Some(patch))) =
            (parts.next(), parts.next(), parts.next())
        {
            let version = Self {
                major,
                minor,
                patch,
            };
            // Also refuses a fourth part, a sign and a leading zero.
            if version.to_string() == text {
                return Ok(version);
            }
        }
        Err("a version is major.minor.patch in canonical decimal".into())
    }
}

impl From<Version> for String {
    fn from(version: Version) -> Self {
        version.to_string()
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A pack at a compatible version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// Pack identifier.
    pub id: Id,
    /// Lowest acceptable version, see [`Version::satisfies`].
    pub version: Version,
}

/// How one instruction uses a declared account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountUse {
    /// Declared account, or a role when it signs.
    pub name: Id,
    /// Whether the instruction writes it.
    pub writable: bool,
    /// Whether it signs.
    pub signer: bool,
}

/// One instruction of the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionDecl {
    /// Name.
    pub name: Id,
    /// Layout of the instruction data.
    pub data: SafeText,
    /// Accounts in instruction order.
    pub accounts: Vec<AccountUse>,
}

/// The reference model that states what should happen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelIdentity {
    /// Identifier.
    pub id: Id,
    /// Version.
    pub version: Version,
    /// SHA-256 of a separate model manifest. Null when the model is part of the Framework build.
    pub manifest_sha256: Option<Digest>,
    /// What the model takes for granted and does not check.
    pub assumptions: Vec<SafeText>,
}

/// A fixture by identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRef {
    /// Identifier within the pack.
    pub id: Id,
    /// [`FixtureManifest::digest`].
    pub sha256: Digest,
}

/// What a pack covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackDescriptor {
    /// [`PACK_SCHEMA`].
    pub schema: String,
    /// [`PACK_VERSION`].
    pub schema_version: u16,
    /// `pack`.
    pub kind: String,
    /// Stable identifier.
    pub id: Id,
    /// Pack version.
    pub version: Version,
    /// [`PackDescriptor::interface_sha256`].
    pub schema_sha256: Digest,
    /// Instruction data encodings, sorted.
    pub encodings: Vec<Id>,
    /// Signing actors, sorted.
    pub roles: Vec<Id>,
    /// Accounts that are not actors, sorted.
    pub accounts: Vec<Id>,
    /// Instructions, sorted by name.
    pub instructions: Vec<InstructionDecl>,
    /// Packs that must be registered first, sorted by identifier.
    pub dependencies: Vec<Requirement>,
    /// Backend capabilities that the whole pack needs, in [`CapabilityId`] order.
    pub capabilities: Vec<CapabilityId>,
    /// Reference model.
    pub model: ModelIdentity,
    /// Properties, sorted by identifier. A step name is an instruction name.
    pub properties: Vec<PropertyDescriptor>,
    /// Fixtures, sorted by identifier.
    pub fixtures: Vec<FixtureRef>,
    /// What the pack does not cover.
    pub limits: Vec<SafeText>,
}

/// A target as far as a pack needs to know it. Target intake is not a Framework input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackTarget {
    /// [`PACK_SCHEMA`].
    pub schema: String,
    /// [`PACK_VERSION`].
    pub schema_version: u16,
    /// `target`.
    pub kind: String,
    /// The pack to use.
    pub pack: Requirement,
    /// Instruction data encoding.
    pub encoding: Id,
    /// Instructions that the target has, sorted.
    pub instructions: Vec<Id>,
    /// What the backend reported. Null when it reported nothing.
    pub capabilities: Option<BackendCapabilities>,
}

/// One property of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedProperty {
    /// Identifier.
    pub id: Id,
    /// Version.
    pub version: Id,
    /// Expectation.
    pub title: SafeText,
    /// Why it cannot be decided on this backend. Null when execution can decide it.
    pub undecided: Option<Verdict>,
    /// Limitations that conditional capabilities add.
    pub limitations: Vec<SafeText>,
}

/// What a pack will do with a target. It holds no observation and no verdict of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackPlan {
    /// [`PACK_SCHEMA`].
    pub schema: String,
    /// [`PACK_VERSION`].
    pub schema_version: u16,
    /// `plan`.
    pub kind: String,
    /// Registered pack.
    pub pack: Requirement,
    /// [`PackDescriptor::digest`].
    pub descriptor_sha256: Digest,
    /// Reference model and its assumptions.
    pub model: ModelIdentity,
    /// Packs it builds on.
    pub dependencies: Vec<Requirement>,
    /// Fixtures.
    pub fixtures: Vec<FixtureRef>,
    /// Every property of the pack.
    pub properties: Vec<PlannedProperty>,
    /// Pack limits, and what this target adds to them.
    pub limits: Vec<SafeText>,
}

/// Every registered descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackCatalog {
    /// [`PACK_SCHEMA`].
    pub schema: String,
    /// [`PACK_VERSION`].
    pub schema_version: u16,
    /// `catalog`.
    pub kind: String,
    /// Descriptors, sorted by identifier.
    pub packs: Vec<PackDescriptor>,
}

fn read<T: Serialize + DeserializeOwned>(bytes: &[u8], kind: &str) -> Result<T, PackError> {
    let invalid = |e: String| PackError::Invalid(e);
    let text = std::str::from_utf8(bytes).map_err(|e| invalid(e.to_string()))?;
    let record: T = parse_strict(text, MAX_DOCUMENT_BYTES, PACK_SCHEMA, PACK_VERSION)
        .map_err(|e| invalid(e.to_string()))?;
    if serde_json::to_value(&record).is_ok_and(|v| v["kind"] == kind) {
        Ok(record)
    } else {
        Err(invalid(format!("expected kind {kind}")))
    }
}

fn require(holds: bool, message: &str) -> Result<(), PackError> {
    holds
        .then_some(())
        .ok_or_else(|| PackError::Invalid(message.into()))
}

/// At most [`MAX_ENTRIES`], strictly ascending by `key`, so also unique.
fn sorted<T, K: Ord>(items: &[T], name: &str, key: impl Fn(&T) -> K) -> Result<(), PackError> {
    require(
        items.len() <= MAX_ENTRIES && items.windows(2).all(|p| key(&p[0]) < key(&p[1])),
        &format!("{name}: expected at most {MAX_ENTRIES} entries, sorted and unique"),
    )
}

/// A descriptor on its way through the PROPERTY-1 registration rules.
struct Declared(PropertyDescriptor);

impl SecurityProperty for Declared {
    fn descriptor(&self) -> &PropertyDescriptor {
        &self.0
    }

    fn definition_sha256(&self) -> Digest {
        Digest::of_record("tokenscope.pack.v1/property", &self.0)
    }

    fn applicability(&self, _: &AssessmentContext) -> Applicability {
        Ok(())
    }

    // Never a pass: a pack property is decided by `compare_ledger` only.
    fn decide(&self, _: &AssessmentContext) -> Verdict {
        undecided_by_model("the reference model decides this property")
    }
}

impl PackDescriptor {
    /// Read and check an untrusted descriptor.
    pub fn from_json(bytes: &[u8]) -> Result<Self, PackError> {
        let descriptor: Self = read(bytes, "pack")?;
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// Digest of the declared encodings, roles, accounts and instructions.
    pub fn interface_sha256(&self) -> Digest {
        Digest::of_record(
            "tokenscope.pack.v1/interface",
            &(
                &self.encodings,
                &self.roles,
                &self.accounts,
                &self.instructions,
            ),
        )
    }

    /// Digest of the whole descriptor.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.pack.v1/descriptor", self)
    }

    /// Check order, bounds and references.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.schema == PACK_SCHEMA
                && self.schema_version == PACK_VERSION
                && self.kind == "pack",
            "expected a tokenscope.pack.v1 version 1 pack",
        )?;
        sorted(&self.encodings, "encodings", Id::clone)?;
        sorted(&self.roles, "roles", Id::clone)?;
        sorted(&self.accounts, "accounts", Id::clone)?;
        sorted(&self.instructions, "instructions", |i| i.name.clone())?;
        sorted(&self.dependencies, "dependencies", |d| d.id.clone())?;
        sorted(&self.capabilities, "capabilities", |c| {
            CapabilityId::ALL.iter().position(|a| a == c)
        })?;
        sorted(&self.properties, "properties", |p| p.id.clone())?;
        sorted(&self.fixtures, "fixtures", |f| f.id.clone())?;
        require(
            !self.encodings.is_empty()
                && !self.instructions.is_empty()
                && !self.properties.is_empty()
                && !self.fixtures.is_empty()
                && !self.limits.is_empty()
                && self.limits.len() <= MAX_ENTRIES
                && self.model.assumptions.len() <= MAX_ENTRIES,
            "encodings, instructions, properties, fixtures and limits need 1 to 64 entries",
        )?;
        require(
            self.dependencies.iter().all(|d| d.id != self.id),
            "dependencies: a pack cannot need itself",
        )?;
        for account in self.instructions.iter().flat_map(|i| &i.accounts) {
            let declared = if account.signer {
                &self.roles
            } else {
                &self.accounts
            };
            require(
                declared.contains(&account.name),
                &format!(
                    "instructions: `{}` is not a declared {}",
                    account.name,
                    if account.signer { "role" } else { "account" }
                ),
            )?;
        }
        let mut registry = PropertyRegistry::default();
        for property in &self.properties {
            require(!property.needs.is_empty(), "properties: needs is empty")?;
            require(
                property.step.as_ref().is_none_or(|step| {
                    self.instructions
                        .iter()
                        .any(|i| i.name.as_str() == step.as_str())
                }),
                "properties: step is not an instruction",
            )?;
            registry
                .register(Box::new(Declared(property.clone())))
                .map_err(|e| PackError::Invalid(format!("property `{}`: {e}", property.id)))?;
        }
        require(
            self.schema_sha256 == self.interface_sha256(),
            "schema_sha256 does not match the declared interface",
        )
    }
}

impl PackTarget {
    /// Read and check an untrusted target.
    pub fn from_json(bytes: &[u8]) -> Result<Self, PackError> {
        let target: Self = read(bytes, "target")?;
        sorted(&target.instructions, "instructions", Id::clone)?;
        if let Some(capabilities) = &target.capabilities {
            capabilities
                .validate()
                .map_err(|e| PackError::Invalid(e.to_string()))?;
        }
        Ok(target)
    }
}

/// The plan that every pack gets from its descriptor. A target that the pack does not cover is an
/// error. A property whose evidence the backend cannot supply stays in the plan as undecided.
pub fn plan(descriptor: &PackDescriptor, target: &PackTarget) -> Result<PackPlan, PackError> {
    let unsupported = |message: String| Err(PackError::Unsupported(message));
    if target.pack.id != descriptor.id {
        return Err(PackError::Unknown(target.pack.id.clone()));
    }
    if !descriptor.version.satisfies(target.pack.version) {
        return Err(PackError::Incompatible {
            id: descriptor.id.clone(),
            required: target.pack.version,
            found: descriptor.version,
        });
    }
    if !descriptor.encodings.contains(&target.encoding) {
        return unsupported(format!("encoding `{}`", target.encoding));
    }
    if let Some(missing) = descriptor
        .instructions
        .iter()
        .find(|i| !target.instructions.contains(&i.name))
    {
        return unsupported(format!("the target has no instruction `{}`", missing.name));
    }
    let mut limits = descriptor.limits.clone();
    for name in &target.instructions {
        if !descriptor.instructions.iter().any(|i| i.name == *name) {
            limits.push(SafeText::sanitize(&format!(
                "instruction {name} is not covered"
            )));
        }
    }
    let reported = target.capabilities.as_ref();
    for id in &descriptor.capabilities {
        let name = id.wire_name();
        match reported.and_then(|c| c.get(*id)).map(|c| c.status) {
            Some(CapabilityStatus::Supported) => {}
            Some(CapabilityStatus::Conditional) => {
                limits.push(SafeText::sanitize(&format!("{name} is conditional")));
            }
            Some(CapabilityStatus::Unavailable) => {
                return unsupported(format!("capability {name} is unavailable"));
            }
            None => return unsupported(format!("capability {name} was not reported")),
        }
    }
    let properties = descriptor
        .properties
        .iter()
        .map(|p| {
            let (undecided, limitations) = match p.supported_by(reported) {
                Ok(limitations) => (None, limitations),
                Err(verdict) => (Some(verdict), Vec::new()),
            };
            PlannedProperty {
                id: p.id.clone(),
                version: p.version.clone(),
                title: p.title.clone(),
                undecided,
                limitations,
            }
        })
        .collect();
    Ok(PackPlan {
        schema: PACK_SCHEMA.into(),
        schema_version: PACK_VERSION,
        kind: "plan".into(),
        pack: Requirement {
            id: descriptor.id.clone(),
            version: descriptor.version,
        },
        descriptor_sha256: descriptor.digest(),
        model: descriptor.model.clone(),
        dependencies: descriptor.dependencies.clone(),
        fixtures: descriptor.fixtures.clone(),
        properties,
        limits,
    })
}

// Reference models --------------------------------------------------------------------------------

/// The ledger that a model expects, by the field paths of [`ObservedState`].
pub type ModelState = BTreeMap<String, Value>;

/// One thing that somebody asks the target to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackAction {
    /// Declared instruction.
    pub instruction: Id,
    /// Role that signs.
    pub signer: Id,
    /// Instruction arguments by name.
    pub arguments: BTreeMap<Id, Value>,
}

/// Why a model has no next state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    /// The target must refuse the action, so the state stays as it is.
    #[error("must be rejected: {0}")]
    Rejected(String),
    /// The model does not cover this fixture or action.
    #[error("not modelled: {0}")]
    Unsupported(String),
    /// A value left the range of the model.
    #[error("arithmetic overflow")]
    Arithmetic,
}

/// An independent statement of what should happen. It never calls the target.
pub trait ReferenceModel {
    /// The state that a fixture starts in.
    fn initialize(&self, fixture: &FixtureManifest) -> Result<ModelState, ModelError>;
    /// The state after `action`.
    fn transition(&self, state: &ModelState, action: &PackAction)
    -> Result<ModelState, ModelError>;
    /// One result for every property of the pack.
    fn compare(&self, expected: &ModelState, actual: &ObservedState) -> Vec<PropertyResult>;
}

fn undecided_by_model(detail: &str) -> Verdict {
    Verdict::Unsupported {
        reason: Reason::new(ReasonCode::BackendUnsupported, detail, None),
    }
}

fn shown(value: &Value) -> String {
    match value {
        Value::Integer { value, unit } => format!("{} {unit}", value.0),
        Value::Boolean { value } => value.to_string(),
        Value::Key { value } => value.to_string(),
        Value::Digest { value } => value.to_string(),
    }
}

/// Held when every need is observed with its type and equals the model. A field that either side
/// lacks is never a pass.
pub fn compare_ledger(
    properties: &[PropertyDescriptor],
    expected: &ModelState,
    actual: &ObservedState,
) -> Vec<PropertyResult> {
    let decide = |property: &PropertyDescriptor| {
        let mut differences = Vec::new();
        for need in &property.needs {
            let field = need.field.as_str();
            let at = Some(field);
            let Some(want) = expected.get(field).filter(|v| v.value_type() == need.value) else {
                return undecided_by_model(&format!("the model does not state {field}"));
            };
            let found = actual.get(field);
            let Some(found) = found.value() else {
                let detail = format!("{field} was not observed");
                return Verdict::MissingEvidence {
                    reason: Reason::new(ReasonCode::NotObserved, &detail, at),
                };
            };
            if found.value_type() != need.value {
                let detail = format!("{field} has another type or unit");
                return Verdict::MissingEvidence {
                    reason: Reason::new(ReasonCode::ValueTypeMismatch, &detail, at),
                };
            }
            if found != want {
                differences.push(format!(
                    "{field}: model {}, observed {}",
                    shown(want),
                    shown(found)
                ));
            }
        }
        if property.needs.is_empty() {
            undecided_by_model("the property reads nothing")
        } else if differences.is_empty() {
            Verdict::Held
        } else {
            Verdict::Violated {
                reason: Reason::new(ReasonCode::ExpectationFailed, &differences.join("; "), None),
            }
        }
    };
    properties
        .iter()
        .map(|property| {
            let verdict = decide(property);
            let level = property.confidence.level;
            PropertyResult {
                property: PropertyRef {
                    id: property.id.clone(),
                    version: property.version.clone(),
                    definition_sha256: Declared(property.clone()).definition_sha256(),
                },
                step: None,
                confidence: verdict.is_decided().then(|| {
                    if property.limitations.is_empty() {
                        level
                    } else {
                        level.min(ConfidenceLevel::Medium)
                    }
                }),
                verdict,
                reads: property
                    .needs
                    .iter()
                    .map(|need| FieldRead {
                        field: need.field.clone(),
                        value: actual.get(need.field.as_str()),
                    })
                    .collect(),
                limitations: property.limitations.clone(),
            }
        })
        .collect()
}

// Registry ----------------------------------------------------------------------------------------

/// One protocol pack. A pack supplies data and a model, not an engine.
pub trait SecurityPack: Send + Sync {
    /// What it covers.
    fn descriptor(&self) -> PackDescriptor;
    /// Its properties.
    fn properties(&self) -> Vec<PropertyDescriptor> {
        self.descriptor().properties
    }
    /// What it will do with a target.
    fn validate(&self, target: &PackTarget) -> Result<PackPlan, PackError> {
        plan(&self.descriptor(), target)
    }
    /// Its model.
    fn reference_model(&self) -> Box<dyn ReferenceModel>;
    /// Manifests in the order of the descriptor.
    fn fixtures(&self) -> Vec<FixtureManifest>;
}

/// Registered packs, one version of each.
#[derive(Default)]
pub struct PackRegistry(BTreeMap<Id, Box<dyn SecurityPack>>);

impl PackRegistry {
    /// The packs that ship with the Framework.
    pub fn builtin() -> Result<Self, PackError> {
        let mut registry = Self::default();
        registry.register(Box::new(OwnedEscrow))?;
        Ok(registry)
    }

    /// Add one pack of reviewed code. Its dependencies must be registered already, which also
    /// excludes cycles.
    pub fn register(&mut self, pack: Box<dyn SecurityPack>) -> Result<(), PackError> {
        let descriptor = pack.descriptor();
        descriptor.validate()?;
        require(
            pack.properties() == descriptor.properties,
            "properties differ from the descriptor",
        )?;
        let fixtures = pack.fixtures();
        require(
            fixtures.len() == descriptor.fixtures.len()
                && fixtures
                    .iter()
                    .zip(&descriptor.fixtures)
                    .all(|(m, r)| m.validate().is_ok() && m.digest() == r.sha256),
            "fixtures differ from the descriptor",
        )?;
        if self.0.contains_key(&descriptor.id) {
            return Err(PackError::Duplicate(descriptor.id));
        }
        for dependency in &descriptor.dependencies {
            self.resolve(dependency).map_err(|e| match e {
                PackError::Unknown(missing) => PackError::MissingDependency {
                    pack: descriptor.id.clone(),
                    dependency: missing,
                },
                other => other,
            })?;
        }
        self.0.insert(descriptor.id, pack);
        Ok(())
    }

    /// The pack that serves `requirement`.
    pub fn resolve(&self, requirement: &Requirement) -> Result<&dyn SecurityPack, PackError> {
        let pack = self
            .0
            .get(&requirement.id)
            .ok_or_else(|| PackError::Unknown(requirement.id.clone()))?;
        let found = pack.descriptor().version;
        if !found.satisfies(requirement.version) {
            return Err(PackError::Incompatible {
                id: requirement.id.clone(),
                required: requirement.version,
                found,
            });
        }
        Ok(pack.as_ref())
    }

    /// Resolve the pack of a target and plan it.
    pub fn plan(&self, target: &PackTarget) -> Result<PackPlan, PackError> {
        self.resolve(&target.pack)?.validate(target)
    }

    /// Every descriptor.
    pub fn catalog(&self) -> PackCatalog {
        PackCatalog {
            schema: PACK_SCHEMA.into(),
            schema_version: PACK_VERSION,
            kind: "catalog".into(),
            packs: self.0.values().map(|p| p.descriptor()).collect(),
        }
    }
}

impl PackCatalog {
    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }
}

// Owned escrow ------------------------------------------------------------------------------------

const UNIT: &str = "token-units";
const BALANCE: i128 = 10_000;
const FEE_BASIS_POINTS: i128 = 200;

fn id(text: &str) -> Id {
    Id::try_from(text).expect("a constant identifier")
}

fn amount(value: i128) -> Value {
    Value::Integer {
        value: DecimalI128(value),
        unit: id(UNIT),
    }
}

/// The fields of one demo escrow observation that its pack compares.
pub fn observed_escrow(snapshot: &Snapshot) -> ObservedState {
    let mut state = ObservedState::default();
    for (field, value) in [
        ("depositor.balance", Some(snapshot.depositor_balance)),
        ("destination.balance", Some(snapshot.destination_balance)),
        ("escrow.recorded", Some(snapshot.escrow_recorded)),
        ("vault.amount", Some(snapshot.vault_amount)),
        ("vault.withheld", snapshot.vault_withheld),
    ] {
        // A mint without the fee extension records no withheld amount.
        let value = value.map_or(Evidence::Absent, |v| Evidence::observed(amount(v.into())));
        state.set(field, value);
    }
    state
}

/// The pack action of a demo escrow scenario step. `None` when the pack does not cover it.
pub fn escrow_action(action: &Action) -> Option<PackAction> {
    let (instruction, signer, value) = match *action {
        Action::Deposit { amount: value } => ("deposit", "depositor", Some(value)),
        Action::Withdraw => ("withdraw", "depositor", None),
        Action::UnauthorizedWithdraw => ("withdraw", "attacker", None),
        _ => return None,
    };
    Some(PackAction {
        instruction: id(instruction),
        signer: id(signer),
        arguments: value
            .map(|v| (id("amount"), amount(v.into())))
            .into_iter()
            .collect(),
    })
}

/// The owned reference pack: the demo escrow with a 2 percent transfer fee.
pub struct OwnedEscrow;

impl SecurityPack for OwnedEscrow {
    fn descriptor(&self) -> PackDescriptor {
        let account = |name: &str, writable: bool, signer: bool| json!({"name": name, "writable": writable, "signer": signer});
        let property = |name: &str, title: &str, fields: &[&str]| {
            let needs: Vec<_> = fields
                .iter()
                .map(|f| json!({"field": f, "value": {"type": "integer", "unit": UNIT}}))
                .collect();
            json!({
                "id": name, "version": "1", "title": title, "step": null,
                "expected_outcome": "either", "needs": needs, "capabilities": [],
                "severity": {"impact": "high", "rationale": "tokens can be lost or left unbacked"},
                "confidence": {"level": "high", "rationale": "balances are read from the accounts"},
                "limitations": [],
            })
        };
        let fixture = &self.fixtures()[0];
        let mut descriptor: PackDescriptor = serde_json::from_value(json!({
            "schema": PACK_SCHEMA, "schema_version": PACK_VERSION, "kind": "pack",
            "id": "owned-escrow", "version": "1.0.0",
            "schema_sha256": Digest::of_bytes(b""),
            "encodings": ["tag-u8"],
            "roles": ["depositor"],
            "accounts": ["authority", "destination", "mint", "source", "state", "token_program",
                         "vault"],
            "instructions": [
                {"name": "deposit", "data": "[1, amount: u64 LE]", "accounts": [
                    account("state", true, false), account("depositor", false, true),
                    account("source", true, false), account("vault", true, false),
                    account("mint", false, false), account("token_program", false, false)]},
                {"name": "init", "data": "[0]", "accounts": [
                    account("state", true, false), account("depositor", false, true),
                    account("mint", false, false), account("vault", false, false)]},
                {"name": "withdraw", "data": "[2]", "accounts": [
                    account("state", true, false), account("depositor", false, true),
                    account("vault", true, false), account("destination", true, false),
                    account("mint", false, false), account("token_program", false, false),
                    account("authority", false, false)]},
            ],
            "dependencies": [],
            "capabilities": ["transaction_legacy"],
            "model": {"id": "owned-escrow-ledger", "version": "1.0.0", "manifest_sha256": null,
                "assumptions": [
                    "fixture fee-200bps: the depositor starts with 10000 token units",
                    "every transfer withholds 2 percent, rounded up, without a cap",
                    "the escrow owes exactly what arrived in the vault",
                ]},
            "properties": [
                property("owned-escrow.custody", "the vault holds what the model says arrived",
                         &["vault.amount", "vault.withheld"]),
                property("owned-escrow.liability", "the escrow records only what arrived",
                         &["escrow.recorded"]),
                property("owned-escrow.payout", "depositor and destination hold their exact share",
                         &["depositor.balance", "destination.balance"]),
            ],
            "fixtures": [{"id": "fee-200bps", "sha256": fixture.digest()}],
            "limits": [
                "one depositor, one Token-2022 mint with a transfer fee, deposit and withdraw",
                "other mint extensions and account substitution are not modelled",
            ],
        }))
        .expect("the constant descriptor has the shape of PACK-1");
        descriptor.schema_sha256 = descriptor.interface_sha256();
        descriptor
    }

    fn reference_model(&self) -> Box<dyn ReferenceModel> {
        Box::new(EscrowModel)
    }

    /// The adapter creates the accounts, so the manifest names them as not carried.
    fn fixtures(&self) -> Vec<FixtureManifest> {
        let mut missing: Vec<MissingAccount> = ["destination", "mint", "source", "state", "vault"]
            .iter()
            .map(|name| {
                let label = format!("pack/owned-escrow/fee-200bps/{name}");
                MissingAccount {
                    address: Key32::try_from(derive_address(&label).to_string())
                        .expect("a public key is 32 bytes"),
                    reason: SafeText::sanitize(&format!("{name}: created by the adapter")),
                }
            })
            .collect();
        missing.sort_by(|a, b| a.address.cmp(&b.address));
        vec![FixtureManifest {
            programs: Vec::new(),
            accounts: Vec::new(),
            clock: Evidence::Absent,
            sysvars: Evidence::Absent,
            slot: Evidence::Absent,
            commitment: Evidence::Absent,
            missing,
        }]
    }
}

struct EscrowModel;

/// Token-2022 withholds the fee rounded up.
fn fee(value: i128) -> Result<i128, ModelError> {
    value
        .checked_mul(FEE_BASIS_POINTS)
        .and_then(|v| v.checked_add(9_999))
        .map(|v| v / 10_000)
        .ok_or(ModelError::Arithmetic)
}

fn balance(state: &ModelState, field: &str) -> Result<i128, ModelError> {
    match state.get(field) {
        Some(Value::Integer { value, .. }) => Ok(value.0),
        _ => Err(ModelError::Unsupported(format!("the state has no {field}"))),
    }
}

fn add(state: &mut ModelState, field: &str, delta: i128) -> Result<(), ModelError> {
    let next = balance(state, field)?
        .checked_add(delta)
        .ok_or(ModelError::Arithmetic)?;
    state.insert(field.into(), amount(next));
    Ok(())
}

impl ReferenceModel for EscrowModel {
    fn initialize(&self, fixture: &FixtureManifest) -> Result<ModelState, ModelError> {
        if fixture.digest() != OwnedEscrow.fixtures()[0].digest() {
            return Err(ModelError::Unsupported("another fixture".into()));
        }
        Ok([
            ("depositor.balance", BALANCE),
            ("destination.balance", 0),
            ("escrow.recorded", 0),
            ("vault.amount", 0),
            ("vault.withheld", 0),
        ]
        .into_iter()
        .map(|(field, value)| (field.into(), amount(value)))
        .collect())
    }

    fn transition(
        &self,
        state: &ModelState,
        action: &PackAction,
    ) -> Result<ModelState, ModelError> {
        let rejected = |why: &str| Err(ModelError::Rejected(why.into()));
        if action.signer.as_str() != "depositor" {
            return rejected("only the depositor may act");
        }
        let mut next = state.clone();
        match action.instruction.as_str() {
            "init" => return rejected("the fixture escrow is already initialized"),
            "deposit" => {
                let value = match action.arguments.get(&id("amount")) {
                    Some(Value::Integer { value, unit }) if unit.as_str() == UNIT => value.0,
                    _ => return rejected("deposit needs an amount in token units"),
                };
                if !(0..=balance(state, "depositor.balance")?).contains(&value) {
                    return rejected("the depositor does not hold the amount");
                }
                let withheld = fee(value)?;
                add(&mut next, "depositor.balance", -value)?;
                add(&mut next, "vault.amount", value - withheld)?;
                add(&mut next, "vault.withheld", withheld)?;
                add(&mut next, "escrow.recorded", value - withheld)?;
            }
            "withdraw" => {
                let owed = balance(state, "escrow.recorded")?;
                if owed > balance(state, "vault.amount")? {
                    return rejected("the vault does not cover the liability");
                }
                add(&mut next, "vault.amount", -owed)?;
                add(&mut next, "destination.balance", owed - fee(owed)?)?;
                add(&mut next, "escrow.recorded", -owed)?;
            }
            other => return Err(ModelError::Unsupported(format!("instruction {other}"))),
        }
        Ok(next)
    }

    fn compare(&self, expected: &ModelState, actual: &ObservedState) -> Vec<PropertyResult> {
        compare_ledger(&OwnedEscrow.properties(), expected, actual)
    }
}
