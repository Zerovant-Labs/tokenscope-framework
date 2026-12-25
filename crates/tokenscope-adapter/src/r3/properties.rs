//! PROPERTY-1: declared security properties, their evidence needs and their results.
//!
//! This extends the declarative checks of [`crate::generic_checks`]. A property states what it must
//! observe, how severe a violation is and how far its evidence can be trusted. An untrusted preset
//! holds data only: typed constants, declared fields, checked integer arithmetic, comparisons and
//! bounded Boolean combinations. Only an applicable property with every need observed is held or
//! violated. Anything else keeps its reason and is never a pass.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value as Json};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{
    AccountState, BackendCapabilities, BackendError, CapabilityId, CapabilityStatus,
    ExecutionObservation, ExecutionRequest, OutcomeKind,
};
use tokenscope_model::r3::{
    ContractError, DecimalI128, Digest, Id, Key32, SafeText, canonical_json,
};
use tokenscope_model::{RequiredPropertyOutcome, Severity, UNOBSERVABLE_BALANCE_KIND};

use crate::generic_checks::{CheckSpec, QuantitySpec};
use crate::generic_sbf::{GenericBatchOutput, GenericBatchSpec};
use crate::strict_config::{
    ConfigDiagnostic, ConfigError, ConfigErrorKind, Report, child, diagnostic, parse_unique,
};

/// The `schema` string of every PROPERTY-1 record.
pub const PROPERTY_SCHEMA: &str = "tokenscope.property.v1";
/// The only `schema_version` this build accepts.
pub const PROPERTY_VERSION: u16 = 1;
/// Manifest digest of the frozen PROPERTY-1 schema and fixtures.
pub const PROPERTY_1_SHA256: &str =
    "11ce4a9e8088b0e577ae9725e2856b552e674fcff14aac5ec19afd593ef79983";
/// Longest PROPERTY-1 document in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Most properties in one preset, or installations in one list.
pub const MAX_PROPERTIES: usize = 64;
/// Most fields that one property needs.
pub const MAX_NEEDS: usize = 32;
/// Most expression nodes in one property, `when` and `holds` together.
pub const MAX_NODES: usize = 128;
/// Deepest expression nesting.
pub const MAX_DEPTH: usize = 16;
/// Unit of a number without a dimension.
pub const NO_UNIT: &str = "none";

// Values and expressions --------------------------------------------------------------------------

/// The type of a field or constant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueType {
    /// A signed integer in smallest units.
    Integer {
        /// Unit, for example `lamports` or a mint label. [`NO_UNIT`] for a plain number.
        unit: Id,
    },
    /// True or false.
    Boolean,
    /// An address.
    Key,
    /// A SHA-256.
    Digest,
}

/// A typed value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Value {
    /// A signed integer in smallest units.
    Integer {
        /// Canonical decimal.
        value: DecimalI128,
        /// Unit.
        unit: Id,
    },
    /// True or false.
    Boolean {
        /// The value.
        value: bool,
    },
    /// An address.
    Key {
        /// Base58.
        value: Key32,
    },
    /// A SHA-256.
    Digest {
        /// Lowercase hexadecimal.
        value: Digest,
    },
}

impl Value {
    /// Its type.
    pub fn value_type(&self) -> ValueType {
        match self {
            Self::Integer { unit, .. } => ValueType::Integer { unit: unit.clone() },
            Self::Boolean { .. } => ValueType::Boolean,
            Self::Key { .. } => ValueType::Key,
            Self::Digest { .. } => ValueType::Digest,
        }
    }
}

/// Integer operators other than division. Overflow is an error, never a wrapped value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arithmetic {
    /// Same unit on both sides.
    Add,
    /// Same unit on both sides.
    Subtract,
    /// Units multiply.
    Multiply,
}

/// Comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Less. Integers only, as for the operators below.
    Lt,
    /// Less or equal.
    Le,
    /// Greater.
    Gt,
    /// Greater or equal.
    Ge,
}

/// Rounding of a division. There is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rounding {
    /// Toward negative infinity.
    Floor,
    /// Toward positive infinity.
    Ceil,
}

/// A finite expression. It has no loop, call, reference, input or output. It is not
/// `Deserialize`: read it inside a [`PropertyPreset`], or build it and call
/// [`PropertyDefinition::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    /// A typed constant.
    Const {
        /// The value.
        value: Value,
    },
    /// A field that the property declares in its needs.
    Field {
        /// Field path.
        path: Id,
    },
    /// Checked integer arithmetic.
    Arithmetic {
        /// Operator.
        operator: Arithmetic,
        /// Left operand.
        left: Box<Expr>,
        /// Right operand.
        right: Box<Expr>,
    },
    /// Checked integer division.
    Divide {
        /// Rounding direction.
        rounding: Rounding,
        /// Dividend.
        left: Box<Expr>,
        /// Divisor.
        right: Box<Expr>,
    },
    /// A comparison of two values of one type.
    Compare {
        /// Operator.
        operator: Comparison,
        /// Left operand.
        left: Box<Expr>,
        /// Right operand.
        right: Box<Expr>,
    },
    /// Every argument holds. Evaluated in order until one does not.
    All {
        /// Arguments, at least one.
        args: Vec<Expr>,
    },
    /// An argument holds. Evaluated in order until one does.
    Any {
        /// Arguments, at least one.
        args: Vec<Expr>,
    },
    /// The argument does not hold.
    Not {
        /// Argument.
        arg: Box<Expr>,
    },
}

// Definitions -------------------------------------------------------------------------------------

/// A field that a property must observe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Need {
    /// Field path, see [`ObservedState`].
    pub field: Id,
    /// Type and unit that the observation must have.
    pub value: ValueType,
}

/// Which transaction outcome a property is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedOutcome {
    /// It is about executed transactions. A rejected one is not applicable.
    Executed,
    /// The transaction must be rejected. An executed one violates the property.
    Rejected,
    /// Both. The expression reads `execution.succeeded` when the difference matters.
    Either,
}

/// Impact of a violation, independent of how certain the evidence is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Impact {
    /// Impact.
    pub impact: Severity,
    /// Why.
    pub rationale: SafeText,
}

/// How far a verdict can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// Weak evidence, such as an inferred relation.
    Low,
    /// Direct evidence with a known gap.
    Medium,
    /// Direct and complete evidence.
    High,
}

/// The confidence that a property can reach at best.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confidence {
    /// Upper bound. A result with a limitation reaches at most `medium`.
    pub level: ConfidenceLevel,
    /// Why.
    pub rationale: SafeText,
}

/// Registry metadata of a property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyDescriptor {
    /// Identifier, unique in a registry.
    pub id: Id,
    /// Version of the definition.
    pub version: Id,
    /// One line that states the expectation.
    pub title: SafeText,
    /// Only the step with this name. Null for every step.
    pub step: Option<SafeText>,
    /// Outcome that the property is about.
    pub expected_outcome: ExpectedOutcome,
    /// Fields that must be observed, sorted by path.
    pub needs: Vec<Need>,
    /// Backend capabilities that the evidence depends on, in [`CapabilityId`] order.
    pub capabilities: Vec<CapabilityId>,
    /// Impact of a violation.
    pub severity: Impact,
    /// Best possible confidence.
    pub confidence: Confidence,
    /// What a held verdict does not establish.
    pub limitations: Vec<SafeText>,
}

impl PropertyDescriptor {
    /// Decide before execution whether a backend can supply the evidence. Returns the limitations
    /// that its conditional capabilities add.
    pub fn supported_by(
        &self,
        capabilities: Option<&BackendCapabilities>,
    ) -> Result<Vec<SafeText>, Verdict> {
        let mut limitations = Vec::new();
        for id in &self.capabilities {
            let name = id.wire_name();
            let Some(found) = capabilities.and_then(|c| c.get(*id)) else {
                return Err(Verdict::MissingEvidence {
                    reason: Reason::new(
                        ReasonCode::CapabilitiesNotReported,
                        &format!("the backend did not report {name}"),
                        None,
                    ),
                });
            };
            let detail = match &found.reason {
                Some(reason) => format!("{name}: {reason}"),
                None => name,
            };
            match found.status {
                CapabilityStatus::Supported => {}
                CapabilityStatus::Conditional => limitations.push(SafeText::sanitize(&detail)),
                CapabilityStatus::Unavailable => {
                    return Err(Verdict::Unsupported {
                        reason: Reason::new(ReasonCode::CapabilityUnavailable, &detail, None),
                    });
                }
            }
        }
        Ok(limitations)
    }
}

/// How a property is decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    /// A declared expression.
    Expression {
        /// Precondition. When it is false the property is not applicable. Null for none.
        when: Option<Expr>,
        /// What must be true.
        holds: Expr,
    },
    /// An advanced adapter. A preset can only name one that the operator installed and reviewed.
    Adapter {
        /// Installation identifier.
        id: Id,
        /// SHA-256 of its executable.
        executable_sha256: Digest,
    },
}

/// A property as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyDefinition {
    /// Metadata.
    pub descriptor: PropertyDescriptor,
    /// Decision.
    pub check: Check,
}

/// A versioned set of properties from an untrusted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyPreset {
    /// [`PROPERTY_SCHEMA`].
    pub schema: String,
    /// [`PROPERTY_VERSION`].
    pub schema_version: u16,
    /// `preset`.
    pub kind: String,
    /// Identifier.
    pub id: Id,
    /// Version.
    pub version: Id,
    /// Properties, sorted by identifier.
    pub properties: Vec<PropertyDefinition>,
}

/// Where an advanced adapter may run. In-process code has no value here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// A separate worker process with enforced limits.
    WorkerProcess,
}

/// Who reviewed an advanced adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterReview {
    /// Reviewer identity. A statement by the operator, not a proof.
    pub reviewer: Id,
    /// SHA-256 of the review record.
    pub evidence_sha256: Digest,
}

/// One advanced adapter that the operator installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterInstallation {
    /// Identifier.
    pub id: Id,
    /// Version.
    pub version: Id,
    /// SHA-256 of the executable that was reviewed.
    pub executable_sha256: Digest,
    /// Where it runs.
    pub isolation: Isolation,
    /// The review.
    pub review: AdapterReview,
}

/// The operator's list of installed adapters. It never comes from a preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledAdapters {
    /// [`PROPERTY_SCHEMA`].
    pub schema: String,
    /// [`PROPERTY_VERSION`].
    pub schema_version: u16,
    /// `adapters`.
    pub kind: String,
    /// Installations, sorted by identifier.
    pub installations: Vec<AdapterInstallation>,
}

// Strict reading ----------------------------------------------------------------------------------

/// A type with its unit as a product of base units.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Type {
    Integer(BTreeMap<String, i32>),
    Boolean,
    Key,
    Digest,
}

impl From<&ValueType> for Type {
    fn from(value: &ValueType) -> Self {
        match value {
            ValueType::Integer { unit } if unit.as_str() == NO_UNIT => {
                Self::Integer(BTreeMap::new())
            }
            ValueType::Integer { unit } => {
                Self::Integer(BTreeMap::from([(unit.as_str().to_string(), 1)]))
            }
            ValueType::Boolean => Self::Boolean,
            ValueType::Key => Self::Key,
            ValueType::Digest => Self::Digest,
        }
    }
}

impl std::fmt::Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integer(unit) if unit.is_empty() => f.write_str("integer"),
            Self::Integer(unit) => {
                let unit: Vec<String> = unit.iter().map(|(u, p)| format!("{u}^{p}")).collect();
                write!(f, "integer in {}", unit.join(" "))
            }
            Self::Boolean => f.write_str("boolean"),
            Self::Key => f.write_str("key"),
            Self::Digest => f.write_str("digest"),
        }
    }
}

/// The unit of a product, or of a quotient when `sign` is -1.
fn combine(
    left: &BTreeMap<String, i32>,
    right: &BTreeMap<String, i32>,
    sign: i32,
) -> BTreeMap<String, i32> {
    let mut out = left.clone();
    for (unit, power) in right {
        *out.entry(unit.clone()).or_default() += sign * power;
    }
    out.retain(|_, power| *power != 0);
    out
}

#[derive(Default)]
struct Reader {
    report: Report,
    types: BTreeMap<String, Type>,
    used: BTreeSet<String>,
    nodes: usize,
}

type Typed = (Expr, Type);

impl Reader {
    fn refuse(&mut self, kind: ConfigErrorKind, path: &str, message: impl AsRef<str>) {
        self.report.push(kind, path, message);
    }

    /// An object with exactly `keys`.
    fn object<'v>(
        &mut self,
        value: &'v Json,
        path: &str,
        keys: &[&str],
    ) -> Option<&'v Map<String, Json>> {
        let Some(map) = value.as_object() else {
            self.refuse(ConfigErrorKind::Schema, path, "expected an object");
            return None;
        };
        let mut exact = true;
        for key in map.keys().filter(|k| !keys.contains(&k.as_str())) {
            exact = false;
            let message = format!("the schema has only {} here", keys.join(", "));
            self.refuse(ConfigErrorKind::UnknownField, &child(path, key), message);
        }
        for key in keys.iter().filter(|k| !map.contains_key(**k)) {
            exact = false;
            self.refuse(ConfigErrorKind::Schema, &child(path, key), "is missing");
        }
        exact.then_some(map)
    }

    /// A value that its type writes back unchanged, so nothing in it was ignored.
    fn read<T: Serialize + DeserializeOwned>(&mut self, value: &Json, path: &str) -> Option<T> {
        match T::deserialize(value) {
            Ok(typed) if serde_json::to_value(&typed).is_ok_and(|v| v == *value) => Some(typed),
            Ok(_) => {
                self.refuse(
                    ConfigErrorKind::UnknownField,
                    path,
                    "holds an unknown field or a non-canonical value",
                );
                None
            }
            Err(error) => {
                self.refuse(ConfigErrorKind::Schema, path, error.to_string());
                None
            }
        }
    }

    fn items<'v>(&mut self, value: &'v Json, path: &str, max: usize) -> Option<&'v Vec<Json>> {
        let Some(items) = value.as_array() else {
            self.refuse(ConfigErrorKind::Schema, path, "expected an array");
            return None;
        };
        if items.len() > max {
            let message = format!("holds more than {max} entries");
            self.refuse(ConfigErrorKind::TooLarge, path, message);
            return None;
        }
        Some(items)
    }

    /// Refuse a list that is not strictly ascending by `key`, which also makes it unique.
    fn ordered<T, K: Ord>(&mut self, items: &[T], path: &str, key: impl Fn(&T) -> K) {
        for (i, pair) in items.windows(2).enumerate() {
            if key(&pair[0]) >= key(&pair[1]) {
                self.refuse(
                    ConfigErrorKind::Ambiguous,
                    &format!("{path}/{}", i + 1),
                    "entries must be sorted and unique",
                );
            }
        }
    }

    fn descriptor(&mut self, value: &Json, path: &str) -> Option<PropertyDescriptor> {
        let map = self.object(
            value,
            path,
            &[
                "id",
                "version",
                "title",
                "step",
                "expected_outcome",
                "needs",
                "capabilities",
                "severity",
                "confidence",
                "limitations",
            ],
        )?;
        let at = |key: &str| child(path, key);
        let id = self.read(&map["id"], &at("id"));
        let version = self.read(&map["version"], &at("version"));
        let title = self.read(&map["title"], &at("title"));
        let step = self.read(&map["step"], &at("step"));
        let expected_outcome = self.read(&map["expected_outcome"], &at("expected_outcome"));
        let needs: Option<Vec<Need>> =
            self.items(&map["needs"], &at("needs"), MAX_NEEDS)
                .map(|items| {
                    items
                        .iter()
                        .enumerate()
                        .filter_map(|(i, need)| self.read(need, &format!("{}/{i}", at("needs"))))
                        .collect()
                });
        let capabilities: Option<Vec<CapabilityId>> =
            self.read(&map["capabilities"], &at("capabilities"));
        let severity = self.read(&map["severity"], &at("severity"));
        let confidence = self.read(&map["confidence"], &at("confidence"));
        let limitations: Option<Vec<SafeText>> = self
            .items(&map["limitations"], &at("limitations"), MAX_NEEDS)
            .and_then(|_| self.read(&map["limitations"], &at("limitations")));
        let (needs, capabilities) = (needs?, capabilities?);
        if needs.is_empty() {
            let message = "needs a field, so that missing evidence can be told from a pass";
            self.refuse(ConfigErrorKind::UnsupportedValue, &at("needs"), message);
        }
        self.ordered(&needs, &at("needs"), |n| n.field.clone());
        self.ordered(&capabilities, &at("capabilities"), |c| *c);
        Some(PropertyDescriptor {
            id: id?,
            version: version?,
            title: title?,
            step: step?,
            expected_outcome: expected_outcome?,
            needs,
            capabilities,
            severity: severity?,
            confidence: confidence?,
            limitations: limitations?,
        })
    }

    fn definition(&mut self, value: &Json, path: &str) -> Option<PropertyDefinition> {
        let map = self.object(value, path, &["descriptor", "check"])?;
        let descriptor = self.descriptor(&map["descriptor"], &child(path, "descriptor"))?;
        self.types = descriptor
            .needs
            .iter()
            .map(|n| (n.field.as_str().to_string(), Type::from(&n.value)))
            .collect();
        self.used.clear();
        self.nodes = 0;

        let (body, path_to) = (&map["check"], child(path, "check"));
        let check = match body.get("kind").and_then(Json::as_str) {
            Some("expression") => {
                let map = self.object(body, &path_to, &["kind", "when", "holds"])?;
                // `holds` first: its reads are counted before those of `when`.
                let holds = self.condition(&map["holds"], &child(&path_to, "holds"));
                if holds.is_some() && self.used.is_empty() {
                    self.refuse(
                        ConfigErrorKind::UnsupportedValue,
                        &child(&path_to, "holds"),
                        "reads no field, so no observation can decide it",
                    );
                }
                let when = match &map["when"] {
                    Json::Null => Some(None),
                    when => self.condition(when, &child(&path_to, "when")).map(Some),
                };
                let (when, holds) = (when?, holds?);
                for (i, need) in descriptor.needs.iter().enumerate() {
                    if !self.used.contains(need.field.as_str()) {
                        self.refuse(
                            ConfigErrorKind::UnsupportedValue,
                            &format!("{path}/descriptor/needs/{i}"),
                            "is declared and never read",
                        );
                    }
                }
                Check::Expression { when, holds }
            }
            Some("adapter") => {
                let map = self.object(body, &path_to, &["kind", "id", "executable_sha256"])?;
                let id = self.read(&map["id"], &child(&path_to, "id"));
                let digest = self.read(
                    &map["executable_sha256"],
                    &child(&path_to, "executable_sha256"),
                );
                Check::Adapter {
                    id: id?,
                    executable_sha256: digest?,
                }
            }
            _ => {
                self.refuse(
                    ConfigErrorKind::UnsupportedValue,
                    &child(&path_to, "kind"),
                    "expected `expression` or `adapter`",
                );
                return None;
            }
        };
        Some(PropertyDefinition { descriptor, check })
    }

    fn condition(&mut self, value: &Json, path: &str) -> Option<Expr> {
        let (expr, found) = self.expr(value, path, 1)?;
        self.expect(&found, &Type::Boolean, path)?;
        Some(expr)
    }

    fn expect(&mut self, found: &Type, expected: &Type, path: &str) -> Option<()> {
        if found == expected {
            return Some(());
        }
        let message = format!("expected {expected}, found {found}");
        self.refuse(ConfigErrorKind::Schema, path, message);
        None
    }

    fn unit(&mut self, found: &Type, path: &str) -> Option<BTreeMap<String, i32>> {
        if let Type::Integer(unit) = found {
            return Some(unit.clone());
        }
        let message = format!("expected an integer, found {found}");
        self.refuse(ConfigErrorKind::Schema, path, message);
        None
    }

    fn sides(
        &mut self,
        map: &Map<String, Json>,
        path: &str,
        depth: usize,
    ) -> Option<(Typed, Typed)> {
        let left = self.expr(&map["left"], &child(path, "left"), depth + 1);
        let right = self.expr(&map["right"], &child(path, "right"), depth + 1);
        Some((left?, right?))
    }

    fn arguments(&mut self, value: &Json, path: &str, depth: usize) -> Option<Vec<Expr>> {
        let args = self.items(value, path, MAX_NODES)?;
        if args.is_empty() {
            self.refuse(ConfigErrorKind::UnsupportedValue, path, "needs an argument");
            return None;
        }
        let read: Vec<Option<Expr>> = args
            .iter()
            .enumerate()
            .map(|(i, arg)| {
                let path = format!("{path}/{i}");
                let (expr, found) = self.expr(arg, &path, depth + 1)?;
                self.expect(&found, &Type::Boolean, &path)?;
                Some(expr)
            })
            .collect();
        read.into_iter().collect()
    }

    fn expr(&mut self, value: &Json, path: &str, depth: usize) -> Option<Typed> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            // Every later node is over the limit too, so only the first is reported.
            if depth > MAX_DEPTH || self.nodes == MAX_NODES + 1 {
                self.refuse(
                    ConfigErrorKind::TooLarge,
                    path,
                    format!("an expression has at most {MAX_NODES} nodes and {MAX_DEPTH} levels"),
                );
            }
            return None;
        }
        let Some(op) = value.get("op").and_then(Json::as_str) else {
            self.refuse(
                ConfigErrorKind::Schema,
                path,
                "expected an expression object with `op`",
            );
            return None;
        };
        match op {
            "const" => {
                let map = self.object(value, path, &["op", "value"])?;
                let value: Value = self.read(&map["value"], &child(path, "value"))?;
                let found = Type::from(&value.value_type());
                Some((Expr::Const { value }, found))
            }
            "field" => {
                let map = self.object(value, path, &["op", "path"])?;
                let at = child(path, "path");
                let field: Id = self.read(&map["path"], &at)?;
                let Some(found) = self.types.get(field.as_str()).cloned() else {
                    self.refuse(
                        ConfigErrorKind::UnsupportedValue,
                        &at,
                        "is not one of the declared needs",
                    );
                    return None;
                };
                self.used.insert(field.as_str().to_string());
                Some((Expr::Field { path: field }, found))
            }
            "arithmetic" => {
                let map = self.object(value, path, &["op", "operator", "left", "right"])?;
                let operator = self.read(&map["operator"], &child(path, "operator"));
                let ((left, a), (right, b)) = self.sides(map, path, depth)?;
                let (operator, unit) = (operator?, self.unit(&a, &child(path, "left"))?);
                let other = self.unit(&b, &child(path, "right"))?;
                let found = if operator == Arithmetic::Multiply {
                    Type::Integer(combine(&unit, &other, 1))
                } else {
                    self.expect(&b, &a, &child(path, "right"))?;
                    a
                };
                Some((
                    Expr::Arithmetic {
                        operator,
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    found,
                ))
            }
            "divide" => {
                let map = self.object(value, path, &["op", "rounding", "left", "right"])?;
                let rounding = self.read(&map["rounding"], &child(path, "rounding"));
                let ((left, a), (right, b)) = self.sides(map, path, depth)?;
                let unit = self.unit(&a, &child(path, "left"))?;
                let other = self.unit(&b, &child(path, "right"))?;
                Some((
                    Expr::Divide {
                        rounding: rounding?,
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    Type::Integer(combine(&unit, &other, -1)),
                ))
            }
            "compare" => {
                let map = self.object(value, path, &["op", "operator", "left", "right"])?;
                let operator = self.read(&map["operator"], &child(path, "operator"));
                let ((left, a), (right, b)) = self.sides(map, path, depth)?;
                let operator = operator?;
                if !matches!(operator, Comparison::Eq | Comparison::Ne) {
                    self.unit(&a, &child(path, "left"))?;
                }
                self.expect(&b, &a, &child(path, "right"))?;
                Some((
                    Expr::Compare {
                        operator,
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    Type::Boolean,
                ))
            }
            "all" | "any" => {
                let map = self.object(value, path, &["op", "args"])?;
                let args = self.arguments(&map["args"], &child(path, "args"), depth)?;
                let expr = if op == "all" {
                    Expr::All { args }
                } else {
                    Expr::Any { args }
                };
                Some((expr, Type::Boolean))
            }
            "not" => {
                let map = self.object(value, path, &["op", "arg"])?;
                let at = child(path, "arg");
                let (arg, found) = self.expr(&map["arg"], &at, depth + 1)?;
                self.expect(&found, &Type::Boolean, &at)?;
                Some((Expr::Not { arg: Box::new(arg) }, Type::Boolean))
            }
            _ => {
                self.refuse(
                    ConfigErrorKind::UnsupportedValue,
                    &child(path, "op"),
                    "use const, field, arithmetic, divide, compare, all, any or not",
                );
                None
            }
        }
    }
}

/// Read bounded JSON without repeated keys and check its header.
fn document(bytes: &[u8], kind: &str) -> Result<Json, ConfigError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(diagnostic(
            ConfigErrorKind::TooLarge,
            "",
            format!("document exceeds {MAX_DOCUMENT_BYTES} bytes"),
        )
        .into());
    }
    let value = parse_unique(bytes)?;
    for (key, expected) in [
        ("schema", Json::from(PROPERTY_SCHEMA)),
        ("schema_version", Json::from(PROPERTY_VERSION)),
        ("kind", Json::from(kind)),
    ] {
        if value.get(key) != Some(&expected) {
            return Err(diagnostic(
                ConfigErrorKind::UnsupportedValue,
                &child("", key),
                format!("expected {expected}"),
            )
            .into());
        }
    }
    Ok(value)
}

fn finish<T>(reader: Reader, value: Option<T>) -> Result<T, ConfigError> {
    reader.report.finish()?;
    value.ok_or_else(|| diagnostic(ConfigErrorKind::Schema, "", "not a valid document").into())
}

impl PropertyPreset {
    /// Read an untrusted preset. An error names the JSON pointer of every offending value.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = document(bytes, "preset")?;
        let mut reader = Reader::default();
        let preset = reader.preset(&value);
        finish(reader, preset)
    }

    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }
}

impl Reader {
    fn preset(&mut self, value: &Json) -> Option<PropertyPreset> {
        let keys = [
            "schema",
            "schema_version",
            "kind",
            "id",
            "version",
            "properties",
        ];
        let map = self.object(value, "", &keys)?;
        let id = self.read(&map["id"], "/id");
        let version = self.read(&map["version"], "/version");
        let items = self.items(&map["properties"], "/properties", MAX_PROPERTIES)?;
        if items.is_empty() {
            self.refuse(
                ConfigErrorKind::UnsupportedValue,
                "/properties",
                "needs a property",
            );
        }
        let properties: Vec<Option<PropertyDefinition>> = items
            .iter()
            .enumerate()
            .map(|(i, item)| self.definition(item, &format!("/properties/{i}")))
            .collect();
        let properties = properties.into_iter().collect::<Option<Vec<_>>>()?;
        self.ordered(&properties, "/properties", |p| p.descriptor.id.clone());
        Some(PropertyPreset {
            schema: PROPERTY_SCHEMA.into(),
            schema_version: PROPERTY_VERSION,
            kind: "preset".into(),
            id: id?,
            version: version?,
            properties,
        })
    }
}

impl InstalledAdapters {
    /// An empty list: every advanced adapter is refused.
    pub fn none() -> Self {
        Self {
            schema: PROPERTY_SCHEMA.into(),
            schema_version: PROPERTY_VERSION,
            kind: "adapters".into(),
            installations: Vec::new(),
        }
    }

    /// Read the operator's list.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = document(bytes, "adapters")?;
        let mut reader = Reader::default();
        let installations = reader
            .object(
                &value,
                "",
                &["schema", "schema_version", "kind", "installations"],
            )
            .and_then(|map| {
                let path = "/installations";
                let items = reader.items(&map["installations"], path, MAX_PROPERTIES)?;
                let read: Vec<Option<AdapterInstallation>> = items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| reader.read(item, &format!("{path}/{i}")))
                    .collect();
                let read = read.into_iter().collect::<Option<Vec<_>>>()?;
                reader.ordered(&read, path, |a| a.id.clone());
                Some(read)
            });
        Ok(Self {
            installations: finish(reader, installations)?,
            ..Self::none()
        })
    }

    /// The installation with exactly this identifier and executable.
    pub fn find(&self, id: &Id, executable_sha256: &Digest) -> Option<&AdapterInstallation> {
        self.installations
            .iter()
            .find(|a| a.id == *id && a.executable_sha256 == *executable_sha256)
    }
}

impl PropertyDefinition {
    /// Check a definition that was built in code by the rules of a preset.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let value = serde_json::to_value(self)
            .map_err(|e| diagnostic(ConfigErrorKind::Schema, "", e.to_string()))?;
        let mut reader = Reader::default();
        let read = reader.definition(&value, "");
        finish(reader, read).map(drop)
    }

    /// Digest of the whole definition.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.property.v1/definition", self)
    }

    /// Restate a v1 [`CheckSpec`]. `unit` is the asset label that both quantities are measured in.
    ///
    /// Two results differ from v1 on purpose. A quantity that was not recorded is missing evidence
    /// and not zero. A comparison without `must_succeed` is not applicable to a reverted step.
    pub fn from_check(check: &CheckSpec, version: Id, unit: &Id) -> Result<Self, ConfigError> {
        let text = |path: &str, text: &str| {
            SafeText::try_from(text)
                .map_err(|e| diagnostic(ConfigErrorKind::UnsupportedValue, path, e.to_string()))
        };
        let id = |path: &str, text: &str| {
            Id::try_from(text)
                .map_err(|e| diagnostic(ConfigErrorKind::UnsupportedValue, path, e.to_string()))
        };
        let refuse = |path: &str, message: &str| {
            Err(diagnostic(ConfigErrorKind::UnsupportedValue, path, message).into())
        };
        let integer = ValueType::Integer { unit: unit.clone() };
        let mut needs = Vec::new();
        let mut quantity = |path: &str, q: &QuantitySpec| -> Result<Expr, ConfigDiagnostic> {
            // v1 calls lamports `balance` too. `from_batch_step` keeps them apart.
            let kind = match q.kind.as_str() {
                "balance" if unit.as_str() == "lamports" => "lamports",
                kind => kind,
            };
            let field = id(path, &format!("account.{}.{kind}.{}", q.account, q.measure))?;
            needs.push(Need {
                field: field.clone(),
                value: integer.clone(),
            });
            let read = Expr::Field { path: field };
            Ok(if q.negate {
                Expr::Arithmetic {
                    operator: Arithmetic::Subtract,
                    left: Box::new(Expr::Const {
                        value: Value::Integer {
                            value: DecimalI128(0),
                            unit: unit.clone(),
                        },
                    }),
                    right: Box::new(read),
                }
            } else {
                read
            })
        };
        let mut args = Vec::new();
        let succeeded = id("", "execution.succeeded")?;
        if check.must_succeed {
            args.push(Expr::Field {
                path: succeeded.clone(),
            });
        }
        match (&check.left, &check.right) {
            (Some(left), Some(right)) => args.push(Expr::Compare {
                operator: match check.op.as_str() {
                    "eq" => Comparison::Eq,
                    "le" => Comparison::Le,
                    "ge" => Comparison::Ge,
                    _ => return refuse("/op", "expected eq, le or ge"),
                },
                left: Box::new(quantity("/left", left)?),
                right: Box::new(quantity("/right", right)?),
            }),
            (None, None) if check.must_succeed => {}
            _ => return refuse("", "the check has no complete expectation"),
        }
        if check.must_succeed {
            needs.push(Need {
                field: succeeded,
                value: ValueType::Boolean,
            });
        }
        needs.sort_by(|a, b| a.field.cmp(&b.field));
        needs.dedup();
        let definition = Self {
            descriptor: PropertyDescriptor {
                id: id("/id", &check.id)?,
                version,
                title: text("/title", &check.title)?,
                step: check
                    .step
                    .as_deref()
                    .map(|s| text("/step", s))
                    .transpose()?,
                expected_outcome: if check.must_succeed {
                    ExpectedOutcome::Either
                } else {
                    ExpectedOutcome::Executed
                },
                needs,
                capabilities: Vec::new(),
                severity: Impact {
                    impact: match check.severity.as_str() {
                        "error" => Severity::High,
                        "warning" => Severity::Medium,
                        "note" => Severity::Info,
                        _ => return refuse("/severity", "expected error, warning or note"),
                    },
                    rationale: SafeText::sanitize(&format!(
                        "Taken from the v1 check severity {}",
                        check.severity
                    )),
                },
                confidence: Confidence {
                    level: ConfidenceLevel::High,
                    rationale: text("", "Compares account values read around the step")?,
                },
                limitations: Vec::new(),
            },
            check: Check::Expression {
                when: None,
                holds: Expr::All { args },
            },
        };
        definition.validate()?;
        Ok(definition)
    }
}

// Observations ------------------------------------------------------------------------------------

/// Decoded fields of one observation. Every property reads only these.
///
/// | Field | Type |
/// | --- | --- |
/// | `execution.succeeded` | boolean |
/// | `execution.fee` | integer, `lamports` |
/// | `execution.compute_units` | integer, `compute_units` |
/// | `nonce.before`, `nonce.after` | key |
/// | `account.LABEL.address` | key |
/// | `account.LABEL.exists.before` or `.after` | boolean |
/// | `account.LABEL.owner.before` or `.after` | key |
/// | `account.LABEL.lamports.before`, `.after` or `.delta` | integer, `lamports` |
/// | `account.LABEL.executable.before` or `.after` | boolean |
/// | `account.LABEL.data_len.before` or `.after` | integer, `bytes` |
/// | `account.LABEL.data_sha256.before` or `.after` | digest |
/// | `account.LABEL.KIND.before`, `.after` or `.delta` | integer, asset label of the v1 flow |
///
/// An adapter adds decoded fields with [`ObservedState::set`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservedState(BTreeMap<String, Evidence<Value>>);

impl ObservedState {
    /// Record a field. Two different values for one field make it unknown.
    pub fn set(&mut self, field: impl Into<String>, value: Evidence<Value>) {
        self.0
            .entry(field.into())
            .and_modify(|found| {
                if *found != value {
                    *found = Evidence::Unknown;
                }
            })
            .or_insert(value);
    }

    /// The evidence for a field. A field that nobody recorded is missing.
    pub fn get(&self, field: &str) -> Evidence<Value> {
        self.0.get(field).cloned().unwrap_or(Evidence::Missing)
    }
}

/// What one set of verdicts is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceScope {
    /// SHA-256 of the target executable.
    pub target_sha256: Digest,
    /// Adapter that decoded the observation.
    pub adapter: Id,
    /// Its version.
    pub adapter_version: Id,
    /// Runtime identity digest.
    pub runtime_sha256: Evidence<Digest>,
    /// Digest of the starting state.
    pub fixture_sha256: Evidence<Digest>,
    /// Digest of the observation.
    pub observation_sha256: Evidence<Digest>,
}

/// One observation with everything that a property may consider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssessmentContext {
    /// Identity of the evidence.
    pub scope: EvidenceScope,
    /// Name of the step.
    pub step: Option<String>,
    /// What the backend reported. `None` when it reported nothing.
    pub capabilities: Option<BackendCapabilities>,
    /// How the execution ended.
    pub outcome: Evidence<OutcomeKind>,
    /// Why there is no observation.
    pub failure: Option<SafeText>,
    /// Decoded fields.
    pub state: ObservedState,
    /// What the observation does not establish.
    pub limitations: Vec<SafeText>,
}

fn project<T, U>(evidence: &Evidence<T>, f: impl FnOnce(&T) -> U) -> Evidence<U> {
    match evidence {
        Evidence::Observed { value } => Evidence::observed(f(value)),
        Evidence::Absent => Evidence::Absent,
        Evidence::Missing => Evidence::Missing,
        Evidence::Unknown => Evidence::Unknown,
        Evidence::Redacted => Evidence::Redacted,
        Evidence::Unavailable => Evidence::Unavailable,
    }
}

fn integer(value: i128, unit: &Id) -> Value {
    Value::Integer {
        value: DecimalI128(value),
        unit: unit.clone(),
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl AssessmentContext {
    /// Bind an EXEC-1 observation to the request it answers. `labels` names the accounts whose
    /// fields the properties read. The adapter identity in `scope` is kept and the digests are
    /// replaced with those of the request and observation.
    pub fn from_execution(
        scope: EvidenceScope,
        request: &ExecutionRequest,
        observation: &ExecutionObservation,
        capabilities: BackendCapabilities,
        labels: &BTreeMap<Id, Key32>,
    ) -> Result<Self, ContractError> {
        observation.validate()?;
        capabilities.validate()?;
        if observation.request_sha256.value() != Some(&request.digest()) {
            return Err(invalid(
                "request_sha256",
                "the observation answers another request",
            ));
        }
        if observation.runtime_sha256 != request.runtime_sha256 {
            return Err(ContractError::RuntimeMismatch);
        }
        if capabilities.digest() != request.capabilities_sha256 {
            return Err(ContractError::CapabilityMismatch);
        }
        let (lamports, units, bytes) = (
            Id::try_from("lamports")?,
            Id::try_from("compute_units")?,
            Id::try_from("bytes")?,
        );
        let outcome = observation.outcome.effective();
        let mut state = ObservedState::default();
        state.set("execution.succeeded", succeeded(outcome));
        state.set(
            "execution.fee",
            project(&observation.fee_lamports, |v| {
                integer(v.0.into(), &lamports)
            }),
        );
        state.set(
            "execution.compute_units",
            project(&observation.compute_units, |v| integer(v.0.into(), &units)),
        );
        let key = |value: &Key32| Value::Key {
            value: value.clone(),
        };
        state.set(
            "nonce.before",
            project(&observation.nonce, |n| key(&n.before)),
        );
        state.set(
            "nonce.after",
            project(&observation.nonce, |n| key(&n.after)),
        );
        for (label, address) in labels {
            let field = |name: &str| format!("account.{label}.{name}");
            state.set(field("address"), Evidence::observed(key(address)));
            let found = observation
                .accounts
                .value()
                .and_then(|accounts| accounts.iter().find(|a| a.address == *address));
            let Some(found) = found else { continue };
            state.set(
                field("lamports.delta"),
                project(&found.lamports_delta, |v| integer(v.0, &lamports)),
            );
            for (when, side) in [("before", &found.before), ("after", &found.after)] {
                let mut read = |name: &str, f: &dyn Fn(&AccountState) -> Value| {
                    state.set(field(&format!("{name}.{when}")), project(side, f));
                };
                read("owner", &|a| key(&a.owner));
                read("lamports", &|a| integer(a.lamports.0.into(), &lamports));
                read("executable", &|a| Value::Boolean {
                    value: a.executable,
                });
                read("data_len", &|a| integer(a.data_len.into(), &bytes));
                read("data_sha256", &|a| Value::Digest {
                    value: a.data_sha256.clone(),
                });
                let exists = match side {
                    Evidence::Absent => Evidence::observed(Value::Boolean { value: false }),
                    other => project(other, |_| Value::Boolean { value: true }),
                };
                state.set(field(&format!("exists.{when}")), exists);
            }
        }
        Ok(Self {
            scope: EvidenceScope {
                runtime_sha256: Evidence::observed(observation.runtime_sha256.clone()),
                fixture_sha256: Evidence::observed(request.fixture_sha256.clone()),
                observation_sha256: Evidence::observed(observation.digest()),
                ..scope
            },
            step: None,
            capabilities: Some(capabilities),
            outcome: Evidence::observed(outcome),
            failure: None,
            state,
            limitations: observation.limitations.clone(),
        })
    }

    /// Read one step of a v1 generic batch. A step that was not executed has no evidence.
    ///
    /// v1 records no runtime identity or capabilities, and omits lamports, fees, withheld amounts
    /// and supply that did not change. All of these stay missing here.
    pub fn from_batch_step(
        target_sha256: Digest,
        spec: &GenericBatchSpec,
        output: &GenericBatchOutput,
        index: usize,
    ) -> Result<Self, ContractError> {
        let call = spec
            .calls
            .get(index)
            .ok_or_else(|| invalid("step", "the batch has no such call"))?;
        if spec.config.target_id != output.target_id || output.steps.len() > spec.calls.len() {
            return Err(invalid("target_id", "the output belongs to another batch"));
        }
        // Not `Digest::of_record`: a v1 i128 may not fit the numbers of a JSON value.
        fn digest(record: &impl Serialize) -> Result<Digest, ContractError> {
            serde_json::to_vec(record)
                .map(|bytes| Digest::of_bytes(&bytes))
                .map_err(|e| ContractError::Malformed(e.to_string()))
        }
        let mut state = ObservedState::default();
        let step = output.steps.get(index);
        let mut outcome = Evidence::Missing;
        if let Some(step) = step {
            let kind = match step.status.as_str() {
                "ok" => OutcomeKind::Executed,
                "reverted" => OutcomeKind::ExecutionFailed,
                _ => return Err(invalid("status", "expected ok or reverted")),
            };
            outcome = Evidence::observed(kind);
            state.set("execution.succeeded", succeeded(kind));
            state.set(
                "execution.compute_units",
                Evidence::observed(integer(
                    step.compute_units.into(),
                    &Id::try_from("compute_units")?,
                )),
            );
            for flow in &step.value_flows {
                let hidden = flow.kind == UNOBSERVABLE_BALANCE_KIND;
                // v1 calls lamports and token amounts `balance`. Keep them apart.
                let (kind, unit) = match flow.kind.as_str() {
                    "balance" if flow.asset == "SOL" => ("lamports", "lamports"),
                    UNOBSERVABLE_BALANCE_KIND => ("balance", flow.asset.as_str()),
                    kind => (kind, flow.asset.as_str()),
                };
                let unit = Id::try_from(unit);
                for (measure, value) in [
                    ("before", flow.before),
                    ("after", flow.after),
                    ("delta", flow.delta),
                ] {
                    let evidence = match &unit {
                        Ok(unit) if !hidden => Evidence::observed(integer(value, unit)),
                        _ => Evidence::Unavailable,
                    };
                    state.set(
                        format!("account.{}.{kind}.{measure}", flow.account),
                        evidence,
                    );
                }
            }
        }
        Ok(Self {
            scope: EvidenceScope {
                target_sha256,
                adapter: Id::try_from("generic-sbf")?,
                adapter_version: Id::try_from(env!("CARGO_PKG_VERSION"))?,
                runtime_sha256: Evidence::Unknown,
                fixture_sha256: Evidence::observed(digest(&spec.config)?),
                observation_sha256: match step {
                    Some(step) => Evidence::observed(digest(step)?),
                    None => Evidence::Missing,
                },
            },
            step: call.fn_name.clone(),
            capabilities: None,
            outcome,
            failure: None,
            state,
            limitations: Vec::new(),
        })
    }

    /// A backend failure. Every property keeps its reason and none is held.
    pub fn from_failure(scope: EvidenceScope, error: &BackendError) -> Self {
        Self {
            scope,
            step: None,
            capabilities: None,
            outcome: Evidence::observed(error.outcome),
            failure: Some(error.reason.clone()),
            state: ObservedState::default(),
            limitations: Vec::new(),
        }
    }
}

fn succeeded(outcome: OutcomeKind) -> Evidence<Value> {
    match outcome {
        OutcomeKind::Executed => Evidence::observed(Value::Boolean { value: true }),
        OutcomeKind::ExecutionFailed | OutcomeKind::ValidationRejected => {
            Evidence::observed(Value::Boolean { value: false })
        }
        _ => Evidence::Missing,
    }
}

// Results -----------------------------------------------------------------------------------------

/// Stable reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// The expression is false.
    ExpectationFailed,
    /// The transaction had to be rejected and was executed.
    UnexpectedSuccess,
    /// The property selects another step.
    CallSelectorMismatch,
    /// The precondition is false.
    ConditionFalse,
    /// The property is about executed transactions and this one was rejected.
    TransactionRejected,
    /// A needed field or the whole execution was not observed.
    NotObserved,
    /// The execution was interrupted or cancelled.
    Interrupted,
    /// The backend did not report its capabilities.
    CapabilitiesNotReported,
    /// The backend does not have a needed capability.
    CapabilityUnavailable,
    /// The backend cannot run the case.
    BackendUnsupported,
    /// Integer overflow.
    ArithmeticOverflow,
    /// The divisor is zero.
    DivisionByZero,
    /// This build has no isolated runner for advanced adapters.
    AdapterRunnerUnavailable,
    /// Setup failed.
    SetupFailed,
    /// The adapter supplied another type or unit than the property declares.
    ValueTypeMismatch,
}

/// Why a verdict was reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    /// Stable code.
    pub code: ReasonCode,
    /// Safe explanation.
    pub detail: SafeText,
    /// The field, or the JSON pointer in the definition, that decided it.
    pub at: Option<SafeText>,
}

impl Reason {
    /// A reason with sanitized text.
    pub fn new(code: ReasonCode, detail: &str, at: Option<&str>) -> Self {
        Self {
            code,
            detail: SafeText::sanitize(detail),
            at: at.map(SafeText::sanitize),
        }
    }
}

/// The result of one property on one observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Verdict {
    /// Applicable, every need observed, and true.
    Held,
    /// Applicable, every need observed, and false.
    Violated {
        /// Why.
        reason: Reason,
    },
    /// The property is not about this case.
    NotApplicable {
        /// Why.
        reason: Reason,
    },
    /// A needed observation does not exist.
    MissingEvidence {
        /// Why.
        reason: Reason,
    },
    /// The backend or this build cannot decide it.
    Unsupported {
        /// Why.
        reason: Reason,
    },
    /// Nothing was tested.
    SetupError {
        /// Why.
        reason: Reason,
    },
}

impl Verdict {
    /// Whether it is `held` or `violated`.
    pub fn is_decided(&self) -> bool {
        matches!(self, Self::Held | Self::Violated { .. })
    }
}

impl From<&Verdict> for RequiredPropertyOutcome {
    /// The v1 ledger outcome. v1 has one undecided state with a reason, so the detail names which.
    fn from(verdict: &Verdict) -> Self {
        let unknown = |state: &str, reason: &Reason| Self::Unknown {
            reason: format!("{state}: {}", reason.detail),
        };
        match verdict {
            Verdict::Held => Self::Held,
            Verdict::Violated { reason } => Self::Violated {
                observed: reason.detail.to_string(),
            },
            Verdict::NotApplicable { reason } => Self::Inapplicable {
                reason: Some(reason.detail.to_string()),
            },
            Verdict::MissingEvidence { reason } => unknown("missing_evidence", reason),
            Verdict::Unsupported { reason } => unknown("unsupported", reason),
            Verdict::SetupError { reason } => unknown("setup_error", reason),
        }
    }
}

/// Applicable, or the undecided verdict that explains why not.
pub type Applicability = Result<(), Verdict>;

/// Exact identity of a definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyRef {
    /// Identifier.
    pub id: Id,
    /// Version.
    pub version: Id,
    /// SHA-256 of the definition.
    pub definition_sha256: Digest,
}

/// What a property read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRead {
    /// Field path.
    pub field: Id,
    /// The value, or why there is none.
    pub value: Evidence<Value>,
}

/// The result of one property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyResult {
    /// Definition.
    pub property: PropertyRef,
    /// Step name.
    pub step: Option<SafeText>,
    /// Verdict.
    pub verdict: Verdict,
    /// Confidence in the verdict. Null unless it is held or violated.
    pub confidence: Option<ConfidenceLevel>,
    /// Every need with its evidence, in the order of the descriptor.
    pub reads: Vec<FieldRead>,
    /// What the verdict does not establish.
    pub limitations: Vec<SafeText>,
}

/// A security property. Definitions implement it. Reviewed Framework code may too, but a preset can
/// never supply code.
pub trait SecurityProperty: Send + Sync {
    /// Metadata.
    fn descriptor(&self) -> &PropertyDescriptor;
    /// Digest that changes with the behavior of the property.
    fn definition_sha256(&self) -> Digest;
    /// Whether the property can be decided in `context`.
    fn applicability(&self, context: &AssessmentContext) -> Applicability;
    /// Decide it. Called only when it is applicable.
    fn decide(&self, context: &AssessmentContext) -> Verdict;

    /// The full result. The gate, evidence and confidence rules are the same for every property.
    fn evaluate(&self, context: &AssessmentContext) -> PropertyResult {
        let descriptor = self.descriptor();
        let mut limitations = descriptor.limitations.clone();
        limitations.extend(context.limitations.iter().cloned());
        let verdict = match gate(descriptor, context) {
            Ok(conditional) => {
                limitations.extend(conditional);
                self.applicability(context)
                    .and_then(|()| observed(descriptor, context))
                    .map_or_else(|undecided| undecided, |()| self.decide(context))
            }
            Err(undecided) => undecided,
        };
        let level = descriptor.confidence.level;
        PropertyResult {
            property: PropertyRef {
                id: descriptor.id.clone(),
                version: descriptor.version.clone(),
                definition_sha256: self.definition_sha256(),
            },
            step: context.step.as_deref().map(SafeText::sanitize),
            confidence: verdict.is_decided().then(|| {
                if limitations.is_empty() {
                    level
                } else {
                    level.min(ConfidenceLevel::Medium)
                }
            }),
            verdict,
            reads: descriptor
                .needs
                .iter()
                .map(|need| FieldRead {
                    field: need.field.clone(),
                    value: context.state.get(need.field.as_str()),
                })
                .collect(),
            limitations,
        }
    }
}

/// Outcome, step and capabilities, in this order: when nothing ran, every property says so. Returns the limitations of conditional capabilities.
fn gate(
    descriptor: &PropertyDescriptor,
    context: &AssessmentContext,
) -> Result<Vec<SafeText>, Verdict> {
    let failure = |code, fallback: &str| {
        let detail = context.failure.as_ref().map_or(fallback, SafeText::as_str);
        Reason::new(code, detail, None)
    };
    let rejected = match context.outcome.value() {
        None => {
            return Err(Verdict::MissingEvidence {
                reason: failure(ReasonCode::NotObserved, "the execution was not observed"),
            });
        }
        Some(OutcomeKind::SetupError) => {
            return Err(Verdict::SetupError {
                reason: failure(ReasonCode::SetupFailed, "setup failed"),
            });
        }
        Some(OutcomeKind::Unsupported) => {
            return Err(Verdict::Unsupported {
                reason: failure(ReasonCode::BackendUnsupported, "the backend cannot run it"),
            });
        }
        Some(OutcomeKind::ValidationRejected | OutcomeKind::ExecutionFailed) => true,
        Some(OutcomeKind::Executed) => false,
        Some(_) => {
            return Err(Verdict::MissingEvidence {
                reason: failure(ReasonCode::Interrupted, "the execution did not finish"),
            });
        }
    };
    if let Some(step) = &descriptor.step
        && context.step.as_deref() != Some(step.as_str())
    {
        return Err(Verdict::NotApplicable {
            reason: Reason::new(
                ReasonCode::CallSelectorMismatch,
                "the property selects another step",
                None,
            ),
        });
    }
    let limitations = descriptor.supported_by(context.capabilities.as_ref())?;
    match descriptor.expected_outcome {
        ExpectedOutcome::Executed if rejected => Err(Verdict::NotApplicable {
            reason: Reason::new(
                ReasonCode::TransactionRejected,
                "the transaction was rejected",
                None,
            ),
        }),
        ExpectedOutcome::Rejected if !rejected => Err(Verdict::Violated {
            reason: Reason::new(
                ReasonCode::UnexpectedSuccess,
                "the transaction had to be rejected and was executed",
                None,
            ),
        }),
        _ => Ok(limitations),
    }
}

/// Every need of `descriptor` is observed with the declared type.
fn observed(descriptor: &PropertyDescriptor, context: &AssessmentContext) -> Applicability {
    descriptor
        .needs
        .iter()
        .try_for_each(|need| need_observed(need, context))
}

fn need_observed(need: &Need, context: &AssessmentContext) -> Applicability {
    let field = need.field.as_str();
    let state = match context.state.get(field) {
        Evidence::Observed { value } if value.value_type() == need.value => return Ok(()),
        Evidence::Observed { value } => {
            let detail = format!(
                "{field} was observed as {} and is declared as {}",
                Type::from(&value.value_type()),
                Type::from(&need.value)
            );
            return Err(Verdict::SetupError {
                reason: Reason::new(ReasonCode::ValueTypeMismatch, &detail, Some(field)),
            });
        }
        Evidence::Absent => "absent",
        Evidence::Missing => "missing",
        Evidence::Unknown => "unknown",
        Evidence::Redacted => "redacted",
        Evidence::Unavailable => "unavailable",
    };
    Err(Verdict::MissingEvidence {
        reason: Reason::new(
            ReasonCode::NotObserved,
            &format!("{field} is {state}"),
            Some(field),
        ),
    })
}

// Evaluation --------------------------------------------------------------------------------------

fn undecidable(code: ReasonCode, detail: &str, path: &str) -> Verdict {
    Verdict::Unsupported {
        reason: Reason::new(code, detail, Some(path)),
    }
}

/// Evaluate `expr`. Types and units were checked when the definition was read.
fn eval(expr: &Expr, state: &ObservedState, path: &str) -> Result<Value, Verdict> {
    let mismatch = || undecidable(ReasonCode::ValueTypeMismatch, "unexpected type", path);
    let sides = |left: &Expr, right: &Expr| {
        Ok((
            eval(left, state, &format!("{path}/left"))?,
            eval(right, state, &format!("{path}/right"))?,
        ))
    };
    let integers = |left: &Expr, right: &Expr| match sides(left, right)? {
        (Value::Integer { value: a, unit }, Value::Integer { value: b, .. }) => {
            Ok((a.0, b.0, unit))
        }
        _ => Err(mismatch()),
    };
    // The static unit of a product is known from the definition. At run time only the value matters.
    let number = |value: Option<i128>, unit: Id| {
        value
            .map(|v| integer(v, &unit))
            .ok_or_else(|| undecidable(ReasonCode::ArithmeticOverflow, "integer overflow", path))
    };
    let truth = |value| Ok(Value::Boolean { value });
    match expr {
        Expr::Const { value } => Ok(value.clone()),
        Expr::Field { path: field } => match state.get(field.as_str()) {
            Evidence::Observed { value } => Ok(value),
            _ => Err(Verdict::MissingEvidence {
                reason: Reason::new(
                    ReasonCode::NotObserved,
                    &format!("{field} was not observed"),
                    Some(field.as_str()),
                ),
            }),
        },
        Expr::Arithmetic {
            operator,
            left,
            right,
        } => {
            let (a, b, unit) = integers(left, right)?;
            number(
                match operator {
                    Arithmetic::Add => a.checked_add(b),
                    Arithmetic::Subtract => a.checked_sub(b),
                    Arithmetic::Multiply => a.checked_mul(b),
                },
                unit,
            )
        }
        Expr::Divide {
            rounding,
            left,
            right,
        } => {
            let (a, b, unit) = integers(left, right)?;
            if b == 0 {
                return Err(undecidable(
                    ReasonCode::DivisionByZero,
                    "the divisor is zero",
                    path,
                ));
            }
            number(
                a.checked_div(b).map(|q| {
                    let rest = a % b;
                    let negative = (rest < 0) != (b < 0);
                    match rounding {
                        Rounding::Floor if rest != 0 && negative => q - 1,
                        Rounding::Ceil if rest != 0 && !negative => q + 1,
                        _ => q,
                    }
                }),
                unit,
            )
        }
        Expr::Compare {
            operator,
            left,
            right,
        } => {
            let ordering = match sides(left, right)? {
                (Value::Integer { value: a, .. }, Value::Integer { value: b, .. }) => a.cmp(&b),
                (Value::Boolean { value: a }, Value::Boolean { value: b }) => a.cmp(&b),
                (Value::Key { value: a }, Value::Key { value: b }) => a.cmp(&b),
                (Value::Digest { value: a }, Value::Digest { value: b }) => a.cmp(&b),
                _ => return Err(mismatch()),
            };
            truth(match operator {
                Comparison::Eq => ordering.is_eq(),
                Comparison::Ne => ordering.is_ne(),
                Comparison::Lt => ordering.is_lt(),
                Comparison::Le => ordering.is_le(),
                Comparison::Gt => ordering.is_gt(),
                Comparison::Ge => ordering.is_ge(),
            })
        }
        Expr::All { args } | Expr::Any { args } => {
            let all = matches!(expr, Expr::All { .. });
            for (i, arg) in args.iter().enumerate() {
                if holds(arg, state, &format!("{path}/args/{i}"))? != all {
                    return truth(!all);
                }
            }
            truth(all)
        }
        Expr::Not { arg } => truth(!holds(arg, state, &format!("{path}/arg"))?),
    }
}

fn holds(expr: &Expr, state: &ObservedState, path: &str) -> Result<bool, Verdict> {
    match eval(expr, state, path)? {
        Value::Boolean { value } => Ok(value),
        _ => Err(undecidable(
            ReasonCode::ValueTypeMismatch,
            "expected a boolean",
            path,
        )),
    }
}

fn show(value: &Value) -> String {
    match value {
        Value::Integer { value, .. } => value.0.to_string(),
        Value::Boolean { value } => value.to_string(),
        Value::Key { value } => value.to_string(),
        Value::Digest { value } => value.to_string(),
    }
}

/// The innermost part of a false expression that explains it.
fn explain(expr: &Expr, state: &ObservedState, path: &str) -> Reason {
    match expr {
        Expr::All { args } => {
            for (i, arg) in args.iter().enumerate() {
                let path = format!("{path}/args/{i}");
                if holds(arg, state, &path) == Ok(false) {
                    return explain(arg, state, &path);
                }
            }
        }
        Expr::Compare {
            operator,
            left,
            right,
        } => {
            if let (Ok(a), Ok(b)) = (eval(left, state, path), eval(right, state, path)) {
                let name = canonical_json(operator);
                let detail = format!(
                    "expected {} {} {}, observed {} and {}",
                    describe(left),
                    name.trim_matches('"'),
                    describe(right),
                    show(&a),
                    show(&b)
                );
                return Reason::new(ReasonCode::ExpectationFailed, &detail, Some(path));
            }
        }
        Expr::Field { path: field } => {
            let detail = format!("expected {field}");
            return Reason::new(ReasonCode::ExpectationFailed, &detail, Some(path));
        }
        _ => {}
    }
    Reason::new(
        ReasonCode::ExpectationFailed,
        "the expression is false",
        Some(path),
    )
}

fn describe(expr: &Expr) -> String {
    match expr {
        Expr::Field { path } => path.to_string(),
        Expr::Const { value } => show(value),
        _ => "the computed value".into(),
    }
}

impl SecurityProperty for PropertyDefinition {
    fn descriptor(&self) -> &PropertyDescriptor {
        &self.descriptor
    }

    fn definition_sha256(&self) -> Digest {
        self.digest()
    }

    fn applicability(&self, context: &AssessmentContext) -> Applicability {
        match &self.check {
            Check::Adapter { id, .. } => Err(Verdict::Unsupported {
                reason: Reason::new(
                    ReasonCode::AdapterRunnerUnavailable,
                    &format!("{id} runs only in an isolated worker and this build has no runner"),
                    None,
                ),
            }),
            Check::Expression {
                when: Some(when), ..
            } => {
                let mut fields = BTreeSet::new();
                fields_of(when, &mut fields);
                for need in &self.descriptor.needs {
                    if fields.contains(need.field.as_str()) {
                        need_observed(need, context)?;
                    }
                }
                let path = "/check/when";
                if holds(when, &context.state, path)? {
                    Ok(())
                } else {
                    Err(Verdict::NotApplicable {
                        reason: Reason {
                            code: ReasonCode::ConditionFalse,
                            ..explain(when, &context.state, path)
                        },
                    })
                }
            }
            Check::Expression { when: None, .. } => Ok(()),
        }
    }

    fn decide(&self, context: &AssessmentContext) -> Verdict {
        let path = "/check/holds";
        match &self.check {
            Check::Expression { holds: expr, .. } => match holds(expr, &context.state, path) {
                Ok(true) => Verdict::Held,
                Ok(false) => Verdict::Violated {
                    reason: explain(expr, &context.state, path),
                },
                Err(undecided) => undecided,
            },
            // Unreachable after `applicability`, and still never a pass.
            Check::Adapter { .. } => undecidable(
                ReasonCode::AdapterRunnerUnavailable,
                "no isolated runner",
                path,
            ),
        }
    }
}

fn fields_of<'e>(expr: &'e Expr, out: &mut BTreeSet<&'e str>) {
    match expr {
        Expr::Const { .. } => {}
        Expr::Field { path } => drop(out.insert(path.as_str())),
        Expr::Arithmetic { left, right, .. }
        | Expr::Divide { left, right, .. }
        | Expr::Compare { left, right, .. } => {
            fields_of(left, out);
            fields_of(right, out);
        }
        Expr::All { args } | Expr::Any { args } => args.iter().for_each(|a| fields_of(a, out)),
        Expr::Not { arg } => fields_of(arg, out),
    }
}

// Registry ----------------------------------------------------------------------------------------

/// The properties of one assessment, by identifier.
#[derive(Default)]
pub struct PropertyRegistry(BTreeMap<Id, Box<dyn SecurityProperty>>);

impl PropertyRegistry {
    /// Add one property of reviewed code. Its descriptor must satisfy the rules of a preset.
    pub fn register(&mut self, property: Box<dyn SecurityProperty>) -> Result<(), ConfigError> {
        let descriptor = property.descriptor();
        let value = serde_json::to_value(descriptor)
            .map_err(|e| diagnostic(ConfigErrorKind::Schema, "", e.to_string()))?;
        let mut reader = Reader::default();
        let read = reader.descriptor(&value, "");
        finish(reader, read)?;
        let id = descriptor.id.clone();
        if self.0.contains_key(&id) {
            return Err(taken(&id, "/id").into());
        }
        self.0.insert(id, property);
        Ok(())
    }

    /// Add every property of a preset, or none. A property that names an advanced adapter needs an
    /// installation with the same executable digest.
    pub fn add_preset(
        &mut self,
        preset: PropertyPreset,
        installed: &InstalledAdapters,
    ) -> Result<(), ConfigError> {
        for (i, property) in preset.properties.iter().enumerate() {
            let id = &property.descriptor.id;
            if self.0.contains_key(id) {
                return Err(taken(id, &format!("/properties/{i}/descriptor/id")).into());
            }
            if let Check::Adapter {
                id,
                executable_sha256,
            } = &property.check
                && installed.find(id, executable_sha256).is_none()
            {
                return Err(diagnostic(
                    ConfigErrorKind::UnsupportedValue,
                    &format!("/properties/{i}/check"),
                    "no reviewed installation has this adapter and executable digest",
                )
                .into());
            }
            property.validate()?;
        }
        for property in preset.properties {
            self.0
                .insert(property.descriptor.id.clone(), Box::new(property));
        }
        Ok(())
    }

    /// Descriptors by identifier.
    pub fn descriptors(&self) -> impl Iterator<Item = &PropertyDescriptor> {
        self.0.values().map(|p| p.descriptor())
    }

    /// Digest of the identity of every property.
    pub fn digest(&self) -> Digest {
        let identities: Vec<PropertyRef> = self
            .0
            .values()
            .map(|p| PropertyRef {
                id: p.descriptor().id.clone(),
                version: p.descriptor().version.clone(),
                definition_sha256: p.definition_sha256(),
            })
            .collect();
        Digest::of_record("tokenscope.property.v1/registry", &identities)
    }

    /// Evaluate every property on one observation.
    pub fn assess(&self, context: &AssessmentContext) -> PropertyReport {
        PropertyReport {
            schema: PROPERTY_SCHEMA.into(),
            schema_version: PROPERTY_VERSION,
            kind: "report".into(),
            scope: context.scope.clone(),
            registry_sha256: self.digest(),
            results: self.0.values().map(|p| p.evaluate(context)).collect(),
        }
    }
}

fn taken(id: &Id, path: &str) -> ConfigDiagnostic {
    diagnostic(
        ConfigErrorKind::Ambiguous,
        path,
        format!("`{id}` is already registered"),
    )
}

/// Every result for one observation. No property is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyReport {
    /// [`PROPERTY_SCHEMA`].
    pub schema: String,
    /// [`PROPERTY_VERSION`].
    pub schema_version: u16,
    /// `report`.
    pub kind: String,
    /// What the results are about.
    pub scope: EvidenceScope,
    /// [`PropertyRegistry::digest`].
    pub registry_sha256: Digest,
    /// Results, sorted by property identifier.
    pub results: Vec<PropertyResult>,
}

impl PropertyReport {
    /// Digest of the report. It contains no clock value.
    pub fn digest(&self) -> Digest {
        Digest::of_record("tokenscope.property.v1/report", self)
    }

    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }

    /// Read a report back.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = document(bytes, "report")?;
        let mut reader = Reader::default();
        let report: Option<Self> = reader.read(&value, "");
        if let Some(report) = &report {
            reader.ordered(&report.results, "/results", |r| r.property.id.clone());
            for (i, result) in report.results.iter().enumerate() {
                let decided = result.verdict.is_decided();
                if decided != result.confidence.is_some() {
                    reader.refuse(
                        ConfigErrorKind::UnsupportedValue,
                        &format!("/results/{i}/confidence"),
                        "is null exactly when the verdict is not held or violated",
                    );
                }
                let gap = result.reads.iter().any(|r| r.value.value().is_none());
                if result.verdict == Verdict::Held && (gap || result.reads.is_empty()) {
                    reader.refuse(
                        ConfigErrorKind::UnsupportedValue,
                        &format!("/results/{i}/verdict"),
                        "a held verdict has every need observed",
                    );
                }
            }
        }
        finish(reader, report)
    }
}
