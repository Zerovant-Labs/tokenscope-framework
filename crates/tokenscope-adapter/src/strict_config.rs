//! Strict, data-only reader for [`GenericBatchSpec`] documents.
//!
//! The legacy reader (`serde_json` over [`GenericBatchSpec`]) is unchanged: it ignores unknown
//! fields and gives some unrecognized values a default meaning. This reader accepts a subset of
//! what the legacy reader accepts and returns the same typed value for it. It takes its field set
//! from the schema types themselves, so there is no second field list to keep in step.
//!
//! Nothing here opens a referenced program, resolves a path, deploys or executes. The byte
//! budgets bound file loading only. They are not execution limits and provide no isolation.

use std::{collections::HashSet, fmt, io::Read, str::FromStr};

use serde::{
    Deserialize,
    de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use solana_pubkey::Pubkey;
use tokenscope_model::MAX_BASIS_POINTS;

use crate::{
    generic_checks::QuantitySpec,
    generic_sbf::{GenericBatchSpec, SbfCallSpec, SeedSpec, decode_hex},
};

/// Largest configuration document the strict reader accepts (32 MiB).
pub const MAX_CONFIG_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;
/// Largest single program file a consumer should load (16 MiB).
pub const MAX_PROGRAM_BYTES: u64 = 16 * 1024 * 1024;
/// Largest sum of all program files a consumer should load for one document (64 MiB).
pub const MAX_TOTAL_PROGRAM_BYTES: u64 = 64 * 1024 * 1024;

/// Most JSON values (objects, arrays and scalars; keys are not counted) in one document.
///
/// Parsing memory follows the number of values more than the number of bytes: 32 MiB of minimal
/// objects is millions of heap structures. This bounds that separately from the byte budget, so
/// large strings such as account data are not affected.
pub const MAX_CONFIG_VALUES: usize = 256 * 1024;

const MAX_DIAGNOSTICS: usize = 32;
// A valid document needs far fewer: only fields left out of serialization at their default.
const MAX_FIELD_PROBES: usize = 256;
const MAX_TEXT: usize = 256;

/// Stable category of a [`ConfigDiagnostic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigErrorKind {
    /// The document could not be read.
    Io,
    /// A document byte, document value or program byte budget was exceeded.
    TooLarge,
    /// The bytes are not one well-formed JSON value.
    Syntax,
    /// An object repeats a key.
    DuplicateKey,
    /// The JSON does not have the shape of the schema.
    Schema,
    /// An object has a field the schema does not define.
    UnknownField,
    /// A value is outside what the runtime supports or cannot be decoded.
    UnsupportedValue,
    /// The document could be read in more than one way.
    Ambiguous,
}

impl ConfigErrorKind {
    /// Stable snake_case code for machine consumers.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::TooLarge => "too_large",
            Self::Syntax => "syntax",
            Self::DuplicateKey => "duplicate_key",
            Self::Schema => "schema",
            Self::UnknownField => "unknown_field",
            Self::UnsupportedValue => "unsupported_value",
            Self::Ambiguous => "ambiguous",
        }
    }
}

/// One reason a document was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiagnostic {
    /// Category.
    pub kind: ConfigErrorKind,
    /// JSON Pointer (RFC 6901) to the offending value; empty for the whole document or when the
    /// position is given by `line` and `column`.
    pub path: String,
    /// What is wrong and, where known, what is accepted.
    pub message: String,
    /// 1-based line, for syntax, duplicate-key and schema errors.
    pub line: Option<usize>,
    /// 1-based column, paired with `line`.
    pub column: Option<usize>,
}

/// A rejected document. It always holds at least one diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Reasons, in document order within each validation stage.
    pub diagnostics: Vec<ConfigDiagnostic>,
    /// Whether further diagnostics were dropped.
    pub truncated: bool,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, d) in self.diagnostics.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{}", d.kind.code())?;
            if !d.path.is_empty() {
                write!(f, " at {}", d.path)?;
            }
            write!(f, ": {}", d.message)?;
        }
        if self.truncated {
            write!(f, "\nfurther diagnostics omitted")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

fn clip(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

pub(crate) fn diagnostic(
    kind: ConfigErrorKind,
    path: &str,
    message: impl AsRef<str>,
) -> ConfigDiagnostic {
    ConfigDiagnostic {
        kind,
        path: path.to_string(),
        message: clip(message.as_ref()),
        line: None,
        column: None,
    }
}

impl From<ConfigDiagnostic> for ConfigError {
    fn from(diagnostic: ConfigDiagnostic) -> Self {
        Self {
            diagnostics: vec![diagnostic],
            truncated: false,
        }
    }
}

#[derive(Default)]
pub(crate) struct Report {
    diagnostics: Vec<ConfigDiagnostic>,
    truncated: bool,
}

impl Report {
    pub(crate) fn push(&mut self, kind: ConfigErrorKind, path: &str, message: impl AsRef<str>) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(diagnostic(kind, path, message));
        } else {
            self.truncated = true;
        }
    }

    pub(crate) fn finish(self) -> Result<(), ConfigError> {
        if self.diagnostics.is_empty() {
            Ok(())
        } else {
            Err(ConfigError {
                diagnostics: self.diagnostics,
                truncated: self.truncated,
            })
        }
    }
}

/// Running total for the program byte budgets. The strict reader never opens program files;
/// a consumer calls [`ProgramByteBudget::admit`] as it loads each one.
#[derive(Debug, Clone, Default)]
pub struct ProgramByteBudget {
    total: u64,
}

impl ProgramByteBudget {
    /// Account for one program of `len` bytes. A refused program does not change the total.
    pub fn admit(&mut self, len: u64) -> Result<(), ConfigDiagnostic> {
        let refuse = |message: String| Err(diagnostic(ConfigErrorKind::TooLarge, "", message));
        if len > MAX_PROGRAM_BYTES {
            return refuse(format!(
                "program is {len} bytes; the limit per program is {MAX_PROGRAM_BYTES}"
            ));
        }
        let total = self.total.saturating_add(len);
        if total > MAX_TOTAL_PROGRAM_BYTES {
            return refuse(format!(
                "programs total {total} bytes; the limit is {MAX_TOTAL_PROGRAM_BYTES}"
            ));
        }
        self.total = total;
        Ok(())
    }

    /// Bytes admitted so far.
    pub fn total(&self) -> u64 {
        self.total
    }
}

/// Read at most [`MAX_CONFIG_DOCUMENT_BYTES`] from `reader` and parse strictly.
pub fn read_strict_config(reader: impl Read) -> Result<GenericBatchSpec, ConfigError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_CONFIG_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| diagnostic(ConfigErrorKind::Io, "", e.to_string()))?;
    parse_strict_config(&bytes)
}

/// Parse and validate one configuration document without touching anything it references.
pub fn parse_strict_config(bytes: &[u8]) -> Result<GenericBatchSpec, ConfigError> {
    if bytes.len() as u64 > MAX_CONFIG_DOCUMENT_BYTES {
        return Err(diagnostic(
            ConfigErrorKind::TooLarge,
            "",
            format!("document exceeds {MAX_CONFIG_DOCUMENT_BYTES} bytes"),
        )
        .into());
    }
    let mut document = parse_unique(bytes)?;
    // Deserialize from the bytes, as the legacy reader does, for identical values and positions.
    let spec: GenericBatchSpec =
        serde_json::from_slice(bytes).map_err(|e| at_position(ConfigErrorKind::Schema, "", &e))?;
    reject_unknown_fields(&mut document, &spec)?;
    reject_unsupported_values(&spec)?;
    Ok(spec)
}

fn at_position(kind: ConfigErrorKind, path: &str, error: &serde_json::Error) -> ConfigError {
    let mut d = diagnostic(kind, path, error.to_string());
    d.line = Some(error.line());
    d.column = Some(error.column());
    d.into()
}

pub(crate) fn child(path: &str, key: &str) -> String {
    format!("{path}/{}", clip(key).replace('~', "~0").replace('/', "~1"))
}

/// Why the first scan stopped, when the cause is not a JSON syntax error.
struct Refusal {
    kind: ConfigErrorKind,
    path: String,
}

/// State shared down the first scan.
#[derive(Default)]
struct Scan {
    /// Position of the value being read; a path string is only built to report a problem.
    at: Vec<Step>,
    values: usize,
    refusal: Option<Refusal>,
}

/// Builds a [`Value`] while refusing repeated keys, which `Value` itself would silently merge,
/// and stopping at [`MAX_CONFIG_VALUES`] before anything larger is allocated.
struct Unique<'a>(&'a mut Scan);

impl<'de> DeserializeSeed<'de> for Unique<'_> {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.0.values += 1;
        if self.0.values > MAX_CONFIG_VALUES {
            self.0.refusal = Some(Refusal {
                kind: ConfigErrorKind::TooLarge,
                path: String::new(),
            });
            return Err(D::Error::custom(format!(
                "document holds more than {MAX_CONFIG_VALUES} JSON values"
            )));
        }
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Unique<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        loop {
            self.0.at.push(Step::Index(items.len()));
            let item = seq.next_element_seed(Unique(&mut *self.0))?;
            self.0.at.pop();
            match item {
                Some(item) => items.push(item),
                None => return Ok(Value::Array(items)),
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            self.0.at.push(Step::Key(key.clone()));
            if object.contains_key(&key) {
                self.0.refusal = Some(Refusal {
                    kind: ConfigErrorKind::DuplicateKey,
                    path: pointer(&self.0.at),
                });
                return Err(A::Error::custom("duplicate object key"));
            }
            let value = map.next_value_seed(Unique(&mut *self.0))?;
            self.0.at.pop();
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

pub(crate) fn parse_unique(bytes: &[u8]) -> Result<Value, ConfigError> {
    let mut scan = Scan::default();
    let mut de = serde_json::Deserializer::from_slice(bytes);
    Unique(&mut scan)
        .deserialize(&mut de)
        .and_then(|value| de.end().map(|()| value))
        .map_err(|e| match scan.refusal {
            Some(refusal) => at_position(refusal.kind, &refusal.path, &e),
            None => at_position(ConfigErrorKind::Syntax, "", &e),
        })
}

#[derive(Clone)]
enum Step {
    Key(String),
    Index(usize),
}

fn pointer(steps: &[Step]) -> String {
    steps.iter().fold(String::new(), |path, step| match step {
        Step::Key(key) => child(&path, key),
        Step::Index(index) => format!("{path}/{index}"),
    })
}

/// Compare the document with what the schema serializes back from it. Keys missing from the
/// output are candidates; a shape difference means a struct was written as an array.
fn compare(
    input: &Value,
    output: &Value,
    at: &mut Vec<Step>,
    missing: &mut Vec<Vec<Step>>,
    report: &mut Report,
) {
    if missing.len() > MAX_FIELD_PROBES || report.truncated {
        return;
    }
    match (input, output) {
        (Value::Object(input), Value::Object(output)) => {
            for (key, value) in input {
                at.push(Step::Key(key.clone()));
                match output.get(key) {
                    Some(other) => compare(value, other, at, missing, report),
                    None => missing.push(at.clone()),
                }
                at.pop();
            }
        }
        (Value::Array(input), Value::Array(output)) if input.len() == output.len() => {
            for (index, (value, other)) in input.iter().zip(output).enumerate() {
                at.push(Step::Index(index));
                compare(value, other, at, missing, report);
                at.pop();
            }
        }
        (Value::Object(_) | Value::Array(_), _) | (_, Value::Object(_) | Value::Array(_)) => {
            report.push(
                ConfigErrorKind::Schema,
                &pointer(at),
                "expected the JSON type the schema writes here (objects are not arrays)",
            );
        }
        _ => {}
    }
}

fn value_at<'a>(document: &'a mut Value, steps: &[Step]) -> Option<&'a mut Value> {
    steps.iter().try_fold(document, |value, step| match step {
        Step::Key(key) => value.get_mut(key.as_str()),
        Step::Index(index) => value.get_mut(*index),
    })
}

fn reject_unknown_fields(document: &mut Value, spec: &GenericBatchSpec) -> Result<(), ConfigError> {
    let output = serde_json::to_value(spec)
        .map_err(|e| diagnostic(ConfigErrorKind::Schema, "", e.to_string()))?;
    let mut report = Report::default();
    let mut missing = Vec::new();
    compare(
        document,
        &output,
        &mut Vec::new(),
        &mut missing,
        &mut report,
    );
    drop(output);

    // A key can be absent from the output because the schema omits a default value. No schema
    // field accepts a fraction, so a defined field rejects one and an unknown field ignores it.
    for (probes, steps) in missing.iter().enumerate() {
        if probes == MAX_FIELD_PROBES || report.truncated {
            report.truncated = true;
            break;
        }
        let Some(slot) = value_at(document, steps) else {
            continue;
        };
        let original = std::mem::replace(slot, Value::from(0.5));
        let ignored = GenericBatchSpec::deserialize(&*document).is_ok();
        if let Some(slot) = value_at(document, steps) {
            *slot = original;
        }
        if ignored {
            report.push(
                ConfigErrorKind::UnknownField,
                &pointer(steps),
                "the schema does not define this field here",
            );
        }
    }
    if report.truncated && report.diagnostics.is_empty() {
        report.diagnostics.push(diagnostic(
            ConfigErrorKind::UnknownField,
            "",
            "too many omitted or unknown fields to verify",
        ));
    }
    report.finish()
}

impl Report {
    fn one_of(&mut self, path: &str, value: &str, accepted: &[&str]) {
        if !accepted.contains(&value) {
            self.push(
                ConfigErrorKind::UnsupportedValue,
                path,
                format!(
                    "`{}` is not supported; use one of {}",
                    clip(value),
                    accepted.join(", ")
                ),
            );
        }
    }

    fn hex(&mut self, path: &str, value: &str) {
        let trimmed = value.trim();
        let digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
        // The runtime decoder also takes a sign inside a byte pair, such as `+f`.
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) || decode_hex(value).is_err() {
            self.push(
                ConfigErrorKind::UnsupportedValue,
                path,
                "expected an even number of hex digits, optionally prefixed with 0x",
            );
        }
    }

    /// A blank string means "omitted" to the runtime, so only other text must be a public key.
    fn pubkey(&mut self, path: &str, value: Option<&str>) {
        if let Some(text) = value.map(str::trim).filter(|v| !v.is_empty())
            && Pubkey::from_str(text).is_err()
        {
            self.push(
                ConfigErrorKind::UnsupportedValue,
                path,
                "expected a Base58 public key",
            );
        }
    }

    fn label<'a>(&mut self, path: &str, label: &'a str, seen: &mut HashSet<&'a str>) {
        if label.trim().is_empty() {
            self.push(ConfigErrorKind::UnsupportedValue, path, "must not be blank");
        } else if !seen.insert(label) {
            self.push(
                ConfigErrorKind::Ambiguous,
                path,
                format!("`{}` is declared more than once", clip(label)),
            );
        }
    }

    fn call(&mut self, path: &str, call: &SbfCallSpec) {
        self.hex(&format!("{path}/data_hex"), &call.data_hex);
        for (i, meta) in call.accounts.iter().enumerate() {
            let path = format!("{path}/accounts/{i}");
            self.pubkey(&format!("{path}/pubkey"), meta.pubkey.as_deref());
            if meta.label.is_empty() && meta.pubkey.as_deref().is_none_or(|p| p.trim().is_empty()) {
                self.push(
                    ConfigErrorKind::UnsupportedValue,
                    &path,
                    "needs a `label` or a `pubkey`",
                );
            }
        }
    }

    fn quantity(&mut self, path: &str, quantity: &QuantitySpec) {
        self.one_of(
            &format!("{path}/kind"),
            &quantity.kind,
            &[
                "balance",
                "fee",
                "liability",
                "reserve",
                "shares",
                "supply",
                "withheld",
            ],
        );
        self.one_of(
            &format!("{path}/measure"),
            &quantity.measure,
            &["delta", "before", "after"],
        );
    }
}

/// Values the schema types admit as free strings or numbers but the runtime does not support,
/// including those it would silently replace with a default.
fn reject_unsupported_values(spec: &GenericBatchSpec) -> Result<(), ConfigError> {
    use ConfigErrorKind::{Ambiguous, UnsupportedValue};
    let mut report = Report::default();
    let config = &spec.config;

    if config.target_id.trim().is_empty() {
        report.push(UnsupportedValue, "/config/target_id", "must not be blank");
    }
    report.pubkey("/config/program_id", config.program_id.as_deref());
    if config.elf_path.as_os_str().is_empty() {
        report.push(UnsupportedValue, "/config/elf_path", "must not be empty");
    }

    // Names the session predefines; redeclaring one would silently replace it.
    let mut programs = HashSet::from([
        "target",
        "token2022",
        "token_legacy",
        "system",
        "associated_token",
        config.target_id.as_str(),
    ]);
    for (i, program) in config.extra_programs.iter().enumerate() {
        let path = format!("/config/extra_programs/{i}");
        report.label(&format!("{path}/label"), &program.label, &mut programs);
        report.pubkey(&format!("{path}/program_id"), program.program_id.as_deref());
        if program.elf_path.as_os_str().is_empty() {
            report.push(
                UnsupportedValue,
                &format!("{path}/elf_path"),
                "must not be empty",
            );
        }
    }

    let mut mints = HashSet::new();
    for (i, mint) in config.mints.iter().enumerate() {
        let path = format!("/config/mints/{i}");
        report.label(&format!("{path}/label"), &mint.label, &mut mints);
        if mint.transfer_fee_bp.is_some_and(|bp| bp > MAX_BASIS_POINTS) {
            report.push(
                UnsupportedValue,
                &format!("{path}/transfer_fee_bp"),
                format!("must be at most {MAX_BASIS_POINTS}"),
            );
        }
    }

    let mut accounts = HashSet::new();
    for (i, account) in config.accounts.iter().enumerate() {
        let path = format!("/config/accounts/{i}");
        let label = account.label.as_str();
        report.label(&format!("{path}/label"), label, &mut accounts);
        // Accounts and mints share one address table. A `system` account may name a
        // predefined entry to fund it; any other kind would replace the entry.
        if mints.contains(label)
            || (account.kind != "system"
                && ["payer", "target", "token2022", "system"].contains(&label))
        {
            report.push(
                Ambiguous,
                &format!("{path}/label"),
                format!("`{}` already names a mint or built-in account", clip(label)),
            );
        }
        report.one_of(
            &format!("{path}/kind"),
            &account.kind,
            &["system", "program_owned", "pda", "token"],
        );
        report.pubkey(&format!("{path}/pubkey"), account.pubkey.as_deref());
        if let Some(data) = &account.data_hex {
            report.hex(&format!("{path}/data_hex"), data);
        }
        for (j, seed) in account.pda_seeds.iter().enumerate() {
            if let SeedSpec::Hex { hex } = seed {
                report.hex(&format!("{path}/pda_seeds/{j}/hex"), hex);
            }
        }
        for (j, field) in account.u64_fields.iter().enumerate() {
            report.one_of(
                &format!("{path}/u64_fields/{j}/kind"),
                &field.kind,
                &["liability", "reserve", "shares", "state"],
            );
        }
    }

    for (i, call) in config.setup_calls.iter().enumerate() {
        report.call(&format!("/config/setup_calls/{i}"), call);
    }
    for (i, call) in spec.calls.iter().enumerate() {
        report.call(&format!("/calls/{i}"), call);
    }

    let mut ids = HashSet::new();
    for (i, check) in spec.checks.iter().enumerate() {
        let path = format!("/checks/{i}");
        report.label(&format!("{path}/id"), &check.id, &mut ids);
        report.one_of(
            &format!("{path}/severity"),
            &check.severity,
            &["error", "warning", "note"],
        );
        report.one_of(&format!("{path}/op"), &check.op, &["eq", "le", "ge"]);
        for (name, side) in [("left", &check.left), ("right", &check.right)] {
            if let Some(quantity) = side {
                report.quantity(&format!("{path}/{name}"), quantity);
            }
        }
        if check.left.is_some() != check.right.is_some()
            || (check.left.is_none() && !check.must_succeed)
        {
            report.push(
                Ambiguous,
                &path,
                "needs both `left` and `right`, or `must_succeed` with neither",
            );
        }
    }

    if let Some(scenario) = &spec.scenario {
        if let Err(error) = scenario.validate() {
            report.push(UnsupportedValue, "/scenario", error.to_string());
        }
        if scenario.target != config.target_id {
            report.push(
                Ambiguous,
                "/scenario/target",
                "must equal `config.target_id`",
            );
        }
    }
    report.finish()
}
