//! R3 contracts: strict wire values shared by [`execution_v2`] (EXEC-1) and [`progress`]
//! (PROGRESS-1).
//!
//! These records are new and separate from the v1 formats, which are unchanged. JSON is strict:
//! duplicate keys, floats, unknown fields, missing fields and non-canonical values are rejected.
//! Quantities that can exceed a safe JavaScript integer are decimal strings.
//!
//! ```
//! use tokenscope_model::r3::progress::{OperationKind, OperationState, ProgressStage, ProgressUpdate};
//!
//! let update = ProgressUpdate::new(
//!     OperationKind::Campaign,
//!     OperationState::Running,
//!     ProgressStage::Execute,
//! );
//! assert_eq!(ProgressUpdate::from_json(&update.to_json())?, update);
//!
//! let newer = update.to_json().replace("\"schema_version\":1", "\"schema_version\":2");
//! assert_eq!(ProgressUpdate::from_json(&newer).unwrap_err().code(), "unsupported_schema");
//! # Ok::<(), tokenscope_model::r3::ContractError>(())
//! ```

pub mod execution_v2;
pub mod progress;

use std::fmt;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::surface::printable;

/// Longest opaque ID in bytes.
pub const MAX_ID_BYTES: usize = 128;
/// Longest sanitized text in bytes.
pub const MAX_TEXT_BYTES: usize = 512;

/// Why a record or a combination of records was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContractError {
    /// The input is longer than the contract allows.
    #[error("record of {found} bytes exceeds the limit of {limit}")]
    TooLarge {
        /// Input length.
        found: usize,
        /// Permitted length.
        limit: usize,
    },
    /// Not strict JSON of the expected shape.
    #[error("malformed record: {0}")]
    Malformed(String),
    /// Another schema or an unsupported major version.
    #[error("unsupported schema {schema} version {version}")]
    UnsupportedSchema {
        /// Schema found.
        schema: String,
        /// Version found.
        version: u64,
    },
    /// The fields are well formed and contradict each other or a bound.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// Field name.
        field: &'static str,
        /// Why.
        reason: String,
    },
    /// The request was prepared for another runtime identity.
    #[error("the request names another runtime identity")]
    RuntimeMismatch,
    /// The request was prepared for another capability set.
    #[error("the request names another capability set")]
    CapabilityMismatch,
    /// The backend does not have a capability that the request needs.
    #[error("unsupported capability {capability}: {reason}")]
    Unsupported {
        /// Capability wire name.
        capability: String,
        /// The backend's reason.
        reason: String,
    },
    /// The state machine has no such edge.
    #[error("invalid transition from {from} to {to}")]
    InvalidTransition {
        /// Current state.
        from: String,
        /// Refused state.
        to: String,
    },
}

impl ContractError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => "too_large",
            Self::Malformed(_) => "malformed",
            Self::UnsupportedSchema { .. } => "unsupported_schema",
            Self::Invalid { .. } => "invalid",
            Self::RuntimeMismatch => "runtime_mismatch",
            Self::CapabilityMismatch => "capability_mismatch",
            Self::Unsupported { .. } => "unsupported_capability",
            Self::InvalidTransition { .. } => "invalid_transition",
        }
    }
}

pub(crate) fn ensure(
    holds: bool,
    field: &'static str,
    reason: impl Into<String>,
) -> Result<(), ContractError> {
    if holds {
        Ok(())
    } else {
        Err(ContractError::Invalid {
            field,
            reason: reason.into(),
        })
    }
}

/// Whether `items` is strictly ascending by `key`, which also makes it unique.
pub(crate) fn ascending<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}

macro_rules! wire_string {
    ($(#[$doc:meta])* $name:ident, $check:expr, $expected:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = ContractError;

            fn try_from(text: String) -> Result<Self, ContractError> {
                let check: fn(&str) -> bool = $check;
                ensure(check(&text), stringify!($name), $expected)?;
                Ok(Self(text))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ContractError;

            fn try_from(text: &str) -> Result<Self, ContractError> {
                Self::try_from(text.to_string())
            }
        }

        impl $name {
            /// The validated text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

wire_string!(
    /// An opaque ID: 1 to 128 visible ASCII characters.
    Id,
    |s| (1..=MAX_ID_BYTES).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()),
    "expected 1 to 128 visible ASCII characters"
);
wire_string!(
    /// A lowercase hexadecimal SHA-256.
    Digest,
    |s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
    "expected 64 lowercase hexadecimal characters"
);
wire_string!(
    /// Text that is safe to show: 1 to 512 printable ASCII characters.
    SafeText,
    |s| (1..=MAX_TEXT_BYTES).contains(&s.len())
        && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
    "expected 1 to 512 printable ASCII characters"
);
wire_string!(
    /// Lowercase hexadecimal bytes, possibly empty.
    HexBytes,
    |s| s.len().is_multiple_of(2) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
    "expected an even number of lowercase hexadecimal characters"
);
wire_string!(
    /// A 32-byte address, blockhash or nonce value in base58, as v1 traces write addresses.
    Key32,
    |s| base58_decode_32(s).is_some(),
    "expected base58 of exactly 32 bytes"
);

impl Digest {
    /// SHA-256 of `bytes` alone, for artifact and account data.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(format!("{:x}", Sha256::digest(bytes)))
    }

    /// SHA-256 over `parts`, each preceded by its length as a big-endian u64.
    pub fn framed(parts: &[&[u8]]) -> Self {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
        Self(format!("{:x}", hasher.finalize()))
    }

    /// The digest of a record: its domain name and canonical JSON, length-framed.
    pub fn of_record<T: Serialize>(domain: &str, record: &T) -> Self {
        Self::framed(&[domain.as_bytes(), canonical_json(record).as_bytes()])
    }
}

impl SafeText {
    /// Make untrusted text safe: escape control characters, replace non-ASCII ones and truncate.
    /// It does not detect secrets, so never pass raw account data or logs.
    pub fn sanitize(text: &str) -> Self {
        let clean: String = printable(text)
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .take(MAX_TEXT_BYTES)
            .collect();
        Self(if clean.is_empty() {
            "unspecified".into()
        } else {
            clean
        })
    }
}

impl HexBytes {
    /// The bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let nibble = |c: u8| (c as char).to_digit(16).expect("validated hex") as u8;
        self.0
            .as_bytes()
            .chunks(2)
            .map(|pair| nibble(pair[0]) << 4 | nibble(pair[1]))
            .collect()
    }
}

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Local rather than the bs58 crate: a new model dependency would change every recorded lock digest.
fn base58_decode_32(text: &str) -> Option<[u8; 32]> {
    if !(32..=44).contains(&text.len()) {
        return None;
    }
    let mut out = [0u8; 32];
    for c in text.bytes() {
        let mut carry = BASE58.iter().position(|b| *b == c)? as u32;
        for byte in out.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    let ones = text.bytes().take_while(|b| *b == b'1').count();
    let zeros = out.iter().take_while(|b| **b == 0).count();
    (ones == zeros).then_some(out)
}

impl Key32 {
    /// Encode 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let mut digits: Vec<u8> = Vec::with_capacity(44);
        for byte in bytes {
            let mut carry = u32::from(byte);
            for digit in &mut digits {
                carry += u32::from(*digit) << 8;
                *digit = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let zeros = bytes.iter().take_while(|b| **b == 0).count();
        Self(
            std::iter::repeat_n('1', zeros)
                .chain(digits.iter().rev().map(|d| BASE58[*d as usize] as char))
                .collect(),
        )
    }

    /// The 32 bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        base58_decode_32(&self.0).expect("a Key32 is validated when it is made")
    }
}

macro_rules! decimal {
    ($(#[$doc:meta])* $name:ident, $int:ty) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(pub $int);

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0.to_string()
            }
        }

        impl TryFrom<String> for $name {
            type Error = ContractError;

            fn try_from(text: String) -> Result<Self, ContractError> {
                let value = text.parse::<$int>().ok().filter(|v| v.to_string() == text);
                value.map(Self).ok_or_else(|| ContractError::Invalid {
                    field: stringify!($name),
                    reason: "expected a canonical decimal string in range".into(),
                })
            }
        }
    };
}

decimal!(
    /// A `u64` written as a canonical decimal string.
    DecimalU64,
    u64
);
decimal!(
    /// A signed `i128` written as a canonical decimal string.
    DecimalI128,
    i128
);

/// Canonical JSON: sorted keys, ordered arrays, no insignificant whitespace.
pub fn canonical_json<T: Serialize>(record: &T) -> String {
    // Sorted here because serde_json's `preserve_order` can be enabled by any crate in the build.
    fn sorted(value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.into_iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
            }
            Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
            other => other,
        }
    }
    sorted(serde_json::to_value(record).expect("contract records serialize to JSON")).to_string()
}

/// JSON with duplicate keys and floats rejected.
struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Strict;
        impl<'de> Visitor<'de> for Strict {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without floats")
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(StrictJson(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(items.into())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
                let mut map = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate key {key:?}")));
                    }
                    let StrictJson(value) = access.next_value()?;
                    map.insert(key, value);
                }
                Ok(map.into())
            }
        }
        deserializer.deserialize_any(Strict).map(StrictJson)
    }
}

/// Parse one record: bound, strict JSON, schema and version, then the exact shape.
pub(crate) fn parse_strict<T: Serialize + DeserializeOwned>(
    text: &str,
    limit: usize,
    schema: &str,
    version: u16,
) -> Result<T, ContractError> {
    if text.len() > limit {
        return Err(ContractError::TooLarge {
            found: text.len(),
            limit,
        });
    }
    let malformed = |e: serde_json::Error| ContractError::Malformed(e.to_string());
    let StrictJson(value) = serde_json::from_str(text).map_err(malformed)?;
    let (Some(found), Some(found_version)) =
        (value["schema"].as_str(), value["schema_version"].as_u64())
    else {
        return Err(ContractError::Malformed(
            "schema or schema_version is missing".into(),
        ));
    };
    if found != schema || found_version != u64::from(version) {
        return Err(ContractError::UnsupportedSchema {
            schema: SafeText::sanitize(found).0,
            version: found_version,
        });
    }
    let record: T = serde_json::from_value(value.clone()).map_err(malformed)?;
    // Reused v1 types ignore unknown fields and default missing ones. The exact round trip does not.
    if serde_json::to_value(&record).map_err(malformed)? != value {
        return Err(ContractError::Malformed(
            "unknown, missing or non-canonical fields".into(),
        ));
    }
    Ok(record)
}
