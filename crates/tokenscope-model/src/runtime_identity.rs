//! Versioned runtime identity and the outcomes expected on each runtime.
//!
//! An expected outcome is recorded for one runtime identity and one case. It is never inherited by
//! another runtime: a lookup for an identity that has no record answers "not recorded" and names
//! what differs from the nearest recorded identity, and never answers "same as the recorded one".
//! Identity equality needs every field to be equal and known. The framework records what was
//! measured; it does not predict another runtime.

use serde::{Deserialize, Serialize};

use crate::trace::RuntimeEnvironment;

/// Version of the serialized identity and expectation records.
pub const RUNTIME_IDENTITY_VERSION: u32 = 1;

/// A runtime's identity. Features are sorted and unique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeIdentity {
    /// Version of this structure.
    pub schema_version: u32,
    /// Runtime name.
    pub name: String,
    /// Immutable runtime version.
    pub version: String,
    /// Sorted feature or component identifiers. An empty list is a recorded empty set.
    pub features: Vec<String>,
    /// SHA-256 of the dependency lock the runtime was built with, when recorded.
    pub lock_sha256: Option<String>,
}

/// Why an identity is not usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Name, version or a feature is empty.
    Empty(&'static str),
    /// The lock digest is not a lowercase 64-character SHA-256.
    BadLockDigest,
}

impl RuntimeIdentity {
    /// A validated identity. Features are sorted and de-duplicated.
    pub fn new(
        name: &str,
        version: &str,
        features: &[&str],
        lock_sha256: Option<&str>,
    ) -> Result<Self, IdentityError> {
        if name.trim().is_empty() {
            return Err(IdentityError::Empty("name"));
        }
        if version.trim().is_empty() {
            return Err(IdentityError::Empty("version"));
        }
        if features.iter().any(|f| f.trim().is_empty()) {
            return Err(IdentityError::Empty("feature"));
        }
        if lock_sha256.is_some_and(|d| {
            d.len() != 64
                || !d
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err(IdentityError::BadLockDigest);
        }
        let mut features: Vec<String> = features.iter().map(|f| (*f).to_string()).collect();
        features.sort();
        features.dedup();
        Ok(Self {
            schema_version: RUNTIME_IDENTITY_VERSION,
            name: name.into(),
            version: version.into(),
            features,
            lock_sha256: lock_sha256.map(str::to_string),
        })
    }

    /// The identity of a trace's observed runtime and its recorded lock digest.
    pub fn from_environment(
        environment: &RuntimeEnvironment,
        lock_sha256: Option<&str>,
    ) -> Result<Self, IdentityError> {
        let features: Vec<&str> = environment.features.iter().map(String::as_str).collect();
        Self::new(
            &environment.name,
            &environment.version,
            &features,
            lock_sha256,
        )
    }

    /// A stable single-line key: `name@version[+feature,...]#lock`.
    pub fn key(&self) -> String {
        format!(
            "{}@{}[{}]#{}",
            self.name,
            self.version,
            self.features.join(","),
            self.lock_sha256.as_deref().unwrap_or("unrecorded")
        )
    }

    /// The fields that differ from `other`. Empty means identical. An unrecorded lock digest on
    /// either side counts as different, because it cannot establish equality.
    pub fn differences(&self, other: &Self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.name != other.name {
            out.push("name");
        }
        if self.version != other.version {
            out.push("version");
        }
        if self.features != other.features {
            out.push("features");
        }
        if self.lock_sha256.is_none() || self.lock_sha256 != other.lock_sha256 {
            out.push("lock");
        }
        out
    }
}

/// One outcome recorded for a case on a runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExpectation {
    /// The runtime it was recorded on.
    pub runtime: RuntimeIdentity,
    /// The case (a corpus control or scenario ID).
    pub case: String,
    /// The recorded outcome label, for example `pass` or `invariant_violation`.
    pub outcome: String,
}

/// A set of recorded expectations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeExpectations {
    /// Version of this structure.
    pub schema_version: u32,
    /// What the records are and are not.
    pub note: String,
    /// Recorded outcomes.
    pub entries: Vec<RuntimeExpectation>,
}

/// What a lookup established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<'a> {
    /// An outcome was recorded for exactly this runtime and case.
    Recorded(&'a str),
    /// The case has records, but none for this runtime. Lists the differences from each recorded
    /// runtime, so the absence is explained and not read as agreement.
    NotRecordedForRuntime {
        /// Recorded runtime keys and the fields that differ from the asked identity.
        recorded: Vec<(String, Vec<&'static str>)>,
    },
    /// No runtime has a record for this case.
    NotRecordedForCase,
}

/// A comparison of an observed outcome with the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Observed equals the recorded outcome for this runtime.
    Agrees,
    /// Observed differs from the recorded outcome for this runtime.
    Disagrees {
        /// The recorded outcome.
        expected: String,
    },
    /// Nothing is recorded for this runtime and case, so nothing is established.
    NotRecorded,
}

/// Whether a record made for `entry` applies to `asked`. Name, version and features must be equal.
/// A record with a lock digest applies only to that lock. A record with no lock digest was made
/// explicitly without lock scope and applies to any lock of the same name, version and features.
fn applies(entry: &RuntimeIdentity, asked: &RuntimeIdentity) -> bool {
    entry.name == asked.name
        && entry.version == asked.version
        && entry.features == asked.features
        && (entry.lock_sha256.is_none() || entry.lock_sha256 == asked.lock_sha256)
}

impl RuntimeExpectations {
    /// Parse the serialized form.
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Look up the outcome recorded for exactly `runtime` and `case`.
    pub fn lookup(&self, runtime: &RuntimeIdentity, case: &str) -> Lookup<'_> {
        let for_case: Vec<&RuntimeExpectation> =
            self.entries.iter().filter(|e| e.case == case).collect();
        if for_case.is_empty() {
            return Lookup::NotRecordedForCase;
        }
        if let Some(entry) = for_case.iter().find(|e| applies(&e.runtime, runtime)) {
            return Lookup::Recorded(&entry.outcome);
        }
        Lookup::NotRecordedForRuntime {
            recorded: for_case
                .iter()
                .map(|e| (e.runtime.key(), e.runtime.differences(runtime)))
                .collect(),
        }
    }

    /// Compare an observed outcome with the record for this runtime.
    pub fn check(&self, runtime: &RuntimeIdentity, case: &str, observed: &str) -> Verdict {
        match self.lookup(runtime, case) {
            Lookup::Recorded(expected) if expected == observed => Verdict::Agrees,
            Lookup::Recorded(expected) => Verdict::Disagrees {
                expected: expected.into(),
            },
            _ => Verdict::NotRecorded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK_A: &str = "c61b81beb96f0809336b50bf4fd9b6c3238ea6c5bf13df22ed85c47d7e652e69";
    const LOCK_B: &str = "a65f3a26551010e64c77951fcdd4529649984a806ff298351c8e4ebfd01a02d4";

    fn id(version: &str, lock: Option<&str>) -> RuntimeIdentity {
        RuntimeIdentity::new("mollusk-svm", version, &["z", "a", "a"], lock).unwrap()
    }

    fn expectations() -> RuntimeExpectations {
        RuntimeExpectations {
            schema_version: RUNTIME_IDENTITY_VERSION,
            note: "synthetic".into(),
            entries: vec![
                RuntimeExpectation {
                    runtime: id("0.16.2", Some(LOCK_A)),
                    case: "vulnerable".into(),
                    outcome: "invariant_violation".into(),
                },
                RuntimeExpectation {
                    runtime: id("0.17.0", Some(LOCK_A)),
                    case: "vulnerable".into(),
                    outcome: "pass".into(),
                },
            ],
        }
    }

    #[test]
    fn identity_is_validated_sorted_and_keyed() {
        assert_eq!(id("1", None).features, vec!["a", "z"]);
        assert_eq!(
            id("1", Some(LOCK_A)).key(),
            format!("mollusk-svm@1[a,z]#{LOCK_A}")
        );
        assert!(RuntimeIdentity::new("", "1", &[], None).is_err());
        assert!(RuntimeIdentity::new("n", "1", &[" "], None).is_err());
        assert_eq!(
            RuntimeIdentity::new("n", "1", &[], Some("ABC")),
            Err(IdentityError::BadLockDigest)
        );
    }

    #[test]
    fn an_outcome_is_recorded_per_runtime_and_never_inherited() {
        let book = expectations();
        assert_eq!(
            book.lookup(&id("0.16.2", Some(LOCK_A)), "vulnerable"),
            Lookup::Recorded("invariant_violation")
        );
        assert_eq!(
            book.lookup(&id("0.17.0", Some(LOCK_A)), "vulnerable"),
            Lookup::Recorded("pass")
        );
        // A third version: nothing is recorded, and it is told what differs.
        match book.lookup(&id("0.18.0", Some(LOCK_A)), "vulnerable") {
            Lookup::NotRecordedForRuntime { recorded } => {
                assert_eq!(recorded.len(), 2);
                assert!(recorded.iter().all(|(_, diff)| diff == &["version"]));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            book.lookup(&id("0.16.2", Some(LOCK_A)), "other"),
            Lookup::NotRecordedForCase
        );
    }

    #[test]
    fn an_unrecorded_or_different_lock_cannot_establish_the_same_runtime() {
        let book = expectations();
        assert!(matches!(
            book.lookup(&id("0.16.2", None), "vulnerable"),
            Lookup::NotRecordedForRuntime { .. }
        ));
        assert!(matches!(
            book.lookup(&id("0.16.2", Some(LOCK_B)), "vulnerable"),
            Lookup::NotRecordedForRuntime { .. }
        ));
        assert_eq!(id("1", None).differences(&id("1", None)), vec!["lock"]);
    }

    #[test]
    fn a_record_without_a_lock_scope_applies_to_any_lock_of_the_same_runtime_only() {
        let book = RuntimeExpectations {
            schema_version: RUNTIME_IDENTITY_VERSION,
            note: "synthetic".into(),
            entries: vec![RuntimeExpectation {
                runtime: id("0.16.2", None),
                case: "c".into(),
                outcome: "pass".into(),
            }],
        };
        assert_eq!(
            book.lookup(&id("0.16.2", Some(LOCK_B)), "c"),
            Lookup::Recorded("pass")
        );
        assert_eq!(
            book.lookup(&id("0.16.2", None), "c"),
            Lookup::Recorded("pass")
        );
        assert!(matches!(
            book.lookup(&id("0.16.3", Some(LOCK_B)), "c"),
            Lookup::NotRecordedForRuntime { .. }
        ));
    }

    #[test]
    fn a_verdict_separates_agreement_disagreement_and_nothing_recorded() {
        let book = expectations();
        let pinned = id("0.16.2", Some(LOCK_A));
        assert_eq!(
            book.check(&pinned, "vulnerable", "invariant_violation"),
            Verdict::Agrees
        );
        assert_eq!(
            book.check(&pinned, "vulnerable", "pass"),
            Verdict::Disagrees {
                expected: "invariant_violation".into()
            }
        );
        assert_eq!(
            book.check(&id("9", Some(LOCK_A)), "vulnerable", "pass"),
            Verdict::NotRecorded
        );
    }

    #[test]
    fn a_runtime_environment_becomes_an_identity() {
        let environment = RuntimeEnvironment {
            name: "mollusk-svm".into(),
            version: "0.16.2".into(),
            features: vec!["b".into(), "a".into()],
            max_step_compute_units: crate::evidence_view::Evidence::Unknown,
        };
        let identity = RuntimeIdentity::from_environment(&environment, Some(LOCK_A)).unwrap();
        assert_eq!(identity.features, vec!["a", "b"]);
        let json = serde_json::to_string(&expectations()).unwrap();
        assert_eq!(
            RuntimeExpectations::from_json(&json).unwrap(),
            expectations()
        );
    }
}
