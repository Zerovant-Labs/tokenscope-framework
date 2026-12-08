//! Regression corpus cases: scenarios with the outcome they must keep producing.

use serde::{Deserialize, Serialize};

use crate::{ModelError, OutcomeClass, RunRecord, SCHEMA_VERSION, Scenario};

/// The observable result a corpus case pins down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expectation {
    /// Required run classification.
    pub outcome: OutcomeClass,
    /// Sorted identifiers of invariants that must be violated (empty for non-violations).
    pub violated: Vec<String>,
}

impl Expectation {
    /// Summarize an actual run.
    pub fn from_run(run: &RunRecord) -> Self {
        let mut violated: Vec<String> = run
            .findings
            .iter()
            .map(|f| f.invariant_id.clone())
            .collect();
        violated.sort();
        violated.dedup();
        Self {
            outcome: run.outcome,
            violated,
        }
    }
}

/// Maximum length in bytes of an optional `target_spec` path stored on a corpus case.
pub const MAX_TARGET_SPEC_LEN: usize = 512;

fn is_false(b: &bool) -> bool {
    !*b
}

/// A persisted regression case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCase {
    /// Persisted-format version.
    pub schema_version: u32,
    /// Case identifier (`rc_` + the scenario's content hash).
    pub id: String,
    /// Why the case exists.
    pub description: String,
    /// The scenario to replay (it names its own target).
    pub scenario: Scenario,
    /// What replay must produce.
    pub expect: Expectation,
    /// Whether this case requires the 13-invariant extended catalog on replay.
    #[serde(default, skip_serializing_if = "is_false")]
    pub extended: bool,
    /// Optional path to a `GenericBatchSpec` JSON file for non-built-in SBF targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_spec: Option<String>,
}

impl CorpusCase {
    /// Create a case; the ID is derived from the scenario.
    pub fn new(description: impl Into<String>, scenario: Scenario, expect: Expectation) -> Self {
        let id = Self::id_for(&scenario);
        Self {
            schema_version: SCHEMA_VERSION,
            id,
            description: description.into(),
            scenario,
            expect,
            extended: false,
            target_spec: None,
        }
    }

    /// Return this case with `extended` replay mode configured.
    pub fn with_extended(mut self, extended: bool) -> Self {
        self.extended = extended;
        self
    }

    /// Return this case with an associated generic SBF target spec path.
    pub fn with_target_spec(mut self, spec: impl Into<String>) -> Self {
        self.target_spec = Some(spec.into());
        self
    }

    /// Return `true` iff `id` has the canonical corpus case format `rc_<16 lowercase hex>`.
    pub fn is_valid_id(id: &str) -> bool {
        id.strip_prefix("rc_").is_some_and(|hex| {
            hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }

    /// Case ID for a scenario.
    pub fn id_for(scenario: &Scenario) -> String {
        format!("rc_{}", &scenario.id()[3..])
    }

    /// Validate version, scenario, optional target spec path, and ID consistency.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ModelError::UnsupportedSchema {
                found: self.schema_version,
                supported: SCHEMA_VERSION,
            });
        }
        if !Self::is_valid_id(&self.id) {
            return Err(ModelError::Malformed(
                "corpus case id must be `rc_` followed by 16 lowercase hex digits".into(),
            ));
        }
        self.scenario.validate()?;
        if self.id != Self::id_for(&self.scenario) {
            return Err(ModelError::Malformed(
                "corpus case id does not match its scenario".into(),
            ));
        }
        if let Some(spec) = &self.target_spec
            && (spec.trim().is_empty() || spec.len() > MAX_TARGET_SPEC_LEN || spec.contains('\0'))
        {
            return Err(ModelError::Malformed(
                "corpus case target_spec must be non-empty, <= 512 bytes, and contain no NUL"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Parse and validate from JSON.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        let c: CorpusCase =
            serde_json::from_str(input).map_err(|e| ModelError::Malformed(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    /// Serialize to pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("corpus case serialization is infallible")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, MintSpec};

    fn case() -> CorpusCase {
        let scenario = Scenario {
            schema_version: SCHEMA_VERSION,
            name: "n".into(),
            seed: 0,
            target: "t".into(),
            mint: MintSpec {
                decimals: 0,
                transfer_fee: None,
            },
            initial_balance: 1,
            extensions: vec![],
            actions: vec![Action::Deposit { amount: 1 }],
        };
        CorpusCase::new(
            "d",
            scenario,
            Expectation {
                outcome: OutcomeClass::Pass,
                violated: vec![],
            },
        )
    }

    #[test]
    fn round_trip_and_id_check() {
        let c = case();
        assert_eq!(CorpusCase::from_json(&c.to_json()).unwrap(), c);
        assert!(c.id.starts_with("rc_"));
        let mut t = c.clone();
        t.id = "rc_0000000000000000".into();
        assert!(matches!(t.validate(), Err(ModelError::Malformed(_))));
        let mut v = c;
        v.schema_version = 7;
        assert!(matches!(
            v.validate(),
            Err(ModelError::UnsupportedSchema { found: 7, .. })
        ));
    }

    #[test]
    fn expectation_from_run_sorts_and_dedups() {
        let c = case();
        let run = RunRecord {
            scenario_id: c.scenario.id(),
            scenario: c.scenario,
            outcome: OutcomeClass::Pass,
            setup_error: None,
            trace: None,
            findings: vec![],
        };
        assert_eq!(
            Expectation::from_run(&run),
            Expectation {
                outcome: OutcomeClass::Pass,
                violated: vec![]
            }
        );
    }

    #[test]
    fn valid_id_rejects_traversal_and_malformed_ids() {
        assert!(CorpusCase::is_valid_id("rc_0123456789abcdef"));
        assert!(!CorpusCase::is_valid_id("rc_0123456789ABCDEF"));
        assert!(!CorpusCase::is_valid_id("rc_nope"));
        assert!(!CorpusCase::is_valid_id("sc_0123456789abcdef"));
        assert!(!CorpusCase::is_valid_id("../rc_0123456789abcdef"));
        assert!(!CorpusCase::is_valid_id("rc_0123456789abcde/"));
        assert!(!CorpusCase::is_valid_id(""));
    }

    #[test]
    fn optional_extended_and_target_spec_round_trip_and_omit_defaults() {
        let base = case();
        let base_json = base.to_json();
        assert!(!base_json.contains("\"extended\""));
        assert!(!base_json.contains("\"target_spec\""));
        assert_eq!(CorpusCase::from_json(&base_json).unwrap(), base);

        let enriched = base
            .clone()
            .with_extended(true)
            .with_target_spec("specs/custom.json");
        assert_eq!(enriched.id, base.id);
        let enriched_json = enriched.to_json();
        assert!(enriched_json.contains("\"extended\": true"));
        assert!(enriched_json.contains("\"target_spec\": \"specs/custom.json\""));
        assert_eq!(CorpusCase::from_json(&enriched_json).unwrap(), enriched);

        let mut bad_empty = base.clone().with_target_spec("   ");
        assert!(matches!(
            bad_empty.validate(),
            Err(ModelError::Malformed(_))
        ));
        bad_empty.target_spec = Some("bad\0path.json".into());
        assert!(matches!(
            bad_empty.validate(),
            Err(ModelError::Malformed(_))
        ));
        bad_empty.target_spec = Some("a".repeat(MAX_TARGET_SPEC_LEN + 1));
        assert!(matches!(
            bad_empty.validate(),
            Err(ModelError::Malformed(_))
        ));
    }
}
