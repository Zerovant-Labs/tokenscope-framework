//! PROFILE-1 v1 declarations and scoped compatibility dispositions.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{ModelError, ObservationModel, evidence_view::Evidence};

/// Version of the PROFILE-1 document format.
pub const PROFILE_VERSION: u32 = 1;

/// Stable identity of a versioned declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedId {
    /// Exact case-sensitive identifier.
    pub id: String,
    /// Immutable revision within the issuing namespace.
    pub version: String,
}

/// A target and the program binary to which a profile applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTarget {
    /// Framework target identifier.
    pub target_id: String,
    /// Program identifier used in execution provenance.
    pub program_id: String,
    /// Lowercase SHA-256 of the program ELF.
    pub elf_sha256: String,
}

/// Runtime under which the required properties are assessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRuntime {
    /// Runtime or executor name.
    pub name: String,
    /// Runtime version or immutable revision.
    pub version: String,
    /// Lowercase SHA-256 of the runtime dependency lockfile.
    pub dependency_lock_sha256: String,
}

/// Reference to a declared issuer policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerPolicyRef {
    /// Identity of the issuer's declaration.
    pub declaration: VersionedId,
    /// Lowercase SHA-256 of the exact declared policy bytes.
    pub sha256: String,
}

/// Positions eligible for compatibility evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProfileScope {
    /// A set of saved campaign scenarios, with a single observation contract.
    Campaign {
        /// Observation contract used to measure the required properties.
        observation_model: ObservationModel,
        /// In-scope scenario identifiers.
        scenario_ids: Vec<String>,
    },
    /// Calls from an immutable saved batch input.
    Batch {
        /// Lowercase SHA-256 of the saved batch spec bytes.
        spec_sha256: String,
    },
}

/// Explicit restriction on the scope of a compatibility claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileExclusion {
    /// Capability or condition outside the scope.
    pub subject: String,
    /// Reason this restriction applies.
    pub reason: String,
}

/// A half-open validity interval in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileValidity {
    /// Inclusive start.
    pub not_before: u64,
    /// Exclusive expiry.
    pub expires_at: u64,
}

/// Distinct producers of PROPERTY-1 evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyProducer {
    /// Campaign invariant registry.
    CampaignRegistry,
    /// Declared batch checks.
    BatchCheck,
}

/// Exact immutable PROPERTY-1 definition identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyIdentity {
    /// Producer namespace.
    pub producer_namespace: PropertyProducer,
    /// Exact producer-local property ID.
    pub property_id: String,
    /// Version qualified by the issuing catalog or spec.
    pub definition_version: String,
}

/// A profile requirement within its declared scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRequirement {
    /// Required property definition.
    pub property: PropertyIdentity,
    /// Zero-based positions in each in-scope campaign trace or in the saved batch.
    pub positions: Vec<u32>,
    /// Whether evidenced step inapplicability accounts for a required position.
    pub allow_inapplicable: bool,
}

/// Identifies a PROFILE-1 declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileArtifactKind {
    /// A compatibility profile declaration.
    CompatibilityProfile,
}

/// Versioned PROFILE-1 declaration. Reading a declaration validates its shape
/// and identity fields. The disposition belongs to a separate assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityProfile {
    /// Artifact discriminator.
    pub kind: ProfileArtifactKind,
    /// Profile wire schema version, independent of the declaration revision.
    pub schema_version: u32,
    /// Profile ID and version.
    pub profile: VersionedId,
    /// Expected target and binary.
    pub target: ProfileTarget,
    /// Expected runtime.
    pub runtime: ProfileRuntime,
    /// Exact issuer policy declaration.
    pub issuer_policy: IssuerPolicyRef,
    /// Explicit assessment scope.
    pub scope: ProfileScope,
    /// Restrictions disclosed alongside a supported assessment.
    pub exclusions: Vec<ProfileExclusion>,
    /// Time interval in which an assessment can apply.
    pub validity: ProfileValidity,
    /// Required PROPERTY-1 identities and evaluation positions.
    pub required_properties: Vec<ProfileRequirement>,
}

impl CompatibilityProfile {
    /// Read the discriminator and schema version before validating a v1 profile.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        #[derive(Deserialize)]
        struct Header {
            kind: ProfileArtifactKind,
            schema_version: u32,
        }
        let header: Header = serde_json::from_str(input).map_err(malformed)?;
        match header.kind {
            ProfileArtifactKind::CompatibilityProfile => check_version(header.schema_version)?,
        }
        let profile: Self = serde_json::from_str(input).map_err(malformed)?;
        profile.validate()?;
        Ok(profile)
    }

    /// Validate an in-memory profile declaration.
    pub fn validate(&self) -> Result<(), ModelError> {
        check_version(self.schema_version)?;
        if [
            &self.profile.id,
            &self.profile.version,
            &self.target.target_id,
            &self.target.program_id,
            &self.runtime.name,
            &self.runtime.version,
            &self.issuer_policy.declaration.id,
            &self.issuer_policy.declaration.version,
        ]
        .iter()
        .any(|value| value.trim().is_empty())
        {
            return invalid(
                "profile, target, runtime and issuer policy identity must be specified",
            );
        }
        if [
            &self.target.elf_sha256,
            &self.runtime.dependency_lock_sha256,
            &self.issuer_policy.sha256,
        ]
        .iter()
        .any(|digest| !is_sha256(digest))
        {
            return invalid("target, runtime and issuer policy digests must be lowercase SHA-256");
        }
        if self.validity.not_before >= self.validity.expires_at {
            return invalid("profile validity must have an expiry after its start");
        }
        let producer = match &self.scope {
            ProfileScope::Campaign { scenario_ids, .. } => {
                if scenario_ids.is_empty()
                    || scenario_ids.iter().any(|id| id.trim().is_empty())
                    || !unique(scenario_ids)
                {
                    return invalid("campaign scope must contain distinct scenario IDs");
                }
                PropertyProducer::CampaignRegistry
            }
            ProfileScope::Batch { spec_sha256 } => {
                if !is_sha256(spec_sha256) {
                    return invalid(
                        "batch scope must identify the saved spec by lowercase SHA-256",
                    );
                }
                PropertyProducer::BatchCheck
            }
        };
        let mut subjects = BTreeSet::new();
        for exclusion in &self.exclusions {
            if exclusion.subject.trim().is_empty()
                || exclusion.reason.trim().is_empty()
                || !subjects.insert(&exclusion.subject)
            {
                return invalid("profile exclusions need distinct subjects and a reason");
            }
        }
        let mut identities = BTreeSet::new();
        if self.required_properties.is_empty() {
            return invalid("profile must declare required properties");
        }
        for requirement in &self.required_properties {
            let property = &requirement.property;
            if property.producer_namespace != producer
                || property.property_id.trim().is_empty()
                || property.definition_version.trim().is_empty()
                || !identities.insert(property)
                || requirement.positions.is_empty()
                || !unique(&requirement.positions)
            {
                return invalid(
                    "requirements need distinct versioned identities in scope and distinct positions",
                );
            }
        }
        Ok(())
    }

    /// Interpret a producer's scoped required-property result. The caller
    /// supplies observed context and vetted evidence for this exact declaration.
    pub fn assess(
        &self,
        observed: &ObservedProfileContext,
        evidence: Evidence<ProfileEvidence>,
        assessed_at: u64,
    ) -> Result<ProfileAssessment, ModelError> {
        self.validate()?;
        let scope = ProfileScopeChecks {
            target: scope_check(&observed.target, &self.target, PartialEq::eq),
            runtime: scope_check(&observed.runtime, &self.runtime, PartialEq::eq),
            issuer_policy: scope_check(&observed.issuer_policy, &self.issuer_policy, PartialEq::eq),
            scope: scope_check(&observed.scope, &self.scope, scopes_match),
        };
        let (disposition, reason) =
            if !(self.validity.not_before..self.validity.expires_at).contains(&assessed_at) {
                (
                    CompatibilityDisposition::Inconclusive,
                    AssessmentReason::OutsideValidity,
                )
            } else if !scope.matches() {
                (
                    CompatibilityDisposition::Inconclusive,
                    AssessmentReason::ScopeUnresolved,
                )
            } else {
                match evidence.value() {
                    Some(ProfileEvidence::Satisfied) => {
                        let disposition = if self.exclusions.is_empty() {
                            CompatibilityDisposition::Verified
                        } else {
                            CompatibilityDisposition::Restricted
                        };
                        (disposition, AssessmentReason::RequiredPropertiesHeld)
                    }
                    Some(ProfileEvidence::Violated) => (
                        CompatibilityDisposition::Failed,
                        AssessmentReason::RequiredPropertyViolated,
                    ),
                    Some(ProfileEvidence::Unsupported) => (
                        CompatibilityDisposition::Unsupported,
                        AssessmentReason::DeclaredUnsupported,
                    ),
                    Some(ProfileEvidence::Untested) => (
                        CompatibilityDisposition::Untested,
                        AssessmentReason::NoAssessmentAttempted,
                    ),
                    Some(ProfileEvidence::NoApplicableVerdicts) => (
                        CompatibilityDisposition::Inconclusive,
                        AssessmentReason::NoApplicableVerdicts,
                    ),
                    Some(ProfileEvidence::Incomplete) | None => (
                        CompatibilityDisposition::Inconclusive,
                        AssessmentReason::EvidenceIncomplete,
                    ),
                }
            };
        Ok(ProfileAssessment {
            profile: self.profile.clone(),
            assessed_at,
            disposition,
            reason,
            scope,
            evidence,
        })
    }
}

fn malformed(error: serde_json::Error) -> ModelError {
    ModelError::Malformed(error.to_string())
}

fn check_version(found: u32) -> Result<(), ModelError> {
    if found == PROFILE_VERSION {
        Ok(())
    } else {
        Err(ModelError::UnsupportedSchema {
            found,
            supported: PROFILE_VERSION,
        })
    }
}

fn invalid<T>(message: &str) -> Result<T, ModelError> {
    Err(ModelError::Malformed(message.into()))
}

fn unique<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn scopes_match(observed: &ProfileScope, expected: &ProfileScope) -> bool {
    match (observed, expected) {
        (
            ProfileScope::Campaign {
                observation_model: observed_model,
                scenario_ids: observed_ids,
            },
            ProfileScope::Campaign {
                observation_model: expected_model,
                scenario_ids: expected_ids,
            },
        ) => {
            observed_model == expected_model
                && unique(observed_ids)
                && observed_ids.iter().collect::<BTreeSet<_>>()
                    == expected_ids.iter().collect::<BTreeSet<_>>()
        }
        _ => observed == expected,
    }
}

/// Observed scope facts, independent of the declaration supplied for assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProfileContext {
    /// Observed target and program binary.
    pub target: Evidence<ProfileTarget>,
    /// Observed runtime identity.
    pub runtime: Evidence<ProfileRuntime>,
    /// Issuer policy independently bound to the observed run.
    pub issuer_policy: Evidence<IssuerPolicyRef>,
    /// Scope supported by the evidence producer.
    pub scope: Evidence<ProfileScope>,
}

/// Compatibility result within the evaluated profile's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityDisposition {
    /// Matched, current scope with affirmative required evidence.
    Verified,
    /// Affirmative evidence limited by explicit profile exclusions.
    Restricted,
    /// A producer explicitly reported that the scoped operation is unsupported.
    Unsupported,
    /// A producer established that this supported scope has yet to be assessed.
    Untested,
    /// Scope or evidence cannot support a determination.
    Inconclusive,
    /// A supported required position was violated.
    Failed,
}

/// Summary supplied by a scoped evidence producer. Satisfied requires complete
/// required positions with at least one applicable held verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileEvidence {
    /// All applicable requirements held and every exclusion is justified.
    Satisfied,
    /// At least one required applicable position was violated.
    Violated,
    /// A required position or definition is unresolved.
    Incomplete,
    /// Every position is accounted for and none is applicable.
    NoApplicableVerdicts,
    /// The producer explicitly recorded lack of support.
    Unsupported,
    /// The producer explicitly recorded an untested scope.
    Untested,
}

/// How one observed scope field matched the declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeCheck {
    /// The observed value matches the declaration.
    Matched,
    /// The recorded value differs from the declaration.
    Mismatched,
    /// The producer established the value is absent.
    Absent,
    /// A required record is missing.
    Missing,
    /// The value is unknown.
    Unknown,
    /// The value is withheld.
    Redacted,
    /// There is no usable observation.
    Unavailable,
}

fn scope_check<T>(
    observed: &Evidence<T>,
    expected: &T,
    matches: impl Fn(&T, &T) -> bool,
) -> ScopeCheck {
    match observed {
        Evidence::Observed { value } if matches(value, expected) => ScopeCheck::Matched,
        Evidence::Observed { .. } => ScopeCheck::Mismatched,
        Evidence::Absent => ScopeCheck::Absent,
        Evidence::Missing => ScopeCheck::Missing,
        Evidence::Unknown => ScopeCheck::Unknown,
        Evidence::Redacted => ScopeCheck::Redacted,
        Evidence::Unavailable => ScopeCheck::Unavailable,
    }
}

/// Independent identity and scope comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileScopeChecks {
    /// Target and binary comparison.
    pub target: ScopeCheck,
    /// Runtime comparison.
    pub runtime: ScopeCheck,
    /// Issuer policy comparison.
    pub issuer_policy: ScopeCheck,
    /// Observation scope comparison.
    pub scope: ScopeCheck,
}

impl ProfileScopeChecks {
    /// Whether the complete context matches the declaration.
    pub fn matches(self) -> bool {
        [self.target, self.runtime, self.issuer_policy, self.scope]
            .into_iter()
            .all(|check| check == ScopeCheck::Matched)
    }
}

/// Reason behind the scoped disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentReason {
    /// Assessment time is outside the validity interval.
    OutsideValidity,
    /// Context is unavailable or differs from the profile.
    ScopeUnresolved,
    /// Required evidence is incomplete or unavailable.
    EvidenceIncomplete,
    /// No applicable required position had a verdict.
    NoApplicableVerdicts,
    /// Supported required evidence held.
    RequiredPropertiesHeld,
    /// A required property was violated.
    RequiredPropertyViolated,
    /// Producer explicitly reported lack of support.
    DeclaredUnsupported,
    /// Producer explicitly reported no assessment.
    NoAssessmentAttempted,
}

/// Result against a specific saved profile revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAssessment {
    /// Assessed declaration identity.
    pub profile: VersionedId,
    /// Unix seconds supplied by the caller.
    pub assessed_at: u64,
    /// Scoped disposition.
    pub disposition: CompatibilityDisposition,
    /// Explanation for this disposition.
    pub reason: AssessmentReason,
    /// Context comparisons, preserving unavailable values.
    pub scope: ProfileScopeChecks,
    /// Vetted evidence supplied for the declared scope.
    pub evidence: Evidence<ProfileEvidence>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> CompatibilityProfile {
        CompatibilityProfile {
            kind: ProfileArtifactKind::CompatibilityProfile,
            schema_version: PROFILE_VERSION,
            profile: VersionedId {
                id: "synthetic-profile".into(),
                version: "1".into(),
            },
            target: ProfileTarget {
                target_id: "synthetic-target".into(),
                program_id: "synthetic-program".into(),
                elf_sha256: "a".repeat(64),
            },
            runtime: ProfileRuntime {
                name: "synthetic-runtime".into(),
                version: "runtime-1".into(),
                dependency_lock_sha256: "b".repeat(64),
            },
            issuer_policy: IssuerPolicyRef {
                declaration: VersionedId {
                    id: "synthetic-policy".into(),
                    version: "policy-1".into(),
                },
                sha256: "c".repeat(64),
            },
            scope: ProfileScope::Campaign {
                observation_model: ObservationModel::Generic,
                scenario_ids: vec!["sc_first".into(), "sc_second".into()],
            },
            exclusions: vec![],
            validity: ProfileValidity {
                not_before: 100,
                expires_at: 200,
            },
            required_properties: vec![ProfileRequirement {
                property: PropertyIdentity {
                    producer_namespace: PropertyProducer::CampaignRegistry,
                    property_id: "TEST-001".into(),
                    definition_version: "synthetic-catalog/1".into(),
                },
                positions: vec![0, 2],
                allow_inapplicable: false,
            }],
        }
    }

    fn context(profile: &CompatibilityProfile) -> ObservedProfileContext {
        ObservedProfileContext {
            target: Evidence::observed(profile.target.clone()),
            runtime: Evidence::observed(profile.runtime.clone()),
            issuer_policy: Evidence::observed(profile.issuer_policy.clone()),
            scope: Evidence::observed(profile.scope.clone()),
        }
    }

    #[test]
    fn versioned_profile_checks_kind_and_schema_before_payload() {
        let profile = profile();
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(CompatibilityProfile::from_json(&json).unwrap(), profile);
        assert!(matches!(
            CompatibilityProfile::from_json(
                r#"{"kind":"compatibility_profile","schema_version":2}"#
            ),
            Err(ModelError::UnsupportedSchema {
                found: 2,
                supported: 1
            })
        ));
        assert!(
            CompatibilityProfile::from_json(r#"{"kind":"report","schema_version":1}"#).is_err()
        );
    }

    #[test]
    fn malformed_profiles_reject_ambiguous_positions_and_producer_namespaces() {
        let mut profile = profile();
        profile.required_properties[0].positions.push(0);
        assert!(profile.validate().is_err());
        profile.required_properties[0].positions.pop();
        profile.required_properties[0].property.producer_namespace = PropertyProducer::BatchCheck;
        assert!(profile.validate().is_err());
        profile.scope = ProfileScope::Batch {
            spec_sha256: "d".repeat(64),
        };
        assert!(profile.validate().is_ok());
        profile.validity.expires_at = 100;
        assert!(profile.validate().is_err());
    }

    #[test]
    fn dispositions_require_current_matching_context_and_affirmative_evidence() {
        let mut profile = profile();
        let mut observed = context(&profile);
        if let Evidence::Observed {
            value: ProfileScope::Campaign { scenario_ids, .. },
        } = &mut observed.scope
        {
            scenario_ids.reverse();
        }
        for (evidence, disposition) in [
            (
                Evidence::observed(ProfileEvidence::Satisfied),
                CompatibilityDisposition::Verified,
            ),
            (
                Evidence::observed(ProfileEvidence::Violated),
                CompatibilityDisposition::Failed,
            ),
            (
                Evidence::observed(ProfileEvidence::Unsupported),
                CompatibilityDisposition::Unsupported,
            ),
            (
                Evidence::observed(ProfileEvidence::Untested),
                CompatibilityDisposition::Untested,
            ),
            (
                Evidence::observed(ProfileEvidence::NoApplicableVerdicts),
                CompatibilityDisposition::Inconclusive,
            ),
            (
                Evidence::Unavailable,
                CompatibilityDisposition::Inconclusive,
            ),
        ] {
            let assessment = profile.assess(&observed, evidence.clone(), 100).unwrap();
            assert_eq!(assessment.disposition, disposition);
            assert_eq!(assessment.evidence, evidence);
        }
        profile.exclusions.push(ProfileExclusion {
            subject: "batch transfers".into(),
            reason: "scope is single transfers".into(),
        });
        let evidence = Evidence::observed(ProfileEvidence::Satisfied);
        assert_eq!(
            profile
                .assess(&observed, evidence.clone(), 199)
                .unwrap()
                .disposition,
            CompatibilityDisposition::Restricted
        );
        assert_eq!(
            profile
                .assess(&observed, evidence.clone(), 200)
                .unwrap()
                .reason,
            AssessmentReason::OutsideValidity
        );
        observed.runtime = Evidence::Unavailable;
        let assessment = profile.assess(&observed, evidence.clone(), 100).unwrap();
        assert_eq!(
            assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
        assert_eq!(assessment.scope.runtime, ScopeCheck::Unavailable);
        observed.runtime = Evidence::observed(ProfileRuntime {
            version: "other".into(),
            ..profile.runtime.clone()
        });
        let assessment = profile.assess(&observed, evidence, 100).unwrap();
        assert_eq!(assessment.scope.runtime, ScopeCheck::Mismatched);
        assert_eq!(
            assessment.disposition,
            CompatibilityDisposition::Inconclusive
        );
    }
}
