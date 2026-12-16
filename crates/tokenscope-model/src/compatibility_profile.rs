//! PROFILE-1 v1 declarations and scoped compatibility dispositions.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{ModelError, ObservationModel, evidence_view::Evidence, trace::evidence_sha256};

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

/// Identity of the exact bytes a declaration was read from. Only
/// [`CompatibilityProfile::from_json`] sets it. It does not take part in equality.
#[derive(Debug, Clone, Default)]
pub struct DeclarationSource(Option<SourceDigests>);

#[derive(Debug, Clone)]
struct SourceDigests {
    bytes: String,
    content: String,
}

impl PartialEq for DeclarationSource {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DeclarationSource {}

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
    /// Source identity, never serialized. Use `Default::default()` when building a value.
    #[serde(skip)]
    pub source: DeclarationSource,
}

impl CompatibilityProfile {
    /// SHA-256 of the exact bytes this declaration was read from. `None` when the value was
    /// built or deserialized some other way, or changed after it was read.
    pub fn declaration_sha256(&self) -> Option<&str> {
        let source = self.source.0.as_ref()?;
        (self.content_sha256()? == source.content).then_some(source.bytes.as_str())
    }

    fn content_sha256(&self) -> Option<String> {
        serde_json::to_vec(self)
            .ok()
            .map(|bytes| evidence_sha256(&bytes))
    }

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
        let mut profile: Self = serde_json::from_str(input).map_err(malformed)?;
        profile.validate()?;
        profile.source = DeclarationSource(profile.content_sha256().map(|content| SourceDigests {
            bytes: evidence_sha256(input.as_bytes()),
            content,
        }));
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
        validate_scope_and_requirements(&self.scope, &self.exclusions, &self.required_properties)?;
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

/// Validation shared by PROFILE-1 declarations and issuer policy profiles.
fn validate_scope_and_requirements(
    scope: &ProfileScope,
    exclusions: &[ProfileExclusion],
    required_properties: &[ProfileRequirement],
) -> Result<(), ModelError> {
    let producer = match scope {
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
                return invalid("batch scope must identify the saved spec by lowercase SHA-256");
            }
            PropertyProducer::BatchCheck
        }
    };
    let mut subjects = BTreeSet::new();
    for exclusion in exclusions {
        if exclusion.subject.trim().is_empty()
            || exclusion.reason.trim().is_empty()
            || !subjects.insert(&exclusion.subject)
        {
            return invalid("profile exclusions need distinct subjects and a reason");
        }
    }
    let mut identities = BTreeSet::new();
    if required_properties.is_empty() {
        return invalid("profile must declare required properties");
    }
    for requirement in required_properties {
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

/// Version of the issuer policy profile document format.
pub const ISSUER_POLICY_VERSION: u32 = 1;

/// Token-2022 extension names an issuer policy may mention. They match
/// `ExtensionType` in `spl-token-2022-interface` 3.1.2, excluding padding and test values.
/// Naming an extension is not a claim that it is supported.
pub const DECLARABLE_EXTENSIONS: [&str; 28] = [
    "TransferFeeConfig",
    "TransferFeeAmount",
    "MintCloseAuthority",
    "ConfidentialTransferMint",
    "ConfidentialTransferAccount",
    "DefaultAccountState",
    "ImmutableOwner",
    "MemoTransfer",
    "NonTransferable",
    "InterestBearingConfig",
    "CpiGuard",
    "PermanentDelegate",
    "NonTransferableAccount",
    "TransferHook",
    "TransferHookAccount",
    "ConfidentialTransferFeeConfig",
    "ConfidentialTransferFeeAmount",
    "MetadataPointer",
    "TokenMetadata",
    "GroupPointer",
    "TokenGroup",
    "GroupMemberPointer",
    "TokenGroupMember",
    "ConfidentialMintBurn",
    "ScaledUiAmount",
    "Pausable",
    "PausableAccount",
    "PermissionedBurn",
];

/// Extension pairs the pinned runtime rejects at mint initialization. An issuer policy
/// cannot require both members.
const REJECTED_PAIRS: [(&str, &str); 1] = [("InterestBearingConfig", "ScaledUiAmount")];

/// Identifies an issuer policy profile document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerPolicyArtifactKind {
    /// A declarative issuer policy profile.
    IssuerPolicyProfile,
}

/// What the issuer declares about one extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionStance {
    /// The issuer's mint must use the extension.
    Required,
    /// The issuer's mint may use the extension.
    Permitted,
    /// The issuer's mint must not use the extension.
    Prohibited,
}

/// One declared extension stance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredExtension {
    /// A name from [`DECLARABLE_EXTENSIONS`].
    pub extension: String,
    /// The issuer's stance.
    pub stance: ExtensionStance,
}

/// How extensions the policy does not name are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlistedExtensions {
    /// An unnamed extension is prohibited by the policy.
    Prohibited,
    /// An unnamed extension is outside the policy and no claim is made.
    OutOfScope,
}

/// A condition that must hold before an assessment of this policy applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPrerequisite {
    /// Identifier unique within the policy profile.
    pub id: String,
    /// The condition, stated so an independent party can verify it.
    pub statement: String,
}

/// A runtime name and the versions for which the policy is declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedRuntime {
    /// Runtime or executor name.
    pub name: String,
    /// Immutable versions or revisions.
    pub versions: Vec<String>,
}

/// Binaries and runtimes for which the policy profile is declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedVersions {
    /// Lowercase SHA-256 of each Token-2022 program ELF covered by the policy's inventory.
    pub program_elf_sha256: Vec<String>,
    /// Runtimes under which required checks were declared.
    pub runtimes: Vec<SupportedRuntime>,
}

/// Versioned declarative issuer policy profile. The profile states what the issuer declares
/// and which checks decide it. It is a template. [`IssuerPolicyProfile::bind`] creates the
/// PROFILE-1 declaration for one target and runtime. The dispositions stay with PROFILE-1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerPolicyProfile {
    /// Artifact discriminator.
    pub kind: IssuerPolicyArtifactKind,
    /// Wire schema version, independent of the profile revision.
    pub schema_version: u32,
    /// Policy profile ID and version.
    pub profile: VersionedId,
    /// The issuer's own policy declaration and its digest.
    pub issuer_policy: IssuerPolicyRef,
    /// Declared extension stances.
    pub declared_extensions: Vec<DeclaredExtension>,
    /// Treatment of extensions not named above.
    pub unlisted_extensions: UnlistedExtensions,
    /// Conditions to verify before assessment.
    pub prerequisites: Vec<PolicyPrerequisite>,
    /// Program binaries and runtimes covered.
    pub supported_versions: SupportedVersions,
    /// Explicit assessment scope.
    pub assessment_scope: ProfileScope,
    /// Restrictions disclosed alongside a supported assessment.
    pub exclusions: Vec<ProfileExclusion>,
    /// Time interval in which an assessment can apply.
    pub validity: ProfileValidity,
    /// Required PROPERTY-1 checks and positions.
    pub required_checks: Vec<ProfileRequirement>,
}

impl IssuerPolicyProfile {
    /// Read the discriminator and schema version before validating a v1 policy profile.
    pub fn from_json(input: &str) -> Result<Self, ModelError> {
        #[derive(Deserialize)]
        struct Header {
            kind: IssuerPolicyArtifactKind,
            schema_version: u32,
        }
        let header: Header = serde_json::from_str(input).map_err(malformed)?;
        match header.kind {
            IssuerPolicyArtifactKind::IssuerPolicyProfile => {
                if header.schema_version != ISSUER_POLICY_VERSION {
                    return Err(ModelError::UnsupportedSchema {
                        found: header.schema_version,
                        supported: ISSUER_POLICY_VERSION,
                    });
                }
            }
        }
        let profile: Self = serde_json::from_str(input).map_err(malformed)?;
        profile.validate()?;
        Ok(profile)
    }

    /// Validate an in-memory policy profile.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_version != ISSUER_POLICY_VERSION {
            return Err(ModelError::UnsupportedSchema {
                found: self.schema_version,
                supported: ISSUER_POLICY_VERSION,
            });
        }
        if [
            &self.profile.id,
            &self.profile.version,
            &self.issuer_policy.declaration.id,
            &self.issuer_policy.declaration.version,
        ]
        .iter()
        .any(|value| value.trim().is_empty())
        {
            return invalid("profile and issuer policy identity must be specified");
        }
        if !is_sha256(&self.issuer_policy.sha256) {
            return invalid("issuer policy digest must be lowercase SHA-256");
        }
        if self.validity.not_before >= self.validity.expires_at {
            return invalid("profile validity must have an expiry after its start");
        }
        self.validate_extensions()?;
        let mut prerequisites = BTreeSet::new();
        if self.prerequisites.is_empty()
            || self.prerequisites.iter().any(|item| {
                item.id.trim().is_empty()
                    || item.statement.trim().is_empty()
                    || !prerequisites.insert(&item.id)
            })
        {
            return invalid("policy profile needs distinct prerequisites with statements");
        }
        let versions = &self.supported_versions;
        let mut runtimes = BTreeSet::new();
        if versions.program_elf_sha256.is_empty()
            || !versions
                .program_elf_sha256
                .iter()
                .all(|digest| is_sha256(digest))
            || !unique(&versions.program_elf_sha256)
            || versions.runtimes.is_empty()
            || versions.runtimes.iter().any(|runtime| {
                runtime.name.trim().is_empty()
                    || runtime.versions.is_empty()
                    || runtime
                        .versions
                        .iter()
                        .any(|version| version.trim().is_empty())
                    || !unique(&runtime.versions)
                    || !runtimes.insert(&runtime.name)
            })
        {
            return invalid(
                "supported versions need distinct program digests and runtime versions",
            );
        }
        validate_scope_and_requirements(
            &self.assessment_scope,
            &self.exclusions,
            &self.required_checks,
        )
    }

    fn validate_extensions(&self) -> Result<(), ModelError> {
        let mut seen = BTreeSet::new();
        for declared in &self.declared_extensions {
            if !DECLARABLE_EXTENSIONS.contains(&declared.extension.as_str())
                || !seen.insert(declared.extension.as_str())
            {
                return invalid("declared extensions must be distinct known Token-2022 names");
            }
        }
        if self.declared_extensions.is_empty() {
            return invalid("policy profile must declare at least one extension stance");
        }
        let required = |name: &str| {
            self.declared_extensions
                .iter()
                .any(|d| d.extension == name && d.stance == ExtensionStance::Required)
        };
        if REJECTED_PAIRS
            .iter()
            .any(|(a, b)| required(a) && required(b))
        {
            return invalid("policy requires a pair of extensions the pinned runtime rejects");
        }
        Ok(())
    }

    /// Create the PROFILE-1 declaration for one target and runtime. The binary and runtime
    /// must be among the supported versions. The caller chooses the new immutable identity.
    pub fn bind(
        &self,
        profile: VersionedId,
        target: ProfileTarget,
        runtime: ProfileRuntime,
    ) -> Result<CompatibilityProfile, ModelError> {
        self.validate()?;
        if !self
            .supported_versions
            .program_elf_sha256
            .contains(&target.elf_sha256)
        {
            return invalid("program binary is not among the supported versions");
        }
        let supported_runtime = self
            .supported_versions
            .runtimes
            .iter()
            .any(|r| r.name == runtime.name && r.versions.contains(&runtime.version));
        if !supported_runtime {
            return invalid("runtime is not among the supported versions");
        }
        let bound = CompatibilityProfile {
            source: Default::default(),
            kind: ProfileArtifactKind::CompatibilityProfile,
            schema_version: PROFILE_VERSION,
            profile,
            target,
            runtime,
            issuer_policy: self.issuer_policy.clone(),
            scope: self.assessment_scope.clone(),
            exclusions: self.exclusions.clone(),
            validity: self.validity,
            required_properties: self.required_checks.clone(),
        };
        bound.validate()?;
        Ok(bound)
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
            source: Default::default(),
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
    fn policy() -> IssuerPolicyProfile {
        let base = profile();
        IssuerPolicyProfile {
            kind: IssuerPolicyArtifactKind::IssuerPolicyProfile,
            schema_version: ISSUER_POLICY_VERSION,
            profile: VersionedId {
                id: "synthetic-issuer-policy".into(),
                version: "1".into(),
            },
            issuer_policy: base.issuer_policy.clone(),
            declared_extensions: vec![
                DeclaredExtension {
                    extension: "TransferFeeConfig".into(),
                    stance: ExtensionStance::Required,
                },
                DeclaredExtension {
                    extension: "Pausable".into(),
                    stance: ExtensionStance::Permitted,
                },
                DeclaredExtension {
                    extension: "PermanentDelegate".into(),
                    stance: ExtensionStance::Prohibited,
                },
            ],
            unlisted_extensions: UnlistedExtensions::Prohibited,
            prerequisites: vec![PolicyPrerequisite {
                id: "elf-identity".into(),
                statement: "The assessed program binary hash is among the supported versions."
                    .into(),
            }],
            supported_versions: SupportedVersions {
                program_elf_sha256: vec![base.target.elf_sha256.clone()],
                runtimes: vec![SupportedRuntime {
                    name: base.runtime.name.clone(),
                    versions: vec![base.runtime.version.clone()],
                }],
            },
            assessment_scope: base.scope.clone(),
            exclusions: base.exclusions.clone(),
            validity: base.validity,
            required_checks: base.required_properties.clone(),
        }
    }

    #[test]
    fn issuer_policy_checks_kind_and_schema_before_payload() {
        let policy = policy();
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(IssuerPolicyProfile::from_json(&json).unwrap(), policy);
        assert!(matches!(
            IssuerPolicyProfile::from_json(
                r#"{"kind":"issuer_policy_profile","schema_version":2}"#
            ),
            Err(ModelError::UnsupportedSchema {
                found: 2,
                supported: 1
            })
        ));
        // A PROFILE-1 declaration is not an issuer policy profile and the reverse holds.
        assert!(
            IssuerPolicyProfile::from_json(
                r#"{"kind":"compatibility_profile","schema_version":1}"#
            )
            .is_err()
        );
        let profile_json = serde_json::to_string(&profile()).unwrap();
        assert!(IssuerPolicyProfile::from_json(&profile_json).is_err());
        assert!(CompatibilityProfile::from_json(&json).is_err());
    }

    #[test]
    fn issuer_policy_rejects_unknown_duplicate_and_conflicting_declarations() {
        let valid = policy();
        let mut policy = valid.clone();
        policy.declared_extensions[1].extension = "Transfer Fee".into();
        assert!(policy.validate().is_err());
        policy = valid.clone();
        policy.declared_extensions[1].extension = "TransferFeeConfig".into();
        assert!(policy.validate().is_err());
        policy = valid.clone();
        policy.declared_extensions.clear();
        assert!(policy.validate().is_err());
        policy = valid.clone();
        policy.declared_extensions = ["InterestBearingConfig", "ScaledUiAmount"]
            .map(|extension| DeclaredExtension {
                extension: extension.into(),
                stance: ExtensionStance::Required,
            })
            .to_vec();
        assert!(policy.validate().is_err());
        policy.declared_extensions[1].stance = ExtensionStance::Permitted;
        assert!(policy.validate().is_ok());
        for mutate in [
            (|p: &mut IssuerPolicyProfile| p.prerequisites.clear()) as fn(&mut _),
            |p| p.supported_versions.program_elf_sha256.clear(),
            |p| p.supported_versions.program_elf_sha256[0] = "Z".repeat(64),
            |p| p.supported_versions.runtimes[0].versions.clear(),
            |p| p.required_checks[0].positions.push(0),
            |p| p.validity.expires_at = p.validity.not_before,
        ] {
            let mut policy = valid.clone();
            mutate(&mut policy);
            assert!(policy.validate().is_err());
        }
    }

    #[test]
    fn binding_a_policy_creates_a_valid_profile_one_declaration_for_supported_versions_only() {
        let policy = policy();
        let reference = profile();
        let id = VersionedId {
            id: "bound".into(),
            version: "1".into(),
        };
        let bound = policy
            .bind(
                id.clone(),
                reference.target.clone(),
                reference.runtime.clone(),
            )
            .unwrap();
        assert_eq!(bound.profile, id);
        assert_eq!(bound.required_properties, policy.required_checks);
        assert_eq!(bound.issuer_policy, policy.issuer_policy);
        assert_eq!(
            CompatibilityProfile::from_json(&serde_json::to_string(&bound).unwrap()).unwrap(),
            bound
        );
        let mut other_binary = reference.target.clone();
        other_binary.elf_sha256 = "e".repeat(64);
        assert!(
            policy
                .bind(id.clone(), other_binary, reference.runtime.clone())
                .is_err()
        );
        let mut other_runtime = reference.runtime.clone();
        other_runtime.version = "runtime-2".into();
        assert!(policy.bind(id, reference.target, other_runtime).is_err());
    }

    #[test]
    fn specification_sample_is_a_valid_issuer_policy_profile() {
        let spec = include_str!("../../../docs/specifications/compatibility-profile.md");
        let section = spec
            .split("## Synthetic issuer policy profile")
            .nth(1)
            .expect("sample section");
        let json = section
            .split("```json\n")
            .nth(1)
            .and_then(|rest| rest.split("\n```").next())
            .expect("sample JSON");
        let policy = IssuerPolicyProfile::from_json(json).unwrap();
        assert_eq!(policy.profile.id, "synthetic-issuer-policy");
    }
}
