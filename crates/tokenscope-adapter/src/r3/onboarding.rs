//! Onboard a TARGET-1 manifest and assess PROPERTY-1 properties within what it declares.
//!
//! The manifest is Scan's output, and Scan checks its files and digests. This module reads the
//! program, artifact, source and declaration from it and binds them to the fixture that was run.
//! A property that selects a step or reads an account by name needs a declared instruction. Without
//! one it is listed as omitted and reports missing evidence, never held or violated.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize, de::IgnoredAny};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::r3::execution_v2::{
    BackendCapabilities, ExecutionObservation, ExecutionRequest, FixtureManifest, TransactionInput,
};
use tokenscope_model::r3::{ContractError, Digest, HexBytes, Id, Key32, SafeText, canonical_json};

use super::properties::{
    AssessmentContext, EvidenceScope, PropertyDescriptor, PropertyRegistry, PropertyReport, Reason,
    ReasonCode, Verdict,
};
use crate::strict_config::parse_unique;

/// The TARGET-1 manifest schema that is read.
pub const MANIFEST_SCHEMA: &str = "tokenscope.target-manifest.v1";
/// The TARGET-1 limit of one manifest.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// Where the declared interface came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Interface {
    /// No declaration. Instructions and accounts have no names.
    None,
    /// Written by a person, as for a program without an IDL.
    Manual,
    /// Decoded from an Anchor IDL.
    AnchorIdl,
    /// Decoded from a Codama IDL.
    CodamaIdl,
}

/// What is known about an onboarded target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metadata {
    /// Program address.
    pub program: Key32,
    /// SHA-256 of the executable.
    pub artifact_sha256: Digest,
    /// SHA-256 of the source tree. Null for a binary without source.
    pub source_tree_sha256: Option<Digest>,
    /// Origin of the declaration.
    pub interface: Interface,
}

/// A property that the target's metadata cannot support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Omitted {
    /// Property.
    pub property: Id,
    /// Why.
    pub reason: SafeText,
}

/// The findings for one transaction and their scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OnboardingReport {
    /// Target.
    pub metadata: Metadata,
    /// Declared instruction that the transaction was matched to.
    pub instruction: Option<SafeText>,
    /// Properties that the metadata supports.
    pub eligible: Vec<Id>,
    /// Every other registered property.
    pub omitted: Vec<Omitted>,
    /// What the metadata does not establish.
    pub limitations: Vec<SafeText>,
    /// One result for every registered property.
    pub report: PropertyReport,
}

impl OnboardingReport {
    /// Canonical JSON.
    pub fn to_json(&self) -> String {
        canonical_json(self)
    }
}

// The subset of the manifest that is read. Other fields are Scan's.
#[derive(Deserialize)]
struct Manifest {
    schema: String,
    schema_version: u16,
    program: Program,
    artifact: Option<Artifact>,
    source: Option<Source>,
    declaration: Option<Declaration>,
}

#[derive(Deserialize)]
struct Program {
    id: Key32,
}

#[derive(Deserialize)]
struct Artifact {
    sha256: Digest,
}

#[derive(Deserialize)]
struct Source {
    tree_sha256: Digest,
}

#[derive(Deserialize)]
struct Declaration {
    program_id: Key32,
    origin: Origin,
    instructions: Vec<Instruction>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Manual,
    AnchorIdl(IgnoredAny),
    CodamaIdl(IgnoredAny),
}

#[derive(Debug, Clone, Deserialize)]
struct Instruction {
    name: Id,
    discriminator_hex: HexBytes,
    accounts: Vec<Account>,
}

#[derive(Debug, Clone, Deserialize)]
struct Account {
    name: Id,
}

/// A declared instruction with the addresses that the transaction gives its accounts.
type Bound = (SafeText, BTreeMap<Id, Key32>);

/// A target that can be assessed.
#[derive(Debug, Clone)]
pub struct OnboardedTarget {
    metadata: Metadata,
    instructions: Vec<Instruction>,
}

fn invalid(field: &'static str, reason: &str) -> ContractError {
    ContractError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl OnboardedTarget {
    /// Read a TARGET-1 manifest. A target without an executable is refused: nothing can run.
    pub fn from_manifest(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(invalid("manifest", "it is larger than 1 MiB"));
        }
        let document = parse_unique(bytes).map_err(|e| ContractError::Malformed(e.to_string()))?;
        let manifest: Manifest = serde_json::from_value(document)
            .map_err(|e| ContractError::Malformed(e.to_string()))?;
        if manifest.schema != MANIFEST_SCHEMA || manifest.schema_version != 1 {
            return Err(invalid("schema", "expected a TARGET-1 manifest, version 1"));
        }
        let program = manifest.program.id;
        let Some(artifact) = manifest.artifact else {
            return Err(invalid("artifact", "the target has no executable"));
        };
        let (interface, instructions) = match manifest.declaration {
            None => (Interface::None, Vec::new()),
            Some(declaration) => {
                if declaration.program_id != program {
                    return Err(invalid("declaration", "it belongs to another program"));
                }
                for instruction in &declaration.instructions {
                    let names: BTreeSet<&Id> =
                        instruction.accounts.iter().map(|a| &a.name).collect();
                    if names.len() != instruction.accounts.len() {
                        return Err(invalid("declaration", "an account name is used twice"));
                    }
                }
                let interface = match declaration.origin {
                    Origin::Manual => Interface::Manual,
                    Origin::AnchorIdl(_) => Interface::AnchorIdl,
                    Origin::CodamaIdl(_) => Interface::CodamaIdl,
                };
                (interface, declaration.instructions)
            }
        };
        Ok(Self {
            metadata: Metadata {
                program,
                artifact_sha256: artifact.sha256,
                source_tree_sha256: manifest.source.map(|s| s.tree_sha256),
                interface,
            },
            instructions,
        })
    }

    /// What is known about the target.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The declared instruction that the one call of this program selects, or why there is none.
    fn bind(&self, request: &ExecutionRequest) -> Result<Bound, &'static str> {
        if self.metadata.interface == Interface::None {
            return Err("no interface is declared");
        }
        let TransactionInput::Declared { instructions } = &request.transaction else {
            return Err("a serialized transaction is not matched to the declaration");
        };
        let mut calls = instructions
            .iter()
            .filter(|i| i.program == self.metadata.program);
        let (Some(call), None) = (calls.next(), calls.next()) else {
            return Err("the transaction does not call the program exactly once");
        };
        let mut matches = self.instructions.iter().filter(|d| {
            call.data_hex
                .as_str()
                .starts_with(d.discriminator_hex.as_str())
        });
        let (Some(declared), None) = (matches.next(), matches.next()) else {
            return Err("the instruction data does not select one declared instruction");
        };
        if call.accounts.len() < declared.accounts.len() {
            return Err("the instruction has fewer accounts than declared");
        }
        let labels = declared
            .accounts
            .iter()
            .zip(&call.accounts)
            .map(|(named, role)| (named.name.clone(), role.address.clone()))
            .collect();
        Ok((SafeText::sanitize(declared.name.as_str()), labels))
    }

    /// Assess one observation of `request` on `fixture`. The fixture must load the onboarded
    /// executable at the program address.
    pub fn assess(
        &self,
        registry: &PropertyRegistry,
        fixture: &FixtureManifest,
        request: &ExecutionRequest,
        observation: &ExecutionObservation,
        capabilities: BackendCapabilities,
    ) -> Result<OnboardingReport, ContractError> {
        let metadata = &self.metadata;
        fixture.validate()?;
        if request.fixture_sha256 != fixture.digest() {
            return Err(invalid(
                "fixture_sha256",
                "the request is for another fixture",
            ));
        }
        if !fixture.programs.iter().any(|p| {
            p.address == metadata.program && p.executable_sha256 == metadata.artifact_sha256
        }) {
            return Err(invalid("artifact", "the fixture runs another executable"));
        }
        let bound = self.bind(request);
        let none = BTreeMap::new();
        let scope = EvidenceScope {
            target_sha256: metadata.artifact_sha256.clone(),
            adapter: Id::try_from("onboarding")?,
            adapter_version: Id::try_from(env!("CARGO_PKG_VERSION"))?,
            // `from_execution` sets the three digests.
            runtime_sha256: Evidence::Unknown,
            fixture_sha256: Evidence::Unknown,
            observation_sha256: Evidence::Unknown,
        };
        let mut context = AssessmentContext::from_execution(
            scope,
            request,
            observation,
            capabilities,
            bound.as_ref().map_or(&none, |(_, labels)| labels),
        )?;
        let mut limitations = Vec::new();
        let mut limit = |text: &str| limitations.push(SafeText::sanitize(text));
        if metadata.source_tree_sha256.is_some() {
            limit("The source is not shown to build the executable.");
        }
        if let Ok((name, _)) = &bound {
            let text = "The declaration is not shown to describe the executable.";
            limit(text);
            context.limitations.push(SafeText::sanitize(text));
            context.step = Some(name.to_string());
        }

        let mut report = registry.assess(&context);
        let (mut eligible, mut omitted) = (Vec::new(), Vec::new());
        for descriptor in registry.descriptors() {
            match &bound {
                Err(why) if needs_declaration(descriptor) => omitted.push(Omitted {
                    property: descriptor.id.clone(),
                    reason: SafeText::sanitize(why),
                }),
                _ => eligible.push(descriptor.id.clone()),
            }
        }
        for result in &mut report.results {
            let Some(found) = omitted.iter().find(|o| o.property == result.property.id) else {
                continue;
            };
            // A run that was not set up or not supported keeps saying so.
            if !matches!(
                result.verdict,
                Verdict::SetupError { .. } | Verdict::Unsupported { .. }
            ) {
                result.verdict = Verdict::MissingEvidence {
                    reason: Reason::new(ReasonCode::NotObserved, found.reason.as_str(), None),
                };
                result.confidence = None;
            }
        }
        Ok(OnboardingReport {
            metadata: metadata.clone(),
            instruction: bound.ok().map(|(name, _)| name),
            eligible,
            omitted,
            limitations,
            report,
        })
    }
}

fn needs_declaration(descriptor: &PropertyDescriptor) -> bool {
    descriptor.step.is_some()
        || descriptor
            .needs
            .iter()
            .any(|need| need.field.as_str().starts_with("account."))
}
