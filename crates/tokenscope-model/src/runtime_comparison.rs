//! Comparing evidence captured on two runtimes, with an explicit "incomparable" answer.
//!
//! Two outcomes are comparable when the runtimes are identical, or when they differ only in a
//! declared set of features (a controlled difference). Any other difference (name, version, lock,
//! or an unknown field) makes them incomparable, and no outcome comparison is reported at all, so
//! equal outcomes on different runtimes can never be read as parity. This module compares recorded
//! evidence. It does not run another runtime.

use serde::{Deserialize, Serialize};

use crate::runtime_identity::RuntimeIdentity;

/// How two runtime identities relate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "relation", rename_all = "snake_case")]
pub enum RuntimeRelation {
    /// Name, version, features and lock are equal and recorded.
    Identical,
    /// Only the listed features differ. Name, version and lock are equal and recorded. A feature
    /// that is present on one side only counts as differing.
    ControlledFeatureDifference {
        /// Sorted features on exactly one side, or whose value differs (`name=value` pairs that
        /// are not identical on both sides).
        differing_features: Vec<String>,
    },
    /// Something other than features differs, or a field needed to establish equality is missing.
    Incomparable {
        /// The identity fields that differ or are unrecorded.
        differences: Vec<String>,
    },
}

/// Relate two identities.
pub fn relate(left: &RuntimeIdentity, right: &RuntimeIdentity) -> RuntimeRelation {
    let mut other = Vec::new();
    if left.name != right.name {
        other.push("name".to_string());
    }
    if left.version != right.version {
        other.push("version".to_string());
    }
    match (&left.lock_sha256, &right.lock_sha256) {
        (Some(a), Some(b)) if a == b => {}
        (Some(_), Some(_)) => other.push("lock".to_string()),
        _ => other.push("lock (unrecorded)".to_string()),
    }
    if !other.is_empty() {
        return RuntimeRelation::Incomparable { differences: other };
    }
    let mut differing: Vec<String> = left
        .features
        .iter()
        .filter(|f| !right.features.contains(f))
        .chain(right.features.iter().filter(|f| !left.features.contains(f)))
        .cloned()
        .collect();
    differing.sort();
    differing.dedup();
    if differing.is_empty() {
        RuntimeRelation::Identical
    } else {
        RuntimeRelation::ControlledFeatureDifference {
            differing_features: differing,
        }
    }
}

/// The result of comparing the outcomes captured on two runtimes for one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum CrossRuntimeComparison {
    /// Same runtime. Equal or different outcomes are both meaningful.
    SameRuntime {
        /// Whether the outcomes are equal.
        outcomes_equal: bool,
    },
    /// Runtimes differ only in the listed features. The outcomes are reported for exactly that
    /// difference and on this case only.
    ControlledDifference {
        /// The differing features.
        differing_features: Vec<String>,
        /// Whether the outcomes are equal on this case.
        outcomes_equal: bool,
    },
    /// The runtimes cannot be compared. No outcome comparison is reported.
    Incomparable {
        /// Why.
        differences: Vec<String>,
    },
}

/// Compare the outcome observed on `left` with the one observed on `right` for the same case.
pub fn compare_outcomes(
    left: (&RuntimeIdentity, &str),
    right: (&RuntimeIdentity, &str),
) -> CrossRuntimeComparison {
    let outcomes_equal = left.1 == right.1;
    match relate(left.0, right.0) {
        RuntimeRelation::Identical => CrossRuntimeComparison::SameRuntime { outcomes_equal },
        RuntimeRelation::ControlledFeatureDifference { differing_features } => {
            CrossRuntimeComparison::ControlledDifference {
                differing_features,
                outcomes_equal,
            }
        }
        RuntimeRelation::Incomparable { differences } => {
            CrossRuntimeComparison::Incomparable { differences }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "c61b81beb96f0809336b50bf4fd9b6c3238ea6c5bf13df22ed85c47d7e652e69";
    const OTHER: &str = "a65f3a26551010e64c77951fcdd4529649984a806ff298351c8e4ebfd01a02d4";

    fn id(version: &str, features: &[&str], lock: Option<&str>) -> RuntimeIdentity {
        RuntimeIdentity::new("mollusk-svm", version, features, lock).unwrap()
    }

    #[test]
    fn identical_runtimes_compare_their_outcomes() {
        let a = id("1", &["f=true"], Some(LOCK));
        assert_eq!(
            compare_outcomes((&a, "Pass"), (&a.clone(), "Pass")),
            CrossRuntimeComparison::SameRuntime {
                outcomes_equal: true
            }
        );
        assert_eq!(
            compare_outcomes((&a, "Pass"), (&a, "Fail")),
            CrossRuntimeComparison::SameRuntime {
                outcomes_equal: false
            }
        );
    }

    #[test]
    fn a_feature_only_difference_is_a_named_controlled_difference() {
        let on = id("1", &["relax=true", "x=true"], Some(LOCK));
        let off = id("1", &["relax=false", "x=true"], Some(LOCK));
        assert_eq!(
            compare_outcomes((&on, "Accepted"), (&off, "Rejected")),
            CrossRuntimeComparison::ControlledDifference {
                differing_features: vec!["relax=false".into(), "relax=true".into()],
                outcomes_equal: false,
            }
        );
    }

    #[test]
    fn any_other_difference_is_incomparable_even_when_outcomes_are_equal() {
        let a = id("1", &[], Some(LOCK));
        for (b, expected) in [
            (id("2", &[], Some(LOCK)), "version"),
            (id("1", &[], Some(OTHER)), "lock"),
            (id("1", &[], None), "lock (unrecorded)"),
        ] {
            match compare_outcomes((&a, "Pass"), (&b, "Pass")) {
                CrossRuntimeComparison::Incomparable { differences } => {
                    assert!(
                        differences.contains(&expected.to_string()),
                        "{differences:?}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        let renamed = RuntimeIdentity::new("agave", "1", &[], Some(LOCK)).unwrap();
        assert!(matches!(
            compare_outcomes((&a, "Pass"), (&renamed, "Pass")),
            CrossRuntimeComparison::Incomparable { .. }
        ));
        // Two unrecorded locks cannot establish equality either.
        let none = id("1", &[], None);
        assert!(matches!(
            relate(&none, &none.clone()),
            RuntimeRelation::Incomparable { .. }
        ));
    }

    #[test]
    fn the_comparison_serializes_with_a_stable_tag() {
        let json = serde_json::to_string(&CrossRuntimeComparison::Incomparable {
            differences: vec!["version".into()],
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"result":"incomparable","differences":["version"]}"#
        );
    }
}
