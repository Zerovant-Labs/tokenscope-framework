//! A controlled SVM feature-set difference on the pinned runtime, and its cross-runtime comparison.
//!
//! Scope: one feature (`relax_post_exec_min_balance_check`), one workload (a system-program transfer
//! into an account that stays below the rent-exempt minimum), the pinned Mollusk. It shows that the
//! comparison names a feature-only difference and reports differing outcomes. It is not a survey of
//! feature effects: toggling each of the 50 features one at a time changed neither the result nor the
//! compute units of a Token-2022 `MintTo`, so no difference was found on that workload.

use tokenscope_executor::{Harness, derive_address};
use tokenscope_model::runtime_comparison::{CrossRuntimeComparison, compare_outcomes};
use tokenscope_model::runtime_identity::RuntimeIdentity;

const LOCK: &str = include_str!("../../../Cargo.lock");

fn lock_digest() -> String {
    tokenscope_model::trace::evidence_sha256(LOCK.as_bytes())
}

fn identity(harness: &Harness) -> RuntimeIdentity {
    let features = harness.svm_feature_identity();
    let features: Vec<&str> = features.iter().map(String::as_str).collect();
    RuntimeIdentity::new("mollusk-svm", "0.16.2", &features, Some(&lock_digest())).unwrap()
}

/// A transfer into an account that stays below the rent-exempt minimum.
fn transfer_into_poor_account(harness: &Harness) -> &'static str {
    let (rich, poor) = (derive_address("rich"), derive_address("poor"));
    let system = solana_system_interface::program::id();
    harness.set_account(&rich, &system, &[], Some(1_000_000_000), false);
    harness.set_account(&poor, &system, &[], Some(5), false);
    let ix = solana_system_interface::instruction::transfer(&rich, &poor, 1);
    // Mollusk's rent check reports a rejected result by panicking.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| harness.execute_logged(&ix))) {
        Ok(report) if report.error.is_none() => "accepted",
        Ok(_) | Err(_) => "rejected",
    }
}

#[test]
fn a_feature_only_difference_is_named_and_the_outcomes_differ() {
    let default = Harness::new();
    let mut strict = Harness::new();
    strict
        .mollusk_mut()
        .feature_set
        .relax_post_exec_min_balance_check = false;

    let (relaxed_id, strict_id) = (identity(&default), identity(&strict));
    assert!(
        relaxed_id
            .features
            .contains(&"relax_post_exec_min_balance_check=true".to_string())
    );
    let relaxed_outcome = transfer_into_poor_account(&default);
    let strict_outcome = transfer_into_poor_account(&strict);
    assert_eq!((relaxed_outcome, strict_outcome), ("accepted", "rejected"));

    assert_eq!(
        compare_outcomes((&relaxed_id, relaxed_outcome), (&strict_id, strict_outcome)),
        CrossRuntimeComparison::ControlledDifference {
            differing_features: vec![
                "relax_post_exec_min_balance_check=false".into(),
                "relax_post_exec_min_balance_check=true".into(),
            ],
            outcomes_equal: false,
        }
    );
    // The same harness compared with itself is the same runtime.
    assert_eq!(
        compare_outcomes((&relaxed_id, "accepted"), (&relaxed_id, "accepted")),
        CrossRuntimeComparison::SameRuntime {
            outcomes_equal: true
        }
    );
}

#[test]
fn a_different_runtime_version_is_incomparable_even_with_equal_outcomes() {
    let harness = Harness::new();
    let here = identity(&harness);
    let features: Vec<&str> = here.features.iter().map(String::as_str).collect();
    let other =
        RuntimeIdentity::new("mollusk-svm", "0.16.3", &features, Some(&lock_digest())).unwrap();
    match compare_outcomes((&here, "accepted"), (&other, "accepted")) {
        CrossRuntimeComparison::Incomparable { differences } => {
            assert_eq!(differences, vec!["version".to_string()]);
        }
        other => panic!("{other:?}"),
    }
}
