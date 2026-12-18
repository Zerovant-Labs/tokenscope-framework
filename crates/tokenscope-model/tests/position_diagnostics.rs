//! Every catalog position gets a stable code; only held results and justified exclusions
//! count as evidence, and missing observations never read as successful checks.

use tokenscope_model::evidence_view::Evidence;
use tokenscope_model::trace::{
    CatalogPositionGap, CatalogPropertyPosition, PropertyApplicability, RequiredPropertyOutcome,
};

fn position(
    outcome: RequiredPropertyOutcome,
    excluded: bool,
    gap: Option<CatalogPositionGap>,
) -> CatalogPropertyPosition {
    CatalogPropertyPosition {
        step_index: 3,
        observation: if gap == Some(CatalogPositionGap::ObservationMissing) {
            Evidence::Missing
        } else {
            Evidence::observed(())
        },
        applicability: PropertyApplicability::Unknown,
        outcome,
        absence_reason: gap,
        excluded,
    }
}

fn inapplicable(reason: Option<&str>) -> RequiredPropertyOutcome {
    RequiredPropertyOutcome::Inapplicable {
        reason: reason.map(str::to_owned),
    }
}

#[test]
fn each_outcome_has_a_distinct_stable_code_and_evidence_flag() {
    use RequiredPropertyOutcome::{Held, Missing, Unknown, Violated};
    let cases = [
        (position(Held, false, None), "held", true),
        (
            position(
                Violated {
                    observed: "short by 2".into(),
                },
                false,
                None,
            ),
            "violated",
            false,
        ),
        (
            position(inapplicable(Some("the step did not succeed")), true, None),
            "excluded",
            true,
        ),
        (
            position(inapplicable(Some("the step did not succeed")), false, None),
            "inapplicable_not_allowed",
            false,
        ),
        (
            position(inapplicable(None), false, None),
            "inapplicable_without_reason",
            false,
        ),
        (
            position(inapplicable(Some("  ")), false, None),
            "inapplicable_without_reason",
            false,
        ),
        (
            position(Missing, false, Some(CatalogPositionGap::ObservationMissing)),
            "observation_missing",
            false,
        ),
        (
            position(Missing, false, Some(CatalogPositionGap::EvaluationMissing)),
            "evaluation_missing",
            false,
        ),
        (
            position(
                Unknown {
                    reason: "definition_unresolved".into(),
                },
                false,
                None,
            ),
            "unknown_definition_unresolved",
            false,
        ),
        (
            position(
                Unknown {
                    reason: "definition_version_unknown".into(),
                },
                false,
                None,
            ),
            "unknown_definition_version_unknown",
            false,
        ),
        (
            position(
                Unknown {
                    reason: "definition_ambiguous".into(),
                },
                false,
                None,
            ),
            "unknown_definition_ambiguous",
            false,
        ),
        (
            position(
                Unknown {
                    reason: "something_new".into(),
                },
                false,
                None,
            ),
            "unknown",
            false,
        ),
    ];
    let mut codes = std::collections::BTreeSet::new();
    for (position, code, evidenced) in cases {
        let diagnostic = position.diagnostic();
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.evidenced, evidenced, "{code}");
        assert!(diagnostic.message.contains("step 3"), "{code}");
        codes.insert(diagnostic.code);
    }
    assert_eq!(
        codes.len(),
        11,
        "unreasoned and blank reasons share one code"
    );
}

#[test]
fn messages_carry_the_producer_detail() {
    let violated = position(
        RequiredPropertyOutcome::Violated {
            observed: "short by 2".into(),
        },
        false,
        None,
    );
    assert!(violated.diagnostic().message.contains("short by 2"));
    let excluded = position(inapplicable(Some("the step did not succeed")), true, None);
    assert!(excluded.diagnostic().message.contains("not a held result"));
}
