//! Coverage-informed exploration that keeps two kinds of evidence apart.
//!
//! * **Input dimensions** ([`crate::Coverage`]) are properties of the scenario as written: fee
//!   class, amount class, extensions. They are known without running anything.
//! * **Observed coverage** is what executing the scenario showed: the program locations that ran.
//!   It exists only when the harness collected it, and it says nothing about scenarios that were not
//!   run.
//!
//! The two are never summed or mixed into one score. Each candidate's selection record carries its
//! observed gain and its dimension gain as separate numbers. When any candidate lacks usable observed
//! coverage the selection falls back to dimensions only and says so, instead of ranking some
//! candidates on observed coverage and others without it.

use std::collections::BTreeSet;

use tokenscope_model::Scenario;

use crate::Coverage;

/// Program locations an execution ran, as `(program label, location)`. A distinct type from
/// [`Coverage`], so the two cannot be added together by accident.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedCoverage(pub BTreeSet<(String, u64)>);

/// What was observed for one candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// Complete observed coverage.
    Observed(ObservedCoverage),
    /// The harness collected no coverage for this candidate.
    Unavailable,
    /// Collection hit its limit, so the set is incomplete and is not used for ranking.
    Truncated,
}

/// What a selection was ranked on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RankedOn {
    /// Every candidate had complete observed coverage. Ties go to dimension gain, then to order.
    ObservedThenDimensions,
    /// At least one candidate had no usable observed coverage, so dimensions decided alone.
    DimensionsOnly {
        /// How many candidates lacked usable observed coverage.
        without_observed: usize,
    },
}

/// One selected candidate and the two gains it added when it was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    /// Index into the candidate list.
    pub index: usize,
    /// New observed locations it added. `None` when ranking used dimensions only.
    pub observed_gain: Option<usize>,
    /// New input-dimension cells it added.
    pub dimension_gain: usize,
}

/// A deterministic selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// Basis of the ranking.
    pub ranked_on: RankedOn,
    /// Picks in selection order.
    pub picks: Vec<Pick>,
}

/// Choose up to `count` candidates greedily. A candidate is picked only if it adds something on the
/// ranking basis. `seeds` is the input-dimension coverage already held (for example from the
/// built-in suites). `observations` must have one entry per candidate.
pub fn select(
    candidates: &[Scenario],
    observations: &[Observation],
    seeds: &Coverage,
    count: usize,
) -> Selection {
    assert_eq!(
        candidates.len(),
        observations.len(),
        "one observation per candidate"
    );
    let without_observed = observations
        .iter()
        .filter(|o| !matches!(o, Observation::Observed(_)))
        .count();
    let use_observed = without_observed == 0;
    let mut dimensions = seeds.clone();
    let mut observed: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut taken = vec![false; candidates.len()];
    let mut picks = Vec::new();
    while picks.len() < count {
        let best = (0..candidates.len())
            .filter(|&i| !taken[i])
            .map(|i| {
                let observed_gain = match (&observations[i], use_observed) {
                    (Observation::Observed(set), true) => {
                        Some(set.0.iter().filter(|l| !observed.contains(*l)).count())
                    }
                    _ => None,
                };
                (observed_gain, dimensions.gain(&candidates[i]), i)
            })
            .filter(|(observed_gain, dimension_gain, _)| {
                observed_gain.map_or(*dimension_gain > 0, |g| g > 0 || *dimension_gain > 0)
            })
            .max_by_key(|(observed_gain, dimension_gain, i)| {
                (
                    observed_gain.unwrap_or(0),
                    *dimension_gain,
                    std::cmp::Reverse(*i),
                )
            });
        let Some((observed_gain, dimension_gain, index)) = best else {
            break;
        };
        taken[index] = true;
        dimensions.add(&candidates[index]);
        if let (Observation::Observed(set), true) = (&observations[index], use_observed) {
            observed.extend(set.0.iter().cloned());
        }
        picks.push(Pick {
            index,
            observed_gain,
            dimension_gain,
        });
    }
    Selection {
        ranked_on: if use_observed {
            RankedOn::ObservedThenDimensions
        } else {
            RankedOn::DimensionsOnly { without_observed }
        },
        picks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate;

    fn locations(items: &[u64]) -> Observation {
        Observation::Observed(ObservedCoverage(
            items.iter().map(|l| ("target".to_string(), *l)).collect(),
        ))
    }

    fn pool(n: usize) -> Vec<Scenario> {
        generate(11, n, "demo-escrow-vulnerable")
    }

    #[test]
    fn observed_coverage_ranks_first_and_dimensions_break_ties() {
        let candidates = pool(4);
        let observations = vec![
            locations(&[1, 2]),
            locations(&[1, 2, 3, 4]),
            locations(&[1, 2]),
            locations(&[9]),
        ];
        let selection = select(&candidates, &observations, &Coverage::new(), 3);
        assert_eq!(selection.ranked_on, RankedOn::ObservedThenDimensions);
        assert_eq!(selection.picks[0].index, 1);
        assert_eq!(selection.picks[0].observed_gain, Some(4));
        // Candidate 3 adds one new location; 0 and 2 add none and are picked only for new dimensions.
        assert_eq!(selection.picks[1].index, 3);
        assert_eq!(selection.picks[1].observed_gain, Some(1));
        for pick in &selection.picks {
            assert!(pick.observed_gain.is_some());
        }
    }

    #[test]
    fn one_candidate_without_observed_coverage_makes_the_whole_selection_dimension_only() {
        let candidates = pool(4);
        for missing in [Observation::Unavailable, Observation::Truncated] {
            let observations = vec![
                locations(&[1]),
                missing,
                locations(&[1, 2]),
                locations(&[3]),
            ];
            let selection = select(&candidates, &observations, &Coverage::new(), 4);
            assert_eq!(
                selection.ranked_on,
                RankedOn::DimensionsOnly {
                    without_observed: 1
                }
            );
            assert!(selection.picks.iter().all(|p| p.observed_gain.is_none()));
        }
    }

    #[test]
    fn dimension_only_selection_matches_the_input_dimension_greedy_order() {
        let candidates = pool(6);
        let unavailable = vec![Observation::Unavailable; 6];
        let selection = select(&candidates, &unavailable, &Coverage::new(), 6);
        let mut coverage = Coverage::new();
        let mut expected = Vec::new();
        let mut taken = [false; 6];
        while let Some((gain, i)) = (0..6)
            .filter(|&i| !taken[i])
            .map(|i| (coverage.gain(&candidates[i]), i))
            .filter(|(g, _)| *g > 0)
            .max_by_key(|(g, i)| (*g, std::cmp::Reverse(*i)))
        {
            taken[i] = true;
            coverage.add(&candidates[i]);
            expected.push((i, gain));
        }
        let actual: Vec<_> = selection
            .picks
            .iter()
            .map(|p| (p.index, p.dimension_gain))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn selection_is_deterministic_and_bounded() {
        let candidates = pool(5);
        let observations: Vec<_> = (0..5).map(|i| locations(&[i, i + 1])).collect();
        let first = select(&candidates, &observations, &Coverage::new(), 2);
        assert_eq!(
            first,
            select(&candidates, &observations, &Coverage::new(), 2)
        );
        assert!(first.picks.len() <= 2);
        assert!(
            select(&candidates, &observations, &Coverage::new(), 0)
                .picks
                .is_empty()
        );
    }
}
