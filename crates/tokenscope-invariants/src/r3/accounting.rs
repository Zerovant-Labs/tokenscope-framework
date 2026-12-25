//! Arithmetic and accounting checks against an independent integer ledger (R3 F10).
//!
//! A [`Ledger`] declares what was observed, with a unit and an evidence link for every
//! quantity. [`Ledger::assess`] computes the expected relation itself, in integers, and
//! never takes it from the target. All eight facets appear in every [`Report`]: a facet
//! without a check is `missing_evidence`, not held. See `docs/r3/f10.md`.

use serde::{Deserialize, Serialize};

/// Largest accepted ledger document.
pub const MAX_LEDGER_BYTES: usize = 1 << 20;

const EXACT_DIVISION: &str = "exact_division";
const ROUNDING_LIMITATION: &str = "this case does not exercise the rounding direction";

/// One facet of requirement R3-P2-06.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Facet {
    /// R3-P2-06.01.
    Bounds,
    /// R3-P2-06.02.
    Denominator,
    /// R3-P2-06.03.
    Units,
    /// R3-P2-06.04.
    Rounding,
    /// R3-P2-06.05.
    Fees,
    /// R3-P2-06.06.
    Conservation,
    /// R3-P2-06.07.
    Solvency,
    /// R3-P2-06.08.
    Shares,
}

impl Facet {
    /// Every facet, in requirement order.
    pub const ALL: [Self; 8] = [
        Self::Bounds,
        Self::Denominator,
        Self::Units,
        Self::Rounding,
        Self::Fees,
        Self::Conservation,
        Self::Solvency,
        Self::Shares,
    ];

    /// Requirement identifier.
    pub fn requirement(self) -> &'static str {
        match self {
            Self::Bounds => "R3-P2-06.01",
            Self::Denominator => "R3-P2-06.02",
            Self::Units => "R3-P2-06.03",
            Self::Rounding => "R3-P2-06.04",
            Self::Fees => "R3-P2-06.05",
            Self::Conservation => "R3-P2-06.06",
            Self::Solvency => "R3-P2-06.07",
            Self::Shares => "R3-P2-06.08",
        }
    }
}

/// What a quantity counts. Quantities combine only when their units allow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    /// Asset identifier, such as a mint, `lamports` or a share class.
    pub asset: String,
    /// Decimal places of one raw unit.
    pub scale: u8,
}

/// One observed raw quantity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    /// Name in the report.
    pub name: String,
    /// Raw integer value, or null when it was not observed.
    pub value: Option<u64>,
    /// Unit of the value.
    pub unit: Unit,
    /// Link to the observation: a receipt, a digest, or a step and field.
    pub evidence: String,
}

/// Direction of an integer division.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rounding {
    /// Toward zero.
    Floor,
    /// Away from zero.
    Ceil,
}

impl Rounding {
    fn divide(self, numerator: u128, denominator: u128) -> u128 {
        match self {
            Self::Floor => numerator / denominator,
            Self::Ceil => numerator.div_ceil(denominator),
        }
    }
}

/// `result = value * numerator / denominator`. `value` and `denominator` share a unit, and
/// `numerator` and `result` share a unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ratio {
    /// The converted amount, such as a deposit.
    pub value: Observed,
    /// Such as the total shares before the deposit.
    pub numerator: Observed,
    /// Such as the total assets before the deposit.
    pub denominator: Observed,
    /// What the target produced, such as the minted shares.
    pub result: Observed,
    /// Direction the target declares.
    pub rounding: Rounding,
}

/// One declared check. The tag names the facet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "facet", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// `minimum <= value <= maximum`.
    Bounds {
        /// Observed quantity.
        value: Observed,
        /// Inclusive, in the unit of `value`.
        minimum: u64,
        /// Inclusive, in the unit of `value`.
        maximum: u64,
    },
    /// A divisor that the target used is not zero.
    Denominator {
        /// Observed divisor.
        value: Observed,
    },
    /// Two quantities that the target combines have the same asset and scale.
    Units {
        /// Reference quantity.
        left: Observed,
        /// Quantity that must match it.
        right: Observed,
    },
    /// A quotient is rounded as declared. An exact division cannot decide this.
    Rounding(Ratio),
    /// `fee = min(rounded(gross * basis_points / 10000), maximum_fee)`, the destinations
    /// receive exactly the fee, and `net = gross - fee`.
    Fees {
        /// Amount before the fee.
        gross: Observed,
        /// Amount the recipient received.
        net: Observed,
        /// Credit of every fee destination.
        destinations: Vec<Observed>,
        /// At most 10000.
        basis_points: u16,
        /// Cap of the fee, if the schedule has one.
        maximum_fee: Option<u64>,
        /// Direction of the fee division.
        rounding: Rounding,
    },
    /// `credits + burned = debits + issued`. For issuance, `debits` is the supply before
    /// and `credits` the supply after.
    Conservation {
        /// Amounts that left, or the supply before.
        debits: Vec<Observed>,
        /// Amounts that arrived, or the supply after.
        credits: Vec<Observed>,
        /// Newly issued amounts.
        #[serde(default)]
        issued: Vec<Observed>,
        /// Destroyed amounts.
        #[serde(default)]
        burned: Vec<Observed>,
    },
    /// Assets cover liabilities.
    Solvency {
        /// Everything that backs the liabilities.
        assets: Vec<Observed>,
        /// Everything owed.
        liabilities: Vec<Observed>,
    },
    /// Share issuance or redemption follows the ratio and its rounding.
    Shares(Ratio),
}

/// Why a check is or is not decided. The status names are those of PROPERTY-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verdict {
    /// Every relation holds for the observed values.
    Held,
    /// At least one relation does not hold.
    Violated,
    /// The case cannot tell a correct target from a defective one.
    NotApplicable {
        /// Stable code.
        reason: &'static str,
    },
    /// Nothing to decide from.
    MissingEvidence {
        /// Stable code.
        reason: &'static str,
    },
    /// The ledger has no defined result for these inputs.
    Unsupported {
        /// Stable code.
        reason: &'static str,
    },
    /// The declaration itself is wrong.
    SetupError {
        /// Stable code.
        reason: &'static str,
    },
}

/// Expected relation `minimum <= subject <= maximum` with its observed value and control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Relation {
    /// What is constrained.
    pub subject: &'static str,
    /// Value found.
    pub observed: u128,
    /// Lowest accepted value.
    pub minimum: u128,
    /// Highest accepted value.
    pub maximum: u128,
    /// Negative control: the nearest value that this relation rejects.
    pub control: u128,
}

impl Relation {
    fn holds(&self) -> bool {
        (self.minimum..=self.maximum).contains(&self.observed)
    }
}

/// Result of one check, or of a facet without a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FacetResult {
    /// Facet.
    pub facet: Facet,
    /// Requirement identifier.
    pub requirement: &'static str,
    /// Verdict.
    pub verdict: Verdict,
    /// Declared quantities with their units and evidence links.
    pub observed: Vec<Observed>,
    /// Evaluated relations. Empty when the check is not decided.
    pub relations: Vec<Relation>,
    /// What a held verdict does not show.
    pub limitation: Option<&'static str>,
}

/// Results in facet order. Checks of one facet keep their declared order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// At least one result for every facet.
    pub results: Vec<FacetResult>,
}

/// Declared checks of one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    /// Checks in any order.
    pub checks: Vec<Check>,
}

impl Ledger {
    /// Read an untrusted ledger document. Unknown and repeated fields are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err(format!("ledger exceeds {MAX_LEDGER_BYTES} bytes"));
        }
        serde_json::from_slice(bytes).map_err(|error| error.to_string())
    }

    /// Evaluate every check and report every facet.
    pub fn assess(&self) -> Report {
        let mut results = Vec::new();
        for facet in Facet::ALL {
            let before = results.len();
            results.extend(
                self.checks
                    .iter()
                    .filter(|check| check.facet() == facet)
                    .map(Check::evaluate),
            );
            if results.len() == before {
                results.push(FacetResult {
                    facet,
                    requirement: facet.requirement(),
                    verdict: Verdict::MissingEvidence {
                        reason: "no_check_declared",
                    },
                    observed: Vec::new(),
                    relations: Vec::new(),
                    limitation: None,
                });
            }
        }
        Report { results }
    }
}

/// Relations of a decidable check and what they do not show.
struct Decision {
    relations: Vec<Relation>,
    limitation: Option<&'static str>,
}

fn setup(reason: &'static str) -> Verdict {
    Verdict::SetupError { reason }
}

fn unsupported(reason: &'static str) -> Verdict {
    Verdict::Unsupported { reason }
}

fn not_applicable(reason: &'static str) -> Verdict {
    Verdict::NotApplicable { reason }
}

/// A relation that accepts every value has no negative control and cannot be held.
fn relation(
    subject: &'static str,
    observed: u128,
    minimum: u128,
    maximum: u128,
) -> Result<Relation, Verdict> {
    let control = if maximum < u128::from(u64::MAX) {
        maximum + 1
    } else {
        minimum
            .checked_sub(1)
            .ok_or_else(|| not_applicable("vacuous_relation"))?
    };
    Ok(Relation {
        subject,
        observed,
        minimum,
        maximum,
        control,
    })
}

fn exactly(subject: &'static str, observed: u128, expected: u128) -> Result<Relation, Verdict> {
    relation(subject, observed, expected, expected)
}

fn value(observed: &Observed) -> u128 {
    // Presence is checked before any relation is built.
    u128::from(observed.value.unwrap_or_default())
}

/// Sum of one side. An empty side would make a relation hold without any observation.
fn total(side: &[Observed]) -> Result<u128, Verdict> {
    if side.is_empty() {
        return Err(setup("empty_side"));
    }
    Ok(side.iter().map(value).sum())
}

fn same_unit<'a>(observed: impl IntoIterator<Item = &'a Observed>) -> Result<(), Verdict> {
    let mut observed = observed.into_iter();
    let first = observed.next().map(|first| &first.unit);
    if observed.any(|next| Some(&next.unit) != first) {
        return Err(unsupported("incompatible_units"));
    }
    Ok(())
}

impl Ratio {
    /// Expected quotient and whether the division is exact.
    fn expected(&self) -> Result<(u128, bool), Verdict> {
        same_unit([&self.value, &self.denominator])?;
        same_unit([&self.numerator, &self.result])?;
        let divisor = value(&self.denominator);
        if divisor == 0 {
            return Err(unsupported("zero_denominator"));
        }
        // Two u64 factors always fit in u128.
        let product = value(&self.value) * value(&self.numerator);
        Ok((
            self.rounding.divide(product, divisor),
            product.is_multiple_of(divisor),
        ))
    }
}

impl Check {
    /// Facet of this check.
    pub fn facet(&self) -> Facet {
        match self {
            Self::Bounds { .. } => Facet::Bounds,
            Self::Denominator { .. } => Facet::Denominator,
            Self::Units { .. } => Facet::Units,
            Self::Rounding(_) => Facet::Rounding,
            Self::Fees { .. } => Facet::Fees,
            Self::Conservation { .. } => Facet::Conservation,
            Self::Solvency { .. } => Facet::Solvency,
            Self::Shares(_) => Facet::Shares,
        }
    }

    fn quantities(&self) -> Vec<&Observed> {
        match self {
            Self::Bounds { value, .. } | Self::Denominator { value } => vec![value],
            Self::Units { left, right } => vec![left, right],
            Self::Rounding(ratio) | Self::Shares(ratio) => vec![
                &ratio.value,
                &ratio.numerator,
                &ratio.denominator,
                &ratio.result,
            ],
            Self::Fees {
                gross,
                net,
                destinations,
                ..
            } => [gross, net].into_iter().chain(destinations).collect(),
            Self::Conservation {
                debits,
                credits,
                issued,
                burned,
            } => [debits, credits, issued, burned]
                .into_iter()
                .flatten()
                .collect(),
            Self::Solvency {
                assets,
                liabilities,
            } => assets.iter().chain(liabilities).collect(),
        }
    }

    fn evaluate(&self) -> FacetResult {
        let observed: Vec<Observed> = self.quantities().into_iter().cloned().collect();
        let (verdict, relations, limitation) = match self.decide(&observed) {
            Ok(decision) => {
                let verdict = if decision.relations.iter().all(Relation::holds) {
                    Verdict::Held
                } else {
                    Verdict::Violated
                };
                (verdict, decision.relations, decision.limitation)
            }
            Err(verdict) => (verdict, Vec::new(), None),
        };
        FacetResult {
            facet: self.facet(),
            requirement: self.facet().requirement(),
            verdict,
            observed,
            relations,
            limitation,
        }
    }

    fn decide(&self, observed: &[Observed]) -> Result<Decision, Verdict> {
        if observed.iter().any(|quantity| quantity.value.is_none()) {
            return Err(Verdict::MissingEvidence {
                reason: "value_not_observed",
            });
        }
        if observed
            .iter()
            .any(|quantity| quantity.evidence.trim().is_empty())
        {
            return Err(Verdict::MissingEvidence {
                reason: "no_evidence_link",
            });
        }
        let mut limitation = None;
        let relations = match self {
            Self::Bounds {
                value: subject,
                minimum,
                maximum,
            } => {
                if minimum > maximum {
                    return Err(setup("empty_range"));
                }
                vec![relation(
                    "value",
                    value(subject),
                    u128::from(*minimum),
                    u128::from(*maximum),
                )?]
            }
            Self::Denominator { value: divisor } => vec![relation(
                "divisor",
                value(divisor),
                1,
                u128::from(u64::MAX),
            )?],
            Self::Units { left, right } => vec![
                exactly(
                    "asset_mismatch",
                    u128::from(left.unit.asset != right.unit.asset),
                    0,
                )?,
                exactly(
                    "right_scale",
                    u128::from(right.unit.scale),
                    u128::from(left.unit.scale),
                )?,
            ],
            Self::Rounding(ratio) => {
                let (expected, exact) = ratio.expected()?;
                let found = exactly("result", value(&ratio.result), expected)?;
                // A wrong exact quotient is still a violation.
                if exact && found.holds() {
                    return Err(not_applicable(EXACT_DIVISION));
                }
                vec![found]
            }
            Self::Shares(ratio) => {
                let (expected, exact) = ratio.expected()?;
                limitation = exact.then_some(ROUNDING_LIMITATION);
                vec![exactly("result", value(&ratio.result), expected)?]
            }
            Self::Fees {
                gross,
                net,
                destinations,
                basis_points,
                maximum_fee,
                rounding,
            } => {
                same_unit(observed)?;
                if *basis_points > 10_000 {
                    return Err(setup("fee_rate_above_one"));
                }
                let product = value(gross) * u128::from(*basis_points);
                let cap = maximum_fee.map_or(u128::MAX, u128::from);
                // At most `gross`, so the subtraction below cannot underflow.
                let charged = |rounding: Rounding| rounding.divide(product, 10_000).min(cap);
                let fee = charged(*rounding);
                if charged(Rounding::Floor) == charged(Rounding::Ceil) {
                    limitation = Some(ROUNDING_LIMITATION);
                }
                vec![
                    exactly("fee_credited", total(destinations)?, fee)?,
                    exactly("net", value(net), value(gross) - fee)?,
                ]
            }
            Self::Conservation {
                debits,
                credits,
                issued,
                burned,
            } => {
                same_unit(observed)?;
                let burned: u128 = burned.iter().map(value).sum();
                let issued: u128 = issued.iter().map(value).sum();
                vec![exactly(
                    "credits_plus_burned",
                    total(credits)? + burned,
                    total(debits)? + issued,
                )?]
            }
            Self::Solvency {
                assets,
                liabilities,
            } => {
                same_unit(observed)?;
                vec![relation(
                    "assets",
                    total(assets)?,
                    total(liabilities)?,
                    u128::MAX,
                )?]
            }
        };
        Ok(Decision {
            relations,
            limitation,
        })
    }
}
