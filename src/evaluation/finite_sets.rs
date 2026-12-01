//! Formal conclusions of the two finite-set rules and their public rendering.
use crate::profile::{Document, Kind};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Domain {
    FiniteNatSetsContainingZero,
    NonemptyFiniteNatSets,
}

impl Domain {
    fn set(self) -> &'static str {
        match self {
            Self::FiniteNatSetsContainingZero => "finite natural-number set containing zero",
            Self::NonemptyFiniteNatSets => "nonempty finite set of natural numbers",
        }
    }
}

use Domain::{FiniteNatSetsContainingZero, NonemptyFiniteNatSets};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "predicate", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Proposition {
    LeastElement {
        domain: Domain,
        witness: u64,
    },
    CoversDomain {
        domain: Domain,
        restricted_domain: Domain,
    },
}

impl Proposition {
    const ZERO: Self = Self::LeastElement {
        domain: FiniteNatSetsContainingZero,
        witness: 0,
    };

    fn from_claim(claim: &Document) -> Result<Self> {
        let domain = claim.field("domain")?;
        match claim.field::<String>("predicate")?.as_str() {
            "least-element" => Ok(Self::LeastElement {
                domain,
                witness: claim.field("witness")?,
            }),
            "covers-domain" => Ok(Self::CoversDomain {
                domain,
                restricted_domain: claim.field("restricted_domain")?,
            }),
            _ => bail!("unknown finite-set predicate"),
        }
    }

    fn statement(&self) -> String {
        match self {
            Self::LeastElement { domain, witness } => {
                let name = if *witness == 0 {
                    "Zero".into()
                } else {
                    witness.to_string()
                };
                format!("{name} is the least element of every {}.", domain.set())
            }
            Self::CoversDomain {
                domain,
                restricted_domain,
            } => format!("Every {} is a {}.", domain.set(), restricted_domain.set()),
        }
    }

    pub(super) fn checked_claim(claim: &Document) -> Result<Self> {
        let conclusion = Self::from_claim(claim)?;
        if claim.fields.contains_key("statement") {
            let statement: String = claim.field("statement")?;
            ensure!(
                statement == conclusion.statement(),
                "claim statement differs from the formal proposition"
            );
        }
        Ok(conclusion)
    }

    pub(super) fn check_proof(claim: &Document, proof: &Document) -> Result<Self> {
        let conclusion = Self::checked_claim(claim)?;
        ensure!(
            conclusion == Self::ZERO
                && proof.field::<String>("kernel")? == "nat-order-zero"
                && proof.field::<Vec<String>>("steps")?
                    == ["member-zero", "zero-le-every-nat", "least-intro"]
                && proof.subject == claim.subject
                && proof.scope == claim.scope,
            "kernel does not derive the claimed proposition"
        );
        ensure!(
            proof.field::<Self>("conclusion")? == conclusion,
            "declared proof conclusion differs from the kernel conclusion"
        );
        Ok(conclusion)
    }

    pub(super) fn check_domains(claim: &Document, restricted: &Document) -> Result<Self> {
        let conclusion = Self::checked_claim(claim)?;
        ensure!(
            conclusion
                == Self::CoversDomain {
                    domain: NonemptyFiniteNatSets,
                    restricted_domain: FiniteNatSetsContainingZero
                }
                && restricted.subject == claim.subject
                && restricted.scope == claim.scope
                && matches!(
                    Self::checked_claim(restricted)?,
                    Self::LeastElement {
                        domain: FiniteNatSetsContainingZero,
                        ..
                    }
                ),
            "unknown domain inclusion"
        );
        Ok(conclusion)
    }
}

pub(super) fn display_claim(document: &Document) -> Option<String> {
    if document.kind != Kind::Claim
        || !matches!(
            document.fields.get("predicate")?.as_str()?,
            "least-element" | "covers-domain"
        )
    {
        return None;
    }
    Some(Proposition::from_claim(document).map_or_else(
        |_| "Unrecognized finite-set proposition".into(),
        |claim| claim.statement(),
    ))
}
