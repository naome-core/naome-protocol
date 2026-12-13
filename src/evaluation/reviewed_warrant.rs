//! A policy admits a profile by content ID. Each signed review explains one criterion.
use super::{
    ArgumentEvidence, Assessment, EvaluationContext, Method, Receipt, Standing, Status,
    correction::{MeasurementUse, WithdrawalChecks},
};
use crate::{
    profile::{Document, Kind, Link},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const METHOD: &str = "reviewed-warrant";

/// Provenance of one signed judgement. The review retains the authored reasoning and locators.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct WarrantReview {
    pub argument: Id,
    pub profile: Id,
    pub criterion: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Id>,
    pub review: Id,
    pub signature: Id,
    pub sources: Vec<Id>,
    pub status: Status,
    pub polarity: String,
}

/// The policy pins the cases with the profile, independently of the reviews submitted.
struct ReviewCase<'a> {
    polarity: String,
    reviews: BTreeMap<String, (Id, &'a Document)>,
}

impl ReviewCase<'_> {
    fn new(polarity: &str) -> Result<Self> {
        ensure!(
            matches!(polarity, "pro" | "con"),
            "expected pro or con review polarity"
        );
        Ok(Self {
            polarity: polarity.into(),
            reviews: BTreeMap::new(),
        })
    }
}

fn declared_cases<'a>(profile: &Document) -> Result<BTreeMap<Option<Id>, ReviewCase<'a>>> {
    let mut cases = BTreeMap::new();
    match profile.scope.as_str() {
        METHOD => {
            ensure!(
                profile.roles("alternative").next().is_none(),
                "alternatives require a reviewed-alternatives profile"
            );
            cases.insert(
                None,
                ReviewCase::new(&profile.field::<String>("polarity")?)?,
            );
        }
        "reviewed-alternatives" => {
            ensure!(
                !profile.fields.contains_key("polarity"),
                "an alternative declares its own review polarity"
            );
            for edge in profile
                .inputs
                .iter()
                .filter(|edge| edge.role == "alternative")
            {
                let case = ReviewCase::new(&edge.qualifier)?;
                ensure!(
                    cases.insert(Some(edge.target), case).is_none(),
                    "duplicate review alternative"
                );
            }
            ensure!(
                cases.len() >= 2,
                "an exclusive review needs at least two alternatives"
            );
        }
        _ => anyhow::bail!("invalid or inapplicable warrant profile"),
    }
    Ok(cases)
}

/// A declared alternative owns its condition and its criterion reviews. Every
/// other edge of the argument and profile remains a common dependency.
pub(crate) struct ReviewDependencies {
    pub(crate) argument: Id,
    pub(crate) profile: Id,
    pub(crate) cases: BTreeMap<Id, Vec<Id>>,
}

impl ReviewDependencies {
    pub(crate) fn from_argument(
        argument: Id,
        doc: &Document,
        documents: &BTreeMap<Id, Document>,
    ) -> Option<Self> {
        if doc.argument_method()? != Method::ReviewedWarrant {
            return None;
        }
        let profile = doc.one("warrant-profile").ok()?;
        let declaration = documents.get(&profile)?;
        if declaration.kind != Kind::Profile || declaration.scope != "reviewed-alternatives" {
            return None;
        }
        let mut cases: BTreeMap<_, _> = declaration
            .roles("alternative")
            .map(|id| (id, vec![]))
            .collect();
        for id in doc.roles("review") {
            let review = documents.get(&id)?;
            let condition = review.one("condition").ok()?;
            cases.get_mut(&condition)?.push(id);
        }
        Some(Self {
            argument,
            profile,
            cases,
        })
    }

    pub(crate) fn shared_edge(&self, record: Id, edge: &Link) -> bool {
        !(record == self.argument && edge.role == "review"
            || record == self.profile && edge.role == "alternative")
    }
}

impl Receipt {
    /// At a selected condition only sibling review edges lose relevance.
    /// The caller still checks permissions and independently supplied features in full.
    pub(crate) fn sibling_review_edges(
        &self,
        receipt: Id,
        condition: Id,
        inventory: &super::ReadInventory,
    ) -> BTreeSet<(Id, &'static str, Id)> {
        let mut siblings = BTreeSet::new();
        let mut receipts = BTreeSet::from([receipt]);
        let mut excluded_reviews = BTreeSet::new();
        let mut pending = Vec::new();
        let mut collect = |transcript: &Receipt, pending: &mut Vec<Id>| {
            for proof in &transcript.argument_evidence {
                let Some(branches) = transcript.branches.get(proof.branches.clone()) else {
                    continue;
                };
                if !branches
                    .iter()
                    .any(|branch| matches!(branch, super::ReceiptBranch::Review { condition: id, .. } | super::ReceiptBranch::Delegated { condition: id, .. } if *id == condition))
                {
                    continue;
                }
                let Some(doc) = inventory.documents.get(&proof.argument) else {
                    continue;
                };
                if proof.basis == Some(super::WarrantBasis::Delegated) {
                    if let Ok(original) = doc.one("receipt") {
                        pending.push(original);
                    }
                    continue;
                }
                let Some(reviews) =
                    ReviewDependencies::from_argument(proof.argument, doc, &inventory.documents)
                else {
                    continue;
                };
                for (alternative, records) in reviews.cases {
                    if alternative == condition {
                        continue;
                    }
                    siblings.insert((reviews.profile, "alternative", alternative));
                    for review in records {
                        siblings.insert((reviews.argument, "review", review));
                        excluded_reviews.insert(review);
                    }
                }
            }
        };
        collect(self, &mut pending);
        while let Some(id) = pending.pop() {
            if receipts.insert(id)
                && let Some(doc) = inventory.documents.get(&id)
                && let Ok(Some(transcript)) = super::replay::delegated_transcript(doc)
            {
                collect(&transcript, &mut pending);
            }
        }
        for id in receipts {
            if let Some(doc) = inventory.documents.get(&id) {
                for witness in doc
                    .roles("source-witness")
                    .filter(|id| excluded_reviews.contains(id))
                {
                    siblings.insert((id, "source-witness", witness));
                }
            }
        }
        siblings
    }
}

struct ReviewCriteria {
    profile: Id,
    definitions: BTreeMap<String, String>,
    reviewer_role: String,
}

impl ReviewCriteria {
    fn from_profile(id: Id, profile: &Document, claim: &Document) -> Result<Self> {
        let criteria: BTreeMap<String, String> = profile.field("criteria")?;
        let reviewer_role: String = profile.field("reviewer_role")?;
        let predicate: String = profile.field("predicate")?;
        ensure!(
            !predicate.trim().is_empty()
                && predicate == claim.field::<String>("predicate")?
                && !reviewer_role.trim().is_empty()
                && !criteria.is_empty()
                && criteria
                    .iter()
                    .all(|(name, definition)| !name.trim().is_empty()
                        && !definition.trim().is_empty()),
            "invalid or inapplicable warrant profile"
        );
        Ok(Self {
            profile: id,
            definitions: criteria,
            reviewer_role,
        })
    }

    fn evaluate_case(
        &self,
        condition: Option<Id>,
        case: &ReviewCase<'_>,
        view: &EvaluationContext<'_, '_>,
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Standing {
        let profile_id = self.profile;
        let argument_id = proof.argument;
        let mut accepted = true;
        for name in self.definitions.keys() {
            let criterion_check = match condition {
                Some(id) => format!("warrant criterion {profile_id}/{id}/{name}"),
                None => format!("warrant criterion {profile_id}/{name}"),
            };
            let key =
                super::OpenTaskKey::review_criterion(argument_id, profile_id, condition, name);
            let Some(&(review_id, review)) = case.reviews.get(name) else {
                let message = format!("missing review for {name}");
                out.open(key, &message);
                out.check(
                    &criterion_check,
                    Status::Unknown,
                    &message,
                    &[argument_id, condition.unwrap_or(profile_id)],
                );
                accepted = false;
                continue;
            };
            let verified = view.verify_criterion_review(
                review_id,
                review,
                &self.reviewer_role,
                out,
                withdrawals,
            );
            let (status, signature) = match verified {
                Ok(judgement) => judgement,
                Err(error) => {
                    let message = error.to_string();
                    out.open(key, &message);
                    out.check(
                        &criterion_check,
                        Status::Unknown,
                        &message,
                        &[argument_id, profile_id, review_id],
                    );
                    accepted = false;
                    continue;
                }
            };
            out.check(
                "review signature",
                Status::Pass,
                "verified the review signature and role against the policy. The cited source versions are readable at this snapshot",
                &[argument_id, profile_id, review_id, signature],
            );
            let sources = proof.signed_sources(review_id, review, view);
            if sources.is_empty() {
                let message =
                    "review requires a cited source distinct from its assumptions and context";
                out.open(key, message);
                out.check(
                    &criterion_check,
                    Status::Unknown,
                    message,
                    &[argument_id, profile_id, review_id],
                );
                accepted = false;
                continue;
            }
            out.check(
                &criterion_check,
                status,
                "reviewer's signed scientific judgement",
                &[review_id],
            );
            proof.reviews.push(WarrantReview {
                argument: argument_id,
                profile: profile_id,
                criterion: name.clone(),
                condition,
                review: review_id,
                signature,
                sources,
                status,
                polarity: case.polarity.clone(),
            });
            if status == Status::Unknown {
                out.open(key, &format!("review left criterion {name} open"));
            }
            accepted &= status == Status::Pass;
        }
        if !accepted {
            Standing::Unresolved
        } else if case.polarity == "pro" {
            Standing::Supported
        } else {
            Standing::Refuted
        }
    }
}

impl EvaluationContext<'_, '_> {
    pub(super) fn reviewed_warrant(
        &self,
        claim: &Document,
        argument: &Document,
        proof: &mut ArgumentEvidence,
        assessment: &mut Assessment,
        pending_cases: &BTreeSet<Id>,
    ) -> Result<Vec<Standing>> {
        let argument_id = proof.argument;
        let profile_id = argument.one("warrant-profile")?;
        ensure!(
            self.policy
                .roles("warrant-profile")
                .any(|id| id == profile_id),
            "warrant profile not admitted by the selected policy"
        );
        let profile = self.doc(profile_id, Kind::Profile)?;
        let criteria = ReviewCriteria::from_profile(profile_id, profile, claim)?;
        let claim_id = argument.one("claim")?;
        let mut cases = declared_cases(profile)?;
        if cases.len() > 1 && cases.len() > self.argument_budget / criteria.definitions.len() {
            assessment.coverage_reasons.step_budget.insert(argument_id);
            anyhow::bail!("alternative criterion checks exceed the argument budget");
        }
        for id in argument.roles("review") {
            let review = self.doc(id, Kind::Assessment)?;
            let criterion: String = review.field("criterion")?;
            ensure!(
                review.subject == claim.subject
                    && review.scope == claim.scope
                    && review.one("claim")? == claim_id
                    && review.one("warrant-profile")? == profile_id
                    && criteria.definitions.contains_key(&criterion),
                "review does not match the claim, profile or criterion"
            );
            let mut conditions = review.inputs.iter().filter(|edge| edge.role == "condition");
            let condition = conditions.next();
            ensure!(
                conditions.next().is_none()
                    && condition.is_none_or(|edge| edge.qualifier.is_empty()),
                "ambiguous review condition"
            );
            let case = cases
                .get_mut(&condition.map(|edge| edge.target))
                .context("review condition does not match the declared alternatives")?;
            ensure!(
                case.reviews.insert(criterion, (id, review)).is_none(),
                "duplicate criterion review"
            );
        }

        let out = &mut assessment.receipt;
        let withdrawals = &mut assessment.withdrawals;
        let mut bindings = vec![argument_id, profile_id];
        bindings.extend(cases.keys().flatten().copied());
        out.check(
            "warrant profile",
            Status::Pass,
            "verified the policy's exact profile, claim predicate and review bindings",
            &bindings,
        );
        let mut outcomes = Vec::with_capacity(cases.len());
        for (condition, case) in cases {
            let result = if condition.is_some_and(|id| pending_cases.contains(&id)) {
                Standing::Unresolved
            } else {
                criteria.evaluate_case(condition, &case, self, proof, out, withdrawals)
            };
            if let Some(id) = condition {
                out.branches.push(super::ReceiptBranch::Review {
                    condition: id,
                    result,
                });
            }
            outcomes.push(result);
        }
        Ok(outcomes)
    }

    fn verify_criterion_review(
        &self,
        id: Id,
        review: &Document,
        reviewer_role: &str,
        out: &mut Receipt,
        withdrawals: &mut WithdrawalChecks,
    ) -> Result<(Status, Id)> {
        let status = review.field::<Status>("status")?;
        ensure!(
            status != Status::NotApplicable,
            "required warrant criterion cannot be exempted"
        );
        for field in ["observation", "reason", "limits"] {
            ensure!(
                !review.field::<String>(field)?.trim().is_empty(),
                "missing review {field}"
            );
        }
        let assumptions: Vec<String> = review.field("assumptions")?;
        ensure!(
            assumptions.iter().all(|a| !a.trim().is_empty()),
            "empty review assumption"
        );
        // The common argument closure checks readability before evaluating the warrant.
        ensure!(
            review.roles("source-input").next().is_some(),
            "review requires a cited source version"
        );
        Ok((
            status,
            self.warrant_signature(
                id,
                &review.scope,
                reviewer_role,
                MeasurementUse::default(),
                out,
                withdrawals,
            )?,
        ))
    }
}
