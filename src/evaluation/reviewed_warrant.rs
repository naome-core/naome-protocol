//! A policy admits a profile by content ID. Each signed review explains one criterion.
use super::{
    ArgumentEvidence, Assessment, CaseWarrant, EvaluationContext, Method, Receipt, Standing,
    Status,
    correction::{MeasurementUse, WithdrawalChecks},
};
use crate::{
    profile::{Document, Kind, Link},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const METHOD: &str = "reviewed-warrant";

crate::profile::unique_json::json_object! {
    /// Provenance of one signed judgement. The review retains the authored reasoning and locators.
    #[derive(Debug, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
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
}

/// The policy pins the cases with the profile, independently of the reviews submitted.
struct ReviewCase<'a> {
    polarity: &'a str,
    reviews: BTreeMap<&'a str, (Id, &'a Document)>,
}

impl<'a> ReviewCase<'a> {
    fn new(polarity: &'a str) -> Result<Self> {
        ensure!(
            matches!(polarity, "pro" | "con"),
            "expected pro or con review polarity"
        );
        Ok(Self {
            polarity,
            reviews: BTreeMap::new(),
        })
    }
}

fn declared_cases(profile: &Document) -> Result<BTreeMap<Option<Id>, ReviewCase<'_>>> {
    let mut cases = BTreeMap::new();
    match profile.scope.as_str() {
        METHOD => {
            ensure!(
                profile.roles("alternative").next().is_none(),
                "alternatives require a reviewed-alternatives profile"
            );
            cases.insert(None, ReviewCase::new(profile.field::<&str>("polarity")?)?);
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
                let Ok(branches) = proof.branches_in(transcript) else {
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

struct ReviewCriteria<'a> {
    profile: Id,
    definitions: BTreeMap<&'a str, &'a str>,
    reviewer_role: &'a str,
}

impl<'a> ReviewCriteria<'a> {
    fn from_profile(id: Id, profile: &'a Document, claim: &Document) -> Result<Self> {
        let criteria: BTreeMap<&str, &str> = profile.field("criteria")?;
        let reviewer_role: &str = profile.field("reviewer_role")?;
        let predicate: &str = profile.field("predicate")?;
        ensure!(
            !predicate.trim().is_empty()
                && predicate == claim.field::<&str>("predicate")?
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
        for &name in self.definitions.keys() {
            let check = match condition {
                Some(id) => format!("warrant criterion {profile_id}/{id}/{name}"),
                None => format!("warrant criterion {profile_id}/{name}"),
            };
            let key =
                super::OpenTaskKey::review_criterion(argument_id, profile_id, condition, name);
            let submitted = case.reviews.get(name);
            let verified = (|| -> Result<_> {
                let &(id, review) =
                    submitted.with_context(|| format!("missing review for {name}"))?;
                let (status, signature) =
                    view.verify_criterion_review(id, review, self.reviewer_role, out, withdrawals)?;
                out.check(
                    "review signature",
                    Status::Pass,
                    "verified the review signature and role against the policy. The cited source versions are readable at this snapshot",
                    &[argument_id, profile_id, id, signature],
                );
                let sources = proof.signed_sources(id, review, view);
                ensure!(
                    !sources.is_empty(),
                    "review requires a cited source distinct from its assumptions and context"
                );
                Ok(WarrantReview {
                    argument: argument_id,
                    profile: profile_id,
                    criterion: name.into(),
                    condition,
                    review: id,
                    signature,
                    sources,
                    status,
                    polarity: case.polarity.into(),
                })
            })();
            match verified {
                Ok(review) => {
                    let status = review.status;
                    out.check(
                        &check,
                        status,
                        "reviewer's signed scientific judgement",
                        &[review.review],
                    );
                    proof.reviews.push(review);
                    if status == Status::Unknown {
                        out.open(key, &format!("review left criterion {name} open"));
                    }
                    accepted &= status == Status::Pass;
                }
                Err(error) => {
                    let message = error.to_string();
                    let inputs: &[Id] = match submitted {
                        Some((id, _)) => &[argument_id, profile_id, *id],
                        None => &[argument_id, condition.unwrap_or(profile_id)],
                    };
                    out.open(key, &message);
                    out.check(&check, Status::Unknown, &message, inputs);
                    accepted = false;
                }
            }
        }
        CaseWarrant::review(accepted, case.polarity).result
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
    ) -> Result<CaseWarrant> {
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
        if cases.len() > self.argument_budget / criteria.definitions.len() {
            assessment.coverage_reasons.step_budget.insert(argument_id);
            anyhow::bail!("criterion checks exceed the argument budget");
        }
        for id in argument.roles("review") {
            let review = self.doc(id, Kind::Assessment)?;
            let criterion: &str = review.field("criterion")?;
            ensure!(
                review.same_context(claim)
                    && review.one("claim")? == claim_id
                    && review.one("warrant-profile")? == profile_id
                    && criteria.definitions.contains_key(&criterion),
                "review does not match the claim, profile or criterion"
            );
            let condition = review
                .unqualified("condition")
                .context("ambiguous review condition")?;
            let case = cases
                .get_mut(&condition)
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
        let mut outcomes = super::Warrants::default();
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
            outcomes.include(result);
        }
        Ok(outcomes.alternatives())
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
                !review.field::<&str>(field)?.trim().is_empty(),
                "missing review {field}"
            );
        }
        let assumptions: Vec<&str> = review.field("assumptions")?;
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
