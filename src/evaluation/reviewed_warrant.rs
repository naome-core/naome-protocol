//! A policy admits a profile by content ID. Each signed review explains one criterion.
use super::{ArgumentEvidence, EvaluationContext, Receipt, Standing, Status};
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const METHOD: &str = "reviewed-warrant";

/// Provenance of one signed judgement. The review retains the authored reasoning and locators.
#[derive(Debug, Serialize, Deserialize)]
pub struct WarrantReview {
    pub argument: Id,
    pub profile: Id,
    pub criterion: String,
    pub review: Id,
    pub signature: Id,
    pub sources: Vec<Id>,
    pub status: Status,
    pub polarity: String,
}

impl EvaluationContext<'_, '_> {
    pub(super) fn reviewed_warrant(
        &self,
        claim: &Document,
        argument: &Document,
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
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
        let criteria: BTreeMap<String, String> = profile.field("criteria")?;
        let reviewer_role: String = profile.field("reviewer_role")?;
        let polarity: String = profile.field("polarity")?;
        let predicate: String = profile.field("predicate")?;
        ensure!(
            Some(profile.scope.as_str()) == self.rules.arguments.review_method()
                && !predicate.trim().is_empty()
                && predicate == claim.field::<String>("predicate")?
                && matches!(polarity.as_str(), "pro" | "con")
                && !reviewer_role.trim().is_empty()
                && !criteria.is_empty()
                && criteria
                    .iter()
                    .all(|(name, definition)| !name.trim().is_empty()
                        && !definition.trim().is_empty()),
            "invalid or inapplicable warrant profile"
        );
        let claim_id = argument.one("claim")?;
        let mut reviews = BTreeMap::new();
        for id in argument.roles("review") {
            let review = self.doc(id, Kind::Assessment)?;
            let criterion: String = review.field("criterion")?;
            ensure!(
                review.subject == claim.subject
                    && review.scope == claim.scope
                    && review.one("claim")? == claim_id
                    && review.one("warrant-profile")? == profile_id
                    && criteria.contains_key(&criterion),
                "review does not match the claim, profile or criterion"
            );
            ensure!(
                reviews.insert(criterion, (id, review)).is_none(),
                "duplicate criterion review"
            );
        }

        out.check(
            "warrant profile",
            Status::Pass,
            "verified the policy's exact profile, claim predicate and review bindings",
            &[argument_id, profile_id],
        );
        let mut accepted = true;
        for name in criteria.keys() {
            // Check labels can be selected for training. Bind a disciplinary label to its profile.
            let criterion_check = format!("warrant criterion {profile_id}/{name}");
            let Some(&(review_id, review)) = reviews.get(name) else {
                out.unknown(
                    &criterion_check,
                    &format!("missing review for {name}"),
                    &[argument_id, profile_id],
                );
                accepted = false;
                continue;
            };
            let (status, signature) =
                match self.verify_criterion_review(review_id, review, &reviewer_role) {
                    Ok(judgement) => judgement,
                    Err(error) => {
                        out.unknown(
                            &criterion_check,
                            &error.to_string(),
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
            out.check(
                &criterion_check,
                status,
                "reviewer's signed scientific judgement",
                &[review_id],
            );
            // Keep the authored reasons and locators in the access-controlled review.
            let cited = proof.signed_sources(review_id, review, self);
            ensure!(
                self.rules.arguments != super::ArgumentRules::Unified || cited,
                "review requires a source distinct from its claim and policy"
            );
            proof.reviews.push(WarrantReview {
                argument: argument_id,
                profile: profile_id,
                criterion: name.clone(),
                review: review_id,
                signature,
                sources: review.roles("source-input").collect(),
                status,
                polarity: polarity.clone(),
            });
            if status == Status::Unknown {
                out.obligations
                    .insert(format!("review left criterion {name} open"));
            }
            accepted &= status == Status::Pass;
        }
        Ok(if accepted {
            vec![if polarity == "pro" {
                Standing::Supported
            } else {
                Standing::Refuted
            }]
        } else {
            Vec::new()
        })
    }

    fn verify_criterion_review(
        &self,
        id: Id,
        review: &Document,
        reviewer_role: &str,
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
        Ok((status, self.signed(id, &review.scope, reviewer_role)?))
    }
}
