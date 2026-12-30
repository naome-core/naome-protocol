//! A policy admits a profile by content ID. Each signed review explains one criterion.
use super::{
    ArgumentEvidence, Assessment, CaseWarrant, EvaluationContext, Method, Receipt, ReceiptBranch,
    Status,
    correction::{MeasurementUse, Trace},
};
use crate::prelude::*;

pub(super) const METHOD: &str = "reviewed-warrant";

json_object! {
    /// Provenance of one signed judgement. The review retains the authored reasoning and locators.
    #[derive(Debug, PartialEq)]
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

impl WarrantReview {
    pub(crate) fn criterion_test(profile: Id, condition: Option<Id>, name: &str) -> String {
        match condition {
            Some(id) => format!("warrant criterion {profile}/{id}/{name}"),
            None => format!("warrant criterion {profile}/{name}"),
        }
    }
}

/// The policy pins the cases with the profile, independently of the reviews submitted.
struct ReviewCase<'a> {
    polarity: &'a str,
    reviews: BTreeMap<&'a str, (Id, &'a Document)>,
}

fn declared_cases(profile: &Document) -> Result<BTreeMap<Option<Id>, ReviewCase<'_>>> {
    let mut cases = BTreeMap::new();
    let mut add = |condition, polarity| {
        ensure!(
            matches!(polarity, "pro" | "con"),
            "expected pro or con review polarity"
        );
        let case = ReviewCase {
            polarity,
            reviews: BTreeMap::new(),
        };
        ensure!(
            cases.insert(condition, case).is_none(),
            "duplicate review alternative"
        );
        Ok::<(), anyhow::Error>(())
    };
    match profile.scope.as_str() {
        METHOD => {
            ensure!(
                !profile.has_role("alternative"),
                "alternatives require a reviewed-alternatives profile"
            );
            add(None, profile.field("polarity")?)?;
        }
        "reviewed-alternatives" => {
            ensure!(
                !profile.fields.contains_key("polarity"),
                "an alternative declares its own review polarity"
            );
            for edge in profile.links("alternative") {
                add(Some(edge.target), &edge.qualifier)?;
            }
            ensure!(
                cases.len() >= 2,
                "an exclusive review needs at least two alternatives"
            );
        }
        _ => bail!("invalid or inapplicable warrant profile"),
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
        documents: &Documents,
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
                    .any(|branch| matches!(branch, ReceiptBranch::Review { condition: id, .. } | ReceiptBranch::Delegated { condition: id, .. } if *id == condition))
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

impl EvaluationContext<'_, '_> {
    pub(super) fn reviewed_warrant(
        &self,
        argument: &Document,
        proof: &mut ArgumentEvidence,
        assessment: &mut Assessment,
        pending_cases: &IdSet,
    ) -> Result<CaseWarrant> {
        let argument_id = proof.argument;
        let profile_id = argument.one("warrant-profile")?;
        ensure!(
            self.policy.links_to("warrant-profile", profile_id),
            "warrant profile not admitted by the selected policy"
        );
        let profile = self.doc(profile_id, Kind::Profile)?;
        let criteria: BTreeMap<&str, &str> = profile.field("criteria")?;
        let role: &str = profile.field("reviewer_role")?;
        let predicate: &str = profile.field("predicate")?;
        ensure!(
            !predicate.trim().is_empty()
                && predicate == self.claim.field::<&str>("predicate")?
                && !role.trim().is_empty()
                && !criteria.is_empty()
                && criteria
                    .iter()
                    .all(|(name, definition)| !name.trim().is_empty()
                        && !definition.trim().is_empty()),
            "invalid or inapplicable warrant profile"
        );
        let mut cases = declared_cases(profile)?;
        if cases.len() > self.query.budget / criteria.len() {
            assessment.trace.coverage.step_budget.insert(argument_id);
            bail!("criterion checks exceed the argument budget");
        }
        for id in argument.roles("review") {
            let review = self.doc(id, Kind::Assessment)?;
            let criterion: &str = review.field("criterion")?;
            ensure!(
                self.targets_claim(review)?
                    && review.one("warrant-profile")? == profile_id
                    && criteria.contains_key(criterion),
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

        let trace = &mut assessment.trace;
        let mut bindings = vec![argument_id, profile_id];
        bindings.extend(cases.keys().flatten().copied());
        trace.receipt.pass(
            "warrant profile",
            "verified the policy's exact profile, claim predicate and review bindings",
            &bindings,
        );
        let mut verify = |name: &str,
                          condition,
                          case: &ReviewCase<'_>,
                          check: &str,
                          trace: &mut Trace|
         -> Result<Status> {
            let &(id, review) = case
                .reviews
                .get(name)
                .with_context(|| format!("missing review for {name}"))?;
            let status = review.field::<Status>("status")?;
            ensure!(
                status != Status::NotApplicable,
                "required warrant criterion cannot be exempted"
            );
            let signature = self.signed_review(id, review, role, trace)?;
            trace.receipt.pass("review signature", "verified the review signature and role against the policy. The cited source versions are readable at this snapshot",
                &[argument_id, profile_id, id, signature]);
            let sources = proof.signed_sources(id, review, self);
            ensure!(
                !sources.is_empty(),
                "review requires a cited source distinct from its assumptions and context"
            );
            proof.reviews.push(WarrantReview {
                argument: argument_id,
                profile: profile_id,
                criterion: name.into(),
                condition,
                review: id,
                signature,
                sources,
                status,
                polarity: case.polarity.into(),
            });
            trace.receipt.check(
                check,
                status,
                "reviewer's signed scientific judgement",
                &[id],
            );
            Ok(status)
        };
        let mut outcomes = super::Warrants::default();
        for (condition, case) in cases {
            let mut accepted = condition.is_none_or(|id| !pending_cases.contains(&id));
            if accepted {
                for &name in criteria.keys() {
                    let check = WarrantReview::criterion_test(profile_id, condition, name);
                    let task = || {
                        super::OpenTaskKey::review_criterion(
                            argument_id,
                            profile_id,
                            condition,
                            name,
                        )
                    };
                    match verify(name, condition, &case, &check, trace) {
                        Ok(Status::Pass) => continue,
                        Ok(Status::Unknown) => trace
                            .receipt
                            .open(task(), &format!("review left criterion {name} open")),
                        Ok(_) => (),
                        Err(error) => {
                            let message = error.to_string();
                            let inputs: &[Id] = match case.reviews.get(name) {
                                Some((id, _)) => &[argument_id, profile_id, *id],
                                None => &[argument_id, condition.unwrap_or(profile_id)],
                            };
                            trace.receipt.open(task(), &message);
                            trace
                                .receipt
                                .check(&check, Status::Unknown, &message, inputs);
                        }
                    }
                    accepted = false;
                }
            }
            let result = CaseWarrant::review(accepted, case.polarity).result;
            if let Some(condition) = condition {
                trace
                    .receipt
                    .branches
                    .push(ReceiptBranch::Review { condition, result });
            }
            outcomes.include(result);
        }
        Ok(outcomes.alternatives())
    }

    pub(super) fn signed_review(
        &self,
        id: Id,
        review: &Document,
        role: &str,
        trace: &mut Trace,
    ) -> Result<Id> {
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
            review.has_role("source-input"),
            "review requires a cited source version"
        );
        self.warrant_signature(id, &review.scope, role, MeasurementUse::default(), trace)
    }
}
