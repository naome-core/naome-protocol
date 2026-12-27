//! Adjudicate signed evidence from the original archive, independently of any submission.
use super::{ExpectedArgument, ExpectedEvidence, RequiredCheck};
use crate::{
    evaluation::{Check, OpenTaskKey, ReadInventory, Receipt, Status, WarrantReview},
    profile::{PublicKey, RESEARCH_POLICY, verify_attestation},
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExpectedNotice {
    notice: Id,
    report: Option<Id>,
    signatures: BTreeSet<Id>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExpectedReview {
    review: Id,
    profile: Id,
    condition: Option<Id>,
    criterion: String,
    status: Status,
    polarity: String,
    signatures: BTreeSet<Id>,
}

impl ExpectedArgument {
    /// Fixture authors select the signed checks. Recover their witnesses from the
    /// selected snapshot and policy without running the evaluator.
    pub(super) fn bind_witnesses(
        &mut self,
        archive: &Archive,
        view: &Snapshot,
        inventory: &ReadInventory,
        policy: Id,
        checks: &[RequiredCheck],
    ) -> Result<()> {
        let read = |id| archive.read(view, id, "read");
        let signatures = |id, scope: &str, role: &str| -> Result<BTreeSet<Id>> {
            let keys: BTreeMap<String, BTreeSet<PublicKey>> = read(policy)?.field("keys")?;
            let trusted = keys.get(role).context("missing adjudicated authority")?;
            let admitted: BTreeSet<_> = inventory
                .attestations(id)
                .filter_map(|(signature, doc)| {
                    verify_attestation(doc, id, scope, role, RESEARCH_POLICY, trusted)
                        .is_ok()
                        .then_some(signature)
                })
                .collect();
            ensure!(
                !admitted.is_empty(),
                "missing adjudicated signature for {id}"
            );
            Ok(admitted)
        };
        for check in checks
            .iter()
            .filter(|c| c.argument == self.id && c.status == Status::Pass)
        {
            match (check.test.as_str(), check.inputs.as_slice()) {
                ("notice authority", &[notice, report]) => {
                    let original = read(notice)?;
                    ensure!(
                        original.one("evidence")? == report,
                        "wrong calibration report"
                    );
                    self.applicable_notices.push(ExpectedNotice {
                        notice,
                        report: Some(report),
                        signatures: signatures(notice, &original.scope, "calibration")?,
                    });
                }
                ("scoped notice", &[notice]) => {
                    self.applicable_notices.push(ExpectedNotice {
                        notice,
                        report: None,
                        signatures: signatures(notice, &read(notice)?.scope, "notice")?,
                    });
                }
                ("review signature", &[review]) => {
                    let judgement = read(review)?;
                    let profile = judgement.one("warrant-profile")?;
                    let declaration = read(profile)?;
                    let argument = read(self.id)?;
                    ensure!(
                        argument.one("warrant-profile")? == profile
                            && argument.roles("review").any(|id| id == review),
                        "review is outside its adjudicated argument"
                    );
                    let condition = judgement.roles("condition").next();
                    let polarity = match condition {
                        None => declaration.field("polarity")?,
                        Some(id) => declaration
                            .inputs
                            .iter()
                            .find(|edge| edge.role == "alternative" && edge.target == id)
                            .context("missing adjudicated review condition")?
                            .qualifier
                            .clone(),
                    };
                    self.reviews.push(ExpectedReview {
                        review,
                        profile,
                        condition,
                        criterion: judgement.field("criterion")?,
                        status: judgement.field("status")?,
                        polarity,
                        signatures: signatures(
                            review,
                            &judgement.scope,
                            &declaration.field::<String>("reviewer_role")?,
                        )?,
                    });
                }
                ("notice authority" | "scoped notice" | "review signature", _) => {
                    anyhow::bail!("invalid input list for {}", check.test)
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn matches_review(&self, expected: &ExpectedReview, actual: &WarrantReview) -> bool {
        let sources: BTreeSet<_> = self
            .sources
            .iter()
            .filter(|source| source.record == expected.review)
            .map(|source| source.source)
            .collect();
        actual.argument == self.id
            && actual.review == expected.review
            && actual.profile == expected.profile
            && actual.condition == expected.condition
            && actual.criterion == expected.criterion
            && actual.status == expected.status
            && actual.polarity == expected.polarity
            && expected.signatures.contains(&actual.signature)
            // A signed review can cite several locators in one source.
            && actual.sources.iter().copied().collect::<BTreeSet<_>>() == sources
    }
}

impl ExpectedNotice {
    fn accepts(&self, check: &Check) -> bool {
        match (check.test.as_str(), check.inputs.as_slice(), self.report) {
            ("notice authority", &[id, signature, report], Some(expected)) => {
                id == self.notice && report == expected && self.signatures.contains(&signature)
            }
            ("scoped notice", &[id, signature], None) => {
                id == self.notice && self.signatures.contains(&signature)
            }
            _ => false,
        }
    }
}

fn witness_check(check: &Check) -> bool {
    // Applicability can contradict an otherwise valid authority check. Reserve
    // the protocol's notice and review checks, leaving other tests to the caller.
    matches!(
        check.test.as_str(),
        "notice authority"
            | "notice applicability"
            | "scoped notice"
            | "withdrawal applicability"
            | "input correction authority"
            | "input correction applicability"
            | "calibration correction"
            | "delegated calibration applicability"
            | "notice freshness"
            | "notice freshness witness"
            | "required freshness notice applicability"
            | "warrant profile"
            | "review signature"
    ) || check.test.starts_with("warrant criterion ")
}

// A signed check can justify only one use. Keep the original indices so a
// matching check in a different argument cannot satisfy this obligation.
fn take_check(
    checks: &mut [Option<&Check>],
    status: Status,
    matches: impl Fn(&Check) -> bool,
) -> bool {
    checks.iter_mut().any(|entry| {
        entry
            .take_if(|check| check.status == status && matches(check))
            .is_some()
    })
}

fn criterion_test(profile: Id, condition: Option<Id>, name: &str) -> String {
    match condition {
        Some(id) => format!("warrant criterion {profile}/{id}/{name}"),
        None => format!("warrant criterion {profile}/{name}"),
    }
}

impl ExpectedArgument {
    fn review_checks(
        &self,
        tasks: &BTreeSet<OpenTaskKey>,
        reviews: &[WarrantReview],
        checks: &mut [Option<&Check>],
    ) -> bool {
        if reviews.len() != self.reviews.len() {
            return false;
        }
        let mut profiles = BTreeMap::<Id, BTreeSet<Id>>::new();
        for review in &self.reviews {
            let Some(actual) = reviews.iter().find(|r| self.matches_review(review, r)) else {
                return false;
            };
            let profile = review.profile;
            profiles
                .entry(profile)
                .or_default()
                .extend(review.condition);
            let criterion = criterion_test(profile, review.condition, &review.criterion);
            if !take_check(checks, Status::Pass, |check| {
                check.test == "review signature"
                    && check.inputs == [self.id, profile, review.review, actual.signature]
            }) || !take_check(checks, review.status, |check| {
                check.test == criterion && check.inputs == [review.review]
            }) {
                return false;
            }
        }
        // The adjudicator's open tasks also bind criteria with no signed review.
        // A signed unknown already consumed its own check above.
        for task in tasks
            .iter()
            .filter(|task| task.argument == Some(self.id) && task.code == "review-criterion")
        {
            let (Some(&profile), Some(name)) = (task.inputs.first(), task.criterion.as_deref())
            else {
                return false;
            };
            if task.inputs.len() != 1 {
                return false;
            }
            if let Some(review) = self.reviews.iter().find(|r| {
                r.profile == profile && r.condition == task.condition && r.criterion == name
            }) {
                if review.status != Status::Unknown {
                    return false;
                }
                continue;
            }
            profiles.entry(profile).or_default().extend(task.condition);
            let criterion = criterion_test(profile, task.condition, name);
            if !take_check(checks, Status::Unknown, |check| {
                check.test == criterion
                    && check.inputs == [self.id, task.condition.unwrap_or(profile)]
            }) {
                return false;
            }
        }
        profiles.into_iter().all(|(profile, conditions)| {
            let mut inputs = vec![self.id, profile];
            inputs.extend(conditions);
            take_check(checks, Status::Pass, |check| {
                check.test == "warrant profile" && check.inputs == inputs
            })
        })
    }
}

impl ExpectedEvidence {
    pub(super) fn witness_failure(&self, receipt: &Receipt) -> Option<String> {
        let reported = receipt
            .notice_search
            .as_ref()
            .and_then(|s| s.classified_records.as_ref());
        if reported.map_or(0, BTreeMap::len) != self.notice_classifications.len()
            || self
                .notice_classifications
                .iter()
                .any(|(target, signatures)| {
                    !reported
                        .and_then(|m| m.get(target))
                        .is_some_and(|signature| {
                            signatures.contains(signature)
                                && receipt.dependencies.contains(signature)
                        })
                })
        {
            return Some("missing or unverified notice classification".into());
        }
        let applied = self
            .arguments
            .iter()
            .flat_map(|arg| arg.applicable_notices.iter().map(|n| n.notice))
            .collect::<BTreeSet<_>>();
        if receipt.visible_notices != self.visible_notices
            || receipt.applicable_notices != applied
            || !applied.is_subset(&self.visible_notices)
        {
            return Some("visible or applicable notices differ".into());
        }
        let mut remaining: Vec<_> = receipt
            .checks
            .iter()
            .map(|check| witness_check(check).then_some(check))
            .collect();
        for expected in &self.arguments {
            let Some(arg) = receipt
                .argument_evidence
                .iter()
                .find(|arg| arg.argument == expected.id)
            else {
                return Some(format!("missing argument {}", expected.id));
            };
            let checks = &mut remaining[arg.checks.clone()];
            // An exclusion is evidence about this argument only. Another argument
            // can still apply the same notice to a different measurement.
            for exclusion in self.checks.iter().filter(|check| {
                check.argument == expected.id
                    && check.status == Status::NotApplicable
                    && matches!(
                        check.test.as_str(),
                        "notice applicability" | "withdrawal applicability"
                    )
            }) {
                if !exclusion.inputs.first().is_some_and(|id| {
                    self.visible_notices.contains(id)
                        && !expected.applicable_notices.iter().any(|n| n.notice == *id)
                }) || !take_check(checks, Status::NotApplicable, |check| {
                    check.test == exclusion.test && check.inputs == exclusion.inputs
                }) {
                    return Some(format!(
                        "invalid notice exclusion for argument {}",
                        expected.id
                    ));
                }
            }
            for notice in &expected.applicable_notices {
                if !take_check(checks, Status::Pass, |check| notice.accepts(check)) {
                    return Some(format!(
                        "missing or invalid notice authority for {}",
                        notice.notice
                    ));
                }
            }
            if arg
                .reviews
                .iter()
                .flat_map(|review| &review.sources)
                .any(|id| !receipt.dependencies.contains(id))
                || !expected.review_checks(&self.tasks, &arg.reviews, checks)
            {
                return Some(format!(
                    "wrong signed review evidence for argument {}",
                    arg.argument
                ));
            }
        }
        remaining
            .iter()
            .any(Option::is_some)
            .then(|| "unexpected notice or review check".into())
    }
}
