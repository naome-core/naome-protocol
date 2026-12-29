//! Match each submitted witness against the caller’s adjudicated evidence.
use super::{EvidenceFailure, ExpectedArgument, ExpectedEvidence, assign};
use crate::{
    evaluation::{ArgumentEvidence, Check, Method, Receipt, Status, WarrantReview},
    wire::Id,
};
use std::collections::{BTreeMap, BTreeSet};

crate::profile::unique_json::json_object! {
    pub(super) struct ExpectedNotice {
        notice: Id,
        report: Option<Id>,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        signatures: BTreeSet<Id>,
    }
}

crate::profile::unique_json::json_object! {
    pub(super) struct ExpectedReview {
        review: Id,
        profile: Id,
        condition: Option<Id>,
        criterion: String,
        status: Status,
        polarity: String,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        signatures: BTreeSet<Id>,
    }
}

impl ExpectedReview {
    fn accepts(&self, review: &WarrantReview) -> bool {
        review.review == self.review
            && review.profile == self.profile
            && review.condition == self.condition
            && review.criterion == self.criterion
            && review.status == self.status
            && review.polarity == self.polarity
            && self.signatures.contains(&review.signature)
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

// Exact witnesses with the same test, status and ordered inputs are interchangeable.
fn take_check(checks: &mut [Option<&Check>], test: &str, status: Status, inputs: &[Id]) -> bool {
    checks.iter_mut().any(|entry| {
        entry
            .take_if(|c| c.status == status && c.test == test && c.inputs == inputs)
            .is_some()
    })
}

impl ExpectedArgument {
    fn review_checks(
        &self,
        key: &ExpectedEvidence,
        reviews: &[WarrantReview],
        checks: &mut [Option<&Check>],
    ) -> bool {
        if reviews.len() != self.reviews.len() {
            return false;
        }
        let mut profiles = BTreeMap::<Id, BTreeSet<Id>>::new();
        let mut matched = vec![None; reviews.len()];
        for actual in reviews {
            let profile = actual.profile;
            let criterion =
                WarrantReview::criterion_test(profile, actual.condition, &actual.criterion);
            let signature = [self.id, profile, actual.review, actual.signature];
            // A signed review can cite several locators in one source.
            let sources = self
                .sources
                .iter()
                .filter(|s| s.record == actual.review)
                .map(|s| s.source);
            if actual.argument != self.id
                || actual.sources.iter().copied().collect::<BTreeSet<_>>() != sources.collect()
                || !assign(actual, &mut matched, |slot, r| {
                    self.reviews[slot].accepts(r)
                })
                || !take_check(checks, "review signature", Status::Pass, &signature)
                || !take_check(checks, &criterion, actual.status, &[actual.review])
            {
                return false;
            }
            profiles
                .entry(profile)
                .or_default()
                .extend(actual.condition);
        }
        // The adjudicator's open tasks also bind criteria with no signed review.
        // A signed unknown already consumed its own check above.
        for task in key
            .tasks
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
            let criterion = WarrantReview::criterion_test(profile, task.condition, name);
            // An unverified submission is distinct from a missing one.
            // Neither supplies a signed judgment. Require the exact attempted
            // review and, if its signature passed, the exact signature as well.
            let adjudicated = |test: &str, status, prefix: &[Id]| {
                key.checks.iter().find(|c| {
                    c.argument == self.id
                        && c.test == test
                        && c.status == status
                        && c.inputs.len() == prefix.len() + 1
                        && c.inputs.starts_with(prefix)
                        && c.inputs[prefix.len()].is_record()
                })
            };
            let missing = [self.id, task.condition.unwrap_or(profile)];
            let attempt = adjudicated(&criterion, Status::Unknown, &[self.id, profile]);
            let expected = attempt.map_or(missing.as_slice(), |c| c.inputs.as_slice());
            if !take_check(checks, &criterion, Status::Unknown, expected) {
                return false;
            }
            if let Some(attempt) = attempt {
                if self.reviews.iter().any(|r| r.review == attempt.inputs[2]) {
                    return false;
                }
                if let Some(signature) =
                    adjudicated("review signature", Status::Pass, &attempt.inputs)
                    && !take_check(checks, &signature.test, Status::Pass, &signature.inputs)
                {
                    return false;
                }
            }
        }
        profiles.into_iter().all(|(profile, conditions)| {
            let mut inputs = vec![self.id, profile];
            inputs.extend(conditions);
            take_check(checks, "warrant profile", Status::Pass, &inputs)
        })
    }
}

impl ExpectedEvidence {
    pub(super) fn witness_failure<'a>(
        &self,
        receipt: &Receipt,
        pairs: impl Iterator<Item = (&'a ExpectedArgument, &'a ArgumentEvidence)>,
    ) -> Option<EvidenceFailure> {
        let reported = receipt
            .notice_search
            .as_ref()
            .and_then(|s| s.classified_records.as_ref());
        if reported.map_or(0, BTreeMap::len) != self.notice_classifications.len()
            || !reported.into_iter().flatten().all(|(target, signature)| {
                receipt.dependencies.contains(signature)
                    && self
                        .notice_classifications
                        .get(target)
                        .is_some_and(|s| s.contains(signature))
            })
        {
            return Some(EvidenceFailure::NoticeClassificationMismatch);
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
            return Some(EvidenceFailure::NoticesMismatch);
        }
        let mut remaining: Vec<_> = receipt
            .checks
            .iter()
            .map(|check| witness_check(check).then_some(check))
            .collect();
        for (expected, arg) in pairs {
            let checks = &mut remaining[arg.checks.clone()];
            // A locally named signed assessment can share a protocol test name.
            // Only its adjudicated check can be local. Actual notices still
            // need their own witnesses, even under a signed-test method.
            let local = |inputs: &[Id]| {
                Method::identify(&expected.method) == Method::SignedTests
                    && inputs
                        .first()
                        .is_some_and(|id| !self.visible_notices.contains(id))
            };
            for entry in checks.iter_mut() {
                entry.take_if(|check| {
                    local(&check.inputs)
                        && self.checks.iter().any(|required| {
                            required.argument == expected.id
                                && required.status == check.status
                                && required.concerns(check)
                        })
                });
            }
            // An exclusion is evidence about this argument only. Another argument
            // can still apply the same notice to a different measurement.
            for exclusion in self.checks.iter().filter(|check| {
                check.argument == expected.id
                    && check.status == Status::NotApplicable
                    && !local(&check.inputs)
                    && matches!(
                        check.test.as_str(),
                        "notice applicability" | "withdrawal applicability"
                    )
            }) {
                if !exclusion.inputs.first().is_some_and(|id| {
                    self.visible_notices.contains(id)
                        && !expected.applicable_notices.iter().any(|n| n.notice == *id)
                }) || !take_check(checks, &exclusion.test, exclusion.status, &exclusion.inputs)
                {
                    return Some(EvidenceFailure::InvalidNoticeExclusion {
                        argument: expected.id,
                    });
                }
            }
            let notices = &expected.applicable_notices;
            let mut authorities = vec![None; notices.len()];
            for entry in checks.iter_mut() {
                entry.take_if(|check| {
                    check.status == Status::Pass
                        && matches!(check.test.as_str(), "notice authority" | "scoped notice")
                        && assign(*check, &mut authorities, |slot, c| notices[slot].accepts(c))
                });
            }
            if let Some(slot) = authorities.iter().position(Option::is_none) {
                return Some(EvidenceFailure::InvalidNoticeAuthority {
                    notice: notices[slot].notice,
                });
            }
            if arg
                .reviews
                .iter()
                .flat_map(|review| &review.sources)
                .any(|id| !receipt.dependencies.contains(id))
                || !expected.review_checks(self, &arg.reviews, checks)
            {
                return Some(EvidenceFailure::ReviewMismatch {
                    argument: arg.argument,
                });
            }
        }
        remaining
            .iter()
            .any(Option::is_some)
            .then_some(EvidenceFailure::UnexpectedWitnessCheck)
    }
}
