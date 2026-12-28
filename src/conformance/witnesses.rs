//! Match each submitted witness against the caller’s adjudicated evidence.
use super::{ExpectedArgument, ExpectedEvidence};
use crate::{
    evaluation::{ArgumentEvidence, Check, Method, Receipt, Status, WarrantReview},
    wire::Id,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ExpectedNotice {
        notice: Id,
        report: Option<Id>,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        signatures: BTreeSet<Id>,
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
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

impl ExpectedArgument {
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
        key: &ExpectedEvidence,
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
            let criterion = criterion_test(profile, task.condition, name);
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
            if !take_check(checks, Status::Unknown, |c| {
                c.test == criterion && c.inputs == expected
            }) {
                return false;
            }
            if let Some(attempt) = attempt {
                if self.reviews.iter().any(|r| r.review == attempt.inputs[2]) {
                    return false;
                }
                if let Some(signature) =
                    adjudicated("review signature", Status::Pass, &attempt.inputs)
                    && !take_check(checks, Status::Pass, |c| {
                        c.test == signature.test && c.inputs == signature.inputs
                    })
                {
                    return false;
                }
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
    pub(super) fn witness_failure<'a>(
        &self,
        receipt: &Receipt,
        pairs: impl Iterator<Item = (&'a ExpectedArgument, &'a ArgumentEvidence)>,
    ) -> Option<String> {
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
                || !expected.review_checks(self, &arg.reviews, checks)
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
