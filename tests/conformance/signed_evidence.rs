use crate::support::fixture;
use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, EvidenceFailure, Submissions, SuiteKey, grade, run},
    evaluation::{Check, NoticeSearch, Receipt, Status},
    profile::{Kind, PUBLIC},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
use std::fs;

fn editable_case(root: &std::path::Path, name: &str) -> Result<(std::path::PathBuf, Cases, Value)> {
    crate::corpus::generate(root)?;
    let suite = root.join("conformance");
    let mut cases: Cases = serde_json::from_slice(&fs::read(suite.join("cases.json"))?)?;
    cases.retain(|id, _| id == name);
    let mut key: Value = serde_json::from_slice(&fs::read(suite.join("evidence.json"))?)?;
    key.as_object_mut().unwrap().retain(|id, _| id == name);
    Ok((suite, cases, key))
}

#[test]
fn overlapping_checks_require_a_complete_assignment_in_any_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "finite-set-proof/restricted-theorem";
    let (suite, cases, key) = editable_case(dir.path(), name)?;
    let q = &cases[name].query;
    let (a, b, c) = (q.target, q.policy, q.arguments[0]);
    let mut reports = run(&suite, &cases)?;
    let original = reports[name].receipt.checks.len();
    let requirements = |required: &[Vec<Id>]| -> Result<SuiteKey> {
        let mut wanted = key.clone();
        let checks = wanted[name]["checks"].as_array_mut().unwrap();
        for inputs in required {
            checks.push(json!({"argument":c,"test":"cross-check","status":"pass",
                               "inputs":inputs,"branches":[]}));
        }
        Ok(serde_json::from_value(wanted)?)
    };
    let mut accepts = |expected: &SuiteKey, submitted: &[Vec<Id>]| -> Result<bool> {
        let r = &mut reports.get_mut(name).unwrap().receipt;
        r.checks.truncate(original);
        for inputs in submitted {
            r.checks.push(Check {
                test: "cross-check".into(),
                status: Status::Pass,
                inputs: inputs.clone(),
                basis: "control".into(),
            });
        }
        r.argument_evidence[0].checks.end = r.checks.len();
        Ok(grade(&cases, expected, &reports)?.correct == 1)
    };
    for required in [[vec![a], vec![a, b]], [vec![a, b], vec![a]]] {
        let expected = requirements(&required)?;
        assert!(accepts(&expected, &[vec![a, b], vec![a]])?);
        assert!(accepts(&expected, &[vec![a], vec![a, b]])?);
        assert!(!accepts(&expected, &[vec![a], vec![a]])?);
    }

    // Compare every three-by-three overlap pattern with all six possible assignments.
    let expected = requirements(&[vec![a], vec![b], vec![c]])?;
    for mask in 0..512 {
        let submitted = [0, 1, 2].map(|i| {
            [a, b, c]
                .into_iter()
                .enumerate()
                .filter_map(|(j, id)| (mask & (1 << (3 * i + j)) != 0).then_some(id))
                .collect::<Vec<_>>()
        });
        let possible = (0..3).any(|i| {
            (0..3).any(|j| {
                i != j
                    && submitted[i].contains(&a)
                    && submitted[j].contains(&b)
                    && submitted[3 - i - j].contains(&c)
            })
        });
        assert_eq!(accepts(&expected, &submitted)?, possible, "mask {mask:09b}");
    }
    Ok(())
}

#[test]
fn repeated_reviews_consume_distinct_entries_even_when_their_checks_agree() -> Result<()> {
    let name = "household-survey/majority-all-eligible";
    let (cases, key, reports) = super::run_cases(&[name])?;
    let mut key = json!(key);
    let mut reports = json!(reports);
    let receipt = &mut reports[name]["receipt"];
    // Keep one profile. Repeat its signed criterion and signature witnesses.
    for reviews in [
        &mut key[name]["arguments"][0]["reviews"],
        &mut receipt["argument_evidence"][0]["reviews"],
    ] {
        let entries = reviews.as_array_mut().unwrap();
        entries.extend_from_within(..);
    }
    key[name]["checks"]
        .as_array_mut()
        .unwrap()
        .extend_from_within(..);
    let checks = receipt["checks"].as_array_mut().unwrap();
    assert_eq!(checks[0]["test"], "warrant profile");
    checks.extend_from_within(1..);
    let len = checks.len();
    receipt["argument_evidence"][0]["checks"]["end"] = json!(len);
    let other = Id::record(b"also admitted by the first review");
    key[name]["arguments"][0]["reviews"][0]["signatures"]
        .as_array_mut()
        .unwrap()
        .push(json!(other));
    let key = serde_json::from_value(key)?;
    let mut reports: Submissions = serde_json::from_value(reports)?;
    assert_eq!(grade(&cases, &key, &reports)?.correct, 1);
    let arg = &mut reports.get_mut(name).unwrap().receipt.argument_evidence[0];
    arg.reviews[1].polarity = "con".into();
    for _ in 0..2 {
        let result = grade(&cases, &key, &reports)?;
        assert!(result.differences.is_empty());
        assert_eq!(
            result.evidence_failures.get(name),
            Some(&EvidenceFailure::ReviewMismatch {
                argument: cases[name].query.arguments[0],
            })
        );
        reports.get_mut(name).unwrap().receipt.argument_evidence[0]
            .reviews
            .reverse();
    }
    let receipt = &mut reports.get_mut(name).unwrap().receipt;
    receipt.argument_evidence[0].reviews[1].polarity = "pro".into();
    receipt.dependencies.insert(other);
    receipt.argument_evidence[0].reviews[1].signature = other;
    receipt
        .checks
        .iter_mut()
        .rfind(|check| check.test == "review signature")
        .unwrap()
        .inputs[3] = other;
    // The first signature fits either review, the second fits only the first.
    assert_eq!(grade(&cases, &key, &reports)?.correct, 1);
    Ok(())
}

#[test]
fn notice_witnesses_allow_overlapping_signer_sets_in_either_order() -> Result<()> {
    let name = "finite-set-proof-revised/restricted-theorem";
    let (cases, key, mut reports) = super::run_cases(&[name])?;
    let mut key = json!(key);
    let receipt = &mut reports.get_mut(name).unwrap().receipt;
    let other = Id::record(b"second admitted signature");
    receipt.dependencies.insert(other);
    let notices = key[name]["arguments"][0]["applicable_notices"]
        .as_array_mut()
        .unwrap();
    notices.extend_from_within(..);
    notices[0]["signatures"]
        .as_array_mut()
        .unwrap()
        .push(json!(other));
    let required = key[name]["checks"].as_array_mut().unwrap();
    assert_eq!(required[0]["test"], "scoped notice");
    required.extend_from_within(..);
    let proof = receipt
        .checks
        .iter()
        .find(|c| c.test == "scoped notice")
        .unwrap();
    let mut second: Check = serde_json::from_value(json!(proof))?;
    second.inputs[1] = other;
    receipt.checks.push(second);
    receipt.argument_evidence[0].checks.end += 1;
    let key = serde_json::from_value(key)?;
    for _ in 0..2 {
        assert_eq!(grade(&cases, &key, &reports)?.correct, 1);
        reports.get_mut(name).unwrap().receipt.checks.reverse();
    }
    let receipt = &mut reports.get_mut(name).unwrap().receipt;
    for check in &mut receipt.checks {
        if check.test == "scoped notice" {
            check.inputs[1] = other;
        }
    }
    assert!(matches!(
        grade(&cases, &key, &reports)?.evidence_failures.get(name),
        Some(EvidenceFailure::InvalidNoticeAuthority { .. })
    ));
    Ok(())
}

#[test]
fn required_evidence_is_consistent_per_argument_input_and_branch() -> Result<()> {
    let rivals = "rivals/score-above";
    let proof = "finite-set-proof/restricted-theorem";
    let survey = "household-survey/distinct-households";
    let (cases, key, reports) = super::run_cases(&[rivals, proof, survey])?;
    let original = serde_json::to_value(reports)?;
    let check = |case: &str, change: &dyn Fn(&mut Receipt), accepted: bool| -> Result<()> {
        let mut reports: Submissions = serde_json::from_value(original.clone())?;
        change(&mut reports.get_mut(case).unwrap().receipt);
        let result = grade(&cases, &key, &reports)?;
        assert!(result.differences.is_empty());
        assert_eq!(
            result.evidence_failures.contains_key(case),
            !accepted,
            "{case}"
        );
        assert_eq!(result.correct, cases.len() - usize::from(!accepted));
        Ok(())
    };
    // Two passing replays and opposite score outcomes legitimately cite the same inputs.
    check(rivals, &|r| r.checks.reverse(), true)?;
    for test in [
        "arithmetic replay",
        "forecast score",
        "scope and exposure",
        "acquisition policy",
    ] {
        check(
            rivals,
            &|r| {
                let item = r
                    .checks
                    .iter_mut()
                    .find(|c| c.test == test && c.status == Status::Pass)
                    .unwrap();
                item.status = Status::Fail;
            },
            false,
        )?;
    }
    check(
        rivals,
        &|r| {
            let index = r
                .checks
                .iter()
                .position(|c| c.test == "arithmetic replay")
                .unwrap();
            r.checks.remove(index);
            r.argument_evidence[0].checks.end -= 1;
        },
        false,
    )?;
    for case in [proof, survey] {
        let name = "defined-rule";
        for (supplement, in_range) in [(false, true), (false, false), (true, true)] {
            check(
                case,
                &|r| {
                    let item = r.checks.iter().find(|c| c.test == name).unwrap();
                    r.checks.push(Check {
                        test: if supplement {
                            "additional metric"
                        } else {
                            name
                        }
                        .to_owned(),
                        status: Status::Fail,
                        inputs: item.inputs.clone(),
                        basis: "unsatisfied".into(),
                    });
                    if in_range {
                        r.argument_evidence[0].checks.end += 1;
                    }
                },
                supplement,
            )?;
        }
        check(
            case,
            &|r| {
                let item = r.checks.iter().find(|c| c.test == name).unwrap();
                let id = item
                    .inputs
                    .iter()
                    .find(|id| **id != r.argument_evidence[0].argument)
                    .unwrap();
                r.dependencies.remove(id);
            },
            false,
        )?;
        check(
            case,
            &|r| {
                let target = r.argument_evidence[0].argument;
                let unrelated = *r.dependencies.iter().find(|&&id| id != target).unwrap();
                r.notice_search = Some(NoticeSearch {
                    complete: true,
                    classified_records: Some([(target, unrelated)].into()),
                    unresolved_records: Default::default(),
                });
            },
            false,
        )?;
    }
    Ok(())
}

#[test]
fn grader_requires_the_exact_notice_and_review_evidence_even_when_verdicts_match() -> Result<()> {
    let rivals = "rivals/above";
    let reading = "manuscript-s0/reading";
    let revised = "manuscript-s1/reading";
    let (cases, key, reports) = super::run_cases(&[rivals, reading, revised])?;
    let original = serde_json::to_value(reports)?;
    let reject = |case: &str, change: fn(&mut Receipt)| -> Result<()> {
        let mut reports: Submissions = serde_json::from_value(original.clone())?;
        change(&mut reports.get_mut(case).unwrap().receipt);
        let result = grade(&cases, &key, &reports)?;
        assert!(result.differences.is_empty());
        assert_eq!(result.correct, cases.len() - 1, "{case}");
        assert_eq!(result.evidence_failures.keys().collect::<Vec<_>>(), [case]);
        Ok(())
    };
    reject(rivals, |r| r.applicable_notices.clear())?;
    reject(rivals, |r| r.visible_notices.clear())?;
    reject(reading, |r| {
        r.applicable_notices.insert(r.argument_evidence[0].argument);
    })?;
    reject(revised, |r| r.applicable_notices.clear())?;
    reject(revised, |r| {
        let signature = r.argument_evidence[0].reviews[0].signature;
        r.checks
            .iter_mut()
            .find(|c| c.test == "scoped notice")
            .unwrap()
            .inputs[1] = signature;
    })?;
    reject(rivals, |r| {
        r.checks
            .iter_mut()
            .find(|c| c.test == "notice authority")
            .unwrap()
            .status = Status::Fail;
    })?;
    reject(rivals, |r| {
        r.checks.push(naome_protocol::evaluation::Check {
            test: "notice applicability".into(),
            inputs: vec![*r.applicable_notices.first().unwrap()],
            status: Status::NotApplicable,
            basis: "outside the measurement interval".into(),
        });
        r.argument_evidence[0].checks.end += 1;
    })?;
    reject(revised, |r| {
        let notice = r.checks.iter().find(|c| c.test == "scoped notice").unwrap();
        r.checks.push(naome_protocol::evaluation::Check {
            test: "withdrawal applicability".into(),
            inputs: notice.inputs.clone(),
            status: Status::NotApplicable,
            basis: "outside the withdrawn scope".into(),
        });
        r.argument_evidence.last_mut().unwrap().checks.end += 1;
    })?;
    reject(rivals, |r| {
        let mut checks = r.checks.iter_mut().filter(|c| c.test == "notice authority");
        let first = checks.next().unwrap();
        let second = checks.next().unwrap();
        std::mem::swap(&mut first.inputs[1], &mut second.inputs[1]);
    })?;
    reject(rivals, |r| {
        let check = r
            .checks
            .iter()
            .find(|c| c.test == "notice authority")
            .unwrap();
        r.dependencies.remove(&check.inputs[1]);
    })?;
    reject(rivals, |r| {
        let check = r
            .checks
            .iter()
            .find(|c| c.test == "notice authority")
            .unwrap();
        r.checks.push(naome_protocol::evaluation::Check {
            test: check.test.clone(),
            inputs: check.inputs.clone(),
            status: Status::Fail,
            basis: "conflicting report".into(),
        });
    })?;
    reject(reading, |r| r.argument_evidence[0].reviews.clear())?;
    reject(reading, |r| {
        r.dependencies
            .remove(&r.argument_evidence[0].reviews[0].sources[0]);
    })?;
    reject(reading, |r| {
        r.checks
            .iter_mut()
            .find(|c| c.test == "warrant profile")
            .unwrap()
            .inputs
            .push(r.argument_evidence[1].argument);
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].signature = r.argument_evidence[1].reviews[0].signature;
    })?;
    reject(reading, |r| {
        let other = r.argument_evidence[1].reviews[0].signature;
        r.argument_evidence[0].reviews[0].signature = other;
        r.checks
            .iter_mut()
            .find(|c| c.test == "review signature")
            .unwrap()
            .inputs[3] = other;
    })?;
    reject(reading, |r| {
        r.checks
            .iter_mut()
            .find(|c| c.test == "review signature")
            .unwrap()
            .status = Status::Fail;
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].polarity = "con".into()
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].criterion = "origin".into()
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].status = Status::Unknown
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].sources.clear()
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].condition = Some(r.argument_evidence[1].argument)
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].profile = r.argument_evidence[1].reviews[0].profile
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].argument = r.argument_evidence[1].argument
    })?;
    reject(reading, |r| {
        r.argument_evidence[0].reviews[0].review = r.argument_evidence[1].reviews[0].review
    })?;

    let mut translated: Submissions = serde_json::from_value(original)?;
    let r = &mut translated.get_mut(reading).unwrap().receipt;
    let sources = &mut r.argument_evidence[0].reviews[0].sources;
    sources.reverse();
    // Two locators can resolve to the same source record.
    sources.push(sources[0]);
    r.checks.push(naome_protocol::evaluation::Check {
        test: "additional transcription check".into(),
        inputs: vec![r.argument_evidence[0].reviews[0].review],
        status: Status::Pass,
        basis: "edited reading".into(),
    });
    for check in &mut r.checks {
        check.basis = "independently described".into();
    }
    assert_eq!(grade(&cases, &key, &translated)?.correct, cases.len());

    let mut obsolete = serde_json::to_value(&key)?;
    obsolete[reading]
        .as_object_mut()
        .unwrap()
        .remove("notice_classifications");
    assert!(serde_json::from_value::<SuiteKey>(obsolete).is_err());
    for field in ["applicable_notices", "reviews"] {
        let mut obsolete = serde_json::to_value(&key)?;
        obsolete[reading]["arguments"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(serde_json::from_value::<SuiteKey>(obsolete).is_err());
    }
    Ok(())
}

#[test]
fn another_admitted_editor_can_sign_the_same_judgement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "manuscript-s0/reading";
    let (suite, mut cases, mut key) = editable_case(dir.path(), name)?;
    let mut reports = run(&suite, &cases)?;
    let entry = reports.get_mut(name).unwrap();
    let (archive, _) = Archive::open_verified(
        suite.join(&cases[name].archive),
        cases[name].head,
        Default::default(),
    )?;
    let r = &mut entry.receipt;
    let review = &mut r.argument_evidence[0].reviews[0];
    let scope = archive.read_head(entry.head, review.review, "read")?.scope;
    let other = fixture::sign(&archive, review.review, &scope, "editor", 11)?;
    assert_ne!(other, review.signature);
    entry.head = archive.snapshot_id("both admitted editors", [entry.head].into())?;
    key[name]["head"] = json!(entry.head);
    cases.get_mut(name).unwrap().head = entry.head;
    r.dependencies.remove(&review.signature);
    r.dependencies.insert(other);
    review.signature = other;
    r.checks
        .iter_mut()
        .find(|c| c.test == "review signature")
        .unwrap()
        .inputs[3] = other;
    assert_eq!(
        grade(&cases, &serde_json::from_value(key.clone())?, &reports)?.correct,
        0
    );
    key[name]["arguments"][0]["reviews"][0]["signatures"]
        .as_array_mut()
        .unwrap()
        .push(json!(other));
    let key = serde_json::from_value(key)?;
    assert_eq!(grade(&cases, &key, &reports)?.correct, 1);
    Ok(())
}

#[test]
fn a_partial_archive_requires_the_adjudicated_classification_and_its_dependency() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "finite-set-proof/restricted-theorem";
    let (suite, mut cases, mut key) = editable_case(dir.path(), name)?;
    let case = cases.get_mut(name).unwrap();
    let head = case.head;
    let (archive, _) = Archive::open_verified(suite.join(&case.archive), head, Default::default())?;
    let mut policy = archive.read_head(head, case.query.policy, "read")?;
    let signer = fixture::fixture_key(27);
    policy.fields.get_mut("keys").unwrap()["notice-search-exclusion"] =
        json!([hex::encode(signer.verifying_key().to_bytes())]);
    case.query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    let hidden = fixture::put(
        &archive,
        Kind::Occurrence,
        "other",
        "other",
        json!({}),
        vec![],
    )?;
    let cut = archive.snapshot("complete", [head].into())?;
    let signature = archive.certify_notice_search_exclusion(&cut, hidden, &signer)?;
    let signed = archive.snapshot("signed", [cut.id()?].into())?;
    case.head = signed.id()?;
    case.archive = "classified.nao".into();
    archive.extract(
        case.head,
        suite.join(&case.archive),
        &naome_protocol::store::Selection::Except([hidden].into()),
        Default::default(),
    )?;
    key[name]["head"] = json!(signed.id()?);
    key[name]["notice_classifications"] = json!({(hidden.to_string()):[signature]});
    let key: SuiteKey = serde_json::from_value(key)?;
    let mut reports = run(&suite, &cases)?;
    assert_eq!(grade(&cases, &key, &reports)?.correct, 1);
    let receipt = &mut reports.get_mut(name).unwrap().receipt;
    assert!(receipt.dependencies.remove(&signature));
    assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    let receipt = &mut reports.get_mut(name).unwrap().receipt;
    receipt.dependencies.insert(signature);
    receipt.notice_search.as_mut().unwrap().classified_records =
        Some([(hidden, cases[name].query.policy)].into());
    assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    reports.get_mut(name).unwrap().receipt.notice_search = None;
    assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    Ok(())
}
