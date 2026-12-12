use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, Submissions, SuiteKey, grade, run},
    evaluation::{Receipt, Status},
    fixture,
    store::{Archive, Bundle},
};
use serde_json::{Value, json};
use std::fs;

#[test]
fn grader_requires_the_exact_notice_and_review_evidence_even_when_verdicts_match() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fixture::trial(dir.path())?;
    let suite = dir.path().join("conformance");
    let mut cases: Cases = serde_json::from_slice(&fs::read(suite.join("cases.json"))?)?;
    let mut key: SuiteKey = serde_json::from_slice(&fs::read(suite.join("evidence.json"))?)?;
    let rivals = "rivals/above";
    let reading = "manuscript-s0/reading";
    let revised = "manuscript-s1/reading";
    cases.retain(|name, _| [rivals, reading, revised].contains(&name.as_str()));
    key.retain(|name, _| cases.contains_key(name));
    let original = serde_json::to_value(run(&suite, &cases)?)?;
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
    r.argument_evidence[0].reviews[0].sources.reverse();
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
    fixture::trial(dir.path())?;
    let suite = dir.path().join("conformance");
    let name = "manuscript-s0/reading";
    let mut cases: Cases = serde_json::from_slice(&fs::read(suite.join("cases.json"))?)?;
    cases.retain(|id, _| id == name);
    let mut key: Value = serde_json::from_slice(&fs::read(suite.join("evidence.json"))?)?;
    key.as_object_mut().unwrap().retain(|id, _| id == name);
    let mut reports = run(&suite, &cases)?;
    let entry = reports.get_mut(name).unwrap();
    let mut archive = Archive::memory()?;
    archive.import_trusted_bundle(&Bundle::read(fs::File::open(
        suite.join(&cases[name].packet),
    )?)?)?;
    let r = &mut entry.receipt;
    let review = &mut r.argument_evidence[0].reviews[0];
    let scope = archive.read_head(entry.head, review.review, "read")?.scope;
    let other = fixture::sign(&archive, review.review, &scope, "editor", 11)?;
    assert_ne!(other, review.signature);
    entry.head = archive.snapshot_id("both admitted editors", [entry.head].into())?;
    key[name]["head"] = json!(entry.head);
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
