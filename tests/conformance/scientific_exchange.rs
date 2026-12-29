use super::*;
use naome_protocol::{evaluation::Receipt, store::Snapshot};

/// Both sides evaluate the evidence at the same horizon, before either receipt is exchanged.
fn assess_on_both(
    sender: &Archive,
    head: &Snapshot,
    query: &Query,
) -> Result<(Archive, Id, Receipt)> {
    let peer = Archive::memory()?;
    let imported = peer.merge_head(sender, head.id()?)?;
    let (receipt, result) = sender.assess_and_deposit(head.id()?, query)?;
    assert!(result.horizon_complete && result.frontier.is_empty());
    let (peer_id, peer_result) = peer.assess_and_deposit(imported, query)?;
    assert_eq!(peer_id, receipt);
    assert_eq!(peer_result, result);
    assert!(peer.replay_local_assessment(peer_id)?.matches);
    Ok((peer, receipt, result))
}

fn paired_measurement(
    db: &Archive,
    subject: &str,
    scope: &str,
    mode: &str,
    measured: Id,
    changes: [i64; 2],
) -> Result<Query> {
    let record = scoped(db, subject, scope);
    let policy = fixture::policy(db)?;
    let rule = fixture::measurement_rules(db, &[])?.1[2];
    let plan = record(Kind::Plan, json!({"unit":"um","threshold":100}), vec![])?;
    let release = record(
        Kind::Occurrence,
        json!({"sealed":1,"released":2,"concealed":true}),
        vec![link("plan", plan)],
    )?;
    let stable = record(
        Kind::Occurrence,
        json!({"stable":true,"mode":mode,"event":2}),
        vec![],
    )?;
    let guarantee = record(
        Kind::Guarantee,
        json!({"type":"simultaneous-absolute","radius":5,"unit":"um"}),
        vec![link("calibration", measured)],
    )?;
    let reading = |gauge, end| {
        record(
            Kind::Occurrence,
            json!({"gauge":gauge,"positions":[0,end],"mode":mode,"event":2,"unit":"um"}),
            vec![link("calibration", measured)],
        )
    };
    let claim = record(
        Kind::Claim,
        json!({"predicate":"above","unit":"um","threshold":100,"compare":{"above":"threshold"}}),
        vec![link("evidence-rule", rule)],
    )?;
    let arg = record(
        Kind::Argument,
        json!({"method":"defined-rule","event":2}),
        vec![
            link("claim", claim),
            link("science-rule", rule),
            link("plan", plan),
            link("release", release),
            link("stability", stable),
            link("guarantee", guarantee),
            link("calibration", measured),
            link("reading", reading("left", changes[0])?),
            link("reading", reading("right", changes[1])?),
        ],
    )?;
    fixture::query(claim, policy, &[arg])
}

#[test]
fn crevasse_opening_uses_the_report_for_the_measured_calibration() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};

    for (notice_bias, report_asset, expected) in [
        (None, None, Supported),
        (Some(40), Some("EXT-A"), Refuted),
        (Some(40), Some("EXT-B"), Unresolved),
        (Some(37), Some("EXT-A"), Unresolved),
        (Some(40), None, Refuted), // Historical report with no explicit calibration.
    ] {
        let db = Archive::memory()?;
        let scope = "Autumn extensometer campaign";
        let record = scoped(&db, "Glacier crevasse A", scope);
        let calibration = |asset| {
            record(
                Kind::Calibration,
                json!({"asset":asset,"mode":"axial","unit":"um","bias":0,"interval":[1,8]}),
                vec![],
            )
        };
        let measured = calibration("EXT-A")?;
        let query = paired_measurement(
            &db,
            "Glacier crevasse A",
            scope,
            "axial",
            measured,
            [128, 130],
        )?;
        let mut notice = None;
        if let Some(bias) = notice_bias {
            let links = report_asset
                .map(calibration)
                .transpose()?
                .map(|id| link("calibration", id))
                .into_iter()
                .collect();
            let report = record(Kind::Occurrence, json!({"unit":"um","bias":40}), links)?;
            let id = record(
                Kind::Notice,
                json!({"mode":"axial","bias":bias,"unit":"um","interval":[1,8]}),
                vec![link("calibration", measured), link("evidence", report)],
            )?;
            fixture::sign(&db, id, scope, "calibration", 1)?;
            notice = Some(id);
        }
        let head = db.snapshot("crevasse opening", Default::default())?;
        let (_, _, receipt) = assess_on_both(&db, &head, &query)?;
        assert_eq!(
            receipt.result,
            Some(expected),
            "{notice_bias:?}, {report_asset:?}"
        );
        match expected {
            Supported => assert_eq!(json!(receipt.branches[0])["joint"], json!([125, 133])),
            Refuted => {
                assert_eq!(json!(receipt.branches[0])["joint"], json!([85, 93]));
                assert_eq!(receipt.applicable_notices, notice.into_iter().collect());
            }
            _ => {
                assert!(receipt.branches.is_empty());
                assert!(
                    receipt
                        .checks
                        .iter()
                        .all(|c| c.test != "notice authority" || c.status != Status::Pass)
                );
            }
        }
    }
    Ok(())
}

#[test]
fn phonetic_pitch_claims_display_and_verify_the_checked_direction() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};

    let db = Archive::memory()?;
    let scope = "First and last 20 ms";
    let record = scoped(&db, "Sustained vowel token E", scope);
    let policy = fixture::policy(&db)?;
    let question = record(
        Kind::Question,
        json!({"title":"Did the pitch rise or fall?"}),
        vec![],
    )?;
    // The author supplies the permitted wording with each recording. The
    // recipient selects a rule that requires agreement with that exact text.
    let rule = fixture::evidence_rule(
        &db,
        "raw-change-above",
        json!([{
            "op":"observe", "test":"difference", "role":"reading", "field":"positions", "unit":"unit",
            "matching":["gauge","event","mode","statement","threshold"],"compare":{"above":"threshold"}
        }]),
    )?;
    for (threshold, long_form, statement, expected) in [
        (
            10,
            false,
            Some("The pitch fell by more than 10 Hz."),
            Unresolved,
        ),
        (
            10,
            false,
            Some("The pitch rose by more than 10 Hz."),
            Supported,
        ),
        (
            10,
            true,
            Some("The final reading minus the initial reading exceeds 10 Hz."),
            Supported,
        ),
        (
            25,
            false,
            Some("The pitch rose by more than 25 Hz."),
            Refuted,
        ),
        (20, false, None, Refuted),
        (
            10,
            false,
            Some("The pitch rose by more than 25 Hz."),
            Unresolved,
        ),
        (
            10,
            false,
            Some("The pitch rose by more than 10 kHz."),
            Unresolved,
        ),
        (
            10,
            false,
            Some("The pressure rose by more than 10 Hz."),
            Unresolved,
        ),
    ] {
        let authorized = if long_form {
            format!("The final reading minus the initial reading exceeds {threshold} Hz.")
        } else {
            format!("The pitch rose by more than {threshold} Hz.")
        };
        let reading = record(
            Kind::Occurrence,
            json!({"positions":[180,200],"unit":"Hz","gauge":"F0 tracker",
                "threshold":threshold, "statement":authorized}),
            vec![],
        )?;
        let mut fields = json!({"predicate":"raw-change-above","threshold":threshold,"unit":"Hz"});
        if let Some(text) = statement {
            fields["statement"] = json!(text);
        }
        let claim = record(
            Kind::Claim,
            fields,
            vec![link("question", question), link("reading", reading)],
        )?;
        let arg = record(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("science-rule", rule),
                link("claim", claim),
                link("reading", reading),
            ],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 7)?;
        let policy = independent_policy(&db, policy, arg)?;
        let head = db.snapshot("pitch measurements", Default::default())?;
        let (peer, id, receipt) =
            assess_on_both(&db, &head, &fixture::query(claim, policy, &[arg])?)?;
        assert_eq!(receipt.result, Some(expected), "{statement:?}");
        let assessed = peer.snapshot("assessed", [head.id()?].into())?;
        let view = peer.question_view(&assessed, question, 1000)?;
        assert!(!view.limited_coverage);
        let shown = view.records.iter().find(|r| r.id == claim).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(shown.text.as_deref().unwrap())?,
            json!({"predicate":"raw-change-above","threshold":threshold,"unit":"Hz"})
        );
        assert_eq!(shown.authored_text.as_deref(), statement);
        let displayed = view.records.iter().find(|r| r.id == id).unwrap();
        assert_eq!(displayed.reported_standing, Some(expected));
        assert!(
            displayed
                .links
                .iter()
                .any(|edge| edge.role == "claim" && edge.target == claim)
        );
        peer.verify_origin(&assessed, id, "synthetic")?;
        assert_eq!(receipt.claim_standing(None)?, expected);
        if expected != Unresolved {
            assert_eq!(json!(receipt.branches[0]), json!({"difference":20}));
        }
    }
    Ok(())
}

#[test]
fn dance_score_readings_are_bound_to_the_claimed_edition() -> Result<()> {
    use Standing::{Supported, Unresolved};
    let db = Archive::memory()?;
    let subject = "Study E, phrase 3";
    let scope = "Kinetography score, count 7";
    let record = scoped(&db, subject, scope);
    let original = db
        .blob(b"Autograph: step right on count 7.", Id::blob(PUBLIC))?
        .id;
    let later = db
        .blob(b"Reconstruction: step left on count 7.", Id::blob(PUBLIC))?
        .id;
    let profile = support::Reports::readings(&db)?;
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        "research-policy",
        json!({"keys":{"outcome":[fixture::public_key(8)],"data-origin":[fixture::public_key(7)]}}),
        profile.grants(),
    )?;
    let target = |text| json!({"mark":["reading",text,"count 7"]});
    let source = |id| profile::Link {
        qualifier: "mark".into(),
        ..link("source-input", id)
    };
    for (bound, claimed, observed, reported, expected) in [
        (Some(original), "step left", later, "step left", Unresolved),
        (
            Some(original),
            "step right",
            original,
            "step right",
            Supported,
        ),
        (Some(later), "step left", later, "step left", Supported),
        (
            Some(original),
            "step left",
            original,
            "step right",
            Unresolved,
        ),
        (Some(later), "step left", original, "step right", Unresolved),
        (None, "step left", later, "step left", Supported),
    ] {
        let mut links = vec![profile.claim()];
        links.extend(bound.map(source));
        let claim = record(
            Kind::Claim,
            json!({"predicate":"dance-notation","witnesses":["mark"],"values":target(claimed)}),
            links,
        )?;
        let outcome = record(
            Kind::Occurrence,
            json!({"values":target(reported)}),
            vec![profile.kind(), source(observed)],
        )?;
        fixture::sign(&db, outcome, scope, "outcome", 8)?;
        let arg = record(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("claim", claim),
                link("outcome", outcome),
                profile.method(),
            ],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 7)?;
        let head = db.snapshot("score comparison", Default::default())?;
        let (peer, id, receipt) =
            assess_on_both(&db, &head, &fixture::query(claim, policy, &[arg])?)?;
        assert_eq!(receipt.result, Some(expected));
        let cut = peer.snapshot("assessed", [head.id()?].into())?;
        peer.verify_origin(&cut, id, "synthetic")?;
        let outcomes = receipt.outcomes(None)?.unwrap_or_default();
        if expected == Supported {
            assert_eq!(outcomes.len(), 1);
            let report = outcomes.first().unwrap();
            assert_eq!(report.occurrence, outcome);
            assert_eq!(support::values(report), target(reported));
            assert_eq!(json!(report.sources), json!({"mark":[observed]}));
        } else {
            assert!(outcomes.is_empty());
        }
    }
    Ok(())
}

struct CalibrationTrial<'a> {
    subject: &'a str,
    mode: &'a str,
    notice_mode: &'a str,
    notice_interval: [i64; 2],
    report: Value,
    signed: bool,
}
impl CalibrationTrial<'_> {
    fn archive(&self) -> Result<(Archive, Query, Id, Snapshot)> {
        let db = Archive::memory()?;
        let scope = "Instrument campaign";
        let record = scoped(&db, self.subject, scope);
        let calibration = record(
            Kind::Calibration,
            json!({"asset":"P","unit":"um","bias":0,"mode":self.mode,"interval":[1,20]}),
            vec![],
        )?;
        let q = paired_measurement(&db, self.subject, scope, self.mode, calibration, [132, 134])?;
        let report = record(
            Kind::Occurrence,
            self.report.clone(),
            vec![link("calibration", calibration)],
        )?;
        let notice = record(
            Kind::Notice,
            json!({"mode":self.notice_mode,"interval":self.notice_interval,"bias":50,"unit":"um"}),
            vec![link("calibration", calibration), link("evidence", report)],
        )?;
        if self.signed {
            fixture::sign(&db, notice, scope, "calibration", 1)?;
        }
        let head = db.snapshot("instrument campaign", Default::default())?;
        Ok((db, q, notice, head))
    }
}

#[test]
fn radial_growth_corrections_need_a_report_covering_the_measurement() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};
    for (mode, interval, bias, signed, expected) in [
        ("radial", [9, 12], 50, true, Unresolved),
        ("tangential", [1, 3], 50, true, Unresolved),
        ("radial", [1, 3], 50, true, Refuted),
        ("radial", [2, 2], 50, true, Refuted),
        ("radial", [1, 3], 47, true, Unresolved),
        ("radial", [1, 3], 50, false, Supported),
    ] {
        let trial = CalibrationTrial {
            subject: "Oak T04 radial growth",
            mode: "radial",
            notice_mode: "radial",
            notice_interval: [1, 3],
            report: json!({"mode":mode,"interval":interval,"unit":"um","bias":bias}),
            signed,
        };
        let (db, q, notice, head) = trial.archive()?;
        let (_, _, receipt) = assess_on_both(&db, &head, &q)?;
        assert_eq!(receipt.result, Some(expected), "{mode} {interval:?}");
        assert_eq!(
            receipt.applicable_notices.contains(&notice),
            expected == Refuted
        );
        match expected {
            Refuted => assert_eq!(json!(receipt.branches[0])["joint"], json!([79, 87])),
            Supported => assert_eq!(json!(receipt.branches[0])["joint"], json!([129, 137])),
            _ => assert!(receipt.branches.is_empty()),
        }
    }
    Ok(())
}

#[test]
fn grading_accepts_only_the_adjudicated_notice_exclusion() -> Result<()> {
    use naome_protocol::conformance::{Case, CaseReceipt, Cases, Submissions, SuiteKey, grade};

    let (db, mut q, notice, head) = CalibrationTrial {
        subject: "Wool yarn F17 extension",
        mode: "tensile",
        notice_mode: "tensile",
        notice_interval: [6, 6],
        report: json!({"mode":"tensile","interval":[6,6],"unit":"um","bias":50}),
        signed: true,
    }
    .archive()?;
    let arg = q.arguments[0];
    let argument = db.read(&head, arg, "read")?;
    let calibration = argument.one("calibration")?;
    let withdrawal = put(
        &db,
        Kind::Notice,
        &argument.subject,
        &argument.scope,
        json!({"action":"withdraw","interval":[8,9],"reason":"Later load cycles only"}),
        vec![link("target", calibration)],
    )?;
    let signer = fixture::sign(&db, withdrawal, &argument.scope, "notice", 9)?;
    let mut policy = db.read(&head, q.policy, "read")?;
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
    q.policy = db.document(&policy, Id::blob(PUBLIC))?;
    q.required_notices.extend([notice, withdrawal]);
    let head = db.snapshot("excluded notices", [head.id()?].into())?;
    let sources: Vec<_> = argument
        .inputs
        .iter()
        .filter(|l| !matches!(l.role.as_str(), "claim" | "science-rule"))
        .map(|l| json!({"record":arg,"source":l.target}))
        .collect();
    let (_, _, receipt) = assess_on_both(&db, &head, &q)?;
    let cases = Cases::try_from([(
        "yarn".into(),
        Case {
            family: "metrology".into(),
            archive: "yarn.nao".into(),
            head: head.id()?,
            query: q.clone(),
        },
    )])?;
    let mut key = json!({"yarn":{
        "head":head.id()?, "verdict":"supported", "visible_notices":[notice,withdrawal],
        "notice_classifications":{}, "tasks":[],
        "arguments":[{"id":arg, "method":"defined-rule", "basis":"computed",
                      "result":"supported", "sources":sources, "source_required":false,
                      "uncited_required_tests":[], "applicable_notices":[], "reviews":[]}],
        "checks":[
            {"argument":arg,"test":"arithmetic replay","status":"pass",
             "inputs":argument.roles("reading").collect::<Vec<_>>(), "branches":receipt.branches},
            {"argument":arg,"test":"withdrawal applicability","status":"not_applicable",
             "inputs":[withdrawal,signer,calibration],"branches":[]},
            {"argument":arg,"test":"notice applicability","status":"not_applicable",
             "inputs":[notice],"branches":[]}
        ]
    }});
    let mut reports = Submissions::try_from([(
        "yarn".into(),
        CaseReceipt {
            head: head.id()?,
            query: q,
            receipt,
        },
    )])?;
    let expected: SuiteKey = serde_json::from_value(key.clone())?;
    let result = grade(&cases, &expected, &reports)?;
    assert_eq!(result.correct, 1, "{:?}", result.evidence_failures);
    key["yarn"]["checks"].as_array_mut().unwrap().pop();
    assert_eq!(
        grade(&cases, &serde_json::from_value(key)?, &reports)?.correct,
        0
    );
    let receipt = &reports["yarn"].receipt;
    let index = |name| receipt.checks.iter().position(|c| c.test == name).unwrap();
    let correction = index("notice applicability");
    let withdrawal = index("withdrawal applicability");
    // Both inputs are dependencies. Their roles still matter for an exclusion.
    reports.get_mut("yarn").unwrap().receipt.checks[withdrawal]
        .inputs
        .swap(1, 2);
    assert_eq!(grade(&cases, &expected, &reports)?.correct, 0);
    let checks = &mut reports.get_mut("yarn").unwrap().receipt.checks;
    checks[withdrawal].inputs.swap(1, 2);
    checks[correction].status = Status::Pass;
    assert_eq!(grade(&cases, &expected, &reports)?.correct, 0);
    Ok(())
}

#[test]
fn yarn_extension_excludes_required_corrections_outside_the_load_cycle() -> Result<()> {
    use Standing::{Refuted, Supported};
    for (mode, interval, expected) in [
        ("tensile", [6, 6], Supported),
        ("torsional", [2, 2], Supported),
        ("tensile", [2, 2], Refuted),
    ] {
        let trial = CalibrationTrial {
            subject: "Wool yarn F17 extension",
            mode: "tensile",
            notice_mode: mode,
            notice_interval: interval,
            report: json!({"mode":mode,"interval":interval,"unit":"um","bias":50}),
            signed: true,
        };
        let (db, mut q, notice, head) = trial.archive()?;
        for required in [false, true] {
            if required {
                q.required_notices.push(notice);
            }
            let (_, _, receipt) = assess_on_both(&db, &head, &q)?;
            assert_eq!(receipt.result, Some(expected));
            assert_eq!(
                receipt.applicable_notices.contains(&notice),
                expected == Refuted
            );
            if expected == Supported {
                assert_eq!(json!(receipt.branches[0])["joint"], json!([129, 137]));
                assert!(
                    receipt
                        .checks
                        .iter()
                        .any(|c| c.test == "notice applicability"
                            && c.inputs.contains(&notice)
                            && c.status == Status::NotApplicable)
                );
            } else {
                assert_eq!(json!(receipt.branches[0])["joint"], json!([79, 87]));
            }
        }
    }
    Ok(())
}

#[test]
fn the_rule_budget_covers_all_replacements_and_is_replayed_on_both_archives() -> Result<()> {
    use evaluation::ReceiptBranch;
    let (db, case) = support::seeded()?;
    let q = &case.queries[2];
    let one = fixture::notice(&db, case.calibration, 80, 1)?;
    let other = fixture::notice(&db, case.calibration, 10, 2)?;
    let rivals = db.snapshot("both labs", [case.published].into())?;
    for (view, expected) in [
        (&db.head(case.s0)?, Standing::Supported),
        (&rivals, Standing::Contested),
    ] {
        let r = evaluation::assess(&db, view, q)?;
        let Some(ReceiptBranch::Calculation { calculation }) = r.branches.last() else {
            panic!("{r:?}")
        };
        let mut bounded = q.clone();
        bounded.budget = calculation.operations;
        let (_, _, at) = assess_on_both(&db, view, &bounded)?;
        assert_eq!(at.result, Some(expected));
        if expected == Standing::Contested {
            assert_eq!(at.claim_standing(Some(one))?, Standing::Refuted);
            assert_eq!(at.claim_standing(Some(other))?, Standing::Supported);
        }
        bounded.budget -= 1;
        let (_, _, below) = assess_on_both(&db, view, &bounded)?;
        assert_eq!(below.result, Some(Standing::Unresolved));
        assert!(
            below
                .open_tasks
                .keys()
                .any(|k| k.code == "science_budget_exhausted")
        );
        assert!(below.branches.is_empty());
    }
    Ok(())
}

#[test]
fn verified_forecasts_survive_two_delegations_without_supplying_a_verdict() -> Result<()> {
    let (db, case) = support::seeded()?;
    let one = fixture::notice(&db, case.calibration, 80, 1)?;
    let other = fixture::notice(&db, case.calibration, 10, 2)?;
    let mut head = db.snapshot_id("rival forecasts", [case.published].into())?;
    for index in [0, 2] {
        let mut q = case.queries[index].clone();
        let standing = (index == 2).then_some(Standing::Contested);
        let mut evidence = None;
        for generation in 0..=2 {
            let (_, id, r) = assess_on_both(&db, &db.head(head)?, &q)?;
            assert_eq!(r.result, standing, "{generation}: {r:?}");
            let scores: std::collections::BTreeMap<_, _> = r
                .branches
                .iter()
                .filter_map(|b| Some((b.condition()?, b.score()?)))
                .collect();
            assert_eq!(
                scores,
                [(one, Status::Fail), (other, Status::Pass)].into(),
                "{index} {generation}: {r:?}"
            );
            assert_eq!(
                r.claim_standing(Some(one))?,
                if index == 2 {
                    Standing::Refuted
                } else {
                    Standing::Unresolved
                }
            );
            let sources = &r.argument_evidence[0].sources;
            assert!(!sources.is_empty());
            assert_eq!(sources, evidence.get_or_insert_with(|| sources.clone()));
            if generation == 2 {
                break;
            }
            fixture::sign(&db, id, "transition-1", "assessor", 4)?;
            let argument = put(
                &db,
                Kind::Argument,
                "bar-7",
                "transition-1",
                json!({"method":"delegated"}),
                vec![link("claim", q.target), link("receipt", id)],
            )?;
            q.arguments = argument.into();
            head = db.snapshot_id("forecast exchange", [head].into())?;
        }
    }
    Ok(())
}

#[test]
fn a_new_signature_cannot_relabel_a_score_or_drop_its_evidence() -> Result<()> {
    let (db, case) = support::seeded()?;
    let head = db.head(case.published)?;
    let recorded = db.read(&head, case.receipts[0], "read")?;
    for mutation in ["score", "value", "sources", "operations", "type", "rule"] {
        let mut changed = recorded.clone();
        let data = &mut changed.fields.get_mut("original_transcript").unwrap()["branches"];
        match mutation {
            "score" => data[0]["score"] = json!("fail"),
            "value" => data[1]["calculation"]["value"]["value"] = json!(false),
            "sources" => changed.inputs.retain(|e| e.role != "source-witness"),
            "operations" => data[1]["calculation"]["operations"] = json!(1),
            "rule" => changed.inputs.push(link("science-rule", case.calibration)),
            _ => {
                changed.fields.remove("score_only");
            }
        }
        let forged = db.document(&changed, Id::blob(PUBLIC))?;
        fixture::sign(&db, forged, "transition-1", "assessor", 4)?;
        let q = &case.queries[0];
        let argument = put(
            &db,
            Kind::Argument,
            "bar-7",
            "transition-1",
            json!({"method":"delegated"}),
            vec![link("claim", q.target), link("receipt", forged)],
        )?;
        let view = db.snapshot("signed assertion", [case.published].into())?;
        let (_, _, r) = assess_on_both(&db, &view, &with_argument(q, argument))?;
        assert!(r.result.is_none());
        assert!(r.branches.is_empty(), "{mutation}: {r:?}");
        assert!(!r.open_tasks.is_empty(), "{mutation}");
    }
    Ok(())
}

#[test]
fn disjoint_readings_leave_the_envelope_score_decidable() -> Result<()> {
    let (db, case) = support::seeded()?;
    let original = db.head(case.s0)?;
    let template = db.read(&original, case.queries[0].arguments[0], "read")?;
    let mut guarantee = db.read(&original, template.one("guarantee")?, "read")?;
    guarantee.fields.insert("radius".into(), json!(1));
    let g = db.document(&guarantee, Id::blob(PUBLIC))?;
    for (i, q) in case.queries.iter().enumerate() {
        let mut argument = db.read(&original, q.arguments[0], "read")?;
        replace_input(&mut argument, "guarantee", g);
        let q = with_argument(q, db.document(&argument, Id::blob(PUBLIC))?);
        let view = db.snapshot("empty intersection", [case.published].into())?;
        let (_, _, r) = assess_on_both(&db, &view, &q)?;
        assert_eq!(r.branches[0].score(), Some(Status::Pass));
        assert_eq!(r.branches[0].standing(), Some(Standing::Unresolved));
        assert_eq!(r.result, (i >= 2).then_some(Standing::Unresolved));
        assert_eq!(r.open_tasks.is_empty(), i < 2);
        assert_eq!(
            r.open_tasks.keys().any(|k| k.code == "joint-consistency"),
            i >= 2
        );
    }
    Ok(())
}
