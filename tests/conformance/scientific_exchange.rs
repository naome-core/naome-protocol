use super::*;
use naome_protocol::learning::LabelSelector;
use naome_protocol::{evaluation::Receipt, investigation::Selection, store::Snapshot};

fn query(claim: Id, argument: Id, policy: Id) -> Result<Query> {
    Ok(serde_json::from_value(json!({
        "target": claim, "arguments": [argument], "policy": policy, "budget": 1000
    }))?)
}

/// Both sides evaluate the evidence at the same horizon, before either receipt is exchanged.
fn assess_on_both(
    sender: &Archive,
    head: &Snapshot,
    query: &Query,
) -> Result<(Archive, Id, Receipt)> {
    let mut peer = Archive::memory()?;
    let imported = peer.import_trusted_bundle(&sender.export(head, "read")?)?;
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
    let record = |kind, fields, links| put(db, kind, subject, scope, fields, links);
    let policy = fixture::policy(db)?;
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
        json!({"predicate":"above","unit":"um","threshold":100}),
        vec![],
    )?;
    let arg = record(
        Kind::Argument,
        json!({"method":"simultaneous-bounds","event":2}),
        vec![
            link("claim", claim),
            link("plan", plan),
            link("release", release),
            link("stability", stable),
            link("guarantee", guarantee),
            link("calibration", measured),
            link("reading", reading("left", changes[0])?),
            link("reading", reading("right", changes[1])?),
        ],
    )?;
    query(claim, arg, policy)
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
        let record =
            |kind, fields, links| put(&db, kind, "Glacier crevasse A", scope, fields, links);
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
fn phonetic_pitch_claims_display_and_label_the_checked_direction() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};

    let db = Archive::memory()?;
    let scope = "First and last 20 ms";
    let record =
        |kind, fields, links| put(&db, kind, "Sustained vowel token E", scope, fields, links);
    let policy = fixture::policy(&db)?;
    let question = record(
        Kind::Question,
        json!({"title":"Did the pitch rise or fall?"}),
        vec![],
    )?;
    let reading = record(
        Kind::Occurrence,
        json!({"positions":[180,200],"unit":"Hz","gauge":"F0 tracker"}),
        vec![],
    )?;
    for (threshold, statement, expected) in [
        (10, Some("The pitch fell by more than 10 Hz."), Unresolved),
        (10, Some("The pitch rose by more than 10 Hz."), Supported),
        (
            10,
            Some("The final reading minus the initial reading exceeds 10 Hz."),
            Supported,
        ),
        (25, Some("The pitch rose by more than 25 Hz."), Refuted),
        (20, None, Refuted),
        (10, Some("The pitch rose by more than 25 Hz."), Unresolved),
        (10, Some("The pitch rose by more than 10 kHz."), Unresolved),
        (
            10,
            Some("The pressure rose by more than 10 Hz."),
            Unresolved,
        ),
    ] {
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
            json!({"method":"recorded-difference","origin":"synthetic"}),
            vec![link("claim", claim), link("reading", reading)],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 7)?;
        let head = db.snapshot("pitch measurements", Default::default())?;
        let (peer, id, receipt) = assess_on_both(&db, &head, &query(claim, arg, policy)?)?;
        assert_eq!(receipt.result, Some(expected), "{statement:?}");
        let assessed = peer.snapshot("assessed", [head.id()?].into())?;
        let view = peer.question_view(&assessed, question, 1000)?;
        assert!(!view.limited_coverage);
        let shown = view.records.iter().find(|r| r.id == claim).unwrap();
        assert_eq!(
            shown.text,
            Some(format!(
                "The final reading minus the initial reading exceeds {threshold} Hz."
            ))
        );
        let displayed = view.records.iter().find(|r| r.id == id).unwrap();
        assert_eq!(displayed.reported_standing, Some(expected));
        assert!(
            displayed
                .links
                .iter()
                .any(|edge| edge.role == "claim" && edge.target == claim)
        );
        let label = peer.label(&assessed, id, "synthetic", LabelSelector::Claim)?;
        let labeled = peer.snapshot("labeled", [assessed.id()?].into())?;
        assert_eq!(
            peer.read(&labeled, label, "read")?.fields["value"],
            json!(expected)
        );
        if expected != Unresolved {
            assert_eq!(json!(receipt.branches), json!([{"raw_difference":"20"}]));
        }
    }
    Ok(())
}

#[test]
fn observing_nights_are_valued_for_the_registered_objective() -> Result<()> {
    let spectroscopy = "lost spectroscopy nights";
    let imaging = "lost imaging nights";
    for (registered, proposed, requested, selected) in [
        (Some(spectroscopy), spectroscopy, spectroscopy, true),
        (Some(spectroscopy), imaging, spectroscopy, false),
        (Some(spectroscopy), spectroscopy, imaging, false),
        (Some(spectroscopy), imaging, imaging, false),
        (None, imaging, imaging, false),
    ] {
        let db = Archive::memory()?;
        let record = |kind, fields, links| put(&db, kind, "observatory", "campaign", fields, links);
        let losses = [[0, 10], [10, 0]];
        let mut fields = json!({"losses":losses,"prior_masses":[1,1],"loss_unit":"night"});
        if let Some(objective) = registered {
            fields["objective"] = json!(objective);
        }
        let question = record(Kind::Question, fields, vec![])?;
        let plan = record(
            Kind::Plan,
            json!({"objective":proposed,"action_type":"observation","costs":{"slots":1},
            "observation_model":{"losses":losses,"joint_masses":[[1,0],[0,1]],"loss_unit":"night","acquisition_cost":1}}),
            vec![link("question", question)],
        )?;
        let request = Selection {
            question,
            proposals: [plan].into(),
            ceilings: [("slots".into(), 1)].into(),
            objective: requested.into(),
            loss_unit: "night".into(),
        };
        let head = db.snapshot("telescope time", Default::default())?;
        let mut peer = Archive::memory()?;
        let imported = peer.import_trusted_bundle(&db.export(&head, "read")?)?;
        if registered.is_none() {
            assert!(db.select(&head, &request).is_err());
            assert!(peer.select(&peer.head(imported)?, &request).is_err());
            continue;
        }
        if registered != Some(requested) {
            for (archive, snapshot) in [(&db, &head), (&peer, &peer.head(imported)?)] {
                let error = archive.select(snapshot, &request).unwrap_err();
                assert_eq!(
                    error.downcast_ref(),
                    Some(&naome_protocol::investigation::SelectionRequestMismatch::Objective)
                );
            }
            continue;
        }
        let decision = db.select(&head, &request)?;
        assert_eq!(peer.select(&peer.head(imported)?, &request)?, decision);
        let published = peer.snapshot("selected", [imported].into())?;
        let report = peer.read(&published, decision, "read")?;
        let scores = &report.fields["proposal_outcomes"];
        if selected {
            assert_eq!(report.fields["status"], "selected");
            assert_eq!(report.one("selected")?, plan);
            assert_eq!(
                scores,
                &json!([{"outcome":"scored","denominator":"2","gain_numerator":"8"}])
            );
        } else {
            assert_eq!(
                report.fields["status"], "abstained",
                "{proposed}, {requested}"
            );
            assert!(report.roles("selected").next().is_none());
            assert_eq!(
                scores[0],
                json!({"outcome":"ineligible","reason":"objective_mismatch"})
            );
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
    let record = |kind, fields, links| put(&db, kind, subject, scope, fields, links);
    let original = db
        .blob(b"Autograph: step right on count 7.", Id::blob(PUBLIC))?
        .id;
    let later = db
        .blob(b"Reconstruction: step left on count 7.", Id::blob(PUBLIC))?
        .id;
    let profile = put(
        &db,
        Kind::Profile,
        subject,
        "training-target",
        json!({"target_type":"readings"}),
        vec![],
    )?;
    let key = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        "research-policy",
        json!({"keys":{"outcome":[key(8)],"data-origin":[key(7)]}}),
        vec![],
    )?;
    let target = |text| json!({"kind":"readings","variants":[{"id":"mark","text":text,"selector":"count 7"}]});
    let source = |id| profile::Link {
        qualifier: "mark".into(),
        ..link("variant-source", id)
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
        let mut links = vec![link("target-profile", profile)];
        links.extend(bound.map(source));
        let claim = record(
            Kind::Claim,
            json!({"predicate":"training-target","target":target(claimed)}),
            links,
        )?;
        let outcome = record(
            Kind::Occurrence,
            json!({"target":target(reported)}),
            vec![link("target-profile", profile), source(observed)],
        )?;
        fixture::sign(&db, outcome, scope, "outcome", 8)?;
        let arg = record(
            Kind::Argument,
            json!({"method":"typed-outcome","origin":"synthetic"}),
            vec![link("claim", claim), link("outcome", outcome)],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 7)?;
        let head = db.snapshot("score comparison", Default::default())?;
        let (peer, id, receipt) = assess_on_both(&db, &head, &query(claim, arg, policy)?)?;
        assert_eq!(receipt.result, Some(expected));
        let cut = peer.snapshot("assessed", [head.id()?].into())?;
        let label = peer.label(&cut, id, "synthetic", LabelSelector::Claim)?;
        let labeled = peer.snapshot("labeled", [cut.id()?].into())?;
        let mut value = json!(expected);
        if expected == Supported {
            value = target(reported);
            value["reading_sources"] = json!({"mark":[observed]});
        }
        assert_eq!(peer.read(&labeled, label, "read")?.fields["value"], value);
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
        let record = |kind, fields, links| put(&db, kind, self.subject, scope, fields, links);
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
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([hex::encode(
        fixture::fixture_key(9).verifying_key().to_bytes()
    )]);
    q.policy = db.document(&policy, Id::blob(PUBLIC))?;
    q.required_notices.extend([notice, withdrawal]);
    let head = db.snapshot("excluded notices", [head.id()?].into())?;
    let sources: Vec<_> = argument
        .inputs
        .iter()
        .filter(|l| l.role != "claim")
        .map(|l| json!({"record":arg,"source":l.target}))
        .collect();
    let (_, _, receipt) = assess_on_both(&db, &head, &q)?;
    let cases = Cases::try_from([(
        "yarn".into(),
        Case {
            family: "metrology".into(),
            packet: "yarn.json".into(),
            query: q.clone(),
        },
    )])?;
    let mut key = json!({"yarn":{
        "head":head.id()?, "verdict":"supported", "visible_notices":[notice,withdrawal],
        "notice_classifications":{}, "tasks":[],
        "arguments":[{"id":arg, "method":"simultaneous-bounds", "basis":"computed",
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
