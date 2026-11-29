use super::*;
use naome_protocol::{evaluation::Receipt, investigation::Selection, store::Snapshot};

/// Both sides evaluate the evidence at the same horizon, before either receipt is exchanged.
fn assess_on_both(
    sender: &Archive,
    head: &Snapshot,
    claim: Id,
    argument: Id,
    policy: Id,
) -> Result<(Archive, Id, Receipt)> {
    let mut peer = Archive::memory()?;
    let imported = peer.import(&sender.export(head, "read")?)?;
    let query: Query = serde_json::from_value(json!({
        "target": claim, "arguments": [argument], "policy": policy, "budget": 1000
    }))?;
    let (receipt, result) = sender.assess_and_deposit(head.id()?, &query)?;
    assert!(result.horizon_complete && result.frontier.is_empty());
    let (peer_id, peer_result) = peer.assess_and_deposit(imported, &query)?;
    assert_eq!(peer_id, receipt);
    assert_eq!(peer_result, result);
    assert!(peer.replay_local_assessment(peer_id)?.matches);
    Ok((peer, receipt, result))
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
        let policy = fixture::policy(&db)?;
        let plan = record(Kind::Plan, json!({"unit":"um","threshold":100}), vec![])?;
        let release = record(
            Kind::Occurrence,
            json!({"sealed":1,"released":2,"concealed":true}),
            vec![link("plan", plan)],
        )?;
        let stable = record(
            Kind::Occurrence,
            json!({"stable":true,"mode":"axial","event":2}),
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
                json!({"gauge":gauge,"positions":[0,end],"mode":"axial","event":2,"unit":"um"}),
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
                link("reading", reading("left", 128)?),
                link("reading", reading("right", 130)?),
            ],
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
        let (_, _, receipt) = assess_on_both(&db, &head, claim, arg, policy)?;
        assert_eq!(
            receipt.result,
            Some(expected),
            "{notice_bias:?}, {report_asset:?}"
        );
        match expected {
            Supported => assert_eq!(receipt.branches[0]["joint"], json!([125, 133])),
            Refuted => {
                assert_eq!(receipt.branches[0]["joint"], json!([85, 93]));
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
        let (peer, id, receipt) = assess_on_both(&db, &head, claim, arg, policy)?;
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
        let label = peer.label(&assessed, id, "synthetic", None, None)?;
        let labeled = peer.snapshot("labeled", [assessed.id()?].into())?;
        assert_eq!(
            peer.read(&labeled, label, "read")?.fields["value"],
            json!(expected)
        );
        if expected != Unresolved {
            assert_eq!(receipt.branches, vec![json!({"raw_difference":"20"})]);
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
        (None, imaging, imaging, true),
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
        let imported = peer.import(&db.export(&head, "read")?)?;
        let decision = db.select(&head, &request)?;
        assert_eq!(peer.select(&peer.head(imported)?, &request)?, decision);
        let published = peer.snapshot("selected", [imported].into())?;
        let report = peer.read(&published, decision, "read")?;
        let scores = &report.fields["scores_in_proposal_order"];
        if selected {
            assert_eq!(report.fields["status"], "selected");
            assert_eq!(report.one("selected")?, plan);
            assert_eq!(scores, &json!([{"denominator":"2","gain_numerator":"8"}]));
        } else {
            assert_eq!(
                report.fields["status"], "abstained",
                "{proposed}, {requested}"
            );
            assert!(report.roles("selected").next().is_none());
            assert!(scores[0]["open"].as_str().is_some());
        }
    }
    Ok(())
}
