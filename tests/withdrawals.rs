pub mod support;
use support::{
    assert_rejected, assert_standing, assert_verified, replace_input, scoped, with_argument,
};

use crate::support::fixture::{self, Investigation, put};
use anyhow::{Context, Result};
use naome_protocol::{
    evaluation::{Query, Receipt, Standing, Status, assess, assess_with_coverage, deposit_receipt},
    profile::{Kind, PUBLIC, link, measurement_profile},
    review::{RejectionCode, ReviewRequest, ReviewStanding},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::json;
use support::{review_case, review_request};

const SUBJECT: &str = "bar-7";
const SCOPE: &str = "transition-1";

fn threshold_query(archive: &Archive, case: &Investigation) -> Result<Query> {
    let mut query = case.queries[2].clone();
    let mut policy = archive.read(&archive.head(case.s0)?, query.policy, "read")?;
    policy
        .fields
        .get_mut("keys")
        .context("missing policy keys")?["notice"] = json!([fixture::public_key(9)]);
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    Ok(query)
}

fn delegate(archive: &Archive, head: Id, query: &Query) -> Result<(Query, Id, Standing)> {
    let (receipt, transcript) = archive.assess_and_deposit(head, query)?;
    fixture::sign(archive, receipt, SCOPE, "assessor", 4)?;
    let argument = fixture::bar(
        archive,
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", query.target), link("receipt", receipt)],
    )?;
    Ok((
        with_argument(query, argument),
        receipt,
        transcript.result.unwrap(),
    ))
}

fn withdraw(archive: &Archive, target: Id) -> Result<Id> {
    withdrawal(
        archive,
        target,
        "record withdrawn for this transition",
        json!({}),
    )
}

fn withdrawal(
    archive: &Archive,
    target: Id,
    reason: &str,
    mut fields: serde_json::Value,
) -> Result<Id> {
    fields["action"] = json!("withdraw");
    fields["reason"] = json!(reason);
    let id = fixture::bar(archive, Kind::Notice, fields, vec![link("target", target)])?;
    fixture::sign(archive, id, SCOPE, "notice", 9)?;
    Ok(id)
}

fn raw_claim(archive: &Archive) -> Result<Id> {
    fixture::bar(
        archive,
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":200}),
        vec![link("science-rule", fixture::difference(archive)?)],
    )
}

fn raw_argument(archive: &Archive, claim: Id, reading: Id, edition: u8) -> Result<Id> {
    fixture::bar(
        archive,
        Kind::Argument,
        json!({"method":"defined-rule","edition":edition}),
        vec![
            link("claim", claim),
            link("reading", reading),
            link("science-rule", fixture::difference(archive)?),
        ],
    )
}

#[test]
fn coverage_reports_missing_sources_of_a_calibration_correction() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = &case.queries[2];
    let source = archive.blob(b"reference comparison", Id::blob(PUBLIC))?.id;
    let deposit = scoped(&archive, "lab", SCOPE);
    let report = deposit(
        Kind::Occurrence,
        json!({"unit":"um","bias":80}),
        vec![link("source-input", source)],
    )?;
    let notice = deposit(
        Kind::Notice,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1],"reason":"bias"}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    fixture::sign(&archive, notice, SCOPE, "calibration", 1)?;
    let view = archive.snapshot("corrected", [case.published].into())?;
    let peer = support::without(&archive, &view, &[source])?;

    let (receipt, gaps) = assess_with_coverage(&peer, &view, query)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert_eq!(receipt.frontier, [source].into());
    assert_eq!(gaps.unavailable_input, receipt.frontier);
    assert!(gaps.unavailable_record.is_empty());
    peer.merge_head(&archive, view.id()?)?;
    let (receipt, gaps) = assess_with_coverage(&peer, &view, query)?;
    assert_eq!(receipt.result, Some(Standing::Refuted));
    assert_eq!(gaps, Default::default());
    Ok(())
}

#[test]
fn withdrawing_the_only_correction_report_leaves_the_claim_unresolved() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let original = archive.snapshot("original", Default::default())?;
    assert_standing(&archive, &original, &query, Standing::Supported)?;

    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let corrected = archive.snapshot("corrected", [original.id()?].into())?;
    let report = archive
        .read(&corrected, correction, "read")?
        .one("evidence")?;
    let refutation = assess(&archive, &corrected, &query)?;
    assert_eq!(refutation.result, Some(Standing::Refuted));
    assert!(refutation.dependencies.contains(&report));

    let withdrawal = withdraw(&archive, report)?;
    let current = archive.snapshot("report withdrawn", [corrected.id()?].into())?;
    let receipt = assess(&archive, &current, &query)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(receipt.horizon_complete && receipt.frontier.is_empty());
    assert_eq!(receipt.applicable_notices, [correction, withdrawal].into());
    let impact = archive.impact_head(current.id()?, withdrawal, 1000, Some(query.policy))?;
    assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
    assert!(impact.by_kind["argument"].contains(&query.arguments[0]));
    let head = current.id()?;
    let federation = naome_protocol::store::custody::Federation::new([head].into())?;
    let review = federation.corrections(&[(&archive, head)], query.arguments[0], 1000)?;
    assert_eq!(review.notices, receipt.applicable_notices);
    assert!(receipt.branches.is_empty());
    assert!(!receipt.obligations().is_empty());
    assert_eq!(
        serde_json::to_value(assess(&archive, &corrected, &query)?)?,
        serde_json::to_value(refutation)?
    );
    Ok(())
}

#[test]
fn correction_warrants_follow_the_surviving_attestation_and_route_each_withdrawal() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let mut signatures = [
        fixture::sign(&archive, correction, SCOPE, "calibration", 1)?,
        fixture::sign(&archive, correction, SCOPE, "calibration", 2)?,
    ];
    signatures.sort();
    let corrected = archive.snapshot("two attested signatures", [case.s0].into())?;
    let first = withdraw(&archive, signatures[0])?;
    let after_one = archive.snapshot("one attestation withdrawn", [corrected.id()?].into())?;
    let receipt = assess(&archive, &after_one, &query)?;
    assert_eq!(receipt.result, Some(Standing::Refuted));
    assert!(receipt.horizon_complete && receipt.obligations().is_empty());
    assert!(receipt.dependencies.contains(&signatures[1]));
    assert!(!receipt.dependencies.contains(&signatures[0]));
    let second = withdraw(&archive, signatures[1])?;
    let after_both = archive.snapshot("both attestations withdrawn", [after_one.id()?].into())?;
    let unsupported = assess(&archive, &after_both, &query)?;
    assert_eq!(unsupported.result, Some(Standing::Unresolved));
    assert_eq!(
        unsupported.applicable_notices,
        [correction, first, second].into()
    );
    let correction_withdrawal = withdraw(&archive, correction)?;
    let head = archive.snapshot_id(
        "correction and attestations withdrawn",
        [after_both.id()?].into(),
    )?;
    let federation = naome_protocol::store::custody::Federation::new([head].into())?;
    let review = federation.corrections(&[(&archive, head)], query.arguments[0], 1000)?;
    assert_eq!(
        review.notices,
        [correction, first, second, correction_withdrawal].into()
    );
    for withdrawal in [first, second, correction_withdrawal] {
        let impact = archive.impact_head(head, withdrawal, 1000, Some(query.policy))?;
        assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
        assert!(impact.by_kind["argument"].contains(&query.arguments[0]));
    }
    Ok(())
}

#[test]
fn question_follows_only_scoped_calibration_signatures_of_correction_notices() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let base = archive.head(case.s0)?;
    let argument = archive.read(&base, case.queries[2].arguments[0], "read")?;
    let plan = archive.read(&base, argument.one("plan")?, "read")?;
    let question = plan.one("question")?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let valid = fixture::sign(&archive, correction, SCOPE, "calibration", 1)?;
    let wrong_scope = fixture::sign(&archive, correction, "other transition", "calibration", 1)?;
    let wrong_role = fixture::sign(&archive, correction, SCOPE, "notice", 1)?;
    let before = archive.snapshot("signed correction", [case.s0].into())?;
    let report = archive.read(&before, correction, "read")?.one("evidence")?;
    let wrong_target = fixture::sign(&archive, report, SCOPE, "calibration", 1)?;
    let mut invalid = archive.read(&before, valid, "read")?;
    invalid
        .fields
        .insert("signature".into(), json!("00".repeat(64)));
    let forged = archive.document(&invalid, Id::blob(PUBLIC))?;
    let withdrawal = withdraw(&archive, valid)?;
    let unrelated = withdraw(&archive, wrong_scope)?;
    let after = archive.snapshot("withdrawn signature", [before.id()?].into())?;

    for (head, withdrawn) in [(&before, false), (&after, true)] {
        let view = archive.question_at(Some(head.id()?), question, 1000)?;
        assert!(!view.limited_coverage);
        let contains = |id| view.records.iter().any(|row| row.id == id);
        assert!(contains(correction) && contains(valid));
        assert_eq!(contains(withdrawal), withdrawn);
        for excluded in [wrong_scope, wrong_role, wrong_target, forged, unrelated] {
            assert!(!contains(excluded));
        }
    }
    Ok(())
}

#[test]
fn a_rival_correction_survives_withdrawal_of_the_other_labs_report() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let first = fixture::notice(&archive, case.calibration, 80, 1)?;
    let second = fixture::notice(&archive, case.calibration, 10, 2)?;
    let rival = archive.snapshot("rival corrections", Default::default())?;
    assert_standing(&archive, &rival, &query, Standing::Contested)?;

    let report = archive.read(&rival, first, "read")?.one("evidence")?;
    let withdrawal = withdraw(&archive, report)?;
    let current = archive.snapshot("one report withdrawn", [rival.id()?].into())?;
    let receipt = assess(&archive, &current, &query)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    assert_eq!(
        receipt.applicable_notices,
        [first, second, withdrawal].into()
    );
    assert!(matches!(
        receipt.branches.as_slice(),
        [
            naome_protocol::evaluation::ReceiptBranch::Measurement { .. },
            naome_protocol::evaluation::ReceiptBranch::Calculation { .. }
        ]
    ));
    assert_eq!(json!(receipt.branches[0])["notice"], json!(second));
    assert_eq!(json!(receipt.branches[0])["joint"], json!([220, 270]));
    let prior = deposit_receipt(&archive, &current, &query, &receipt)?;
    let other = archive.read(&rival, second, "read")?.one("evidence")?;
    let last = withdraw(&archive, other)?;
    let after = archive.snapshot("both reports withdrawn", [current.id()?].into())?;
    let open = assess(&archive, &after, &query)?;
    assert_eq!(open.result, Some(Standing::Unresolved));
    assert!(open.horizon_complete && open.branches.is_empty());
    assert_eq!(
        open.applicable_notices,
        [first, second, withdrawal, last].into()
    );
    assert!(archive.replay_local_assessment(prior)?.matches);
    assert_standing(&archive, &rival, &query, Standing::Contested)?;
    Ok(())
}

#[test]
fn calibration_withdrawal_preserves_recorded_values_but_blocks_physical_displacement() -> Result<()>
{
    let (archive, case) = support::seeded()?;
    let physical = threshold_query(&archive, &case)?;
    let argument = archive.read(&archive.head(case.s0)?, physical.arguments[0], "read")?;
    let reading = argument
        .roles("reading")
        .next()
        .context("missing reading")?;
    let target = raw_claim(&archive)?;
    let raw = Query {
        target,
        arguments: raw_argument(&archive, target, reading, 1)?.into(),
        ..physical.clone()
    };
    let conditional = Query {
        arguments: fixture::bar(
            &archive,
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", target),
                link("reading", reading),
                link("assumption", case.calibration),
                link("science-rule", fixture::difference(&archive)?),
            ],
        )?
        .into(),
        ..raw.clone()
    };

    let before = archive.snapshot("calibrated", Default::default())?;
    let original = assess(&archive, &before, &physical)?;
    assert_eq!(original.result, Some(Standing::Supported));
    assert_standing(&archive, &before, &conditional, Standing::Supported)?;
    let withdrawal = withdraw(&archive, case.calibration)?;
    let after = archive.snapshot("calibration withdrawn", [before.id()?].into())?;
    let measurement = assess(&archive, &after, &physical)?;
    assert_eq!(measurement.result, Some(Standing::Unresolved));
    assert!(measurement.applicable_notices.contains(&withdrawal));
    assert!(measurement.branches.is_empty());

    let arithmetic = assess(&archive, &after, &raw)?;
    assert_eq!(arithmetic.result, Some(Standing::Supported));
    assert!(arithmetic.horizon_complete && arithmetic.obligations().is_empty());
    assert!(arithmetic.visible_notices.contains(&withdrawal));
    assert!(arithmetic.applicable_notices.is_empty());
    assert_eq!(json!(arithmetic.branches[0]), json!({"difference":260}));
    let contingent = assess(&archive, &after, &conditional)?;
    assert_eq!(contingent.result, Some(Standing::Unresolved));
    assert!(contingent.applicable_notices.contains(&withdrawal));
    assert_eq!(
        serde_json::to_value(assess(&archive, &before, &physical)?)?,
        serde_json::to_value(original)?
    );
    Ok(())
}

#[test]
fn recorded_fields_preserve_the_same_dependencies_across_exchange_and_review() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Archive::open(dir.path().join("author.nao"))?;
    let peer = Archive::open(dir.path().join("recipient.nao"))?;
    let cal = fixture::bar(
        &db,
        Kind::Calibration,
        json!({"unit":"um","mode":"axis","interval":[0,3],"shift":1}),
        vec![],
    )?;
    let reading = fixture::bar(
        &db,
        Kind::Occurrence,
        json!({"positions":[10,15],"unit":"um","mode":"axis","event":1}),
        vec![link("calibration", cal), measurement_profile()],
    )?;
    let feature = db.blob(b"independent feature", Id::blob(PUBLIC))?.id;
    let claim = fixture::bar(
        &db,
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":4}),
        vec![],
    )?;
    let argument = fixture::bar(
        &db,
        Kind::Argument,
        json!({"method":"defined-rule","origin":"synthetic"}),
        vec![
            link("claim", claim),
            link("science-rule", fixture::difference(&db)?),
            link("reading", reading),
        ],
    )?;
    fixture::sign(&db, argument, SCOPE, "data-origin", 7)?;
    let base = fixture::policy(&db)?;
    let source = db.snapshot("original statements", Default::default())?;
    let mut policy = db.read(&source, base, "read")?;
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
    policy.inputs.push(link("admit-argument", argument));
    let labels = support::definition(
        &db,
        "standing",
        json!({"type":"datatype","constructors":{"supported":[],"unresolved":[]}}),
        vec![],
    )?;
    let method = support::definition(
        &db,
        "retain standing",
        json!({"type":"method","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
        vec![
            support::named("parameter", "x", labels),
            link("result-type", labels),
        ],
    )?;
    let synth = |all: bool, independent: bool| -> Result<_> {
        let name = if all {
            argument.to_string()
        } else {
            "a".to_owned()
        };
        let mut inputs = vec![link("method", method)];
        if !all {
            inputs.push(support::named("argument", &name, argument));
        }
        if independent {
            let plan = fixture::bar(&db, Kind::Plan, json!({}), vec![link("source-input", cal)])?;
            inputs.push(link("plan", plan));
        }
        let derivation = fixture::bar(
            &db,
            Kind::Derivation,
            json!({"facts":{"x":["standing",name]},"all_arguments":all}),
            inputs,
        )?;
        let mut p = policy.clone();
        p.inputs.extend([
            link("admit-definition", labels),
            link("admit-definition", method),
            link("synthesis", derivation),
        ]);
        db.document(&p, Id::blob(PUBLIC))
    };
    let interpretations = [synth(true, false)?, synth(false, false)?];
    let independent = synth(false, true)?;
    let admitted = db.document(&policy, Id::blob(PUBLIC))?;
    policy.inputs.retain(|e| e.target != argument);
    let declined = db.document(&policy, Id::blob(PUBLIC))?;
    let direct = fixture::query(claim, admitted, &[argument])?;
    let before = db.snapshot_id("checked inputs", [source.id()?].into())?;
    let (delegated, receipt, standing) = delegate(&db, before, &direct)?;
    assert_eq!(standing, Standing::Supported);
    let notice = withdraw(&db, cal)?;
    let challenge = fixture::bar(
        &db,
        Kind::Notice,
        json!({"action":"challenge","reason":"disputed certificate"}),
        vec![link("target", cal)],
    )?;
    fixture::sign(&db, challenge, SCOPE, "notice", 9)?;
    let after = db.snapshot_id("withdrawn calibration", [before].into())?;
    peer.merge_head(&db, before)?;
    let outside = restricted_withdrawal(&peer, reading, json!({"interval":[2,3]}))?;
    let later = peer.snapshot_id("different event", [before].into())?;
    peer.merge_head(&db, after)?;
    let view = peer.head(after)?;
    let raw = assess(&peer, &view, &direct)?;
    assert_eq!(raw.result, Some(Standing::Supported));
    assert_eq!(json!(raw.branches[0]), json!({"difference":5}));
    assert!(raw.dependencies.contains(&cal) && !raw.applicable_notices.contains(&notice));
    let required = Query {
        required_notices: vec![notice],
        ..direct.clone()
    };
    assert_standing(&peer, &view, &required, Standing::Supported)?;
    // A documentary edge can establish exclusion of a withdrawal. It
    // cannot satisfy a demand to have addressed a separate challenge.
    let (unmet, gaps) = assess_with_coverage(
        &peer,
        &view,
        &Query {
            required_notices: vec![challenge],
            ..direct.clone()
        },
    )?;
    assert!(!unmet.horizon_complete);
    assert_eq!(unmet.result, Some(Standing::Unresolved));
    assert_eq!(unmet.claim_standing(None)?, Standing::Unresolved);
    assert!(unmet.claim_standing(Some(challenge)).is_err());
    assert_eq!(gaps.unresolved_notice, [challenge].into());
    assert!(peer.replay_assessment(&view, receipt)?.matches);
    assert_standing(&peer, &view, &delegated, Standing::Supported)?;
    assert_standing(
        &peer,
        &view,
        &Query {
            policy: declined,
            ..delegated.clone()
        },
        Standing::Unresolved,
    )?;
    for policy in interpretations {
        let q = Query {
            policy,
            ..direct.clone()
        };
        for horizon in [&peer.head(before)?, &peer.head(later)?, &view] {
            let r = assess(&peer, horizon, &q)?;
            assert_eq!(r.result, Some(Standing::Supported));
            assert_eq!(
                r.synthesis.as_ref().map(|s| s.facts["x"].as_str()),
                Some("supported"),
                "{:?}",
                r.open_tasks
            );
            assert!(!r.applicable_notices.contains(&notice));
            assert!(!r.applicable_notices.contains(&outside));
        }
        let (_, gaps) = assess_with_coverage(
            &peer,
            &view,
            &Query {
                required_notices: vec![challenge],
                ..q
            },
        )?;
        assert_eq!(gaps.unresolved_notice, [challenge].into());
    }
    let separate = Query {
        policy: independent,
        ..direct.clone()
    };
    assert!(
        assess(&peer, &peer.head(before)?, &separate)?
            .synthesis
            .is_some()
    );
    let blocked = assess(&peer, &view, &separate)?;
    assert!(blocked.synthesis.is_none());
    assert!(blocked.applicable_notices.contains(&notice));
    let impact = peer.impact_head(after, notice, 1000, Some(admitted))?;
    assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
    for id in [argument, receipt, delegated.arguments[0]] {
        assert!(
            impact.by_kind.values().all(|ids| !ids.contains(&id)),
            "{id}"
        );
    }
    // Without admission the recipient has no basis for pruning the graph.
    let conservative = peer.impact_head(after, notice, 1000, Some(declined))?;
    assert!(conservative.by_kind["argument"].contains(&argument));
    let mut review = review_request(
        before,
        after,
        admitted,
        vec![review_case(feature, receipt, "first")],
    );
    review.standing = ReviewStanding::Current;
    assert_verified(&peer, &review, &[receipt])?;
    let as_feature = review_request(
        before,
        after,
        admitted,
        vec![review_case(cal, receipt, "first")],
    );
    assert_rejected(
        &peer.review_evidence(&as_feature)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    let input_notice = withdraw(&db, reading)?;
    let gone = db.snapshot_id("withdrawn input", [after].into())?;
    peer.merge_head(&db, gone)?;
    let affected = peer.impact_head(gone, input_notice, 1000, Some(admitted))?;
    for id in [argument, receipt, delegated.arguments[0]] {
        assert!(
            affected.by_kind.values().any(|ids| ids.contains(&id)),
            "{id}"
        );
    }
    for q in [&direct, &delegated] {
        assert_standing(&peer, &peer.head(gone)?, q, Standing::Unresolved)?;
    }
    review.horizon = gone;
    assert_rejected(
        &peer.review_evidence(&review)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    review.standing = ReviewStanding::Historical;
    assert_verified(&peer, &review, &[receipt])?;
    Ok(())
}

#[test]
fn recorded_fields_preserve_access_to_the_input_and_rights_of_all_sources() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let source = db
        .blob(b"read only", Id::blob(naome_protocol::profile::PUBLIC))?
        .id;
    let feature = db.blob(b"baseline", public)?.id;
    let claim = raw_claim(&db)?;
    let policy = fixture::policy(&db)?;
    let query = |access| {
        let occurrence = db.document(
            &naome_protocol::profile::Document::new(
                Kind::Occurrence,
                SUBJECT,
                SCOPE,
                json!({"unit":"um","positions":[10,215]}),
                vec![link("source-input", source)],
            )?,
            access,
        )?;
        let argument = fixture::bar(
            &db,
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("claim", claim),
                link("science-rule", fixture::difference(&db)?),
                link("reading", occurrence),
            ],
        )?;
        fixture::sign(&db, argument, SCOPE, "data-origin", 7)?;
        Ok::<_, anyhow::Error>((occurrence, fixture::query(claim, policy, &[argument])?))
    };
    let (_, readable) = query(public)?;
    let before = db.snapshot_id("read only source", Default::default())?;
    let (receipt, result) = db.assess_and_deposit(before, &readable)?;
    assert_eq!(result.result, Some(Standing::Supported));
    assert!(result.dependencies.contains(&source));
    let after = db.snapshot_id("receipt", [before].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&db, after)?;
    assert!(peer.replay_assessment(&peer.head(after)?, receipt)?.matches);
    assert!(peer.resolve_head(after, receipt, "audit").is_err());
    let review = review_request(
        before,
        after,
        policy,
        vec![review_case(feature, receipt, "first")],
    );
    assert_verified(&peer, &review, &[receipt])?;

    let denied = db.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let (hidden, restricted) = query(denied)?;
    let cut = db.snapshot("unreadable input", [after].into())?;
    let report = assess(&db, &cut, &restricted)?;
    assert_eq!(report.result, Some(Standing::Unresolved));
    assert!(report.frontier.contains(&hidden) && report.branches.is_empty());
    Ok(())
}

#[test]
fn malformed_calibration_notices_require_matching_scope_and_admitted_authority() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = &case.queries[2];
    for (scope, signer, expected) in [
        ("other-transition", None, Standing::Supported),
        ("other-transition", Some(1), Standing::Supported),
        (SCOPE, None, Standing::Supported),
        (SCOPE, Some(1), Standing::Unresolved),
    ] {
        let notice = put(
            &archive,
            Kind::Notice,
            SUBJECT,
            scope,
            json!({"reason":"comparison has no effective interval"}),
            vec![link("calibration", case.calibration)],
        )?;
        if let Some(signer) = signer {
            fixture::sign(&archive, notice, scope, "calibration", signer)?;
        }
        let head = archive.snapshot("candidate calibration correction", [case.s0].into())?;
        let receipt = assess(&archive, &head, query)?;
        assert!(receipt.horizon_complete);
        assert_eq!(receipt.result, Some(expected), "{scope} {signer:?}");
        assert_eq!(
            receipt
                .obligations()
                .iter()
                .any(|message| message.contains("missing interval")),
            expected == Standing::Unresolved
        );
    }
    Ok(())
}

#[test]
fn ambiguous_calibration_cannot_decide_a_measurement() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = &case.queries[2];
    let other = put(
        &archive,
        Kind::Calibration,
        "another certificate",
        SCOPE,
        json!({}),
        vec![],
    )?;
    let report = fixture::bar(
        &archive,
        Kind::Occurrence,
        json!({"unit":"um","bias":80}),
        vec![],
    )?;
    let notice = fixture::bar(
        &archive,
        Kind::Notice,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1]}),
        vec![
            link("calibration", case.calibration),
            link("calibration", other),
            link("evidence", report),
        ],
    )?;
    let unsigned = archive.snapshot("unsigned notice", [case.s0].into())?;
    assert_standing(&archive, &unsigned, query, Standing::Supported)?;
    fixture::sign(&archive, notice, SCOPE, "calibration", 1)?;
    let head = archive.snapshot("ambiguous notice", [unsigned.id()?].into())?;
    let assessment = assess(&archive, &head, query)?;
    assert_eq!(assessment.result, Some(Standing::Unresolved));
    assert!(!assessment.applicable_notices.contains(&notice));
    let impact = archive.impact(&head, notice, 1000)?;
    assert_eq!(impact.frontier, [notice].into());
    assert!(impact.by_kind.is_empty());
    Ok(())
}

#[test]
fn shared_guarantees_do_not_extend_a_calibration_correction_to_a_later_event() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let source = archive.head(case.s0)?;
    let first = &case.queries[2];
    let mut later = first.clone();
    let mut argument = archive.read(&source, first.arguments[0], "read")?;
    argument.fields.insert("event".into(), json!(7));
    for edge in argument.inputs.iter_mut().filter(|e| e.role == "reading") {
        let mut reading = archive.read(&source, edge.target, "read")?;
        reading.fields.insert("event".into(), json!(7));
        edge.target = archive.document(&reading, Id::blob(PUBLIC))?;
    }
    later.arguments = archive.document(&argument, Id::blob(PUBLIC))?.into();
    let before = archive.snapshot("later measurement", [case.s0].into())?;
    let receipt = assess(&archive, &before, &later)?;
    let receipt_id = deposit_receipt(&archive, &before, &later, &receipt)?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let head = archive.snapshot("corrected first event", [before.id()?].into())?;
    assert_standing(&archive, &head, first, Standing::Refuted)?;
    assert_standing(&archive, &head, &later, Standing::Supported)?;
    let impact = archive.impact_head(head.id()?, correction, 1000, Some(first.policy))?;
    assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
    assert!(impact.by_kind["argument"].contains(&first.arguments[0]));
    assert!(!impact.by_kind["argument"].contains(&later.arguments[0]));
    assert!(!impact.by_kind["assessment"].contains(&receipt_id));
    Ok(())
}

#[test]
fn withdrawals_need_a_surviving_notice_signature() -> Result<()> {
    let (a, case) = support::seeded()?;
    let mut query = threshold_query(&a, &case)?;
    let mut policy = a.read(
        &a.snapshot("policy", Default::default())?,
        query.policy,
        "read",
    )?;
    policy.fields.get_mut("keys").unwrap()["notice"] =
        json!([fixture::public_key(9), fixture::public_key(8)]);
    query.policy = a.document(&policy, Id::blob(PUBLIC))?;
    let argument = query.arguments[0];
    let plan = a.read_head(case.s0, argument, "read")?.one("plan")?;
    let origin = fixture::sign(&a, argument, SCOPE, "data-origin", 7)?;
    let notice = fixture::bar(
        &a,
        Kind::Notice,
        json!({"action":"withdraw","reason":"changed observation"}),
        vec![link("target", argument), link("target", origin)],
    )?;
    let mut signatures = [
        fixture::sign(&a, notice, SCOPE, "notice", 9)?,
        fixture::sign(&a, notice, SCOPE, "notice", 8)?,
    ];
    signatures.sort();
    let initial = a.snapshot("notice", Default::default())?;
    let mut last = notice;
    for signature in signatures {
        withdrawal(
            &a,
            signature,
            "different use",
            json!({"interval":[100,200]}),
        )?;
        let result = assess(&a, &a.snapshot("withdrawal", Default::default())?, &query)?;
        assert_eq!(result.result, Some(Standing::Unresolved));
        assert!(
            result
                .checks
                .iter()
                .any(|c| c.test == "scoped notice" && c.inputs == [notice, signature])
        );
        last = withdraw(&a, signature)?;
    }
    let head = a.snapshot("no notice authority", Default::default())?;
    let (receipt, current) = a.assess_and_deposit(head.id()?, &query)?;
    assert_eq!(current.result, Some(Standing::Supported));
    assert!(!current.applicable_notices.contains(&notice));
    let mut request = review_request(
        case.feature_cutoff,
        a.snapshot_id("review", Default::default())?,
        query.policy,
        vec![review_case(plan, receipt, "test")],
    );
    assert_verified(&a, &request, &[receipt])?;
    request.cases[0].origin_attestations.insert(origin);
    assert_verified(&a, &request, &[receipt])?;
    let signature = fixture::sign(&a, last, SCOPE, "notice", 9)?;
    withdraw(&a, signature)?;
    assert_standing(
        &a,
        &a.snapshot("reinstated", Default::default())?,
        &query,
        Standing::Unresolved,
    )?;
    assert!(a.replay_local_assessment(receipt)?.matches);
    assert_standing(&a, &initial, &query, Standing::Unresolved)
}

#[test]
fn only_arguments_using_the_withdrawn_reading_lose_support() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let mut query = threshold_query(&archive, &case)?;
    let argument = archive.read(&archive.head(case.s0)?, query.arguments[0], "read")?;
    let readings: Vec<_> = argument.roles("reading").collect();
    query.target = raw_claim(&archive)?;
    query.arguments = vec![
        raw_argument(&archive, query.target, readings[0], 1)?,
        raw_argument(&archive, query.target, readings[0], 2)?,
    ]
    .try_into()?;
    let independent = raw_argument(&archive, query.target, readings[1], 1)?;
    let before = archive.snapshot("both readings", Default::default())?;
    assert_standing(&archive, &before, &query, Standing::Supported)?;
    withdraw(&archive, readings[0])?;
    let after = archive.snapshot("first reading withdrawn", [before.id()?].into())?;
    let shared = assess(&archive, &after, &query)?;
    assert_eq!(shared.result, Some(Standing::Unresolved));
    assert!(shared.branches.is_empty());
    query.arguments.push(independent)?;
    let surviving = assess(&archive, &after, &query)?;
    assert_eq!(surviving.result, Some(Standing::Supported));
    assert_eq!(json!(surviving.branches[0]), json!({"difference":250}));
    Ok(())
}

/// Each instrument mode has a certificate derived from the same reference.
fn measurement_at(
    archive: &Archive,
    case: &Investigation,
    query: &Query,
    mode: &str,
    event: i64,
) -> Result<Query> {
    let source = archive.head(case.s0)?;
    let public = Id::blob(PUBLIC);
    let mut certificate = archive.read(&source, case.calibration, "read")?;
    certificate.fields.insert("mode".into(), json!(mode));
    certificate.inputs.push(link("reference", case.calibration));
    let calibration = archive.document(&certificate, public)?;
    let mut argument = archive.read(&source, query.arguments[0], "read")?;
    argument.fields.insert("event".into(), json!(event));
    argument.fields.insert("mode".into(), json!(mode));
    for edge in &mut argument.inputs {
        match edge.role.as_str() {
            "calibration" => edge.target = calibration,
            "reading" | "guarantee" => {
                let mut input = archive.read(&source, edge.target, "read")?;
                if edge.role == "reading" {
                    input.fields.insert("mode".into(), json!(mode));
                    input.fields.insert("event".into(), json!(event));
                }
                for parent in &mut input.inputs {
                    if parent.role == "calibration" {
                        parent.target = calibration;
                    }
                }
                edge.target = archive.document(&input, public)?;
            }
            _ => {}
        }
    }
    Ok(with_argument(query, archive.document(&argument, public)?))
}

#[test]
fn a_notice_already_applied_to_an_argument_can_also_withdraw_its_origin() -> Result<()> {
    let (db, case) = support::seeded()?;
    let query = threshold_query(&db, &case)?;
    let arg = query.arguments[0];
    let plan = db.read(&db.head(case.s0)?, arg, "read")?.one("plan")?;
    let witness = fixture::sign(&db, arg, SCOPE, "data-origin", 7)?;
    let notice = fixture::bar(
        &db,
        Kind::Notice,
        json!({"action":"withdraw","reason":"Retract argument and origin"}),
        vec![link("target", arg), link("target", witness)],
    )?;
    fixture::sign(&db, notice, SCOPE, "notice", 9)?;
    let head = db.snapshot_id("joint retraction", Default::default())?;
    let (receipt, result) = db.assess_and_deposit(head, &query)?;
    assert_eq!(result.applicable_notices, [notice].into());
    let mut request = review_request(
        case.feature_cutoff,
        db.snapshot_id("review", Default::default())?,
        query.policy,
        vec![review_case(plan, receipt, "first")],
    );
    assert_rejected(
        &db.review_evidence(&request)?.rows[0],
        RejectionCode::OriginUnverified,
    );
    request.cases[0].origin_attestations.insert(witness);
    assert_rejected(
        &db.review_evidence(&request)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    request.standing = ReviewStanding::Historical;
    assert_verified(&db, &request, &[receipt])
}

#[test]
fn scoped_origin_withdrawals_follow_all_readings_in_either_order() -> Result<()> {
    let (db, case) = support::seeded()?;
    let query = threshold_query(&db, &case)?;
    let base = db.head(case.s0)?;
    let original = db.read(&base, query.arguments[0], "read")?;
    let plan = original.one("plan")?;
    for (index, event, mode, blocked) in [
        (1, Some(2), "axial", true),
        (0, Some(2), "axial", true),
        (1, None, "axial", true),
        (0, None, "radial", false),
        (1, Some(1), "axial", false),
    ] {
        let mut argument = original.clone();
        let edge = argument
            .inputs
            .iter_mut()
            .filter(|e| e.role == "reading")
            .nth(index)
            .unwrap();
        let mut reading = db.read(&base, edge.target, "read")?;
        reading.fields.remove("event");
        if let Some(event) = event {
            reading.fields.insert("event".into(), json!(event));
        }
        edge.target = db.document(&reading, Id::blob(PUBLIC))?;
        let arg = db.document(&argument, Id::blob(PUBLIC))?;
        let witness = fixture::sign(&db, arg, SCOPE, "data-origin", 7)?;
        let assessed = db.snapshot_id("paired inputs", Default::default())?;
        let (receipt, _) = db.assess_and_deposit(assessed, &with_argument(&query, arg))?;
        let before = db.snapshot("original witness", [assessed].into())?;
        assert_eq!(
            db.verify_origin(&before, receipt, "synthetic")?,
            [witness].into()
        );
        restricted_withdrawal(&db, witness, json!({"mode":mode,"interval":[2,2]}))?;
        let after = db.snapshot("restricted origin", [before.id()?].into())?;
        assert!(db.replay_local_assessment(receipt)?.matches);
        assert_eq!(
            db.verify_origin(&after, receipt, "synthetic").is_err(),
            blocked
        );
        let mut request = review_request(
            case.feature_cutoff,
            after.id()?,
            query.policy,
            vec![review_case(plan, receipt, "first")],
        );
        for code in [
            RejectionCode::OriginUnverified,
            RejectionCode::ReassessmentRequired,
        ] {
            let report = db.review_evidence(&request)?;
            assert_eq!(
                report.rows[0].rejection.as_ref().map(|r| r.code),
                blocked.then_some(code)
            );
            request.cases[0].origin_attestations.insert(witness);
        }
        request.standing = ReviewStanding::Historical;
        assert_verified(&db, &request, &[receipt])?;
    }
    Ok(())
}

#[test]
fn scoped_withdrawal_preserves_other_measurement_modes_and_events() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let mut measurements = Vec::new();
    for (mode, event, affected) in [
        ("axial", 2, false),
        ("axial", 3, true),
        ("axial", 5, true),
        ("axial", 6, false),
        ("radial", 4, false),
    ] {
        measurements.push((
            measurement_at(&archive, &case, &query, mode, event)?,
            affected,
        ));
    }
    let outside_scope = put(
        &archive,
        Kind::Occurrence,
        SUBJECT,
        "another-transition",
        json!({"gauge":"A","mode":"axial","event":4}),
        vec![link("calibration", case.calibration)],
    )?;
    let before = archive.snapshot("calibrated", Default::default())?;
    let notice = withdrawal(
        &archive,
        case.calibration,
        "axial drift",
        json!({"mode":"axial","interval":[3,5]}),
    )?;
    let after = archive.snapshot("limited withdrawal", [before.id()?].into())?;
    let impact = archive.impact(&after, notice, after.objects.len())?;
    assert!(impact.frontier.is_empty());
    assert!(
        !impact
            .by_kind
            .get("occurrence")
            .is_some_and(|ids| ids.contains(&outside_scope))
    );
    for (mut query, affected) in measurements {
        assert_eq!(
            impact.by_kind["argument"].contains(&query.arguments[0]),
            affected
        );
        let prior = assess(&archive, &before, &query)?;
        assert_eq!(prior.result, Some(Standing::Supported));
        query.required_notices.push(notice);
        let receipt = assess(&archive, &after, &query)?;
        assert!(receipt.horizon_complete && receipt.visible_notices.contains(&notice));
        assert_eq!(receipt.applicable_notices.contains(&notice), affected);
        if affected {
            assert_eq!(receipt.result, Some(Standing::Unresolved));
            assert!(receipt.branches.is_empty());
        } else {
            assert_eq!(receipt.result, prior.result);
            assert_eq!(receipt.branches, prior.branches);
            assert!(receipt.obligations().is_empty());
        }
    }
    Ok(())
}

#[test]
fn scoped_withdrawal_reaches_delegated_use_of_an_unaffected_receipt() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let radial = measurement_at(&archive, &case, &query, "radial", 4)?;
    fixture::sign(&archive, radial.arguments[0], SCOPE, "data-origin", 7)?;
    let measured = archive.snapshot("radial evidence", Default::default())?;
    let original = assess(&archive, &measured, &radial)?;
    assert_eq!(original.result, Some(Standing::Supported));
    let receipt = deposit_receipt(&archive, &measured, &radial, &original)?;
    fixture::sign(&archive, receipt, SCOPE, "assessor", 4)?;
    let signed = archive.snapshot("signed radial receipt", [measured.id()?].into())?;
    archive.verify_origin(&signed, receipt, "synthetic")?;

    let argument = fixture::bar(
        &archive,
        Kind::Argument,
        json!({"method":"delegated","origin":"synthetic"}),
        vec![link("claim", radial.target), link("receipt", receipt)],
    )?;
    fixture::sign(&archive, argument, SCOPE, "data-origin", 7)?;
    let delegated = with_argument(&radial, argument);
    let before = archive.snapshot("delegated radial receipt", [measured.id()?].into())?;
    let original_delegate = assess(&archive, &before, &delegated)?;
    assert_eq!(original_delegate.result, Some(Standing::Supported));
    let delegated_receipt = deposit_receipt(&archive, &before, &delegated, &original_delegate)?;

    let assessed = archive.snapshot("delegated assessment", [before.id()?].into())?;
    archive.verify_origin(&assessed, delegated_receipt, "synthetic")?;
    let plan = archive
        .read(&before, radial.arguments[0], "read")?
        .one("plan")?;

    let notice = restricted_withdrawal(
        &archive,
        case.calibration,
        json!({"mode":"axial","interval":[3,5]}),
    )?;
    let after = archive.snapshot("axial withdrawal", [assessed.id()?].into())?;
    let radial_recheck = assess(&archive, &after, &radial)?;
    assert_eq!(radial_recheck.result, Some(Standing::Supported));
    assert!(!radial_recheck.applicable_notices.contains(&notice));
    let delegated_recheck = assess(&archive, &after, &delegated)?;
    assert_eq!(delegated_recheck.result, Some(Standing::Unresolved));
    assert!(
        delegated_recheck
            .checks
            .iter()
            .any(|check| { check.status == Status::Unknown && check.inputs.contains(&notice) })
    );

    let mixed = Query {
        arguments: vec![radial.arguments[0], argument].try_into()?,
        required_notices: vec![notice],
        ..radial.clone()
    };
    let mixed_recheck = assess(&archive, &after, &mixed)?;
    let repeated = assess(&archive, &archive.head(after.id()?)?, &mixed)?;
    assert_eq!(
        deposit_receipt(&archive, &after, &mixed, &mixed_recheck)?,
        deposit_receipt(&archive, &after, &mixed, &repeated)?
    );
    assert_eq!(mixed_recheck.result, Some(Standing::Unresolved));
    assert!(!mixed_recheck.horizon_complete);
    assert!(
        mixed_recheck
            .obligations()
            .contains("required notice applicability unknown")
    );

    let impact = archive.impact(&after, notice, after.objects.len())?;
    assert!(impact.frontier.is_empty());
    assert!(
        impact
            .by_kind
            .get("argument")
            .is_some_and(|ids| ids.contains(&argument))
    );
    assert!(!impact.by_kind["argument"].contains(&radial.arguments[0]));
    assert!(impact.by_kind["assessment"].contains(&delegated_receipt));
    assert!(!impact.by_kind["assessment"].contains(&receipt));

    let mut request = review_request(
        before.id()?,
        after.id()?,
        radial.policy,
        [receipt, delegated_receipt]
            .into_iter()
            .map(|result| review_case(plan, result, "first"))
            .collect(),
    );
    let current = archive.review_evidence(&request)?;
    assert_eq!(support::accepted_receipts(&current), [receipt]);
    assert_rejected(&current.rows[1], RejectionCode::ReassessmentRequired);

    request.standing = naome_protocol::review::ReviewStanding::Historical;
    let historical = archive.review_evidence(&request)?;
    assert_eq!(
        support::accepted_receipts(&historical),
        [receipt, delegated_receipt]
    );
    assert!(historical.rows.iter().all(|row| row.rejection.is_none()));
    assert_eq!(
        deposit_receipt(
            &archive,
            &before,
            &delegated,
            &assess(&archive, &before, &delegated)?
        )?,
        delegated_receipt
    );
    Ok(())
}

#[test]
fn direct_withdrawal_routes_affected_claims_and_arguments_without_a_prior_receipt() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let before = archive.head(case.s0)?;
    let query = threshold_query(&archive, &case)?;
    let argument = query.arguments[0];
    let mut members = before.objects.clone();
    members.insert(query.policy);
    let before = archive.seal_members(&before.source, before.parents.clone(), members)?;
    assert_standing(&archive, &before, &query, Standing::Supported)?;

    for (target, kind, mode, affected) in [
        (argument, "argument", "axial", true),
        (query.target, "claim", "axial", true),
        (argument, "argument", "radial", false),
    ] {
        let notice = restricted_withdrawal(&archive, target, json!({"mode":mode}))?;
        let signature = fixture::sign(&archive, notice, SCOPE, "notice", 9)?;
        let mut members = before.objects.clone();
        members.extend([notice, signature]);
        let after = archive.seal_members(&before.source, before.parents.clone(), members)?;
        let impact = archive.impact(&after, notice, after.objects.len())?;
        assert!(impact.frontier.is_empty());
        assert_eq!(
            impact
                .by_kind
                .get(kind)
                .is_some_and(|ids| ids.contains(&target)),
            affected
        );

        let required = Query {
            required_notices: vec![notice],
            ..query.clone()
        };
        let assessed = assess(&archive, &after, &required)?;
        assert!(assessed.horizon_complete);
        assert_eq!(assessed.applicable_notices.contains(&notice), affected);
        let expected = if affected {
            Standing::Unresolved
        } else {
            Standing::Supported
        };
        assert_eq!(assessed.result, Some(expected));
    }
    Ok(())
}

#[test]
fn correction_evidence_withdrawals_use_the_measurement_context() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let corrected = archive.snapshot("corrected", Default::default())?;
    let report = archive
        .read(&corrected, correction, "read")?
        .one("evidence")?;
    let withdraw_report =
        |fields| withdrawal(&archive, report, "limited laboratory withdrawal", fields);
    let outside = withdraw_report(json!({"mode":"radial"}))?;
    let radial = archive.snapshot("radial withdrawal", [corrected.id()?].into())?;
    let retained = assess(&archive, &radial, &query)?;
    assert_eq!(retained.result, Some(Standing::Refuted));
    assert_eq!(retained.applicable_notices, [correction].into());
    assert!(retained.visible_notices.contains(&outside));

    let impact = archive.impact(&radial, outside, 1000)?;
    assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
    assert!(
        !impact
            .by_kind
            .values()
            .any(|ids| ids.contains(&query.arguments[0]))
    );

    let inside = withdraw_report(json!({"interval":[1,1]}))?;
    let final_head = archive.snapshot("one event withdrawn", [radial.id()?].into())?;
    let affected = assess(&archive, &final_head, &query)?;
    assert_eq!(affected.result, Some(Standing::Unresolved));
    assert_eq!(affected.applicable_notices, [correction, inside].into());
    assert_eq!(
        assess(&archive, &radial, &query)?.branches,
        retained.branches
    );
    Ok(())
}

#[test]
fn an_unresolved_counter_notice_is_reported_only_without_a_surviving_alternative() -> Result<()> {
    let (a, case) = support::seeded()?;
    let mut query = threshold_query(&a, &case)?;
    let mut policy = a.read_head(
        a.snapshot_id("new policy", Default::default())?,
        query.policy,
        "read",
    )?;
    policy.fields.get_mut("keys").unwrap()["notice"] =
        json!([fixture::public_key(9), fixture::public_key(8)]);
    query.policy = a.document(&policy, Id::blob(PUBLIC))?;
    query.target = raw_claim(&a)?;
    let reading = fixture::bar(
        &a,
        Kind::Occurrence,
        json!({"positions":[0,260],"unit":"um"}),
        vec![],
    )?;
    query.arguments = raw_argument(&a, query.target, reading, 1)?.into();
    let withdrawn = withdraw(&a, reading)?;
    let witness = fixture::sign(&a, withdrawn, SCOPE, "notice", 9)?;
    let pending = withdrawal(&a, witness, "time unknown", json!({"interval":[1,1]}))?;
    let initial = a.snapshot_id("missing event", Default::default())?;
    let report = a.assess_and_deposit_report(initial, &query)?;
    assert_eq!(report.receipt.result, Some(Standing::Unresolved));
    assert_eq!(report.coverage_reasons.unresolved_notice, [pending].into());
    let alternative = fixture::sign(&a, withdrawn, SCOPE, "notice", 8)?;
    let next = a.snapshot_id("independent witness", Default::default())?;
    let fresh = a.assess_and_deposit_report(next, &query)?;
    assert_eq!(fresh.receipt.applicable_notices, [withdrawn].into());
    assert!(fresh.coverage_reasons.unresolved_notice.is_empty());
    assert!(
        fresh
            .receipt
            .checks
            .iter()
            .any(|c| c.inputs == [withdrawn, alternative])
    );
    let replay = a.replay_local_assessment(report.id)?;
    assert!(replay.matches);
    assert_eq!(replay.coverage_reasons, report.coverage_reasons);
    Ok(())
}

#[test]
fn incomplete_applicability_keeps_the_warrant_open() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let mut query = threshold_query(&archive, &case)?;
    query.target = raw_claim(&archive)?;
    let reading = fixture::bar(
        &archive,
        Kind::Occurrence,
        json!({"positions":[0,260],"unit":"um"}),
        vec![],
    )?;
    query.arguments = raw_argument(&archive, query.target, reading, 1)?.into();
    let before = archive.snapshot("unqualified reading", Default::default())?;
    assert_standing(&archive, &before, &query, Standing::Supported)?;

    let mut unresolved = std::collections::BTreeSet::new();
    for (limits, reason) in [
        (
            json!({"mode":"axial"}),
            "withdrawal needs a measurement mode",
        ),
        (
            json!({"interval":[3,5]}),
            "withdrawal needs a measurement event",
        ),
        (json!({"interval":[5,3]}), "reversed withdrawal interval"),
    ] {
        let notice = withdrawal(&archive, reading, "restricted use", limits)?;
        let head = archive.snapshot("limited notice", [before.id()?].into())?;
        let impact = archive.impact(&head, notice, head.objects.len())?;
        assert!(impact.by_kind["argument"].contains(&query.arguments[0]));
        unresolved.insert(notice);
        let report = archive.assess_and_deposit_report(head.id()?, &query)?;
        assert_eq!(report.coverage_reasons.unresolved_notice, unresolved);
        assert_eq!(report.receipt.result, Some(Standing::Unresolved));
        assert!(report.receipt.horizon_complete);
        let replay = archive.replay_local_assessment(report.id)?;
        assert!(replay.matches);
        assert_eq!(replay.coverage_reasons, report.coverage_reasons);
        let required = Query {
            required_notices: vec![notice],
            ..query.clone()
        };
        let (receipt, reasons) = assess_with_coverage(&archive, &head, &required)?;
        assert_eq!(reasons.unresolved_notice, unresolved);
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert!(!receipt.horizon_complete);
        assert!(!receipt.applicable_notices.contains(&notice));
        assert!(
            receipt
                .checks
                .iter()
                .any(|c| c.status == naome_protocol::evaluation::Status::Unknown
                    && c.inputs.contains(&notice)
                    && c.basis == reason)
        );
    }
    Ok(())
}

#[track_caller]
fn assert_excluded(original: &Receipt, result: &Receipt, notice: Id) {
    assert_eq!(result.result, original.result);
    assert_eq!(result.branches, original.branches);
    assert!(
        result
            .checks
            .iter()
            .any(|check| check.status == Status::NotApplicable && check.inputs.contains(&notice)),
        "expected an inapplicable notice {notice} in {:?}",
        result.checks
    );
}

#[test]
fn a_known_mismatch_excludes_a_withdrawal_with_an_invalid_restriction() -> Result<()> {
    for fields in [
        json!({"mode":"radial","interval":[5,3]}),
        json!({"mode":"","interval":[2,3]}),
    ] {
        let (archive, case) = support::seeded()?;
        let query = threshold_query(&archive, &case)?;
        let before = archive.snapshot("before", Default::default())?;
        let original = assess(&archive, &before, &query)?;
        assert_eq!(original.result, Some(Standing::Supported));
        let notice = restricted_withdrawal(&archive, case.calibration, fields)?;
        let after = archive.snapshot("withdrawal", [before.id()?].into())?;
        let (result, coverage) = assess_with_coverage(&archive, &after, &query)?;
        assert!(coverage.unresolved_notice.is_empty());
        assert_excluded(&original, &result, notice);
    }
    Ok(())
}

#[test]
fn a_recorded_empty_mode_excludes_a_withdrawal_in_a_named_mode() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let original_query = threshold_query(&archive, &case)?;
    let query = measurement_at(&archive, &case, &original_query, "", 1)?;
    let before = archive.snapshot("empty recorded mode", Default::default())?;
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Supported));
    let notice = restricted_withdrawal(&archive, case.calibration, json!({"mode":"axial"}))?;
    let after = archive.snapshot("axial withdrawal", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_excluded(&original, &result, notice);
    Ok(())
}

#[test]
fn scoped_withdrawal_rechecks_result_and_feature_uses_independently() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let original = threshold_query(&archive, &case)?;
    let radial = measurement_at(&archive, &case, &original, "radial", 1)?;
    fixture::sign(&archive, radial.arguments[0], SCOPE, "data-origin", 7)?;
    let before = archive.snapshot("before", Default::default())?;
    let plan = archive
        .read(&before, original.arguments[0], "read")?
        .one("plan")?;

    let make_receipt = |query: &Query| -> Result<Id> {
        let result = assess(&archive, &before, query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        let id = deposit_receipt(&archive, &before, query, &result)?;
        Ok(id)
    };
    let axial_receipt = make_receipt(&original)?;
    let radial_receipt = make_receipt(&radial)?;
    let resulted = archive.snapshot("resulted", [before.id()?].into())?;

    let mut request = review_request(
        before.id()?,
        resulted.id()?,
        radial.policy,
        vec![review_case(plan, radial_receipt, "first")],
    );
    assert_verified(&archive, &request, &[radial_receipt])?;
    restricted_withdrawal(
        &archive,
        case.calibration,
        json!({"mode":"axial","interval":[1,1]}),
    )?;
    request.horizon = archive
        .snapshot("axial withdrawal", [resulted.id()?].into())?
        .id()?;
    assert_verified(&archive, &request, &[radial_receipt])?;

    request.cases[0].receipt = axial_receipt;
    assert_rejected(
        &archive.review_evidence(&request)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );

    request.cases[0].receipt = radial_receipt;
    request.cases[0].features.push(case.calibration);
    assert_rejected(
        &archive.review_evidence(&request)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    Ok(())
}

fn temperature_target(archive: &Archive) -> Result<(support::Reports, serde_json::Value)> {
    Ok((
        support::Reports::numeric(archive, "K", "quantity")?,
        json!({"temperature":296}),
    ))
}

#[test]
fn review_rechecks_scoped_withdrawals_against_argument_inputs() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let raw = raw_claim(&archive)?;
    let (profile, value) = temperature_target(&archive)?;
    let typed = fixture::bar(
        &archive,
        Kind::Claim,
        json!({"predicate":"temperature","values":value}),
        vec![profile.claim()],
    )?;
    let mut features = Vec::new();
    let mut withdrawals = Vec::new();
    let mut expected = Vec::new();
    for (method, role, claim, mode) in [
        ("defined-rule", "reading", raw, "axial"),
        ("defined-rule", "outcome", typed, "thermal"),
    ] {
        for (input_mode, input_event, declared_event, affected) in [
            (mode, Some(1), Some(2), true),
            (mode, Some(2), Some(1), false),
            ("control", Some(1), None, false),
            (mode, None, Some(2), true),
            (mode, Some(1), None, true),
        ] {
            let (mut fields, mut links) = if claim == raw {
                (
                    json!({"gauge":"feature","positions":[0,250],"unit":"um"}),
                    vec![],
                )
            } else {
                (json!({"values":value}), vec![profile.kind()])
            };
            links.push(measurement_profile());
            fields["mode"] = json!(input_mode);
            if let Some(event) = input_event {
                fields["event"] = json!(event);
            }
            let input = fixture::bar(&archive, Kind::Occurrence, fields, links)?;
            let mut fields = json!({"method":method});
            if let Some(event) = declared_event {
                fields["event"] = json!(event);
            }
            let mut links = vec![link("claim", claim), link(role, input)];
            if claim == raw {
                links.push(link("science-rule", fixture::difference(&archive)?));
            } else {
                links.push(profile.method());
            }
            features.push(fixture::bar(&archive, Kind::Argument, fields, links)?);
            withdrawals.push((input, mode));
            expected.push(affected.then_some(RejectionCode::ReassessmentRequired));
        }
    }
    let before = archive.snapshot("argument feature cutoff", Default::default())?;
    let result = assess(&archive, &before, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    let receipt = deposit_receipt(&archive, &before, &query, &result)?;
    let assessed = archive.snapshot("independent result receipt", [before.id()?].into())?;
    for (input, mode) in withdrawals {
        restricted_withdrawal(&archive, input, json!({"mode":mode,"interval":[1,1]}))?;
    }
    let after = archive.snapshot("scoped feature withdrawals", [assessed.id()?].into())?;
    let mut request = ReviewRequest {
        standing: ReviewStanding::Historical,
        ..review_request(
            before.id()?,
            after.id()?,
            query.policy,
            features
                .into_iter()
                .map(|feature| review_case(feature, receipt, "first"))
                .collect(),
        )
    };
    let historical = archive.review_evidence(&request)?;
    assert_eq!(
        support::accepted_receipts(&historical).len(),
        expected.len()
    );

    request.standing = ReviewStanding::Current;
    let current = archive.review_evidence(&request)?;
    let decisions: Vec<_> = current
        .rows
        .iter()
        .map(|row| row.rejection.as_ref().map(|rejection| rejection.code))
        .collect();
    assert_eq!(
        decisions,
        expected,
        "cutoff {}, result head {}, policy {}",
        request.feature_cutoff.unwrap(),
        request.horizon,
        request.policy
    );
    Ok(())
}

#[test]
fn feature_groups_keep_their_own_withdrawal_scope() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = threshold_query(&archive, &case)?;
    let group = |scope, inputs: &[Id]| {
        put(
            &archive,
            Kind::Manifest,
            "feature collection",
            scope,
            json!({}),
            inputs.iter().map(|&id| link("member", id)).collect(),
        )
    };
    let mut features = Vec::new();
    let mut controls = Vec::new();
    let mut notices = Vec::new();
    for (name, scope, mode, event, affected) in [
        ("withdrawn reading", SCOPE, "axial", Some(1), true),
        ("other event", SCOPE, "axial", Some(2), false),
        ("other mode", SCOPE, "radial", Some(1), false),
        ("missing event", SCOPE, "axial", None, true),
        ("other study", "independent-study", "axial", Some(1), false),
    ] {
        let mut fields = json!({"gauge":"feature","mode":mode,"positions":[0,250],"unit":"um"});
        if let Some(event) = event {
            fields["event"] = json!(event);
        }
        let reading = put(
            &archive,
            Kind::Occurrence,
            name,
            scope,
            fields,
            vec![measurement_profile()],
        )?;
        let grouped = group("observation-catalog", &[reading])?;
        features.push((name, grouped, affected));
        notices.push(reading);
        if name == "withdrawn reading" {
            controls.extend([
                ("direct reading", reading, true),
                ("same study group", group(scope, &[reading])?, true),
                ("nested group", group("outer-catalog", &[grouped])?, true),
            ]);
        }
    }
    features.extend(controls);
    let before = archive.snapshot("grouped feature cutoff", Default::default())?;
    let result = independent_feature_result(&archive, &before, &query)?;
    for target in notices {
        restricted_withdrawal(&archive, target, json!({"mode":"axial","interval":[1,1]}))?;
    }
    let after = archive.snapshot("grouped feature withdrawals", [before.id()?].into())?;
    check_feature_withdrawal_rows(&archive, &before, &after, query.policy, result, &features)
}

#[test]
fn imported_feature_groups_check_each_use_of_a_shared_calibration() -> Result<()> {
    let (sender, case) = support::seeded()?;
    let query = threshold_query(&sender, &case)?;
    let earlier = measurement_at(&sender, &case, &query, "axial", 1)?.arguments[0];
    let later = measurement_at(&sender, &case, &query, "axial", 2)?.arguments[0];
    let group = |features: &[Id]| {
        put(
            &sender,
            Kind::Manifest,
            "shared calibration trial",
            "trial-collection",
            json!({}),
            features.iter().map(|&id| link("member", id)).collect(),
        )
    };
    let features = [
        ("event 1 group", group(&[earlier])?, true),
        ("event 2 group", group(&[later])?, false),
        ("event 2 then 1", group(&[later, earlier])?, true),
        ("direct event 2", later, false),
    ];
    let before = sender.snapshot("calibration feature cutoff", Default::default())?;
    let calibration = sender.read(&before, earlier, "read")?.one("calibration")?;
    assert_eq!(
        calibration,
        sender.read(&before, later, "read")?.one("calibration")?
    );
    let result = independent_feature_result(&sender, &before, &query)?;
    restricted_withdrawal(
        &sender,
        calibration,
        json!({"mode":"axial","interval":[1,1]}),
    )?;
    let after = sender.snapshot("shared calibration withdrawal", [before.id()?].into())?;

    let recipient = Archive::memory()?;
    for snapshot in [&before, &after] {
        assert_eq!(
            recipient.merge_head(&sender, snapshot.id()?)?,
            snapshot.id()?
        );
    }
    check_feature_withdrawal_rows(&recipient, &before, &after, query.policy, result, &features)
}

fn independent_feature_result(archive: &Archive, before: &Snapshot, query: &Query) -> Result<Id> {
    let result = assess(archive, before, query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    deposit_receipt(archive, before, query, &result)
}

fn check_feature_withdrawal_rows(
    archive: &Archive,
    before: &Snapshot,
    after: &Snapshot,
    policy: Id,
    receipt: Id,
    features: &[(&str, Id, bool)],
) -> Result<()> {
    let mut request = ReviewRequest {
        standing: ReviewStanding::Historical,
        ..review_request(
            before.id()?,
            after.id()?,
            policy,
            features
                .iter()
                .map(|&(_, feature, _)| review_case(feature, receipt, "first"))
                .collect(),
        )
    };
    let historical = support::accepted_receipts(&archive.review_evidence(&request)?).len();
    assert_eq!(historical, features.len());

    request.standing = ReviewStanding::Current;
    let current = archive.review_evidence(&request)?;
    let decisions: Vec<_> = features
        .iter()
        .zip(&current.rows)
        .map(|(&(name, _, _), row)| (name, row.rejection.as_ref().map(|r| r.code)))
        .collect();
    let expected: Vec<_> = features
        .iter()
        .map(|&(name, _, affected)| {
            (
                name,
                affected.then_some(RejectionCode::ReassessmentRequired),
            )
        })
        .collect();
    eprintln!(
        "cutoff {}, result head {}, policy {}, historical {historical}, current {decisions:?}",
        request.feature_cutoff.unwrap(),
        request.horizon,
        request.policy
    );
    assert_eq!(decisions, expected);
    Ok(())
}

fn restricted_withdrawal(archive: &Archive, target: Id, fields: serde_json::Value) -> Result<Id> {
    withdrawal(archive, target, "limited calibration use", fields)
}

#[test]
fn forwarding_honours_the_recipients_notice_authority_scope_and_target() -> Result<()> {
    let (db, case) = support::seeded()?;
    let direct = threshold_query(&db, &case)?;
    let measured = db.snapshot("measurement", Default::default())?;
    let plan = db
        .read(&measured, direct.arguments[0], "read")?
        .one("plan")?;
    let (delegated, _, _) = delegate(&db, measured.id()?, &direct)?;
    let before = db.snapshot("signed assessment", [measured.id()?].into())?;
    let (prior, _) = db.assess_and_deposit(before.id()?, &delegated)?;
    for (scope, role, signer, applies) in [
        ("another study", "target", 9, false),
        (SCOPE, "evidence", 9, false),
        (SCOPE, "target", 8, false),
        (SCOPE, "target", 9, true),
    ] {
        let notice = put(
            &db,
            Kind::Notice,
            SUBJECT,
            scope,
            json!({"action":"withdraw","reason":"withdraw the named plan for this study"}),
            vec![link(role, plan)],
        )?;
        fixture::sign(&db, notice, scope, "notice", signer)?;
        let head = db.snapshot("notice received", [before.id()?].into())?;
        for q in [&direct, &delegated] {
            let r = assess(&db, &head, q)?;
            assert_eq!(r.applicable_notices.contains(&notice), applies);
            assert_eq!(
                r.result,
                Some(if applies {
                    Standing::Unresolved
                } else {
                    Standing::Supported
                }),
                "{scope} {role} {signer}"
            );
        }
    }
    assert!(db.replay_local_assessment(prior)?.matches);
    Ok(())
}

#[test]
fn delegated_measurement_checks_bound_coordinates_and_new_calibration_authority() -> Result<()> {
    let (db, case) = support::seeded()?;
    let base = threshold_query(&db, &case)?;
    let source = db.head(case.s0)?;
    let mut claim = db.read(&source, base.target, "read")?;
    claim.fields.insert("mode".into(), json!("axial"));
    claim.fields.insert("event".into(), json!(1));
    let target = db.document(&claim, Id::blob(PUBLIC))?;
    let mut physical = db.read(&source, base.arguments[0], "read")?;
    replace_input(&mut physical, "claim", target);
    let plan = physical.one("plan")?;
    let direct = Query {
        target,
        arguments: db.document(&physical, Id::blob(PUBLIC))?.into(),
        ..base
    };

    let report = fixture::bar(
        &db,
        Kind::Occurrence,
        json!({"unit":"um","bias":80}),
        vec![],
    )?;
    let correction = fixture::bar(
        &db,
        Kind::Notice,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1]}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    let unsigned = db.snapshot_id("unconfirmed calibration", [case.s0].into())?;
    let (old, _, initial) = delegate(&db, unsigned, &direct)?;
    assert_eq!(initial, Standing::Supported);
    for restrictions in [json!({"mode":"radial"}), json!({"interval":[2,3]})] {
        let notice = restricted_withdrawal(&db, plan, restrictions)?;
        let head = db.snapshot("restricted withdrawal", [unsigned].into())?;
        for mut q in [direct.clone(), old.clone()] {
            q.required_notices = vec![notice];
            let r = assess(&db, &head, &q)?;
            assert!(r.horizon_complete && r.applicable_notices.is_empty());
            assert_eq!(r.result, Some(Standing::Supported));
        }
    }
    fixture::sign(&db, correction, SCOPE, "calibration", 1)?;
    let corrected = db.snapshot("admitted correction", [unsigned].into())?;
    let stale = assess(&db, &corrected, &old)?;
    assert_eq!(stale.result, Some(Standing::Unresolved));
    assert!(
        stale
            .checks
            .iter()
            .any(|c| c.status == Status::Unknown && c.inputs.contains(&correction))
    );
    let (updated, _, revised) = delegate(&db, corrected.id()?, &direct)?;
    assert_eq!(revised, Standing::Refuted);
    fixture::sign(&db, correction, SCOPE, "calibration", 2)?;
    let confirmed = db.snapshot("second laboratory confirmation", [corrected.id()?].into())?;
    assert_standing(&db, &confirmed, &updated, Standing::Refuted)?;
    Ok(())
}

#[test]
fn delegated_calibration_observes_recipient_report_withdrawal_policy() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let recipient = case.queries[2].clone();
    let origin = threshold_query(&archive, &case)?;
    let first = fixture::notice(&archive, case.calibration, 80, 1)?;
    fixture::notice(&archive, case.calibration, 10, 2)?;
    let rival = archive.snapshot("rival corrections", [case.s0].into())?;
    let report = archive.read(&rival, first, "read")?.one("evidence")?;
    withdrawal(
        &archive,
        report,
        "first correction report withdrawn",
        json!({}),
    )?;
    let signed_at = archive.snapshot_id("report withdrawn", [rival.id()?].into())?;
    let (delegated, receipt, original) = delegate(&archive, signed_at, &origin)?;
    assert_eq!(original, Standing::Supported);
    let view = archive.snapshot("receiving signed result", [signed_at].into())?;
    assert!(archive.replay_assessment(&view, receipt)?.matches);
    assert_standing(&archive, &view, &origin, Standing::Supported)?;
    let direct = assess(&archive, &view, &recipient)?;
    let forwarded = assess(
        &archive,
        &view,
        &Query {
            arguments: delegated.arguments,
            ..recipient
        },
    )?;
    assert_eq!(direct.result, Some(Standing::Contested));
    assert_eq!(forwarded.result, Some(Standing::Unresolved));
    assert!(forwarded.obligations().iter().any(|obligation| {
        obligation.contains("under the recipient policy")
            || obligation.contains("recorded warrant differs")
    }));
    Ok(())
}

#[test]
fn exact_input_correction_covers_a_laboratory_report_behind_a_calibration_notice() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let mut query = case.queries[2].clone();
    let public = Id::blob(PUBLIC);
    let source = archive.blob(b"row 1, looked up in wrong units", public)?.id;
    let evidence = archive
        .blob(b"erratum lists correction to row 1", public)?
        .id;
    let mut cells = support::Cells::new(&archive)?;
    // One full selector call fits, two do not. Additional witnesses to
    // the same report must not change its exposure to the erratum.
    let mut rule = archive.read(
        &archive.snapshot("definitions", Default::default())?,
        cells.method,
        "read",
    )?;
    let steps = rule.fields.get_mut("definition").unwrap()["steps"]
        .as_array_mut()
        .unwrap();
    for _ in 0..180 {
        steps.push(json!({"op":"not","input":steps.len()-1}));
    }
    cells.method = archive.document(&rule, public)?;
    query.budget = 300;
    let coverage = cells.row(1);
    let mut input = link("source-input", source);
    input.qualifier = coverage.to_string();
    let lab = scoped(&archive, "calibration lab", SCOPE);
    let report = lab(
        Kind::Occurrence,
        json!({"unit":"um","bias":80}),
        vec![input, cells.pin()],
    )?;
    let correction = lab(
        Kind::Notice,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1],"reason":"derived from comparison report"}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    fixture::sign(&archive, correction, SCOPE, "calibration", 1)?;
    let mut policy = archive.read(&archive.head(case.s0)?, query.policy, "read")?;
    policy.fields.insert(
        "input_correction_keys".into(),
        json!({SCOPE : {(source.to_string()) : [fixture::public_key(9)]}}),
    );
    policy.inputs.extend(cells.grants());
    query.policy = archive.document(&policy, public)?;
    let disjoint = lab(
        Kind::Notice,
        json!({
            "action":"correct-input",
            "reason":"a different comparison row is erroneous",
            "coverage":cells.row(2)
        }),
        vec![
            link("source-version", source),
            link("evidence", evidence),
            cells.pin(),
        ],
    )?;
    fixture::sign(&archive, disjoint, SCOPE, "input-correction", 9)?;
    let before = archive.snapshot("report with disjoint erratum", [case.s0].into())?;
    policy.inputs.retain(|e| e.role != "compare-selector");
    let unverified = Query {
        policy: archive.document(&policy, public)?,
        ..query.clone()
    };
    let cut = archive.snapshot("unadmitted selector", [before.id()?].into())?;
    let (blocked, gaps) = assess_with_coverage(&archive, &cut, &unverified)?;
    assert_eq!(blocked.result, Some(Standing::Unresolved));
    assert_eq!(gaps.unresolved_notice, [disjoint].into());
    query.required_notices = vec![disjoint];
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Refuted));
    assert!(original.horizon_complete && original.obligations().is_empty());
    assert_eq!(original.applicable_notices, [correction].into());
    fixture::sign(&archive, correction, SCOPE, "calibration", 2)?;
    let next = archive.snapshot("another witness", [before.id()?].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&archive, next.id()?)?;
    for db in [&archive, &peer] {
        let r = assess(db, &next, &query)?;
        assert_eq!(r.result, original.result, "{:?}", r.open_tasks);
        assert!(r.horizon_complete && r.obligations().is_empty());
        assert_eq!(r.applicable_notices, original.applicable_notices);
    }
    let erratum = lab(
        Kind::Notice,
        json!({"action":"correct-input","reason":"comparison row is erroneous","coverage":coverage}),
        vec![
            link("source-version", source),
            link("evidence", evidence),
            cells.pin(),
        ],
    )?;
    fixture::sign(&archive, erratum, SCOPE, "input-correction", 9)?;
    let after = archive.snapshot("same report after exact erratum", [before.id()?].into())?;
    query.required_notices = vec![disjoint, erratum];
    let result = assess(&archive, &after, &query)?;
    assert!(result.horizon_complete);
    assert_eq!(result.applicable_notices, [correction, erratum].into());
    assert!(
        result
            .checks
            .iter()
            .any(|check| check.test == "input correction applicability"
                && check.status == Status::Pass
                && check.inputs.contains(&erratum)
                && check.inputs.contains(&report))
    );
    assert!(!result.obligations().is_empty());
    assert_eq!(result.result, Some(Standing::Unresolved));
    Ok(())
}

#[test]
fn delegated_calibration_decisions_survive_exchange_only_under_compatible_authority() -> Result<()>
{
    let (sender, case) = support::seeded()?;
    let direct = &case.queries[2];
    let mut policy = sender.read_head(case.s0, case.policy, "read")?;
    policy
        .fields
        .get_mut("keys")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("calibration");
    let excluded = sender.document(&policy, Id::blob(PUBLIC))?;
    let notice = fixture::notice(&sender, case.calibration, 80, 1)?;
    let horizon = sender.snapshot_id("same signed notice under both policies", [case.s0].into())?;
    // The recorded change cites the same gauge but uses no calibration adjustment.
    let argument = sender.read_head(horizon, direct.arguments[0], "read")?;
    let raw = fixture::bar(
        &sender,
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":200}),
        vec![],
    )?;
    let arg = raw_argument(&sender, raw, argument.roles("reading").next().unwrap(), 1)?;
    let mut issuer = sender.read_head(case.s0, case.policy, "read")?;
    for p in [&mut issuer, &mut policy] {
        p.inputs.push(link("admit-argument", arg));
    }
    let recipient_policy = sender.document(&policy, Id::blob(PUBLIC))?;
    let raw_query = fixture::query(raw, sender.document(&issuer, Id::blob(PUBLIC))?, &[arg])?;
    let raw_head = sender.snapshot_id("recorded gauge change", [horizon].into())?;
    let (forwarded_raw, _, raw_result) = delegate(&sender, raw_head, &raw_query)?;
    assert_eq!(raw_result, Standing::Supported);
    let mut originals = Vec::new();
    for (policy, standing) in [
        (case.policy, Standing::Refuted),
        (excluded, Standing::Supported),
    ] {
        let (delegation, receipt, result) = delegate(
            &sender,
            horizon,
            &Query {
                policy,
                ..direct.clone()
            },
        )?;
        assert_eq!(result, standing);
        originals.push((delegation, receipt, standing));
    }
    let signed = sender.snapshot("both scientific judgements", [horizon].into())?;
    let recipient = Archive::memory()?;
    recipient.merge_head(&sender, signed.id()?)?;
    let raw_readback = assess(
        &recipient,
        &signed,
        &Query {
            policy: recipient_policy,
            ..forwarded_raw
        },
    )?;
    assert_eq!(raw_readback.result, Some(Standing::Supported));
    assert!(!raw_readback.applicable_notices.contains(&notice));
    for (delegation, receipt, expected) in originals {
        assert!(recipient.replay_assessment(&signed, receipt)?.matches);
        let local = if delegation.policy == excluded {
            case.policy
        } else {
            excluded
        };
        let expected_direct = if local == case.policy {
            Standing::Refuted
        } else {
            Standing::Supported
        };
        let at_recipient = |query: &Query| Query {
            policy: local,
            ..query.clone()
        };
        assert_standing(&recipient, &signed, &at_recipient(direct), expected_direct)?;
        let changed = assess(&recipient, &signed, &at_recipient(&delegation))?;
        assert_eq!(changed.result, Some(Standing::Unresolved));
        assert_eq!(
            changed.applicable_notices.contains(&notice),
            local == case.policy
        );
        assert!(
            changed
                .checks
                .iter()
                .any(|check| check.status == Status::Unknown
                    && check.inputs.contains(&receipt)
                    && check.inputs.contains(&notice))
        );
        // The next recipient can verify the reason the first recipient accepted or excluded the notice.
        let (second, _, forwarded) = delegate(&recipient, signed.id()?, &delegation)?;
        assert_eq!(forwarded, expected);
        let next = recipient.snapshot("forwarded again", [signed.id()?].into())?;
        assert_standing(&recipient, &next, &second, expected)?;
        assert_standing(
            &recipient,
            &next,
            &at_recipient(&second),
            Standing::Unresolved,
        )?;
    }
    Ok(())
}

#[test]
fn typed_outcome_requires_a_surviving_attestation() -> Result<()> {
    let archive = Archive::memory()?;
    let (profile, value) = temperature_target(&archive)?;
    let policy = put(
        &archive,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        json!({"keys":{"outcome":[fixture::public_key(1),fixture::public_key(2)],"notice":[fixture::public_key(9)]}}),
        profile.grants(),
    )?;
    let question = fixture::bar(
        &archive,
        Kind::Question,
        json!({"title":"What was the measured temperature?"}),
        vec![],
    )?;
    let claim = fixture::bar(
        &archive,
        Kind::Claim,
        json!({"predicate":"temperature","values":value}),
        vec![profile.claim(), link("question", question)],
    )?;
    let reading = fixture::bar(
        &archive,
        Kind::Occurrence,
        json!({"values":value,"mode":"thermal","event":4}),
        vec![profile.kind(), measurement_profile()],
    )?;
    let arg = fixture::bar(
        &archive,
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("claim", claim),
            link("outcome", reading),
            profile.method(),
        ],
    )?;
    let mut witnesses = [
        fixture::sign(&archive, reading, SCOPE, "outcome", 1)?,
        fixture::sign(&archive, reading, SCOPE, "outcome", 2)?,
    ];
    witnesses.sort();
    let other_event = fixture::bar(
        &archive,
        Kind::Notice,
        json!({"action":"withdraw","interval":[5,8],"reason":"Later events only"}),
        vec![link("target", witnesses[0])],
    )?;
    fixture::sign(&archive, other_event, SCOPE, "notice", 9)?;
    let query: Query = fixture::query(claim, policy, &[arg])?;
    for (i, witness) in witnesses.iter().enumerate() {
        let head = archive.snapshot("with valid witness", Default::default())?;
        let receipt = assess(&archive, &head, &query)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        let check = receipt
            .checks
            .iter()
            .find(|c| c.test == "report authority")
            .unwrap();
        assert_eq!(check.inputs.last(), Some(witness));
        assert_eq!(receipt.applicable_notices.len(), 0, "surviving witness {i}");
        let notice = withdraw(&archive, *witness)?;
        let changed = archive.snapshot("published withdrawal", Default::default())?;
        let impact = archive.impact_with_policy(&changed, notice, 1000, Some(policy))?;
        assert!(impact.frontier.is_empty() && impact.by_kind["argument"].contains(&arg));
        let view = archive.question_view(&changed, question, 1000)?;
        assert!(!view.limited_coverage);
        assert!(view.records.iter().any(|row| row.id == *witness));
        assert!(view.records.iter().any(|row| row.id == notice));
    }
    let head = archive.snapshot("both witnesses withdrawn", Default::default())?;
    let receipt = assess(&archive, &head, &query)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert_eq!(receipt.applicable_notices.len(), 2);
    Ok(())
}

#[test]
fn the_two_gauge_warrant_needs_two_named_instruments() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let mut query = threshold_query(&archive, &case)?;
    let base = archive.head(case.s0)?;
    let mut argument = archive.read(&base, query.arguments[0], "read")?;
    for (edge, name) in argument
        .inputs
        .iter_mut()
        .filter(|e| e.role == "reading")
        .zip(["", "  "])
    {
        let mut reading = archive.read(&base, edge.target, "read")?;
        reading.fields.insert("gauge".into(), json!(name));
        edge.target = archive.document(&reading, Id::blob(PUBLIC))?;
    }
    query.arguments = archive.document(&argument, Id::blob(PUBLIC))?.into();
    let head = archive.snapshot("unnamed instruments", Default::default())?;
    assert_standing(&archive, &head, &query, Standing::Unresolved)?;
    Ok(())
}

#[test]
fn a_delegated_claim_cannot_reclassify_an_input_by_name() -> Result<()> {
    for (role, extra, scope) in [
        ("reading", false, json!({"interval":[2,2]})),
        ("sample", false, json!({"interval":[2,2]})),
        ("sample", true, json!({"interval":[2,2]})),
        ("folio", false, json!({"interval":[3,4]})),
        ("folio", true, json!({"mode":"digital"})),
    ] {
        let db = Archive::memory()?;
        let source = db.blob(b"observation log", Id::blob(PUBLIC))?.id;
        let observation = fixture::bar(
            &db,
            Kind::Occurrence,
            json!({"valid":true,"event":2,"mode":"dorian","gauge":"catalogue"}),
            vec![link("source-input", source)],
        )?;
        let rule = fixture::evidence_rule(
            &db,
            "verified",
            json!([{"op":"observe","test":"all","role":role,"field":"valid","value":true}]),
        )?;
        let mut fields = json!({"predicate":"verified","event":1});
        if extra {
            fields["compare"] = json!("annotation");
        }
        let target = fixture::bar(&db, Kind::Claim, fields, vec![link(role, observation)])?;
        let argument = fixture::bar(
            &db,
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("claim", target),
                link("science-rule", rule),
                link(role, observation),
            ],
        )?;
        let base = fixture::policy(&db)?;
        let mut policy = db.read(&db.snapshot("fixture", Default::default())?, base, "read")?;
        policy.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
        policy.inputs.extend([
            link("admit-definition", rule),
            link("admit-argument", argument),
        ]);
        let direct = fixture::query(target, db.document(&policy, Id::blob(PUBLIC))?, &[argument])?;
        fixture::sign(&db, argument, SCOPE, "data-origin", 7)?;
        let before = db.snapshot_id("checked inputs", Default::default())?;
        let (delegated, receipt, standing) = delegate(&db, before, &direct)?;
        assert_eq!(standing, Standing::Supported);
        let signed = db.snapshot("signed", [before].into())?;
        assert_standing(&db, &signed, &delegated, Standing::Supported)?;
        let notice = restricted_withdrawal(&db, source, scope)?;
        let after = db.snapshot("scoped", [signed.id()?].into())?;
        let peer = Archive::memory()?;
        peer.merge_head(&db, after.id()?)?;
        for mut query in [direct.clone(), delegated] {
            query.required_notices.push(notice);
            assert_standing(&peer, &after, &query, Standing::Unresolved)?;
        }
        let impact = peer.impact(&after, notice, 1000)?;
        assert!(impact.by_kind["argument"].contains(&argument));
        assert!(impact.by_kind["assessment"].contains(&receipt));
        let request = review_request(
            before,
            after.id()?,
            direct.policy,
            vec![review_case(rule, receipt, "test")],
        );
        assert_rejected(
            &peer.review_evidence(&request)?.rows[0],
            RejectionCode::ReassessmentRequired,
        );
        assert!(peer.replay_assessment(&after, receipt)?.matches);
    }
    Ok(())
}
