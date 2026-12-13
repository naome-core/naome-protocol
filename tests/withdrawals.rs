#![cfg(feature = "cli")]

use anyhow::{Context, Result};
use naome_protocol::learning::LabelSelector;
use naome_protocol::{
    evaluation::{Query, Standing, Status, assess, assess_with_coverage, deposit_receipt},
    fixture::{self, Investigation, put},
    learning::{Example, LabelStanding, RejectionCode, TrainingRequest},
    profile::{Kind, PUBLIC, link},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::json;

const SUBJECT: &str = "bar-7";
const SCOPE: &str = "transition-1";

fn threshold_query(archive: &Archive, case: &Investigation) -> Result<Query> {
    let mut query = case.queries[2].clone();
    let mut policy = archive.read(&archive.head(case.s0)?, query.policy, "read")?;
    policy
        .fields
        .get_mut("keys")
        .context("missing policy keys")?["notice"] = json!([hex::encode(
        fixture::fixture_key(9).verifying_key().to_bytes()
    )]);
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    Ok(query)
}

fn withdraw(archive: &Archive, target: Id) -> Result<Id> {
    let notice = put(
        archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"action":"withdraw","reason":"record withdrawn for this transition"}),
        vec![link("target", target)],
    )?;
    fixture::sign(archive, notice, SCOPE, "notice", 9)?;
    Ok(notice)
}

fn raw_claim(archive: &Archive) -> Result<Id> {
    put(
        archive,
        Kind::Claim,
        SUBJECT,
        SCOPE,
        json!({"predicate":"raw-change-above","unit":"um","threshold":200}),
        vec![],
    )
}

fn raw_argument(archive: &Archive, claim: Id, reading: Id, edition: u8) -> Result<Id> {
    put(
        archive,
        Kind::Argument,
        SUBJECT,
        SCOPE,
        json!({"method":"recorded-difference","edition":edition}),
        vec![link("claim", claim), link("reading", reading)],
    )
}

#[test]
fn coverage_reports_missing_sources_of_a_calibration_correction() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = &case.queries[2];
    let source = archive.blob(b"reference comparison", Id::blob(PUBLIC))?.id;
    let report = put(
        &archive,
        Kind::Occurrence,
        "lab",
        SCOPE,
        json!({"unit":"um","bias":80}),
        vec![link("source-input", source)],
    )?;
    let notice = put(
        &archive,
        Kind::Notice,
        "lab",
        SCOPE,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1],"reason":"bias"}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    fixture::sign(&archive, notice, SCOPE, "calibration", 1)?;
    let view = archive.snapshot("corrected", [case.published].into())?;
    let mut partial = archive.export(&view, "read")?;
    partial.packets.retain(|p| p.id != source);
    partial.omitted.insert(source);
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&partial)?;
    let (receipt, gaps) = assess_with_coverage(&peer, &view, query)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert_eq!(receipt.frontier, [source].into());
    assert_eq!(gaps.unavailable_input, receipt.frontier);
    assert!(gaps.unavailable_record.is_empty());
    peer.import_trusted_bundle(&archive.export(&view, "read")?)?;
    let (receipt, gaps) = assess_with_coverage(&peer, &view, query)?;
    assert_eq!(receipt.result, Some(Standing::Refuted));
    assert_eq!(gaps, Default::default());
    Ok(())
}

#[test]
fn withdrawing_the_only_correction_report_leaves_the_claim_unresolved() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = threshold_query(&archive, &case)?;
    let original = archive.snapshot("original", Default::default())?;
    assert_eq!(
        assess(&archive, &original, &query)?.result,
        Some(Standing::Supported)
    );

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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = threshold_query(&archive, &case)?;
    let first = fixture::notice(&archive, case.calibration, 80, 1)?;
    let second = fixture::notice(&archive, case.calibration, 10, 2)?;
    let rival = archive.snapshot("rival corrections", Default::default())?;
    assert_eq!(
        assess(&archive, &rival, &query)?.result,
        Some(Standing::Contested)
    );

    let report = archive.read(&rival, first, "read")?.one("evidence")?;
    let withdrawal = withdraw(&archive, report)?;
    let current = archive.snapshot("one report withdrawn", [rival.id()?].into())?;
    let receipt = assess(&archive, &current, &query)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    assert_eq!(
        receipt.applicable_notices,
        [first, second, withdrawal].into()
    );
    assert_eq!(receipt.branches.len(), 1);
    assert_eq!(json!(receipt.branches[0])["notice"], json!(second));
    assert_eq!(json!(receipt.branches[0])["joint"], json!([220, 270]));
    Ok(())
}

#[test]
fn calibration_withdrawal_preserves_recorded_values_but_blocks_physical_displacement() -> Result<()>
{
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
        arguments: put(
            &archive,
            Kind::Argument,
            SUBJECT,
            SCOPE,
            json!({"method":"recorded-difference"}),
            vec![
                link("claim", target),
                link("reading", reading),
                link("assumption", case.calibration),
            ],
        )?
        .into(),
        ..raw.clone()
    };

    let before = archive.snapshot("calibrated", Default::default())?;
    let original = assess(&archive, &before, &physical)?;
    assert_eq!(original.result, Some(Standing::Supported));
    assert_eq!(
        assess(&archive, &before, &conditional)?.result,
        Some(Standing::Supported)
    );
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
    assert_eq!(
        json!(arithmetic.branches),
        json!([{"raw_difference":"260"}])
    );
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
fn malformed_calibration_notices_require_matching_scope_and_admitted_authority() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = &case.queries[2];
    let other = put(
        &archive,
        Kind::Calibration,
        "another certificate",
        SCOPE,
        json!({}),
        vec![],
    )?;
    let report = put(
        &archive,
        Kind::Occurrence,
        SUBJECT,
        SCOPE,
        json!({"unit":"um","bias":80}),
        vec![],
    )?;
    let notice = put(
        &archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1]}),
        vec![
            link("calibration", case.calibration),
            link("calibration", other),
            link("evidence", report),
        ],
    )?;
    let unsigned = archive.snapshot("unsigned notice", [case.s0].into())?;
    assert_eq!(
        assess(&archive, &unsigned, query)?.result,
        Some(Standing::Supported)
    );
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    assert_eq!(
        assess(&archive, &head, first)?.result,
        Some(Standing::Refuted)
    );
    assert_eq!(
        assess(&archive, &head, &later)?.result,
        Some(Standing::Supported)
    );
    let impact = archive.impact_head(head.id()?, correction, 1000, Some(first.policy))?;
    assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
    assert!(impact.by_kind["argument"].contains(&first.arguments[0]));
    assert!(!impact.by_kind["argument"].contains(&later.arguments[0]));
    assert!(!impact.by_kind["assessment"].contains(&receipt_id));
    Ok(())
}

#[test]
fn only_arguments_using_the_withdrawn_reading_lose_support() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    assert_eq!(
        assess(&archive, &before, &query)?.result,
        Some(Standing::Supported)
    );
    withdraw(&archive, readings[0])?;
    let after = archive.snapshot("first reading withdrawn", [before.id()?].into())?;
    let shared = assess(&archive, &after, &query)?;
    assert_eq!(shared.result, Some(Standing::Unresolved));
    assert!(shared.branches.is_empty());
    query.arguments.push(independent)?;
    let surviving = assess(&archive, &after, &query)?;
    assert_eq!(surviving.result, Some(Standing::Supported));
    assert_eq!(json!(surviving.branches), json!([{"raw_difference":"250"}]));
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
    Ok(Query {
        arguments: archive.document(&argument, public)?.into(),
        ..query.clone()
    })
}

#[test]
fn scoped_withdrawal_preserves_other_measurement_modes_and_events() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    let notice = put(
        &archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"action":"withdraw","reason":"axial drift","mode":"axial","interval":[3,5]}),
        vec![link("target", case.calibration)],
    )?;
    fixture::sign(&archive, notice, SCOPE, "notice", 9)?;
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = threshold_query(&archive, &case)?;
    let radial = measurement_at(&archive, &case, &query, "radial", 4)?;
    fixture::sign(&archive, radial.arguments[0], SCOPE, "data-origin", 7)?;
    let measured = archive.snapshot("radial evidence", Default::default())?;
    let original = assess(&archive, &measured, &radial)?;
    assert_eq!(original.result, Some(Standing::Supported));
    let receipt = deposit_receipt(&archive, &measured, &radial, &original)?;
    fixture::sign(&archive, receipt, SCOPE, "assessor", 4)?;
    let signed = archive.snapshot("signed radial receipt", [measured.id()?].into())?;
    let radial_label = archive.label(&signed, receipt, "synthetic", LabelSelector::Claim)?;

    let argument = put(
        &archive,
        Kind::Argument,
        SUBJECT,
        SCOPE,
        json!({"method":"delegated","origin":"synthetic"}),
        vec![link("claim", radial.target), link("receipt", receipt)],
    )?;
    fixture::sign(&archive, argument, SCOPE, "data-origin", 7)?;
    let delegated = Query {
        arguments: argument.into(),
        ..radial.clone()
    };
    let before = archive.snapshot("delegated radial receipt", [measured.id()?].into())?;
    let original_delegate = assess(&archive, &before, &delegated)?;
    assert_eq!(original_delegate.result, Some(Standing::Supported));
    let delegated_receipt = deposit_receipt(&archive, &before, &delegated, &original_delegate)?;

    let assessed = archive.snapshot("delegated assessment", [before.id()?].into())?;
    let delegated_label = archive.label(
        &assessed,
        delegated_receipt,
        "synthetic",
        LabelSelector::Claim,
    )?;
    let plan = archive
        .read(&before, radial.arguments[0], "read")?
        .one("plan")?;

    let notice = signed_withdrawal(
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
    assert!(impact.by_kind["label"].contains(&delegated_label));
    assert!(!impact.by_kind["label"].contains(&radial_label));

    let mut request = TrainingRequest {
        feature_cutoff: before.id()?,
        label_head: after.id()?,
        policy: radial.policy,
        standing: Default::default(),
        forecast_plan: None,
        project: None,
        examples: [radial_label, delegated_label]
            .into_iter()
            .map(|label| Example {
                features: vec![plan],
                label,
                partition: "train".into(),
            })
            .collect(),
        independent_roles: Default::default(),
        binary: true,
    };
    let current = archive.training_manifest(&request)?;
    assert_eq!(current.included().collect::<Vec<_>>(), [radial_label]);
    assert_eq!(
        current.rows[1].rejection.as_ref().map(|r| r.code),
        Some(RejectionCode::ReassessmentRequired)
    );

    request.standing = naome_protocol::learning::LabelStanding::Historical;
    let historical = archive.training_manifest(&request)?;
    assert_eq!(
        historical.included().collect::<Vec<_>>(),
        [radial_label, delegated_label]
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let before = archive.head(case.s0)?;
    let query = threshold_query(&archive, &case)?;
    let argument = query.arguments[0];
    let mut members = before.objects.clone();
    members.insert(query.policy);
    let before = archive.seal_members(&before.source, before.parents.clone(), members)?;
    assert_eq!(
        assess(&archive, &before, &query)?.result,
        Some(Standing::Supported)
    );

    for (target, kind, mode, affected) in [
        (argument, "argument", "axial", true),
        (query.target, "claim", "axial", true),
        (argument, "argument", "radial", false),
    ] {
        let notice = signed_withdrawal(&archive, target, json!({"mode":mode}))?;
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = threshold_query(&archive, &case)?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let corrected = archive.snapshot("corrected", Default::default())?;
    let report = archive
        .read(&corrected, correction, "read")?
        .one("evidence")?;
    let withdraw_report = |mut fields: serde_json::Value| -> Result<Id> {
        fields["action"] = json!("withdraw");
        fields["reason"] = json!("limited laboratory withdrawal");
        let id = put(
            &archive,
            Kind::Notice,
            SUBJECT,
            SCOPE,
            fields,
            vec![link("target", report)],
        )?;
        fixture::sign(&archive, id, SCOPE, "notice", 9)?;
        Ok(id)
    };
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
fn incomplete_applicability_keeps_the_warrant_open() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let mut query = threshold_query(&archive, &case)?;
    query.target = raw_claim(&archive)?;
    let reading = put(
        &archive,
        Kind::Occurrence,
        SUBJECT,
        SCOPE,
        json!({"positions":[0,260],"unit":"um"}),
        vec![],
    )?;
    query.arguments = raw_argument(&archive, query.target, reading, 1)?.into();
    let before = archive.snapshot("unqualified reading", Default::default())?;
    assert_eq!(
        assess(&archive, &before, &query)?.result,
        Some(Standing::Supported)
    );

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
        let mut fields = limits;
        fields["action"] = json!("withdraw");
        fields["reason"] = json!("restricted use");
        let notice = put(
            &archive,
            Kind::Notice,
            SUBJECT,
            SCOPE,
            fields,
            vec![link("target", reading)],
        )?;
        fixture::sign(&archive, notice, SCOPE, "notice", 9)?;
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

#[test]
fn a_known_mismatch_excludes_a_withdrawal_with_an_invalid_restriction() -> Result<()> {
    for fields in [
        json!({"mode":"radial","interval":[5,3]}),
        json!({"mode":"","interval":[2,3]}),
    ] {
        let archive = Archive::memory()?;
        let case = fixture::seed(&archive)?;
        let query = threshold_query(&archive, &case)?;
        let before = archive.snapshot("before", Default::default())?;
        let original = assess(&archive, &before, &query)?;
        assert_eq!(original.result, Some(Standing::Supported));
        let notice = signed_withdrawal(&archive, case.calibration, fields)?;
        let after = archive.snapshot("withdrawal", [before.id()?].into())?;
        let (result, coverage) = assess_with_coverage(&archive, &after, &query)?;
        assert!(coverage.unresolved_notice.is_empty());
        assert_eq!(result.result, original.result);
        assert_eq!(result.branches, original.branches);
        assert!(
            result.checks.iter().any(
                |check| check.status == Status::NotApplicable && check.inputs.contains(&notice)
            )
        );
    }
    Ok(())
}

#[test]
fn a_recorded_empty_mode_excludes_a_withdrawal_in_a_named_mode() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let original_query = threshold_query(&archive, &case)?;
    let query = measurement_at(&archive, &case, &original_query, "", 1)?;
    let before = archive.snapshot("empty recorded mode", Default::default())?;
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Supported));
    let notice = signed_withdrawal(&archive, case.calibration, json!({"mode":"axial"}))?;
    let after = archive.snapshot("axial withdrawal", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_eq!(result.result, original.result);
    assert_eq!(result.branches, original.branches);
    assert!(
        result
            .checks
            .iter()
            .any(|check| check.status == Status::NotApplicable && check.inputs.contains(&notice))
    );
    Ok(())
}

#[test]
fn scoped_withdrawal_rechecks_label_and_feature_uses_independently() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let original = threshold_query(&archive, &case)?;
    let radial = measurement_at(&archive, &case, &original, "radial", 1)?;
    fixture::sign(&archive, radial.arguments[0], SCOPE, "data-origin", 7)?;
    let before = archive.snapshot("before", Default::default())?;
    let plan = archive
        .read(&before, original.arguments[0], "read")?
        .one("plan")?;

    let make_label = |query: &Query| -> Result<Id> {
        let result = assess(&archive, &before, query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        let id = deposit_receipt(&archive, &before, query, &result)?;
        let assessed = archive.snapshot("assessed", [before.id()?].into())?;
        archive.label(&assessed, id, "synthetic", LabelSelector::Claim)
    };
    let axial_label = make_label(&original)?;
    let radial_label = make_label(&radial)?;
    let labeled = archive.snapshot("labeled", [before.id()?].into())?;

    let mut request = TrainingRequest {
        feature_cutoff: before.id()?,
        label_head: labeled.id()?,
        policy: radial.policy,
        standing: Default::default(),
        forecast_plan: None,
        project: None,
        examples: vec![Example {
            features: vec![plan],
            label: radial_label,
            partition: "train".into(),
        }],
        independent_roles: Default::default(),
        binary: true,
    };
    assert_eq!(
        archive
            .training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        [radial_label]
    );
    signed_withdrawal(
        &archive,
        case.calibration,
        json!({"mode":"axial","interval":[1,1]}),
    )?;
    request.label_head = archive
        .snapshot("axial withdrawal", [labeled.id()?].into())?
        .id()?;
    assert_eq!(
        archive
            .training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        [radial_label]
    );

    request.examples[0].label = axial_label;
    assert_eq!(
        archive.training_manifest(&request)?.rows[0]
            .rejection
            .as_ref()
            .map(|r| r.code),
        Some(RejectionCode::ReassessmentRequired)
    );

    request.examples[0].label = radial_label;
    request.examples[0].features.push(case.calibration);
    assert_eq!(
        archive.training_manifest(&request)?.rows[0]
            .rejection
            .as_ref()
            .map(|r| r.code),
        Some(RejectionCode::ReassessmentRequired)
    );
    Ok(())
}

#[test]
fn training_rechecks_scoped_withdrawals_against_argument_inputs() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = threshold_query(&archive, &case)?;
    let raw = raw_claim(&archive)?;
    let profile = put(
        &archive,
        Kind::Profile,
        SUBJECT,
        "training-target",
        json!({"target_type":"quantity","unit":"K"}),
        vec![],
    )?;
    let value = json!({"kind":"quantity","ticks":296,"scale":0,"unit":"K"});
    let typed = put(
        &archive,
        Kind::Claim,
        SUBJECT,
        SCOPE,
        json!({"predicate":"training-target","target":value}),
        vec![link("target-profile", profile)],
    )?;
    let mut features = Vec::new();
    let mut withdrawals = Vec::new();
    let mut expected = Vec::new();
    for (method, role, claim, mode) in [
        ("recorded-difference", "reading", raw, "axial"),
        ("typed-outcome", "outcome", typed, "thermal"),
    ] {
        for (input_mode, input_event, declared_event, affected) in [
            (mode, Some(1), Some(2), true),
            (mode, Some(2), Some(1), false),
            ("control", Some(1), None, false),
            (mode, None, Some(2), true),
            (mode, Some(1), None, true),
        ] {
            let (mut fields, links) = if claim == raw {
                (
                    json!({"gauge":"feature","positions":[0,250],"unit":"um"}),
                    vec![],
                )
            } else {
                (
                    json!({"target":value}),
                    vec![link("target-profile", profile)],
                )
            };
            fields["mode"] = json!(input_mode);
            if let Some(event) = input_event {
                fields["event"] = json!(event);
            }
            let input = put(&archive, Kind::Occurrence, SUBJECT, SCOPE, fields, links)?;
            let mut fields = json!({"method":method});
            if let Some(event) = declared_event {
                fields["event"] = json!(event);
            }
            features.push(put(
                &archive,
                Kind::Argument,
                SUBJECT,
                SCOPE,
                fields,
                vec![link("claim", claim), link(role, input)],
            )?);
            withdrawals.push((input, mode));
            expected.push(affected.then_some(RejectionCode::ReassessmentRequired));
        }
    }
    let before = archive.snapshot("argument feature cutoff", Default::default())?;
    let result = assess(&archive, &before, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    let receipt = deposit_receipt(&archive, &before, &query, &result)?;
    let assessed = archive.snapshot("independent label receipt", [before.id()?].into())?;
    let label = archive.label(&assessed, receipt, "synthetic", LabelSelector::Claim)?;
    for (input, mode) in withdrawals {
        signed_withdrawal(&archive, input, json!({"mode":mode,"interval":[1,1]}))?;
    }
    let after = archive.snapshot("scoped feature withdrawals", [assessed.id()?].into())?;
    let mut request = TrainingRequest {
        feature_cutoff: before.id()?,
        label_head: after.id()?,
        policy: query.policy,
        standing: LabelStanding::Historical,
        forecast_plan: None,
        project: None,
        examples: features
            .into_iter()
            .map(|feature| Example {
                features: vec![feature],
                label,
                partition: "train".into(),
            })
            .collect(),
        independent_roles: Default::default(),
        binary: true,
    };
    let historical = archive.training_manifest(&request)?;
    assert_eq!(historical.included().count(), expected.len());

    request.standing = LabelStanding::Current;
    let current = archive.training_manifest(&request)?;
    let decisions: Vec<_> = current
        .rows
        .iter()
        .map(|row| row.rejection.as_ref().map(|rejection| rejection.code))
        .collect();
    assert_eq!(
        decisions, expected,
        "cutoff {}, label head {}, policy {}",
        request.feature_cutoff, request.label_head, request.policy
    );
    Ok(())
}

#[test]
fn feature_groups_keep_their_own_withdrawal_scope() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
        let reading = put(&archive, Kind::Occurrence, name, scope, fields, vec![])?;
        let grouped = group("training-catalog", &[reading])?;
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
    let label = independent_feature_label(&archive, &before, &query)?;
    for target in notices {
        signed_withdrawal(&archive, target, json!({"mode":"axial","interval":[1,1]}))?;
    }
    let after = archive.snapshot("grouped feature withdrawals", [before.id()?].into())?;
    check_feature_withdrawal_rows(&archive, &before, &after, query.policy, label, &features)
}

#[test]
fn imported_feature_groups_check_each_use_of_a_shared_calibration() -> Result<()> {
    let sender = Archive::memory()?;
    let case = fixture::seed(&sender)?;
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
    let label = independent_feature_label(&sender, &before, &query)?;
    signed_withdrawal(
        &sender,
        calibration,
        json!({"mode":"axial","interval":[1,1]}),
    )?;
    let after = sender.snapshot("shared calibration withdrawal", [before.id()?].into())?;

    let mut recipient = Archive::memory()?;
    for snapshot in [&before, &after] {
        let packet = sender.export(snapshot, "read")?;
        assert_eq!(recipient.import_trusted_bundle(&packet)?, snapshot.id()?);
    }
    check_feature_withdrawal_rows(&recipient, &before, &after, query.policy, label, &features)
}

fn independent_feature_label(archive: &Archive, before: &Snapshot, query: &Query) -> Result<Id> {
    let result = assess(archive, before, query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    let receipt = deposit_receipt(archive, before, query, &result)?;
    let labeled = archive.snapshot("independent label receipt", [before.id()?].into())?;
    archive.label(&labeled, receipt, "synthetic", LabelSelector::Claim)
}

fn check_feature_withdrawal_rows(
    archive: &Archive,
    before: &Snapshot,
    after: &Snapshot,
    policy: Id,
    label: Id,
    features: &[(&str, Id, bool)],
) -> Result<()> {
    let mut request = TrainingRequest {
        feature_cutoff: before.id()?,
        label_head: after.id()?,
        policy,
        standing: LabelStanding::Historical,
        forecast_plan: None,
        project: None,
        examples: features
            .iter()
            .map(|&(_, feature, _)| Example {
                features: vec![feature],
                label,
                partition: "train".into(),
            })
            .collect(),
        independent_roles: Default::default(),
        binary: true,
    };
    let historical = archive.training_manifest(&request)?.included().count();
    assert_eq!(historical, features.len());

    request.standing = LabelStanding::Current;
    let current = archive.training_manifest(&request)?;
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
        "cutoff {}, label head {}, policy {}, historical {historical}, current {decisions:?}",
        request.feature_cutoff, request.label_head, request.policy
    );
    assert_eq!(decisions, expected);
    Ok(())
}

fn signed_withdrawal(archive: &Archive, target: Id, mut fields: serde_json::Value) -> Result<Id> {
    fields["action"] = json!("withdraw");
    fields["reason"] = json!("limited calibration use");
    let id = put(
        archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        fields,
        vec![link("target", target)],
    )?;
    fixture::sign(archive, id, SCOPE, "notice", 9)?;
    Ok(id)
}

#[test]
fn forwarding_honours_the_recipients_notice_authority_scope_and_target() -> Result<()> {
    let db = Archive::memory()?;
    let case = fixture::seed(&db)?;
    let direct = threshold_query(&db, &case)?;
    let measured = db.snapshot("measurement", Default::default())?;
    let plan = db
        .read(&measured, direct.arguments[0], "read")?
        .one("plan")?;
    let (receipt, _) = db.assess_and_deposit(measured.id()?, &direct)?;
    fixture::sign(&db, receipt, SCOPE, "assessor", 4)?;
    let wrapper = put(
        &db,
        Kind::Argument,
        SUBJECT,
        SCOPE,
        json!({"method":"delegated"}),
        vec![link("claim", direct.target), link("receipt", receipt)],
    )?;
    let delegated = Query {
        arguments: wrapper.into(),
        ..direct.clone()
    };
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
    let db = Archive::memory()?;
    let case = fixture::seed(&db)?;
    let base = threshold_query(&db, &case)?;
    let source = db.head(case.s0)?;
    let mut claim = db.read(&source, base.target, "read")?;
    claim.fields.insert("mode".into(), json!("axial"));
    claim.fields.insert("event".into(), json!(1));
    let target = db.document(&claim, Id::blob(PUBLIC))?;
    let mut physical = db.read(&source, base.arguments[0], "read")?;
    physical
        .inputs
        .iter_mut()
        .find(|edge| edge.role == "claim")
        .unwrap()
        .target = target;
    let plan = physical.one("plan")?;
    let direct = Query {
        target,
        arguments: db.document(&physical, Id::blob(PUBLIC))?.into(),
        ..base
    };

    let report = put(
        &db,
        Kind::Occurrence,
        SUBJECT,
        SCOPE,
        json!({"unit":"um","bias":80}),
        vec![],
    )?;
    let correction = put(
        &db,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1]}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    let forward = |head| -> Result<(Query, Standing)> {
        let (id, assessed) = db.assess_and_deposit(head, &direct)?;
        fixture::sign(&db, id, SCOPE, "assessor", 4)?;
        let argument = put(
            &db,
            Kind::Argument,
            SUBJECT,
            SCOPE,
            json!({"method":"delegated"}),
            vec![link("claim", target), link("receipt", id)],
        )?;
        Ok((
            Query {
                arguments: argument.into(),
                ..direct.clone()
            },
            assessed.result.unwrap(),
        ))
    };
    let unsigned = db.snapshot_id("unconfirmed calibration", [case.s0].into())?;
    let (old, initial) = forward(unsigned)?;
    assert_eq!(initial, Standing::Supported);
    for restrictions in [json!({"mode":"radial"}), json!({"interval":[2,3]})] {
        let notice = signed_withdrawal(&db, plan, restrictions)?;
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
    let (updated, revised) = forward(corrected.id()?)?;
    assert_eq!(revised, Standing::Refuted);
    fixture::sign(&db, correction, SCOPE, "calibration", 2)?;
    let confirmed = db.snapshot("second laboratory confirmation", [corrected.id()?].into())?;
    assert_eq!(
        assess(&db, &confirmed, &updated)?.result,
        Some(Standing::Refuted)
    );
    Ok(())
}

#[test]
fn delegated_calibration_observes_recipient_report_withdrawal_policy() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let recipient = case.queries[2].clone();
    let mut origin = recipient.clone();
    let mut policy = archive.read(&archive.head(case.s0)?, origin.policy, "read")?;
    let withdrawal_public_key = fixture::fixture_key(9).verifying_key().to_bytes();
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([hex::encode(withdrawal_public_key)]);
    origin.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    let first = fixture::notice(&archive, case.calibration, 80, 1)?;
    fixture::notice(&archive, case.calibration, 10, 2)?;
    let rival = archive.snapshot("rival corrections", [case.s0].into())?;
    let report = archive.read(&rival, first, "read")?.one("evidence")?;
    let withdrawal = put(
        &archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"action":"withdraw","reason":"first correction report withdrawn"}),
        vec![link("target", report)],
    )?;
    fixture::sign(&archive, withdrawal, SCOPE, "notice", 9)?;
    let signed_at = archive.snapshot_id("report withdrawn", [rival.id()?].into())?;
    let (receipt, original) = archive.assess_and_deposit(signed_at, &origin)?;
    assert_eq!(original.result, Some(Standing::Supported));
    fixture::sign(&archive, receipt, SCOPE, "assessor", 4)?;
    let delegated = put(
        &archive,
        Kind::Argument,
        SUBJECT,
        SCOPE,
        json!({"method":"delegated"}),
        vec![link("claim", origin.target), link("receipt", receipt)],
    )?;
    let view = archive.snapshot("receiving signed result", [signed_at].into())?;
    assert!(archive.replay_assessment(&view, receipt)?.matches);
    assert_eq!(
        assess(&archive, &view, &origin)?.result,
        Some(Standing::Supported)
    );
    let direct = assess(&archive, &view, &recipient)?;
    let forwarded = assess(
        &archive,
        &view,
        &Query {
            arguments: delegated.into(),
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    let public = Id::blob(PUBLIC);
    let source = archive.blob(b"row 1, looked up in wrong units", public)?.id;
    let evidence = archive
        .blob(b"erratum lists correction to row 1", public)?
        .id;
    let coverage = json!({"profile":"table-rows","selector":{"ranges":[[1,2]]}});
    let mut input = link("source-input", source);
    input.qualifier = coverage.to_string();
    let report = put(
        &archive,
        Kind::Occurrence,
        "calibration lab",
        SCOPE,
        json!({"unit":"um","bias":80}),
        vec![input],
    )?;
    let correction = put(
        &archive,
        Kind::Notice,
        "calibration lab",
        SCOPE,
        json!({"unit":"um","bias":80,"mode":"axial","interval":[1,1],"reason":"derived from comparison report"}),
        vec![
            link("calibration", case.calibration),
            link("evidence", report),
        ],
    )?;
    fixture::sign(&archive, correction, SCOPE, "calibration", 1)?;
    let mut policy = archive.read(&archive.head(case.s0)?, query.policy, "read")?;
    let source_public_key = fixture::fixture_key(9).verifying_key().to_bytes();
    policy.fields.insert(
        "input_correction_keys".into(),
        json!({SCOPE : {(source.to_string()) : [hex::encode(source_public_key)]}}),
    );
    query.policy = archive.document(&policy, public)?;
    let disjoint = put(
        &archive,
        Kind::Notice,
        "calibration lab",
        SCOPE,
        json!({
            "action":"correct-input",
            "reason":"a different comparison row is erroneous",
            "coverage":{"profile":"table-rows","selector":{"ranges":[[2,3]]}}
        }),
        vec![link("source-version", source), link("evidence", evidence)],
    )?;
    fixture::sign(&archive, disjoint, SCOPE, "input-correction", 9)?;
    let before = archive.snapshot("report with disjoint erratum", [case.s0].into())?;
    query.required_notices = vec![disjoint];
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Refuted));
    assert!(original.horizon_complete && original.obligations().is_empty());
    assert_eq!(original.applicable_notices, [correction].into());
    let erratum = put(
        &archive,
        Kind::Notice,
        "calibration lab",
        SCOPE,
        json!({"action":"correct-input","reason":"comparison row is erroneous","coverage":coverage}),
        vec![link("source-version", source), link("evidence", evidence)],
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
    let sender = Archive::memory()?;
    let case = fixture::seed(&sender)?;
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
    let delegate = |archive: &Archive, head, query: &Query| -> Result<(Query, Id, Standing)> {
        let (receipt, transcript) = archive.assess_and_deposit(head, query)?;
        fixture::sign(archive, receipt, SCOPE, "assessor", 4)?;
        let argument = put(
            archive,
            Kind::Argument,
            SUBJECT,
            SCOPE,
            json!({"method":"delegated"}),
            vec![link("claim", query.target), link("receipt", receipt)],
        )?;
        Ok((
            Query {
                arguments: argument.into(),
                ..query.clone()
            },
            receipt,
            transcript.result.unwrap(),
        ))
    };
    // The recorded change cites the same gauge but uses no calibration adjustment.
    let argument = sender.read_head(horizon, direct.arguments[0], "read")?;
    let raw = raw_claim(&sender)?;
    let raw_query = Query {
        target: raw,
        arguments: raw_argument(&sender, raw, argument.roles("reading").next().unwrap(), 1)?.into(),
        ..direct.clone()
    };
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
    let mut recipient = Archive::memory()?;
    recipient.import_trusted_bundle(&sender.export(&signed, "read")?)?;
    let raw_readback = assess(
        &recipient,
        &signed,
        &Query {
            policy: excluded,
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
        assert_eq!(
            assess(&recipient, &signed, &at_recipient(direct))?.result,
            Some(expected_direct)
        );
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
        assert_eq!(assess(&recipient, &next, &second)?.result, Some(expected));
        assert_eq!(
            assess(&recipient, &next, &at_recipient(&second))?.result,
            Some(Standing::Unresolved)
        );
    }
    Ok(())
}

#[test]
fn typed_outcome_requires_a_surviving_attestation() -> Result<()> {
    let archive = Archive::memory()?;
    let key = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &archive,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        json!({"keys":{"outcome":[key(1),key(2)],"notice":[key(9)]}}),
        vec![],
    )?;
    let profile = put(
        &archive,
        Kind::Profile,
        SUBJECT,
        "training-target",
        json!({"target_type":"quantity","unit":"K"}),
        vec![],
    )?;
    let value = json!({"kind":"quantity","ticks":296,"scale":0,"unit":"K"});
    let question = put(
        &archive,
        Kind::Question,
        SUBJECT,
        SCOPE,
        json!({"title":"What was the measured temperature?"}),
        vec![],
    )?;
    let claim = put(
        &archive,
        Kind::Claim,
        SUBJECT,
        SCOPE,
        json!({"predicate":"training-target","target":value}),
        vec![link("target-profile", profile), link("question", question)],
    )?;
    let reading = put(
        &archive,
        Kind::Occurrence,
        SUBJECT,
        SCOPE,
        json!({"target":value,"mode":"thermal","event":4}),
        vec![link("target-profile", profile)],
    )?;
    let arg = put(
        &archive,
        Kind::Argument,
        SUBJECT,
        SCOPE,
        json!({"method":"typed-outcome"}),
        vec![link("claim", claim), link("outcome", reading)],
    )?;
    let mut witnesses = [
        fixture::sign(&archive, reading, SCOPE, "outcome", 1)?,
        fixture::sign(&archive, reading, SCOPE, "outcome", 2)?,
    ];
    witnesses.sort();
    let other_event = put(
        &archive,
        Kind::Notice,
        SUBJECT,
        SCOPE,
        json!({"action":"withdraw","interval":[5,8],"reason":"Later events only"}),
        vec![link("target", witnesses[0])],
    )?;
    fixture::sign(&archive, other_event, SCOPE, "notice", 9)?;
    let query: Query = serde_json::from_value(
        json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}),
    )?;
    for (i, witness) in witnesses.iter().enumerate() {
        let head = archive.snapshot("with valid witness", Default::default())?;
        let receipt = assess(&archive, &head, &query)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        let check = receipt
            .checks
            .iter()
            .find(|c| c.test == "typed outcome")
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
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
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
    assert_eq!(
        assess(&archive, &head, &query)?.result,
        Some(Standing::Unresolved)
    );
    Ok(())
}
