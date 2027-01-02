pub mod support;
use anyhow::Result;
use naome_protocol::comparison::ComparisonRule::DefinedStudy;
use support::{
    assert_rejected, assert_verified, review_case, review_request, scoped, with_argument,
};

use crate::support::fixture::{self, put, research_policy};
use naome_protocol::{
    evaluation::{self, Query, Standing},
    profile::{Document, Kind, PUBLIC, link, measurement_profile},
    review::{Case, OriginExpectation, RejectionCode, ReviewRequest},
    store::Archive,
    wire::{Id, Record},
};
use serde_json::json;
use std::collections::BTreeSet;

#[cfg(feature = "cli")]
#[test]
fn research_field_names_do_not_select_a_comparison_profile() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("unrelated.nao");
    let db = Archive::open(&path)?;
    let audit = support::audit_grant(&db)?;
    let mut ids = Vec::new();
    let register = scoped(&db, "catalogue", "history");
    let plan = register(Kind::Plan, json!({}), vec![])?;
    for (kind, fields) in [
        (
            Kind::Derivation,
            json!({"criterion_passed":false,"criterion_met":false}),
        ),
        (
            Kind::Occurrence,
            json!({"criterion_passed":false,"criterion_met":false}),
        ),
        (
            Kind::Derivation,
            json!({"rule":"defined-study","method":"generate-plans"}),
        ),
        (Kind::Derivation, json!({"rule":"evidence-comparison"})),
        (Kind::Occurrence, json!({"execution":null})),
        (Kind::Occurrence, json!({"execution":"observed"})),
    ] {
        let doc = Document::new(
            kind,
            "catalogue",
            "history",
            fields.clone(),
            vec![link("plan", plan)],
        )?;
        ids.push((db.document(&doc, audit)?, fields));
    }
    let head = db.snapshot_id("field names", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&db, head)?;
    for (id, fields) in ids {
        for archive in [&db, &peer] {
            let original = archive.read(head, id, "read")?;
            assert_eq!(archive.read(head, id, "audit")?, original);
        }
        let value = support::run_json(
            dir.path(),
            &path,
            &[
                "show",
                &head.to_string(),
                &id.to_string(),
                "--purpose",
                "audit",
            ],
        )?;
        assert_eq!(value["fields"], fields);
    }
    Ok(())
}

#[test]
fn evidence_review_needs_no_prediction_inputs_and_still_checks_origin_and_corrections() -> Result<()>
{
    let (db, case) = support::seeded()?;
    let receipt = case.receipts[2];
    let mut request = json!({
        "horizon":case.published, "policy":case.policy,
        "cases":[{"receipt":receipt,"origin":"synthetic"}]
    });
    let review =
        |body: &serde_json::Value| db.review_evidence(&serde_json::from_value(body.clone())?);
    let verified = review(&request)?;
    assert_eq!(support::accepted_receipts(&verified), [receipt]);
    assert!(!verified.rows[0].origin_attestations.is_empty());
    assert!(verified.rows[0].release_attestations.is_empty());
    request["cases"][0]["origin"] = json!("observed");
    assert_rejected(&review(&request)?.rows[0], RejectionCode::OriginUnverified);
    request["cases"][0]["origin"] = json!("synthetic");
    fixture::notice(&db, case.calibration, 80, 1)?;
    request["horizon"] = json!(db.snapshot_id("correction", [case.published].into())?);
    assert_rejected(
        &review(&request)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    request["standing"] = json!("historical");
    assert_eq!(support::accepted_receipts(&review(&request)?), [receipt]);
    Ok(())
}

#[test]
fn feature_and_partition_checks_cannot_silently_drop_missing_inputs() -> Result<()> {
    let (db, case) = support::seeded()?;
    let mut request = review_request(
        case.feature_cutoff,
        case.published,
        case.policy,
        vec![review_case(case.control, case.receipts[2], "A")],
    );
    request.commitment = None;
    let invalid = |req: &ReviewRequest| -> Result<()> {
        assert_rejected(
            &db.review_evidence(req)?.rows[0],
            RejectionCode::InvalidCase,
        );
        Ok(())
    };
    invalid(&request)?;
    request.cases[0].inputs.clear();
    request.commitment = Some(support::commitment(case.feature_cutoff, Some(case.control)));
    invalid(&request)?;
    request.commitment = None;
    request.cases[0].group = Some(" ".into());
    invalid(&request)?;
    request.cases[0].group = None;
    let mut second = request.cases[0].clone();
    second.group = Some("B".into());
    request.cases.push(second);
    invalid(&request)?;
    request.cases[0].group = Some("A".into());
    for row in db.review_evidence(&request)?.rows {
        assert_rejected(&row, RejectionCode::PartitionConflict);
        assert_eq!(row.partition_witnesses.len(), 1);
        assert_eq!(row.partition_witnesses[0].role, "claim");
        assert!(!row.partition_witnesses_truncated);
    }
    request.cases[1].group = None;
    request.cases[0].group = None;
    let rows = db.review_evidence(&request)?.rows;
    assert!(rows[0].rejection.is_none());
    assert_rejected(&rows[1], RejectionCode::DuplicateCase);
    assert!(!rows[0].argument_origins.is_empty());
    assert_eq!(rows[0].argument_origins, rows[1].argument_origins);
    assert_eq!(rows[0].origin_attestations, rows[1].origin_attestations);
    request.cases.insert(0, request.cases[0].clone());
    request.cases[0].origin = "other".into();
    let rows = db.review_evidence(&request)?.rows;
    assert_rejected(&rows[0], RejectionCode::OriginUnverified);
    assert!(rows[0].argument_origins.is_empty());
    assert!(rows[1].rejection.is_none());
    assert_rejected(&rows[2], RejectionCode::DuplicateCase);
    request.cases.remove(0);
    request.independent_roles.insert("absent-axis".into());
    for row in db.review_evidence(&request)?.rows {
        assert_rejected(&row, RejectionCode::MissingIndependenceAxis);
    }
    Ok(())
}

#[test]
fn review_cutoff_permissions_independence_and_forged_receipts() -> Result<()> {
    let (a, i) = support::seeded()?;
    let s = a.head(i.published)?;
    let plan = a.read(&s, i.queries[0].arguments[0], "read")?.one("plan")?;
    let req = ReviewRequest {
        commitment: Some(support::commitment(i.feature_cutoff, Some(plan))),
        independent_roles: ["calibration".into()].into(),
        ..review_request(
            i.feature_cutoff,
            i.published,
            i.policy,
            vec![
                review_case(plan, i.receipts[0], "first"),
                review_case(plan, i.receipts[1], "test"),
                review_case(i.control, i.receipts[2], "first"),
            ],
        )
    };
    let m = a.review_evidence(&req)?;
    assert!(m.rows.iter().all(|row| row.rejection.is_some()));
    assert_eq!(m.rows.len(), 3);
    for row in &m.rows[..2] {
        assert_rejected(row, RejectionCode::PartitionConflict);
    }
    let mut d = a.read(&s, i.receipts[0], "read")?;
    d.fields.insert("value".into(), json!("fail"));
    let wrong = a.document(&d, Id::blob(PUBLIC))?;
    let deny = a
        .blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
        .id;
    let sealed = a.document(&a.read(&s, plan, "read")?, deny)?;
    let head = a.snapshot("later", [s.id()?].into())?.id()?;
    let req = ReviewRequest {
        commitment: Some(support::commitment(head, Some(plan))),
        horizon: head,
        cases: vec![
            review_case(plan, wrong, "first"),
            review_case(sealed, i.receipts[3], "first"),
        ],
        ..req
    };
    assert_verified(&a, &req, &[])?;
    assert!(a.resolve(head, sealed, "read").is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn review_defaults_to_read_and_leaves_the_archive_unchanged() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let db = Archive::open(&path)?;
    let feature = db.blob(b"readable baseline", Id::blob(PUBLIC))?.id;
    let trial = fixture::seed(&db)?;
    drop(db);
    let before = std::fs::read(&path)?;
    let mut request = json!({
        "commitment": {"cutoff":trial.feature_cutoff}, "horizon": trial.published,
        "policy": trial.policy, "independent_roles": ["calibration"],
        "cases": [{"inputs":[feature],"receipt":trial.receipts[2],
                   "origin":"synthetic","group":"study"}]
    });
    let reject = |body: &serde_json::Value, display: &str| -> Result<()> {
        assert!(serde_json::from_value::<ReviewRequest>(body.clone()).is_err());
        std::fs::write(dir.path().join("request.json"), serde_json::to_vec(body)?)?;
        let mut command = support::cli::explicit(dir.path(), &path, &["review", "request.json"]);
        let issue = support::cli::failure(&command.output()?)?;
        assert_eq!(issue["code"], "invalid_json");
        assert!(issue["error"].as_str().unwrap().contains(display));
        assert_eq!(std::fs::read(&path)?, before);
        Ok(())
    };
    for pointer in ["/independent_roles", "/cases/0/origin_attestations"] {
        let mut repeated = request.clone();
        repeated["cases"][0]["origin_attestations"] = json!([feature]);
        let set = repeated
            .pointer_mut(pointer)
            .unwrap()
            .as_array_mut()
            .unwrap();
        set.push(set[0].clone());
        reject(&repeated, "duplicate set member")?;
    }
    std::fs::write(
        dir.path().join("request.json"),
        serde_json::to_vec(&request)?,
    )?;
    let report = support::run_json(dir.path(), &path, &["review", "request.json"])?;
    assert_eq!(report["horizon"], json!(trial.published));
    let row = &report["rows"][0];
    assert_eq!(row["receipt"], json!(trial.receipts[2]));
    assert!(row.get("rejection").is_none());
    assert!(!row["origin_attestations"].as_array().unwrap().is_empty());
    assert_eq!(
        row["argument_origins"][trial.queries[2].arguments[0].to_string()],
        "synthetic"
    );
    for case in [
        json!({"receipt":trial.receipts[2]}),
        json!({"receipt":trial.receipts[2],"origin":row["argument_origins"]}),
    ] {
        let basic = json!({"horizon":trial.published,"policy":trial.policy,"cases":[case]});
        let mut command = support::cli::explicit(dir.path(), &path, &["review", "-"]);
        let simple = support::cli::data(&support::cli::pipe(
            &mut command,
            &serde_json::to_vec(&basic)?,
        )?)?;
        assert_eq!(simple["rows"], report["rows"]);
    }
    assert_eq!(std::fs::read(&path)?, before);
    for (field, value) in [("features", json!([feature])), ("partition", json!("A"))] {
        let mut stale = request.clone();
        stale["cases"][0][field] = value;
        reject(&stale, "unknown field")?;
    }
    let mut unpinned = request.clone();
    unpinned["commitment"] = json!({"plan":trial.control});
    reject(&unpinned, "cutoff")?;
    let mut repeated = request.clone();
    repeated["commitment"]["concealed_roles"] = json!(["source", "source"]);
    reject(&repeated, "duplicate")?;
    for (field, value) in [
        ("purpose", "train"),
        ("purpose", "read"),
        ("project", "optics"),
        ("feature_cutoff", "retired"),
        ("forecast_plan", "retired"),
    ] {
        request[field] = json!(value);
        reject(&request, "unknown field")?;
        request.as_object_mut().unwrap().remove(field);
    }
    Ok(())
}

#[test]
fn the_recipient_pins_qualified_uses_and_extra_concealed_roles_on_both_peers() -> Result<()> {
    use RejectionCode::*;
    use naome_protocol::profile::qualified_link;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("commitments.nao");
    let db = Archive::open(&path)?;
    let case = fixture::seed(&db)?;
    let query = &case.queries[2];
    let argument = db.read(case.s0, query.arguments[0], "read")?;
    let rule = argument.one("science-rule")?;
    let plan = argument.one("plan")?;
    let prior = db.read(case.s0, plan, "read")?.one("question")?;
    let coded = qualified_link("coding", "protocol", prior);
    let issue = |target, conflict| -> Result<_> {
        let mut method = argument.clone();
        method
            .inputs
            .extend([coded.clone(), link("blind-reading", target)]);
        if conflict {
            method
                .inputs
                .push(qualified_link("coding", "protocol", rule));
        }
        let id = db.document(&method, Id::blob(PUBLIC))?;
        fixture::sign(&db, id, &method.scope, "data-origin", 7)?;
        let head = db.snapshot_id("coded evidence", [case.published].into())?;
        let (receipt, result) = db.assess_and_deposit(head, &with_argument(query, id))?;
        Ok((receipt, result))
    };
    let (fresh, result) = issue(case.control, false)?;
    let (early, _) = issue(prior, false)?;
    let (conflicting, _) = issue(case.control, true)?;
    let horizon = db.snapshot_id("reports", [case.published].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&db, horizon)?;
    let mut request: ReviewRequest = serde_json::from_value(json!({
        "horizon":horizon, "policy":query.policy,
        "commitment":{"cutoff":case.feature_cutoff,"bindings":[coded, link("science-rule",rule)]},
        "cases":[{"receipt":fresh},{"receipt":early},{"receipt":conflicting}]
    }))?;
    let check = |request: &ReviewRequest, expected: &[Option<RejectionCode>]| -> Result<()> {
        let mut reports = Vec::new();
        for archive in [&db, &peer] {
            let review = archive.review_evidence(request)?;
            let verdicts: Vec<_> = review
                .rows
                .iter()
                .map(|r| r.rejection.as_ref().map(|e| e.code))
                .collect();
            assert_eq!(verdicts, expected, "{:?}", review.rows);
            reports.push(serde_json::to_value(review.rows)?);
        }
        assert_eq!(reports[0], reports[1]);
        #[cfg(feature = "cli")]
        assert_eq!(review_cli(&path, request)?["rows"], reports[0]);
        Ok(())
    };
    let invalid = Some(InvalidCase);
    check(&request, &[None, None, invalid])?;
    request
        .commitment
        .as_mut()
        .unwrap()
        .concealed_roles
        .insert("blind-reading".into());
    check(&request, &[invalid; 3])?;
    request.commitment.as_mut().unwrap().plan = Some(plan);
    check(&request, &[None, Some(OutcomeExposed), invalid])?;
    let pinned = request.commitment.clone().unwrap();
    request.cases.truncate(1);
    for edge in [
        link("coding", prior),
        qualified_link("coding", "other", prior),
        qualified_link("coding", "protocol", rule),
        link("science-rule", rule),
    ] {
        let mut wrong = pinned.clone();
        wrong.bindings[0] = edge;
        request.commitment = Some(wrong);
        check(&request, &[invalid])?;
    }
    let mut wrong = pinned.clone();
    wrong.concealed_roles.insert("missing".into());
    request.commitment = Some(wrong);
    check(&request, &[invalid])?;
    let mut late = pinned;
    late.bindings.push(link("calibration", case.calibration));
    request.commitment = Some(late);
    check(&request, &[Some(InputUnavailable)])?;
    let replay = peer.replay_assessment(&peer.head(horizon)?, fresh)?;
    assert!(replay.matches);
    assert_eq!(
        serde_json::to_value(replay.replayed)?,
        serde_json::to_value(result)?
    );
    Ok(())
}

#[test]
fn cross_partition_exclusions_are_symmetric_and_ignore_ineligible_rows() -> Result<()> {
    let (db, case) = support::seeded()?;
    let feature = |group| {
        put(
            &db,
            Kind::Occurrence,
            "study",
            "cohort assignment",
            json!({}),
            vec![link("cohort", group)],
        )
    };
    let shared = feature(case.calibration)?;
    let independent = feature(case.control)?;
    let head = db
        .snapshot("recorded cohort assignments", [case.published].into())?
        .id()?;
    let row = |index: usize, feature, partition: &str| {
        review_case(feature, case.receipts[index], partition)
    };
    for (left, right) in [("first", "test"), ("test", "first"), ("B", "A")] {
        let candidates = [
            row(0, shared, left),
            row(1, shared, right),
            row(2, independent, right),
            review_case(independent, case.control, left),
        ];
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2]] {
            let request = ReviewRequest {
                independent_roles: ["cohort".into()].into(),
                ..review_request(
                    head,
                    head,
                    case.policy,
                    order.map(|i| candidates[i].clone()).into(),
                )
            };
            let split = db.review_evidence(&request)?;
            assert_eq!(support::accepted_receipts(&split), [case.receipts[2]]);
            assert_eq!(split.rows.len(), order.len());
            for (row, index) in split.rows.iter().zip(order) {
                assert_eq!(row.receipt, candidates[index].receipt);
                assert_eq!(
                    row.rejection.as_ref().map(|r| r.code),
                    match index {
                        0 | 1 => Some(RejectionCode::PartitionConflict),
                        2 => None,
                        _ => Some(RejectionCode::InvalidCase),
                    }
                );
            }
            assert_eq!(
                db.snapshot_id("recorded cohort assignments", [case.published].into())?,
                head
            );
        }
    }
    Ok(())
}

#[test]
fn origin_verification_replays_the_original_evidence_on_each_peer() -> Result<()> {
    let (sender, trial) = support::seeded()?;
    let original = sender.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    let source = sender
        .blob(b"archived measurement log", Id::blob(PUBLIC))?
        .id;
    let mut argument = sender.read(&original, query.arguments[0], "read")?;
    argument.inputs.push(link("evidence", source));
    let id = sender.document(&argument, Id::blob(PUBLIC))?;
    fixture::sign(&sender, id, &argument.scope, "data-origin", 7)?;
    query.arguments = id.into();
    let measured = sender.snapshot_id("measured", [trial.s0].into())?;
    let (receipt, _) = sender.assess_and_deposit(measured, &query)?;
    let publication = sender.snapshot("issued", [measured].into())?;
    let receiver = Archive::memory()?;
    let head = receiver.merge_head(&sender, publication.id()?)?;
    let mut witness_sets = BTreeSet::new();
    for peer in [&sender, &receiver] {
        let view = peer.head(head)?;
        assert!(peer.replay_assessment(&view, receipt)?.matches);
        witness_sets.insert(peer.verify_origin(&view, receipt, "synthetic")?);
        peer.withdraw(source)?;
        assert!(!peer.replay_assessment(&view, receipt)?.matches);
        let before = peer.snapshot_id("after withdrawal", [head].into())?;
        let error = peer.verify_origin(&view, receipt, "synthetic").unwrap_err();
        assert!(error.to_string().contains("do not replay"));
        assert_eq!(peer.snapshot_id("after withdrawal", [head].into())?, before);
    }
    assert_eq!(witness_sets.len(), 1);
    Ok(())
}

#[test]
fn origin_verification_bounds_origin_discovery_on_local_and_imported_heads() -> Result<()> {
    let (source, trial) = support::seeded()?;
    let mut query = trial.queries[2].clone();
    let mut policy = source.read(&source.head(trial.s0)?, query.policy, "read")?;
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
    query.policy = source.document(&policy, Id::blob(PUBLIC))?;
    let old = source.snapshot_id("bounded policy", [trial.s0].into())?;
    // Include replay, the exchanged methods and origin lookup in the small archive.
    // The following unrelated observations alone still exceed this allowance.
    query.byte_limit = 448 * 1024;
    let (receipt, _) = source.assess_and_deposit(old, &query)?;
    let small = source.snapshot("assessed", [trial.published].into())?;
    let unindexed = Archive::memory()?;
    unindexed.merge_head(&source, small.id()?)?;
    let expected = unindexed.verify_origin(&unindexed.head(small.id()?)?, receipt, "synthetic")?;

    for sequence in 0..48 {
        put(
            &source,
            Kind::Occurrence,
            "independent study",
            "other equipment",
            json!({"sequence":sequence,"notes":"x".repeat(16384)}),
            vec![],
        )?;
    }
    let extra = source
        .blob(b"unrelated inventory item", Id::blob(PUBLIC))?
        .id;
    let large = source.snapshot("other observations", [small.id()?].into())?;
    let head = large.id()?;
    assert!(expected.is_subset(&large.objects));
    assert_eq!(
        source.verify_origin(&large, receipt, "synthetic")?,
        expected
    );

    let receiver = support::without(&source, &large, &[extra])?;
    let received = receiver.head(head)?;
    let before = receiver.snapshot_id("origin lookup", [head].into())?;
    let error = receiver
        .verify_origin(&received, receipt, "synthetic")
        .unwrap_err();
    assert!(error.to_string().contains("budget exhausted"), "{error}");
    assert_eq!(
        receiver.snapshot_id("origin lookup", [head].into())?,
        before
    );

    // A descendant can recover the parent's index, but only a supplement
    // at this pin can change the origin search from a scan to a lookup.
    source.blob(b"later disclosure", Id::blob(PUBLIC))?;
    let child = source.continue_snapshot("other observations")?;
    assert_eq!(source.custody_head(child)?.parent, Some(head));
    receiver.merge_head(&source, child)?;
    assert_eq!(receiver.custody_head(head)?.opaque, 0);
    let again = receiver
        .verify_origin(&received, receipt, "synthetic")
        .unwrap_err();
    assert_eq!(again.to_string(), error.to_string());

    receiver.merge_head(&source, head)?;
    assert_eq!(
        receiver.verify_origin(&received, receipt, "synthetic")?,
        expected
    );
    Ok(())
}

#[test]
fn origin_discovery_stops_within_budget_in_a_partial_archive_without_notice_keys() -> Result<()> {
    let (source, trial) = support::seeded()?;
    let original = source.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    query.budget = original.objects.len() + 16;
    let argument = query.arguments[0];
    let scope = source.read(&original, argument, "read")?.scope;
    let witness = fixture::sign(&source, argument, &scope, "data-origin", 7)?;
    let (receipt, _) = source.assess_and_deposit(trial.s0, &query)?;
    let small = source.snapshot("issued receipt", [trial.s0].into())?;
    let mut observations = 0;
    // The witness ID depends on the profile. Generate a full over-budget tail
    // in canonical ID order, even when that ID sorts near the end.
    for sequence in 0..65_536 {
        let record = Document::new(
            Kind::Occurrence,
            "Later observations",
            "field survey",
            json!({"sequence":sequence}),
            vec![],
        )?
        .encode(Id::blob(PUBLIC))?;
        if Id::record(&record.encode()) > witness {
            source.record(&record)?;
            observations += 1;
            if observations > query.budget {
                break;
            }
        }
    }
    assert!(observations > query.budget);
    let extra = source
        .blob(b"unrelated inventory item", Id::blob(PUBLIC))?
        .id;
    let large = source.snapshot("expanded archive", [small.id()?].into())?;
    let head = large.id()?;
    let peer = support::without(&source, &large, &[extra])?;
    let expected = source.verify_origin(&small, receipt, "synthetic")?;
    let view = peer.head(head)?;
    assert_eq!(peer.verify_origin(&view, receipt, "synthetic")?, expected);
    Ok(())
}

#[test]
fn current_review_follows_the_selected_origin_and_its_scoped_withdrawal() -> Result<()> {
    let (archive, trial) = support::seeded()?;
    let mut query = trial.queries[2].clone();
    let base = archive.head(trial.s0)?;
    let arg = query.arguments[0];
    let argument = archive.read(&base, arg, "read")?;
    let scope = &argument.scope;
    let plan = argument.one("plan")?;
    let mut policy = archive.read(&base, query.policy, "read")?;
    let keys = policy.fields.get_mut("keys").unwrap();
    keys["data-origin"] = json!([fixture::public_key(7), fixture::public_key(8)]);
    keys["notice"] = json!([fixture::public_key(9)]);
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    let mut origins = [
        fixture::sign(&archive, arg, scope, "data-origin", 7)?,
        fixture::sign(&archive, arg, scope, "data-origin", 8)?,
    ];
    origins.sort();
    let withdraw = |target, interval: Option<[i64; 2]>| -> Result<()> {
        let mut fields = json!({"action":"withdraw","reason":"Origin audit"});
        if let Some(interval) = interval {
            fields["interval"] = json!(interval);
        }
        let notice = put(
            &archive,
            Kind::Notice,
            &argument.subject,
            scope,
            fields,
            vec![link("target", target)],
        )?;
        fixture::sign(&archive, notice, scope, "notice", 9)?;
        Ok(())
    };
    withdraw(trial.control, None)?;
    withdraw(origins[0], Some([3, 5]))?;
    let uncertain = put(
        &archive,
        Kind::Notice,
        &argument.subject,
        scope,
        json!({"action":"withdraw","reason":"Uncertain use","interval":[5,3]}),
        vec![link("target", origins[0])],
    )?;
    fixture::sign(&archive, uncertain, scope, "notice", 6)?;
    let assessed_at =
        archive.snapshot_id("unrelated and later-event withdrawals", Default::default())?;
    let (receipt, result) = archive.assess_and_deposit(assessed_at, &query)?;
    assert!(result.applicable_notices.is_empty());
    let mut cases = Vec::new();
    for selected in origins {
        let head = archive.snapshot("review at this notice horizon", Default::default())?;
        let witnesses = archive.verify_origin(&head, receipt, "synthetic")?;
        assert_eq!(witnesses, [selected].into());
        cases.push(Case {
            origin_attestations: witnesses,
            ..review_case(plan, receipt, "first")
        });
        let request = ReviewRequest {
            commitment: Some(support::commitment(trial.feature_cutoff, Some(plan))),
            ..review_request(
                trial.feature_cutoff,
                head.id()?,
                query.policy,
                cases.clone(),
            )
        };
        let review = archive.review_evidence(&request)?;
        assert_eq!(support::accepted_receipts(&review), [receipt]);
        if cases.len() == 2 {
            assert_rejected(&review.rows[0], RejectionCode::ReassessmentRequired);
        } else {
            let authority = fixture::sign(&archive, uncertain, scope, "notice", 9)?;
            let next = archive.snapshot("another witness survives", Default::default())?;
            assert_eq!(
                archive.verify_origin(&next, receipt, "synthetic")?,
                [origins[1]].into()
            );
            withdraw(authority, None)?;
            let next = archive.snapshot("uncertain witness withdrawn", Default::default())?;
            assert_eq!(
                archive.verify_origin(&next, receipt, "synthetic")?,
                [origins[0]].into()
            );
        }
        withdraw(selected, None)?;
    }
    let head = archive.snapshot("both origin attestations withdrawn", Default::default())?;
    assert!(archive.verify_origin(&head, receipt, "synthetic").is_err());
    Ok(())
}

#[test]
fn origin_budget_counts_only_candidates_examined_before_the_witness() -> Result<()> {
    let (source, trial) = support::seeded()?;
    let original = source.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    query.budget = original.objects.len();
    let argument = query.arguments[0];
    let scope = source.read(&original, argument, "read")?.scope;
    let witness = fixture::sign(&source, argument, &scope, "data-origin", 7)?;
    let (receipt, _) = source.assess_and_deposit(trial.s0, &query)?;

    let mut earlier = Vec::new();
    let mut later = 0;
    for sequence in 0.. {
        let record = Document::new(
            Kind::Occurrence,
            "follow-up",
            &scope,
            json!({"sequence":sequence}),
            vec![link("argument", argument)],
        )?
        .encode(Id::blob(PUBLIC))?;
        if Id::record(&record.encode()) < witness {
            if earlier.len() < query.budget {
                earlier.push(record);
            }
        } else if later < query.budget {
            source.record(&record)?;
            later += 1;
        }
        if earlier.len() == query.budget && later == query.budget {
            break;
        }
    }
    for exhausted in [false, true] {
        if exhausted {
            for record in &earlier {
                source.record(record)?;
            }
        }
        let head = source.snapshot("origin references", [trial.s0].into())?;
        let receiver = Archive::memory()?;
        receiver.merge_head(&source, head.id()?)?;
        for peer in [&source, &receiver] {
            let view = peer.head(head.id()?)?;
            let result = peer.verify_origin(&view, receipt, "synthetic");
            if exhausted {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "origin candidate budget exhausted"
                );
            } else {
                assert_eq!(result?, [witness].into());
            }
        }
    }
    Ok(())
}

#[test]
fn only_the_current_evaluator_can_replay_reassess_or_verify_origins() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let original = archive.read(case.published, case.receipts[2], "read")?;
    let mut old = original;
    old.fields
        .insert("evaluator".into(), json!("rep-rust-rules-13"));
    let id = archive.document(&old, Id::blob(PUBLIC))?;
    let head = archive.snapshot("received", [case.published].into())?;
    assert!(archive.replay_local_assessment(id).is_err());
    assert!(archive.reassess(head.id()?, id, &[], None).is_err());
    assert!(archive.verify_origin(&head, id, "synthetic").is_err());
    assert!(archive.replay_local_assessment(case.receipts[2])?.matches);
    Ok(())
}

#[test]
fn review_reuses_inventories_without_widening_query_budgets() -> Result<()> {
    let (archive, case) = support::seeded()?;
    // Let the rule run within the exact record count. One more record at
    // review time must still exhaust the scan, even with cached documents.
    for index in 0..64 {
        put(
            &archive,
            Kind::Occurrence,
            "context",
            "unrelated",
            json!({"index":index}),
            vec![],
        )?;
    }
    let evidence = archive.snapshot("review inputs", [case.published].into())?;
    let query = &case.queries[2];
    let plan = archive
        .read(&evidence, query.arguments[0], "read")?
        .one("plan")?;
    let mut records = evidence.objects.iter().filter(|id| id.is_record());
    let record_count = records.clone().count();
    let record_bytes = records.try_fold(0, |total, &id| -> Result<usize> {
        Ok(total + archive.resolve(&evidence, id, "read")?.len())
    })?;
    let byte_limit = 4 * record_bytes;
    let queries = [
        query.clone(),
        Query {
            budget: record_count,
            ..query.clone()
        },
        Query {
            byte_limit,
            ..query.clone()
        },
    ];
    // Alternate between two immutable horizons, returning to the first for the byte-budget replay.
    let second = archive.seal_members(
        "same evidence",
        [evidence.id()?].into(),
        evidence.objects.clone(),
    )?;
    let receipts = queries
        .iter()
        .enumerate()
        .map(|(index, query)| -> Result<Id> {
            let horizon = if index == 1 { &second } else { &evidence };
            let receipt = evaluation::assess(&archive, horizon, query)?;
            assert!(receipt.horizon_complete);
            assert_eq!(receipt.result, Some(Standing::Supported));
            evaluation::deposit_receipt(&archive, horizon, query, &receipt)
        })
        .collect::<Result<Vec<_>>>()?;
    let assessed = archive.snapshot("assessed", [case.published].into())?;
    // The original cut has room for both the scan and grant reads. The later
    // review must still pay for the new evidence even with a warm replay cache.
    put(
        &archive,
        Kind::Occurrence,
        "later evidence",
        "test",
        json!({"text": "x".repeat(byte_limit + 1)}),
        vec![],
    )?;
    let later = archive.snapshot("later", [assessed.id()?].into())?;
    let mut request = review_request(
        case.feature_cutoff,
        later.id()?,
        case.policy,
        receipts
            .iter()
            .map(|&receipt| review_case(plan, receipt, "first"))
            .collect(),
    );
    let current = archive.review_evidence(&request)?;
    assert_eq!(support::accepted_receipts(&current), receipts[..1]);
    for row in &current.rows[1..] {
        assert_rejected(row, RejectionCode::ReassessmentRequired);
    }
    request.standing = naome_protocol::review::ReviewStanding::Historical;
    assert_verified(&archive, &request, &receipts)?;
    Ok(())
}

// Both trials register one task. The comparison and both operand types are data.
fn single_trial_rule(db: &Archive) -> Result<(Id, Id)> {
    let source = db.blob(b"one scored task per arm", Id::blob(PUBLIC))?.id;
    let define = |definition, mut links: Vec<naome_protocol::profile::Link>| {
        links.extend([link("source-input", source), link("responsible", source)]);
        put(
            db,
            Kind::Profile,
            "trial rule",
            naome_protocol::science::SCOPE,
            json!({"domain":"*", "version":"1", "definition":definition}),
            links,
        )
    };
    let dim = define(json!({"type":"dimension","powers":[]}), vec![])?;
    let score = define(json!({"type":"quantity"}), vec![link("dimension", dim)])?;
    let series = define(json!({"type":"sequence"}), vec![link("item-type", score)])?;
    let rule = define(
        json!({"type":"rule","parameters":["new","old"],"steps":[
            {"op":"input","name":"new"},{"op":"input","name":"old"},
            {"op":"at","sequence":0,"index":0},{"op":"at","sequence":1,"index":0},
            {"op":"greater","left":2,"right":3}
        ]}),
        vec![
            support::named("parameter", "new", series),
            support::named("parameter", "old", series),
        ],
    )?;
    Ok((
        rule,
        db.science_policy("reader", &[dim, score, series, rule], Id::blob(PUBLIC))?,
    ))
}

fn trial_log(task: Id, exposures: u64) -> serde_json::Value {
    json!({"concealed_until_test":true, "previous_exposures":exposures,"observations":[
        {"id":"a","arm":"new","task":task,"costs":{"steps":1},"value":1},
        {"id":"b","arm":"old","task":task,"costs":{"steps":1},"value":0}
    ]})
}

#[test]
fn paired_comparison_checks_frozen_arms_and_rejects_exposure() -> Result<()> {
    use naome_protocol::comparison::Comparison;
    let a = Archive::memory()?;
    let put = scoped(&a, "successor", "held-out trial");
    let sample = put(Kind::Occurrence, json!({"sample":"held-out"}), vec![])?;
    let task = put(
        Kind::Question,
        json!({"question":"finite task"}),
        vec![link("sample", sample)],
    )?;
    let protected = put(
        Kind::Manifest,
        json!({"distribution":"one task"}),
        vec![link("task", task)],
    )?;
    let parent = support::study_arm(&a, 32, vec![])?;
    let candidate = support::study_arm(&a, 22, vec![link("reference", parent)])?;
    let (method, policy) = single_trial_rule(&a)?;
    let make_plan = |use_range, reassess_when| {
        put(
            Kind::Plan,
            json!({"rule":"defined-study","independent_roles":["sample"],"design":{},
            "schedule":["new","old"],"comparison_budget":1000,
            "limits":{"new":{"steps":1},"old":{"steps":1}},"use_range":use_range,"reassess_when":reassess_when}),
            vec![
                support::named("arm", "old", parent),
                support::named("arm", "new", candidate),
                link("comparison", method),
                link("protected", protected),
            ],
        )
    };
    let plan = make_plan("held-out family", "correction or regression")?;
    let no_scope = make_plan(" ", "correction or regression")?;
    let no_trigger = make_plan("held-out family", "")?;
    let sealed = a.snapshot("precommit", BTreeSet::new())?;
    let sealed_head = a.deposit_manifest(&sealed)?;
    let audit = support::audit_grant(&a)?;
    for (plan, exposures, grant, empty_field) in [
        (plan, 0, Id::blob(PUBLIC), None),
        (plan, 0, audit, None),
        (plan, 1, Id::blob(PUBLIC), None),
        (no_scope, 0, Id::blob(PUBLIC), Some("use_range")),
        (no_trigger, 0, Id::blob(PUBLIC), Some("reassess_when")),
    ] {
        let observation = a.document(
            &Document::new(
                Kind::Occurrence,
                "successor",
                "held-out trial",
                trial_log(task, exposures),
                vec![link("plan", plan), link("sealed-head", sealed_head)],
            )?,
            grant,
        )?;
        let sig = fixture::sign(&a, observation, "held-out trial", "trial-controller", 21)?;
        let head = a.snapshot("trial", [sealed_head].into())?;
        let request = Comparison {
            plan,
            sealed_head,
            observation,
            signature: sig,
        };
        let candidate_key = fixture::fixture_key(22);
        let same_controller =
            fixture::sign(&a, observation, "held-out trial", "trial-controller", 22)?;
        let same_controller_head = a.snapshot("same controller", [head.id()?].into())?;
        let same_controller_request = Comparison {
            signature: same_controller,
            ..request
        };
        assert_eq!(
            a.compare_registered(
                &same_controller_head,
                &same_controller_request,
                &[candidate_key.verifying_key()].into(),
                policy,
                DefinedStudy
            )
            .unwrap_err()
            .to_string(),
            "independent trial control not established"
        );
        let result = a.compare_registered(
            &head,
            &request,
            &[fixture::fixture_key(21).verifying_key()].into(),
            policy,
            DefinedStudy,
        );
        if let Some(field) = empty_field {
            let error = result.unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<naome_protocol::comparison::EmptyComparisonField>()
                    .unwrap()
                    .0,
                field
            );
            #[cfg(feature = "cli")]
            {
                let report = naome_protocol::cli::error_report(&error);
                assert_eq!(report["code"], "invalid_comparison_plan");
                assert_eq!(report["field"], field);
            }
        } else if exposures == 0 {
            let id = result?;
            let issued = a.snapshot("decision", [head.id()?].into())?;
            let mut outcome = a.read(&issued, id, "read")?;
            assert!(outcome.field::<bool>("criterion_met")?);
            assert_eq!(outcome.one("plan")?, plan);
            let reissued = a.document(&outcome, audit)?;
            outcome.fields.remove("rule");
            let missing_rule = a.document(&outcome, audit)?;
            outcome.fields.insert("rule".into(), json!("unknown"));
            let unknown_rule = a.document(&outcome, audit)?;
            let published = a.snapshot("trial decisions", [issued.id()?].into())?;
            let receiver = Archive::memory()?;
            receiver.merge_head(&a, published.id()?)?;
            let admitted = [fixture::fixture_key(21).verifying_key()].into();
            for peer in [&a, &receiver] {
                let view = peer.head(published.id()?)?;
                assert_eq!(
                    peer.compare_registered(&view, &request, &admitted, policy, DefinedStudy)?,
                    id
                );
                assert_eq!(
                    Record::decode(&peer.resolve(&view, id, "read")?)?.access,
                    Id::blob(PUBLIC)
                );
                for decision in [id, reissued] {
                    assert!(peer.resolve(view.id()?, decision, "audit").is_err());
                    let short = decision.to_string()[4..16].parse()?;
                    assert_eq!(
                        peer.resolve_record_ref(view.id()?, &short, "read")?,
                        decision
                    );
                    let hidden = peer
                        .resolve_record_ref(view.id()?, &short, "audit")
                        .unwrap_err();
                    assert_eq!(
                        hidden.downcast_ref(),
                        Some(&naome_protocol::store::ArchiveError::UnavailableInput)
                    );
                }
                for decision in [missing_rule, unknown_rule] {
                    assert!(peer.resolve(view.id()?, decision, "read").is_ok());
                    let err = peer.resolve(view.id()?, decision, "audit").unwrap_err();
                    assert_eq!(err.to_string(), "unsupported comparison rule");
                }
            }
        } else {
            assert!(result.is_err());
        }
    }
    Ok(())
}

#[test]
fn review_rejects_duplicate_targets_false_origins_and_superseded_receipts() -> Result<()> {
    use naome_protocol::review::ReviewStanding;
    let (a, i) = support::seeded()?;
    let original = a.head(i.published)?;
    let plan = a
        .read(&original, i.queries[2].arguments[0], "read")?
        .one("plan")?;
    assert!(
        a.verify_origin(&original, i.receipts[2], "observed")
            .is_err()
    );

    let mut req = ReviewRequest {
        commitment: Some(support::commitment(i.feature_cutoff, Some(plan))),
        ..review_request(
            i.feature_cutoff,
            i.published,
            i.policy,
            ["first", "test"]
                .iter()
                .map(|part| review_case(plan, i.receipts[2], part))
                .collect(),
        )
    };
    let split = a.review_evidence(&req)?;
    assert!(split.rows.iter().all(|row| row.rejection.is_some()));
    assert_rejected(&split.rows[0], RejectionCode::PartitionConflict);
    req.cases[1].group = Some("first".into());
    let repeated = a.review_evidence(&req)?;
    assert_eq!(support::accepted_receipts(&repeated), [i.receipts[2]]);
    assert_rejected(&repeated.rows[1], RejectionCode::DuplicateCase);

    req.cases.push(Case {
        inputs: vec![],
        ..review_case(plan, i.receipts[2], "first")
    });
    let mut invalid_pair = req.clone();
    invalid_pair.cases = vec![req.cases[2].clone(); 2];
    let invalid_rows = a.review_evidence(&invalid_pair)?.rows;
    assert_eq!(invalid_rows.len(), 2);
    assert!(
        invalid_rows
            .iter()
            .all(|row| row.rejection.as_ref().map(|r| r.code) == Some(RejectionCode::InvalidCase))
    );

    let review = a.review_joint(&req, Default::default())?;
    let rows = review.review.rows;
    assert_eq!(rows[0].receipt, i.receipts[2]);
    assert!(rows[0].rejection.is_none());
    assert_rejected(&rows[1], RejectionCode::DuplicateCase);
    assert_rejected(&rows[2], RejectionCode::InvalidCase);
    req.cases = vec![Case {
        origin: "observed".into(),
        ..review_case(plan, i.receipts[2], "first")
    }];
    assert_rejected(
        &a.review_evidence(&req)?.rows[0],
        RejectionCode::OriginUnverified,
    );

    let notice = fixture::notice(&a, i.calibration, 80, 1)?;
    let corrected = a.snapshot("corrected", [i.published].into())?;
    req.horizon = corrected.id()?;
    req.cases[0].origin = "synthetic".into();
    assert_rejected(
        &a.review_evidence(&req)?.rows[0],
        RejectionCode::ReassessmentRequired,
    );
    req.standing = ReviewStanding::Historical;
    assert_verified(&a, &req, &[i.receipts[2]])?;
    let rec = evaluation::assess(&a, &corrected, &i.queries[2])?;
    assert!(rec.applicable_notices.contains(&notice));
    assert_eq!(rec.result, Some(Standing::Refuted));
    let received = evaluation::deposit_receipt(&a, &corrected, &i.queries[2], &rec)?;
    let assessed = a.snapshot("corrected receipt", [corrected.id()?].into())?;
    req.horizon = assessed.id()?;
    req.standing = ReviewStanding::Current;
    req.cases[0].receipt = received;
    assert_verified(&a, &req, &[received])?;
    Ok(())
}

#[derive(Clone, Copy)]
enum RawJson {
    Compact(&'static [u8]),
    Indented,
    ChangedText,
}

#[derive(Clone, Copy)]
enum OutcomeStorage {
    Raw {
        earlier: RawJson,
        later: RawJson,
    },
    JsonChunks {
        media: &'static str,
        raw: RawJson,
        chunk_prefix: &'static [u8],
        chunks_at_cutoff: bool,
    },
    CsvChunks,
}

impl OutcomeStorage {
    fn raw_format(self) -> RawJson {
        match self {
            Self::Raw { earlier, .. } => earlier,
            Self::JsonChunks { raw, .. } => raw,
            Self::CsvChunks => RawJson::Compact(b""),
        }
    }
}

fn outcome_request(
    archive: &Archive,
    early: bool,
    use_outcome_feature: bool,
    storage: OutcomeStorage,
) -> Result<(ReviewRequest, Id)> {
    outcome_with_source(
        archive,
        early,
        use_outcome_feature,
        storage,
        "outcome-input",
        false,
    )
}

fn outcome_with_source(
    archive: &Archive,
    early: bool,
    use_outcome_feature: bool,
    storage: OutcomeStorage,
    role: &str,
    shared_source: bool,
) -> Result<(ReviewRequest, Id)> {
    let data = fixture::seed(archive)?;
    let old = archive.head(data.s0)?;
    let mut q = data.queries[2].clone();
    let mut argument = archive.read(&old, q.arguments[0], "read")?;
    let plan = argument.one("plan")?;
    let existing_outcome = argument.roles("reading").next().unwrap();
    let mut outcome = archive.read(&old, existing_outcome, "read")?;
    let raw = serde_json::to_vec(&outcome.fields)?;
    let deposit_raw = |format| -> Result<Id> {
        let bytes = match format {
            RawJson::Compact(suffix) => [raw.as_slice(), suffix].concat(),
            RawJson::Indented => serde_json::to_vec_pretty(&outcome.fields)?,
            RawJson::ChangedText => {
                let mut other = outcome.fields.clone();
                other.insert(
                    "source".into(),
                    json!(format!("{} ", outcome.field::<String>("source")?)),
                );
                serde_json::to_vec_pretty(&other)?
            }
        };
        Ok(archive.blob(&bytes, Id::blob(PUBLIC))?.id)
    };
    let raw_id = deposit_raw(storage.raw_format())?;
    let baseline = archive
        .blob(b"shared pre-outcome baseline", Id::blob(PUBLIC))?
        .id;
    let before = archive.head(data.feature_cutoff)?;
    let mut registered = archive.read(&before, plan, "read")?;
    registered.inputs.push(link("baseline", baseline));
    if shared_source {
        registered.inputs.push(link("baseline", raw_id));
    }
    let plan = archive.document(&registered, Id::blob(PUBLIC))?;
    let mut members = before.objects.clone();
    members.insert(plan);
    members.insert(baseline);
    let (exposed, recorded_payload) = match storage {
        OutcomeStorage::Raw { later, .. } => (raw_id, deposit_raw(later)?),
        OutcomeStorage::JsonChunks {
            media,
            chunk_prefix,
            chunks_at_cutoff,
            ..
        } => {
            if !early {
                members.insert(
                    archive
                        .blob(b"{\"unrelated\":true}\r\n", Id::blob(PUBLIC))?
                        .id,
                );
            }
            let bytes = [chunk_prefix, raw.as_slice()].concat();
            let captured =
                archive.capture(bytes.as_slice(), media, raw.len() / 2, Id::blob(PUBLIC))?;
            if chunks_at_cutoff {
                (captured, raw_id)
            } else {
                (raw_id, captured)
            }
        }
        OutcomeStorage::CsvChunks => {
            let header = b"id,velocity\n";
            let later = [header.as_slice(), b"598,-70\n"].concat();
            let earlier = if early {
                later.clone()
            } else {
                [header.as_slice(), b"224,-220\n"].concat()
            };
            // Rechunk a complete early result; otherwise only the header block is shared.
            let chunk_size = if early { 4 } else { header.len() };
            let captured =
                archive.capture(earlier.as_slice(), "text/csv", chunk_size, Id::blob(PUBLIC))?;
            let snapshot = archive.snapshot("earlier file", Default::default())?;
            members.extend(
                archive
                    .explain(&snapshot, &[captured], "read", 64, 8)
                    .visited,
            );
            (
                raw_id,
                archive.capture(later.as_slice(), "text/csv", header.len(), Id::blob(PUBLIC))?,
            )
        }
    };
    if early && !matches!(storage, OutcomeStorage::CsvChunks) {
        let snapshot = archive.snapshot("earlier observation", Default::default())?;
        members.extend(
            archive
                .explain(&snapshot, &[exposed], "read", 64, 8)
                .visited,
        );
    }
    let before = archive.seal_members(
        "synthetic prospective cutoff",
        before.parents.clone(),
        members,
    )?;
    let cutoff = archive.deposit_manifest(&before)?;
    outcome.inputs.push(link(role, recorded_payload));
    outcome.inputs.push(link("baseline", baseline));
    let outcome_id = archive.document(&outcome, Id::blob(PUBLIC))?;
    let mut release = archive.read(&old, argument.one("release")?, "read")?;
    release.inputs.retain(|e| e.role != "feature-cutoff");
    release.inputs.push(link("feature-cutoff", cutoff));
    for doc in [&mut release, &mut argument] {
        doc.inputs
            .iter_mut()
            .find(|e| e.role == "plan")
            .unwrap()
            .target = plan;
    }
    release
        .fields
        .insert("source".into(), json!("synthetic prospective review"));
    let witness = archive.document(&release, Id::blob(PUBLIC))?;
    fixture::sign(archive, witness, &release.scope, "release", 6)?;
    for edge in &mut argument.inputs {
        if edge.role == "release" {
            edge.target = witness;
        }
        if edge.role == "reading" && edge.target == existing_outcome {
            edge.target = outcome_id;
        }
    }
    let revised = archive.document(&argument, Id::blob(PUBLIC))?;
    fixture::sign(archive, revised, &release.scope, "data-origin", 7)?;
    q.arguments = revised.into();
    let horizon = archive.snapshot("assessment", [data.s0].into())?;
    let receipt = evaluation::assess(archive, &horizon, &q)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let receipt_id = evaluation::deposit_receipt(archive, &horizon, &q, &receipt)?;
    let receipts = archive.snapshot("receipts", [horizon.id()?].into())?;
    let request = ReviewRequest {
        commitment: Some(support::commitment(cutoff, Some(plan))),
        ..review_request(
            cutoff,
            receipts.id()?,
            data.policy,
            vec![review_case(
                if use_outcome_feature {
                    exposed
                } else {
                    baseline
                },
                receipt_id,
                "test",
            )],
        )
    };
    Ok((request, exposed))
}

#[cfg(feature = "cli")]
fn review_cli(path: &std::path::Path, request: &ReviewRequest) -> Result<serde_json::Value> {
    let dir = path.parent().unwrap();
    std::fs::write(dir.join("review.json"), serde_json::to_vec(request)?)?;
    support::run_json(dir, path, &["review", "review.json"])
}

#[test]
fn delegation_retains_outcome_exposure_without_claim_coordinates() -> Result<()> {
    for early in [false, true] {
        let db = Archive::memory()?;
        let storage = OutcomeStorage::Raw {
            earlier: RawJson::Compact(b""),
            later: RawJson::Compact(b""),
        };
        let (mut request, _) = outcome_request(&db, early, false, storage)?;
        let original = request.cases[0].receipt;
        let signed = db.read(request.horizon, original, "read")?;
        let claim = signed.one("claim")?;
        let argument = db.read(request.horizon, signed.one("argument")?, "read")?;
        fixture::sign(&db, original, &signed.scope, "assessor", 4)?;
        let extra = fixture::bar(&db, Kind::Occurrence, json!({"result":"new"}), vec![])?;
        let forwarded = fixture::bar(
            &db,
            Kind::Argument,
            json!({"method":"delegated","origin":"synthetic"}),
            vec![
                link("claim", claim),
                link("receipt", original),
                link("release", argument.one("release")?),
                link("outcome", extra),
            ],
        )?;
        fixture::sign(&db, forwarded, &signed.scope, "data-origin", 7)?;
        let head = db.snapshot_id("forwarded", [request.horizon].into())?;
        let (receipt, result) =
            db.assess_and_deposit(head, &fixture::query(claim, request.policy, &[forwarded])?)?;
        assert_eq!(result.result, Some(Standing::Supported));
        request.horizon = db.snapshot_id("forecast", [head].into())?;
        request.cases[0].receipt = receipt;
        let rule = argument.one("science-rule")?;
        request.commitment.as_mut().unwrap().bindings = vec![link("science-rule", rule)];
        let review = db.review_evidence(&request)?;
        assert_eq!(
            review.rows[0].rejection.as_ref().map(|r| r.code),
            early.then_some(RejectionCode::OutcomeExposed),
            "{:?}",
            review.rows[0].rejection
        );
        request.commitment.as_mut().unwrap().bindings[0].target = extra;
        assert_rejected(
            &db.review_evidence(&request)?.rows[0],
            RejectionCode::InvalidCase,
        );
    }
    Ok(())
}

fn check_outcome_cutoff(
    early: bool,
    use_outcome_feature: bool,
    storage: OutcomeStorage,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.nao");
    let archive = if matches!(storage, OutcomeStorage::Raw { .. }) {
        Archive::open(&path)?
    } else {
        Archive::memory()?
    };
    let (request, _) = outcome_request(&archive, early, use_outcome_feature, storage)?;
    let result = archive.review_evidence(&request)?;
    #[cfg(feature = "cli")]
    if matches!(storage, OutcomeStorage::Raw { .. }) {
        assert_eq!(
            review_cli(&path, &request)?["rows"],
            serde_json::to_value(&result.rows)?
        );
    }
    let outcome_visible = early && !matches!(storage.raw_format(), RawJson::ChangedText);
    if outcome_visible || (use_outcome_feature && !early) {
        assert!(result.rows.iter().all(|row| row.rejection.is_some()));
        assert_rejected(
            &result.rows[0],
            if early {
                RejectionCode::OutcomeExposed
            } else {
                RejectionCode::InputUnavailable
            },
        );
    } else {
        assert_eq!(
            support::accepted_receipts(&result),
            [request.cases[0].receipt]
        );
    }
    Ok(())
}

#[test]
fn forecasts_check_declared_outcome_lineage_and_accept_shared_baselines() -> Result<()> {
    for storage in [
        OutcomeStorage::Raw {
            earlier: RawJson::Compact(b""),
            later: RawJson::Compact(b""),
        },
        OutcomeStorage::JsonChunks {
            media: "application/json",
            raw: RawJson::Compact(b""),
            chunk_prefix: b"\n",
            chunks_at_cutoff: false,
        },
        OutcomeStorage::CsvChunks,
    ] {
        check_outcome_cutoff(false, false, storage)?;
        check_outcome_cutoff(false, true, storage)?;
        check_outcome_cutoff(true, true, storage)?;
        check_outcome_cutoff(true, false, storage)?;
    }
    for chunks_at_cutoff in [false, true] {
        for (raw_suffix, chunk_prefix) in [(b"\r\n".as_slice(), b"".as_slice()), (b"\t ", b"\n")] {
            check_outcome_cutoff(
                true,
                true,
                OutcomeStorage::JsonChunks {
                    media: "application/json",
                    raw: RawJson::Compact(raw_suffix),
                    chunk_prefix,
                    chunks_at_cutoff,
                },
            )?;
        }
    }
    Ok(())
}

#[test]
fn forecast_checks_raw_json_in_both_directions_without_a_descriptor() -> Result<()> {
    use RawJson::{ChangedText, Compact, Indented};
    for (earlier, later) in [
        (Compact(b""), Indented),
        (Indented, Compact(b"")),
        (Indented, Compact(b"\r\n")),
        (ChangedText, Compact(b"")),
    ] {
        check_outcome_cutoff(true, true, OutcomeStorage::Raw { earlier, later })?;
    }
    let storage = OutcomeStorage::Raw {
        earlier: Indented,
        later: Compact(b""),
    };
    check_outcome_cutoff(false, false, storage)?;
    check_outcome_cutoff(true, false, storage)
}

#[test]
fn withdrawing_a_cutoff_copy_cannot_make_a_json_outcome_prospective() -> Result<()> {
    use RawJson::{Compact, Indented};
    use RejectionCode::{InputUnavailable, OutcomeExposed};
    use naome_protocol::review::ReviewStanding::{Current, Historical};

    let captured = |chunks_at_cutoff| OutcomeStorage::JsonChunks {
        media: "application/example+json",
        raw: Indented,
        chunk_prefix: b"",
        chunks_at_cutoff,
    };
    for (storage, expected) in [
        (
            OutcomeStorage::Raw {
                earlier: Indented,
                later: Compact(b""),
            },
            InputUnavailable,
        ),
        (captured(false), InputUnavailable),
        (captured(true), InputUnavailable),
        // The compact blob ID remains in the sealed inventory after withdrawal.
        (
            OutcomeStorage::Raw {
                earlier: Compact(b""),
                later: Indented,
            },
            OutcomeExposed,
        ),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.nao");
        let archive = Archive::open(&path)?;
        // The baseline stays readable so this isolates the effect of the missing outcome copy.
        let (mut request, earlier) = outcome_request(&archive, true, false, storage)?;
        let cutoff = archive.head(request.commitment.as_ref().unwrap().cutoff)?;
        let withdrawn = if earlier.is_record() {
            archive
                .read(&cutoff, earlier, "read")?
                .roles("chunk")
                .next()
                .unwrap()
        } else {
            earlier
        };
        for standing in [Current, Historical] {
            request.standing = standing;
            let result = archive.review_evidence(&request)?;
            assert_rejected(&result.rows[0], OutcomeExposed);
        }
        archive.withdraw(withdrawn)?;
        drop(archive);
        let archive = Archive::open(&path)?;
        assert!(archive.resolve(&cutoff, withdrawn, "read").is_err());
        for standing in [Current, Historical] {
            request.standing = standing;
            let result = archive.review_evidence(&request)?;
            assert_rejected(&result.rows[0], expected);
            #[cfg(feature = "cli")]
            assert_eq!(
                review_cli(&path, &request)?["rows"],
                serde_json::to_value(&result.rows)?
            );
            assert!(result.rows[0].release_attestations.is_empty());
        }
    }
    Ok(())
}

#[test]
fn a_gap_at_the_cutoff_only_blocks_inconclusive_json_comparisons() -> Result<()> {
    let distinct = OutcomeStorage::Raw {
        earlier: RawJson::ChangedText,
        later: RawJson::Compact(b""),
    };
    let matching_file = OutcomeStorage::JsonChunks {
        media: "application/json",
        raw: RawJson::Indented,
        chunk_prefix: b"",
        chunks_at_cutoff: true,
    };
    for (storage, early, expected) in [
        (distinct, true, Some(RejectionCode::InputUnavailable)),
        (matching_file, true, Some(RejectionCode::OutcomeExposed)),
        (OutcomeStorage::CsvChunks, false, None),
    ] {
        let archive = Archive::memory()?;
        let unrelated = archive.blob(b"earlier notes", Id::blob(PUBLIC))?.id;
        let (request, _) = outcome_request(&archive, early, false, storage)?;
        assert!(
            archive
                .head(request.commitment.as_ref().unwrap().cutoff)?
                .objects
                .contains(&unrelated)
        );
        archive.withdraw(unrelated)?;
        // First review after withdrawal, with no cached comparison.
        let result = archive.review_evidence(&request)?;
        assert_eq!(result.rows[0].rejection.as_ref().map(|r| r.code), expected);
    }
    Ok(())
}

#[test]
fn cutoff_file_comparisons_distinguish_missing_bytes_from_invalid_descriptors() -> Result<()> {
    for missing in [true, false] {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let id = archive.capture(
            br#"{ "earlier": true }"#.as_slice(),
            "application/json",
            8,
            public,
        )?;
        let snapshot = archive.snapshot("file", Default::default())?;
        let mut file = archive.read(&snapshot, id, "read")?;
        let first = file.roles("chunk").next().unwrap();
        if missing {
            // Only the descriptor and remaining chunks will be in the cutoff.
            archive.withdraw(first)?;
        } else {
            file.fields.insert("algorithm".into(), json!("unsupported"));
            archive.document(&file, public)?;
        }
        let storage = OutcomeStorage::Raw {
            earlier: RawJson::ChangedText,
            later: RawJson::Compact(b""),
        };
        let (request, _) = outcome_request(&archive, true, false, storage)?;
        let cutoff = archive.head(request.commitment.as_ref().unwrap().cutoff)?;
        assert!(cutoff.objects.contains(&id));
        assert_eq!(cutoff.objects.contains(&first), !missing);
        let result = archive.review_evidence(&request)?;
        assert_eq!(
            result.rows[0].rejection.as_ref().map(|r| r.code),
            missing.then_some(RejectionCode::InputUnavailable)
        );
    }
    Ok(())
}

#[test]
fn withdrawing_json_outside_the_cutoff_does_not_block_a_distinct_outcome() -> Result<()> {
    let archive = Archive::memory()?;
    let storage = OutcomeStorage::Raw {
        earlier: RawJson::ChangedText,
        later: RawJson::Compact(b""),
    };
    let (request, _) = outcome_request(&archive, true, false, storage)?;
    let unrelated = archive
        .blob(br#"{ "unrelated": true }"#, Id::blob(PUBLIC))?
        .id;
    archive.withdraw(unrelated)?;
    let result = archive.review_evidence(&request)?;
    assert_eq!(
        support::accepted_receipts(&result),
        [request.cases[0].receipt]
    );
    Ok(())
}

#[test]
fn forecast_json_exposure_uses_the_declared_media_type_in_both_directions() -> Result<()> {
    for media in [
        "Application/JSON",
        "application/json; charset=utf-8",
        "application/example+json",
    ] {
        for chunks_at_cutoff in [true, false] {
            let storage = OutcomeStorage::JsonChunks {
                media,
                raw: RawJson::Compact(b"\n"),
                chunk_prefix: b"",
                chunks_at_cutoff,
            };
            check_outcome_cutoff(false, false, storage)?;
            check_outcome_cutoff(true, true, storage)?;
        }
    }
    Ok(())
}

#[test]
fn forecast_json_exposure_ignores_formatting_but_preserves_source_text() -> Result<()> {
    for chunks_at_cutoff in [true, false] {
        for raw in [RawJson::Indented, RawJson::ChangedText] {
            check_outcome_cutoff(
                true,
                true,
                OutcomeStorage::JsonChunks {
                    media: "application/json",
                    raw,
                    chunk_prefix: b"",
                    chunks_at_cutoff,
                },
            )?;
        }
    }
    Ok(())
}

#[test]
fn prospective_review_requires_an_admitted_witness_and_concealed_outcomes() -> Result<()> {
    for signed in [false, true] {
        let (a, i) = support::seeded()?;
        let old = a.head(i.s0)?;
        let mut q = i.queries[2].clone();
        let mut arg = a.read(&old, q.arguments[0], "read")?;
        let plan = arg.one("plan")?;
        let outcome = arg.roles("reading").next().unwrap();
        let mut release = a.read(&old, arg.one("release")?, "read")?;
        let cutoff = if signed {
            a.deposit_manifest(&old)?
        } else {
            i.feature_cutoff
        };
        release.inputs.retain(|e| e.role != "feature-cutoff");
        release.inputs.push(link("feature-cutoff", cutoff));
        release
            .fields
            .insert("source".into(), json!("replacement release declaration"));
        let witness = a.document(&release, Id::blob(PUBLIC))?;
        if signed {
            fixture::sign(&a, witness, &release.scope, "release", 6)?;
        }
        arg.inputs.retain(|e| e.role != "release");
        arg.inputs.push(link("release", witness));
        let revised = a.document(&arg, Id::blob(PUBLIC))?;
        fixture::sign(&a, revised, &release.scope, "data-origin", 7)?;
        q.arguments = revised.into();
        let horizon = a.snapshot("assessment", [i.s0].into())?;
        let receipt = evaluation::assess(&a, &horizon, &q)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        let receipt_id = evaluation::deposit_receipt(&a, &horizon, &q, &receipt)?;
        let receipts = a.snapshot("receipts", [horizon.id()?].into())?;
        let req = ReviewRequest {
            commitment: Some(support::commitment(cutoff, Some(plan))),
            ..review_request(
                cutoff,
                receipts.id()?,
                i.policy,
                vec![review_case(
                    if signed { outcome } else { plan },
                    receipt_id,
                    "first",
                )],
            )
        };
        let result = a.review_evidence(&req)?;
        assert!(result.rows.iter().all(|row| row.rejection.is_some()));
        assert_rejected(
            &result.rows[0],
            if signed {
                RejectionCode::OutcomeExposed
            } else {
                RejectionCode::ReleaseUnverified
            },
        );
        assert!(result.rows[0].release_attestations.is_empty());
    }
    Ok(())
}

fn outcome_policy(db: &Archive, subject: &str, definitions: &[&support::Reports]) -> Result<Id> {
    let ids = definitions
        .iter()
        .flat_map(|r| r.grants())
        .map(|e| e.target)
        .collect::<BTreeSet<_>>();
    research_policy(
        db,
        subject,
        json!({"keys":{"data-origin":[fixture::public_key(7)],"outcome":[fixture::public_key(8)],"assessor":[fixture::public_key(4)]}}),
        ids.into_iter()
            .map(|id| link("admit-definition", id))
            .collect(),
    )
}

fn reported_claim(db: &Archive, subject: &str, rule: &support::Reports) -> Result<Id> {
    let mut fields = json!({"predicate":"observed"});
    if matches!(subject, "textual" | "readings") {
        fields["witnesses"] = json!(["A", "B"]);
    }
    put(db, Kind::Claim, subject, "case", fields, vec![rule.claim()])
}

fn outcome_argument(
    db: &Archive,
    subject: &str,
    claim: Id,
    outcome: Id,
    rule: &support::Reports,
) -> Result<Id> {
    fixture::sign(db, outcome, "case", "outcome", 8)?;
    put(
        db,
        Kind::Argument,
        subject,
        "case",
        json!({"method":"defined-rule","origin":"synthetic"}),
        vec![
            link("claim", claim),
            link("outcome", outcome),
            rule.method(),
        ],
    )
}

fn forward_outcome(db: &Archive, subject: &str, claim: Id, receipt: Id) -> Result<Id> {
    fixture::sign(db, receipt, "case", "assessor", 4)?;
    let arg = put(
        db,
        Kind::Argument,
        subject,
        "case",
        json!({"method":"delegated","origin":"synthetic"}),
        vec![link("claim", claim), link("receipt", receipt)],
    )?;
    fixture::sign(db, arg, "case", "data-origin", 7)?;
    Ok(arg)
}

#[test]
fn origin_labels_and_witnesses_are_checked_per_argument_across_delegation() -> Result<()> {
    let db = Archive::memory()?;
    let profile = support::Reports::numeric(&db, "1", "quantity")?;
    let policy = outcome_policy(&db, "lab", &[&profile])?;
    let claim = reported_claim(&db, "reading", &profile)?;
    let reading = put(
        &db,
        Kind::Occurrence,
        "reading",
        "case",
        json!({"values":{"observation":[483,10]}}),
        vec![profile.kind()],
    )?;
    let original = outcome_argument(&db, "reading", claim, reading, &profile)?;
    let mut second = db.read(
        &db.snapshot("report", Default::default())?,
        original,
        "read",
    )?;
    second
        .fields
        .insert("origin".into(), json!("transcribed / α"));
    let copy = db.document(&second, Id::blob(PUBLIC))?;
    let issue = |args: &[Id]| {
        db.assess_and_deposit(
            db.snapshot_id("evidence", Default::default())?,
            &fixture::query(claim, policy, args)?,
        )
    };
    let (direct, _) = issue(&[copy])?;
    let delegated = forward_outcome(&db, "reading", claim, direct)?;
    let (receipt, result) = issue(&[original, delegated])?;
    assert_eq!(result.result, Some(Standing::Supported));
    fixture::sign(&db, original, "case", "data-origin", 7)?;
    fixture::sign(&db, copy, "case", "data-origin", 6)?;
    let peer = Archive::memory()?;
    let review = |row| {
        let horizon = peer.merge_head(&db, db.snapshot_id("issued", Default::default())?)?;
        peer.review_evidence(&serde_json::from_value(
            json!({"horizon":horizon,"policy":policy,"cases":[row]}),
        )?)
    };
    let auto = json!({"receipt":receipt});
    assert_rejected(
        &review(auto.clone())?.rows[0],
        RejectionCode::OriginUnverified,
    );
    fixture::sign(&db, copy, "case", "data-origin", 7)?;
    let expected = json!({(original.to_string()):"synthetic",(delegated.to_string()):"synthetic",
                          (copy.to_string()):"transcribed / α"});
    let checked = review(auto)?;
    assert_eq!(support::accepted_receipts(&checked), [receipt]);
    let witnesses = &checked.rows[0].origin_attestations;
    assert_eq!(witnesses.len(), 3);
    assert_eq!(json!(checked.rows[0])["argument_origins"], expected);
    let view = peer.head(checked.horizon)?;
    let pins = OriginExpectation::PerArgument(checked.rows[0].argument_origins.clone());
    for constraint in [OriginExpectation::Declared, pins] {
        assert_eq!(&peer.verify_origin(&view, receipt, constraint)?, witnesses);
    }
    let mut row = json!({"receipt":receipt,"origin":expected,"origin_attestations":witnesses});
    assert_eq!(support::accepted_receipts(&review(row.clone())?), [receipt]);
    let mut extra = expected.clone();
    extra[claim.to_string()] = json!("synthetic");
    let mut swapped = expected.clone();
    swapped[original.to_string()] = json!("transcribed / α");
    for wrong in [
        json!("synthetic"),
        json!({}),
        extra,
        swapped,
        json!({(original.to_string()):"synthetic",(delegated.to_string()):"synthetic"}),
    ] {
        row["origin"] = wrong;
        let constraint: OriginExpectation = serde_json::from_value(row["origin"].clone())?;
        assert!(peer.verify_origin(&view, receipt, constraint).is_err());
        let rejected = review(row.clone())?;
        assert_rejected(&rejected.rows[0], RejectionCode::OriginUnverified);
        assert!(json!(rejected.rows[0]).get("argument_origins").is_none());
    }
    row["origin"] = expected;
    row["origin_attestations"].as_array_mut().unwrap().pop();
    assert_rejected(&review(row)?.rows[0], RejectionCode::OriginUnverified);
    let repeated = format!(r#"{{"receipt":"{receipt}","origin":{{"{copy}":"a","{copy}":"b"}}}}"#);
    assert!(serde_json::from_str::<Case>(&repeated).is_err());
    Ok(())
}

#[test]
fn derived_measurement_grants_survive_delegation_and_exchange() -> Result<()> {
    let common = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let audit = support::audit_grant(&common)?;
    let profile = support::Reports::numeric(&common, "1", "quantity")?;
    let policy = outcome_policy(&common, "lab", &[&profile])?;
    let claim = reported_claim(&common, "reading", &profile)?;
    let value = json!({"observation":[483,10]});
    let cases = [
        ("open", public, public, public),
        ("custom source", audit, public, public),
        ("custom observation", public, audit, public),
        ("both custom", audit, audit, public),
    ];
    let setup = common.snapshot("common inputs", Default::default())?;
    let shared = setup.id()?;
    for (name, source_grant, observation_grant, expected) in cases {
        let sender = Archive::memory()?;
        sender.merge_head(&common, shared)?;
        let source = sender.blob(name.as_bytes(), source_grant)?.id;
        let outcome = sender.document(
            &Document::new(
                Kind::Occurrence,
                "reading",
                "case",
                json!({"values":value}),
                vec![profile.kind(), link("source-input", source)],
            )?,
            observation_grant,
        )?;
        let arg = outcome_argument(&sender, "reading", claim, outcome, &profile)?;
        fixture::sign(&sender, arg, "case", "data-origin", 7)?;
        let query: Query = fixture::query(claim, policy, &[arg])?;
        let (direct, _) =
            sender.assess_and_deposit(sender.snapshot_id(name, Default::default())?, &query)?;
        let forward = forward_outcome(&sender, "reading", claim, direct)?;
        let (forwarded, _) = sender.assess_and_deposit(
            sender.snapshot_id("signed", Default::default())?,
            &Query {
                arguments: forward.into(),
                ..query
            },
        )?;
        let issued = sender.snapshot("issued", Default::default())?;
        let broadened = sender.document(&sender.read(&issued, forwarded, "read")?, audit)?;
        let published = sender.snapshot("publication", Default::default())?;
        let receiver = Archive::memory()?;
        let head = receiver.merge_head(&sender, published.id()?)?;
        for peer in [&sender, &receiver] {
            let snapshot = peer.head(head)?;
            assert_eq!(
                peer.resolve(head, source, "audit").is_ok(),
                source_grant == audit
            );
            assert_eq!(
                peer.resolve(head, outcome, "audit").is_ok(),
                observation_grant == audit
            );
            assert!(peer.resolve(head, broadened, "read").is_ok());
            assert!(peer.resolve(head, broadened, "audit").is_err());
            assert!(peer.custody_resolve(head, broadened, "audit").is_err());
            for id in [direct, forwarded] {
                peer.verify_origin(&snapshot, id, "synthetic")?;
                let replay = peer.replay_assessment(&snapshot, id)?;
                assert!(replay.matches);
                let values = replay.replayed.outcomes(None)?.unwrap();
                assert_eq!(values.len(), 1);
                let report = values.first().unwrap();
                assert_eq!(report.occurrence, outcome);
                assert_eq!(support::values(report), value);
                assert_eq!(report.sources[""], [source].into());
                assert_eq!(
                    Record::decode(&peer.resolve(&snapshot, id, "read")?)?.access,
                    expected
                );
                assert!(peer.resolve(head, id, "audit").is_err());
                assert!(peer.resolve(&snapshot, id, "audit").is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn signed_disciplinary_targets_survive_exchange_and_enforce_use_scope() -> Result<()> {
    let a = Archive::memory()?;
    let unrestricted = Id::blob(PUBLIC);
    let restricted = a
        .blob(
            b"synthetic baseline, one participant",
            support::audit_grant(&a)?,
        )?
        .id;
    let time = support::Reports::numeric(&a, "day", "event")?;
    let absolute = support::Reports::numeric(&a, "mm", "absolute_bound")?;
    let readings = support::Reports::readings(&a)?;
    let policy = outcome_policy(&a, "fixture policy", &[&time, &absolute, &readings])?;
    let ready = a.snapshot("features", BTreeSet::new())?;
    let before = a.blob(&ready.manifest().bytes()?, unrestricted)?.id;
    let cases = [
        (
            "clinical",
            &time,
            json!({"time":["right_censored",30]}),
            json!({"time":["right_censored",[30,1]]}),
        ),
        (
            "laboratory",
            &absolute,
            json!({"length":["absolute_bound",0.15,0.2]}),
            json!({"length":["absolute_bound",[3,20],[1,5]]}),
        ),
        (
            "textual",
            &readings,
            json!({"A":["reading","1480","#A-line-7"],"B":["reading","1481","#B-line-7"]}),
            json!({"A":["reading","1480","#A-line-7"],"B":["reading","1481","#B-line-7"]}),
        ),
        (
            "missing",
            &time,
            json!({"time":["not_sampled"]}),
            json!({"time":["not_sampled"]}),
        ),
    ];
    let mut queries = vec![];
    for (subject, profile, target, _) in &cases {
        let claim = reported_claim(&a, subject, profile)?;
        let mut sources = vec![profile.kind()];
        if *subject == "textual" {
            for (witness, bytes) in [("A", b"transcript A"), ("B", b"transcript B")] {
                sources.push(support::named(
                    "source-input",
                    witness,
                    a.blob(bytes, unrestricted)?.id,
                ));
            }
        }
        let outcome = put(
            &a,
            Kind::Occurrence,
            subject,
            "case",
            json!({"values":target}),
            sources,
        )?;
        let argument = outcome_argument(&a, subject, claim, outcome, profile)?;
        fixture::sign(&a, argument, "case", "data-origin", 7)?;
        queries.push(Query {
            byte_limit: 1_048_576,
            ..fixture::query(claim, policy, &[argument])?
        });
    }
    let source = a.snapshot("typed source", [before].into())?;
    let b = Archive::memory()?;
    b.merge_head(&a, source.id()?)?;
    let imported = b.head(source.id()?)?;
    let mut checks = vec![];
    for ((subject, _, _, expected), q) in cases.iter().zip(&queries) {
        let query = q.clone();
        let receipt = evaluation::assess(&b, &imported, &query)?;
        let observed = receipt.outcomes(None)?.unwrap();
        assert_eq!(observed.len(), 1);
        let report = observed.first().unwrap();
        assert_eq!(
            report.occurrence,
            b.read(&imported, q.arguments[0], "read")?.one("outcome")?
        );
        assert_eq!(support::values(report), *expected);
        if *subject == "textual" {
            assert_eq!(
                json!(report.sources),
                json!({"A":[Id::blob(b"transcript A")],"B":[Id::blob(b"transcript B")]})
            );
        }
        assert_eq!(receipt.result, Some(Standing::Supported));
        let id = evaluation::deposit_receipt(&b, &imported, &query, &receipt)?;
        let head = b.snapshot("typed receipts", [source.id()?].into())?;
        b.verify_origin(&head, id, "synthetic")?;
        assert_eq!(json!(receipt.branches[0])["report"], json!(report));
        let forward = forward_outcome(&b, subject, query.target, id)?;
        let signed = b.snapshot("signed typed outcome", [head.id()?].into())?;
        let forwarded_query = Query {
            arguments: forward.into(),
            ..query
        };
        let (receipt_id, _) = b.assess_and_deposit(signed.id()?, &forwarded_query)?;
        let observed = b.snapshot("forwarded typed outcome", [signed.id()?].into())?;
        b.verify_origin(&observed, receipt_id, "synthetic")?;
        assert_eq!(
            b.replay_assessment(&observed, receipt_id)?
                .replayed
                .outcomes(None)?,
            receipt.outcomes(None)?
        );
        checks.push(review_case(restricted, receipt_id, "first"));
    }
    let denied = b.blob(br#"{"purposes":[],"version":1}"#, unrestricted)?.id;
    let withheld = b.blob(b"withheld baseline", denied)?.id;
    let head = b.snapshot("ready", [source.id()?].into())?;
    let mut req = review_request(before, head.id()?, policy, checks);
    assert_eq!(
        support::accepted_receipts(&b.review_evidence(&req)?).len(),
        4
    );
    req.cases[0].inputs = vec![withheld];
    assert_eq!(
        support::accepted_receipts(&b.review_evidence(&req)?).len(),
        3
    );
    assert!(b.resolve(head.id()?, withheld, "read").is_err());
    let query = &queries[1];
    let original_argument = a.read(&source, query.arguments[0], "read")?;
    // Keep the signed interval fixed while changing the numerical proposition.
    for (upper, expected) in [
        ([1, 5], Standing::Supported),
        ([21, 100], Standing::Unresolved),
    ] {
        let mut claim = a.read(&source, query.target, "read")?;
        claim.fields.insert(
            "values".into(),
            json!({"length":["absolute_bound",[3,20],upper]}),
        );
        let target = a.document(&claim, unrestricted)?;
        let mut argument = original_argument.clone();
        argument.inputs.retain(|edge| edge.role != "claim");
        argument.inputs.push(link("claim", target));
        let arg = a.document(&argument, unrestricted)?;
        let head = a.snapshot("value-specific interval", [source.id()?].into())?;
        let assessed = evaluation::assess(
            &a,
            &head,
            &Query {
                target,
                arguments: arg.into(),
                ..query.clone()
            },
        )?;
        assert_eq!(assessed.result, Some(expected));
    }
    let mut invalid_outcome = a.read(&source, original_argument.one("outcome")?, "read")?;
    invalid_outcome.fields.get_mut("values").unwrap()["length"][0] = json!("confidence-950000");
    let outcome = a.document(&invalid_outcome, unrestricted)?;
    let mismatch = outcome_argument(&a, "laboratory", query.target, outcome, &absolute)?;
    let invalid = evaluation::assess(
        &a,
        &a.snapshot("mismatched semantics", [source.id()?].into())?,
        &with_argument(query, mismatch),
    )?;
    assert_eq!(invalid.result, Some(Standing::Unresolved));
    assert!(invalid.obligations().contains("incompatible_science_types"));

    Ok(())
}

#[test]
fn typed_outcomes_compare_exact_values_across_representations() -> Result<()> {
    let db = Archive::memory()?;
    for kind in ["quantity", "interval", "readings"] {
        let profile = match kind {
            "readings" => support::Reports::readings(&db)?,
            "quantity" => support::Reports::numeric(&db, "proportion", "quantity")?,
            _ => support::Reports::numeric(&db, "proportion", "confidence-990000")?,
        };
        let policy = outcome_policy(&db, "issuer", &[&profile])?;
        let claim = reported_claim(&db, kind, &profile)?;
        let deposit = scoped(&db, kind, "case");
        let target = |ticks, scale| {
            let value = match (ticks, scale) {
                (995, 3) => json!([199, 200]),
                (9950, 4) => json!(0.995),
                (9940, 4) => json!(0.994),
                _ => json!(0.993),
            };
            match kind {
                "readings" => {
                    let a = json!([
                        "reading",
                        if ticks == 9940 || ticks == 993 {
                            "other"
                        } else {
                            "same"
                        },
                        "#A"
                    ]);
                    let b = json!(["reading", "", "#B"]);
                    if scale == 3 {
                        json!({"A":a,"B":b})
                    } else {
                        json!({"B":b,"A":a})
                    }
                }
                "quantity" => json!({"estimate":value}),
                _ => json!({"range":["confidence-990000",[0,1],value]}),
            }
        };
        let report = |value, swap_sources| -> Result<Id> {
            let mut inputs = vec![profile.kind()];
            if kind == "readings" {
                for witness in ["A", "B"] {
                    let data = db
                        .blob(
                            match (swap_sources, witness) {
                                (true, "A") => b"B",
                                (true, "B") => b"A",
                                _ => witness.as_bytes(),
                            },
                            Id::blob(PUBLIC),
                        )?
                        .id;
                    inputs.push(support::named("source-input", witness, data));
                }
            }
            let outcome = deposit(Kind::Occurrence, json!({"values":value}), inputs)?;
            let arg = outcome_argument(&db, kind, claim, outcome, &profile)?;
            fixture::sign(&db, arg, "case", "data-origin", 7)?;
            Ok(arg)
        };
        let bound = |values: serde_json::Value| {
            let sources = if kind == "readings" {
                json!({"A":[Id::blob(b"A")],"B":[Id::blob(b"B")]})
            } else {
                json!({})
            };
            json!({"values":values,"sources":sources})
        };
        let first = report(target(995, 3), false)?;
        let equal = report(target(9950, 4), false)?;
        // A map's insertion order does not change its record identity.
        let equal = if equal == first {
            assert_eq!(kind, "readings");
            let cut = db.snapshot("distinct editions", Default::default())?;
            let original = db.read(&cut, first, "read")?;
            let report = db.read(&cut, original.one("outcome")?, "read")?;
            let context = deposit(
                Kind::Occurrence,
                json!({"edition":"independent collation"}),
                vec![],
            )?;
            let mut other = report;
            other.inputs.push(link("context", context));
            outcome_argument(
                &db,
                kind,
                claim,
                db.document(&other, Id::blob(PUBLIC))?,
                &profile,
            )?
        } else {
            equal
        };
        fixture::sign(&db, equal, "case", "data-origin", 7)?;
        let different = report(target(9940, 4), false)?;
        let forward = |args: &[Id]| -> Result<Id> {
            let head = db.snapshot_id("typed evidence", Default::default())?;
            let q = fixture::query(claim, policy, args)?;
            let (receipt, _) = db.assess_and_deposit(head, &q)?;
            forward_outcome(&db, kind, claim, receipt)
        };
        let single = forward(&[first])?;
        let conflict = forward(&[first, different])?;
        let repeated = forward(&[conflict])?;
        let mut cases = vec![
            (vec![first, equal], target(995, 3)),
            (vec![equal, first], target(995, 3)),
            (vec![first, different], json!("contested")),
            (vec![single, equal], target(995, 3)),
            (vec![different, single], json!("contested")),
            (vec![repeated], json!("contested")),
        ];
        if kind == "readings" {
            let swapped = report(target(995, 3), true)?;
            cases.push((vec![first, swapped], json!("contested")));
            cases.push((vec![first, forward(&[swapped])?], json!("contested")));
        }
        for (arguments, expected) in cases {
            let head = db.snapshot("reports", Default::default())?;
            let q: Query = fixture::query(claim, policy, &arguments)?;
            let (id, receipt) = db.assess_and_deposit(head.id()?, &q)?;
            assert_eq!(receipt.result, Some(Standing::Supported));
            let observed = db.snapshot("assessed", [head.id()?].into())?;
            db.verify_origin(&observed, id, "synthetic")?;
            let values = receipt
                .outcomes(None)?
                .unwrap()
                .into_iter()
                .map(|t| (t.values, t.sources))
                .collect::<BTreeSet<_>>();
            if expected == "contested" {
                assert!(values.len() > 1);
            } else {
                assert_eq!(values.len(), 1);
                let (values, sources) = values.into_iter().next().unwrap();
                let t = naome_protocol::science::Report {
                    occurrence: first,
                    values,
                    sources,
                };
                assert_eq!(
                    json!({"values":support::values(&t),"sources":t.sources}),
                    bound(expected)
                );
            }
        }
        // A separate argument can dispute the claim itself while the attested measurement
        // remains available in the signed transcript after successive forwards.
        let note = db.blob(b"instrument challenge", Id::blob(PUBLIC))?.id;
        let horizon = db.snapshot("independent assessment", Default::default())?;
        let attestation = deposit(
            Kind::Assessment,
            json!({"predicate":"observed","result":"refuted"}),
            vec![
                link("claim", claim),
                link("source-input", note),
                link("snapshot", db.deposit_manifest(&horizon)?),
            ],
        )?;
        let opposition = forward_outcome(&db, kind, claim, attestation)?;
        let disputed = forward(&[first, opposition])?;
        let again = forward(&[disputed])?;
        let head = db.snapshot_id("forwarded dispute", Default::default())?;
        let q = fixture::query(claim, policy, &[again])?;
        let (_, receipt) = db.assess_and_deposit(head, &q)?;
        assert_eq!(receipt.result, Some(Standing::Contested));
        let observed = receipt.outcomes(None)?.unwrap();
        assert_eq!(observed.len(), 1);
        let t = observed.first().unwrap();
        assert_eq!(
            json!({"values":support::values(t),"sources":t.sources}),
            bound(target(995, 3))
        );

        // A signed assertion of another value cannot substitute for its cited occurrence.
        let head = db.snapshot("source value", Default::default())?;
        let q: Query = fixture::query(claim, policy, &[first])?;
        let mut changed = evaluation::assess(&db, &head, &q)?;
        let alternate = evaluation::assess(&db, &head, &with_argument(&q, different))?;
        let evaluation::ReceiptBranch::Report { report: other, .. } = &alternate.branches[0] else {
            panic!()
        };
        let evaluation::ReceiptBranch::Report { report, .. } = &mut changed.branches[0] else {
            panic!()
        };
        report.values = other.values.clone();
        assert!(evaluation::deposit_receipt(&db, &head, &q, &changed).is_err());
        // A received assessment may still contain a value issued by an older writer.
        let (valid_id, _) = db.assess_and_deposit(head.id()?, &q)?;
        let issued = db.snapshot("issued measurement", [head.id()?].into())?;
        let mut old = db.read(&issued, valid_id, "read")?;
        old.fields
            .insert("original_transcript".into(), json!(changed));
        let id = db.document(&old, Id::blob(PUBLIC))?;
        let tampered = forward_outcome(&db, kind, claim, id)?;
        let signed = db.snapshot("different signed value", [head.id()?].into())?;
        let result = evaluation::assess(
            &db,
            &signed,
            &Query {
                arguments: tampered.into(),
                ..q
            },
        )?;
        assert_eq!(result.result, Some(Standing::Unresolved));
        assert!(
            result
                .obligations()
                .contains("delegated report differs from the signed observation")
        );
    }
    Ok(())
}

#[test]
fn joint_review_admits_only_members_authorized_by_a_selected_source() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = fixture::policy(&archive)?;
    let bytes = b"independent bytes with a conflicting access grant";
    let local_cut = archive.snapshot_id("local evidence", Default::default())?;
    let source = Archive::memory()?;
    let member = source.blob(bytes, support::audit_grant(&source)?)?.id;
    let remote = source.snapshot_id("peer custody", Default::default())?;
    let full = Archive::memory()?;
    full.merge_head(&source, remote)?;
    source.withdraw(member)?;
    assert_eq!(archive.blob(bytes, public)?.id, member);
    assert!(!archive.merge(&[(&source, remote)], Default::default())?[0].complete);
    assert!(archive.merge_head(&full, remote).is_err());
    assert!(archive.resolve(remote, member, "read").is_err());

    let mut request = ReviewRequest {
        ..review_request(local_cut, local_cut, policy, vec![])
    };
    let withheld = archive
        .review_joint(&request, Default::default())?
        .review_horizon;
    assert_eq!(
        archive
            .review_joint(&request, Default::default())?
            .review_horizon,
        withheld
    );
    let view = archive.head(withheld)?;
    assert_eq!(view.parents, [local_cut].into());
    let union = archive.joint_snapshot([remote, local_cut].into())?;
    assert!(archive.resolve(union, member, "read").is_err());
    assert!(!view.objects.contains(&member));
    assert!(archive.resolve(withheld, member, "read").is_err());

    request.horizon = archive.snapshot_id("independent custody", Default::default())?;
    let admitted = archive
        .review_joint(&request, Default::default())?
        .review_horizon;
    assert_ne!(admitted, withheld);
    assert_eq!(archive.resolve(admitted, member, "read")?, bytes);
    assert_eq!(archive.custody_resolve(admitted, member, "read")?, bytes);
    assert!(archive.resolve(withheld, member, "audit").is_err());
    Ok(())
}

#[test]
fn joint_review_preserves_all_origins_beyond_one_manifest() -> Result<()> {
    use naome_protocol::store::MAX_MANIFEST_PARENTS;
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = fixture::policy(&a)?;
    let local_cut = a.snapshot("local evidence", Default::default())?;
    let mut origins = BTreeSet::from([local_cut.id()?]);
    let mut members = local_cut.objects.clone();
    for n in 0..MAX_MANIFEST_PARENTS {
        let member = a.blob(&n.to_be_bytes(), public)?.id;
        let release = a.selected_snapshot("peer", Default::default(), [member].into())?;

        origins.insert(release.id()?);
        members.insert(member);
        if n == 0 {
            a.withdraw(member)?;
        }
    }
    let request = ReviewRequest {
        ..review_request(local_cut.id()?, local_cut.id()?, policy, vec![])
    };
    let horizon = a.review_joint(&request, origins.clone())?.review_horizon;
    assert_eq!(
        a.review_joint(&request, origins.clone())?.review_horizon,
        horizon
    );
    let view = a.head(horizon)?;
    assert_eq!(view.objects, members);
    let mut leaves = BTreeSet::new();
    let mut pending = vec![horizon];
    while let Some(head) = pending.pop() {
        if origins.contains(&head) {
            leaves.insert(head);
        } else {
            let node = a.head(head)?;
            assert!((1..=MAX_MANIFEST_PARENTS).contains(&node.parents.len()));
            pending.extend(&node.parents);
        }
    }
    assert_eq!(leaves, origins);

    // A third lab can follow all the grouping headers without gaining access
    // to any individual laboratory's original horizon.
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("joint.nao");
    a.extract(horizon, &path, &Default::default(), Default::default())?;
    let (other, checked) = Archive::open_verified(&path, horizon, Default::default())?;
    assert_eq!(checked.parents, view.parents);
    let mut pending = vec![horizon];
    let mut verified = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if id != horizon {
            assert!(other.head(id).is_err());
        }
        if origins.contains(&id) {
            verified.insert(id);
        } else {
            let header = other.snapshot_manifest(id)?;
            assert_eq!(header.id()?, id);
            pending.extend(header.parents);
        }
    }
    assert_eq!(verified, origins);
    // Both an equivalent, noncanonical header and an oversized row are
    // invalid. Neither may be mistaken for an unavailable parent.
    let foreign = rusqlite::Connection::open(&path)?;
    let recipient = Archive::memory()?;
    for sql in [
        "UPDATE archive_groups SET manifest=CAST(manifest || ' ' AS BLOB)",
        "UPDATE archive_groups SET manifest=zeroblob(65536)",
    ] {
        assert_eq!(foreign.execute(sql, [])?, 1);
        assert!(
            recipient
                .merge_head(&Archive::open_for_read(&path)?, horizon)
                .is_err()
        );
        assert!(recipient.head(horizon).is_err());
        assert!(
            view.parents
                .iter()
                .all(|&id| recipient.snapshot_manifest(id).is_err())
        );
    }
    Ok(())
}

#[test]
fn comparison_checks_each_protected_tasks_declared_roles_at_precommitment() -> Result<()> {
    use naome_protocol::comparison::Comparison;
    let db = Archive::memory()?;
    let put = scoped(&db, "study", "paired trial");
    let (rule, policy) = single_trial_rule(&db)?;
    let specimen = put(Kind::Occurrence, json!({"sample":"A"}), vec![])?;
    let other = put(Kind::Occurrence, json!({"sample":"B"}), vec![])?;
    let method = put(Kind::Profile, json!({"method":"common procedure"}), vec![])?;
    let observed = put(
        Kind::Occurrence,
        json!({}),
        vec![link("sample", specimen), link("procedure", method)],
    )?;
    let task = put(
        Kind::Question,
        json!({"question":"reading"}),
        vec![link("observation", observed)],
    )?;
    let parent = support::study_arm(&db, 31, vec![])?;
    let missing = Id::record(b"unavailable dependency");
    let missing_ancestor = support::study_arm(&db, 32, vec![link("method", missing)])?;
    let clean_ancestor = support::study_arm(&db, 32, vec![link("method", parent)])?;
    let protected = put(Kind::Manifest, json!({}), vec![link("task", task)])?;
    let keys = [fixture::fixture_key(21).verifying_key()].into();
    let ancestor = support::study_arm(&db, 32, vec![link("example", observed)])?;
    let inherited = support::study_arm(&db, 33, vec![link("method", ancestor)])?;
    let mut arm = db.read(&db.snapshot("owner", Default::default())?, parent, "read")?;
    let owner = db.blob(
        fixture::public_key(31).to_ascii_uppercase().as_bytes(),
        Id::blob(PUBLIC),
    )?;
    arm.inputs
        .iter_mut()
        .find(|e| e.role == "responsible")
        .unwrap()
        .target = owner.id;
    let noncanonical = db.document(&arm, Id::blob(PUBLIC))?;
    for (parent, role, used, rejection) in [
        (
            noncanonical,
            "sample",
            other,
            Some("independent trial control"),
        ),
        (
            missing_ancestor,
            "sample",
            other,
            Some("unknown method dependencies"),
        ),
        (clean_ancestor, "sample", other, None),
        (
            inherited,
            "sample",
            other,
            Some("shared method and protected sample"),
        ),
        (
            parent,
            "sample",
            specimen,
            Some("shared method and protected sample"),
        ),
        (parent, "sample", other, None),
        (
            parent,
            "sample",
            task,
            Some("protected task in method dependencies"),
        ),
        (
            parent,
            "procedure",
            other,
            Some("shared method and protected procedure"),
        ),
        (
            parent,
            "site",
            other,
            Some("lacks a declared independence role"),
        ),
        (
            parent,
            "sample",
            Id::blob(b"missing"),
            Some("unknown method dependencies"),
        ),
    ] {
        let candidate = support::study_arm(
            &db,
            34,
            vec![
                link("example", used),
                link("procedure", method),
                link("method", parent),
            ],
        )?;
        let plan = put(
            Kind::Plan,
            json!({"rule":"defined-study","independent_roles":[role],"design":{},
            "schedule":["new","old"],"comparison_budget":1000,
            "limits":{"new":{"steps":1},"old":{"steps":1}},"use_range":"named task","reassess_when":"new evidence"}),
            vec![
                support::named("arm", "old", parent),
                support::named("arm", "new", candidate),
                link("comparison", rule),
                link("protected", protected),
            ],
        )?;
        let sealed = db.snapshot("precommit", Default::default())?.id()?;
        let obs = put(
            Kind::Occurrence,
            trial_log(task, 0),
            vec![link("plan", plan), link("sealed-head", sealed)],
        )?;
        let sig = fixture::sign(&db, obs, "paired trial", "trial-controller", 21)?;
        let head = db.snapshot("observed", [sealed].into())?;
        let decision = db.compare_registered(
            &head,
            &Comparison {
                plan,
                sealed_head: sealed,
                observation: obs,
                signature: sig,
            },
            &keys,
            policy,
            DefinedStudy,
        );
        if let Some(reason) = rejection {
            let error = decision.expect_err("expected the plan to reject this evidence");
            assert!(error.to_string().contains(reason), "{role} {used}: {error}");
            use naome_protocol::comparison::TrialRejection;
            let expected = match reason {
                "independent trial control" => TrialRejection::TrialControlNotIndependent,
                "unknown method dependencies" => TrialRejection::TrialProtocolMismatch,
                "lacks a declared independence role" => TrialRejection::InvalidTrialManifest,
                _ => TrialRejection::ProtectedTaskExposure,
            };
            assert_eq!(error.downcast_ref::<TrialRejection>(), Some(&expected));
            #[cfg(feature = "cli")]
            assert_eq!(
                naome_protocol::cli::error_report(&error)["code"],
                json!(expected)["code"]
            );
        } else {
            let doc = db.read(
                &db.snapshot("decision", Default::default())?,
                decision?,
                "read",
            )?;
            assert!(doc.field::<bool>("criterion_met")?);
            assert_eq!(
                db.read(
                    &db.snapshot("comparison", Default::default())?,
                    db.read(&head, doc.one("plan")?, "read")?
                        .roles("arm")
                        .nth(1)
                        .unwrap(),
                    "read"
                )?
                .one("example")?,
                used
            );
            assert_eq!(doc.fields["independent_roles"], json!([role]));
        }
    }
    Ok(())
}

#[test]
fn signed_reports_check_and_meter_their_own_study_links() -> Result<()> {
    use naome_protocol::{evaluation::ReceiptBranch, science::Problem};
    let db = Archive::memory()?;
    let record = scoped(&db, "reading", "case");
    let profile = support::Reports::numeric(&db, "1", "quantity")?;
    let policy = outcome_policy(&db, "lab", &[&profile])?;
    let claim = reported_claim(&db, "reading", &profile)?;
    let question = record(Kind::Question, json!({}), vec![])?;
    let other = put(
        &db,
        Kind::Question,
        "reading",
        "elsewhere",
        json!({}),
        vec![],
    )?;
    let plan = record(Kind::Plan, json!({}), vec![])?;
    let note = record(Kind::Occurrence, json!({"note":"instrument log"}), vec![])?;
    let original = record(Kind::Occurrence, json!({"value":12}), vec![])?;
    let a = db.blob(b"run A", Id::blob(PUBLIC))?.id;
    let b = db.blob(b"run B", Id::blob(PUBLIC))?.id;
    let check = |mut edges: Vec<_>| -> Result<_> {
        edges.extend([
            profile.kind(),
            link("source-input", a),
            link("source-input", b),
        ]);
        let report = record(Kind::Occurrence, json!({"values":{"x":3}}), edges)?;
        let argument = outcome_argument(&db, "reading", claim, report, &profile)?;
        let query = fixture::query(claim, policy, &[argument])?;
        let head = db.snapshot_id("reports", Default::default())?;
        let (id, receipt) = db.assess_and_deposit(head, &query)?;
        assert!(db.replay_local_assessment(id)?.matches);
        Ok(receipt)
    };
    let operations = |receipt: evaluation::Receipt| -> Result<_> {
        assert_eq!(receipt.result, Some(Standing::Supported));
        let reports = receipt.outcomes(None)?.unwrap();
        assert_eq!(reports.first().unwrap().sources[""], [a, b].into());
        Ok(receipt
            .branches
            .iter()
            .find_map(|branch| match branch {
                ReceiptBranch::Calculation { calculation } => Some(calculation.operations),
                _ => None,
            })
            .unwrap())
    };
    let base = operations(check(vec![])?)?;
    let linked = check(vec![
        link("question", question),
        link("plan", plan),
        link("context", note),
    ])?;
    assert_eq!(operations(linked)?, base + 3);
    for (edges, problem) in [
        (vec![link("question", a)], Problem::Invalid),
        (vec![link("question", plan)], Problem::Invalid),
        (vec![link("question", other)], Problem::OutsideScope),
        (
            vec![link("question", question), link("question", other)],
            Problem::Invalid,
        ),
        (
            vec![link("context", original)],
            Problem::UnboundEvidence(original),
        ),
    ] {
        let receipt = check(edges)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        support::assert_task(&receipt, |key| {
            key.code == problem.code() && key.inputs.iter().copied().eq(problem.input())
        });
    }
    Ok(())
}

#[test]
fn a_profiled_outcome_only_supports_the_proposition_shown_for_the_claim() -> Result<()> {
    use evaluation::Standing::{Supported, Unresolved};
    let db = Archive::memory()?;
    let subject = "Ceramic coupon C2";
    let scope = "case";
    let record = scoped(&db, subject, scope);
    let profile = support::Reports::numeric(&db, "day", "event")?;
    let policy = outcome_policy(&db, subject, &[&profile])?;
    let question = record(
        Kind::Question,
        json!({"title":"Did coupon C2 fracture on day 30?"}),
        vec![],
    )?;
    let event = json!({"time":["observed",30]});
    let censored = json!({"time":["right_censored",30]});
    let generic = "A source reports values under the declared rule.";
    let observed = r#"Reported values {"time":["observed",30]}"#;
    let stopped = r#"Reported values {"time":["right_censored",30]}"#;
    for (claim_fields, outcome_value, standing, claim_text, observed_text) in [
        (
            json!({"statement":"Coupon C2 fractured on day 30."}),
            &censored,
            Supported,
            generic,
            stopped,
        ),
        (
            json!({"values":event,"statement":"Résultats rapportés","annotations":{"region":"A"}}),
            &event,
            Supported,
            observed,
            observed,
        ),
        (
            json!({"values":event,"statement":"Coupon C2 fractured on day 30."}),
            &censored,
            Unresolved,
            observed,
            stopped,
        ),
        (
            json!({"values":event,"statement":observed}),
            &event,
            Supported,
            observed,
            observed,
        ),
        (
            json!({"values":event,"mode":"loading","event":4}),
            &event,
            Supported,
            observed,
            observed,
        ),
        (
            json!({"values":event,"mode":"unloaded","event":4}),
            &event,
            Unresolved,
            observed,
            observed,
        ),
        (json!({"event":5}), &event, Unresolved, generic, observed),
        (json!({}), &event, Supported, generic, observed),
        (json!({}), &censored, Supported, generic, stopped),
        (
            json!({"values":censored}),
            &censored,
            Supported,
            stopped,
            stopped,
        ),
    ] {
        let mut fields = claim_fields.clone();
        fields["predicate"] = json!("failure-time");
        let claim = record(
            Kind::Claim,
            fields,
            vec![
                profile.claim(),
                link("question", question),
                measurement_profile(),
            ],
        )?;
        let outcome = record(
            Kind::Occurrence,
            json!({"values":outcome_value,"mode":"loading","event":4,"transcriber":"B"}),
            vec![profile.kind(), measurement_profile()],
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
        let q: Query = fixture::query(claim, policy, &[arg])?;
        let cut = db.snapshot("fatigue study", Default::default())?;
        let (receipt, r) = db.assess_and_deposit(cut.id()?, &q)?;
        assert!(r.horizon_complete);
        assert_eq!(r.result, Some(standing));
        let logged = db.snapshot("assessment", [cut.id()?].into())?;
        db.verify_origin(&logged, receipt, "synthetic")?;
        let published = db.snapshot("outcome release", [logged.id()?].into())?;
        let peer = Archive::memory()?;
        peer.merge_head(&db, published.id()?)?;
        assert!(peer.replay_assessment(&published, receipt)?.matches);
        if standing == Supported {
            let reports = r.outcomes(None)?.unwrap();
            assert_eq!(reports.len(), 1);
            let report = reports.first().unwrap();
            assert_eq!(report.occurrence, outcome);
            assert_eq!(
                support::values(report),
                json!({"time":[outcome_value["time"][0],[30,1]]})
            );
        } else {
            assert_eq!(r.claim_standing(None)?, standing);
        }
        let view = peer.question(&published, question, 1000, None)?;
        let entry = |id| view.records.iter().find(|r| r.id == id).unwrap();
        assert_eq!(entry(claim).text.as_deref(), Some(claim_text));
        assert_eq!(
            entry(claim).authored_text.as_deref(),
            claim_fields["statement"].as_str()
        );
        assert_eq!(entry(outcome).text.as_deref(), Some(observed_text));
        assert_eq!(entry(receipt).reported_standing, Some(standing));
        if standing == Unresolved {
            let mut old = db.read(&logged, receipt, "read")?;
            let mut historical = json!(r);
            historical["result"] = json!("supported");
            let honest = record(
                Kind::Claim,
                json!({"predicate":"failure-time"}),
                vec![profile.claim()],
            )?;
            let good = outcome_argument(&db, subject, honest, outcome, &profile)?;
            let original = db.snapshot("genuine observation", Default::default())?;
            let report =
                evaluation::assess(&db, &original, &fixture::query(honest, policy, &[good])?)?;
            historical["branches"] = json!([report.branches[0]]);
            historical["argument_evidence"][0]["result"] = json!("supported");
            historical["argument_evidence"][0]["branches"] = json!({"start":0,"end":1});
            historical["argument_evidence"][0]["sources"] =
                json!([{"record":arg,"source":outcome}]);
            old.fields.insert("result".into(), json!("supported"));
            old.fields.insert("original_transcript".into(), historical);
            support::bind_witnesses(&mut old)?;
            let historical = db.document(&old, Id::blob(PUBLIC))?;
            let delegated = forward_outcome(&db, subject, claim, historical)?;
            let later = db.snapshot("historical outcome", [published.id()?].into())?;
            peer.merge_head(&db, later.id()?)?;
            assert!(!peer.replay_assessment(&later, historical)?.matches);
            let forwarded = evaluation::assess(
                &peer,
                &later,
                &Query {
                    arguments: delegated.into(),
                    ..q
                },
            )?;
            assert_eq!(forwarded.result, Some(Unresolved));
            assert!(
                forwarded
                    .obligations()
                    .iter()
                    .any(|s| s.contains("conclusion_mismatch")
                        || s.contains("outside_science_scope"))
            );
        }
    }
    Ok(())
}

#[test]
fn comparison_receipts_and_unrelated_visible_notices_do_not_supply_review_inputs() -> Result<()> {
    let db = Archive::memory()?;
    let scope = "measurement series";
    let key = fixture::public_key(9);
    let policy = research_policy(
        &db,
        "study",
        json!({"keys":{"notice":[key],"data-origin":[key],"assessor":[key]}}),
        vec![link("admit-definition", fixture::difference(&db)?)],
    )?;
    let record = |kind, subject, fields, links| put(&db, kind, subject, scope, fields, links);
    let feature = record(Kind::Occurrence, "baseline", json!({}), vec![])?;
    let cutoff = db.snapshot_id("features", Default::default())?;
    let measure = |subject, specimen_name, final_position, binding: &str| -> Result<_> {
        let specimen = record(Kind::Occurrence, specimen_name, json!({}), vec![])?;
        let reading = record(
            Kind::Occurrence,
            subject,
            json!({"unit":"um","positions":[0,final_position]}),
            vec![link("specimen", specimen)],
        )?;
        let claim = record(
            Kind::Claim,
            subject,
            json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
            vec![link(binding, fixture::difference(&db)?)],
        )?;
        let arg = record(
            Kind::Argument,
            subject,
            json!({"method":"defined-rule","origin":"observed"}),
            vec![
                link("science-rule", fixture::difference(&db)?),
                link("claim", claim),
                link("reading", reading),
            ],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 9)?;
        let query: Query = fixture::query(claim, policy, &[arg])?;
        Ok((query, reading))
    };
    let (old, superseded) = measure("beam A", "discarded specimen", 2, "evidence-rule")?;
    let (mut current, replacement) = measure("beam A", "replacement specimen", 3, "evidence-rule")?;
    let (other, _) = measure("beam B", "separate specimen", 4, "science-rule")?;
    let before = db.snapshot_id("before correction", Default::default())?;
    let (prior, _) = db.assess_and_deposit(before, &old)?;
    current.previous_receipts = vec![prior];
    let notice = record(
        Kind::Notice,
        "beam A",
        json!({"action":"withdraw","reason":"Prior reading was excluded"}),
        vec![link("target", superseded)],
    )?;
    fixture::sign(&db, notice, scope, "notice", 9)?;
    let after = db.snapshot_id("after correction", [before].into())?;
    let mut ids = Vec::new();
    for query in [&current, &other] {
        let (receipt, result) = db.assess_and_deposit(after, query)?;
        assert_eq!(
            result.result,
            Some(Standing::Supported),
            "{:?}",
            result.obligations()
        );
        assert!(result.visible_notices.contains(&notice));
        assert!(result.applicable_notices.is_empty());
        ids.push(receipt);
    }
    let evidence = db.snapshot("receipts", [after].into())?;
    let cases = ids
        .into_iter()
        .zip(["first", "test"])
        .map(|(receipt, partition)| {
            Ok(Case {
                inputs: vec![feature],
                receipt,
                origin: "observed".into(),
                condition: None,
                origin_attestations: db.verify_origin(&evidence, receipt, "observed")?,
                group: Some(partition.into()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let horizon = db.snapshot("receipts", [evidence.id()?].into())?;
    let peer = Archive::memory()?;
    for snapshot in [&db.head(cutoff)?, &db.head(after)?, &horizon] {
        peer.merge_head(&db, snapshot.id()?)?;
    }
    let expected: Vec<_> = cases.iter().map(|ex| ex.receipt).collect();
    let request = ReviewRequest {
        independent_roles: ["specimen".into()].into(),
        ..review_request(cutoff, horizon.id()?, policy, cases)
    };
    assert_verified(&peer, &request, &expected)?;
    // The signed comparison still records its earlier horizon. A delegate
    // relies on the replacement measurement, as does a direct reviewer.
    let delegate = |subject, claim, receipt, additional: Option<Id>| {
        fixture::sign(&db, receipt, scope, "assessor", 9)?;
        let mut links = vec![link("claim", claim), link("receipt", receipt)];
        links.extend(additional.map(|id| link("material", id)));
        let arg = record(
            Kind::Argument,
            subject,
            json!({"method":"delegated"}),
            links,
        )?;
        fixture::query(claim, policy, &[arg])
    };
    let forwarded = delegate("beam A", current.target, expected[0], None)?;
    let reused = delegate("beam A", current.target, expected[0], Some(superseded))?;
    let pinned = delegate("beam B", other.target, expected[1], None)?;
    let signed = db.snapshot("delegation", [horizon.id()?].into())?;
    let (id, result) = db.assess_and_deposit(signed.id()?, &forwarded)?;
    assert_eq!(
        result.result,
        Some(Standing::Supported),
        "{:?}",
        result.obligations()
    );
    assert!(result.applicable_notices.is_empty());
    assert!(result.dependencies.contains(&replacement));
    assert!(!result.dependencies.contains(&superseded));
    let impact = db.impact(&signed, notice, 10_000, Some(policy))?;
    assert!(!impact.by_kind["argument"].contains(&forwarded.arguments[0]));
    assert!(impact.by_kind["argument"].contains(&reused.arguments[0]));
    assert!(!impact.by_kind["assessment"].contains(&expected[0]));
    let direct = evaluation::assess(&db, &signed, &reused)?;
    assert_eq!(direct.result, Some(Standing::Unresolved));
    assert_eq!(direct.applicable_notices, [notice].into());
    let fixed = evaluation::assess(&db, &signed, &pinned)?;
    assert_eq!(fixed.result, Some(Standing::Unresolved));
    assert!(fixed.applicable_notices.is_empty());
    assert!(
        fixed
            .obligations()
            .contains("a pinned rule or formal goal requires a checked computation")
    );
    let active = record(
        Kind::Notice,
        "beam A",
        json!({"action":"withdraw","reason":"Replacement excluded"}),
        vec![link("target", replacement)],
    )?;
    fixture::sign(&db, active, scope, "notice", 9)?;
    let latest = db.snapshot("replacement withdrawn", [signed.id()?].into())?;
    let result = evaluation::assess(&db, &latest, &forwarded)?;
    assert_eq!(result.result, Some(Standing::Unresolved));
    assert_eq!(result.applicable_notices, [active].into());
    assert!(db.replay_assessment(&latest, id)?.matches);
    Ok(())
}

#[test]
fn current_review_rechecks_time_bound_notices() -> Result<()> {
    use naome_protocol::review::ReviewStanding;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (archive, case) = support::seeded()?;
    let mut query = case.queries[2].clone();
    query.current_at = Some(100);
    let attest_inventory = |time| -> Result<()> {
        let west = archive.snapshot("West", Default::default())?;
        let witness = put(
            &archive,
            Kind::Occurrence,
            "West",
            "notice-horizon",
            json!({"time":time}),
            vec![link("inventory", archive.deposit_manifest(&west)?)],
        )?;
        fixture::sign(&archive, witness, "notice-horizon", "horizon", 5)?;
        Ok(())
    };
    attest_inventory(99)?;
    let head = archive.snapshot_id("historical", Default::default())?;
    let (receipt, result) = archive.assess_and_deposit(head, &query)?;
    assert!(result.horizon_complete);
    let issued = archive.snapshot("issued", [head].into())?;
    let issued_head = issued.id()?;
    let plan = archive
        .read(&issued, query.arguments[0], "read")?
        .one("plan")?;
    let mut request = review_request(
        case.feature_cutoff,
        issued_head,
        case.policy,
        vec![review_case(plan, receipt, "first")],
    );
    let stale = archive.review_evidence(&request)?;
    assert_rejected(&stale.rows[0], RejectionCode::ReassessmentRequired);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let checked = stale.checked_at;
    assert!(checked > 100 && checked <= now);
    request.standing = ReviewStanding::Historical;
    assert_verified(&archive, &request, &[receipt])?;
    attest_inventory(now)?;
    request.horizon = archive.snapshot_id("fresh notices", [issued_head].into())?;
    request.standing = ReviewStanding::Current;
    assert_verified(&archive, &request, &[receipt])?;
    assert!(archive.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn a_timed_release_must_cover_every_reading_in_the_review_case() -> Result<()> {
    check_timed_release(&[])?;
    check_timed_release(&["stability"])
}

fn check_timed_release(signals: &[&str]) -> Result<()> {
    let db = Archive::memory()?;
    let case = fixture::seed_with_signals(&db, signals)?;
    let base = db.head(case.s0)?;
    let mut query = case.queries[2].clone();
    let argument = db.read(&base, query.arguments[0], "read")?;
    let plan = argument.one("plan")?;
    let mut release = db.read(&base, argument.one("release")?, "read")?;
    release.fields.insert("event".into(), json!(1));
    let timing = db.document(&release, Id::blob(PUBLIC))?;
    fixture::sign(&db, timing, &release.scope, "release", 6)?;
    let stability = Some(argument.one("stability")?);
    let readings = argument
        .roles("reading")
        .map(|id| (Some(id), Some(2), None));
    for (changed, event, extra) in readings.chain([
        (None, None, None),
        (stability, None, None),
        (stability, Some(1), None),
        (stability, Some(2), None),
        (None, None, Some(1)),
        (None, None, Some(2)),
    ]) {
        let mut current = argument.clone();
        if let Some(event) = extra {
            let outcome = fixture::bar(&db, Kind::Occurrence, json!({"event":event}), vec![])?;
            current.inputs.push(link("outcome", outcome));
        }
        for edge in &mut current.inputs {
            if edge.role == "release" {
                edge.target = timing;
            } else if Some(edge.target) == changed {
                let mut reading = db.read(&base, edge.target, "read")?;
                // The same auxiliary event number is metadata until explicitly bound.
                reading
                    .fields
                    .insert("event".into(), json!(event.unwrap_or(2)));
                if changed == stability && event.is_some() {
                    reading
                        .inputs
                        .push(naome_protocol::profile::measurement_profile());
                }
                edge.target = db.document(&reading, Id::blob(PUBLIC))?;
            }
        }
        let arg = db.document(&current, Id::blob(PUBLIC))?;
        fixture::sign(&db, arg, &current.scope, "data-origin", 7)?;
        query.arguments = arg.into();
        let head = db.snapshot_id("paired readings", Default::default())?;
        let (receipt, result) = db.assess_and_deposit(head, &query)?;
        if changed == stability {
            let expected = if event == Some(2) || event.is_none() && signals.is_empty() {
                Standing::Unresolved
            } else {
                Standing::Supported
            };
            assert_eq!(result.result, Some(expected), "auxiliary {event:?}");
        } else if extra.is_some() {
            assert_eq!(result.result, Some(Standing::Unresolved));
            let code = if extra == Some(1) {
                "unbound_scientific_evidence"
            } else {
                "outside_science_scope"
            };
            support::assert_task(&result, |k| k.code == code);
        }
        let request = ReviewRequest {
            commitment: Some(support::commitment(case.feature_cutoff, Some(plan))),
            ..review_request(
                case.feature_cutoff,
                db.snapshot_id("receipts", Default::default())?,
                query.policy,
                vec![review_case(plan, receipt, "first")],
            )
        };
        let review = db.review_evidence(&request)?;
        assert_eq!(
            review.rows[0].rejection.as_ref().map(|r| r.code),
            (event == Some(2)
                || extra == Some(2)
                || changed == stability && event.is_none() && signals.is_empty())
            .then_some(RejectionCode::ReleaseUnverified),
            "changed={changed:?}, event={event:?}, extra={extra:?}"
        );
    }
    Ok(())
}

#[test]
fn current_prospective_review_binds_the_named_plan_and_live_timing_witness() -> Result<()> {
    use naome_protocol::review::ReviewStanding;
    let db = Archive::memory()?;
    let scope = "optical study";
    let policy = research_policy(
        &db,
        "prism",
        json!({"keys":{"data-origin":[fixture::public_key(1)],"release":[fixture::public_key(2)],"notice":[fixture::public_key(3)]}}),
        vec![link("admit-definition", fixture::difference(&db)?)],
    )?;
    let record = scoped(&db, "prism", scope);
    let plan = record(Kind::Plan, json!({"time":"noon"}), vec![])?;
    let other = record(Kind::Plan, json!({"time":"night"}), vec![])?;
    let feature = record(
        Kind::Occurrence,
        json!({"baseline":0,"mode":"axial","event":2}),
        vec![measurement_profile()],
    )?;
    let cutoff = db.deposit_manifest(&db.snapshot("before measurement", Default::default())?)?;
    let release = record(
        Kind::Occurrence,
        json!({"sealed":1,"released":2,"concealed":true}),
        vec![link("plan", plan), link("feature-cutoff", cutoff)],
    )?;
    let signature = fixture::sign(&db, release, scope, "release", 2)?;
    let reading = record(
        Kind::Occurrence,
        json!({"positions":[0,3],"unit":"um","mode":"axial","event":2}),
        vec![measurement_profile()],
    )?;
    let claim = record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
        vec![link("science-rule", fixture::difference(&db)?)],
    )?;
    let make_receipt = |p, timing| -> Result<_> {
        let arg = record(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("science-rule", fixture::difference(&db)?),
                link("plan", p),
                link("reading", reading),
                link("release", timing),
                link("claim", claim),
            ],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 1)?;
        let head = db.snapshot_id("assessment inputs", Default::default())?;
        let query = fixture::query(claim, policy, &[arg])?;
        let (receipt, _) = db.assess_and_deposit(head, &query)?;
        Ok(receipt)
    };
    let valid = make_receipt(plan, release)?;
    let invalid = make_receipt(other, release)?;
    let timed_release = |mode: &str, event: i64| -> Result<_> {
        let timing = record(
            Kind::Occurrence,
            json!({"sealed":1,"released":2,"concealed":true,"mode":mode,"event":event}),
            vec![link("plan", plan), link("feature-cutoff", cutoff)],
        )?;
        fixture::sign(&db, timing, scope, "release", 2)?;
        make_receipt(plan, timing)
    };
    let matching = timed_release("axial", 2)?;
    let wrong_mode = timed_release("radial", 2)?;
    let wrong_event = timed_release("axial", 3)?;
    let mut req = ReviewRequest {
        commitment: Some(support::commitment(cutoff, Some(plan))),
        ..review_request(
            cutoff,
            db.snapshot_id("receipts", Default::default())?,
            policy,
            [valid, invalid, matching, wrong_mode, wrong_event]
                .map(|receipt| review_case(feature, receipt, "first"))
                .into(),
        )
    };
    let run = |request: &ReviewRequest| -> Result<_> {
        Ok(db
            .review_evidence(request)?
            .rows
            .into_iter()
            .map(|r| r.rejection.map(|r| r.code))
            .collect::<Vec<_>>())
    };
    let bad_release = Some(RejectionCode::ReleaseUnverified);
    let eligible = [None, bad_release, None, bad_release, bad_release];
    assert_eq!(run(&req)?, eligible);
    for (target, notice_scope, fields, expected) in [
        (
            feature,
            "unrelated study",
            json!({"action":"withdraw","reason":"foreign study"}),
            eligible,
        ),
        (
            feature,
            scope,
            json!({"action":"withdraw","reason":"different mode","mode":"radial"}),
            eligible,
        ),
        (
            feature,
            scope,
            json!({"action":"withdraw","reason":"later event","interval":[3,4]}),
            eligible,
        ),
        (
            signature,
            scope,
            json!({"action":"challenge","reason":"release timing disputed"}),
            [
                Some(RejectionCode::ReassessmentRequired),
                bad_release,
                None,
                bad_release,
                bad_release,
            ],
        ),
    ] {
        let notice = put(
            &db,
            Kind::Notice,
            "prism",
            notice_scope,
            fields,
            vec![link("target", target)],
        )?;
        fixture::sign(&db, notice, notice_scope, "notice", 3)?;
        req.horizon = db.snapshot_id("updated notices", Default::default())?;
        assert_eq!(run(&req)?, expected);
    }
    req.standing = ReviewStanding::Historical;
    assert_eq!(run(&req)?, eligible);
    // A replay with a small scan budget cannot hide a prior challenge.
    let arg = db.read(req.horizon, valid, "read")?.one("argument")?;
    let origin = fixture::sign(&db, arg, scope, "data-origin", 1)?;
    let later = db.snapshot_id("challenged authority", Default::default())?;
    let mut q = fixture::query(claim, policy, &[arg])?;
    let mut cases = Vec::new();
    for budget in [0, q.budget] {
        q.budget = budget;
        let (receipt, _) = db.assess_and_deposit(later, &q)?;
        let mut case = review_case(feature, receipt, "first");
        case.origin_attestations.insert(origin);
        cases.push(case);
    }
    req.horizon = db.snapshot_id("historical attempts", Default::default())?;
    req.cases = cases;
    let forward = run(&req)?;
    req.cases.reverse();
    let reverse = run(&req)?;
    assert_eq!(
        (forward, reverse),
        (vec![bad_release; 2], vec![bad_release; 2])
    );
    Ok(())
}

#[test]
fn signed_conditions_preserve_censoring_missing_values_and_conflicts_through_delegation()
-> Result<()> {
    use serde_json::Value;
    let db = Archive::memory()?;
    let put = scoped(&db, "fatigue", "case");
    let time = support::Reports::numeric(&db, "day", "event")?;
    let policy = outcome_policy(&db, "issuer", &[&time])?;
    let other = outcome_policy(&db, "independent checker", &[&time])?;
    let limited = outcome_policy(&db, "without the definitions", &[])?;
    let case = |s: &str| db.blob(s.as_bytes(), Id::blob(PUBLIC)).map(|d| d.id);
    let conditions = [case("pilot")?, case("replication")?];
    let claim = put(
        Kind::Claim,
        json!({"predicate":"trial observation"}),
        vec![
            time.claim(),
            link("condition", conditions[0]),
            link("condition", conditions[1]),
        ],
    )?;
    let observe = |condition: Id, value: Value| -> Result<Id> {
        let event = if condition == conditions[0] { 1 } else { 2 };
        let id = put(
            Kind::Occurrence,
            json!({"values":{"end":value},"event":event}),
            vec![
                time.kind(),
                link("condition", condition),
                measurement_profile(),
            ],
        )?;
        fixture::sign(&db, id, "case", "outcome", 8)?;
        Ok(id)
    };
    let censored = observe(conditions[0], json!(["right_censored", u64::MAX]))?;
    let event = observe(conditions[0], json!(["observed", 30]))?;
    let missing = observe(conditions[1], json!(["not_sampled"]))?;
    let application = |ids: &[Id]| -> Result<Id> {
        let mut edges = vec![time.method(), link("claim", claim)];
        edges.extend(ids.iter().map(|&id| link("outcome", id)));
        let arg = put(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            edges,
        )?;
        fixture::sign(&db, arg, "case", "data-origin", 7)?;
        Ok(arg)
    };
    let first = application(&[censored, missing])?;
    let second = application(&[missing, event])?;
    let direct = fixture::query(claim, policy, &[first, second])?;
    let mut invalid = vec![application(&[event])?, application(&[event, censored])?];
    for wrong in [json!(-1), json!(0.5), json!(18446744073709551616u128)] {
        invalid.push(application(&[
            observe(conditions[0], json!(["observed", wrong]))?,
            missing,
        ])?);
    }
    let cut = db.snapshot("original measurements", Default::default())?;
    for a in invalid {
        let r = evaluation::assess(&db, &cut, &with_argument(&direct, a))?;
        assert_eq!(r.result, Some(Standing::Unresolved), "{r:?}");
        assert!(!r.open_tasks.is_empty());
    }
    let (id, original) = db.assess_and_deposit(cut.id()?, &direct)?;
    let build = |id| forward_outcome(&db, "fatigue", claim, id);
    let wrapper = build(id)?;
    let signed = db.snapshot_id("endorsed", [cut.id()?].into())?;
    let (next, again) = db.assess_and_deposit(signed, &with_argument(&direct, wrapper))?;
    let last = build(next)?;
    let published = db.snapshot("delegated twice", [signed].into())?;
    let query = Query {
        policy: other,
        ..with_argument(&direct, last)
    };
    let (checked, repeated) = db.assess_and_deposit(published.id()?, &query)?;
    for r in [&original, &again, &repeated] {
        assert_eq!(r.result, Some(Standing::Supported), "{r:?}");
        assert_eq!(r.outcomes(None)?.unwrap().len(), 3);
        for (c, ids) in [
            (conditions[0], vec![event, censored]),
            (conditions[1], vec![missing]),
        ] {
            let values = r.outcomes(Some(c))?.unwrap();
            assert_eq!(r.claim_standing(Some(c))?, Standing::Supported);
            assert_eq!(
                values.iter().map(|v| v.occurrence).collect::<BTreeSet<_>>(),
                ids.into_iter().collect()
            );
            for v in values {
                let expected = if v.occurrence == missing {
                    json!(["not_sampled"])
                } else if v.occurrence == censored {
                    json!(["right_censored", [u64::MAX, 1]])
                } else {
                    json!(["observed", [30, 1]])
                };
                assert_eq!(support::values(&v)["end"], expected);
            }
        }
        assert!(r.outcomes(Some(id)).is_err());
    }
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("peer.nao");
    let head = Archive::open(&path)?.merge_head(&db, published.id()?)?;
    #[cfg(not(feature = "cli"))]
    let assess = |q: &Query| -> Result<Value> {
        Ok(json!(
            Archive::open(&path)?.assess_and_deposit_report(head, q)?
        ))
    };
    #[cfg(feature = "cli")]
    let assess = |q: &Query| -> Result<Value> {
        std::fs::write(tmp.path().join("query.json"), serde_json::to_vec(q)?)?;
        support::run_json(
            tmp.path(),
            &path,
            &["assess", &head.to_string(), "query.json"],
        )
    };
    let verified = assess(&query)?;
    assert_eq!(verified["id"], json!(checked));
    assert_eq!(verified["receipt"], json!(repeated));
    let refused = assess(&Query {
        policy: limited,
        ..query.clone()
    })?;
    assert_eq!(refused["receipt"]["result"], "unresolved");
    assert!(
        refused["receipt"]["open_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.to_string().contains("unadmitted_definition"))
    );
    let peer = Archive::open(&path)?;
    let enclosed = peer.snapshot("independent result", [head].into())?;
    for receipt in [id, next, checked] {
        assert!(peer.replay_assessment(&enclosed, receipt)?.matches);
    }

    // Two genuine observations and genuine signatures. Only their conditions were swapped.
    let mut forged = db.read(&published, next, "read")?;
    let branches = forged.fields.get_mut("original_transcript").unwrap()["branches"]
        .as_array_mut()
        .unwrap();
    let cases: Vec<_> = branches
        .iter()
        .enumerate()
        .filter(|(_, b)| b.get("reports").is_some())
        .map(|(i, _)| i)
        .collect();
    let [one, two] = cases[..] else {
        panic!("{branches:?}")
    };
    let replacement = branches[two]["reports"].take();
    branches[two]["reports"] = branches[one]["reports"].take();
    branches[one]["reports"] = replacement;
    let altered = db.document(&forged, Id::blob(PUBLIC))?;
    let bad = with_argument(&query, build(altered)?);
    let now = db.snapshot("different attribution", [head].into())?;
    assert!(!db.replay_assessment(&now, altered)?.matches);
    let result = evaluation::assess(&db, &now, &bad)?;
    assert_eq!(
        result.result,
        Some(Standing::Unresolved),
        "{:?}",
        result.obligations()
    );

    // Both arms use the second event. Its report and attestation have the
    // same coordinates even in a receipt with a different first event.
    let mut local = db.read(&published, policy, "read")?;
    local.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
    let admitted = db.document(&local, Id::blob(PUBLIC))?;
    let signature = fixture::sign(&db, missing, "case", "outcome", 8)?;
    let single = |arg| -> Result<_> {
        let (receipt, _) = db.assess_and_deposit(cut.id()?, &with_argument(&direct, arg))?;
        Ok((arg, receipt, build(receipt)?))
    };
    let arms = [single(first)?, single(second)?];
    // The same record can also be a source instead of an outcome. Its
    // event cannot establish the date of the use in this third arm.
    let other_end = observe(conditions[1], json!(["observed", 40]))?;
    let derive = |source| -> Result<_> {
        let derived = put(
            Kind::Occurrence,
            json!({"values":{"end":["observed",29]},"event":1}),
            vec![
                measurement_profile(),
                time.kind(),
                link("condition", conditions[0]),
                link("source-input", source),
            ],
        )?;
        fixture::sign(&db, derived, "case", "outcome", 8)?;
        Ok(derived)
    };
    let copy = derive(missing)?;
    let third = application(&[copy, other_end])?;
    let indirect = application(&[derive(copy)?, other_end])?;
    let unrelated = application(&[censored, other_end])?;
    let separate = db.snapshot("individually signed arms", [head].into())?;
    assert_eq!(
        evaluation::assess(&db, &separate, &with_argument(&direct, third))?.result,
        Some(Standing::Supported)
    );
    let required = |query: &Query, notice| Query {
        policy: admitted,
        required_notices: vec![notice],
        ..query.clone()
    };
    let (label, _) = db.assess_and_deposit(
        separate.id()?,
        &Query {
            policy: admitted,
            ..with_argument(&direct, first)
        },
    )?;
    let combined = |other| -> Result<_> {
        let q = fixture::query(claim, admitted, &[first, other])?;
        let (receipt, result) = db.assess_and_deposit(separate.id()?, &q)?;
        assert_eq!(result.result, Some(Standing::Supported));
        let forwarded = build(receipt)?;
        Ok((q, receipt, forwarded))
    };
    let pairs = [combined(unrelated)?, combined(third)?, combined(indirect)?];
    let signed_pairs = db.snapshot("signed pairs", [separate.id()?].into())?;
    let withdraw = |targets: &[Id], at: i64| -> Result<_> {
        let notice = put(
            Kind::Notice,
            json!({"action":"withdraw","interval":[at,at],"reason":"Restricted observation"}),
            targets.iter().map(|&id| link("target", id)).collect(),
        )?;
        let authority = fixture::sign(&db, notice, "case", "notice", 9)?;
        let horizon = db.selected_snapshot(
            "withdrawal at one event",
            [signed_pairs.id()?].into(),
            signed_pairs
                .objects
                .iter()
                .copied()
                .chain([authority])
                .collect(),
        )?;
        let impact = db.impact(&horizon, notice, 10_000, Some(admitted))?;
        assert!(impact.frontier.is_empty());
        Ok((notice, horizon, impact))
    };
    for (affected, at, expected) in [
        (vec![censored], 2, true),
        (vec![censored, missing], 2, true),
        (vec![censored, missing], 1, false),
    ] {
        let (n, _, _) = withdraw(&affected, 1)?;
        let sign = fixture::sign(&db, n, "case", "notice", 9)?;
        let (_, cut, _) = withdraw(&[sign], at)?;
        let q = fixture::query(claim, admitted, &[first])?;
        let result = evaluation::assess(&db, &cut, &q)?;
        assert_eq!(
            result.applicable_notices.contains(&n),
            expected,
            "{at} {:?}",
            result.open_tasks
        );
        assert_eq!(
            result.result,
            Some(if expected {
                Standing::Unresolved
            } else {
                Standing::Supported
            })
        );
    }
    for (target, at) in [(missing, 1), (signature, 1), (missing, 2)] {
        let (notice, horizon, impact) = withdraw(&[target], at)?;
        let routed = |arg| {
            impact
                .by_kind
                .get("argument")
                .is_some_and(|ids| ids.contains(arg))
        };
        // A flattened dependency cannot make an unrelated arm relevant.
        // Conversely, delegation must retain a second use as a source.
        for (pair, receipt, forwarded) in &pairs {
            let raw = target == missing && !pair.arguments.contains(&unrelated);
            let open = at == 1 && raw;
            let affected = at == 2;
            let delegate = with_argument(pair, *forwarded);
            assert_eq!(
                evaluation::assess(&db, &signed_pairs, &delegate)?.result,
                Some(Standing::Supported)
            );
            for q in [pair, &delegate] {
                let result = evaluation::assess(&db, &horizon, &required(q, notice))?;
                assert_eq!(result.horizon_complete, !open);
                assert_eq!(result.applicable_notices.contains(&notice), affected);
            }
            assert_eq!(routed(forwarded), open || affected);
            support::assert_impact(&impact, "assessment", *receipt, open || affected);
            assert!(db.replay_assessment(&horizon, *receipt)?.matches);
        }
        if target == missing && at == 1 {
            let third_use = required(&with_argument(&direct, third), notice);
            assert!(!evaluation::assess(&db, &horizon, &third_use)?.horizon_complete);
            assert!(routed(&third));
            let mut request = review_request(
                separate.id()?,
                horizon.id()?,
                admitted,
                vec![review_case(first, label, "first")],
            );
            assert_verified(&db, &request, &[label])?;
            for inputs in [[first, third], [third, first]] {
                request.cases[0].inputs = inputs.into();
                assert_rejected(
                    &db.review_evidence(&request)?.rows[0],
                    RejectionCode::ReassessmentRequired,
                );
            }
        }
        for request in [&direct, &query] {
            for arg in request.arguments.iter() {
                assert_eq!(
                    routed(arg),
                    at == 2,
                    "report withdrawal at {at} against {target}"
                );
            }
            let (logged, receipt) =
                db.assess_and_deposit(horizon.id()?, &required(request, notice))?;
            assert!(receipt.horizon_complete, "{:?}", receipt.obligations());
            if at == 1 {
                assert_eq!(receipt.outcomes(None)?, repeated.outcomes(None)?);
                assert!(receipt.applicable_notices.is_empty());
                assert_eq!(receipt.result, Some(Standing::Supported));
            } else {
                assert_eq!(receipt.result, Some(Standing::Unresolved));
                assert_eq!(receipt.applicable_notices, [notice].into());
            }
            assert!(db.replay_local_assessment(logged)?.matches);
        }
    }

    // Both arms cite the same second event. Only one also cites the
    // withdrawn first event. A target on its sibling is not a premise.
    for targets in [[missing, event], [event, missing], [signature, event]] {
        let (notice, horizon, impact) = withdraw(&targets, 1)?;
        let imported = peer.merge_head(&db, horizon.id()?)?;
        assert_eq!(imported, horizon.id()?);
        #[cfg(feature = "cli")]
        {
            let report = peer.impact_with_limits(
                imported,
                notice,
                10_000,
                evaluation::default_byte_limit(),
                Some(admitted),
            )?;
            assert_eq!(report.trace, impact);
            assert_eq!(
                support::run_json(
                    tmp.path(),
                    &path,
                    &[
                        "impact",
                        &imported.to_string(),
                        &notice.to_string(),
                        "--policy",
                        &admitted.to_string()
                    ],
                )?,
                json!(report),
            );
        }
        for (arm, receipt, forwarded) in arms {
            let affected = arm == second;
            for arg in [arm, forwarded] {
                let request = required(&with_argument(&direct, arg), notice);
                let current = evaluation::assess(&db, &horizon, &request)?;
                assert!(current.horizon_complete, "{:?}", current.obligations());
                assert_eq!(current.applicable_notices.contains(&notice), affected);
                assert_eq!(
                    current.result,
                    Some(if affected {
                        Standing::Unresolved
                    } else {
                        Standing::Supported
                    })
                );
                assert_eq!(impact.by_kind["argument"].contains(&arg), affected);
            }
            assert_eq!(impact.by_kind["assessment"].contains(&receipt), affected);
            assert!(peer.replay_assessment(&horizon, receipt)?.matches);
        }
        let checked = evaluation::assess(&db, &horizon, &required(&direct, notice))?;
        assert!(checked.horizon_complete && checked.applicable_notices.contains(&notice));
    }
    Ok(())
}
#[test]
fn interleaved_replays_keep_submission_order_and_horizon_local_permissions() -> Result<()> {
    use naome_protocol::review::ReviewStanding;
    let sender = Archive::memory()?;
    let feature = sender.blob(b"published feature", Id::blob(PUBLIC))?.id;
    let private = sender
        .blob(b"local grant", support::audit_grant(&sender)?)?
        .id;
    let trial = fixture::seed(&sender)?;
    let issued = [2, 3].map(|i| {
        sender
            .assess_and_deposit(trial.published, &trial.queries[i])
            .map(|r| r.0)
    });
    let [third, fourth] = issued;
    let mut cases = [third?, trial.receipts[2], fourth?, trial.receipts[3]]
        .map(|r| review_case(feature, r, "first"))
        .to_vec();
    cases.push(cases[0].clone());
    cases.push(review_case(private, trial.receipts[3], "first"));
    let review = sender.snapshot_id("batch", [trial.published].into())?;
    let local = Archive::memory()?;
    local.blob(b"local grant", Id::blob(PUBLIC))?;
    sender.withdraw(private)?;
    local.merge_head(&sender, review)?;
    for peer in [&sender, &local] {
        for standing in [ReviewStanding::Current, ReviewStanding::Historical] {
            let request = ReviewRequest {
                standing,
                ..review_request(trial.feature_cutoff, review, trial.policy, cases.clone())
            };
            let rows = peer.review_evidence(&request)?.rows;
            assert_eq!(rows.len(), cases.len());
            for (i, (row, case)) in rows.iter().zip(&cases).enumerate() {
                assert_eq!(row.receipt, case.receipt);
                match i {
                    4 => assert_rejected(row, RejectionCode::DuplicateCase),
                    5 => assert_rejected(row, RejectionCode::InputUnavailable),
                    _ => assert!(row.rejection.is_none(), "{row:?}"),
                }
            }
        }
    }
    Ok(())
}

#[test]
fn prospective_review_checks_the_payload_of_each_outcome_regardless_of_link_name() -> Result<()> {
    for early in [false, true] {
        for role in [
            "outcome-input",
            "source-input",
            "instrument-log",
            "baseline",
        ] {
            let tmp = tempfile::tempdir()?;
            let author = Archive::open(tmp.path().join("author.nao"))?;
            let path = tmp.path().join("recipient.nao");
            let receiver = Archive::open(&path)?;
            let storage = OutcomeStorage::Raw {
                earlier: RawJson::Compact(b""),
                later: RawJson::Compact(b""),
            };
            let (request, source) =
                outcome_with_source(&author, early, false, storage, role, false)?;
            receiver.merge_head(&author, request.horizon)?;
            for archive in [&author, &receiver] {
                let result = archive.review_evidence(&request)?;
                assert_eq!(
                    result.rows[0].rejection.as_ref().map(|r| r.code),
                    early.then_some(RejectionCode::OutcomeExposed),
                    "link={role}, source={source}, early={early}"
                );
                #[cfg(feature = "cli")]
                assert_eq!(
                    review_cli(&path, &request)?["rows"],
                    serde_json::to_value(&result.rows)?
                );
            }
        }
    }
    Ok(())
}

#[test]
fn precommitted_common_inputs_cannot_hide_a_second_use_as_an_outcome() -> Result<()> {
    for role in [
        "outcome-input",
        "source-input",
        "instrument-log",
        "baseline",
    ] {
        let db = Archive::memory()?;
        let storage = OutcomeStorage::Raw {
            earlier: RawJson::Compact(b""),
            later: RawJson::Compact(b""),
        };
        let (request, _) = outcome_with_source(&db, true, false, storage, role, true)?;
        let result = db.review_evidence(&request)?;
        assert_eq!(
            result.rows[0].rejection.as_ref().map(|r| r.code),
            (role != "baseline").then_some(RejectionCode::OutcomeExposed),
            "{role}"
        );
    }
    Ok(())
}

#[test]
fn a_calibrated_forecast_cannot_use_an_early_observation_as_an_auxiliary_test() -> Result<()> {
    check_early_observation(&[])?;
    check_early_observation(&["stability"])
}

fn check_early_observation(signals: &[&str]) -> Result<()> {
    let db = Archive::memory()?;
    let case = fixture::seed_with_signals(&db, signals)?;
    let base = db.head(case.s0)?;
    let early = db.head(case.feature_cutoff)?;
    let mut query = case.queries[2].clone();
    let argument = db.read(&base, query.arguments[0], "read")?;
    let plan = argument.one("plan")?;
    for role in [None, Some("reading"), Some("stability")] {
        let mut members = early.objects.clone();
        if let Some(role) = role {
            members.extend(argument.roles(role));
        }
        let cutoff = db.seal_members("forecast inputs", early.parents.clone(), members)?;
        let cutoff = db.deposit_manifest(&cutoff)?;
        let mut release = db.read(&base, argument.one("release")?, "read")?;
        support::replace_input(&mut release, "feature-cutoff", cutoff);
        let witness = db.document(&release, Id::blob(PUBLIC))?;
        fixture::sign(&db, witness, &release.scope, "release", 6)?;
        let mut current = argument.clone();
        support::replace_input(&mut current, "release", witness);
        let arg = db.document(&current, Id::blob(PUBLIC))?;
        fixture::sign(&db, arg, &current.scope, "data-origin", 7)?;
        query.arguments = arg.into();
        let head = db.snapshot_id("declared signals", Default::default())?;
        let (receipt, result) = db.assess_and_deposit(head, &query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        let request = ReviewRequest {
            commitment: Some(support::commitment(cutoff, Some(plan))),
            ..review_request(
                cutoff,
                db.snapshot_id("received", Default::default())?,
                query.policy,
                vec![review_case(plan, receipt, "first")],
            )
        };
        let report = db.review_evidence(&request)?;
        assert_eq!(
            report.rows[0].rejection.as_ref().map(|r| r.code),
            role.map(|_| RejectionCode::OutcomeExposed),
            "{role:?}"
        );
    }
    Ok(())
}

#[test]
fn an_explicit_non_score_report_preserves_the_signed_values() -> Result<()> {
    let db = Archive::memory()?;
    let rule = support::Reports::numeric(&db, "1", "quantity")?;
    let policy = outcome_policy(&db, "lab", &[&rule])?;
    let reported = put(
        &db,
        Kind::Occurrence,
        "measurement",
        "case",
        json!({"values":{"x":[3,2]}}),
        vec![rule.kind()],
    )?;
    for (i, fields) in [
        json!({"predicate":"observed"}),
        json!({"predicate":"observed","score_only":false}),
    ]
    .into_iter()
    .enumerate()
    {
        let claim = put(
            &db,
            Kind::Claim,
            "measurement",
            "case",
            fields,
            vec![rule.claim()],
        )?;
        let arg = outcome_argument(&db, "measurement", claim, reported, &rule)?;
        let q = fixture::query(claim, policy, &[arg])?;
        let head = db.snapshot_id("reported values", Default::default())?;
        let (receipt, result) = db.assess_and_deposit(head, &q)?;
        assert_eq!(
            result.result,
            Some(Standing::Supported),
            "claim {i}, {:?}",
            result.open_tasks
        );
        assert!(db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}
