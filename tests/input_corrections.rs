#![cfg(feature = "cli")]

use anyhow::Result;
use naome_protocol::learning::LabelSelector;
use naome_protocol::{
    evaluation::{Query, Standing, Status, assess, assess_with_coverage, deposit_receipt},
    fixture::{fixture_key, put, sign},
    learning::{Example, LabelStanding, RejectionCode, TrainingRequest},
    profile::{Kind, Link, PUBLIC, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};

const SUBJECT: &str = "threshold study";
const SCOPE: &str = "source publisher";
const ISSUER: u8 = 9;

struct Study<'a> {
    archive: &'a Archive,
}

impl Study<'_> {
    fn record(&self, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
        put(self.archive, kind, SUBJECT, SCOPE, fields, links)
    }

    fn use_source(&self, version: Id, scope: &Value) -> Link {
        let mut input = link("source-input", version);
        if !scope.is_null() {
            input.qualifier = scope.to_string();
        }
        input
    }

    fn query(
        &self,
        claim: Id,
        policy: Id,
        version: Link,
        value: i64,
        audit: Vec<Link>,
    ) -> Result<Query> {
        let reading = self.record(
            Kind::Occurrence,
            json!({"positions":[0, value],"unit":"tick"}),
            vec![version],
        )?;
        let mut premises = vec![link("claim", claim), link("reading", reading)];
        premises.extend(audit);
        let argument = self.record(
            Kind::Argument,
            json!({"method":"recorded-difference","origin":"synthetic"}),
            premises,
        )?;
        sign(self.archive, argument, SCOPE, "data-origin", ISSUER)?;
        Ok(Query {
            target: claim,
            arguments: argument.into(),
            policy,
            budget: 1_000,
            byte_limit: 1_048_576,
            previous_receipts: vec![],
            required_notices: vec![],
            current_at: None,
        })
    }

    fn notice(&self, version: Id, scope: &Value, evidence: Id, seed: u8) -> Result<(Id, Id)> {
        let notice = self.record(
            Kind::Notice,
            json!({"action":"correct-input","reason":"checked input revision","coverage":scope}),
            vec![link("source-version", version), link("evidence", evidence)],
        )?;
        let signature = sign(self.archive, notice, SCOPE, "input-correction", seed)?;
        Ok((notice, signature))
    }
}

#[test]
fn custody_routes_known_corrections_only_to_uses_of_their_declared_targets() -> Result<()> {
    use naome_protocol::store::custody::{Federation, ReviewOutcome};
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let source = archive.blob(b"original table", Id::blob(PUBLIC))?.id;
    let evidence = archive.blob(b"comparison table", Id::blob(PUBLIC))?.id;
    let scope = json!({"profile":"table-rows","selector":{"ranges":[[0,1]]}});
    let reading = |id| {
        study.record(
            Kind::Occurrence,
            json!({}),
            vec![study.use_source(id, &scope)],
        )
    };
    let affected = reading(source)?;
    let control = reading(evidence)?;
    let (notice, _) = study.notice(source, &scope, evidence, ISSUER)?;
    let mut expected = std::collections::BTreeSet::from([notice]);
    for action in ["withdraw", "challenge", "replace"] {
        expected.insert(study.record(
            Kind::Notice,
            json!({"action":action,"reason":"source requires reassessment"}),
            vec![link("target", source), link("evidence", evidence)],
        )?);
    }
    let head = archive.snapshot_id("corrected table", Default::default())?;
    let federation = Federation::new([head].into())?;
    let review = |id| federation.corrections(&[(&archive, head)], id, 1000);
    for id in [source, affected] {
        assert_eq!(review(id)?.notices, expected);
    }
    for id in [evidence, control] {
        assert_eq!(review(id)?.outcome, ReviewOutcome::Outside);
    }
    Ok(())
}

#[test]
fn custody_routes_calibration_notices_by_declared_endpoints() -> Result<()> {
    use naome_protocol::store::custody::{Federation, ReviewOpenReason, ReviewOutcome};
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let cal = study.record(Kind::Calibration, json!({"mode":"axial"}), vec![])?;
    let report = study.record(Kind::Occurrence, json!({"bias":80}), vec![])?;
    let target = study.record(Kind::Claim, json!({}), vec![])?;
    let citation = study.record(Kind::Claim, json!({}), vec![link("evidence", report)])?;
    let notice = study.record(
        Kind::Notice,
        json!({"bias":80}),
        vec![
            link("calibration", cal),
            link("evidence", report),
            link("target", target),
        ],
    )?;
    let head = archive.snapshot_id("calibration report", Default::default())?;
    let view = Federation::new([head].into())?;
    for id in [cal, target] {
        assert_eq!(
            view.corrections(&[(&archive, head)], id, 1000)?.notices,
            [notice].into()
        );
    }
    for id in [report, citation] {
        assert_eq!(
            view.corrections(&[(&archive, head)], id, 1000)?.outcome,
            ReviewOutcome::Outside
        );
    }
    let other = study.record(Kind::Calibration, json!({"mode":"radial"}), vec![])?;
    study.record(
        Kind::Notice,
        json!({"bias":80}),
        vec![
            link("calibration", cal),
            link("calibration", other),
            link("evidence", report),
        ],
    )?;
    let next = archive.snapshot_id("ambiguous calibration", [head].into())?;
    let view = Federation::new([next].into())?;
    assert_eq!(
        view.corrections(&[(&archive, next)], report, 1000)?.outcome,
        ReviewOutcome::Open {
            reason: ReviewOpenReason::IncompleteCoverage
        }
    );
    Ok(())
}

#[test]
fn mixed_notice_impact_keeps_explicit_targets_independent_of_calibration_limits() -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let calibration = study.record(Kind::Calibration, json!({}), vec![])?;
    let target = study.record(Kind::Claim, json!({}), vec![])?;
    let reading = |mode: &str, event: i64| {
        study.record(
            Kind::Occurrence,
            json!({"mode":mode,"event":event,"gauge":"A"}),
            vec![link("calibration", calibration)],
        )
    };
    let affected = reading("axial", 3)?;
    let other_mode = reading("radial", 3)?;
    reading("axial", 7)?;
    let argument = study.record(
        Kind::Argument,
        json!({"method":"recorded-difference"}),
        vec![link("reading", other_mode), link("claim", target)],
    )?;
    let label = study.record(
        Kind::Label,
        json!({"check":"arithmetic replay"}),
        vec![link("argument", argument)],
    )?;
    for action in ["challenge", "replace", "withdraw"] {
        let notice = study.record(
            Kind::Notice,
            json!({"action":action,"mode":"axial","interval":[3,3],"bias":2}),
            vec![link("target", target), link("calibration", calibration)],
        )?;
        let head = archive.snapshot("instrument correction", Default::default())?;
        let impact = archive.impact_head(head.id()?, notice, 1000, None)?;
        assert_eq!(impact, archive.impact(&head, notice, 1000)?);
        assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
        let mut expected = std::collections::BTreeMap::from([
            ("claim".into(), [target].into()),
            ("occurrence".into(), [affected].into()),
        ]);
        if action != "withdraw" {
            expected.insert("argument".into(), [argument].into());
            expected.insert("label".into(), [label].into());
        }
        assert_eq!(impact.by_kind, expected, "{action}");
    }
    Ok(())
}

#[test]
fn input_corrections_always_use_source_version_authority() -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let original = archive.blob(b"original table", public)?.id;
    let evidence = archive
        .blob(b"comparison identifies a wrong row", public)?
        .id;
    let coverage = json!({"profile":"table-rows","selector":{"ranges":[[7,8]]}});
    let key = hex::encode(fixture_key(ISSUER).verifying_key().to_bytes());
    let claim = study.record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"tick","threshold":200}),
        vec![],
    )?;
    let ordinary_policy = json!({"keys":{"notice":[key]}});
    let policy = put(
        &archive,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        ordinary_policy.clone(),
        vec![],
    )?;
    let mut query = study.query(
        claim,
        policy,
        study.use_source(original, &coverage),
        220,
        vec![],
    )?;
    let notice = study.record(
        Kind::Notice,
        json!({"action":"correct-input","reason":"checked input revision","coverage":coverage}),
        vec![
            link("source-version", original),
            link("evidence", evidence),
            link("target", query.arguments[0]),
        ],
    )?;
    sign(&archive, notice, SCOPE, "notice", ISSUER)?;
    let signature = sign(&archive, notice, SCOPE, "input-correction", ISSUER)?;
    for (input_keys, expected) in [
        (None, Standing::Supported),
        (Some(json!({})), Standing::Supported),
        (
            Some(json!({SCOPE:{(original.to_string()):[key]}})),
            Standing::Unresolved,
        ),
    ] {
        let mut policy = ordinary_policy.clone();
        if let Some(input_keys) = input_keys {
            policy["input_correction_keys"] = input_keys;
        }
        query.policy = put(
            &archive,
            Kind::Policy,
            SUBJECT,
            "research-policy",
            policy,
            vec![],
        )?;
        let head = archive.snapshot("recipient input correction policy", Default::default())?;
        let receipt = assess(&archive, &head, &query)?;
        let mut peer = Archive::memory()?;
        peer.import_trusted_bundle(&archive.export(&head, "read")?)?;
        let expected_authority = (expected == Standing::Unresolved).then_some(signature);
        for db in [&archive, &peer] {
            let impact = db.impact_head(head.id()?, notice, query.budget, Some(query.policy))?;
            assert_eq!(impact.correction_authority, expected_authority);
        }
        assert!(receipt.horizon_complete && receipt.visible_notices.contains(&notice));
        assert_eq!(receipt.result, Some(expected));
        assert_eq!(
            receipt.applicable_notices.contains(&notice),
            expected == Standing::Unresolved
        );
        assert!(
            !receipt
                .checks
                .iter()
                .any(|check| check.test == "scoped notice")
        );
    }
    Ok(())
}

#[test]
fn profiles_share_correction_gates_and_preserve_historical_replay() -> Result<()> {
    let rows = |ranges| json!({"profile":"table-rows","selector":{"ranges":ranges,"columns":["Tot_Srvcs"]}});
    let ticks = |start, end, basis| {
        json!({
            "profile":"instrument-time",
            "selector":{"start":start,"end":end,"mode":"axial","time_basis":basis}
        })
    };
    for (changed, affected, outside, unknown) in [
        (
            rows(json!([[5775541, 5775542]])),
            rows(json!([[10, 15], [5775540, 5775543]])),
            rows(json!([[10, 15], [5775542, 5775544]])),
            rows(json!([[5775544, 5775542]])),
        ),
        (
            ticks(10, 20, "sample-clock-1"),
            ticks(9, 11, "sample-clock-1"),
            ticks(20, 30, "sample-clock-1"),
            ticks(20, 30, "unrelated-clock"),
        ),
    ] {
        run_profile(&changed, &affected, &outside, &unknown)?;
    }
    Ok(())
}

fn run_profile(changed: &Value, affected: &Value, outside: &Value, unknown: &Value) -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let old = archive.blob(b"immutable original series", public)?.id;
    let new = archive.blob(b"immutable revised series", public)?.id;
    let evidence = archive
        .blob(b"comparison identifies one erroneous value", public)?
        .id;
    let absent_evidence = Id::blob(b"missing evidence");
    let procedure = archive
        .blob(
            b"recompute selected raw input against the same threshold",
            public,
        )?
        .id;
    let key = hex::encode(fixture_key(ISSUER).verifying_key().to_bytes());
    let policy = put(
        &archive,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        json!({"keys":{"data-origin":[key]},"input_correction_keys":{SCOPE:{(old.to_string()):[key]}}}),
        vec![],
    )?;
    let claim = study.record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"tick","threshold":200}),
        vec![],
    )?;
    let affected_query =
        study.query(claim, policy, study.use_source(old, affected), 220, vec![])?;
    let outside_query = study.query(claim, policy, study.use_source(old, outside), 250, vec![])?;
    let coarse_query = study.query(claim, policy, link("dataset", old), 220, vec![])?;
    let unknown_query = study.query(claim, policy, study.use_source(old, unknown), 250, vec![])?;
    let original = archive.snapshot("as originally assessed", Default::default())?;
    let original_id = original.id()?;
    let original_receipt = assess(&archive, &original, &affected_query)?;
    assert_eq!(original_receipt.result, Some(Standing::Supported));
    let historical = deposit_receipt(&archive, &original, &affected_query, &original_receipt)?;
    let before = archive.snapshot("original receipt", [original_id].into())?;
    let label = archive.label(&before, historical, "synthetic", LabelSelector::Claim)?;
    let derived = study.record(
        Kind::Derivation,
        json!({"operation":"downstream review"}),
        vec![link("assessment", historical)],
    )?;
    let coarse_derived = study.record(
        Kind::Derivation,
        json!({"operation":"downstream review"}),
        vec![link("argument", coarse_query.arguments[0])],
    )?;
    let (unauthorized, _) = study.notice(old, changed, evidence, 11)?;
    let (wrong_source, _) = study.notice(new, changed, evidence, ISSUER)?;
    let untrusted = archive.snapshot("untrusted reports", [before.id()?].into())?;
    for notice in [unauthorized, wrong_source] {
        let result = assess(&archive, &untrusted, &affected_query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        assert!(!result.applicable_notices.contains(&notice));
        assert_eq!(
            archive
                .impact_with_policy(&untrusted, notice, 1000, Some(policy))?
                .correction_authority,
            None
        );
    }

    let (missing, _) = study.notice(old, changed, absent_evidence, ISSUER)?;
    let missing_head =
        archive.snapshot("unavailable correction evidence", [untrusted.id()?].into())?;
    let result = assess(&archive, &missing_head, &outside_query)?;
    assert_eq!(result.result, Some(Standing::Unresolved));
    assert!(
        result
            .checks
            .iter()
            .any(|c| c.status == Status::Unknown && c.inputs.contains(&missing))
    );
    // Exclude the incomplete candidate from the complete correction branch.
    let (admitted, authority) = study.notice(old, changed, evidence, ISSUER)?;
    let amended_head = archive.selected_snapshot(
        "admitted correction",
        [untrusted.id()?].into(),
        [
            admitted,
            authority,
            policy,
            derived,
            coarse_derived,
            outside_query.arguments[0],
            unknown_query.arguments[0],
            label,
        ]
        .into_iter()
        .chain(original.objects.iter().copied())
        .collect(),
    )?;
    assert!(!amended_head.objects.contains(&missing));
    let impact = archive.impact_with_policy(&amended_head, admitted, 1000, Some(policy))?;
    assert_eq!(
        archive.impact_head(amended_head.id()?, admitted, 1000, Some(policy))?,
        impact
    );
    assert!(impact.frontier.is_empty());
    assert_eq!(impact.correction_authority, Some(authority));
    assert_eq!(impact.by_kind["assessment"], [historical].into());
    assert_eq!(
        impact.outside_scope["argument"],
        [outside_query.arguments[0]].into()
    );
    assert_eq!(impact.by_kind["derivation"], [derived].into());
    assert_eq!(
        impact.by_kind["argument"],
        [affected_query.arguments[0]].into()
    );
    assert_eq!(
        impact.needs_reassessment["derivation"],
        [coarse_derived].into()
    );
    assert_eq!(
        impact.needs_reassessment["argument"],
        [coarse_query.arguments[0], unknown_query.arguments[0]].into()
    );
    for (query, status, standing) in [
        (&affected_query, Status::Pass, Standing::Unresolved),
        (&outside_query, Status::NotApplicable, Standing::Supported),
        (&coarse_query, Status::Unknown, Standing::Unresolved),
        (&unknown_query, Status::Unknown, Standing::Unresolved),
    ] {
        let mut query = query.clone();
        query.required_notices = vec![admitted];
        let receipt = assess(&archive, &amended_head, &query)?;
        assert_eq!(
            receipt.result,
            Some(standing),
            "{:?}",
            receipt.obligations()
        );
        assert!(
            receipt
                .checks
                .iter()
                .any(|c| c.status == status && c.inputs.contains(&authority))
        );
    }
    let exact_old = archive.head(original_id)?;
    let replayed = assess(&archive, &exact_old, &affected_query)?;
    assert_eq!(
        serde_json::to_value(&replayed)?,
        serde_json::to_value(&original_receipt)?
    );
    assert_eq!(
        deposit_receipt(&archive, &exact_old, &affected_query, &replayed)?,
        historical
    );
    let mut training = TrainingRequest {
        feature_cutoff: original_id,
        label_head: amended_head.id()?,
        policy,
        standing: LabelStanding::Current,
        forecast_plan: None,
        project: None,
        examples: vec![Example {
            features: vec![procedure],
            label,
            partition: "train".into(),
        }],
        independent_roles: Default::default(),
        binary: true,
    };
    let current = archive.training_manifest(&training)?;
    assert_eq!(
        current.rows[0].rejection.as_ref().map(|r| r.code),
        Some(RejectionCode::ReassessmentRequired)
    );
    training.standing = LabelStanding::Historical;
    assert_eq!(
        archive
            .training_manifest(&training)?
            .included()
            .collect::<Vec<_>>(),
        [label]
    );

    let revised = study.query(
        claim,
        policy,
        study.use_source(new, affected),
        190,
        vec![
            link("previous-result", historical),
            link("correction", admitted),
            link("procedure", procedure),
        ],
    )?;
    let revised_head = archive.selected_snapshot(
        "recomputed source",
        [amended_head.id()?].into(),
        [revised.arguments[0], policy, authority].into(),
    )?;
    let revised_receipt = assess(&archive, &revised_head, &revised)?;
    assert_eq!(revised_receipt.result, Some(Standing::Refuted));
    assert!(
        [new, historical, admitted, procedure]
            .iter()
            .all(|id| revised_receipt.dependencies.contains(id))
    );
    let revised_id = deposit_receipt(&archive, &revised_head, &revised, &revised_receipt)?;
    assert_ne!(revised_id, historical);
    Ok(())
}

fn unrelated_raw_reading_setup() -> Result<(Archive, Query, Id, Id, Id, Value)> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let old = archive.blob(b"original version of source A", public)?.id;
    let unrelated = archive
        .blob(b"unrelated provenance blob for raw reading B", public)?
        .id;
    let evidence = archive.blob(b"source A comparison", public)?.id;
    let key = hex::encode(fixture_key(ISSUER).verifying_key().to_bytes());
    let policy = put(
        &archive,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        json!({"keys":{"data-origin":[key]},"input_correction_keys":{SCOPE:{(old.to_string()):[key]}}}),
        vec![],
    )?;
    let claim = study.record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"tick","threshold":200}),
        vec![],
    )?;
    let query = study.query(claim, policy, link("dataset", unrelated), 220, vec![])?;
    let coverage = json!({"profile":"table-rows","selector":{"ranges":[[1,2]]}});
    Ok((archive, query, old, unrelated, evidence, coverage))
}

#[test]
fn malformed_authorized_notice_cannot_block_unrelated_assessment() -> Result<()> {
    let (archive, query, old, unrelated, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let dependent = study.query(
        query.target,
        query.policy,
        study.use_source(old, &coverage),
        220,
        vec![],
    )?;
    let before = archive.snapshot("original", Default::default())?;
    for candidate in [&query, &dependent] {
        assert_eq!(
            assess(&archive, &before, candidate)?.result,
            Some(Standing::Supported)
        );
    }
    let notice = study.record(
        Kind::Notice,
        json!({"action":"correct-input","reason":"checked input revision","coverage":coverage}),
        vec![
            link("source-version", old),
            link("evidence", evidence),
            link("calibration", unrelated),
        ],
    )?;
    sign(&archive, notice, SCOPE, "input-correction", ISSUER)?;
    let after = archive.snapshot("after malformed correction", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    assert!(result.horizon_complete && result.frontier.is_empty());
    let impact = archive.impact_with_policy(&after, notice, 1000, Some(query.policy))?;
    assert!(impact.by_kind.is_empty());
    assert_eq!(
        impact.needs_reassessment["argument"],
        [dependent.arguments[0]].into()
    );
    let result = assess(&archive, &after, &dependent)?;
    assert_eq!(result.result, Some(Standing::Unresolved));
    assert!(result.checks.iter().any(|check| {
        check.test == "input correction applicability"
            && check.status == Status::Unknown
            && check.inputs.contains(&notice)
    }));
    Ok(())
}

#[test]
fn unrelated_valid_notice_does_not_require_raw_provenance() -> Result<()> {
    let (archive, query, old, unrelated, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    archive.withdraw(unrelated)?;
    let before = archive.snapshot("after provenance withdrawal", Default::default())?;
    assert_eq!(
        assess(&archive, &before, &query)?.result,
        Some(Standing::Supported)
    );
    study.notice(old, &coverage, evidence, ISSUER)?;
    let after = archive.snapshot("after unrelated correction", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    Ok(())
}

#[test]
fn missing_provenance_record_keeps_possible_correction_exposure_open() -> Result<()> {
    let (archive, query, old, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let derivation = study.record(
        Kind::Derivation,
        json!({"method":"calculated a summary"}),
        vec![study.use_source(old, &coverage)],
    )?;
    let query = study.query(
        query.target,
        query.policy,
        link("dataset", derivation),
        220,
        vec![],
    )?;
    let before = archive.snapshot(
        "raw value without its provenance record",
        Default::default(),
    )?;
    let mut members = before.objects.clone();
    assert!(members.remove(&derivation));
    let before = archive.seal_members(&before.source, before.parents.clone(), members)?;
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Supported));

    let (notice, _) = study.notice(old, &coverage, evidence, ISSUER)?;
    let after = archive.snapshot("after input correction", [archive.save(&before)?].into())?;
    let mut members = after.objects.clone();
    assert!(members.remove(&derivation));
    let after = archive.seal_members(&after.source, after.parents.clone(), members)?;
    let current = assess(&archive, &after, &query)?;
    assert_eq!(current.result, Some(Standing::Unresolved));
    assert!(current.frontier.contains(&derivation));
    assert!(current.checks.iter().any(|check| {
        check.test == "input correction applicability"
            && check.status == Status::Unknown
            && check.inputs.contains(&notice)
    }));
    Ok(())
}

#[test]
fn unrelated_payloads_do_not_spend_the_notice_and_impact_record_budget() -> Result<()> {
    let (archive, mut query, source, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let used = json!({"profile":"table-rows","selector":{"ranges":[[4,5]]}});
    query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &used),
        220,
        vec![],
    )?;
    let (notice, signature) = study.notice(source, &coverage, evidence, ISSUER)?;
    query.required_notices.push(notice);
    let original = archive.snapshot("assessment inputs", Default::default())?;
    query.budget = original.objects.iter().filter(|id| id.is_record()).count();

    let verify = |snapshot, query: &Query| -> Result<()> {
        let receipt = assess(&archive, snapshot, query)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        let impact =
            archive.impact_with_policy(snapshot, notice, query.budget, Some(query.policy))?;
        assert_eq!(impact.correction_authority, Some(signature));
        assert!(impact.frontier.is_empty());
        assert!(impact.outside_scope["argument"].contains(&query.arguments[0]));
        let graph = archive.argument_graph(snapshot, query.target, "read", query.budget, 48)?;
        assert_eq!(graph["unsearched"], json!([]));
        Ok(())
    };
    verify(&original, &query)?;
    let payload: Vec<_> = (0u16..256).flat_map(u16::to_be_bytes).collect();
    archive.capture(
        payload.as_slice(),
        "application/octet-stream",
        2,
        Id::blob(PUBLIC),
    )?;
    let larger = archive.snapshot("with separate dataset", [original.id()?].into())?;
    query.budget += 1; // The payload descriptor is itself a record.
    verify(&larger, &query)?;

    query.budget -= 1;
    let limited = assess(&archive, &larger, &query)?;
    assert_eq!(limited.result, Some(Standing::Unresolved));
    assert!(!limited.horizon_complete);
    assert_eq!(limited.frontier.len(), 1);
    assert!(limited.frontier.iter().all(|id| id.is_record()));
    let next = *limited.frontier.first().unwrap();
    let impact = archive.impact_with_policy(&larger, notice, query.budget, Some(query.policy))?;
    assert_eq!(impact.snapshot, larger.id()?);
    assert_eq!(impact.unscanned.unwrap().next, next);
    // The final record also occurs as an explicit dependency of a scanned record.
    assert_eq!(impact.frontier, [next].into());
    assert!(impact.outside_scope.is_empty());
    assert!(impact.correction_authority.is_none());

    let page =
        archive.argument_graph_page(&larger, query.target, "read", query.budget, 48, None)?;
    assert_eq!(page["unsearched"], json!([]));
    assert_eq!(page["unscanned"]["next"], json!(next));
    let after = serde_json::from_value(page["unscanned"]["after"].clone())?;
    let rest = archive.argument_graph_page(&larger, query.target, "read", 1, 48, Some(after))?;
    assert_eq!(rest["unsearched"], json!([]));
    assert!(rest["unscanned"].is_null());
    let graph = archive.argument_graph(&larger, query.target, "read", query.budget, 48)?;
    assert_eq!(graph, page);
    Ok(())
}

#[test]
fn indexed_input_review_stays_inside_the_candidate_budget() -> Result<()> {
    let a = Archive::memory()?;
    let study = Study { archive: &a };
    let version = a.blob(b"input version", Id::blob(PUBLIC))?.id;
    let evidence = a.blob(b"source revision", Id::blob(PUBLIC))?.id;
    let scope = json!({"profile":"table-rows","selector":{"ranges":[[1,3]],"columns":["x"]}});
    let read = study.record(
        Kind::Occurrence,
        json!({}),
        vec![study.use_source(version, &scope)],
    )?;
    let (notice, _) = study.notice(version, &scope, evidence, ISSUER)?;
    for n in 0..100 {
        study.record(Kind::Claim, json!({"independent":n}), vec![])?;
    }
    let s = a.snapshot("bounded routing", Default::default())?;
    let mut offline = Archive::memory()?;
    offline.import_trusted_bundle(&a.export(&s, "read")?)?;
    assert!(offline.custody_head(s.id()?).is_err());
    let expected = offline.impact(&s, notice, 1000)?;
    assert!(expected.by_kind["occurrence"].contains(&read));
    for budget in [0, 1, 16, 1000] {
        assert_eq!(
            offline.impact_head(s.id()?, notice, budget, None)?,
            offline.impact(&s, notice, budget)?
        );
    }
    let routed = a.impact_head(s.id()?, notice, 16, None)?;
    assert_eq!(routed, expected);
    assert_eq!(routed, a.impact(&s, notice, 16)?);
    assert!(offline.impact(&s, notice, 16)?.unscanned.is_some());
    Ok(())
}

#[test]
fn compact_explanation_pages_can_match_notices_to_other_pages_dependencies() -> Result<()> {
    use std::collections::{BTreeMap, BTreeSet};
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let claim = a.blob(b"claim", public)?.id;
    let premise = a.blob(b"premise", public)?.id;
    let unrelated = a.blob(b"unrelated", public)?.id;
    let first = Study { archive: &a };
    first.record(
        Kind::Argument,
        json!({}),
        vec![link("claim", claim), link("premise", premise)],
    )?;
    for n in 0..7 {
        first.record(Kind::Occurrence, json!({"index": n}), vec![])?;
    }
    let second = Study { archive: &a };
    let notice = second.record(Kind::Notice, json!({}), vec![link("target", premise)])?;
    second.record(Kind::Notice, json!({}), vec![link("target", unrelated)])?;
    let snapshot = a.snapshot("study", Default::default())?;
    let full = a.argument_graph(&snapshot, claim, "read", 100, 48)?;
    assert_eq!(full["candidate_notices"], json!([notice]));
    let mut visited = BTreeSet::<Id>::new();
    let mut links = BTreeMap::<Id, BTreeSet<Id>>::new();
    let mut after = None;
    loop {
        let page = a.argument_graph_page(&snapshot, claim, "read", 8, 48, after)?;
        visited.extend(serde_json::from_value::<Vec<Id>>(
            page["dependencies"]["visited"].clone(),
        )?);
        links.extend(serde_json::from_value::<BTreeMap<Id, BTreeSet<Id>>>(
            page["notice_targets"].clone(),
        )?);
        if page["unscanned"].is_null() {
            break;
        }
        after = serde_json::from_value(page["unscanned"]["after"].clone())?;
    }
    let matches: Vec<_> = links
        .iter()
        .filter(|(_, targets)| !targets.is_disjoint(&visited))
        .map(|(id, _)| id)
        .collect();
    assert_eq!(json!(matches), full["candidate_notices"]);
    Ok(())
}

#[test]
fn partial_exchange_separates_notice_coverage_from_a_missing_reading() -> Result<()> {
    let (author, mut query, source, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &author };
    let issuer = fixture_key(ISSUER);
    let key = hex::encode(issuer.verifying_key().to_bytes());
    let policy = author.read(
        &author.snapshot("initial policy", Default::default())?,
        query.policy,
        "read",
    )?;
    let original_policy = query.policy;
    let mut opted_in = policy;
    opted_in.fields.get_mut("keys").unwrap()["notice-search-exclusion"] = json!([key]);
    query.policy = author.document(&opted_in, Id::blob(PUBLIC))?;

    let outside = json!({"profile":"table-rows","selector":{"ranges":[[4,5]]}});
    let outside_query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &outside),
        220,
        vec![],
    )?;
    let affected_query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &coverage),
        220,
        vec![],
    )?;
    let (notice, correction_signature) = study.notice(source, &coverage, evidence, ISSUER)?;
    let new_source = author.blob(b"revised source version", Id::blob(PUBLIC))?.id;
    let replacement = study.query(
        query.target,
        query.policy,
        study.use_source(new_source, &coverage),
        170,
        vec![link("correction", notice)],
    )?;
    let initial = author.snapshot("inputs with replacement", Default::default())?;
    let omitted = author
        .read(&initial, replacement.arguments[0], "read")?
        .one("reading")?;
    let coverage_signature = author.certify_notice_search_exclusion(&initial, omitted, &issuer)?;
    assert!(
        author
            .certify_notice_search_exclusion(&initial, notice, &issuer)
            .is_err()
    );

    let forged_notice_class = sign(
        &author,
        notice,
        "notice-coverage",
        "notice-search-exclusion",
        ISSUER,
    )?;
    let contradiction = author.snapshot("correction and classification", [initial.id()?].into())?;
    assert!(
        author
            .verify_notice_search_exclusion(
                &contradiction,
                notice,
                forged_notice_class,
                &[key.parse()?].into()
            )
            .is_err()
    );
    let mut roots = initial.objects.clone();
    roots.insert(coverage_signature);
    let revised = author.selected_snapshot(
        "verified correction and classification",
        [initial.id()?].into(),
        roots,
    )?;
    let bundle = serde_json::to_value(author.export(&revised, "read")?)?;
    let receive = |omissions: &[Id]| -> Result<Archive> {
        let mut content = bundle.clone();
        content["packets"]
            .as_array_mut()
            .unwrap()
            .retain(|packet| !omissions.iter().any(|id| packet["id"] == json!(id)));
        let mut receiver = Archive::memory()?;
        receiver.import_trusted_bundle(&serde_json::from_value(content)?)?;
        Ok(receiver)
    };
    let receiver = receive(&[omitted])?;
    let pinned = receiver.head(revised.id()?)?;
    receiver.verify_notice_search_exclusion(
        &pinned,
        omitted,
        coverage_signature,
        &[key.parse()?].into(),
    )?;

    let mut affected = affected_query;
    for &id in replacement.arguments.iter() {
        affected.arguments.push(id)?;
    }
    let (receipt, reasons) = assess_with_coverage(&receiver, &pinned, &affected)?;
    assert!(reasons.unavailable_record.is_empty());
    assert_eq!(reasons.unavailable_input, [omitted].into());
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(receipt.horizon_complete);
    assert_eq!(receipt.frontier, [omitted].into());
    assert!(
        receipt
            .checks
            .iter()
            .any(|check| check.test == "argument evidence")
    );
    assert!(
        receipt
            .checks
            .iter()
            .any(|check| check.test == "input correction authority"
                && check.status == Status::Pass
                && check.inputs.contains(&correction_signature))
    );

    let (receipt, reasons) = assess_with_coverage(&receiver, &pinned, &outside_query)?;
    assert_eq!(reasons, Default::default());
    assert_eq!(receipt.result, Some(Standing::Supported));
    assert!(receipt.horizon_complete && receipt.frontier.is_empty());
    let search = receipt.notice_search.as_ref().unwrap();
    assert!(search.complete);
    assert_eq!(
        search.classified_records,
        Some([(omitted, coverage_signature)].into())
    );
    assert!(search.unresolved_records.is_empty());
    assert!(receipt.dependencies.contains(&coverage_signature));
    assert!(
        receipt
            .checks
            .iter()
            .any(|check| check.test == "input correction applicability"
                && check.status == Status::NotApplicable
                && check.inputs.contains(&notice))
    );
    let receipt_id = deposit_receipt(&receiver, &pinned, &outside_query, &receipt)?;
    assert!(receiver.replay_local_assessment(receipt_id)?.matches);
    let publication = receiver.snapshot("partial evidence", [pinned.id()?].into())?;
    let envelope = receiver.resolve(&publication, receipt_id, "read")?;
    assert_eq!(
        naome_protocol::wire::Record::decode(&envelope)?.access,
        Id::blob(naome_protocol::profile::READ_ONLY)
    );
    assert!(receiver.resolve(&publication, receipt_id, "train").is_err());

    let mut untrusted = outside_query.clone();
    untrusted.policy = original_policy;
    for value in [
        assess(&receiver, &pinned, &untrusted)?,
        assess(
            &receive(&[omitted, coverage_signature])?,
            &pinned,
            &outside_query,
        )?,
    ] {
        assert_eq!(value.result, Some(Standing::Unresolved));
        assert!(!value.horizon_complete);
        assert!(value.frontier.contains(&omitted));
    }

    let mut bounded = outside_query.clone();
    bounded.budget = 1;
    let over_budget = assess(&receiver, &pinned, &bounded)?;
    assert_eq!(over_budget.result, Some(Standing::Unresolved));
    assert!(!over_budget.notice_search.unwrap().complete);

    let (missing_notice, reasons) =
        assess_with_coverage(&receive(&[omitted, notice])?, &pinned, &outside_query)?;
    assert_eq!(reasons.unavailable_record, [notice].into());
    assert_eq!(missing_notice.result, Some(Standing::Unresolved));
    let search = missing_notice.notice_search.unwrap();
    assert!(!search.complete && search.unresolved_records.contains(&notice));
    assert_eq!(
        search.classified_records.as_ref().unwrap().get(&omitted),
        Some(&coverage_signature)
    );

    let impact = receiver.impact_with_policy(
        &pinned,
        notice,
        outside_query.budget,
        Some(outside_query.policy),
    )?;
    assert_eq!(impact.correction_authority, Some(correction_signature));
    assert!(impact.frontier.contains(&omitted));
    Ok(())
}

#[test]
fn exchanged_selectors_require_a_readable_definition_and_a_known_comparison() -> Result<()> {
    use naome_protocol::profile::{INSTRUMENT_TIME, TABLE_ROWS};
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let source = archive.blob(b"source edition", public)?.id;
    let evidence = archive.blob(b"publisher amendment", public)?.id;
    let rows = archive.blob(TABLE_ROWS, public)?.id;
    let time = archive.blob(INSTRUMENT_TIME, public)?.id;
    let folio = archive
        .blob(
            b"Folio and column coordinates in the critical edition.",
            public,
        )?
        .id;
    let range = |start, end| json!({"ranges":[[start,end]]});
    let interval = |basis| json!({"time_basis":basis,"mode":"manuscript scan","start":1,"end":3});
    let citation = |definition: Id, selector: Value, binding: Option<Id>| {
        let scope = json!({"profile":definition,"selector":selector});
        let source_edge = study.use_source(source, &scope);
        let inputs = std::iter::once(source_edge)
            .chain(binding.map(|id| link("selector-profile", id)))
            .collect();
        study.record(Kind::Occurrence, json!({}), inputs)
    };
    let amendment = |definition: Id, selector: Value, binding: Option<Id>| {
        let scope = json!({"profile":definition,"selector":selector});
        let mut inputs = vec![link("source-version", source), link("evidence", evidence)];
        inputs.extend(binding.map(|id| link("selector-profile", id)));
        study.record(
            Kind::Notice,
            json!({"action":"correct-input","coverage":scope}),
            inputs,
        )
    };
    let row = citation(rows, range(1, 3), Some(rows))?;
    let disjoint = citation(rows, range(3, 4), Some(rows))?;
    let unbound = citation(rows, range(3, 4), None)?;
    let misbound = citation(rows, range(3, 4), Some(folio))?;
    let local = citation(time, interval("local clock"), Some(time))?;
    let other = citation(time, interval("other clock"), Some(time))?;
    let custom = citation(folio, json!({"recto":"β","column":"II"}), Some(folio))?;
    let row_notice = amendment(rows, range(1, 3), Some(rows))?;
    let time_notice = amendment(time, interval("local clock"), Some(time))?;
    let custom_notice = amendment(folio, json!({"recto":"β","column":"II"}), Some(folio))?;
    let misbound_notice = amendment(rows, range(1, 3), Some(folio))?;
    let head = archive.selected_snapshot(
        "critical edition",
        Default::default(),
        [
            row,
            disjoint,
            unbound,
            misbound,
            local,
            other,
            custom,
            row_notice,
            time_notice,
            custom_notice,
            misbound_notice,
        ]
        .into(),
    )?;
    let mut receiver = Archive::memory()?;
    receiver.import_trusted_bundle(&archive.export(&head, "read")?)?;
    assert_eq!(
        receiver.resolve(&head, folio, "read")?,
        b"Folio and column coordinates in the critical edition."
    );
    for db in [&archive, &receiver] {
        let impact = db.impact(&head, row_notice, 1000)?;
        assert_eq!(impact.by_kind["occurrence"], [row].into());
        assert_eq!(impact.outside_scope["occurrence"], [disjoint].into());
        assert_eq!(
            impact.needs_reassessment["occurrence"],
            [unbound, misbound, local, other, custom].into()
        );
        let impact = db.impact(&head, time_notice, 1000)?;
        assert_eq!(impact.by_kind["occurrence"], [local].into());
        assert!(impact.needs_reassessment["occurrence"].contains(&other));
        for notice in [custom_notice, misbound_notice] {
            let impact = db.impact(&head, notice, 1000)?;
            assert!(impact.by_kind.is_empty() && impact.outside_scope.is_empty());
            assert_eq!(impact.needs_reassessment["occurrence"].len(), 7);
        }
    }

    receiver.withdraw(rows)?;
    let impact = receiver.impact(&head, row_notice, 1000)?;
    assert!(impact.by_kind.is_empty() && impact.outside_scope.is_empty());
    assert!(impact.needs_reassessment["occurrence"].contains(&disjoint));
    Ok(())
}

#[test]
fn mapped_and_derived_sources_have_the_same_correction_impact_as_reassessment() -> Result<()> {
    let db = Archive::memory()?;
    let study = Study { archive: &db };
    let public = Id::blob(PUBLIC);
    let table = db
        .blob(b"North inlet station offsets: 120, 170", public)?
        .id;
    let erratum = db
        .blob(
            b"The first station belongs to the neighboring inlet.",
            public,
        )?
        .id;
    let row = |n| json!({"profile":"table-rows","selector":{"ranges":[[n,n+1]]}});
    let key = hex::encode(fixture_key(ISSUER).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        SUBJECT,
        "research-policy",
        json!({"keys":{"notice":[key]},"input_correction_keys":{SCOPE:{(table.to_string()):[key]}}}),
        vec![],
    )?;
    let claim = study.record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"tick","threshold":100}),
        vec![],
    )?;
    let count = study.record(
        Kind::Claim,
        json!({"predicate":"sample-reports","count":1}),
        vec![],
    )?;
    let mut cases = Vec::new();
    for kind in [Kind::Mapping, Kind::Derivation] {
        for n in [0, 1] {
            let transform = study.record(
                kind,
                json!({"transform":"historical chart station to surveyed transect"}),
                vec![study.use_source(table, &row(n))],
            )?;
            let q = study.query(
                claim,
                policy,
                link("source-input", transform),
                [120, 170][n],
                vec![],
            )?;
            // Counting surveyed stations depends on the mapped station identity.
            let station = study.record(
                Kind::Occurrence,
                json!({"population":SUBJECT,"respondent":"North inlet"}),
                vec![link("source-input", transform)],
            )?;
            let count_arg = study.record(
                Kind::Argument,
                json!({"method":"sample-description"}),
                vec![link("claim", count), link("response", station)],
            )?;
            let count_query = Query {
                target: count,
                arguments: count_arg.into(),
                ..q.clone()
            };
            cases.push((n, transform, q, count_query));
        }
    }
    let original = db.snapshot("original chart", Default::default())?;
    let (notice, signature) = study.notice(table, &row(0), erratum, ISSUER)?;
    let after = db.snapshot("corrected chart", [original.id()?].into())?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&db.export(&after, "read")?)?;
    let impact = peer.impact_with_policy(&after, notice, 1000, Some(policy))?;
    assert_eq!(impact.correction_authority, Some(signature));
    assert!(impact.frontier.is_empty());
    // Withdrawing the whole source also follows mappings in the unscoped report.
    let withdrawal = study.record(
        Kind::Notice,
        json!({"action":"withdraw","reason":"chart withdrawn"}),
        vec![link("target", table)],
    )?;
    sign(&db, withdrawal, SCOPE, "notice", ISSUER)?;
    let withdrawn = db.snapshot("withdrawn chart", [after.id()?].into())?;
    peer.import_trusted_bundle(&db.export(&withdrawn, "read")?)?;
    let whole_table = peer.impact_with_policy(&withdrawn, withdrawal, 1000, Some(policy))?;
    for (n, transform, query, count_query) in cases {
        let arg = query.arguments[0];
        let reading = peer.read(&after, arg, "read")?.one("reading")?;
        assert_eq!(
            assess(&db, &original, &query)?.result,
            Some(Standing::Supported)
        );
        let reassessed = assess(&peer, &after, &query)?;
        assert_eq!(reassessed.applicable_notices.contains(&notice), n == 0);
        assert_eq!(
            reassessed.result,
            Some(if n == 0 {
                Standing::Unresolved
            } else {
                Standing::Supported
            })
        );
        assert_eq!(
            assess(&db, &original, &count_query)?.result,
            Some(Standing::Supported)
        );
        let withdrawn_count = assess(&peer, &withdrawn, &count_query)?;
        assert_eq!(withdrawn_count.result, Some(Standing::Unresolved));
        assert!(whole_table.by_kind["argument"].contains(&count_query.arguments[0]));
        if n == 1 {
            assert!(withdrawn_count.applicable_notices.contains(&withdrawal));
        }
        let class = if n == 0 {
            &impact.by_kind
        } else {
            &impact.outside_scope
        };
        for id in [transform, reading, arg] {
            assert!(
                class.values().any(|group| group.contains(&id)),
                "row {n}: {id}"
            );
        }
    }
    Ok(())
}
