use super::*;
use ed25519_dalek::SigningKey;
use naome_protocol::{
    profile::{PUBLIC, PublicKey, attest},
    review::{Case, RejectionCode, ReviewRequest, ReviewStanding},
    science::Permissions,
};

#[test]
fn a_contested_claim_can_teach_a_typed_result_only_with_its_checked_measurements() -> Result<()> {
    let access = Id::blob(PUBLIC);
    let mut study = Study::with_access(access)?;
    let qty = study.quantity()?;
    let old_source = study.db.blob(b"Retired scale declaration", access)?.id;
    let source = std::mem::replace(&mut study.source, old_source);
    let predecessor = study.unit(qty, [2, 1])?;
    study.source = source;
    let unit = study.define(
        json!({"type":"unit","symbol":"m","factor":[1,1]}),
        vec![link("quantity", qty), link("previous-version", predecessor)],
    )?;
    let rule = study.above(qty, unit, 5)?;
    let add = study.plus(qty)?;
    let seq = study.define(json!({"type":"sequence"}), vec![link("item-type", qty)])?;
    let aggregate = study.define(
        json!({
        "type":"method","parameters":["values","baseline"],"steps":[
            {"op":"input","name":"values"},{"op":"input","name":"baseline"},
            {"op":"at","sequence":0,"index":1},{"op":"subtract","left":2,"right":1}
        ]}),
        vec![
            named("parameter", "values", seq),
            named("parameter", "baseline", qty),
            link("result-type", qty),
        ],
    )?;
    let feature = study.put(
        Kind::Question,
        json!({"task":"estimate the difference"}),
        vec![],
    )?;
    let cutoff = study
        .db
        .deposit_manifest(&study.db.snapshot("features", Default::default())?)?;
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"above-threshold"}),
        vec![link("science-rule", rule)],
    )?;
    let key = SigningKey::from_bytes(&[7; 32]);
    let sign = |id, role| {
        study
            .db
            .document(&attest(id, SCOPE, role, "research-policy", &key)?, access)
    };
    let reading = |number| -> Result<_> {
        let metric = study.put(
            Kind::Derivation,
            json!({}),
            vec![
                link("method", add),
                named("input", "total", study.number(unit, number)?),
                named("input", "item", study.number(unit, 0)?),
            ],
        )?;
        let argument = study.put(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("claim", claim),
                link("science-rule", rule),
                named("input", "x", metric),
            ],
        )?;
        sign(argument, "data-origin")?;
        Ok((metric, argument))
    };
    let (low, a) = reading(2)?;
    let (high, b) = reading(9)?;
    let series = study.put(
        Kind::Derivation,
        json!({"fact":"derived"}),
        vec![named("measure", "a", low), named("measure", "b", high)],
    )?;
    let synthesis = |first| {
        study.put(
            Kind::Derivation,
            json!({"facts":{"baseline":["derived","a","reference"]}}),
            vec![
                link("method", aggregate),
                named("argument", "b", b),
                named("argument", "a", a),
                named("series", "values", series),
                named("measure", "reference", first),
            ],
        )
    };
    let register = |synthesis| -> Result<_> {
        let mut policy = Permissions {
            synthesis: Some(synthesis),
            ..Default::default()
        }
        .document("learner", &study.selected(Some(predecessor)))?;
        let trusted = PublicKey::from(key.verifying_key());
        policy.fields.insert(
            "keys".into(),
            json!({"data-origin":[trusted],"notice":[trusted]}),
        );
        study.db.document(&policy, access)
    };
    let selected = synthesis(low)?;
    let policy = register(selected)?;
    let wrong = register(synthesis(high)?)?;
    let query = |policy| budgeted_query(claim, policy, &[b, a], 10_000);
    let original = study.db.snapshot_id("paired evidence", [cutoff].into())?;
    let bad = checked(&study.db, original, &query(wrong)?, Standing::Contested)?;
    assert!(bad.synthesis.is_none());
    let (receipt, evidence) = study.db.assess_and_deposit(original, &query(policy)?)?;
    assert_eq!(evidence.result, Some(Standing::Contested));
    let analysis = evidence.synthesis.as_ref().unwrap();
    assert_eq!(analysis.series["values"], series);
    assert_eq!(analysis.facts["baseline"], low.to_string());
    assert_eq!(json!(analysis.calculation.value)["value"], json!([7, 1]));
    let mut reversed = query(policy)?;
    reversed.arguments.reverse();
    assert_eq!(
        checked(&study.db, original, &reversed, Standing::Contested)?.synthesis,
        evidence.synthesis
    );
    let horizon = study.db.snapshot("receipts", [original].into())?;
    study.db.verify_origin(&horizon, receipt, "synthetic")?;
    let mut forged = study.db.read(&horizon, receipt, "read")?;
    forged.fields.get_mut("original_transcript").unwrap()["synthesis"]["calculation"]["value"]["value"] =
        json!([8, 1]);
    let forged_id = study.db.document(&forged, access)?;
    let superseded = study.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"Incorrect scale in the previous edition."}),
        vec![link("target", predecessor)],
    )?;
    sign(superseded, "notice")?;
    // A feature can itself be a scientific definition. Challenge the old
    // definition in its own scope as well as in the measurement study.
    let domain = "science-definition/1";
    let withdrawal = study.db.document(
        &Document::new(
            Kind::Notice,
            "local term",
            domain,
            json!({"action":"withdraw","reason":"Wrong scale"}),
            vec![link("target", predecessor)],
        )?,
        access,
    )?;
    study.db.document(
        &attest(withdrawal, domain, "notice", "research-policy", &key)?,
        access,
    )?;
    let review = study.db.snapshot("review", [horizon.id()?].into())?;
    let row = |receipt| support::review_case(feature, receipt, "first");
    let request = support::review_request(
        cutoff,
        review.id()?,
        policy,
        vec![row(receipt), row(forged_id)],
    );
    let peer = Archive::memory()?;
    let head = peer.merge_head(&study.db, review.id()?)?;
    for db in [&peer, &study.db] {
        db.verify_origin(&db.head(head)?, receipt, "synthetic")?;
        let current = naome_protocol::evaluation::assess(db, &db.head(head)?, &query(policy)?)?;
        assert_eq!(current.synthesis, evidence.synthesis);
        assert!(!current.applicable_notices.contains(&superseded));
        let extraction = db.review_evidence(&request)?;
        assert_eq!(
            extraction
                .rows
                .iter()
                .filter(|row| row.rejection.is_none())
                .map(|row| row.receipt)
                .collect::<Vec<_>>(),
            [receipt],
            "{:?}",
            extraction.rows
        );
        assert_eq!(
            extraction.rows[1].rejection.as_ref().unwrap().code,
            RejectionCode::ReplayMismatch
        );
        let history = db.review_evidence(&ReviewRequest {
            independent_roles: ["previous-version".into()].into(),
            ..request.clone()
        })?;
        assert_eq!(
            history.rows[0].rejection.as_ref().unwrap().code,
            RejectionCode::MissingIndependenceAxis
        );
        let features = db.review_evidence(&ReviewRequest {
            cases: [vec![unit], vec![unit, predecessor], vec![predecessor, unit]]
                .into_iter()
                .map(|features| Case {
                    features,
                    ..row(receipt)
                })
                .collect(),
            ..request.clone()
        })?;
        assert!(features.rows[0].rejection.is_none(), "{:?}", features.rows);
        for result in &features.rows[1..] {
            assert_eq!(
                result.rejection.as_ref().unwrap().code,
                RejectionCode::ReassessmentRequired
            );
        }
    }
    // Lineage is still required for access and replay on both review paths.
    peer.withdraw(old_source)?;
    for standing in [ReviewStanding::Current, ReviewStanding::Historical] {
        let unavailable = peer.review_evidence(&ReviewRequest {
            standing,
            ..request.clone()
        })?;
        assert!(unavailable.rows[0].rejection.is_some());
    }
    let notice = study.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"Incorrect aggregation."}),
        vec![link("target", aggregate)],
    )?;
    sign(notice, "notice")?;
    let after = study.db.snapshot_id("withdrawn", [head].into())?;
    let current = study.db.review_evidence(&ReviewRequest {
        horizon: after,
        ..request.clone()
    })?;
    assert_eq!(
        current.rows[0].rejection.as_ref().unwrap().code,
        RejectionCode::ReassessmentRequired
    );
    let historical = study.db.review_evidence(&ReviewRequest {
        horizon: after,
        standing: ReviewStanding::Historical,
        ..request
    })?;
    assert_eq!(
        historical
            .rows
            .iter()
            .filter(|row| row.rejection.is_none())
            .map(|row| row.receipt)
            .collect::<Vec<_>>(),
        [receipt]
    );

    // Neither individual argument uses the aggregation method or series.
    // Their exact versions are active premises of the synthesis alone.
    let trusted = PublicKey::from(key.verifying_key());
    let mut revised = study.db.read(&horizon, policy, "read")?;
    revised.fields.insert(
        "input_correction_keys".into(),
        json!({
            SCOPE:{(aggregate.to_string()):[trusted],(series.to_string()):[trusted]}
        }),
    );
    let mut q = query(study.db.document(&revised, access)?)?;
    let mut corrections = std::collections::BTreeSet::new();
    for version in [aggregate, series] {
        let correction = study.put(
            Kind::Notice,
            json!({"action":"correct-input","reason":"The cited version omitted an observation."}),
            vec![link("source-version", version), link("evidence", high)],
        )?;
        sign(correction, "input-correction")?;
        corrections.insert(correction);
    }
    let corrected = study
        .db
        .snapshot_id("interpretation corrections", [after].into())?;
    let unrequired = study.db.assess_and_deposit_report(corrected, &q)?;
    let replay = study.db.replay_local_assessment(unrequired.id)?;
    assert!(replay.matches);
    assert_eq!(unrequired.coverage_reasons.unresolved_notice, corrections);
    assert_eq!(replay.coverage_reasons, unrequired.coverage_reasons);
    let observed = unrequired.receipt;
    assert_eq!(observed.result, Some(Standing::Contested));
    assert!(observed.synthesis.is_none());
    let mut reached = std::collections::BTreeSet::new();
    for check in observed
        .checks
        .iter()
        .filter(|c| c.test == "input correction applicability")
    {
        assert_eq!(check.status, naome_protocol::evaluation::Status::Unknown);
        assert_eq!(check.inputs.last(), Some(&selected));
        reached.insert(check.inputs[0]);
    }
    assert_eq!(reached, corrections);
    assert_eq!(observed.applicable_notices, [notice].into());
    q.required_notices = vec![notice];
    assert_eq!(
        checked(&study.db, corrected, &q, Standing::Contested)?,
        observed
    );
    q.required_notices.extend(&corrections);
    let report = study.db.assess_and_deposit_report(corrected, &q)?;
    assert!(!report.receipt.horizon_complete);
    assert_eq!(report.coverage_reasons.unresolved_notice, corrections);
    assert!(study.db.replay_local_assessment(report.id)?.matches);
    assert!(study.db.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn a_series_can_include_more_arguments_than_a_program_has_parameters() -> Result<()> {
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let rule = s.above(qty, unit, 20)?;
    let vocab = s.define(
        json!({"type":"datatype","constructors":{"supported":[],"refuted":[]}}),
        vec![],
    )?;
    let seq = s.define(json!({"type":"sequence"}), vec![link("item-type", vocab)])?;
    let count = s.define(
        json!({"type":"method","parameters":["votes"],"steps":[
            {"op":"input","name":"votes"},{"op":"length","sequence":0}
        ]}),
        vec![
            named("parameter", "votes", seq),
            named("result-kind", "1", qty),
            link("result-type", qty),
        ],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"above"}),
        vec![link("science-rule", rule)],
    )?;
    let votes = s.put(Kind::Derivation, json!({"fact":"standing"}), vec![])?;
    let mut links = vec![link("method", count), named("series", "votes", votes)];
    let mut arguments = vec![];
    for value in 1..=40 {
        let id = s.application(claim, rule, s.number(unit, value)?)?;
        links.push(named("argument", &format!("{value:02}"), id));
        arguments.push(id);
    }
    let aggregate = s.put(Kind::Derivation, json!({"facts":{}}), links)?;
    let policy = s.grants(Permissions {
        synthesis: Some(aggregate),
        ..Default::default()
    })?;
    let query = budgeted_query(claim, policy, &arguments, 10_000)?;
    let head = s.db.snapshot_id("series", Default::default())?;
    let result = checked(&s.db, head, &query, Standing::Contested)?;
    assert_eq!(
        json!(result.synthesis.unwrap().calculation.value)["value"],
        json!([40, 1])
    );
    Ok(())
}

#[test]
fn one_fact_series_can_supply_two_independently_typed_parameters() -> Result<()> {
    let mut study = Study::new()?;
    let n = study.count()?;
    let unit = study.unit(n, [1, 1])?;
    let rule = study.above(n, unit, 0)?;
    let yes = study.define(
        json!({"type":"datatype","constructors":{"supported":[]}}),
        vec![],
    )?;
    let either = study.define(
        json!({"type":"datatype","constructors":{"supported":[],"refuted":[]}}),
        vec![],
    )?;
    let left = study.define(json!({"type":"sequence"}), vec![link("item-type", yes)])?;
    let right = study.define(json!({"type":"sequence"}), vec![link("item-type", either)])?;
    let choose = study.define(
        json!({
            "type":"method","parameters":["positive","ordinary"],"requires":[4],
            "steps":[{"op":"input","name":"positive"},{"op":"input","name":"ordinary"},
                {"op":"length","sequence":1},{"op":"constant","value":[1,1]},
                {"op":"equal","left":2,"right":3},{"op":"at","sequence":0,"index":0}]
        }),
        vec![
            named("parameter", "positive", left),
            named("parameter", "ordinary", right),
            named("result-kind", "2", n),
            named("unit", "3", unit),
            link("result-type", yes),
        ],
    )?;
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"positive"}),
        vec![link("science-rule", rule)],
    )?;
    let argument = study.application(claim, rule, study.number(unit, 1)?)?;
    let series = study.put(Kind::Derivation, json!({"fact":"standing"}), vec![])?;
    let synthesis = study.put(
        Kind::Derivation,
        json!({"facts":{}}),
        vec![
            link("method", choose),
            named("argument", "only", argument),
            named("series", "positive", series),
            named("series", "ordinary", series),
        ],
    )?;
    let policy = study.grants(Permissions {
        synthesis: Some(synthesis),
        ..Default::default()
    })?;
    let head = study.db.snapshot_id("distinct types", Default::default())?;
    let query = assessment(claim, policy, &[argument])?;
    let receipt = checked(&study.db, head, &query, Standing::Supported)?;
    let result = receipt
        .synthesis
        .expect("the first sequence keeps its own item type");
    assert_eq!(json!(result.calculation.value)["schema"], json!(yes));
    Ok(())
}

#[test]
fn interpretations_type_check_undecided_auxiliary_inputs() -> Result<()> {
    use naome_protocol::science::{Judgment, Value as Computed};
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let add = s.binary("add", qty, qty, qty)?;
    let rule = s.above(qty, unit, 3)?;
    let x = s.number(unit, 2)?;
    let metric = s.derive(add, &[("a", x), ("b", x)])?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"tested"}),
        vec![link("science-rule", rule)],
    )?;
    let arg = s.application(claim, rule, metric)?;
    let wait = s.undecided(qty)?;
    let pending = s.derive(wait, &[("x", x)])?;
    let other = s.count()?;
    let other_unit = s.unit(other, [1, 1])?;
    let wrong = s.undecided(other)?;
    let mismatch = s.derive(wrong, &[("x", s.number(other_unit, 2)?)])?;
    let register = |extra| {
        let combined = s.put(
            Kind::Derivation,
            json!({"facts":{"a":["derived","trial","reading"]}}),
            vec![
                link("method", add),
                named("argument", "trial", arg),
                named("measure", "reading", metric),
                named("input", "b", extra),
            ],
        )?;
        s.grants(Permissions {
            synthesis: Some(combined),
            interpretations: vec![("total".into(), combined)],
            ..Default::default()
        })
    };
    let admitted = register(pending)?;
    let incompatible = register(mismatch)?;
    let complete = register(x)?;
    let head =
        s.db.snapshot_id("ordinary parameters", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    for db in [&s.db, &peer] {
        let assess = |p| {
            checked(
                db,
                head,
                &budgeted_query(claim, p, &[arg], 10000)?,
                Standing::Supported,
            )
        };
        let exact = assess(complete)?;
        assert_eq!(
            json!(exact.synthesis.unwrap().calculation.value)["value"],
            json!([6, 1])
        );
        assert!(exact.interpretations["total"].issued().is_some());
        let waiting = assess(admitted)?;
        let proof = waiting
            .synthesis
            .as_ref()
            .unwrap_or_else(|| panic!("{:?}", waiting.open_tasks));
        assert_eq!(proof.calculation.value, Computed::Unknown);
        assert_eq!(proof.calculation.derivations[&pending], Computed::Unknown);
        assert!(proof.calculation.sources.iter().any(|(id, _)| *id == x));
        assert!(matches!(
            waiting.interpretations.get("total"),
            Some(Judgment::Open { .. })
        ));
        assert!(
            waiting
                .open_tasks
                .keys()
                .any(|k| k.criterion.as_deref() == Some(Problem::JudgmentIncomplete.code()))
        );
        let wrong = assess(incompatible)?;
        assert!(wrong.synthesis.is_none());
        assert!(
            wrong
                .open_tasks
                .keys()
                .any(|k| k.criterion.as_deref() == Some(Problem::Incompatible.code()))
        );
    }
    Ok(())
}
