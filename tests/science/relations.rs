use super::*;
use naome_protocol::science::Permissions;

#[test]
fn one_relation_filters_navigation_binds_typed_data_and_tests_an_edge() -> Result<()> {
    let mut study = Study::new()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let pairs = study.unit(count, [2, 1])?;
    let condition = study.above(count, unit, 5)?;
    let relation = study.define(
        json!({
            "type":"relation", "role":"investigates", "meaning":"adequate-sample",
            "from":"occurrence","to":"question","arguments":[{"from_field":"value"}]
        }),
        vec![link("when", condition)],
    )?;
    let question = study.put(
        Kind::Question,
        json!({"question":"Which observations test this?"}),
        vec![],
    )?;
    let observe = study.define(
        json!({"type":"rule","predicate":"in-cohort","parameters":[],
        "steps":[{"op":"observe","test":"related","from":"sample","to":"topic"}]}),
        vec![named("relation", "0", relation)],
    )?;
    let sample = |value, typed| {
        let mut edges = vec![link("investigates", question)];
        if typed {
            edges.extend([
                named("relation-type", "investigates", relation),
                link("unit", unit),
                link("source-input", study.source),
            ]);
        }
        study.put(Kind::Occurrence, json!({"value":value}), edges)
    };
    let yes = sample(json!([6, 1]), true)?;
    let no = sample(json!([5, 1]), true)?;
    let preexisting = sample(json!([8, 1]), false)?;
    // The unit definition is reachable only through the observation. It is
    // deliberately absent from the comparison rule's dependencies.
    let measured = study.put(
        Kind::Occurrence,
        json!({"value":[3,1]}),
        vec![
            link("investigates", question),
            link("unit", pairs),
            link("source-input", study.source),
        ],
    )?;
    let unrelated = study.put(
        Kind::Plan,
        json!({"value":[9,1]}),
        vec![link("investigates", question)],
    )?;
    let policy = study.grants(Permissions {
        relations: vec![relation],
        ..Default::default()
    })?;
    let omitted = study.policy(Some(condition))?;
    let query = |id, selected| {
        study.bound_query(
            observe,
            json!({"predicate":"in-cohort"}),
            vec![link("sample", id), link("topic", question)],
            selected,
        )
    };
    let include = query(yes, policy)?;
    let converted = query(measured, policy)?;
    let exclude = query(no, policy)?;
    let not_admitted = query(yes, omitted)?;
    let strict = query(
        yes,
        study.grants(Permissions {
            require_execution: true,
            ..Default::default()
        })?,
    )?;
    let view = study.db.snapshot("directed links", Default::default())?;
    let head = view.id()?;
    let mut other = Archive::memory()?;
    other.import_trusted_bundle(&study.db.export(&view, "read")?)?;
    for db in [&study.db, &other] {
        let plain = db.question_at(Some(head), question, 1000)?;
        assert_eq!(plain.records.len(), 1);
        let selected = db.question_with_policy(Some(head), question, 1000, Some(policy))?;
        assert!(!selected.limited_coverage);
        assert_eq!(selected.relations.len(), 3);
        assert!(
            selected
                .relations
                .iter()
                .all(|edge| edge.definition == relation
                    && edge.to == question
                    && edge.meaning == "adequate-sample")
        );
        let visible = |id| selected.records.iter().any(|r| r.id == id);
        assert!(
            visible(yes)
                && visible(measured)
                && visible(preexisting)
                && !visible(no)
                && !visible(unrelated)
        );
        assert!(
            db.compute(head, policy, yes, None, 1000)?
                .definitions
                .contains(&condition)
        );
        rejects(
            db.compute(head, policy, no, None, 1000),
            Problem::Prerequisite,
        )?;
        checked(db, head, &include, Standing::Supported)?;
        checked(db, head, &converted, Standing::Supported)?;
        checked(db, head, &exclude, Standing::Refuted)?;
        unresolved(db, head, &not_admitted, Problem::Unadmitted(condition))?;
        // A structural test still cites records, so it cannot bypass an
        // execution requirement just by avoiding the typed input path.
        let report = checked(db, head, &strict, Standing::Unresolved)?;
        assert!(report.open_tasks.keys().any(|key| {
            key.code == "execution_proof_required" && key.argument == Some(strict.arguments[0])
        }));
    }
    sample(json!([0, 2]), false)?;
    let incomplete = study
        .db
        .snapshot_id("invalid quantity", Default::default())?;
    let view = study
        .db
        .question_with_policy(Some(incomplete), question, 1000, Some(policy))?;
    assert!(view.limited_coverage && view.relations.len() == 3);
    assert!(
        view.coverage_reasons
            .contains(&naome_protocol::evaluation::QuestionCoverageReason::RelationUnknown)
    );
    Ok(())
}

#[test]
fn independent_readings_of_the_same_role_and_linked_responses() -> Result<()> {
    let mut study = Study::new()?;
    let vocabulary = study.define(
        json!({"type":"vocabulary","terms":["agrees","objects"]}),
        vec![],
    )?;
    let condition = study.define(json!({"type":"rule","parameters":["stance"],"steps":[
        {"op":"input","name":"stance"},{"op":"symbol","term":"objects"},{"op":"equal","left":0,"right":1}
    ]}),vec![named("parameter","stance",vocabulary),named("vocabulary","1",vocabulary)])?;
    let objection = study.define(
        json!({"type":"relation","role":"considers","from":"occurrence",
        "to":"question","meaning":"objection","arguments":["qualifier"]}),
        vec![link("when", condition)],
    )?;
    let mention = study.define(
        json!({"type":"relation","role":"considers","from":"occurrence",
        "to":"question","meaning":"mention"}),
        vec![],
    )?;
    let response = study.define(
        json!({"type":"relation","role":"answers","from":"occurrence",
        "to":"occurrence","meaning":"reply"}),
        vec![],
    )?;
    let check = study.define(
        json!({"type":"rule","predicate":"raises-objection","parameters":[],
        "steps":[{"op":"observe","test":"related","from":"note","to":"topic"}]}),
        vec![named("relation", "0", objection)],
    )?;
    let question = study.put(Kind::Question, json!({}), vec![])?;
    let note = |stances: &[&str]| {
        study.put(
            Kind::Occurrence,
            json!({}),
            stances
                .iter()
                .map(|stance| named("considers", stance, question))
                .collect(),
        )
    };
    let clear = note(&["unclassified", "objects"])?;
    let reversed = note(&["objects", "unclassified"])?;
    let pending = note(&["agrees", "unclassified"])?;
    let unrelated = note(&["agrees"])?;
    let answer = study.put(Kind::Occurrence, json!({}), vec![link("answers", clear)])?;
    let policy = study.grants(Permissions {
        relations: vec![mention, objection, response],
        ..Default::default()
    })?;
    let results = [
        (clear, Standing::Supported),
        (reversed, Standing::Supported),
        (pending, Standing::Unresolved),
        (unrelated, Standing::Refuted),
    ]
    .map(|(note, standing)| {
        Ok((
            study.bound_query(
                check,
                json!({"predicate":"raises-objection"}),
                vec![link("note", note), link("topic", question)],
                policy,
            )?,
            standing,
        ))
    })
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    let snapshot = study.db.snapshot("reader", Default::default())?;
    let head = snapshot.id()?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&study.db.export(&snapshot, "read")?)?;
    for db in [&study.db, &peer] {
        let view = db.question_with_policy(Some(head), question, 1000, Some(policy))?;
        assert!(view.limited_coverage);
        assert!(view.records.iter().any(|r| r.id == answer));
        let count = |id| view.relations.iter().filter(|m| m.definition == id).count();
        assert_eq!(
            (count(mention), count(objection), count(response)),
            (7, 2, 1)
        );
        for (query, expected) in &results {
            checked(db, head, query, *expected)?;
        }
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn foreign_relation_endpoints_keep_their_own_withdrawals() -> Result<()> {
    use naome_protocol::fixture;
    let mut study = Study::new()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let positive = study.above(count, unit, 0)?;
    let question = study.put(Kind::Question, json!({}), vec![])?;
    let raw = study.db.blob(b"original reading", study.access)?.id;
    let foreign = fixture::put(
        &study.db,
        Kind::Occurrence,
        "station",
        "field",
        json!({"value":[1,1]}),
        vec![link("investigates", question), link("source-input", raw)],
    )?;
    let other = fixture::put(
        &study.db,
        Kind::Occurrence,
        "station",
        "field",
        json!({"value":[0,1]}),
        vec![],
    )?;
    let relevance = study.define(
        json!({"type":"relation","role":"investigates",
        "meaning":"observed","from":"occurrence","to":"question",
        "arguments":[{"from_field":"value"}]}),
        vec![link("when", positive)],
    )?;
    let test = study.define(
        json!({"type":"rule","parameters":[],"predicate":"linked",
        "steps":[{"op":"observe","test":"related","from":"note","to":"topic"}]}),
        vec![named("relation", "0", relevance)],
    )?;
    let relation = study.define(
        json!({"type":"relation","role":"replicates",
        "meaning":"replication","from":"occurrence","to":"occurrence"}),
        vec![],
    )?;
    let local = study.put(
        Kind::Occurrence,
        json!({"value":[2,1]}),
        vec![
            link("unit", unit),
            link("source-input", study.source),
            named("relation-type", "replicates", relation),
            link("replicates", foreign),
        ],
    )?;
    let mut policy = Permissions::default().document("reader", &study.definitions)?;
    policy
        .fields
        .insert("keys".into(), json!({"notice":[fixture::public_key(9)]}));
    let policy = study.db.document(&policy, study.access)?;
    let check = study.bound_query(
        test,
        json!({"predicate":"linked"}),
        vec![
            link("note", foreign),
            link("topic", question),
            link("other", other),
        ],
        policy,
    )?;
    let typed = study.query(positive, local, policy)?;
    let withdraw = |id| -> Result<_> {
        let notice = fixture::put(
            &study.db,
            Kind::Notice,
            "station",
            "field",
            json!({"action":"withdraw","reason":"Incorrect observation"}),
            vec![link("target", id)],
        )?;
        fixture::sign(&study.db, notice, "field", "notice", 9)?;
        Ok(notice)
    };
    withdraw(other)?;
    let before = study.db.snapshot_id("sibling", Default::default())?;
    for query in [&check, &typed] {
        checked(&study.db, before, query, Standing::Supported)?;
    }
    let challenge = withdraw(raw)?;
    let view = study.db.snapshot("withdrawal", [before].into())?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&study.db.export(&view, "read")?)?;
    for db in [&study.db, &peer] {
        for query in [&check, &typed] {
            let receipt = checked(db, view.id()?, query, Standing::Unresolved)?;
            assert_eq!(receipt.applicable_notices, [challenge].into());
        }
    }
    Ok(())
}
