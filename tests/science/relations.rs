use super::*;
use naome_protocol::science::{Permissions, ProblemCode};

#[cfg(feature = "cli")]
fn check_routing(
    source: &Archive,
    view: &naome_protocol::evaluation::QuestionView,
    budget: usize,
    action: &str,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("peer.nao");
    Archive::open(&path)?.merge_head(source, view.head)?;
    let reply = support::cli::Cli(&path, dir.path()).report(&[
        "question",
        &view.question.to_string(),
        "--head",
        &view.head.to_string(),
        "--policy",
        &view.policy.unwrap().to_string(),
        "--budget",
        &budget.to_string(),
    ])?;
    assert_eq!(
        reply,
        json!({"status":"partial","next_action":action,"effect":"none","data":view})
    );
    Ok(())
}

#[test]
fn a_relation_cannot_consume_the_binding_of_a_structured_claim() -> Result<()> {
    let (mut study, quantity, unit) = Study::with_unit([1, 1])?;
    let rule = study.above(quantity, unit, 1)?;
    let relation = study.define(
        json!({"type":"relation","role":"claim-input","from":"argument",
            "to":"claim","meaning":"about"}),
        vec![],
    )?;
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"above","threshold":30}),
        vec![link("science-rule", rule)],
    )?;
    let arg = study.rule_argument(vec![
        link("claim", claim),
        link("science-rule", rule),
        named("input", "x", study.number(unit, 2)?),
        named("relation-type", "claim-input", relation),
        named("claim-input", "proposition", claim),
    ])?;
    let query = assessment(claim, study.policy(None)?, &[arg])?;
    let head = study.db.snapshot_id("binding", Default::default())?;
    unresolved(&study.db, head, &query, Problem::Invalid)?;
    Ok(())
}

#[test]
fn a_qualifier_requires_a_vocabulary_even_when_json_accepts_the_label() -> Result<()> {
    let (mut study, _, unit) = Study::with_unit([1, 1])?;
    let any = study.define(json!({"type":"json"}), vec![])?;
    let condition = study.program(
        &[("label", any)],
        json!({"type":"rule","steps":[
            {"op":"input","name":"label"},{"op":"equal","left":0,"right":0}]}),
        vec![],
    )?;
    let relation = study.define(
        json!({"type":"relation","role":"responds","from":"occurrence",
        "to":"question","meaning":"reply","arguments":["qualifier"]}),
        vec![link("when", condition)],
    )?;
    let question = study.put(Kind::Question, json!({}), vec![])?;
    let observation = study.put(
        Kind::Occurrence,
        json!({"value":1}),
        vec![
            link("unit", unit),
            link("source-input", study.source),
            named("relation-type", "responds", relation),
            named("responds", "yes", question),
        ],
    )?;
    let policy = study.policy(None)?;
    let head = study.db.snapshot_id("qualifier", Default::default())?;
    rejects(
        study.db.compute(head, policy, observation, None, 1000),
        Problem::Incompatible,
    )
}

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
    let other = Archive::memory()?;
    other.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &other] {
        let plain = db.question(head, question, 1000, None)?;
        assert_eq!(plain.records.len(), 1);
        let selected = db.question(head, question, 1000, Some(policy))?;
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
        // Data and relation binding (7), candidate and condition (2),
        // field node and its unit (2), three steps and the constant's
        // unit (4), then the observation's own unit (1).
        let value = db.compute(head, policy, yes, None, 16)?;
        assert!(value.definitions.contains(&condition));
        assert_eq!(value.operations, 16);
        rejects(db.compute(head, policy, yes, None, 15), Problem::Budget)?;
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
        support::assert_task(&report, |key| {
            key.code == "execution_proof_required" && key.argument == Some(strict.arguments[0])
        });
    }
    sample(json!([0, 2]), false)?;
    let incomplete = study
        .db
        .snapshot_id("invalid quantity", Default::default())?;
    let view = study
        .db
        .question(incomplete, question, 1000, Some(policy))?;
    assert!(view.limited_coverage && view.relations.len() == 3);
    assert_eq!(view.relation_problems, [ProblemCode::Invalid].into());
    #[cfg(feature = "cli")]
    check_routing(&study.db, &view, 1000, "check_input")?;
    assert!(
        view.coverage_reasons
            .contains(&naome_protocol::evaluation::QuestionCoverageReason::RelationUnknown)
    );
    Ok(())
}

#[test]
fn failed_candidates_spend_their_fuel_before_the_next_qualifier() -> Result<()> {
    use naome_protocol::science::WasmGrant;
    for (first, reason) in [
        ("unreachable", None),
        ("(loop $l br $l)", Some(false)),
        ("(loop $l br $l)", Some(true)),
    ] {
        let mut study = Study::new()?;
        let word = study.define(json!({"type":"vocabulary","terms":["a","b"]}), vec![])?;
        let when = study.wasm(
            &[("word", word)],
            None,
            &format!(
                "local.get $ptr i32.load8_u offset=4 i32.const 97 i32.eq if {first} end
                i32.const 0 i32.const 1 i32.store8 i64.const 1"
            ),
        )?;
        let relation = study.define(
            json!({"type":"relation","role":"considers","from":"occurrence",
                "to":"question","meaning":"response","arguments":["qualifier"]}),
            vec![link("when", when)],
        )?;
        let check = study.define(
            json!({"type":"rule","predicate":"linked","parameters":[],
                "steps":[{"op":"observe","test":"related","from":"note","to":"topic"}]}),
            vec![named("relation", "0", relation)],
        )?;
        let topic = study.put(Kind::Question, json!({}), vec![])?;
        let policy = study.grants(Permissions {
            relations: vec![relation],
            wasm: vec![(
                when,
                WasmGrant {
                    fuel: 100_000,
                    pages: 2,
                },
            )],
            ..Default::default()
        })?;
        let query = |labels: [&str; 2]| -> Result<Query> {
            let note = study.put(
                Kind::Occurrence,
                json!({}),
                labels.map(|s| named("considers", s, topic)).into(),
            )?;
            let mut query = study.bound_query(
                check,
                json!({"predicate":"linked"}),
                vec![link("note", note), link("topic", topic)],
                policy,
            )?;
            query.budget = if reason == Some(true) { 64 } else { 1000 };
            Ok(query)
        };
        let both = query(["a", "b"])?;
        let straight = query(["b", "a"])?;
        let head = study.db.snapshot_id("sharing", Default::default())?;
        let witness = checked(&study.db, head, &straight, Standing::Supported)?;
        let usage =
            |r: &Receipt| json!(r.branches.last())["calculation"]["wasm"][when.to_string()].clone();
        let single = usage(&witness);
        assert_eq!(single["calls"], 1);
        if let Some(global) = reason {
            unresolved(
                &study.db,
                head,
                &both,
                if global {
                    Problem::Budget
                } else {
                    Problem::ModuleLimit(when)
                },
            )?;
        } else {
            let pair = usage(&checked(&study.db, head, &both, Standing::Supported)?);
            assert_eq!(pair["calls"], 2);
            assert!(pair["fuel"].as_u64().unwrap() > single["fuel"].as_u64().unwrap());
        }
    }
    Ok(())
}

#[test]
fn independent_readings_of_the_same_role_and_linked_responses() -> Result<()> {
    let mut study = Study::new()?;
    let vocabulary = study.define(
        json!({"type":"vocabulary","terms":["agrees","objects"]}),
        vec![],
    )?;
    let condition = study.program(&[("stance", vocabulary)], json!({"type":"rule","steps":[
        {"op":"input","name":"stance"},{"op":"symbol","term":"objects"},{"op":"equal","left":0,"right":1}
    ]}), vec![named("vocabulary","1",vocabulary)])?;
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
                .map(|&stance| named("considers", stance, question))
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
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, snapshot.id()?)?;
    for db in [&study.db, &peer] {
        let view = db.question(head, question, 1000, Some(policy))?;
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

#[test]
fn foreign_relation_endpoints_keep_their_own_withdrawals() -> Result<()> {
    use crate::support::fixture;
    let mut study = Study::new()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let positive = study.above(count, unit, 0)?;
    let question = study.put(Kind::Question, json!({}), vec![])?;
    let raw = study.db.blob(b"original reading", study.access)?.id;
    let station = |study: &Study, kind, fields, links| {
        fixture::put(&study.db, kind, "station", "field", fields, links)
    };
    let foreign = station(
        &study,
        Kind::Occurrence,
        json!({"value":[1,1]}),
        vec![link("investigates", question), link("source-input", raw)],
    )?;
    let other = station(&study, Kind::Occurrence, json!({"value":[0,1]}), vec![])?;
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
        let notice = station(
            &study,
            Kind::Notice,
            json!({"action":"withdraw","reason":"Incorrect observation"}),
            vec![link("target", id)],
        )?;
        fixture::sign(&study.db, notice, "field", "notice", 9)?;
        Ok(notice)
    };
    let sibling = withdraw(other)?;
    let before = study.db.snapshot_id("sibling", Default::default())?;
    for query in [&check, &typed] {
        checked(&study.db, before, query, Standing::Supported)?;
    }
    let challenge = withdraw(raw)?;
    let view = study.db.snapshot("withdrawal", [before].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &peer] {
        for query in [&check, &typed] {
            let receipt = checked(db, view.id()?, query, Standing::Unresolved)?;
            assert_eq!(receipt.applicable_notices, [challenge].into());
            imported_impact(db, view.id()?, query, challenge, sibling)?;
        }
    }
    Ok(())
}

#[test]
fn an_observation_unit_uses_the_question_definition_cache() -> Result<()> {
    use naome_protocol::evaluation::QuestionCoverageReason::RelationUnknown;
    let mut study = Study::new()?;
    let count = study.count()?;
    let single = study.unit(count, [1, 1])?;
    let pair = study.unit(count, [2, 1])?;
    let condition = study.above(count, single, 5)?;
    let relation = study.define(json!({
        "type":"relation","role":"counts","meaning":"more-than-five","from":"occurrence","to":"question",
        "arguments":[{"from_field":"value"}]}),vec![link("when",condition)])?;
    let policy = study.grants(Permissions {
        relations: vec![relation],
        ..Default::default()
    })?;
    for (unit, value, operations) in [(single, 6, 14), (pair, 3, 15)] {
        let q = study.put(Kind::Question, json!({"count":value}), vec![])?;
        let sample = study.put(
            Kind::Occurrence,
            json!({"value":value}),
            vec![
                link("counts", q),
                link("unit", unit),
                link("source-input", study.source),
            ],
        )?;
        let head = study.db.snapshot_id("count", Default::default())?;
        let peer = Archive::memory()?;
        peer.merge_head(&study.db, head)?;
        for db in [&study.db, &peer] {
            // Six definition requests, candidate, condition and numeric field,
            // unit, three instructions and constant unit. A new unit also
            // requests the already bound quantity once.
            let limited = db.question(head, q, operations - 1, Some(policy))?;
            assert!(
                limited.relations.is_empty() && limited.coverage_reasons.contains(&RelationUnknown)
            );
            assert_eq!(limited.relation_problems, [ProblemCode::Budget].into());
            assert_eq!(limited.relation_operations, Some(operations - 1));
            let exact = db.question(head, q, operations, Some(policy))?;
            assert!(
                !exact.coverage_reasons.contains(&RelationUnknown),
                "{value} at {operations}"
            );
            assert_eq!(exact.relation_operations, Some(operations));
            assert!(exact.relation_problems.is_empty());
            assert!(exact.relations.iter().map(|r| r.from).eq([sample]));
        }
        let second = study.put(
            Kind::Occurrence,
            json!({"value":value+1}),
            vec![
                link("counts", q),
                link("unit", unit),
                link("source-input", study.source),
            ],
        )?;
        let head = study.db.snapshot_id("count twice", [head].into())?;
        // The second edge costs eight operations in either unit.
        let two = study.db.question(head, q, operations + 8, Some(policy))?;
        assert_eq!(two.relation_operations, Some(operations + 8));
        assert!(!two.coverage_reasons.contains(&RelationUnknown));
        assert_eq!(
            two.relations
                .iter()
                .map(|r| r.from)
                .collect::<std::collections::BTreeSet<_>>(),
            [sample, second].into()
        );
        let short = study.db.question(head, q, operations + 7, Some(policy))?;
        assert!(short.coverage_reasons.contains(&RelationUnknown) && short.relations.len() == 1);
        #[cfg(feature = "cli")]
        check_routing(&study.db, &short, operations + 7, "increase_budget")?;
        if unit == pair {
            // Only the two observations measured in pairs need the extra unit.
            // An unavailable conversion must not suppress the other relation or count as a negative.
            let ordinary = study.put(
                Kind::Occurrence,
                json!({"value":6}),
                vec![
                    link("counts", q),
                    link("unit", single),
                    link("source-input", study.source),
                ],
            )?;
            let mixed = study.db.snapshot_id("mixed units", [head].into())?;
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("partial.nao");
            let except = naome_protocol::store::Selection::Except([pair].into());
            assert_eq!(
                study
                    .db
                    .extract(mixed, &path, &except, Default::default())?
                    .omitted,
                1
            );
            let recipient = Archive::memory()?;
            recipient.merge_head(&Archive::open_for_read(&path)?, mixed)?;
            let partial = recipient.question(mixed, q, 1000, Some(policy))?;
            assert!(partial.coverage_reasons.contains(&RelationUnknown));
            assert!(partial.relations.iter().map(|r| r.from).eq([ordinary]));
            assert_eq!(partial.relation_problems, [ProblemCode::Unavailable].into());
            // Six shared imports, eight operations for the ordinary edge,
            // then candidate, condition, numeric field and failed lookup per pair.
            assert_eq!(partial.relation_operations, Some(6 + 8 + 2 * 4));
            recipient.merge_head(&study.db, mixed)?;
            let complete = recipient.question(mixed, q, 1000, Some(policy))?;
            assert!(!complete.limited_coverage);
            assert_eq!(complete.relations.len(), 3);
            assert_eq!(complete.relation_operations, Some(6 + 3 * 8 + 1));
        }
    }
    Ok(())
}

#[test]
fn separate_sources_require_complete_paths_and_an_earlier_control() -> Result<()> {
    use support::fixture::{public_key, sign};
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let origin = s.define(
        json!({"type":"vocabulary","terms":["shared","apart"]}),
        vec![],
    )?;
    let rule = s.program(&[("lineage", origin), ("control", qty)], json!({
        "type":"rule","steps":[{"op":"input","name":"lineage"},{"op":"symbol","term":"apart"},
        {"op":"equal","left":0,"right":1},{"op":"input","name":"control"},{"op":"constant","value":[4,1]},
        {"op":"greater","left":3,"right":4},{"op":"and","left":2,"right":5}]}),
        vec![named("vocabulary","1",origin), named("unit","4",unit)])?;
    let relation = s.define(
        json!({
        "type":"relation","role":"compares","from":"occurrence","to":"occurrence",
        "meaning":"separate-samples","arguments":[
            {"overlap":{"left":{"side":"from","roles":["lot","raw"]},
                "right":{"side":"to","roles":["lot","raw"]},"shared":"shared","disjoint":"apart"}},
            {"context_field":{"path":{"side":"from","roles":["control"],"at":"cut"},
                "kind":"occurrence","field":"value"}}]}),
        vec![link("when", rule)],
    )?;
    let predicate = s.define(
        json!({"type":"rule","predicate":"separate","parameters":[],
        "steps":[{"op":"observe","test":"related","from":"repeat","to":"initial"}]}),
        vec![named("relation", "0", relation)],
    )?;
    let policy = s.receive(
        Permissions {
            relations: vec![relation],
            ..Default::default()
        },
        json!({"notice":[public_key(9)]}),
    )?;
    let declined = s.policy(Some(rule))?;
    let q = s.put(
        Kind::Question,
        json!({"question":"Separate samples?"}),
        vec![],
    )?;
    let control = s.number(unit, 5)?;
    let small = s.number(unit, 4)?;
    let early = s.db.snapshot("control", Default::default())?;
    let cut = s.db.deposit_manifest(&early)?;
    let future = s.number(unit, 6)?;
    let a = s.db.blob(b"original field sample", s.access)?.id;
    let b = s.db.blob(b"repeat field sample", s.access)?.id;
    let sample = |source| s.put(Kind::Occurrence, json!({}), vec![link("raw", source)]);
    let first = s.put(
        Kind::Occurrence,
        json!({}),
        vec![link("lot", sample(a)?), link("question", q)],
    )?;
    let repeat = |source, calibration, selected| {
        let mut links = vec![
            link("compares", first),
            link("control", calibration),
            link("cut", cut),
        ];
        for raw in source {
            links.push(link("lot", sample(raw)?));
        }
        let observation = s.put(Kind::Occurrence, json!({}), links)?;
        s.bound_query(
            predicate,
            json!({"predicate":"separate"}),
            vec![link("initial", first), link("repeat", observation)],
            selected,
        )
    };
    let independent = repeat(vec![b], control, policy)?;
    let shared = repeat(vec![a, b], control, policy)?;
    let lower = repeat(vec![b], small, policy)?;
    let late = repeat(vec![b], future, policy)?;
    let missing = repeat(vec![], control, policy)?;
    let unauthorized = repeat(vec![b], control, declined)?;
    let head = s.db.snapshot_id("observed", [early.id()?].into())?;
    let navigation = s.db.question(head, q, 1_000, Some(policy))?;
    assert_eq!(navigation.relations.len(), 1);
    assert_eq!(
        navigation.relation_problems,
        [ProblemCode::MissingContext].into()
    );
    let sufficient = navigation.relation_operations.unwrap();
    let short = s.db.question(head, q, sufficient - 1, Some(policy))?;
    assert!(short.limited_coverage && short.relation_problems.contains(&ProblemCode::Budget));
    #[cfg(feature = "cli")]
    check_routing(&s.db, &navigation, 1000, "obtain_missing_evidence")?;
    let (receipt, result) = rounds::exchange(&s.db, head, &independent)?;
    assert_eq!(result.result, Some(Standing::Supported));
    for query in [&shared, &lower] {
        checked(&s.db, head, query, Standing::Refuted)?;
    }
    for query in [&late, &missing] {
        unresolved(&s.db, head, query, Problem::MissingContext)?;
    }
    unresolved(&s.db, head, &unauthorized, Problem::Unadmitted(rule))?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    peer.withdraw(b)?;
    let redacted = peer.question(head, q, 1000, Some(policy))?;
    assert!(redacted.relations.is_empty() && redacted.limited_coverage);
    assert!(!serde_json::to_string(&redacted)?.contains(&b.to_string()));
    let incomplete = naome_protocol::evaluation::assess(&peer, &peer.head(head)?, &independent)?;
    assert_eq!(incomplete.result, Some(Standing::Unresolved));
    assert!(
        !serde_json::to_string(&incomplete)?.contains(&b.to_string()),
        "hidden reference"
    );
    let notice = s.withdraw(control, "wrong control")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let after = s.db.snapshot_id("correction", [head].into())?;
    checked(&s.db, after, &independent, Standing::Unresolved)?;
    assert!(s.db.replay_local_assessment(receipt)?.matches);
    Ok(())
}
