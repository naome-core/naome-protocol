//! Free fields become operands only through an admitted type.
use super::*;
use naome_protocol::science::{Permissions, ScienceLimits};

#[test]
fn declared_structure_members_cannot_select_source_windows_or_reports() -> Result<()> {
    let mut study = Study::new()?;
    let count = study.count()?;
    let bytes = study.sequence(count)?;
    let fields = ["value", "values", "byte_range", "chunk_bytes"];
    let row = study.define(
        json!({"type":"structure"}),
        fields.map(|name| named("field-type", name, count)).into(),
    )?;
    let test = study.program(
        &[("raw", bytes), ("row", row)],
        json!({"type":"rule","steps":[
            {"op":"input","name":"raw"},{"op":"input","name":"row"},
            {"op":"at","sequence":0,"index":1},{"op":"field","record":1,"name":"values"},
            {"op":"equal","left":2,"right":3}
        ]}),
        vec![],
    )?;
    let raw = study.db.blob(&[7, 9], study.access)?.id;
    let data = study.typed_reading(
        row,
        raw,
        json!({"value":1,"values":9,"byte_range":5,"chunk_bytes":0}),
    )?;
    let audit = study.audit(data, test)?;
    let policy = study.grants(Permissions {
        require_source_bytes: true,
        auditors: vec![test],
        ..Default::default()
    })?;
    let head = study
        .db
        .snapshot_id("declared fields", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head)?;
    for db in [&study.db, &peer] {
        let run = |input, budget| db.compute(head, policy, input, None, budget);
        rejects(run(data, 1000), Problem::UncheckedSource(data))?;
        let result = run(audit, 1000)?;
        assert_eq!(result.source_reads[&data].byte_range, [0, 2]);
        assert_eq!(result.source_reads[&data].chunk_bytes, None);
        rejects(run(audit, result.operations - 1), Problem::Budget)?;
    }
    Ok(())
}

#[test]
fn structure_slots_follow_the_schema_without_becoming_a_sequence() -> Result<()> {
    let mut study = Study::new()?;
    let count = study.count()?;
    let row = study.define(
        json!({"type":"structure"}),
        vec![
            named("field-type", "z", count),
            named("field-type", "a", count),
        ],
    )?;
    let list = study.sequence(count)?;
    let named_row = study.typed_reading(row, study.source, json!({"z":12,"a":7}))?;
    let ordered = study.typed_reading(list, study.source, json!({"value":[12,7]}))?;
    // The second fraction follows the group length, one framed fraction and its own length.
    let second = "local.get $ptr i32.const 28 i32.add i64.extend_i32_u
                  i64.const 32 i64.shl i64.const 16 i64.or";
    let last_name = study.wasm(&[("x", row)], Some(count), second)?;
    let last_item = study.wasm(&[("x", list)], Some(count), second)?;
    let mut read = |schema, op: Value| {
        study.program(
            &[("x", schema)],
            json!({"type":"method","steps":[{"op":"input","name":"x"},op]}),
            vec![link("result-type", count)],
        )
    };
    let field = json!({"op":"field","record":0,"name":"z"});
    let index = json!({"op":"at","sequence":0,"index":1});
    let named = read(row, field.clone())?;
    let indexed = read(list, index.clone())?;
    let invalid_index = read(row, index)?;
    let invalid_field = read(list, field)?;
    let policy = study.permit(&[last_name, last_item])?;
    for (data, native, portable, invalid, expected) in [
        (named_row, named, last_name, invalid_index, 12),
        (ordered, indexed, last_item, invalid_field, 7),
    ] {
        let apply = |method| study.derive(method, &[("x", data)]);
        let direct = apply(native)?;
        let framed = apply(portable)?;
        let wrong_kind = apply(invalid)?;
        let head = study.db.snapshot_id("field order", Default::default())?;
        let compute = |input| study.db.compute(head, policy, input, None, 1000);
        let value = compute(direct)?.value;
        assert_eq!(json!(value)["value"], json!([expected, 1]));
        assert_eq!(compute(framed)?.value, value);
        rejects(compute(wrong_kind), Problem::Incompatible)?;
    }
    Ok(())
}

#[test]
fn inline_fields_mix_with_linked_readings_without_inheriting_their_provenance() -> Result<()> {
    let (mut s, amount, unit) = Study::with_unit([1, 2])?;
    let status = s.define(json!({"type":"vocabulary","terms":["ok","absent"]}), vec![])?;
    let entry = s.define(
        json!({"type":"structure"}),
        vec![
            named("field-type", "weight", amount),
            named("field-type", "offset", amount),
            named("field-type", "status", status),
        ],
    )?;
    let total = s.program(
        &[("row", entry)],
        json!({"type":"method","steps":[
            {"op":"input","name":"row"},
            {"op":"field","record":0,"name":"weight"},
            {"op":"field","record":0,"name":"offset"},
            {"op":"add","left":1,"right":2}
        ]}),
        vec![link("result-type", amount)],
    )?;
    let raw = s.db.blob(b"four half ticks", s.access)?.id;
    let reading = s.put(
        Kind::Occurrence,
        json!({"value":4,"quality":{"flags":["tentative",null]}}),
        vec![link("unit", unit), link("source-input", raw)],
    )?;
    let bind = |fields: Value, source: bool| -> Result<_> {
        let mut edges = vec![link("type", entry), named("field", "weight", reading)];
        if source {
            edges.push(link("source-input", s.source));
        }
        let record = s.put(Kind::Occurrence, fields, edges)?;
        let result = s.put(
            Kind::Derivation,
            json!({"design":["pair",3]}),
            vec![link("method", total), named("input", "row", record)],
        )?;
        Ok((record, result))
    };
    let (record, a) = bind(
        json!({"offset":[3,2],"status":"ok","notes":{"σ":0.2}}),
        true,
    )?;
    let (_, b) = bind(json!({"offset":-1,"status":"ok"}), true)?;
    let invalid = [
        bind(json!({"offset":1,"status":"ok","weight":2}), true)?.1,
        bind(json!({"offset":1,"status":"ok"}), false)?.1,
        bind(json!({"offset":1}), true)?.1,
        bind(json!({"offset":"three","status":"ok"}), true)?.1,
        bind(json!({"offset":1,"status":"ok","byte_range":[0,1]}), true)?.1,
        bind(json!({"offset":1,"status":"unreviewed"}), true)?.1,
    ];
    let policy = s.policy(None)?;
    let limited = s.policy(Some(status))?;
    let strict = s.require_sources()?;
    let head = s.db.snapshot_id("fields", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    for db in [&s.db, &peer] {
        let run = |id, policy| db.compute(head, policy, id, None, 1000);
        let result = run(a, policy)?;
        assert_eq!(json!(result.value)["value"], json!([7, 2]));
        assert_eq!(result.sources, [(reading, raw), (record, s.source)].into());
        assert_eq!(json!(run(b, policy)?.value)["value"], json!([1, 1]));
        for id in invalid {
            assert!(run(id, policy).is_err());
        }
        rejects(run(a, limited), Problem::Unadmitted(status))?;
        assert!(matches!(
            run(a, strict).unwrap_err().downcast::<Problem>()?,
            Problem::UncheckedSource(_)
        ));
    }
    Ok(())
}

#[test]
fn repeated_leaves_are_typed_at_every_position_and_charged_at_expanded_size() -> Result<()> {
    let (mut s, amount, unit) = Study::with_unit([1, 1])?;
    let category = s.define(json!({"type":"vocabulary","terms":["ok"]}), vec![])?;
    let pair = s.define(
        json!({"type":"datatype","constructors":{
            "sum":["a","a"],"mixed":["a","c"],"join":["self","self"]
        }}),
        vec![
            named("component-type", "a", amount),
            named("component-type", "c", category),
        ],
    )?;
    let leaf = s.number(unit, 4)?;
    let term = |value: Value, bindings: &[(&str, Id)]| {
        let mut links = vec![link("type", pair), link("source-input", s.source)];
        links.extend(bindings.iter().map(|&(k, id)| named("input", k, id)));
        s.put(Kind::Occurrence, json!({"value":value}), links)
    };
    let one = [("x", leaf)];
    let both = [("x", leaf), ("y", leaf)];
    let repeated = term(json!(["join", ["sum", "x", "x"], ["sum", "x", "x"]]), &one)?;
    let alias = term(json!(["join", ["sum", "x", "y"], ["sum", "x", "y"]]), &both)?;
    let mixed = term(json!(["mixed", "x", "x"]), &one)?;
    let unused = term(json!(["sum", "x", "x"]), &both)?;
    let missing = term(json!(["sum", "x", "y"]), &one)?;
    let ambiguous = term(
        json!(["sum", "x", "x"]),
        &[("x", leaf), ("x", s.number(unit, 2)?)],
    )?;
    let mut expanded = repeated;
    for _ in 0..9 {
        expanded = term(json!(["join", "child", "child"]), &[("child", expanded)])?;
    }
    let policy = s.policy(None)?;
    let head = s.db.snapshot_id("reference", Default::default())?;
    let run = |id| s.db.compute(head, policy, id, None, 100_000);
    let value = run(repeated)?;
    assert_eq!(value.value, run(alias)?.value);
    assert_eq!(value.sources.len(), 2);
    assert_eq!(value.operations + 1, run(alias)?.operations);
    assert_eq!(
        s.db.compute(head, policy, repeated, None, value.operations)?,
        value
    );
    rejects(
        s.db.compute(head, policy, repeated, None, value.operations - 1),
        Problem::Budget,
    )?;
    rejects(run(mixed), Problem::Incompatible)?;
    for bad in [unused, missing, ambiguous] {
        rejects(run(bad), Problem::Invalid)?;
    }
    rejects(run(expanded), Problem::Limit)?;
    Ok(())
}

#[test]
fn the_recipient_can_raise_the_term_limit_without_losing_replay() -> Result<()> {
    let mut s = Study::new()?;
    let schema = s.datatype(json!({"next":["self"],"end":[]}))?;
    let identity = s.program(
        &[("tree", schema)],
        json!({"type":"evaluator",
        "cases":[{"when":["x"],"then":"x"}]}),
        vec![link("result-type", schema)],
    )?;
    let policy = |depth| {
        s.grants(Permissions {
            limits: ScienceLimits {
                depth,
                ..Default::default()
            },
            ..Default::default()
        })
    };
    let grant = policy(48)?;
    let smaller = policy(47)?;
    assert!(policy(ScienceLimits::CEILINGS.depth + 1).is_err());
    let mut value = json!(["end"]);
    for _ in 0..48 {
        value = json!(["next", value]);
    }
    let input = |value: &Value| s.typed_reading(schema, s.source, json!({"value":value}));
    let fits = input(&value)?;
    let too_deep = input(&json!(["next", value]))?;
    let mut q = s.submission(
        identity,
        json!({"predicate":"derivable","goal":value}),
        "tree",
        fits,
        grant,
    )?;
    q.budget = 10_000;
    let head = s.db.snapshot_id("deep", Default::default())?;
    rejects(
        s.db.compute(head, smaller, fits, None, q.budget),
        Problem::Depth,
    )?;
    rejects(
        s.db.compute(head, grant, too_deep, None, q.budget),
        Problem::Depth,
    )?;
    checked(&s.db, head, &q, Standing::Supported)?;
    Ok(())
}

#[test]
fn an_explicit_empty_sequence_and_structured_notes_do_not_create_readings() -> Result<()> {
    let mut s = Study::new()?;
    let count = s.count()?;
    let sequence = s.sequence(count)?;
    let length = s.program(
        &[("s", sequence)],
        json!({"type":"method","steps":[
        {"op":"input","name":"s"},{"op":"length","sequence":0}]}),
        vec![named("result-kind", "1", count), link("result-type", count)],
    )?;
    let annotation = s.put(
        Kind::Occurrence,
        json!({"annotations":{"reason":["gap",3]}}),
        vec![],
    )?;
    let evidence = s.put(
        Kind::Occurrence,
        json!({"annotations":{"reason":["gap",3]}}),
        vec![link("source-input", s.source)],
    )?;
    let sample = |items: Value, context: Id, more: Vec<Link>| -> Result<_> {
        let mut edges = vec![
            link("source-input", s.source),
            link("type", sequence),
            link("context", context),
        ];
        edges.extend(more);
        let id = s.put(Kind::Occurrence, json!({"value":items}), edges)?;
        s.derive(length, &[("s", id)])
    };
    let empty = sample(json!([]), annotation, vec![])?;
    let two = sample(json!([1, [3, 2]]), annotation, vec![])?;
    let bad = sample(json!([1, null]), annotation, vec![])?;
    let extra = sample(json!([]), annotation, vec![named("item", "0", two)])?;
    let unbound = sample(json!([]), evidence, vec![])?;
    let policy = s.policy(None)?;
    let head = s.db.snapshot_id("empty", Default::default())?;
    let run = |id| s.db.compute(head, policy, id, None, 1000);
    for (id, n) in [(empty, 0), (two, 2)] {
        let c = run(id)?;
        assert_eq!(json!(c.value)["value"], json!([n, 1]));
        assert_eq!(c.sources.len(), 1);
    }
    rejects(run(bad), Problem::Invalid)?;
    rejects(run(extra), Problem::Invalid)?;
    rejects(run(unbound), Problem::UnboundEvidence(evidence))?;
    Ok(())
}

#[test]
fn combined_term_and_json_depth_must_fit_the_stored_receipt() -> Result<()> {
    let mut study = Study::new()?;
    let payload = study.define(json!({"type":"json"}), vec![])?;
    let tree = study.define(
        json!({"type":"datatype","constructors":{"node":["self"],"end":["p"]}}),
        vec![named("component-type", "p", payload)],
    )?;
    let identity = study.program(
        &[("input", tree)],
        json!({"type":"method","steps":[{"op":"input","name":"input"}]}),
        vec![link("result-type", tree)],
    )?;
    let policy = study.grants(Permissions {
        limits: ScienceLimits {
            depth: 48,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let query = |extra| {
        let mut raw = json!({"tag":"[brackets] are text"});
        for _ in 1..extra {
            raw = Value::Array(vec![raw]);
        }
        let source = study.db.blob(&serde_json::to_vec(&raw)?, study.access)?.id;
        let sample = study.typed_reading(payload, source, json!({}))?;
        let mut witness = json!(["end", "x"]);
        let mut goal = json!(["end", raw]);
        for _ in 1..48 {
            witness = json!(["node", witness]);
            goal = json!(["node", goal]);
        }
        let record = study.put(
            Kind::Occurrence,
            json!({"value":witness}),
            vec![
                link("source-input", study.source),
                link("type", tree),
                named("input", "x", sample),
            ],
        )?;
        let mut q = study.typed_query(
            identity,
            json!({"predicate":"matches","goal":goal}),
            Some(tree),
            vec![named("input", "input", record)],
            policy,
        )?;
        q.budget = 100_000;
        Ok::<_, anyhow::Error>(q)
    };
    let fits = query(24)?;
    let too_deep = query(25)?;
    let head = study.db.snapshot_id("compound depth", Default::default())?;
    checked(&study.db, head, &fits, Standing::Supported)?;
    unresolved(&study.db, head, &too_deep, Problem::Depth)?;
    Ok(())
}

#[test]
fn an_agent_defined_echo_span_requires_ordered_boundaries_and_a_score_reference() -> Result<()> {
    let (mut study, ticks, unit) = Study::with_unit([1, 2])?;
    let later = study.program(
        &[("echo", ticks), ("onset", ticks)],
        json!({"type":"rule","steps":[{"op":"input","name":"echo"},
            {"op":"input","name":"onset"},{"op":"greater","left":0,"right":1}]}),
        vec![],
    )?;
    let part = study.define(
        json!({"type":"relation","role":"in-score",
        "from":"derivation","to":"plan","meaning":"locates an echo in a performance"}),
        vec![],
    )?;
    let score = study.put(Kind::Plan, json!({"title":"Canon for three bells"}), vec![])?;
    let span = study.define(
        json!({"type":"structure"}),
        vec![
            named("field-type", "onset", ticks),
            named("field-type", "echo", ticks),
            link("validator", later),
            named("relation-type", "in-score", part),
        ],
    )?;
    let delay = study.program(
        &[("span", span)],
        json!({"type":"method","steps":[
            {"op":"input","name":"span"},{"op":"field","record":0,"name":"echo"},
            {"op":"field","record":0,"name":"onset"},{"op":"subtract","left":1,"right":2}
        ]}),
        vec![link("result-type", ticks)],
    )?;
    let make = |echo, target| {
        let mut edges = vec![
            link("type", span),
            named("field", "onset", study.number(unit, 4)?),
            named("field", "echo", study.number(unit, echo)?),
        ];
        if let Some(id) = target {
            edges.extend([
                named("relation-type", "in-score", part),
                link("in-score", id),
            ]);
        }
        let object = study.put(Kind::Derivation, json!({}), edges)?;
        study.derive(delay, &[("span", object)])
    };
    let valid = make(9, Some(score))?;
    let equal = make(4, Some(score))?;
    let missing = make(5, None)?;
    let unrelated = make(5, Some(study.number(unit, 2)?))?;
    let admitted = study.policy(None)?;
    let denied = study.policy(Some(later))?;
    let head = study.db.snapshot_id("new object", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head)?;
    let run = |input, budget| peer.compute(head, admitted, input, None, budget);
    let result = run(valid, 1000)?;
    assert_eq!(json!(result.value)["value"], json!([5, 2]));
    assert_eq!(result.sources.len(), 2);
    assert!(
        [span, delay, later, part]
            .iter()
            .all(|id| result.definitions.contains(id))
    );
    assert_eq!(
        study
            .db
            .compute(head, admitted, valid, None, result.operations)?,
        result
    );
    rejects(run(valid, result.operations - 1), Problem::Budget)?;
    rejects(run(equal, 1000), Problem::Prerequisite)?;
    rejects(run(unrelated, 1000), Problem::Prerequisite)?;
    rejects(run(missing, 1000), Problem::Invalid)?;
    rejects(
        peer.compute(head, denied, valid, None, 1000),
        Problem::Unadmitted(later),
    )
}
