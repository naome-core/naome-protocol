use super::*;
use naome_protocol::science::Permissions;

impl Study {
    pub(super) fn application(&self, claim: Id, rule: Id, x: Id) -> Result<Id> {
        self.rule_argument(vec![
            link("claim", claim),
            link("science-rule", rule),
            named("input", "x", x),
        ])
    }

    pub(super) fn grants(&self, permissions: Permissions) -> Result<Id> {
        self.db.document(
            &permissions.document("recipient", &self.definitions)?,
            Id::blob(PUBLIC),
        )
    }

    pub(super) fn require_sources(&self) -> Result<Id> {
        self.grants(Permissions {
            require_source_bytes: true,
            ..Default::default()
        })
    }

    pub(super) fn undecided(&mut self, qty: Id) -> Result<Id> {
        self.program(
            &[("x", qty)],
            json!({"type":"method","steps":[
                 {"op":"input","name":"x"},{"op":"equal","left":0,"right":0},
                 {"op":"decide","when":1,"support":1,"refute":1},
                 {"op":"choose","condition":2,"yes":0,"no":0}
            ]}),
            vec![link("result-type", qty)],
        )
    }

    pub(super) fn interpreter(&mut self, kind: Id, identity: Id, step: Id, stop: Id) -> Result<Id> {
        self.define(
            json!({"type":"machine","parameters":["x"]}),
            vec![
                named("parameter", "x", kind),
                link("result-type", kind),
                link("initialize", identity),
                link("halt", stop),
                link("step", step),
                link("output", identity),
            ],
        )
    }

    pub(super) fn counter(&mut self, qty: Id, unit: Id, threshold: i64) -> Result<(Id, Id, Id)> {
        let stop = self.above(qty, unit, threshold)?;
        let step = self.program(
            &[("x", qty)],
            json!({"type":"method","steps":[
                {"op":"input","name":"x"},{"op":"constant","value":[1,1]},
                {"op":"add","left":0,"right":1}
            ]}),
            vec![named("unit", "1", unit), link("result-type", qty)],
        )?;
        let identity = self.program(
            &[("x", qty)],
            json!({"type":"method","steps":[{"op":"input","name":"x"}]}),
            vec![link("result-type", qty)],
        )?;
        Ok((identity, step, stop))
    }
}

fn query(target: Id, arguments: &[Id], policy: Id) -> Result<Query> {
    budgeted_query(target, policy, arguments, 10_000)
}

#[test]
fn interpretations_bind_the_selected_arguments_and_preserve_each_result() -> Result<()> {
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let add = study.binary("add", qty, qty, qty)?;
    let two = study.number(unit, 2)?;
    let input = study.derive(add, &[("a", two), ("b", two)])?;
    let rule = study.above(qty, unit, 3)?;
    let strict = study.above(qty, unit, 5)?;
    let claim = study.put(Kind::Claim, json!({"predicate":"sufficient"}), vec![])?;
    let a = study.application(claim, rule, input)?;
    let b = study.application(claim, strict, input)?;
    let replacement = study.application(claim, rule, study.number(unit, 5)?)?;
    let labels = study.datatype(json!({
        "supported":[],"refuted":[],"unresolved":[],"yes":[],"no":[],"none":[],
        "unchecked":[],"reported":[],"defined-rule":[],"revisit-threshold":[],"wait":[]
    }))?;
    let cases = [
        ("a", json!(["standing", "first"]), "supported"),
        ("b", json!(["standing", "second"]), "refuted"),
        ("cited", json!(["cited", "first"]), "yes"),
        ("check", json!(["source_bytes", "first"]), "unchecked"),
        ("source", json!(["shared_source", "first", "second"]), "yes"),
        (
            "citations",
            json!(["same_citations", "first", "second"]),
            "yes",
        ),
        (
            "estimate",
            json!(["shared_derivation", "first", "second"]),
            "yes",
        ),
        (
            "same",
            json!(["same_assumptions", "first", "second"]),
            "yes",
        ),
        (
            "common",
            json!(["shared_assumption", "first", "second"]),
            "no",
        ),
        ("conditional", json!(["conditional", "first"]), "none"),
        ("method", json!(["method", "first"]), "defined-rule"),
        ("checked", json!(["checked", "first"]), "yes"),
        ("handling", json!(["source_handling", "first"]), "reported"),
        ("execution", json!(["execution", "first"]), "unchecked"),
        ("audit", json!(["audit", "first"]), "unchecked"),
    ];
    let args = cases.each_ref().map(|(name, _, _)| *name);
    let when = cases.each_ref().map(|(_, _, label)| [*label]);
    let facts: Value = cases
        .iter()
        .map(|(name, op, _)| (name.to_string(), op.clone()))
        .collect();
    let mut params: Vec<_> = args
        .iter()
        .map(|&name| named("parameter", name, labels))
        .collect();
    params.push(link("result-type", labels));
    let interpret = study.define(
        json!({"type":"evaluator","parameters":args,"cases":[
            {"when":when,"then":["revisit-threshold"]},
            {"when":vec!["_";args.len()],"then":["wait"]}
        ]}),
        params,
    )?;
    let plan = study.put(Kind::Plan, json!({"design":"compare thresholds"}), vec![])?;
    let synthesis = study.put(
        Kind::Derivation,
        json!({"facts":facts}),
        vec![
            link("plan", plan),
            link("method", interpret),
            named("argument", "first", a),
            named("argument", "second", b),
        ],
    )?;
    let policy = study.grants(Permissions {
        arguments: vec![a, b],
        synthesis: Some(synthesis),
        ..Permissions::default()
    })?;
    let none = study.policy(None)?;
    let head = study.db.snapshot_id("compare", Default::default())?;
    for ids in [[a, b], [b, a]] {
        let q = query(claim, &ids, policy)?;
        let r = checked(&study.db, head, &q, Standing::Contested)?;
        assert_eq!(r.argument_evidence[0].argument, ids[0]);
        assert!(r.dependencies.contains(&plan));
        let report = r.synthesis.as_ref().unwrap();
        for (name, _, expected) in &cases {
            assert_eq!(report.facts[*name], *expected, "fact {name}");
        }
        assert_eq!(
            serde_json::to_value(&report.calculation.value)?["constructor"],
            "revisit-threshold"
        );
        assert!(r.dependencies.contains(&interpret));
        support::assert_task(&r, |k| k.code == "adjudicate-conflict");
    }
    for ids in [vec![a], vec![a, replacement]] {
        let q = query(claim, &ids, policy)?;
        let r = checked(&study.db, head, &q, Standing::Supported)?;
        assert!(r.synthesis.is_none());
        support::assert_task(&r, |k| {
            k.code == "synthesis" && k.criterion.as_deref() == Some("synthesis_argument_mismatch")
        });
    }
    let q = query(claim, &[a], none)?;
    let r = checked(&study.db, head, &q, Standing::Unresolved)?;
    support::assert_task(&r, |k| {
        k.code == "unadmitted_argument" && k.argument == Some(a)
    });
    assert!(
        study
            .db
            .compute(head, policy, synthesis, None, 10000)
            .is_err()
    );
    Ok(())
}

#[test]
fn an_unknown_argument_still_charges_the_equation_call_signature() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let (identity, _, _) = s.counter(qty, unit, 2)?;
    let undecided = s.undecided(qty)?;
    let evaluator = s.program(
        &[("x", qty)],
        json!({"type":"evaluator","cases":[
            {"when":["n"], "then":{"call":"outer","args":[{"call":"inner","args":["n"]}]}}
        ]}),
        vec![
            named("function", "outer", identity),
            named("function", "inner", undecided),
            link("result-type", qty),
        ],
    )?;
    let derived = s.derive(evaluator, &[("x", s.number(unit, 1)?)])?;
    let policy = s.policy(None)?;
    let head = s.db.snapshot_id("nested calls", Default::default())?;
    let compute = |budget| s.db.compute(head, policy, derived, None, budget);
    let result = compute(100)?;
    assert_eq!(json!(result.value)["type"], "unknown");
    assert_eq!(result.operations, 30);
    assert_eq!(compute(30)?.value, result.value);
    rejects(compute(29), Problem::Budget)?;
    Ok(())
}

impl Study {
    fn fold_method(&mut self, seq: Id, qty: Id, step: Id, init: Option<Id>) -> Result<Id> {
        let mut steps = vec![
            json!({"op":"input","name":"xs"}),
            json!({"op":"input","name":"y"}),
        ];
        let mut imports = vec![link("result-type", qty)];
        if let Some(init) = init {
            steps.push(json!({"op":"call","args":[1]}));
            imports.push(named("function", "2", init));
        }
        imports.push(named("function", steps.len().to_string(), step));
        steps.push(json!({"op":"fold","sequence":0,"initial":steps.len()-1}));
        self.program(
            &[("xs", seq), ("y", qty)],
            json!({"type":"method","steps":steps}),
            imports,
        )
    }
}

#[test]
fn empty_and_pending_folds_check_the_step_without_executing_it() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let seq = s.sequence(qty)?;
    let step = s.binary("add", qty, qty, qty)?;
    let unknown = s.undecided(qty)?;
    let known = s.fold_method(seq, qty, step, None)?;
    let deferred = s.fold_method(seq, qty, step, Some(unknown))?;
    let x = s.number(unit, 1)?;
    let inspect = s.policy(Some(step))?;
    let execute = s.policy(None)?;
    for (method, items, operations, expected) in [
        (known, json!([]), 19, Some(1)),
        (deferred, json!([]), 29, None),
        (deferred, json!([2]), 30, None),
        (known, json!([2, 3]), 29, Some(6)),
    ] {
        let data = s.typed_reading(seq, s.source, json!({"value":items}))?;
        let id = s.derive(method, &[("xs", data), ("y", x)])?;
        let head = s.db.snapshot_id("fold use", Default::default())?;
        let compute = |policy, budget| s.db.compute(head, policy, id, None, budget);
        let result = compute(execute, operations)?;
        assert_eq!(result.operations, operations);
        assert_eq!(
            json!(result.value),
            match expected {
                Some(n) => json!({"type":"number","quantity":qty,"value":[n,1]}),
                None => json!({"type":"unknown"}),
            }
        );
        if method == known && items != json!([]) {
            rejects(compute(inspect, operations), Problem::Unadmitted(step))?;
        } else {
            let checked = compute(inspect, operations)?;
            assert_eq!(checked.unadmitted_imports, [step].into());
            assert_eq!(checked.value, result.value);
            assert_eq!(checked.operations, operations);
        }
        rejects(compute(execute, operations - 1), Problem::Budget)?;
    }
    Ok(())
}

#[test]
fn an_unexecuted_step_keeps_its_signature_without_charging_the_body() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let seq = s.sequence(qty)?;
    // The accumulator signature fits. Its body tries to conjoin two numbers.
    let step = s.binary("and", qty, qty, qty)?;
    let fold = s.fold_method(seq, qty, step, None)?;
    let initial = s.number(unit, 1)?;
    let inspect = s.policy(Some(step))?;
    let execute = s.policy(None)?;
    for (items, empty) in [(json!([]), true), (json!([2]), false)] {
        let data = s.typed_reading(seq, s.source, json!({"value":items}))?;
        let id = s.derive(fold, &[("xs", data), ("y", initial)])?;
        let head = s.db.snapshot_id("fold use", Default::default())?;
        let compute = |policy, budget| s.db.compute(head, policy, id, None, budget);
        if empty {
            let result = compute(inspect, 19)?;
            assert_eq!(json!(result.value)["value"], json!([1, 1]));
            assert_eq!(result.unadmitted_imports, [step].into());
            assert_eq!(result.operations, 19);
        } else {
            // One element read, the call, two inputs and the invalid operation.
            rejects(compute(inspect, 24), Problem::Unadmitted(step))?;
            rejects(compute(execute, 23), Problem::Budget)?;
            rejects(compute(execute, 24), Problem::Incompatible)?;
        }
    }
    Ok(())
}

#[test]
fn aligned_folds_keep_fixed_operands_in_order_even_with_a_pending_parameter() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let seq = s.sequence(qty)?;
    let unknown = s.undecided(qty)?;
    let step = s.program(
        &[
            ("state", qty),
            ("left", qty),
            ("right", qty),
            ("offset", qty),
        ],
        json!({"type":"method","steps":[
            {"op":"input","name":"state"},{"op":"input","name":"left"},
            {"op":"input","name":"right"},{"op":"input","name":"offset"},
            {"op":"subtract","left":0,"right":1},{"op":"add","left":4,"right":2},
            {"op":"subtract","left":5,"right":3}
        ]}),
        vec![link("result-type", qty)],
    )?;
    let initial = s.number(unit, 9)?;
    let offset = s.number(unit, 7)?;
    for pending in [false, true] {
        let mut steps = vec![
            json!({"op":"input","name":"a"}),
            json!({"op":"input","name":"b"}),
            json!({"op":"input","name":"start"}),
            json!({"op":"input","name":"extra"}),
        ];
        let mut links = vec![link("result-type", qty)];
        if pending {
            steps.push(json!({"op":"call","args":[3]}));
            links.push(named("function", "4", unknown));
        }
        links.push(named("function", steps.len().to_string(), step));
        steps.push(
            json!({"op":"fold","sequence":0,"aligned":[1],"initial":2,"args":[steps.len()-1]}),
        );
        let method = s.program(
            &[("a", seq), ("b", seq), ("start", qty), ("extra", qty)],
            json!({"type":"method","steps":steps}),
            links,
        )?;
        let approved = s.policy(None)?;
        let inspect = s.policy(Some(step))?;
        for (left, right) in [
            (vec![2, 3], vec![4, 8]),
            (vec![], vec![]),
            (vec![2], vec![4, 8]),
        ] {
            let a = s.typed_reading(seq, s.source, json!({"value":left}))?;
            let b = s.typed_reading(seq, s.source, json!({"value":right}))?;
            let id = s.derive(
                method,
                &[("a", a), ("b", b), ("start", initial), ("extra", offset)],
            )?;
            let head = s.db.snapshot_id("paired series", Default::default())?;
            let compute = |policy, budget| s.db.compute(head, policy, id, None, budget);
            if left.len() != right.len() {
                rejects(compute(approved, 1000), Problem::Incompatible)?;
                continue;
            }
            let result = compute(approved, 1000)?;
            let expected = left
                .iter()
                .zip(&right)
                .fold(9, |state, (x, y)| state - x + y - 7);
            assert_eq!(
                json!(result.value),
                if pending {
                    json!({"type":"unknown"})
                } else {
                    json!({"type":"number","quantity":qty,"value":[expected,1]})
                }
            );
            rejects(compute(approved, result.operations - 1), Problem::Budget)?;
            if pending || left.is_empty() {
                assert_eq!(compute(inspect, result.operations)?.value, result.value);
            } else {
                rejects(compute(inspect, 1000), Problem::Unadmitted(step))?;
            }
        }
    }
    Ok(())
}

#[test]
fn unknown_guards_do_not_choose_a_fallback_or_advance_a_machine_or_fold() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let (identity, step, _) = s.counter(qty, unit, 2)?;
    let unknown = s.returning(&[("x", qty)], None, &[2], "")?;
    let machine = s.interpreter(qty, identity, step, unknown)?;
    let seq = s.sequence(qty)?;
    let accumulate = s.program(
        &[("s", qty), ("x", qty)],
        json!({"type":"evaluator","cases":[
            {"when":["a","b"],"guard":{"call":"test","args":["a"]},"then":"a"},
            {"when":["_","b"],"then":"b"}
        ]}),
        vec![named("function", "test", unknown), link("result-type", qty)],
    )?;
    let fold = s.fold_method(seq, qty, accumulate, None)?;
    let x = s.number(unit, 1)?;
    let items = s.typed_reading(seq, s.source, json!({"value":[2,3]}))?;
    let reduced = s.derive(fold, &[("xs", items), ("y", x)])?;
    let stopped = s.derive(machine, &[("x", x)])?;
    let other = s.count()?;
    let wrong = s.unit(other, [1, 1])?;
    let policy = s.grants(Permissions {
        machines: vec![(machine, 0)],
        wasm: vec![(unknown, naome_protocol::science::WasmGrant::MAX)],
        ..Default::default()
    })?;
    let head =
        s.db.snapshot_id("pending transitions", Default::default())?;
    for datum in [stopped, reduced] {
        let run = |u| s.db.compute(head, policy, datum, Some(u), 1000);
        let result = run(unit)?;
        assert_eq!(json!(result.value)["type"], "unknown");
        assert_eq!(result.wasm[&unknown].calls, 1);
        if datum == stopped {
            assert_eq!(result.machines[&machine].transitions, 0);
        }
        rejects(run(wrong), Problem::Incompatible)?;
    }
    Ok(())
}

#[test]
fn the_recipient_caps_total_transitions_across_calls_and_can_retry() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let (identity, step, stop) = s.counter(qty, unit, 2)?;
    let machine = s.interpreter(qty, identity, step, stop)?;
    let bad = s.interpreter(qty, identity, stop, step)?;
    let repeated = s.program(
        &[("x", qty)],
        json!({"type":"method","steps":[
            {"op":"input","name":"x"},{"op":"call","args":[0]},
            {"op":"call","args":[0]},{"op":"add","left":1,"right":2}
        ]}),
        vec![
            named("function", "1", machine),
            named("function", "2", machine),
            link("result-type", qty),
        ],
    )?;
    let input = s.number(unit, 0)?;
    let computation = s.derive(repeated, &[("x", input)])?;
    let malformed = s.derive(bad, &[("x", input)])?;
    let no_transitions = s.derive(machine, &[("x", s.number(unit, 3)?)])?;
    let grant = |limit| {
        s.grants(Permissions {
            machines: vec![(machine, limit), (bad, 1)],
            ..Permissions::default()
        })
    };
    let none = s.policy(None)?;
    let full = grant(6)?;
    let short = grant(5)?;
    let zero = grant(0)?;
    let head = s.db.snapshot_id("portable", Default::default())?;
    let compute = |id, policy| s.db.compute(head, policy, id, None, 10000);
    rejects(
        compute(computation, none),
        Problem::UnapprovedMachine(machine),
    )?;
    rejects(compute(computation, short), Problem::MachineLimit(machine))?;
    rejects(compute(malformed, full), Problem::Incompatible)?;
    assert_eq!(
        compute(no_transitions, zero)?.machines[&machine].transitions,
        0
    );
    let result = compute(computation, full)?;
    let usage = &result.machines[&machine];
    assert_eq!((usage.calls, usage.transitions, usage.limit), (2, 6, 6));
    assert_eq!(serde_json::to_value(&result.value)?["value"], json!([6, 1]));
    for machines in [vec![(machine, 1), (machine, 2)], vec![(machine, 100001)]] {
        assert!(
            s.grants(Permissions {
                machines,
                ..Permissions::default()
            })
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn a_signed_objection_competes_with_a_computation_and_a_withdrawn_interpretation_cannot_hide_it()
-> Result<()> {
    use crate::support::fixture::{fixture_key, sign};
    let mut s = Study::new()?;
    let text =
        s.db.blob(
            b"Keep a promise unless it would cause harm.",
            Id::blob(PUBLIC),
        )?
        .id;
    let q = s.put(
        Kind::Question,
        json!({"question":"Is the obligation unconditional?"}),
        vec![],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"unconditional-duty"}),
        vec![link("question", q)],
    )?;
    let phrase = s.datatype(json!({"imperative":[]}))?;
    let first = s.typed_reading(phrase, text, json!({"value":["imperative"]}))?;
    let rule = s.program(
        &[("x", phrase)],
        json!({"type":"evaluator","cases":[
            {"when":[["imperative"]],"then":true}
        ]}),
        vec![],
    )?;
    let pro = s.application(claim, rule, first)?;
    let profile = s.db.document(
        &Document::new(
            Kind::Profile,
            "textual criticism",
            "reviewed-warrant",
            json!({"predicate":"unconditional-duty","reviewer_role":"reader","polarity":"con",
               "criteria":{"exception":"Is an exception explicitly stated?"}}),
            vec![],
        )?,
        Id::blob(PUBLIC),
    )?;
    let review = s.put(
        Kind::Assessment,
        json!({
            "criterion":"exception","status":"pass","observation":"There is an unless clause.",
            "reason":"The exception limits the imperative.","limits":"This text only.",
            "assumptions":["Ordinary reading."]
        }),
        vec![
            link("claim", claim),
            link("warrant-profile", profile),
            link("source-input", text),
        ],
    )?;
    sign(&s.db, review, SCOPE, "reader", 10)?;
    let con = s.put(
        Kind::Argument,
        json!({"method":"reviewed-warrant"}),
        vec![
            link("claim", claim),
            link("warrant-profile", profile),
            link("review", review),
        ],
    )?;
    let vocabulary = s.datatype(json!({
        "supported":[],"refuted":[],"unresolved":[],"check-exception":[],"defer":[]
    }))?;
    let reader = s.program(
        &[("literal", vocabulary), ("critique", vocabulary)],
        json!({"type":"evaluator","cases":[
            {"when":[["supported"],["refuted"]],"then":["check-exception"]},
            {"when":["_","_"],"then":["defer"]}
        ]}),
        vec![link("result-type", vocabulary)],
    )?;
    let synthesis = s.put(
        Kind::Derivation,
        json!({"facts":{"literal":["standing","left"],"critique":["standing","right"]}}),
        vec![
            link("method", reader),
            named("argument", "left", pro),
            named("argument", "right", con),
        ],
    )?;
    let mut grants = Permissions {
        arguments: vec![pro],
        synthesis: Some(synthesis),
        ..Permissions::default()
    }
    .document("reviewer", &s.definitions)?;
    let key = hex::encode(fixture_key(10).verifying_key().to_bytes());
    grants
        .fields
        .insert("keys".into(), json!({"reader":[key],"notice":[key]}));
    grants.inputs.push(link("warrant-profile", profile));
    let policy = s.db.document(&grants, Id::blob(PUBLIC))?;
    let before = s.db.snapshot_id("prior", Default::default())?;
    let (id, r) =
        s.db.assess_and_deposit(before, &query(claim, &[pro, con], policy)?)?;
    assert_eq!(r.result, Some(Standing::Contested));
    assert_eq!(r.argument_evidence[1].reviews[0].review, review);
    assert_eq!(r.synthesis.as_ref().unwrap().facts["critique"], "refuted");
    let notice = s.withdraw(reader, "Interpretation needs revision.")?;
    sign(&s.db, notice, SCOPE, "notice", 10)?;
    let next = s.db.snapshot("after", [before].into())?;
    let update = s.db.reassess(next.id()?, id, &[], None)?;
    assert_eq!(update.receipt.result, Some(Standing::Contested));
    assert!(update.receipt.synthesis.is_none());
    assert!(
        update
            .receipt
            .open_tasks
            .keys()
            .any(|k| k.code == "synthesis"
                && k.criterion.as_deref() == Some("synthesis_premise_challenged"))
    );
    let view = s.db.question(&next, q, 1000, None)?;
    let record = view.records.iter().find(|r| r.id == id).unwrap();
    assert_eq!(record.synthesis, r.synthesis);
    assert!(s.db.replay_local_assessment(id)?.matches);
    assert!(s.db.replay_local_assessment(update.id)?.matches);
    Ok(())
}

#[test]
fn forwarding_checks_the_computations_sources_and_shared_recipient_budget() -> Result<()> {
    use crate::support::fixture::{fixture_key, sign};
    use naome_protocol::evaluation::ReceiptBranch;
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let (identity, step, stop) = study.counter(qty, unit, 99)?;
    let machine = study.interpreter(qty, identity, step, stop)?;
    let rule = study.program(
        &[("x", qty)],
        json!({"type":"rule","steps":[
            {"op":"input","name":"x"},{"op":"call","args":[0]},{"op":"call","args":[1]}
        ]}),
        vec![
            named("function", "1", machine),
            named("function", "2", stop),
        ],
    )?;
    let claim = study.put(Kind::Claim, json!({"predicate":"terminates-above"}), vec![])?;
    let a = study.application(claim, rule, study.number(unit, 0)?)?;
    let b = study.application(claim, rule, study.number(unit, 1)?)?;
    let policy = |name, arguments, limit| -> Result<_> {
        let mut doc = Permissions {
            arguments,
            machines: vec![(machine, limit)],
            ..Default::default()
        }
        .document(name, &study.definitions)?;
        let key = hex::encode(fixture_key(11).verifying_key().to_bytes());
        doc.fields.insert("keys".into(), json!({"assessor":[key]}));
        doc.fields
            .insert("source_required_for".into(), json!(["terminates-above"]));
        study.db.document(&doc, Id::blob(PUBLIC))
    };
    let issuer = policy("issuer", vec![a, b], 100)?;
    let head = study.db.snapshot_id("first", Default::default())?;
    let (original, receipt) = study
        .db
        .assess_and_deposit(head, &query(claim, &[a, b], issuer)?)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    // Both arguments use the same permission. A fresh calculation gets
    // the full transition allowance, even after an earlier failure.
    assert_eq!(receipt.branches.len(), 2);
    let total: usize = receipt
        .branches
        .iter()
        .zip([100, 99])
        .map(|(branch, expected)| match branch {
            ReceiptBranch::Calculation { calculation } => {
                let usage = &calculation.machines[&machine];
                assert_eq!(
                    (usage.calls, usage.transitions, usage.limit),
                    (1, expected, 100)
                );
                calculation.operations
            }
            _ => panic!("missing calculation"),
        })
        .sum();
    sign(&study.db, original, SCOPE, "assessor", 11)?;
    let forwarded = study.put(
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", claim), link("receipt", original)],
    )?;
    let full = policy("recipient", vec![a, b], 120)?;
    let limited = policy("recipient", vec![a, b], 99)?;
    let partial = policy("recipient", vec![b], 100)?;
    let next = study.db.snapshot_id("signed", [head].into())?;
    for pair in [[a, b], [b, a]] {
        let r = checked(
            &study.db,
            next,
            &query(claim, &pair, limited)?,
            Standing::Supported,
        )?;
        assert_eq!(r.branches.len(), 1);
        for proof in &r.argument_evidence {
            let expected = if proof.argument == a {
                Standing::Unresolved
            } else {
                Standing::Supported
            };
            assert_eq!(proof.result, Some(expected));
        }
        support::assert_task(&r, |task| {
            task.code == "machine_transition_limit" && task.argument == Some(a)
        });
    }
    for (selected, budget, expected) in [
        (full, total, None),
        (full, total - 1, Some("science_budget_exhausted")),
        (limited, total, Some("machine_transition_limit")),
        (partial, total, Some("unadmitted_argument")),
    ] {
        let mut q = query(claim, &[forwarded], selected)?;
        q.budget = budget;
        let (id, r) = study.db.assess_and_deposit(next, &q)?;
        if let Some(code) = expected {
            assert_eq!(r.result, Some(Standing::Unresolved), "{r:?}");
            support::assert_task(&r, |k| k.code == code);
        } else {
            assert_eq!(r.result, Some(Standing::Supported), "{r:?}");
            assert_eq!(r.argument_evidence[0].sources.len(), 2);
            for p in &receipt.argument_evidence {
                assert!(p.sources.is_subset(&r.argument_evidence[0].sources));
            }
        }
        assert!(study.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn an_interpretation_cannot_borrow_future_data_or_change_the_evidence_standing() -> Result<()> {
    use naome_protocol::evaluation::{ReassessmentLimits, assess_with_coverage};
    let (mut study, count, unit) = Study::with_unit([1, 1])?;
    let claim = study.put(Kind::Claim, json!({"predicate":"present"}), vec![])?;
    let rule = study.above(count, unit, 0)?;
    let a = study.application(claim, rule, study.number(unit, 1)?)?;
    let labels = study.datatype(json!({"supported":[]}))?;
    let (identity, step, stop) = study.counter(count, unit, 99)?;
    let machine = study.interpreter(count, identity, step, stop)?;
    let interpretation = study.program(
        &[("status", labels), ("sample", count)],
        json!({"type":"evaluator","cases":[
            {"when":[["supported"],"n"],"then":{"call":"complete","args":["n"]}}
        ]}),
        vec![
            named("function", "complete", machine),
            link("result-type", count),
        ],
    )?;
    let source = Id::blob(b"available later");
    let compare_with = |source| -> Result<_> {
        let estimate = study.put(
            Kind::Occurrence,
            json!({"value":[10,1]}),
            vec![link("source-input", source), link("unit", unit)],
        )?;
        let compare = study.put(
            Kind::Derivation,
            json!({"facts":{"status":["standing","trial"]}}),
            vec![
                named("argument", "trial", a),
                link("method", interpretation),
                named("input", "sample", estimate),
            ],
        )?;
        let policy = study.grants(Permissions {
            arguments: vec![a],
            machines: vec![(machine, 90)],
            synthesis: Some(compare),
            ..Default::default()
        })?;
        Ok((estimate, compare, policy))
    };
    let (estimate, compare, policy) = compare_with(source)?;
    let (_, _, rejected) = compare_with(claim)?;
    let before = study.db.snapshot("before", Default::default())?;
    let (unsupported, _) =
        assess_with_coverage(&study.db, &before, &query(claim, &[a], rejected)?)?;
    assert_eq!(unsupported.result, Some(Standing::Supported));
    assert!(unsupported.synthesis.is_none());
    support::assert_task(&unsupported, |key| {
        key.code == "synthesis" && key.criterion.as_deref() == Some("invalid_science_record")
    });
    let mut q = query(claim, &[a], policy)?;
    let (pending, reasons) = assess_with_coverage(&study.db, &before, &q)?;
    assert_eq!(pending.result, Some(Standing::Supported));
    assert!(pending.synthesis.is_none());
    assert!(pending.frontier.contains(&source));
    assert!(reasons.unavailable_input.contains(&source));
    support::assert_task(&pending, |key| {
        key.code == "synthesis"
            && key.criterion.as_deref() == Some("science_input_unavailable")
            && key.inputs.contains(&source)
    });
    assert_eq!(
        study.db.blob(b"available later", Id::blob(PUBLIC))?.id,
        source
    );
    let after = study.db.snapshot("after", [before.id()?].into())?;
    let expected = assess_with_coverage(&study.db, &after, &q)?.0;
    let result = expected.synthesis.as_ref().unwrap();
    assert_eq!(result.calculation.machines[&machine].transitions, 90);
    assert_eq!(result.calculation.sources, [(estimate, source)].into());
    assert_eq!(expected.argument_evidence, pending.argument_evidence);
    assert!(
        !expected.argument_evidence[0]
            .sources
            .iter()
            .any(|s| s.source == source)
    );

    q.budget = result.calculation.operations - 1;
    let report = study.db.assess_and_deposit_report(after.id()?, &q)?;
    assert_eq!(report.receipt.result, Some(Standing::Supported));
    assert!(report.receipt.synthesis.is_none());
    assert!(report.coverage_reasons.step_budget.contains(&compare));
    assert!(
        report
            .receipt
            .open_tasks
            .keys()
            .any(|key| key.code == "synthesis"
                && key.criterion.as_deref() == Some("science_budget_exhausted"))
    );
    let next = study.db.snapshot_id("retry", [after.id()?].into())?;
    let update = study.db.reassess_with_limits(
        next,
        report.id,
        &[],
        None,
        ReassessmentLimits {
            budget: Some(result.calculation.operations),
            byte_limit: None,
        },
    )?;
    assert_eq!(update.receipt.synthesis, expected.synthesis);
    assert_eq!(update.receipt.result, report.receipt.result);
    assert!(
        update
            .cleared_open_tasks
            .keys()
            .any(|key| key.code == "synthesis")
    );
    assert!(study.db.replay_local_assessment(report.id)?.matches);
    assert!(study.db.replay_local_assessment(update.id)?.matches);
    let mut incomplete = q;
    incomplete.budget = 10000;
    incomplete.required_notices = vec![a];
    let (open, _) = assess_with_coverage(&study.db, &after, &incomplete)?;
    assert!(!open.horizon_complete);
    assert!(open.synthesis.is_none());
    assert!(!open.checks.iter().any(|check| check.test == "synthesis"));
    Ok(())
}

#[test]
fn an_explicit_non_score_claim_keeps_the_ordinary_result() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(qty, unit, 4)?;
    let policy = s.policy(None)?;
    let value = s.number(unit, 5)?;
    let claim = |fields| s.submission(rule, fields, "x", value, policy);
    let implicit = claim(json!({"predicate":"above-four"}))?;
    let ordinary = claim(json!({"predicate":"above-four","score_only":false}))?;
    let malformed = claim(json!({"predicate":"above-four","score_only":0}))?;
    let extra = claim(json!({"predicate":"above-four","score_only":false,"unchecked":false}))?;
    let score = claim(json!({"predicate":"above-four","score_only":true}))?;
    let head = s.db.snapshot_id("scores", Default::default())?;
    for query in [&implicit, &ordinary] {
        let (receipt, result) = s.db.assess_and_deposit(head, query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        assert!(s.db.replay_local_assessment(receipt)?.matches);
        let saved = s.db.snapshot_id("receipts", Default::default())?;
        assert!(
            !s.db
                .read(saved, receipt, "read")?
                .fields
                .contains_key("score_only")
        );
    }
    unresolved(&s.db, head, &extra, Problem::Invalid)?;
    let invalid = checked(&s.db, head, &malformed, Standing::Unresolved)?;
    support::assert_check(&invalid, |c| {
        c.test == "query completeness"
            && c.basis == "invalid score request"
            && c.status == naome_protocol::evaluation::Status::Unknown
    });
    let (_, refused) = s.db.assess_and_deposit(head, &score)?;
    assert!(refused.result.is_none());
    assert!(!refused.open_tasks.is_empty());
    Ok(())
}
