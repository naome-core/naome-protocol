//! No constructor or inference rule in these examples is registered in Rust.
use super::*;

impl Study {
    fn term(&self, schema: Id, term: Value) -> Result<Id> {
        let source = self
            .db
            .blob(&serde_json::to_vec(&term)?, Id::blob(PUBLIC))?
            .id;
        self.put(
            Kind::Occurrence,
            json!({"value":term}),
            vec![link("type", schema), link("source-input", source)],
        )
    }

    fn prove(&self, checker: Id, proof: Id, goal: Value, policy: Id) -> Result<Query> {
        self.submission(
            checker,
            json!({"predicate":"derivable","goal":goal}),
            "proof",
            proof,
            policy,
        )
    }
}

#[test]
fn a_recipient_rechecks_a_recursive_proof_and_admits_each_axiom_separately() -> Result<()> {
    let mut s = Study::new()?;
    let formula = s.datatype(json!({
        "P":[],"Q":[],"R":[],"implies":["self","self"]
    }))?;
    let proof = s.datatype(json!({
        "p":[],"pq":[],"qr":[],"apply":["self","self"]
    }))?;
    let mut axiom = |value| {
        s.define(
            json!({"type":"assumption","value":value}),
            vec![link("type", formula)],
        )
    };
    let p = axiom(json!(["P"]))?;
    let pq = axiom(json!(["implies", ["P"], ["Q"]]))?;
    let qr = axiom(json!(["implies", ["Q"], ["R"]]))?;
    // The repeated variable requires the exact antecedent, including its type.
    let detach = s.define(
        json!({"type":"evaluator","parameters":["major","minor"],"cases":[
            {"when":[["implies","a","b"],"a"],"then":"b"}
        ]}),
        vec![
            named("parameter", "major", formula),
            named("parameter", "minor", formula),
            link("result-type", formula),
        ],
    )?;
    let check = s.define(
        json!({"type":"evaluator","parameters":["proof"],"cases":[
            {"when":[["p"]],"then":{"assume":"p"}},
            {"when":[["pq"]],"then":{"assume":"pq"}},
            {"when":[["qr"]],"then":{"assume":"qr"}},
            {"when":[["apply","x","y"]],"then":{"call":"detach","args":[
                {"call":"self","args":["x"]},{"call":"self","args":["y"]}
            ]}}
        ]}),
        vec![
            named("parameter", "proof", proof),
            link("result-type", formula),
            named("function", "detach", detach),
            named("assumption", "p", p),
            named("assumption", "pq", pq),
            named("assumption", "qr", qr),
        ],
    )?;
    let valid = s.term(proof, json!(["apply", ["qr"], ["apply", ["pq"], ["p"]]]))?;
    let invalid = s.term(proof, json!(["apply", ["qr"], ["p"]]))?;
    let policy = s.policy(None)?;
    let q = s.prove(check, valid, json!(["R"]), policy)?;
    let incorrect = s.prove(check, invalid, json!(["R"]), policy)?;
    let swapped = s.prove(check, valid, json!(["Q"]), policy)?;
    let derivation = s.derive(check, &[("proof", valid)])?;
    let short = s.derive(check, &[("proof", s.term(proof, json!(["p"]))?)])?;
    let withheld = s.policy(Some(qr))?;
    let snapshot = s.db.snapshot("proof", Default::default())?;
    let head = snapshot.id()?;
    let report = checked(&s.db, head, &q, Standing::Supported)?;
    let calculation = s.db.compute(head, policy, derivation, None, 1000)?;
    assert_eq!(calculation.assumptions, [p, pq, qr].into());
    let premise = s.db.compute(head, policy, short, None, 1000)?;
    assert_eq!(premise.assumptions, [p].into());
    assert_eq!(premise.definitions, calculation.definitions);
    let partial = s.db.compute(head, withheld, short, None, 1000)?;
    assert_eq!(partial.assumptions, [p].into());
    assert_eq!(partial.unadmitted_imports, [qr].into());
    assert!(premise.unadmitted_imports.is_empty());
    assert_eq!(partial.definitions, calculation.definitions);
    assert_eq!(partial.value, premise.value);
    rejects(
        s.db.compute(head, withheld, derivation, None, 1000),
        Problem::Unadmitted(qr),
    )?;
    assert_eq!(
        serde_json::to_value(&calculation.value)?["constructor"],
        "R"
    );
    assert_eq!(
        calculation.definitions,
        s.definitions.iter().copied().collect()
    );

    let peer = Archive::memory()?;
    peer.merge_head(&s.db, snapshot.id()?)?;
    for omitted in [Some(pq), Some(detach), Some(check), None] {
        let selected = s.selected(omitted);
        let mut local = q.clone();
        local.policy = peer.science_policy("second lab", &selected, Id::blob(PUBLIC))?;
        let h = peer.snapshot_id("review", [head].into())?;
        if let Some(id) = omitted {
            unresolved(&peer, h, &local, Problem::Unadmitted(id))?;
        } else {
            assert_eq!(
                checked(&peer, h, &local, Standing::Supported)?.branches,
                report.branches
            );
        }
    }
    for (query, reason) in [
        (incorrect, "no_matching_case"),
        (swapped, "conclusion_mismatch"),
    ] {
        let open = checked(&peer, head, &query, Standing::Unresolved)?;
        assert!(
            open.open_tasks.keys().any(|k| k.code == reason),
            "{:?}",
            open.open_tasks
        );
    }
    Ok(())
}

#[test]
fn an_integer_square_root_uses_guarded_iteration_and_exact_arithmetic_in_both_directions()
-> Result<()> {
    use naome_protocol::science::{Fraction, Value as Computed};
    let mut s = Study::new()?;
    let dimensionless = s.define(json!({"type":"dimension","powers":[]}), vec![])?;
    let number = s.define(
        json!({"type":"quantity"}),
        vec![link("dimension", dimensionless)],
    )?;
    let unit = s.unit(number, [1, 1])?;
    let increment = s.binary("add", number, number, number)?;
    let subtract = s.binary("subtract", number, number, number)?;
    let at_least = s.define(
        json!({"type":"rule","parameters":["n","odd"],"steps":[
            {"op":"input","name":"n"},{"op":"input","name":"odd"},
            {"op":"greater","left":1,"right":0},{"op":"not","input":2}
        ]}),
        vec![
            named("parameter", "n", number),
            named("parameter", "odd", number),
        ],
    )?;
    // Consecutive squares differ by consecutive positive odd numbers.
    let reduce = s.define(json!({"type":"evaluator",
        "parameters":["n","odd","root","one","two"],"cases":[
            {"when":["n","odd","r","one","two"],"guard":{"call":"enough","args":["n","odd"]},
             "then":{"call":"self","args":[{"call":"sub","args":["n","odd"]},
                    {"call":"add","args":["odd","two"]},{"call":"add","args":["r","one"]},"one","two"]}},
            {"when":["_","_","r","_","_"],"then":"r"}
        ]}), vec![
            named("parameter","n",number),named("parameter","odd",number),
            named("parameter","root",number),named("parameter","one",number),named("parameter","two",number),
            link("result-type",number), named("function","enough",at_least),
            named("function","sub",subtract),named("function","add",increment),
        ])?;
    let root = s.define(
        json!({"type":"method","parameters":["x"],"steps":[
        {"op":"input","name":"x"},{"op":"constant","value":[0,1]},
        {"op":"constant","value":[1,1]},{"op":"constant","value":[2,1]},
        {"op":"call","args":[0,1]},{"op":"call","args":[0,2,1,2,3]}
    ],"requires":[4]}),
        vec![
            named("parameter", "x", number),
            link("result-type", number),
            named("unit", "1", unit),
            named("unit", "2", unit),
            named("unit", "3", unit),
            named("function", "4", at_least),
            named("function", "5", reduce),
        ],
    )?;
    let policy = s.policy(None)?;
    let derive = |n| s.derive(root, &[("x", s.number(unit, n)?)]);
    let invalid = derive(-1)?;
    let mut cases = Vec::new();
    for n in [
        0, 1, 2, 3, 4, 8, 9, 10, 99, 100, 101, 1023, 1024, 1025, 10_000,
    ] {
        cases.push((n, derive(n)?));
    }
    let head = s.db.snapshot_id("numbers", Default::default())?;
    let compute = |id, budget| s.db.compute(head, policy, id, None, budget);
    for (n, id) in cases {
        let c = compute(id, 10_000)?;
        assert_eq!(
            c.value,
            Computed::Number {
                quantity: number,
                unit: None,
                value: Fraction::new(n.isqrt(), 1)?
            }
        );
        rejects(compute(id, c.operations - 1), Problem::Budget)?;
        assert_eq!(compute(id, c.operations)?.operations, c.operations);
    }
    rejects(compute(invalid, 10_000), Problem::Prerequisite)?;
    Ok(())
}

#[test]
fn an_interpretation_checks_the_exact_source_and_can_abstain() -> Result<()> {
    let mut s = Study::new()?;
    // The local transcription convention covers the entire original binary message.
    let marks = s.define(
        json!({"type":"datatype","constructors":{
            "pair":["self","self"],"north":[],"east":[],"unclear":[]},
            "tokens":{"pair":"","north":"4e","east":"45","unclear":"ff"}
        }),
        vec![],
    )?;
    let rule = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":[["pair",["north"],["east"]]],"then":true},
            {"when":[["pair",["east"],["north"]]],"then":false}
        ]}),
        vec![named("parameter", "x", marks)],
    )?;
    let read = |source: &[u8], left: &str, right: &str| {
        let source = s.db.blob(source, Id::blob(PUBLIC))?.id;
        s.put(
            Kind::Occurrence,
            json!({"value":["pair",[left],[right]]}),
            vec![link("source-input", source), link("type", marks)],
        )
    };
    let correct = read(b"NE", "north", "east")?;
    let refuted = read(b"EN", "east", "north")?;
    let unclear = read(b"N\xff", "north", "unclear")?;
    let incorrect = read(b"EN", "north", "east")?;
    let policy = s.policy(None)?;
    for (input, expected, code) in [
        (correct, Standing::Supported, None),
        (refuted, Standing::Refuted, None),
        (unclear, Standing::Unresolved, Some("no_matching_case")),
        (
            incorrect,
            Standing::Unresolved,
            Some("source_bytes_mismatch"),
        ),
    ] {
        let query = s.query(rule, input, policy)?;
        let head = s.db.snapshot_id("reading", Default::default())?;
        let result = checked(&s.db, head, &query, expected)?;
        if let Some(code) = code {
            assert!(result.open_tasks.keys().any(|key| key.code == code));
        }
        let calc = s.db.compute(head, policy, input, None, 1000);
        if input == incorrect {
            let problem = calc.unwrap_err().downcast::<Problem>()?;
            assert_eq!(problem.code(), "source_bytes_mismatch");
            assert_eq!(problem.input(), Some(input));
        } else {
            assert_eq!(
                serde_json::to_value(calc?)?["matched_source_bytes"],
                json!([input])
            );
        }
    }
    Ok(())
}

#[test]
fn recursive_evaluators_share_the_callers_limits_even_when_terms_share_storage() -> Result<()> {
    use naome_protocol::science::{MAX_DEPTH, MAX_ITEMS, MAX_RESULT_NODES};
    let mut s = Study::new()?;
    let tree = s.datatype(json!({
        "z":[],"s":["self"],"pair":["self","self"]
    }))?;
    let input = s.term(tree, json!(["z"]))?;
    let mut eval = |body: Value| {
        s.define(
            json!({"type":"evaluator","parameters":["x"],
        "cases":[{"when":["x"],"then":body}]}),
            vec![named("parameter", "x", tree), link("result-type", tree)],
        )
    };
    let looping = eval(json!({"call":"self","args":["x"]}))?;
    let recursive = eval(json!(["s",{"call":"self","args":["x"]}]))?;
    let explosive = eval(json!({"call":"self","args":[["pair","x","x"]]}))?;
    let nodes = [
        (s.derive(looping, &[("x", input)])?, Problem::Budget),
        (s.derive(recursive, &[("x", input)])?, Problem::Depth),
        (s.derive(explosive, &[("x", input)])?, Problem::Limit),
    ];
    let mut term = json!(["z"]);
    for _ in 0..MAX_DEPTH {
        term = json!(["s", term]);
    }
    let inside = s.term(tree, term.clone())?;
    let outside = s.term(tree, json!(["s", term]))?;
    let identity = s.define(
        json!({"type":"evaluator","parameters":["proof"],"cases":[{"when":["x"],"then":"x"}]}),
        vec![named("parameter", "proof", tree), link("result-type", tree)],
    )?;

    // Nine compact calls can return more expanded nodes than a receipt can retain.
    let mut full = json!(["z"]);
    for _ in 0..(MAX_ITEMS.ilog2() - 1) {
        full = json!(["pair", full, full]);
    }
    let full = s.term(tree, json!(["s", full]))?;
    let sequence = s.define(json!({"type":"sequence"}), vec![link("item-type", tree)])?;
    let mut edges = vec![link("type", sequence)];
    for i in 0..=MAX_RESULT_NODES / MAX_ITEMS {
        let n = i.to_string();
        let method = s.define(
            json!({"type":"evaluator","parameters":[n],
            "cases":[{"when":["x"],"then":"x"}]}),
            vec![named("parameter", &n, tree), link("result-type", tree)],
        )?;
        edges.push(named("item", &n, s.derive(method, &[(&n, full)])?));
    }
    let too_many = s.put(Kind::Occurrence, json!({}), edges.clone())?;
    edges.pop();
    let fits = s.put(Kind::Occurrence, json!({}), edges)?;
    let policy = s.policy(None)?;
    let boundary = s.prove(identity, inside, term, policy)?;
    let head = s.db.snapshot_id("limits", Default::default())?;
    let compute = |id| s.db.compute(head, policy, id, None, 100_000);
    compute(inside)?;
    compute(fits)?;
    for (id, problem) in nodes
        .into_iter()
        .chain([(outside, Problem::Depth), (too_many, Problem::Limit)])
    {
        rejects(compute(id), problem)?;
    }
    assert_eq!(head, s.db.snapshot_id("limits", Default::default())?);
    checked(&s.db, head, &boundary, Standing::Supported)?;
    Ok(())
}

#[test]
fn symbolic_expressions_keep_the_units_and_sources_of_their_leaves() -> Result<()> {
    use naome_protocol::science::{Fraction, Value as Computed};
    let (mut s, amount, whole) = Study::with_unit([1, 1])?;
    let half = s.unit(amount, [1, 2])?;
    let other = s.define(
        json!({"type":"quantity"}),
        vec![
            link("dimension", s.definitions[0]),
            link("previous-version", amount),
        ],
    )?;
    let wrong = s.unit(other, [1, 1])?;
    let formula = s.define(
        json!({"type":"datatype","constructors":{
            "lit":["amount"],"sum":["self","self"],"unknown":[]
        }}),
        vec![named("component-type", "amount", amount)],
    )?;
    let add = s.binary("add", amount, amount, amount)?;
    let reduce = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":[["lit","n"]],"then":"n"},
            {"when":[["sum","l","r"]],"then":{"call":"add","args":[
                {"call":"self","args":["l"]},{"call":"self","args":["r"]}
            ]}}
        ]}),
        vec![
            named("parameter", "x", formula),
            link("result-type", amount),
            named("function", "add", add),
        ],
    )?;
    let compare = s.above(amount, whole, 2)?;
    let verdict = s.define(json!({"type":"evaluator","parameters":["x"],"cases":[
        {"when":["e"],"guard":{"call":"enough","args":[{"call":"eval","args":["e"]}]},"then":true},
        {"when":["_"],"then":false}
    ]}), vec![named("parameter","x",formula),named("function","enough",compare),
              named("function","eval",reduce)])?;
    let policy = s.policy(None)?;
    let a = s.number(whole, 1)?;
    let b = s.number(half, 3)?;
    let reported = |second: Id| {
        s.put(
            Kind::Occurrence,
            json!({"value":["sum",["lit","a"],["lit","b"]]}),
            vec![
                link("source-input", s.source),
                link("type", formula),
                named("input", "a", a),
                named("input", "b", second),
            ],
        )
    };
    let correct = reported(b)?;
    let mismatch = reported(s.number(wrong, 3)?)?;
    let unknown = s.term(formula, json!(["unknown"]))?;
    let derived = s.derive(reduce, &[("x", correct)])?;
    let supported = s.query(verdict, correct, policy)?;
    let missing = s.query(verdict, unknown, policy)?;
    let head = s.db.snapshot_id("expression", Default::default())?;
    let run = |input| s.db.compute(head, policy, input, None, 1000);
    let calculation = run(derived)?;
    assert_eq!(
        calculation.value,
        Computed::Number {
            quantity: amount,
            unit: None,
            value: Fraction::new(5, 2)?
        }
    );
    assert_eq!(
        calculation
            .sources
            .iter()
            .map(|(id, _)| *id)
            .collect::<std::collections::BTreeSet<_>>(),
        [a, b, correct].into()
    );
    rejects(run(mismatch), Problem::Incompatible)?;
    checked(&s.db, head, &supported, Standing::Supported)?;
    // Missing information in a guard cannot select the false catch-all branch.
    unresolved(&s.db, head, &missing, Problem::NoCase(reduce))?;
    Ok(())
}

#[test]
fn malformed_cases_and_type_substitutions_cannot_hide_behind_an_earlier_match() -> Result<()> {
    let mut s = Study::new()?;
    let t = s.datatype(json!({"A":[],"B":[]}))?;
    let revised = s.define(
        json!({"type":"datatype","constructors":{"A":[],"B":[]}}),
        vec![link("previous-version", t)],
    )?;
    let input = s.term(t, json!(["A"]))?;
    let newer = s.term(revised, json!(["A"]))?;
    let mut cases = vec![];
    for (second, problem) in [
        (json!({"when":[["B"]],"then":{"future":true}}), None),
        (json!({"when":[["B"]],"then":"unbound"}), None),
        (
            json!({"when":[["B"]],"then":{"call":"self","args":[]}}),
            None,
        ),
        (json!({"when":[["B"]],"then":true,"extra":false}), None),
        (
            json!({"when":[["A","extra"]],"then":true}),
            Some(Problem::Incompatible),
        ),
        (
            json!({"when":[["unknown"]],"then":true}),
            Some(Problem::Incompatible),
        ),
        (
            json!({"when":["x"],"guard":"x","then":true}),
            Some(Problem::Incompatible),
        ),
    ] {
        let rule = s.define(
            json!({"type":"evaluator","parameters":["x"],"cases":[
                {"when":[["A"]],"then":true},second
            ]}),
            vec![named("parameter", "x", t)],
        )?;
        cases.push((
            rule,
            input,
            problem.unwrap_or(Problem::InvalidDefinition(rule)),
        ));
    }
    let valid = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":[["A"]],"then":true},{"when":["_"],"then":false}
        ]}),
        vec![named("parameter", "x", t)],
    )?;
    cases.push((valid, newer, Problem::Incompatible));
    // An assessment predicate needs the argument evidence. It is not a
    // zero-argument function, even inside a guard that never executes.
    let predicate = s.define(
        json!({"type":"rule","predicate":"observed","parameters":[],
            "steps":[{"op":"observe","test":"present","role":"sample"}]}),
        vec![],
    )?;
    let checker = s.define(
        json!({"type":"evaluator","parameters":["proof"],"cases":[
            {"when":[["A"]],"then":["A"]},
            {"when":[["B"]],"guard":{"call":"lookup","args":[]},"then":["B"]}
        ]}),
        vec![
            named("parameter", "proof", t),
            link("result-type", t),
            named("function", "lookup", predicate),
        ],
    )?;
    let policy = s.policy(None)?;
    for (proof, goal) in [
        (input, json!(["A"])),
        (s.term(t, json!(["B"]))?, json!(["B"])),
    ] {
        let query = s.prove(checker, proof, goal, policy)?;
        let head = s.db.snapshot_id("guard import", Default::default())?;
        unresolved(&s.db, head, &query, Problem::Incompatible)?;
    }
    for (rule, value, problem) in cases {
        let q = s.query(rule, value, policy)?;
        let h = s.db.snapshot_id("validation", Default::default())?;
        assert!(unresolved(&s.db, h, &q, problem)?.branches.is_empty());
    }
    let query = s.query(valid, input, policy)?;
    let h = s.db.snapshot_id("valid", Default::default())?;
    checked(&s.db, h, &query, Standing::Supported)?;
    Ok(())
}

#[test]
fn a_withdrawn_axiom_reopens_its_proof_but_not_its_historical_receipt() -> Result<()> {
    use crate::support::fixture::sign;
    let mut s = Study::new()?;
    let formula = s.datatype(json!({"A":[],"B":[]}))?;
    let first = s.define(
        json!({"type":"assumption","value":["A"]}),
        vec![link("type", formula)],
    )?;
    let second = s.define(
        json!({"type":"assumption","value":["B"]}),
        vec![link("type", formula)],
    )?;
    let mut checker = |id| {
        s.define(
            json!({"type":"evaluator","parameters":["proof"],"cases":[
                {"when":["_"],"then":{"assume":"premise"}}
            ]}),
            vec![
                named("parameter", "proof", formula),
                link("result-type", formula),
                named("assumption", "premise", id),
            ],
        )
    };
    let a = checker(first)?;
    let b = checker(second)?;
    let policy = s.notice_policy(None)?;
    let proof = s.term(formula, json!(["A"]))?;
    let affected = s.prove(a, proof, json!(["A"]), policy)?;
    let control = s.prove(b, proof, json!(["B"]), policy)?;
    let before = s.db.snapshot_id("accepted", Default::default())?;
    let (id, report) = s.db.assess_and_deposit(before, &affected)?;
    assert_eq!(report.result, Some(Standing::Supported));
    let notice = s.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"A was a provisional premise."}),
        vec![link("target", first)],
    )?;
    sign(&s.db, notice, SCOPE, "notice", 10)?;
    let after = s.db.snapshot_id("withdrawn", [before].into())?;
    let revision = s.db.reassess(after, id, &[], None)?;
    assert_eq!(revision.receipt.result, Some(Standing::Unresolved));
    assert!(revision.receipt.applicable_notices.contains(&notice));
    let (_, unaffected) = s.db.assess_and_deposit(after, &control)?;
    assert_eq!(unaffected.result, Some(Standing::Supported));
    assert!(unaffected.applicable_notices.is_empty());
    assert!(s.db.replay_local_assessment(id)?.matches);
    assert!(s.db.replay_local_assessment(revision.id)?.matches);
    Ok(())
}

#[test]
fn nested_imports_and_case_expressions_share_the_definition_depth_limit() -> Result<()> {
    use naome_protocol::science::MAX_DEPTH;
    let mut s = Study::new()?;
    let t = s.datatype(json!({"end":[],"wrap":["self"]}))?;
    let mut previous = None;
    for _ in 0..3 {
        let mut edges = vec![named("parameter", "x", t), link("result-type", t)];
        let mut result = json!("x");
        if let Some(id) = previous {
            edges.push(named("function", "next", id));
            result = json!({"call":"next","args":["x"]});
            for _ in 0..MAX_DEPTH / 2 {
                result = json!(["wrap", result]);
            }
        }
        previous = Some(s.define(
            json!({"type":"evaluator","parameters":["x"],"cases":[
                {"when":[["end"]],"then":["end"]},{"when":["x"],"then":result}
            ]}),
            edges,
        )?);
    }
    let input = s.derive(previous.unwrap(), &[("x", s.term(t, json!(["end"]))?)])?;
    let policy = s.policy(None)?;
    let head = s.db.snapshot_id("nested", Default::default())?;
    rejects(
        s.db.compute(head, policy, input, None, 1000),
        Problem::Depth,
    )?;
    Ok(())
}

#[test]
fn an_empty_or_malformed_encoding_never_disables_a_requested_source_check() -> Result<()> {
    let mut s = Study::new()?;
    let mut cases = Vec::new();
    for tokens in [
        json!(null),
        json!({}),
        json!({"A":"41"}),
        json!({"A":"4A","B":"42"}),
        json!({"A":"4","B":"42"}),
        json!({"A":"41","B":"42","extra":""}),
    ] {
        let t = s.define(
            json!({"type":"datatype","constructors":{"A":[],"B":[]},"tokens":tokens}),
            vec![],
        )?;
        cases.push((s.term(t, json!(["A"]))?, t));
    }
    let policy = s.policy(None)?;
    let head = s.db.snapshot_id("malformed", Default::default())?;
    for (input, t) in cases {
        rejects(
            s.db.compute(head, policy, input, None, 1000),
            Problem::InvalidDefinition(t),
        )?;
    }
    Ok(())
}

#[test]
fn a_boolean_cannot_establish_a_goal_and_a_gloss_cannot_change_it() -> Result<()> {
    let mut s = Study::new()?;
    let formula = s.datatype(json!({"P":[]}))?;
    let proof = s.term(formula, json!(["P"]))?;
    let boolean = s.define(
        json!({"type":"evaluator","parameters":["proof"],
        "cases":[{"when":[["P"]],"then":true}]}),
        vec![named("parameter", "proof", formula)],
    )?;
    let checker = s.define(
        json!({"type":"evaluator","parameters":["proof"],
        "cases":[{"when":["x"],"then":"x"}]}),
        vec![
            named("parameter", "proof", formula),
            link("result-type", formula),
        ],
    )?;
    let policy = s.policy(None)?;
    let annotated = s.submission(
        boolean,
        json!({"predicate":"is-P","annotations":{"order":[1,2],"uncertainty":null}}),
        "proof",
        proof,
        policy,
    )?;
    let unbound = s.submission(
        boolean,
        json!({"predicate":"is-P","threshold":2}),
        "proof",
        proof,
        policy,
    )?;
    let head = s.db.snapshot_id("ordinary claims", Default::default())?;
    checked(&s.db, head, &annotated, Standing::Supported)?;
    unresolved(&s.db, head, &unbound, Problem::Invalid)?;
    for (program, fields, expected) in [
        (
            boolean,
            json!({"predicate":"derivable","goal":["P"]}),
            "incompatible_science_types",
        ),
        (
            boolean,
            json!({"predicate":"derivable"}),
            "invalid_science_record",
        ),
        (
            checker,
            json!({"predicate":"causal","goal":["P"],"statement":"P caused Q."}),
            "supported",
        ),
        (
            checker,
            json!({"predicate":"causal","goal":["Q"],"statement":"P"}),
            "incompatible_science_types",
        ),
        (
            checker,
            json!({"predicate":"derivable","goal":"proof"}),
            "invalid_science_record",
        ),
    ] {
        let q = s.submission(program, fields, "proof", proof, policy)?;
        let h = s.db.snapshot_id("binding", Default::default())?;
        if expected == "supported" {
            checked(&s.db, h, &q, Standing::Supported)?;
        } else {
            let result = checked(&s.db, h, &q, Standing::Unresolved)?;
            assert!(
                result.open_tasks.keys().any(|k| k.code == expected),
                "{result:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn exact_decimal_and_wide_fraction_calculations_survive_exchange_and_replay() -> Result<()> {
    use naome_protocol::science::Fraction;
    let (mut s, quantity, unit) = Study::with_unit([1, 1])?;
    let sum = s.binary("add", quantity, quantity, quantity)?;
    let subtract = s.binary("subtract", quantity, quantity, quantity)?;
    let input = |text: &str| {
        let source = s.db.blob(text.as_bytes(), s.access)?.id;
        s.put(
            Kind::Occurrence,
            json!({"value":serde_json::from_str::<Value>(text)?}),
            vec![link("unit", unit), link("source-input", source)],
        )
    };
    let diff = s.derive(
        subtract,
        &[
            ("a", s.number(unit, i64::MAX)?),
            ("b", s.number(unit, i64::MIN)?),
        ],
    )?;
    let exact = s.derive(
        subtract,
        &[
            ("a", input("1.000000000000000000000001")?),
            ("b", input("1.0")?),
        ],
    )?;
    let larger = s.derive(
        sum,
        &[
            ("a", input("18446744073709551616")?),
            ("b", input("[1,3]")?),
        ],
    )?;
    let smallest = input(&i128::MIN.to_string())?;
    let invalid = input(r#"{"estimate":2,"radius":1}"#)?;
    let below = input("1e-400")?;
    let marker = json!({"$serde_json::private::Number":"42"});
    assert!(serde_json::from_str::<Fraction>(&marker.to_string()).is_err());
    let disguised_number = json!({"type":"number","quantity":quantity,"value":marker});
    assert!(
        serde_json::from_slice::<naome_protocol::science::Value>(&serde_json::to_vec(
            &disguised_number
        )?)
        .is_err()
    );
    let disguised = s.put(
        Kind::Occurrence,
        json!({"value":marker}),
        vec![link("unit", unit), link("source-input", s.source)],
    )?;
    let disguised_unit = s.define(
        json!({"type":"unit","symbol":"tick","factor":marker}),
        vec![link("quantity", quantity)],
    )?;
    let half = s.define(
        json!({"type":"unit","symbol":"tick","factor":[1,2]}),
        vec![link("quantity", quantity)],
    )?;
    let rule = s.above(quantity, unit, i64::MAX)?;
    let big_rule = s.define(
        json!({"type":"rule","parameters":["x"],"steps":[
        {"op":"input","name":"x"},{"op":"constant","value":[18446744073709551617_u128,1]},
        {"op":"greater","left":0,"right":1}]}),
        vec![named("parameter", "x", quantity), named("unit", "1", unit)],
    )?;
    let p = s.policy(None)?;
    let query = s.query(rule, larger, p)?;
    let high = s.query(big_rule, larger, p)?;
    let head = s.db.snapshot("exact", Default::default())?;
    let peer = Archive::memory()?;
    let h = peer.merge_head(&s.db, head.id()?)?;
    assert_eq!(h, head.id()?);
    for a in [&s.db, &peer] {
        let compute = |id, target| a.compute(h, p, id, target, 1000);
        for (id, target, expected) in [
            (diff, None, [18446744073709551615_i128, 1]),
            (diff, Some(half), [36893488147419103230, 1]),
            (exact, None, [1, 10_i128.pow(24)]),
            (larger, None, [55340232221128654849, 3]),
            (smallest, None, [i128::MIN, 1]),
        ] {
            let v = compute(id, target)?.value;
            assert_eq!(json!(v)["value"], json!(expected));
            assert_eq!(
                serde_json::from_slice::<naome_protocol::science::Value>(&serde_json::to_vec(&v)?)?,
                v
            );
        }
        rejects(compute(invalid, None), Problem::Invalid)?;
        rejects(compute(below, None), Problem::Invalid)?;
        rejects(compute(disguised, None), Problem::Invalid)?;
        rejects(
            compute(diff, Some(disguised_unit)),
            Problem::InvalidDefinition(disguised_unit),
        )?;
        checked(a, h, &query, Standing::Supported)?;
        checked(a, h, &high, Standing::Refuted)?;
    }
    assert_eq!(Fraction::new(i128::MIN, i128::MIN)?, Fraction::new(1, 1)?);
    assert!(Fraction::new(i128::MIN, -1).is_err());
    Ok(())
}

#[test]
fn an_offset_can_cancel_a_wide_intermediate_but_never_a_true_overflow() -> Result<()> {
    let (mut s, difference, _) = Study::with_unit([1, 1])?;
    let point = s.define(
        json!({"type":"point"}),
        vec![link("difference", difference)],
    )?;
    let unit = s.define(
        json!({"type":"unit","symbol":"scale","factor":i128::MAX,"offset":-i128::MAX}),
        vec![link("quantity", point)],
    )?;
    let within = s.number(unit, 2)?;
    let outside = s.number(unit, 3)?;
    let policy = s.policy(None)?;
    let head = s.db.snapshot("affine", Default::default())?;
    let peer = Archive::memory()?;
    let h = peer.merge_head(&s.db, head.id()?)?;
    for db in [&s.db, &peer] {
        let read = |id, target| db.compute(h, policy, id, target, 100);
        assert_eq!(
            json!(read(within, None)?.value)["value"],
            json!([i128::MAX, 1])
        );
        assert_eq!(
            json!(read(within, Some(unit))?.value)["value"],
            json!([2, 1])
        );
        rejects(read(outside, None), Problem::Arithmetic)?;
    }
    Ok(())
}

#[test]
fn a_point_estimate_and_its_error_bound_do_not_substitute_for_an_exact_number() -> Result<()> {
    let (mut s, q, unit) = Study::with_unit([1, 1])?;
    let estimate = s.define(
        json!({"type":"datatype","constructors":{"estimate":["x","x"]}}),
        vec![named("component-type", "x", q)],
    )?;
    let nominal = s.above(q, unit, 100)?;
    let lower = s.binary("subtract", q, q, q)?;
    let nonnegative = s.define(
        json!({"type":"rule","parameters":["r"],"steps":[
            {"op":"constant","value":0},{"op":"input","name":"r"},
            {"op":"greater","left":0,"right":1},{"op":"not","input":2}
        ]}),
        vec![named("unit", "0", unit), named("parameter", "r", q)],
    )?;
    let conservative = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":[["estimate","p","r"]],"guard":{"call":"allowed","args":["r"]},
             "then":{"call":"above","args":[{"call":"lower","args":["p","r"]}]}}
        ]}),
        vec![
            named("parameter", "x", estimate),
            named("function", "allowed", nonnegative),
            named("function", "above", nominal),
            named("function", "lower", lower),
        ],
    )?;
    // Testing a lower bound is different from deciding the position of the
    // unknown value. Decide only when the entire interval lies on one side.
    let milli = s.define(
        json!({"type":"unit","symbol":"mm","factor":[1,1000]}),
        vec![link("quantity", q)],
    )?;
    let decide = s.define(
        json!({"type":"rule","parameters":["p","r"],"steps":[
            {"op":"input","name":"p"},{"op":"input","name":"r"},
            {"op":"subtract","left":0,"right":1},{"op":"add","left":0,"right":1},
            {"op":"constant","value":100},
            {"op":"greater","left":2,"right":4},{"op":"greater","left":3,"right":4},
            {"op":"not","input":6},{"op":"greater","left":2,"right":3},{"op":"not","input":8},
            {"op":"decide","when":9,"support":5,"refute":7}
        ]}),
        vec![
            named("parameter", "p", q),
            named("parameter", "r", q),
            named("unit", "4", unit),
        ],
    )?;
    let bounded_rule = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":[["estimate","p","r"]],"then":{"call":"decide","args":["p","r"]}}
        ]}),
        vec![
            named("parameter", "x", estimate),
            named("function", "decide", decide),
        ],
    )?;
    let policy = s.policy(None)?;
    let point = s.number(unit, 101)?;
    let bounded = |center, radius| {
        s.put(
            Kind::Occurrence,
            json!({"value":["estimate","center","radius"]}),
            vec![
                link("type", estimate),
                link("source-input", s.source),
                named("input", "center", center),
                named("input", "radius", radius),
            ],
        )
    };
    let wide = bounded(point, s.number(unit, 2)?)?;
    let rounded = |center, radius| bounded(s.number(unit, center)?, s.number(milli, radius)?);
    let cases = [
        (nominal, point, Standing::Supported),
        (nominal, wide, Standing::Unresolved),
        (conservative, point, Standing::Unresolved),
        (conservative, wide, Standing::Refuted),
        (conservative, rounded(101, 0)?, Standing::Supported),
        (conservative, rounded(101, -1000)?, Standing::Unresolved),
        (bounded_rule, wide, Standing::Unresolved),
        (bounded_rule, rounded(101, 999)?, Standing::Supported),
        (bounded_rule, rounded(101, 1000)?, Standing::Unresolved),
        (bounded_rule, rounded(99, 1000)?, Standing::Refuted),
        (bounded_rule, rounded(99, 1001)?, Standing::Unresolved),
    ]
    .map(|(rule, input, expected)| {
        let predicate = if rule == nominal {
            "reading above 100"
        } else if rule == conservative {
            "lower bound above 100"
        } else {
            "underlying value above 100"
        };
        let query = s.submission(rule, json!({"predicate":predicate}), "x", input, policy)?;
        Ok((query, expected))
    })
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    let head = s.db.snapshot("precision", Default::default())?;
    let peer = Archive::memory()?;
    let h = peer.merge_head(&s.db, head.id()?)?;
    for (query, expected) in cases {
        let original = checked(&s.db, h, &query, expected)?;
        assert_eq!(checked(&peer, h, &query, expected)?, original);
    }
    Ok(())
}

#[test]
fn the_author_can_choose_the_goal_field_and_a_non_term_proof_language() -> Result<()> {
    let mut study = Study::new()?;
    let schema = study.define(json!({"type":"json"}), vec![])?;
    let other = study.define(json!({"type":"text","allow_empty":false}), vec![])?;
    let proof = json!({"graph":[{"in":[],"rule":"seed"},{"in":[0,0],"rule":"pair"}]});
    let body = study
        .db
        .blob(&serde_json::to_vec(&proof)?, study.access)?
        .id;
    let input = study.put(
        Kind::Occurrence,
        json!({"value":proof}),
        vec![link("type", schema), link("source-input", body)],
    )?;
    let rule = study.define(
        json!({"type":"method","parameters":["certificate"],
        "steps":[{"op":"input","name":"certificate"}]}),
        vec![
            named("parameter", "certificate", schema),
            link("result-type", schema),
        ],
    )?;
    let question = study.put(
        Kind::Question,
        json!({"title":"Does the supplied graph match?"}),
        vec![],
    )?;
    let application = |key: &str, goal: Value, kind: Id, second: bool| -> Result<_> {
        let mut fields = json!({"predicate":"graph equality","statement":"External interpretation","notes":{"confidence":null}});
        fields[key] = goal.clone();
        if second {
            fields["goal"] = goal;
        }
        let claim = study.put(
            Kind::Claim,
            fields,
            vec![link("question", question), named("goal-type", key, kind)],
        )?;
        let argument = study.put(
            Kind::Argument,
            json!({"method":"defined-rule","rationale":{"order":[0,1]}}),
            vec![
                link("claim", claim),
                link("science-rule", rule),
                named("input", "certificate", input),
            ],
        )?;
        let policy = study.grants(naome_protocol::science::Permissions {
            arguments: vec![argument],
            ..Default::default()
        })?;
        assessment(claim, policy, &[argument])
    };
    let correct = application("conclusion", proof.clone(), schema, false)?;
    let explicit_default = application("goal", proof.clone(), schema, false)?;
    let reserved = application("statement", proof.clone(), schema, false)?;
    let wrong = application("conclusion", json!({"graph":[]}), schema, false)?;
    let swapped = application("conclusion", proof.clone(), other, false)?;
    let ambiguous = application("conclusion", proof.clone(), schema, true)?;
    let withheld = Query {
        policy: study.policy(None)?,
        ..correct.clone()
    };
    let head = study.db.snapshot_id("graphs", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head)?;
    for db in [&study.db, &peer] {
        let view = db.question_at(Some(head), question, 1000)?;
        let row = view
            .records
            .iter()
            .find(|row| row.id == correct.target)
            .unwrap();
        assert_eq!(row.text.as_deref(), Some(proof.to_string().as_str()));
        assert_eq!(
            row.authored_text.as_deref(),
            Some("External interpretation")
        );
        let r = checked(db, head, &correct, Standing::Supported)?;
        assert!(r.open_tasks.is_empty());
        checked(db, head, &explicit_default, Standing::Supported)?;
        unresolved(db, head, &reserved, Problem::Invalid)?;
        unresolved(db, head, &wrong, Problem::ConclusionMismatch)?;
        unresolved(db, head, &swapped, Problem::Incompatible)?;
        unresolved(db, head, &ambiguous, Problem::Invalid)?;
        let open = checked(db, head, &withheld, Standing::Unresolved)?;
        assert!(
            open.open_tasks.keys().any(
                |k| k.code == "unadmitted_argument" && k.argument == Some(correct.arguments[0])
            )
        );
    }
    Ok(())
}

#[test]
fn an_import_can_be_inspected_without_being_admitted_or_executed() -> Result<()> {
    use naome_protocol::science::Permissions;
    let mut s = Study::new()?;
    let t = s.datatype(json!({"active":[],"unused":[]}))?;
    let premise = s.define(
        json!({"type":"assumption","value":["active"]}),
        vec![link("type", t)],
    )?;
    let dormant = s.define(
        json!({"type":"assumption","value":["unused"]}),
        vec![link("type", t)],
    )?;
    let trap = s.wasm(&[("in", t)], Some(t), "unreachable")?;
    let mut checker = |unreferenced| {
        s.define(
            json!({"type":"evaluator","parameters":["proof"],"cases":[
                {"when":[["active"]],"then":{"assume":"a"}},
                {"when":["x"],"then":{"call":"other","args":["x"]}}
            ]}),
            vec![
                named("parameter", "proof", t),
                link("result-type", t),
                named("assumption", "a", premise),
                named("assumption", "b", unreferenced),
                named("function", "other", trap),
            ],
        )
    };
    let rule = checker(dormant)?;
    let bad = checker(t)?;
    let active = s.term(t, json!(["active"]))?;
    let alternate = s.term(t, json!(["unused"]))?;
    let actual = s.derive(rule, &[("proof", active)])?;
    let call = s.derive(rule, &[("proof", alternate)])?;
    let malformed = s.derive(bad, &[("proof", active)])?;
    let selected = s.selected(Some(dormant));
    let restricted: Vec<_> = selected.iter().copied().filter(|id| *id != trap).collect();
    let policy = |defs: &[Id], strict| {
        let doc = Permissions {
            require_all_imports: strict,
            ..Default::default()
        }
        .document("selective", defs)?;
        s.db.document(&doc, s.access)
    };
    let local = policy(&restricted, false)?;
    let strict = policy(&restricted, true)?;
    let no_execution = policy(&selected, false)?;
    let query = s.prove(rule, active, json!(["active"]), local)?;
    let head = s.db.snapshot_id("imports", Default::default())?;
    let run = |id, policy| s.db.compute(head, policy, id, None, 1000);
    let result = run(actual, local)?;
    assert_eq!(result.assumptions, [premise].into());
    assert_eq!(result.unadmitted_imports, [dormant, trap].into());
    assert!(result.wasm.is_empty());
    rejects(run(actual, strict), Problem::Unadmitted(trap))?;
    rejects(run(call, local), Problem::Unadmitted(trap))?;
    rejects(run(call, no_execution), Problem::UnapprovedModule(trap))?;
    rejects(run(malformed, local), Problem::Incompatible)?;
    checked(&s.db, head, &query, Standing::Supported)?;
    Ok(())
}

#[test]
fn premises_consulted_by_a_false_guard_are_still_used() -> Result<()> {
    let (mut s, count, unit) = Study::with_unit([1, 1])?;
    let low = s.define(
        json!({"type":"assumption","value":-1}),
        vec![link("type", count)],
    )?;
    let fallback = s.define(
        json!({"type":"assumption","value":[3,2]}),
        vec![link("type", count)],
    )?;
    let above = s.above(count, unit, 0)?;
    let rule = s.define(
        json!({"type":"evaluator","parameters":["proof"],"cases":[
            {"when":["x"],"guard":{"call":"positive","args":[{"assume":"low"}]},"then":"x"},
            {"when":["_"],"then":{"assume":"other"}}
        ]}),
        vec![
            named("parameter", "proof", count),
            link("result-type", count),
            named("function", "positive", above),
            named("assumption", "low", low),
            named("assumption", "other", fallback),
        ],
    )?;
    let witness = s.number(unit, 100)?;
    let policy = s.policy(None)?;
    let withheld = s.policy(Some(low))?;
    let q = s.submission(
        rule,
        json!({"predicate":"bound","goal":1.5}),
        "proof",
        witness,
        policy,
    )?;
    let wrong = s.submission(
        rule,
        json!({"predicate":"bound","goal":100}),
        "proof",
        witness,
        policy,
    )?;
    let head = s.db.snapshot_id("guard", Default::default())?;
    let report = checked(&s.db, head, &q, Standing::Supported)?;
    let [naome_protocol::evaluation::ReceiptBranch::Calculation { calculation }] =
        &report.branches[..]
    else {
        panic!("missing proof")
    };
    assert_eq!(calculation.assumptions, [low, fallback].into());
    unresolved(
        &s.db,
        head,
        &Query {
            policy: withheld,
            ..q
        },
        Problem::Unadmitted(low),
    )?;
    unresolved(&s.db, head, &wrong, Problem::ConclusionMismatch)?;
    Ok(())
}

#[test]
fn only_the_formal_fields_reach_the_proof_checker() -> Result<()> {
    let mut study = Study::new()?;
    let fields = study.define(json!({"type":"json"}), vec![])?;
    let proposition = study.datatype(json!({"true":[], "false":[]}))?;
    let rule = study.define(
        json!({"type":"evaluator","parameters":["claim","sample"],
               "cases":[{"when":["x","x"],"then":["true"]}]}),
        vec![
            named("parameter", "claim", fields),
            named("parameter", "sample", fields),
            link("result-type", proposition),
        ],
    )?;
    let formal = json!({"predicate":"matches","target":["true"]});
    let source = study
        .db
        .blob(&serde_json::to_vec(&formal)?, study.access)?
        .id;
    let sample = study.put(
        Kind::Occurrence,
        json!({"value":formal}),
        vec![link("type", fields), link("source-input", source)],
    )?;
    let policy = study.policy(None)?;
    let submit = |gloss, target| {
        let claim = study.put(
            Kind::Claim,
            json!({"predicate":"matches","target":[target],"statement":gloss}),
            vec![
                named("goal-type", "target", proposition),
                link("science-rule", rule),
            ],
        )?;
        let arg = study.put(
            Kind::Argument,
            json!({"method":"defined-rule","rationale":[gloss]}),
            vec![
                link("claim", claim),
                link("science-rule", rule),
                named("claim-input", "claim", claim),
                named("input", "sample", sample),
            ],
        )?;
        assessment(claim, policy, &[arg])
    };
    let a = submit("affirmed", "true")?;
    let b = submit("denied", "true")?;
    let changed = submit("affirmed", "false")?;
    let head = study
        .db
        .snapshot_id("formal projection", Default::default())?;
    assert_ne!(a.target, b.target);
    let first = checked(&study.db, head, &a, Standing::Supported)?;
    let second = checked(&study.db, head, &b, Standing::Supported)?;
    assert_eq!(first.branches, second.branches);
    unresolved(&study.db, head, &changed, Problem::NoCase(rule))?;
    Ok(())
}

#[test]
fn forwarded_calculations_bind_unused_imports_to_the_issuing_policy() -> Result<()> {
    use crate::support::fixture::{fixture_key, sign};
    use naome_protocol::science::Permissions;
    let mut s = Study::new()?;
    let t = s.datatype(json!({"a":[],"b":[]}))?;
    let dormant = s.define(
        json!({"type":"assumption","value":["b"]}),
        vec![link("type", t)],
    )?;
    let helper = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[{"when":[["a"]],"then":true}]}),
        vec![named("parameter", "x", t)],
    )?;
    let rule = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[
            {"when":["x"],"then":{"call":"check","args":["x"]}}
        ]}),
        vec![
            named("parameter", "x", t),
            named("function", "check", helper),
            named("assumption", "dormant", dormant),
        ],
    )?;
    let claim = s.put(Kind::Claim, json!({"predicate":"is-a"}), vec![])?;
    let argument = s.application(claim, rule, s.term(t, json!(["a"]))?)?;
    let policy = |name, omit: Option<Id>| -> Result<_> {
        let mut policy = Permissions {
            arguments: vec![argument],
            require_all_imports: omit.is_none(),
            ..Default::default()
        }
        .document(name, &s.selected(omit))?;
        let key = hex::encode(fixture_key(11).verifying_key().to_bytes());
        policy
            .fields
            .insert("keys".into(), json!({"assessor":[key]}));
        s.db.document(&policy, s.access)
    };
    let issuer = policy("issuer", Some(dormant))?;
    let without_helper = policy("issuer", Some(helper))?;
    let without_type = policy("issuer", Some(t))?;
    let peer = policy("peer", None)?;
    let head = s.db.snapshot_id("inputs", Default::default())?;
    let (original, receipt) =
        s.db.assess_and_deposit(head, &assessment(claim, issuer, &[argument])?)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let before = s.db.snapshot("signed report", [head].into())?;
    let mut changed = s.db.read(&before, original, "read")?;
    changed.fields.get_mut("original_transcript").unwrap()["branches"][0]["calculation"]
        .as_object_mut()
        .unwrap()
        .remove("unadmitted_imports")
        .unwrap();
    let altered = s.db.document(&changed, s.access)?;
    let forward = |id| {
        sign(&s.db, id, SCOPE, "assessor", 11)?;
        let a = s.put(
            Kind::Argument,
            json!({"method":"delegated"}),
            vec![link("claim", claim), link("receipt", id)],
        )?;
        assessment(claim, peer, &[a])
    };
    let accepted = forward(original)?;
    let rejected = forward(altered)?;
    // Even an accurate list of omissions cannot authorize a call or type at the issuer.
    let mut invalid = Vec::new();
    for (policy, missing) in [(without_helper, helper), (without_type, t)] {
        let mut report = changed.clone();
        report
            .inputs
            .iter_mut()
            .find(|e| e.role == "policy")
            .unwrap()
            .target = policy;
        report.fields.get_mut("original_query").unwrap()["policy"] = json!(policy);
        report.fields.get_mut("original_transcript").unwrap()["branches"][0]["calculation"]["unadmitted_imports"] =
            json!([missing]);
        invalid.push(forward(s.db.document(&report, s.access)?)?);
    }
    let next = s.db.snapshot_id("review", [before.id()?].into())?;
    checked(&s.db, next, &accepted, Standing::Supported)?;
    checked(&s.db, next, &rejected, Standing::Unresolved)?;
    for query in invalid {
        checked(&s.db, next, &query, Standing::Unresolved)?;
    }
    Ok(())
}

#[test]
fn a_closed_proof_can_start_at_an_admitted_premise_without_a_dummy_observation() -> Result<()> {
    let mut study = Study::new()?;
    let t = study.datatype(json!({"A":[],"B":[]}))?;
    let axiom = study.define(
        json!({"type":"assumption","value":["A"]}),
        vec![link("type", t)],
    )?;
    let root = study.define(
        json!({"type":"evaluator","parameters":[],"cases":[{"when":[],"then":{"assume":"a"}}]}),
        vec![named("assumption", "a", axiom), link("result-type", t)],
    )?;
    let rule = study.define(json!({"type":"evaluator","parameters":[],"cases":[{"when":[],"then":{"call":"base","args":[]}}]}),
        vec![named("function","base",root),link("result-type",t)])?;
    let policy = study.policy(None)?;
    let c = |goal, policy| {
        let claim = study.put(
            Kind::Claim,
            json!({"predicate":"consequence","goal":[goal]}),
            vec![link("science-rule", rule)],
        )?;
        let argument = study.put(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![link("claim", claim), link("science-rule", rule)],
        )?;
        assessment(claim, policy, &[argument])
    };
    let correct = c("A", policy)?;
    let wrong = c("B", policy)?;
    let withheld = c("A", study.policy(Some(axiom))?)?;
    let unapproved = c("A", study.policy(Some(root))?)?;
    let head = study.db.snapshot_id("empty context", Default::default())?;
    let accepted = checked(&study.db, head, &correct, Standing::Supported)?;
    let [naome_protocol::evaluation::ReceiptBranch::Calculation { calculation }] =
        &accepted.branches[..]
    else {
        panic!("no calculation")
    };
    assert!(calculation.sources.is_empty());
    assert_eq!(calculation.assumptions, [axiom].into());
    unresolved(&study.db, head, &wrong, Problem::ConclusionMismatch)?;
    unresolved(&study.db, head, &withheld, Problem::Unadmitted(axiom))?;
    unresolved(&study.db, head, &unapproved, Problem::Unadmitted(root))?;
    Ok(())
}
