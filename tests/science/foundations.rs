//! No constructor or inference rule in these examples is registered in Rust.
use super::*;

impl Study {
    fn term(&self, schema: Id, term: Value) -> Result<Id> {
        let source = self
            .db
            .blob(&serde_json::to_vec(&term)?, Id::blob(READ_ONLY))?
            .id;
        self.put(
            Kind::Occurrence,
            json!({"value":term}),
            vec![link("type", schema), link("source-input", source)],
        )
    }

    fn prove(&self, checker: Id, proof: Id, goal: Value, policy: Id) -> Result<Query> {
        let claim = self.put(
            Kind::Claim,
            json!({"predicate":"derivable","goal":goal}),
            vec![link("science-rule", checker)],
        )?;
        let arg = self.put(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", claim),
                link("science-rule", checker),
                named("input", "proof", proof),
            ],
        )?;
        Ok(serde_json::from_value(
            json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}),
        )?)
    }
}

#[test]
fn a_recipient_rechecks_a_recursive_proof_and_admits_each_axiom_separately() -> Result<()> {
    let mut s = Study::new()?;
    let formula = s.define(
        json!({"type":"datatype","constructors":{
            "P":[],"Q":[],"R":[],"implies":["self","self"]
        }}),
        vec![],
    )?;
    let proof = s.define(
        json!({"type":"datatype","constructors":{
            "p":[],"pq":[],"qr":[],"apply":["self","self"]
        }}),
        vec![],
    )?;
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
    let (id, report) = s.db.assess_and_deposit(head, &q)?;
    assert_eq!(
        report.result,
        Some(Standing::Supported),
        "{:?}",
        report.open_tasks
    );
    assert!(s.db.replay_local_assessment(id)?.matches);
    let calculation = s.db.compute(head, policy, derivation, None, 1000)?;
    assert_eq!(calculation.assumptions, [p, pq, qr].into());
    let premise = s.db.compute(head, policy, short, None, 1000)?;
    assert_eq!(premise.assumptions, [p].into());
    assert_eq!(premise.definitions, calculation.definitions);
    // The full implementation requires review even for a shorter proof.
    assert_eq!(
        s.db.compute(head, withheld, short, None, 1000)
            .unwrap_err()
            .downcast::<naome_protocol::science::Problem>()?,
        naome_protocol::science::Problem::Unadmitted(qr)
    );
    assert_eq!(
        serde_json::to_value(&calculation.value)?["constructor"],
        "R"
    );
    assert_eq!(
        calculation.definitions,
        s.definitions.iter().copied().collect()
    );

    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&s.db.export(&snapshot, "read")?)?;
    for omitted in [Some(pq), Some(detach), Some(check), None] {
        let selected = s
            .definitions
            .iter()
            .copied()
            .filter(|id| Some(*id) != omitted)
            .collect::<Vec<_>>();
        let mut local = q.clone();
        local.policy = peer.science_policy("second lab", &selected, Id::blob(READ_ONLY))?;
        let h = peer.snapshot_id("review", [head].into())?;
        let (receipt, result) = peer.assess_and_deposit(h, &local)?;
        if let Some(id) = omitted {
            assert_eq!(result.result, Some(Standing::Unresolved));
            assert!(
                result
                    .open_tasks
                    .keys()
                    .any(|k| k.code == "unadmitted_definition" && k.inputs.contains(&id))
            );
        } else {
            assert_eq!(result.branches, report.branches);
            assert_eq!(result.result, Some(Standing::Supported));
        }
        assert!(peer.replay_local_assessment(receipt)?.matches);
    }
    for (query, reason) in [
        (incorrect, "no_matching_case"),
        (swapped, "conclusion_mismatch"),
    ] {
        let (receipt, open) = peer.assess_and_deposit(head, &query)?;
        assert_eq!(open.result, Some(Standing::Unresolved));
        assert!(
            open.open_tasks.keys().any(|k| k.code == reason),
            "{:?}",
            open.open_tasks
        );
        assert!(peer.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn an_integer_square_root_uses_guarded_iteration_and_exact_arithmetic_in_both_directions()
-> Result<()> {
    use naome_protocol::science::{Fraction, Problem, Value as Computed};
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
        assert_eq!(
            compute(id, c.operations - 1)
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::Budget
        );
        assert_eq!(compute(id, c.operations)?.operations, c.operations);
    }
    assert_eq!(
        compute(invalid, 10_000)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Prerequisite
    );
    Ok(())
}

#[test]
fn an_interpretation_checks_the_exact_source_and_can_abstain() -> Result<()> {
    use naome_protocol::science::Problem;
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
        let source = s.db.blob(source, Id::blob(READ_ONLY))?.id;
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
        let (receipt, result) = s.db.assess_and_deposit(head, &query)?;
        assert_eq!(result.result, Some(expected), "{:?}", result.open_tasks);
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
        assert!(s.db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn recursive_evaluators_share_the_callers_limits_even_when_terms_share_storage() -> Result<()> {
    use naome_protocol::science::{MAX_DEPTH, MAX_ITEMS, MAX_RESULT_NODES, Problem};
    let mut s = Study::new()?;
    let tree = s.define(
        json!({"type":"datatype","constructors":{
            "z":[],"s":["self"],"pair":["self","self"]
        }}),
        vec![],
    )?;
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
        assert_eq!(compute(id).unwrap_err().downcast::<Problem>()?, problem);
    }
    assert_eq!(head, s.db.snapshot_id("limits", Default::default())?);
    let (receipt, result) = s.db.assess_and_deposit(head, &boundary)?;
    assert_eq!(result.result, Some(Standing::Supported));
    assert!(s.db.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn symbolic_expressions_keep_the_units_and_sources_of_their_leaves() -> Result<()> {
    use naome_protocol::science::{Fraction, Problem, Value as Computed};
    let mut s = Study::new()?;
    let amount = s.quantity()?;
    let whole = s.unit(amount, [1, 1])?;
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
    assert_eq!(
        run(mismatch).unwrap_err().downcast::<Problem>()?,
        Problem::Incompatible
    );
    let (_, pass) = s.db.assess_and_deposit(head, &supported)?;
    assert_eq!(pass.result, Some(Standing::Supported));
    // Missing information in a guard cannot select the false catch-all branch.
    let (receipt, open) = s.db.assess_and_deposit(head, &missing)?;
    assert_eq!(open.result, Some(Standing::Unresolved));
    assert!(
        open.open_tasks
            .keys()
            .any(|k| k.code == "no_matching_case" && k.inputs.contains(&reduce))
    );
    assert!(s.db.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn malformed_cases_and_type_substitutions_cannot_hide_behind_an_earlier_match() -> Result<()> {
    use naome_protocol::science::Problem;
    let mut s = Study::new()?;
    let t = s.define(
        json!({"type":"datatype","constructors":{"A":[],"B":[]}}),
        vec![],
    )?;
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
    let policy = s.policy(None)?;
    for (rule, value, problem) in cases {
        let q = s.query(rule, value, policy)?;
        let h = s.db.snapshot_id("validation", Default::default())?;
        let (receipt, open) = s.db.assess_and_deposit(h, &q)?;
        assert_eq!(open.result, Some(Standing::Unresolved));
        assert!(open.branches.is_empty());
        assert!(
            open.open_tasks
                .keys()
                .any(|key| key.code == problem.code()
                    && key.inputs.iter().copied().eq(problem.input())),
            "{:?}",
            open.open_tasks
        );
        assert!(s.db.replay_local_assessment(receipt)?.matches);
    }
    let query = s.query(valid, input, policy)?;
    let h = s.db.snapshot_id("valid", Default::default())?;
    assert_eq!(
        s.db.assess_and_deposit(h, &query)?.1.result,
        Some(Standing::Supported)
    );
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn a_withdrawn_axiom_reopens_its_proof_but_not_its_historical_receipt() -> Result<()> {
    use naome_protocol::fixture::sign;
    let mut s = Study::new()?;
    let formula = s.define(
        json!({"type":"datatype","constructors":{"A":[],"B":[]}}),
        vec![],
    )?;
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
    use naome_protocol::science::{MAX_DEPTH, Problem};
    let mut s = Study::new()?;
    let t = s.define(
        json!({"type":"datatype","constructors":{"end":[],"wrap":["self"]}}),
        vec![],
    )?;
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
    assert_eq!(
        s.db.compute(head, policy, input, None, 1000)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Depth
    );
    Ok(())
}

#[test]
fn an_empty_or_malformed_encoding_never_disables_a_requested_source_check() -> Result<()> {
    use naome_protocol::science::Problem;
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
        assert_eq!(
            s.db.compute(head, policy, input, None, 1000)
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::InvalidDefinition(t)
        );
    }
    Ok(())
}

#[test]
fn a_boolean_or_an_extra_sentence_cannot_establish_a_formal_goal() -> Result<()> {
    let mut s = Study::new()?;
    let formula = s.define(json!({"type":"datatype","constructors":{"P":[]}}), vec![])?;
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
            json!({"predicate":"derivable","goal":["P"],"statement":"P caused Q."}),
            "invalid_science_record",
        ),
        (
            checker,
            json!({"predicate":"causal","goal":["P"]}),
            "invalid_science_record",
        ),
        (
            checker,
            json!({"predicate":"derivable","goal":"proof"}),
            "invalid_science_record",
        ),
    ] {
        let c = s.put(Kind::Claim, fields, vec![link("science-rule", program)])?;
        let a = s.put(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", c),
                link("science-rule", program),
                named("input", "proof", proof),
            ],
        )?;
        let q = serde_json::from_value(
            json!({"target":c,"arguments":[a],"policy":policy,"budget":1000}),
        )?;
        let h = s.db.snapshot_id("binding", Default::default())?;
        let (receipt, result) = s.db.assess_and_deposit(h, &q)?;
        assert_eq!(result.result, Some(Standing::Unresolved));
        assert!(result.open_tasks.keys().any(|k| k.code == expected));
        assert!(s.db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}
