//! Rules and unit names are authored after compilation and travel as ordinary records.
pub mod support;
use anyhow::Result;
use naome_protocol::{
    evaluation::{Query, Receipt, Standing, WarrantBasis},
    profile::{Document, Kind, Link, PUBLIC, link},
    science::{Calculation, Problem},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};

const SCOPE: &str = "run 7";

use support::{
    fixture::{budgeted_query, query as assessment},
    named,
};

fn rejects(run: Result<Calculation>, expected: Problem) -> Result<()> {
    assert_eq!(run.unwrap_err().downcast::<Problem>()?, expected);
    Ok(())
}

fn checked(db: &Archive, head: Id, q: &Query, expected: Standing) -> Result<Receipt> {
    let (id, receipt) = db.assess_and_deposit(head, q)?;
    assert_eq!(receipt.result, Some(expected), "{receipt:?}");
    assert!(db.replay_local_assessment(id)?.matches);
    Ok(receipt)
}

fn imported_impact(db: &Archive, head: Id, q: &Query, withdrawn: Id, unrelated: Id) -> Result<()> {
    let snapshot = db.head(head)?;
    for (notice, affected) in [(unrelated, false), (withdrawn, true)] {
        let policy = Some(q.policy);
        for result in [
            db.impact_with_policy(&snapshot, notice, 1000, policy)?,
            db.impact_head(head, notice, 1000, policy)?,
        ] {
            assert!(result.frontier.is_empty() && result.unscanned.is_none());
            assert_eq!(
                result
                    .by_kind
                    .get("argument")
                    .is_some_and(|ids| ids.contains(&q.arguments[0])),
                affected
            );
        }
    }
    Ok(())
}

fn unresolved(db: &Archive, head: Id, q: &Query, problem: Problem) -> Result<Receipt> {
    let receipt = checked(db, head, q, Standing::Unresolved)?;
    assert!(receipt.open_tasks.keys().any(
        |key| key.code == problem.code() && key.inputs.iter().copied().eq(problem.input())
    ), "{:?}",receipt.open_tasks);
    Ok(receipt)
}

struct Study {
    db: Archive,
    access: Id,
    source: Id,
    author: Id,
    definitions: Vec<Id>,
}

impl Study {
    fn new() -> Result<Self> {
        Self::with_access(Id::blob(PUBLIC))
    }

    fn with_unit(factor: [i64; 2]) -> Result<(Self, Id, Id)> {
        let mut study = Self::new()?;
        let quantity = study.quantity()?;
        let unit = study.unit(quantity, factor)?;
        Ok((study, quantity, unit))
    }

    fn datatype(&mut self, constructors: Value) -> Result<Id> {
        self.define(
            json!({"type":"datatype","constructors":constructors}),
            vec![],
        )
    }

    fn with_access(access: Id) -> Result<Self> {
        let db = Archive::memory()?;
        let source = db.blob(b"Instrument and decision protocol", access)?.id;
        let author = db.blob(b"Team A", access)?.id;
        Ok(Self {
            db,
            access,
            source,
            author,
            definitions: vec![],
        })
    }

    fn put(&self, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
        self.db.document(
            &Document::new(kind, "sample", SCOPE, fields, links)?,
            self.access,
        )
    }

    fn define(&mut self, body: Value, links: Vec<Link>) -> Result<Id> {
        self.define_for(SCOPE, body, links)
    }

    fn program(
        &mut self,
        parameters: &[(&str, Id)],
        mut body: Value,
        imports: Vec<Link>,
    ) -> Result<Id> {
        body["parameters"] = parameters.iter().map(|(name, _)| json!(name)).collect();
        let inputs = parameters
            .iter()
            .map(|&(name, ty)| named("parameter", name, ty));
        self.define(body, inputs.chain(imports).collect())
    }

    fn sequence(&mut self, item: Id) -> Result<Id> {
        self.define(json!({"type":"sequence"}), vec![link("item-type", item)])
    }

    fn bytes(&mut self) -> Result<Id> {
        self.define(json!({"type":"bytes"}), vec![])
    }

    fn typed_reading(&self, schema: Id, source: Id, fields: Value) -> Result<Id> {
        self.put(
            Kind::Occurrence,
            fields,
            vec![link("type", schema), link("source-input", source)],
        )
    }

    fn audit(&self, observation: Id, checker: Id) -> Result<Id> {
        self.put(
            Kind::Derivation,
            json!({}),
            vec![
                link("observation", observation),
                link("audit-source", checker),
            ],
        )
    }

    fn withdraw(&self, target: Id, reason: &str) -> Result<Id> {
        self.put(
            Kind::Notice,
            json!({"action":"withdraw","reason":reason}),
            vec![link("target", target)],
        )
    }

    fn define_for(&mut self, domain: &str, body: Value, mut links: Vec<Link>) -> Result<Id> {
        let version = if links.iter().any(|e| e.role == "previous-version") {
            "2"
        } else {
            "1"
        };
        links.extend([
            link("source-input", self.source),
            link("responsible", self.author),
        ]);
        let id = self.db.document(
            &Document::new(
                Kind::Profile,
                "local term",
                "science-definition/1",
                json!({"domain":domain,"version":version,"definition":body}),
                links,
            )?,
            self.access,
        )?;
        self.definitions.push(id);
        Ok(id)
    }

    fn unit(&mut self, quantity: Id, factor: [i64; 2]) -> Result<Id> {
        self.define(
            json!({"type":"unit","symbol":"m","factor":factor}),
            vec![link("quantity", quantity)],
        )
    }

    fn quantity(&mut self) -> Result<Id> {
        let dim = self.define(json!({"type":"base_dimension"}), vec![])?;
        self.define(json!({"type":"quantity"}), vec![link("dimension", dim)])
    }

    fn number(&self, unit: Id, n: i64) -> Result<Id> {
        let raw = self.db.blob(n.to_string().as_bytes(), self.access)?.id;
        self.put(
            Kind::Occurrence,
            json!({"value":[n,1]}),
            vec![link("unit", unit), link("source-input", raw)],
        )
    }

    fn selected(&self, omit: Option<Id>) -> Vec<Id> {
        self.definitions
            .iter()
            .copied()
            .filter(|&id| Some(id) != omit)
            .collect()
    }

    fn policy(&self, omit: Option<Id>) -> Result<Id> {
        self.db
            .science_policy("reader", &self.selected(omit), self.access)
    }

    fn above(&mut self, quantity: Id, unit: Id, threshold: i64) -> Result<Id> {
        self.program(
            &[("x", quantity)],
            json!({"type":"rule","steps":[
                {"op":"input","name":"x"},{"op":"constant","value":[threshold,1]},
                {"op":"greater","left":0,"right":1}
            ]}),
            vec![named("unit", "1", unit)],
        )
    }

    fn query(&self, rule: Id, value: Id, policy: Id) -> Result<Query> {
        self.submission(
            rule,
            json!({"predicate":"score-above","statement":"Prüfkriterium erfüllt?"}),
            "x",
            value,
            policy,
        )
    }

    fn submission(
        &self,
        rule: Id,
        fields: Value,
        parameter: &str,
        value: Id,
        policy: Id,
    ) -> Result<Query> {
        self.bound_query(rule, fields, vec![named("input", parameter, value)], policy)
    }

    fn bound_query(&self, rule: Id, fields: Value, inputs: Vec<Link>, policy: Id) -> Result<Query> {
        self.typed_query(rule, fields, None, inputs, policy)
    }

    fn typed_query(
        &self,
        rule: Id,
        fields: Value,
        goal_type: Option<Id>,
        mut inputs: Vec<Link>,
        policy: Id,
    ) -> Result<Query> {
        let mut links = vec![link("science-rule", rule)];
        links.extend(goal_type.map(|t| link("goal-type", t)));
        let c = self.put(Kind::Claim, fields, links)?;
        inputs.splice(..0, [link("claim", c), link("science-rule", rule)]);
        let a = self.put(Kind::Argument, json!({"method":"defined-rule"}), inputs)?;
        assessment(c, policy, &[a])
    }
}

#[test]
fn history_cannot_shorten_the_active_premise_path() -> Result<()> {
    let (mut study, qty, old) = Study::with_unit([1, 1])?;
    let unit = study.define(
        json!({"type":"unit","symbol":"m","factor":[1,1]}),
        vec![link("quantity", qty), link("previous-version", old)],
    )?;
    let rule = study.above(qty, unit, 3)?;
    let number = study.number(unit, 4)?;
    let mut node = old;
    for depth in 1..=48 {
        node = study.put(
            Kind::Question,
            json!({"depth":depth}),
            vec![link("source-input", node)],
        )?;
        if depth < 47 {
            continue;
        }
        let query = study.bound_query(
            rule,
            json!({"predicate":"above"}),
            vec![named("input", "x", number), link("question", node)],
            study.policy(None)?,
        )?;
        let head = study
            .db
            .snapshot_id("history and active path", Default::default())?;
        let report = study.db.assess_and_deposit_report(head, &query)?;
        assert_eq!(
            report.receipt.result,
            Some(if depth == 47 {
                Standing::Supported
            } else {
                Standing::Unresolved
            }),
            "{:?}",
            report.receipt.checks
        );
        assert_eq!(
            report.coverage_reasons.depth_limit.contains(&old),
            depth == 48
        );
        assert_eq!(report.receipt.frontier.contains(&old), depth == 48);
    }
    Ok(())
}

#[test]
fn same_symbol_and_new_quantity_checked_by_both_recipients() -> Result<()> {
    let (mut study, qty, base) = Study::with_unit([1, 1])?;
    let scaled = study.unit(qty, [7, 3])?;
    let rule = study.above(qty, base, 3)?;
    let value = study.number(scaled, 2)?;
    let policy = study.policy(None)?;
    let refused = study.policy(Some(scaled))?;
    let mut q = study.query(rule, value, policy)?;
    let head = study.db.snapshot("derived", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head.id()?)?;
    for db in [&study.db, &peer] {
        q.policy = policy;
        let report = checked(db, head.id()?, &q, Standing::Supported)?;
        assert_eq!(
            report.argument_evidence[0].basis,
            Some(WarrantBasis::Computed)
        );
        q.policy = refused;
        unresolved(db, head.id()?, &q, Problem::Unadmitted(scaled))?;
    }
    Ok(())
}

impl Study {
    fn notice_policy(&self, omit: Option<Id>) -> Result<Id> {
        self.signed_policy(omit, "notice", 10)
    }

    fn signed_policy(&self, omit: Option<Id>, role: &str, seed: u8) -> Result<Id> {
        let key = crate::support::fixture::public_key(seed);
        let links = self
            .selected(omit)
            .into_iter()
            .map(|id| link("admit-definition", id))
            .collect();
        self.db.document(
            &Document::new(
                Kind::Policy,
                "reader",
                "research-policy",
                json!({"keys":{(role):[key]}}),
                links,
            )?,
            Id::blob(PUBLIC),
        )
    }
}

#[test]
fn a_new_conversion_needs_its_own_admission_and_preserves_old_receipts() -> Result<()> {
    use crate::support::fixture::sign;
    let (mut study, quantity, base) = Study::with_unit([1, 1])?;
    let old = study.unit(quantity, [2, 1])?;
    let rule = study.above(quantity, base, 3)?;
    let original = study.notice_policy(None)?;
    let q = study.query(rule, study.number(old, 2)?, original)?;
    let first = study.db.snapshot_id("before", Default::default())?;
    let (receipt, report) = study.db.assess_and_deposit(first, &q)?;
    assert_eq!(report.result, Some(Standing::Supported));
    let new = study.define(
        json!({"type":"unit","symbol":"m","factor":[1,2]}),
        vec![link("quantity", quantity), link("previous-version", old)],
    )?;
    let replacement = study.number(new, 2)?;
    let notice = study.put(
        Kind::Notice,
        json!({"action":"replace","reason":"Incorrect scale."}),
        vec![link("target", old), link("replacement", new)],
    )?;
    sign(&study.db, notice, SCOPE, "notice", 10)?;
    let current = study.query(rule, replacement, study.notice_policy(Some(old))?)?;
    let unauthorized = study.query(rule, replacement, original)?;
    // The superseded unit is also cited as a current source on a second path.
    let reused = study.put(
        Kind::Occurrence,
        json!({"value":[2,1]}),
        vec![link("unit", new), link("source-input", old)],
    )?;
    let active = study.query(rule, reused, study.notice_policy(None)?)?;
    let next = study.db.snapshot_id("after", [first].into())?;
    let prior = study.db.reassess(next, receipt, &[], None)?;
    assert_eq!(prior.receipt.result, Some(Standing::Unresolved));
    assert!(prior.receipt.applicable_notices.contains(&notice));
    let (_, unadmitted) = study.db.assess_and_deposit(next, &unauthorized)?;
    assert!(
        unadmitted
            .open_tasks
            .keys()
            .any(|key| key.code == "unadmitted_definition" && key.inputs.contains(&new))
    );
    let (revised, assessment) = study.db.assess_and_deposit(next, &current)?;
    assert_eq!(assessment.result, Some(Standing::Refuted));
    assert!(!assessment.applicable_notices.contains(&notice));
    let (_, blocked) = study.db.assess_and_deposit(next, &active)?;
    assert_eq!(blocked.result, Some(Standing::Unresolved));
    assert!(blocked.applicable_notices.contains(&notice));
    let impact = study
        .db
        .impact_head(next, notice, 1000, Some(current.policy))?;
    let affected = &impact.by_kind["argument"];
    assert!(affected.contains(&q.arguments[0]));
    assert!(affected.contains(&active.arguments[0]));
    assert!(!affected.contains(&current.arguments[0]));
    for id in [receipt, prior.id, revised] {
        assert!(study.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

impl Study {
    fn derive(&self, method: Id, args: &[(&str, Id)]) -> Result<Id> {
        let mut links = vec![link("method", method)];
        links.extend(args.iter().map(|&(n, id)| named("input", n, id)));
        self.put(Kind::Derivation, json!({}), links)
    }

    fn binary(&mut self, op: &str, a: Id, b: Id, output: Id) -> Result<Id> {
        let mut links = vec![
            named("parameter", "a", a),
            named("parameter", "b", b),
            link("result-type", output),
        ];
        if matches!(op, "multiply" | "divide") {
            links.push(named("result-kind", "2", output));
        }
        self.define(
            json!({
                "type":"method","parameters":["a","b"],
                "steps":[{"op":"input","name":"a"},{"op":"input","name":"b"},
                         {"op":op,"left":0,"right":1}]
            }),
            links,
        )
    }
}

#[test]
fn dimensional_algebra_distinguishes_origins_differences_and_nominal_types() -> Result<()> {
    use naome_protocol::science::Value as Computed;
    let mut study = Study::new()?;
    let linear = study.quantity()?;
    let axis = study.definitions[0];
    let other = study.define(
        json!({"type":"quantity"}),
        vec![link("dimension", axis), link("previous-version", linear)],
    )?;
    let point = study.define(json!({"type":"point"}), vec![link("difference", linear)])?;
    let square = study.define(
        json!({"type":"dimension","powers":[2]}),
        vec![named("factor", "0", axis)],
    )?;
    let area = study.define(json!({"type":"quantity"}), vec![link("dimension", square)])?;
    let at_origin = study.unit(point, [1, 1])?;
    let shifted = study.define(
        json!({"type":"unit","symbol":"m","factor":[3,2],"offset":[-1,2]}),
        vec![link("quantity", point)],
    )?;
    let delta = study.unit(linear, [1, 1])?;
    let foreign = study.unit(other, [1, 1])?;
    let x = study.number(shifted, 3)?;
    let y = study.number(at_origin, 1)?;
    let difference = study.binary("subtract", point, point, linear)?;
    let width = study.derive(difference, &[("a", x), ("b", y)])?;
    let product = study.binary("multiply", linear, linear, area)?;
    let result = study.derive(product, &[("a", width), ("b", width)])?;
    let quotient = study.binary("divide", area, linear, linear)?;
    let zero = study.number(delta, 0)?;
    let bad_div = study.derive(quotient, &[("a", result), ("b", zero)])?;
    let impossible = study.binary("multiply", linear, linear, linear)?;
    let mismatch = study.derive(impossible, &[("a", width), ("b", width)])?;
    let addition = study.binary("add", point, point, point)?;
    let two_points = study.derive(addition, &[("a", x), ("b", y)])?;
    let huge = study.number(delta, i64::MAX)?;
    let wide = study.derive(product, &[("a", huge), ("b", huge)])?;
    let overflow = study.derive(
        product,
        &[("a", study.number(shifted, i64::MAX)?), ("b", huge)],
    )?;
    let extra = study.binary("add", area, area, area)?;
    let twice = study.derive(extra, &[("a", wide), ("b", wide)])?;
    let beyond = study.derive(extra, &[("a", twice), ("b", wide)])?;
    let policy = study.policy(None)?;
    let head = study.db.snapshot_id("numbers", Default::default())?;
    let compute = |id, unit| study.db.compute(head, policy, id, unit, 1000);
    for (id, unit, quantity, magnitude) in [
        (x, Some(at_origin), point, 4),
        (width, Some(delta), linear, 3),
        (result, None, area, 9),
    ] {
        assert_eq!(
            compute(id, unit)?.value,
            Computed::Number {
                quantity,
                value: [magnitude, 1].try_into()?,
                unit
            }
        );
    }
    assert_eq!(
        json!(compute(wide, None)?.value)["value"],
        json!([i128::from(i64::MAX).pow(2), 1])
    );
    for (id, unit, problem) in [
        (bad_div, None, Problem::Arithmetic),
        (mismatch, None, Problem::Incompatible),
        (two_points, None, Problem::Incompatible),
        (overflow, None, Problem::Incompatible),
        (beyond, None, Problem::Arithmetic),
        (x, Some(delta), Problem::Incompatible),
        (width, Some(foreign), Problem::Incompatible),
    ] {
        rejects(compute(id, unit), problem)?;
    }
    Ok(())
}

#[test]
fn structured_qualitative_evidence_can_be_reduced_by_a_local_method() -> Result<()> {
    let mut s = Study::new()?;
    let symbols = s.define(json!({"type":"vocabulary","terms":["東","西"]}), vec![])?;
    let pair = s.define(
        json!({"type":"structure"}),
        vec![named("field-type", "bearing", symbols)],
    )?;
    let series = s.sequence(pair)?;
    let symbol = |term: &str| s.typed_reading(symbols, s.source, json!({"value":term}));
    let east = symbol("東")?;
    let west = symbol("西")?;
    let observation = |id| {
        s.put(
            Kind::Occurrence,
            json!({}),
            vec![link("type", pair), named("field", "bearing", id)],
        )
    };
    let first = observation(east)?;
    let second = observation(west)?;
    let series = (
        series,
        s.put(
            Kind::Occurrence,
            json!({}),
            vec![
                link("type", series),
                named("item", "0", first),
                named("item", "1", second),
            ],
        )?,
    );
    let read = s.program(
        &[("row", pair)],
        json!({
            "type":"method","steps":[
                {"op":"input","name":"row"},{"op":"field","record":0,"name":"bearing"}
            ]
        }),
        vec![link("result-type", symbols)],
    )?;
    // Keep the first westward observation, if present.
    let reduce = s.program(
        &[("prior", symbols), ("row", pair)],
        json!({
            "type":"method","steps":[
                {"op":"input","name":"prior"},{"op":"input","name":"row"},
                {"op":"call","args":[1]},{"op":"symbol","term":"西"},
                {"op":"equal","left":0,"right":3},{"op":"choose","condition":4,"yes":0,"no":2}
            ]
        }),
        vec![
            named("function", "2", read),
            named("vocabulary", "3", symbols),
            link("result-type", symbols),
        ],
    )?;
    let rule = s.define(
        json!({
        "type":"rule","parameters":["x"],"steps":[
            {"op":"input","name":"x"},{"op":"at","sequence":0,"index":0},{"op":"call","args":[1]},
            {"op":"fold","sequence":0,"initial":2},{"op":"symbol","term":"西"},
            {"op":"equal","left":3,"right":4}
        ]
        }),
        vec![
            named("parameter", "x", series.0),
            named("function", "2", read),
            named("function", "3", reduce),
            named("vocabulary", "4", symbols),
        ],
    )?;
    let one = s.put(
        Kind::Occurrence,
        json!({}),
        vec![link("type", series.0), named("item", "0", first)],
    )?;
    let policy = s.policy(None)?;
    let yes = s.query(rule, series.1, policy)?;
    let no = s.query(rule, one, policy)?;
    let mut both = yes.clone();
    both.arguments = vec![yes.arguments[0], no.arguments[0]].try_into()?;
    let head = s.db.snapshot_id("qualitative", Default::default())?;
    for (q, standing) in [
        (yes, Standing::Supported),
        (no, Standing::Refuted),
        (both, Standing::Contested),
    ] {
        checked(&s.db, head, &q, standing)?;
    }
    Ok(())
}

#[test]
fn invalid_or_unknown_programs_never_supply_a_warrant() -> Result<()> {
    let (mut s, qty, u) = Study::with_unit([1, 1])?;
    let input = s.number(u, 4)?;
    let mut cases = Vec::new();
    for op in [
        json!({"op":"future-science"}),
        json!({"op":"equal","left":0,"right":1}),
        json!({"op":"equal","left":0,"right":0,"extra":2}),
        json!({"op":"input","name":"x"}),
    ] {
        let rule = s.program(
            &[("x", qty)],
            json!({"type":"rule","steps":[{"op":"input","name":"x"},op]}),
            vec![],
        )?;
        cases.push((
            s.query(rule, input, s.policy(None)?)?,
            Problem::InvalidDefinition(rule),
        ));
    }
    let numeric_rule = s.program(
        &[("x", qty)],
        json!({"type":"rule","steps":[{"op":"input","name":"x"}]}),
        vec![],
    )?;
    cases.push((
        s.query(numeric_rule, input, s.policy(None)?)?,
        Problem::Incompatible,
    ));
    let guard = s.program(
        &[("x", qty)],
        json!({
            "type":"rule","steps":[{"op":"input","name":"x"},
                {"op":"greater","left":0,"right":0},{"op":"not","input":1}],"requires":[1]
        }),
        vec![],
    )?;
    cases.push((
        s.query(guard, input, s.policy(None)?)?,
        Problem::Prerequisite,
    ));
    let valid = s.above(qty, u, 3)?;
    let control = s.query(valid, input, s.policy(None)?)?;
    let h = s.db.snapshot_id("open", Default::default())?;
    for (q, problem) in cases {
        assert!(unresolved(&s.db, h, &q, problem)?.horizon_complete);
    }
    checked(&s.db, h, &control, Standing::Supported)?;
    Ok(())
}

#[test]
fn the_rule_controls_the_claim_even_when_its_name_matches_a_builtin() -> Result<()> {
    use crate::support::fixture::sign;
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let rule = study.above(qty, unit, 3)?;
    let value = study.number(unit, 4)?;
    let question = study.put(
        Kind::Question,
        json!({"question":"Does it exceed three?"}),
        vec![],
    )?;
    let statement = "The index exceeds three.";
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"training-target","statement":statement}),
        vec![link("question", question), link("science-rule", rule)],
    )?;
    let argument = study.put(
        Kind::Argument,
        json!({"method":"defined-rule","origin":"synthetic"}),
        vec![
            link("claim", claim),
            link("science-rule", rule),
            named("input", "x", value),
        ],
    )?;
    let policy = study.signed_policy(None, "data-origin", 7)?;
    let q: Query = assessment(claim, policy, &[argument])?;
    let cut = study.db.snapshot_id("data", Default::default())?;
    let (id, receipt) = study.db.assess_and_deposit(cut, &q)?;
    assert_eq!(
        receipt.result,
        Some(Standing::Supported),
        "{:?}",
        receipt.checks
    );
    let assessment = study.db.snapshot("assessed", [cut].into())?;
    let view = study.db.question_view(&assessment, question, 1000)?;
    let displayed = view.records.iter().find(|r| r.id == claim).unwrap();
    assert_eq!(displayed.text.as_deref(), Some("training-target"));
    assert_eq!(displayed.authored_text.as_deref(), Some(statement));
    assert!(
        study
            .db
            .verify_origin(&assessment, id, "synthetic")
            .is_err()
    );
    sign(&study.db, argument, SCOPE, "data-origin", 7)?;
    let attested = study.db.snapshot("signed", [assessment.id()?].into())?;
    assert!(
        !study
            .db
            .verify_origin(&attested, id, "synthetic")?
            .is_empty()
    );
    assert!(study.db.replay_assessment(&attested, id)?.matches);
    Ok(())
}

#[test]
fn budget_exhaustion_is_retriable_and_the_original_receipt_replays() -> Result<()> {
    use naome_protocol::evaluation::{ReassessmentLimits, assess_with_coverage};
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let mut steps = vec![json!({"op":"input","name":"x"})];
    for i in 1..64 {
        steps.push(json!({"op":"add","left":i-1,"right":0}));
    }
    let times = study.program(
        &[("x", qty)],
        json!({"type":"method","steps":steps}),
        vec![link("result-type", qty)],
    )?;
    let rule = study.above(qty, unit, 63)?;
    let input = study.derive(times, &[("x", study.number(unit, 1)?)])?;
    let mut q = study.query(rule, input, study.policy(None)?)?;
    let head = study.db.snapshot("bounded", Default::default())?;
    q.budget = 32;
    let (open, reasons) = assess_with_coverage(&study.db, &head, &q)?;
    assert!(open.horizon_complete);
    assert_eq!(open.result, Some(Standing::Unresolved));
    assert!(reasons.step_budget.contains(&q.arguments[0]));
    let tasks = open
        .open_tasks
        .keys()
        .filter(|key| key.argument.is_some())
        .collect::<Vec<_>>();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].code, "science_budget_exhausted");
    assert_eq!(tasks[0].argument, Some(q.arguments[0]));
    let (first, _) = study.db.assess_and_deposit(head.id()?, &q)?;
    let next = study.db.snapshot_id("retry", [head.id()?].into())?;
    let retried = study.db.reassess_with_limits(
        next,
        first,
        &[],
        None,
        ReassessmentLimits {
            budget: Some(128),
            byte_limit: None,
        },
    )?;
    assert_eq!(retried.receipt.result, Some(Standing::Supported));
    assert_eq!(retried.cleared_open_tasks, open.open_tasks);
    assert!(study.db.replay_local_assessment(first)?.matches);
    assert!(study.db.replay_local_assessment(retried.id)?.matches);
    Ok(())
}

#[test]
fn a_bound_claim_rejects_substitutions_missing_data_and_extra_operands() -> Result<()> {
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let mut compare = |op| {
        study.program(
            &[("a", qty), ("b", qty)],
            json!({
                "type":"rule",
                "steps":[{"op":"input","name":"a"},{"op":"input","name":"b"},
                        {"op":op,"left":0,"right":1}]
            }),
            vec![],
        )
    };
    let rule = compare("greater")?;
    let other = compare("equal")?;
    let a = study.number(unit, 4)?;
    let b = study.number(unit, 1)?;
    let add = study.binary("add", qty, qty, qty)?;
    let two = study.number(unit, 2)?;
    let derived = study.derive(add, &[("a", two), ("b", two)])?;
    let wrong_scope = study.db.document(
        &Document::new(
            Kind::Occurrence,
            "sample",
            "other study",
            json!({"value":[1,1]}),
            vec![link("unit", unit), link("source-input", study.source)],
        )?,
        Id::blob(PUBLIC),
    )?;
    let policy = study.policy(None)?;
    let bindings = |rule, a, b| {
        vec![
            link("science-rule", rule),
            named("input", "a", a),
            named("input", "b", b),
        ]
    };
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"orientation"}),
        bindings(rule, a, b),
    )?;
    let free = study.put(
        Kind::Claim,
        json!({"predicate":"orientation"}),
        vec![link("science-rule", rule)],
    )?;
    let argument = |target, mut links: Vec<Link>| {
        links.push(link("claim", target));
        study.put(Kind::Argument, json!({"method":"defined-rule"}), links)
    };
    let correct = argument(claim, bindings(rule, a, b))?;
    let alternate = argument(free, bindings(rule, derived, b))?;
    let mut duplicate = bindings(rule, a, b);
    duplicate.push(named("input", "a", b));
    let mut unused = bindings(rule, a, b);
    unused.push(named("input", "c", b));
    let mut missing = bindings(rule, a, b);
    missing.pop();
    let cases = [
        (claim, argument(claim, bindings(other, a, b))?),
        (claim, argument(claim, bindings(rule, b, a))?),
        (claim, argument(claim, bindings(rule, derived, b))?),
        (free, argument(free, duplicate)?),
        (free, argument(free, unused)?),
        (free, argument(free, missing)?),
        (free, argument(free, bindings(rule, a, wrong_scope))?),
    ];
    let head = study.db.snapshot_id("binding", Default::default())?;
    let compute = |id| study.db.compute(head, policy, id, Some(unit), 1000);
    assert_eq!(compute(a)?.value, compute(derived)?.value);
    for (target, arg) in cases
        .into_iter()
        .chain([(claim, correct), (free, alternate)])
    {
        let q = assessment(target, policy, &[arg])?;
        let expected = if arg == correct || arg == alternate {
            Standing::Supported
        } else {
            Standing::Unresolved
        };
        let report = checked(&study.db, head, &q, expected)?;
        assert_eq!(report.branches.is_empty(), expected == Standing::Unresolved);
    }
    Ok(())
}

#[test]
fn nested_calls_stop_at_the_limit_without_changing_the_archive() -> Result<()> {
    use naome_protocol::science::{Permissions, ScienceLimits};
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let raw = study.number(unit, 1)?;
    let mut functions = Vec::new();
    for _ in 0..=ScienceLimits::CEILINGS.depth {
        let mut steps = vec![json!({"op":"input","name":"x"})];
        let mut links = vec![named("parameter", "x", qty), link("result-type", qty)];
        if let Some(&previous) = functions.last() {
            steps.push(json!({"op":"call","args":[0]}));
            links.push(named("function", "1", previous));
        }
        functions.push(study.define(
            json!({"type":"method","parameters":["x"],"steps":steps}),
            links,
        )?);
    }
    for limits in [ScienceLimits::default(), ScienceLimits::CEILINGS] {
        let inside = study.derive(functions[limits.depth - 2], &[("x", raw)])?;
        let outside = study.derive(functions[limits.depth - 1], &[("x", raw)])?;
        let policy = study.grants(Permissions {
            limits,
            ..Default::default()
        })?;
        let head = study.db.snapshot_id("nested", Default::default())?;
        let compute = |id| study.db.compute(head, policy, id, None, 1000);
        assert_eq!(compute(inside)?.value, compute(raw)?.value);
        rejects(compute(outside), Problem::Depth)?;
        assert_eq!(study.db.snapshot_id("nested", Default::default())?, head);
    }
    Ok(())
}

#[test]
fn admission_cannot_reveal_withheld_or_later_sources() -> Result<()> {
    use naome_protocol::{evaluation::assess_with_coverage, profile::PUBLIC};
    let (mut study, qty, unit) = Study::with_unit([1, 1])?;
    let rule = study.program(
        &[("x", qty)],
        json!({
            "type":"rule","steps":[
                {"op":"input","name":"x"},{"op":"equal","left":0,"right":0}
            ]
        }),
        vec![],
    )?;
    let policy = study
        .db
        .science_policy("reader", &study.definitions, Id::blob(PUBLIC))?;
    let denied = study
        .db
        .blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
        .id;
    let hidden = study.db.blob(b"withheld", denied)?.id;
    let later = Id::blob(b"available later");
    let observation = |id| {
        study.put(
            Kind::Occurrence,
            json!({"value":[1,1]}),
            vec![link("source-input", id), link("unit", unit)],
        )
    };
    let withheld = observation(hidden)?;
    let pending = observation(later)?;
    let a = study.query(rule, withheld, policy)?;
    let b = study.query(rule, pending, policy)?;
    let before = study.db.snapshot("before", Default::default())?;
    assert_eq!(
        study.db.blob(b"available later", Id::blob(PUBLIC))?.id,
        later
    );
    let after = study.db.snapshot("after", [before.id()?].into())?;
    for (view, query, input, source) in [
        (&before, &a, withheld, hidden),
        (&before, &b, pending, later),
        (&after, &a, withheld, hidden),
    ] {
        rejects(
            study.db.compute(view.id()?, policy, input, None, 1000),
            Problem::Unavailable(source),
        )?;
        let (report, reasons) = assess_with_coverage(&study.db, view, query)?;
        assert_eq!(report.result, Some(Standing::Unresolved));
        assert!(report.branches.is_empty());
        assert!(reasons.unavailable_input.contains(&source));
    }
    let (ready, _) = assess_with_coverage(&study.db, &after, &b)?;
    assert_eq!(ready.result, Some(Standing::Supported));
    Ok(())
}

#[test]
fn only_an_explicit_science_rule_changes_the_interpretation() -> Result<()> {
    let mut study = Study::new()?;
    let rule=study.define(json!({"type":"rule","parameters":[],"predicate":"raw-change-above","steps":[
        {"op":"observe","test":"difference","role":"reading","field":"positions","unit":"unit","matching":[],"compare":{"above":"threshold"}}
    ]}),vec![])?;
    let reading = study.put(
        Kind::Occurrence,
        json!({"positions":[2,9],"unit":"ms"}),
        vec![],
    )?;
    let assess = |role| -> Result<_> {
        let c = study.put(
            Kind::Claim,
            json!({"predicate":"raw-change-above","unit":"ms","threshold":3}),
            vec![link(role, study.source)],
        )?;
        let a = study.put(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", c),
                link("reading", reading),
                link("science-rule", rule),
            ],
        )?;
        let grant = naome_protocol::science::Permissions {
            arguments: vec![a],
            ..Default::default()
        };
        let policy = study
            .db
            .document(&grant.document("reader", &[rule])?, Id::blob(PUBLIC))?;
        let q = assessment(c, policy, &[a])?;
        let head = study.db.snapshot_id("binding", Default::default())?;
        let (id, report) = study.db.assess_and_deposit(head, &q)?;
        assert!(study.db.replay_local_assessment(id)?.matches);
        Ok(report.result)
    };
    assert_eq!(assess("rule")?, Some(Standing::Supported));
    assert_eq!(assess("science-rule")?, Some(Standing::Unresolved));
    Ok(())
}

#[path = "science/data.rs"]
mod data;

#[path = "science/foundations.rs"]
mod foundations;

#[path = "science/methods.rs"]
mod methods;

#[path = "science/evidence.rs"]
mod evidence;

#[path = "science/sources.rs"]
mod sources;

#[path = "science/files.rs"]
mod files;

#[path = "science/execution.rs"]
mod execution;

#[path = "science/relations.rs"]
mod relations;

#[path = "science/planning.rs"]
mod planning;

#[path = "science/comparison.rs"]
mod comparison;

#[path = "science/synthesis.rs"]
mod synthesis;

#[path = "science/portable.rs"]
mod portable;

#[path = "science/interpretations.rs"]
mod interpretations;

#[path = "science/judgments.rs"]
mod judgments;

const ENDPOINTS: [&str; 2] = ["first", "last"];
const EXTREMA: [&str; 2] = ["min", "max"];

impl Study {
    fn grid_rule(&mut self, probe: Value) -> Result<Id> {
        self.mapping(json!({"frame":"reference_frame","projection":"projection","limit":"max_ticks","unit":"unit","probe":probe}))
    }

    fn mapping(&mut self, mut test: Value) -> Result<Id> {
        test["op"] = json!("observe");
        test["test"] = json!("embedding");
        test["source"] = json!("source-profile");
        test["target"] = json!("target-profile");
        test["samples"] = json!("trace");
        test["field"] = json!("positions");
        self.define(
            json!({"type":"rule","predicate":"exact-translation","parameters":[],"steps":[test]}),
            vec![],
        )
    }

    fn grid_profile(
        &self,
        unit: Id,
        projection: [&str; 2],
        max: u64,
        missing: Option<&str>,
    ) -> Result<Id> {
        let mut fields =
            json!({"projection":projection,"max_ticks":max,"reference_frame":"bench axis"});
        if let Some(key) = missing {
            fields.as_object_mut().unwrap().remove(key);
        }
        self.put(Kind::Profile, fields, vec![link("unit", unit)])
    }

    fn grid(
        &self,
        rule: Id,
        from: Id,
        to: Id,
        traces: &[&[i64]],
        policy: Id,
    ) -> Result<naome_protocol::evaluation::Receipt> {
        let mut edges = vec![link("source-profile", from), link("target-profile", to)];
        for positions in traces {
            let trace = self.put(Kind::Occurrence, json!({"positions":positions}), vec![])?;
            edges.push(link("trace", trace));
        }
        let q = self.bound_query(
            rule,
            json!({"predicate":"exact-translation"}),
            edges,
            policy,
        )?;
        let head = self.db.snapshot_id("grid", Default::default())?;
        let (id, receipt) = self.db.assess_and_deposit(head, &q)?;
        assert!(self.db.replay_local_assessment(id)?.matches);
        Ok(receipt)
    }
}

#[test]
fn embedding_binds_all_qualified_edges_before_selecting_one_profile() -> Result<()> {
    let (mut study, quantity, tick) = Study::with_unit([1, 1_000_000])?;
    let rule = study.grid_rule(json!(["low", "high"]))?;
    let scaled = study.unit(quantity, [1, 1000])?;
    let from = study.grid_profile(tick, ENDPOINTS, 1000, None)?;
    let to = study.grid_profile(scaled, ENDPOINTS, 1000, None)?;
    for (second, expected) in [
        (None, Standing::Supported),
        (Some(from), Standing::Supported),
        (Some(to), Standing::Unresolved),
    ] {
        let mut edges = vec![link("source-profile", from), link("target-profile", to)];
        if let Some(other) = second {
            edges.push(named("source-profile", "page", other));
        }
        let q = study.bound_query(
            rule,
            json!({"predicate":"exact-translation"}),
            edges,
            study.policy(None)?,
        )?;
        let head = study.db.snapshot_id("embedding", Default::default())?;
        checked(&study.db, head, &q, expected)?;
    }
    Ok(())
}

#[test]
fn unit_mapping_requires_definitions_and_distinguishing_evidence() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};
    let (mut study, quantity, tick) = Study::with_unit([1, 1_000_000])?;
    let rule = study.grid_rule(json!(["low", "high"]))?;
    let scaled = study.unit(quantity, [1, 1000])?;
    let policy = study.policy(None)?;
    let source = study.grid_profile(tick, ENDPOINTS, 1000, None)?;
    for (projection, domain, missing, turning, expected) in [
        (ENDPOINTS, 1000, None, true, Supported),
        (ENDPOINTS, 200, None, true, Refuted),
        (EXTREMA, 1000, None, true, Refuted),
        (EXTREMA, 200, None, false, Refuted),
        (EXTREMA, 300, None, false, Refuted),
        (EXTREMA, 1000, None, false, Unresolved),
        (ENDPOINTS, 1000, Some("projection"), true, Unresolved),
        (ENDPOINTS, 1000, Some("reference_frame"), true, Unresolved),
    ] {
        let target = study.grid_profile(scaled, projection, domain, missing)?;
        let mut traces: Vec<&[i64]> = vec![&[0, 0], &[0, 200], &[0, 250]];
        if turning {
            traces.push(&[0, 260, 180]);
        }
        let r = study.grid(rule, source, target, &traces, policy)?;
        assert_eq!(r.result, Some(expected), "{r:?}");
        if domain == 300 {
            assert_eq!(
                json!(r.branches[1])["witness"],
                json!({"basis":"declared-domain","trace":[0,301],"source_ticks":301,"target_ticks":301})
            );
        }
        if turning && projection == EXTREMA {
            assert_eq!(json!(r.branches[1])["witness"]["target_ticks"], 260);
            assert_eq!(json!(r.branches[1])["witness"]["source_ticks"], 180);
        }
    }
    let target = study.grid_profile(scaled, ENDPOINTS, 1000, None)?;
    let obsolete = |unit| {
        study.put(Kind::Profile,
        json!({"unit":unit,"functional":"endpoint-change","step_um":1,"max_um":1000,"reference_frame":"bench axis"}),
        vec![])
    };
    let old = study.grid(rule, obsolete("um")?, obsolete("mm")?, &[], policy)?;
    assert_eq!(old.result, Some(Unresolved));
    assert!(old.branches.is_empty());
    let open = study.grid(rule, source, target, &[], study.policy(Some(tick))?)?;
    assert!(
        open.open_tasks
            .keys()
            .any(|k| k.code == "unadmitted_definition")
    );
    let other = study.define(
        json!({"type":"quantity"}),
        vec![
            link("dimension", study.definitions[0]),
            link("previous-version", quantity),
        ],
    )?;
    for unit in [study.unit(other, [1, 1000])?, study.unit(quantity, [1, 3])?] {
        let target = study.grid_profile(unit, ENDPOINTS, 1000, None)?;
        let r = study.grid(rule, source, target, &[], study.policy(None)?)?;
        assert_eq!(r.result, Some(Unresolved));
        assert!(
            r.open_tasks
                .keys()
                .any(|k| k.code == "incompatible_science_types")
        );
    }
    Ok(())
}

#[test]
fn a_domain_counterexample_fits_signed_positions_even_at_the_full_grid_span() -> Result<()> {
    let (mut study, quantity, tick) = Study::with_unit([1, 1])?;
    let rule = study.grid_rule(json!(["low", "high"]))?;
    let scaled = study.unit(quantity, [100, 1])?;
    let source = study.grid_profile(tick, EXTREMA, u64::MAX, None)?;
    let target = study.grid_profile(scaled, ENDPOINTS, u64::MAX - 1, None)?;
    let receipt = study.grid(rule, source, target, &[], study.policy(None)?)?;
    assert_eq!(receipt.result, Some(Standing::Refuted));
    assert_eq!(
        json!(receipt.branches[1])["witness"],
        json!({"basis":"declared-domain","trace":[i64::MIN,i64::MAX],
            "source_ticks":u64::MAX,"target_ticks":u64::MAX})
    );
    Ok(())
}

#[test]
fn the_rule_proposes_a_boundary_trace_but_both_projections_must_verify_it() -> Result<()> {
    let (mut study, _, unit) = Study::with_unit([1, 1])?;
    let from = study.grid_profile(unit, ["last", "first"], 7, None)?;
    let to = study.grid_profile(unit, EXTREMA, 3, None)?;
    for (probe, expected) in [
        (json!(["low", "high"]), Standing::Unresolved),
        (json!(["high", "high", "low"]), Standing::Refuted),
        (json!(["high"]), Standing::Unresolved),
        (json!(vec!["low"; 33]), Standing::Unresolved),
    ] {
        let rule = study.grid_rule(probe.clone())?;
        let r = study.grid(rule, from, to, &[], study.policy(None)?)?;
        assert_eq!(r.result, Some(expected), "{r:?}");
        if !(2..=32).contains(&probe.as_array().unwrap().len()) {
            assert!(
                r.open_tasks
                    .keys()
                    .any(|k| k.code == Problem::InvalidDefinition(rule).code()
                        && k.inputs.contains(&rule))
            );
        } else if expected == Standing::Refuted {
            assert_eq!(
                json!(r.branches[1])["witness"],
                json!({"basis":"declared-domain","trace":[4,4,0],"source_ticks":4,"target_ticks":4})
            );
        }
    }
    Ok(())
}

#[test]
fn descending_grid_trace_replays_with_its_recorded_evaluator() -> Result<()> {
    let (mut study, quantity, tick) = Study::with_unit([1, 1])?;
    let rule = study.grid_rule(json!(["low", "high"]))?;
    let scaled = study.unit(quantity, [1000, 1])?;
    let source = study.grid_profile(tick, EXTREMA, u64::MAX, None)?;
    let target = study.grid_profile(scaled, ENDPOINTS, u64::MAX, None)?;
    for (positions, expected, ticks) in [
        ([125, 0], "-0.125", json!(-125)),
        (
            [i64::MAX, i64::MIN],
            "-18446744073709551.615",
            json!(-18446744073709551615_i128),
        ),
    ] {
        let r = study.grid(rule, source, target, &[&positions], study.policy(None)?)?;
        assert_eq!(r.result, Some(Standing::Refuted));
        assert_eq!(
            json!(r.branches[0])["reference_cases"][0]["target"],
            expected
        );
        assert_eq!(json!(r.branches[1])["witness"]["target_ticks"], ticks);
    }
    Ok(())
}

#[test]
fn a_queue_rule_combines_independent_traces_without_a_reading_shortcut() -> Result<()> {
    let mut study = Study::new()?;
    let rule = study.define(
        json!({
        "type":"rule","predicate":"queue-stabilized","parameters":[],"steps":[
            {"op":"observe","test":"difference","role":"backlog","field":"jobs","unit":"basis",
             "projection":[{"at":1},"last"],"matching":["partition"],"compare":{"within":"range"}},
            {"op":"observe","test":"difference","role":"capacity","field":"slots","unit":"basis",
             "projection":["min","max"],"matching":[],"compare":{"above":"reserve"}},
            {"op":"and","left":0,"right":1}
        ]}),
        vec![],
    )?;
    let policy = study.policy(None)?;
    let capacity = study.put(
        Kind::Occurrence,
        json!({"basis":"tasks","slots":[3,9,1]}),
        vec![],
    )?;
    for (jobs, partition, shortcut, expected) in [
        (vec![4, 7, 5], "a", false, Standing::Supported),
        (vec![4, 7, 9], "a", false, Standing::Refuted),
        (vec![4, 7, 5], "b", false, Standing::Unresolved),
        (vec![4], "a", false, Standing::Unresolved),
        (vec![4, 7, 5], "a", true, Standing::Unresolved),
    ] {
        let backlog = study.put(
            Kind::Occurrence,
            json!({"basis":"tasks","jobs":jobs,"partition":partition}),
            vec![],
        )?;
        let mut inputs = vec![link("backlog", backlog), link("capacity", capacity)];
        if shortcut {
            inputs.push(link("reading", capacity));
        }
        let q = study.bound_query(rule,json!({"predicate":"queue-stabilized","range":[-2,0],"reserve":7,"basis":"tasks","partition":"a"}),inputs,policy)?;
        let head = study.db.snapshot_id("queue", Default::default())?;
        let r = checked(&study.db, head, &q, expected)?;
        if expected == Standing::Supported {
            assert_eq!(json!(r.branches[0])["difference"], -2);
            assert_eq!(json!(r.branches[1])["difference"], 8);
            assert_eq!(r.argument_evidence[0].sources.len(), 2);
        }
    }
    Ok(())
}

#[test]
fn implicit_decimal_grid_scales_end_at_eighteen_places() -> Result<()> {
    let (mut study, quantity, unit) = Study::with_unit([1, 1])?;
    let tenth = study.unit(quantity, [1, 10])?;
    let large = study.unit(quantity, [10_i64.pow(18), 1])?;
    let implicit = study.grid_rule(json!(["low", "high"]))?;
    let explicit = study.mapping(json!({"frame":"reference_frame","projection":"projection",
        "limit":"max_ticks","unit":"unit","probe":["low","high"],"ratio":[10_i128.pow(19),1]}))?;
    let policy = study.policy(None)?;
    let to = study.grid_profile(large, ENDPOINTS, 5, None)?;
    for (rule, from, expected) in [
        (implicit, unit, Standing::Supported),
        (explicit, tenth, Standing::Supported),
        (implicit, tenth, Standing::Unresolved),
    ] {
        let from = study.grid_profile(from, ENDPOINTS, 5, None)?;
        let r = study.grid(rule, from, to, &[&[0, 1]], policy)?;
        assert_eq!(r.result, Some(expected), "{r:?}");
        if expected == Standing::Unresolved {
            assert!(r.branches.is_empty());
            assert!(
                r.open_tasks
                    .keys()
                    .any(|k| k.code == Problem::Incompatible.code())
            );
        } else {
            assert_eq!(
                json!(r.branches[0])["reference_cases"][0]["target"],
                if rule == implicit {
                    "0.000000000000000001"
                } else {
                    "1/10000000000000000000"
                }
            );
        }
    }
    Ok(())
}

#[test]
fn frame_rates_require_the_declared_exact_ratio_and_keep_wide_results() -> Result<()> {
    let (mut study, quantity, frame) = Study::with_unit([1, 24])?;
    let other = study.unit(quantity, [1, 30])?;
    let timeline = |unit| {
        study.put(
            Kind::Profile,
            json!({"clock":"camera","indices":ENDPOINTS,"duration":u64::MAX}),
            vec![link("rate", unit)],
        )
    };
    let (from, to) = (timeline(frame)?, timeline(other)?);
    let implicit = study.mapping(json!({}))?;
    let old = study.grid(implicit, from, to, &[], study.policy(None)?)?;
    assert!(
        old.open_tasks
            .keys()
            .any(|k| k.code == "invalid_science_definition" && k.inputs.contains(&implicit))
    );
    for (ratio, expected) in [
        ([4, 5], Standing::Supported),
        ([5, 4], Standing::Unresolved),
    ] {
        let rule = study.mapping(json!({"frame":"clock","projection":"indices","limit":"duration","unit":"rate","ratio":ratio,"probe":["low","high"]}))?;
        let receipt = study.grid(
            rule,
            from,
            to,
            &[&[0, 4], &[i64::MIN, i64::MAX]],
            study.policy(None)?,
        )?;
        assert_eq!(receipt.result, Some(expected), "{receipt:?}");
        if expected == Standing::Supported {
            let cases = &json!(receipt.branches[0])["reference_cases"];
            let targets: std::collections::BTreeSet<_> = cases
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["target"].as_str().unwrap())
                .collect();
            assert_eq!(targets, ["5/1", "92233720368547758075/4"].into());
            assert_eq!(
                json!(receipt.branches[1])["ticks_per_target_unit"],
                json!(ratio)
            );
        }
    }
    Ok(())
}

#[test]
fn build_logs_distinguish_builders_from_common_inputs() -> Result<()> {
    let mut study = Study::new()?;
    let rule = study.define(json!({
        "type":"rule","predicate":"repeated-build","parameters":[],"steps":[
            {"op":"observe","test":"distinct","role":"log","key":"worker","compare":{"within":"workers"}},
            {"op":"observe","test":"all","role":"log","field":"state","value":"passed"},
            {"op":"and","left":0,"right":1},
            {"op":"observe","test":"shared","role":"output","parent":"built-from"},
            {"op":"and","left":2,"right":3}
        ]}),vec![])?;
    let policy = study.policy(None)?;
    let log = |worker: &str, state: &str| {
        study.put(
            Kind::Occurrence,
            json!({"worker":worker,"state":state}),
            vec![],
        )
    };
    let build = |name: &str, input| {
        study.put(
            Kind::Derivation,
            json!({"artifact":name}),
            vec![link("built-from", input)],
        )
    };
    let a = log("alpha", "passed")?;
    let rev = study.put(Kind::Occurrence, json!({"revision":12}), vec![])?;
    let first = build("library", rev)?;
    let bytes = study.db.blob(b"build log", Id::blob(PUBLIC))?.id;
    let plan = study.put(Kind::Plan, json!({}), vec![])?;
    for (worker, state, parent, expected) in [
        ("beta", "passed", rev, Standing::Supported),
        ("beta", "failed", rev, Standing::Refuted),
        ("beta", "passed", a, Standing::Refuted),
        ("", "passed", rev, Standing::Unresolved),
    ] {
        let delayed = format!("{worker}/{state}/{parent}");
        let missing = Id::blob(delayed.as_bytes());
        for extra in [None, Some(plan), Some(bytes), Some(missing)] {
            let mut inputs = vec![
                link("log", a),
                link("log", log(worker, state)?),
                link("output", first),
                link("output", build("binary", parent)?),
            ];
            let invalid = extra.map(|id| build("diagnostic", id)).transpose()?;
            inputs.extend(invalid.map(|id| link("output", id)));
            let q = study.bound_query(
                rule,
                json!({"predicate":"repeated-build","workers":[2,2]}),
                inputs,
                policy,
            )?;
            let mut head = study.db.snapshot_id("builds", Default::default())?;
            if extra == Some(missing) {
                let prior = study.db.head(head)?;
                let r = naome_protocol::evaluation::assess(&study.db, &prior, &q)?;
                assert_eq!(r.result, Some(Standing::Unresolved));
                assert!(r.frontier.contains(&missing));
                study.db.blob(delayed.as_bytes(), study.access)?;
                head = study.db.snapshot_id("available parent", [head].into())?;
                assert_eq!(
                    naome_protocol::evaluation::assess(&study.db, &prior, &q)?,
                    r
                );
            }
            // With no common witness, an invalid extra path leaves
            // disjointness open. A verified intersection still decides it.
            let standing = if invalid.is_some() && parent != rev {
                Standing::Unresolved
            } else {
                expected
            };
            let r = checked(&study.db, head, &q, standing)?;
            assert_eq!(
                json!(r.branches[1])["shared"],
                json!((parent == rev).then_some(rev))
            );
            if let Some((child, id)) = invalid.zip(extra) {
                assert!(
                    r.argument_evidence[0]
                        .sources
                        .iter()
                        .any(|s| s.record == child && s.source == id)
                );
                assert_eq!(json!(r.branches[1])["records"], 3);
                assert_eq!(
                    json!(r.branches[1])["parents"],
                    if parent == rev { 1 } else { 2 }
                );
                assert!(r.checks.iter().any(|c| c.test == "built-from"
                    && c.status == naome_protocol::evaluation::Status::Unknown
                    && c.inputs == [child, id]));
            }
        }
    }
    Ok(())
}
