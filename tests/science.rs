//! Rules and unit names are authored after compilation and travel as ordinary records.
use anyhow::Result;
use naome_protocol::{
    evaluation::{Query, Standing, WarrantBasis},
    profile::{Document, Kind, Link, READ_ONLY, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};

const SCOPE: &str = "run 7";

fn named(role: &str, name: &str, target: Id) -> Link {
    Link {
        role: role.into(),
        qualifier: name.into(),
        target,
    }
}

struct Study {
    db: Archive,
    source: Id,
    author: Id,
    definitions: Vec<Id>,
}

impl Study {
    fn new() -> Result<Self> {
        let db = Archive::memory()?;
        let source = db
            .blob(b"Instrument and decision protocol", Id::blob(READ_ONLY))?
            .id;
        let author = db.blob(b"Team A", Id::blob(READ_ONLY))?.id;
        Ok(Self {
            db,
            source,
            author,
            definitions: vec![],
        })
    }

    fn put(&self, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
        self.db.document(
            &Document::new(kind, "sample", SCOPE, fields, links)?,
            Id::blob(READ_ONLY),
        )
    }

    fn define(&mut self, body: Value, mut links: Vec<Link>) -> Result<Id> {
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
                json!({"domain":SCOPE,"version":version,"definition":body}),
                links,
            )?,
            Id::blob(READ_ONLY),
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
        let raw = self
            .db
            .blob(n.to_string().as_bytes(), Id::blob(READ_ONLY))?
            .id;
        self.put(
            Kind::Occurrence,
            json!({"value":[n,1]}),
            vec![link("unit", unit), link("source-input", raw)],
        )
    }

    fn policy(&self, omit: Option<Id>) -> Result<Id> {
        let ids = self
            .definitions
            .iter()
            .copied()
            .filter(|&id| Some(id) != omit)
            .collect::<Vec<_>>();
        self.db.science_policy("reader", &ids, Id::blob(READ_ONLY))
    }

    fn above(&mut self, quantity: Id, unit: Id, threshold: i64) -> Result<Id> {
        self.define(
            json!({"type":"rule","parameters":["x"],"steps":[
                {"op":"input","name":"x"},{"op":"constant","value":[threshold,1]},
                {"op":"greater","left":0,"right":1}
            ]}),
            vec![named("parameter", "x", quantity), named("unit", "1", unit)],
        )
    }

    fn query(&self, rule: Id, value: Id, policy: Id) -> Result<Query> {
        let c = self.put(
            Kind::Claim,
            json!({"predicate":"score-above","statement":"Prüfkriterium erfüllt?"}),
            vec![link("science-rule", rule)],
        )?;
        let a = self.put(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", c),
                link("science-rule", rule),
                named("input", "x", value),
            ],
        )?;
        Ok(serde_json::from_value(
            json!({"target":c,"arguments":[a],"policy":policy,"budget":1000}),
        )?)
    }
}

#[test]
fn same_symbol_and_new_quantity_checked_by_both_recipients() -> Result<()> {
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let base = study.unit(qty, [1, 1])?;
    let scaled = study.unit(qty, [7, 3])?;
    let rule = study.above(qty, base, 3)?;
    let value = study.number(scaled, 2)?;
    let policy = study.policy(None)?;
    let refused = study.policy(Some(scaled))?;
    let mut q = study.query(rule, value, policy)?;
    let head = study.db.snapshot("derived", Default::default())?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&study.db.export(&head, "read")?)?;
    for db in [&study.db, &peer] {
        q.policy = policy;
        let (id, report) = db.assess_and_deposit(head.id()?, &q)?;
        assert_eq!(report.result, Some(Standing::Supported), "{report:?}");
        assert_eq!(
            report.argument_evidence[0].basis,
            Some(WarrantBasis::Computed)
        );
        assert!(db.replay_local_assessment(id)?.matches);
        q.policy = refused;
        let (_, open) = db.assess_and_deposit(head.id()?, &q)?;
        assert_eq!(open.result, Some(Standing::Unresolved));
        assert!(
            open.open_tasks
                .keys()
                .any(|k| k.code == "unadmitted_definition")
        );
    }
    Ok(())
}

#[cfg(feature = "cli")]
impl Study {
    fn notice_policy(&self, omit: Option<Id>) -> Result<Id> {
        let key = hex::encode(
            naome_protocol::fixture::fixture_key(10)
                .verifying_key()
                .to_bytes(),
        );
        let links = self
            .definitions
            .iter()
            .filter(|&&id| Some(id) != omit)
            .map(|&id| link("admit-definition", id))
            .collect();
        self.db.document(
            &Document::new(
                Kind::Policy,
                "reader",
                "research-policy",
                json!({"keys":{"notice":[key]}}),
                links,
            )?,
            Id::blob(READ_ONLY),
        )
    }
}

#[cfg(feature = "cli")]
#[test]
fn a_new_conversion_needs_its_own_admission_and_preserves_old_receipts() -> Result<()> {
    use naome_protocol::fixture::sign;
    let mut study = Study::new()?;
    let quantity = study.quantity()?;
    let base = study.unit(quantity, [1, 1])?;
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
    use naome_protocol::science::{Problem, Value as Computed};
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
    let overflow = study.derive(product, &[("a", huge), ("b", huge)])?;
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
    for (id, unit, problem) in [
        (bad_div, None, Problem::Arithmetic),
        (mismatch, None, Problem::Incompatible),
        (two_points, None, Problem::Incompatible),
        (overflow, None, Problem::Arithmetic),
        (x, Some(delta), Problem::Incompatible),
        (width, Some(foreign), Problem::Incompatible),
    ] {
        assert_eq!(
            compute(id, unit).unwrap_err().downcast::<Problem>()?,
            problem
        );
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
    let series = s.define(json!({"type":"sequence"}), vec![link("item-type", pair)])?;
    let symbol = |term: &str| {
        s.put(
            Kind::Occurrence,
            json!({"value":term}),
            vec![link("type", symbols), link("source-input", s.source)],
        )
    };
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
    let read = s.define(
        json!({
            "type":"method","parameters":["row"],"steps":[
                {"op":"input","name":"row"},{"op":"field","record":0,"name":"bearing"}
            ]
        }),
        vec![
            named("parameter", "row", pair),
            link("result-type", symbols),
        ],
    )?;
    // Keep the first westward observation, if present.
    let reduce = s.define(
        json!({
            "type":"method","parameters":["prior","row"],"steps":[
                {"op":"input","name":"prior"},{"op":"input","name":"row"},
                {"op":"call","args":[1]},{"op":"symbol","term":"西"},
                {"op":"equal","left":0,"right":3},{"op":"choose","condition":4,"yes":0,"no":2}
            ]
        }),
        vec![
            named("parameter", "prior", symbols),
            named("parameter", "row", pair),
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
        let (id, report) = s.db.assess_and_deposit(head, &q)?;
        assert_eq!(report.result, Some(standing), "{:?}", report.checks);
        assert!(s.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn invalid_or_unknown_programs_never_supply_a_warrant() -> Result<()> {
    use naome_protocol::science::Problem;
    let mut s = Study::new()?;
    let qty = s.quantity()?;
    let u = s.unit(qty, [1, 1])?;
    let input = s.number(u, 4)?;
    let mut cases = Vec::new();
    for op in [
        json!({"op":"future-science"}),
        json!({"op":"equal","left":0,"right":1}),
        json!({"op":"equal","left":0,"right":0,"extra":2}),
        json!({"op":"input","name":"x"}),
    ] {
        let rule = s.define(
            json!({"type":"rule","parameters":["x"],"steps":[{"op":"input","name":"x"},op]}),
            vec![named("parameter", "x", qty)],
        )?;
        cases.push((
            s.query(rule, input, s.policy(None)?)?,
            Problem::InvalidDefinition(rule),
        ));
    }
    let numeric_rule = s.define(
        json!({"type":"rule","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
        vec![named("parameter", "x", qty)],
    )?;
    cases.push((
        s.query(numeric_rule, input, s.policy(None)?)?,
        Problem::Incompatible,
    ));
    let guard = s.define(
        json!({
            "type":"rule","parameters":["x"],"steps":[{"op":"input","name":"x"},
                {"op":"greater","left":0,"right":0},{"op":"not","input":1}],"requires":[1]
        }),
        vec![named("parameter", "x", qty)],
    )?;
    cases.push((
        s.query(guard, input, s.policy(None)?)?,
        Problem::Prerequisite,
    ));
    let valid = s.above(qty, u, 3)?;
    let control = s.query(valid, input, s.policy(None)?)?;
    let h = s.db.snapshot_id("open", Default::default())?;
    for (q, problem) in cases {
        let (id, report) = s.db.assess_and_deposit(h, &q)?;
        assert_eq!(report.result, Some(Standing::Unresolved));
        assert!(report.horizon_complete);
        assert!(report.open_tasks.keys().any(
            |key| key.code == problem.code() && key.inputs.iter().copied().eq(problem.input())
        ));
        assert!(s.db.replay_local_assessment(id)?.matches);
    }
    let (_, report) = s.db.assess_and_deposit(h, &control)?;
    assert_eq!(report.result, Some(Standing::Supported));
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn the_rule_controls_the_claim_even_when_its_name_matches_a_builtin() -> Result<()> {
    use naome_protocol::{
        fixture::{fixture_key, sign},
        learning::LabelSelector,
    };
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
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
    let key = hex::encode(fixture_key(7).verifying_key().to_bytes());
    let policy = study.db.document(
        &Document::new(
            Kind::Policy,
            "peer",
            "research-policy",
            json!({"keys":{"data-origin":[key]}}),
            study
                .definitions
                .iter()
                .map(|&id| link("admit-definition", id))
                .collect(),
        )?,
        Id::blob(READ_ONLY),
    )?;
    let q: Query = serde_json::from_value(
        json!({"target":claim,"arguments":[argument],"policy":policy,"budget":1000}),
    )?;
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
            .label(&assessment, id, "synthetic", LabelSelector::Claim)
            .is_err()
    );
    sign(&study.db, argument, SCOPE, "data-origin", 7)?;
    let attested = study.db.snapshot("signed", [assessment.id()?].into())?;
    let label = study
        .db
        .label(&attested, id, "synthetic", LabelSelector::Claim)?;
    let labeled = study.db.snapshot("labeled", [attested.id()?].into())?;
    assert_eq!(
        study.db.read(&labeled, label, "read")?.fields["value"],
        "supported"
    );
    assert!(study.db.read(&labeled, label, "train").is_err());
    Ok(())
}

#[test]
fn budget_exhaustion_is_retriable_and_the_original_receipt_replays() -> Result<()> {
    use naome_protocol::evaluation::{ReassessmentLimits, assess_with_coverage};
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
    let mut steps = vec![json!({"op":"input","name":"x"})];
    for i in 1..64 {
        steps.push(json!({"op":"add","left":i-1,"right":0}));
    }
    let times = study.define(
        json!({"type":"method","parameters":["x"],"steps":steps}),
        vec![named("parameter", "x", qty), link("result-type", qty)],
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
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
    let mut compare = |op| {
        study.define(
            json!({
                "type":"rule","parameters":["a","b"],
                "steps":[{"op":"input","name":"a"},{"op":"input","name":"b"},
                        {"op":op,"left":0,"right":1}]
            }),
            vec![named("parameter", "a", qty), named("parameter", "b", qty)],
        )
    };
    let rule = compare("greater")?;
    let other = compare("equal")?;
    let a = study.number(unit, 4)?;
    let b = study.number(unit, 1)?;
    let wrong_scope = study.db.document(
        &Document::new(
            Kind::Occurrence,
            "sample",
            "other study",
            json!({"value":[1,1]}),
            vec![link("unit", unit), link("source-input", study.source)],
        )?,
        Id::blob(READ_ONLY),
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
    let mut duplicate = bindings(rule, a, b);
    duplicate.push(named("input", "a", b));
    let mut unused = bindings(rule, a, b);
    unused.push(named("input", "c", b));
    let mut missing = bindings(rule, a, b);
    missing.pop();
    let cases = [
        (claim, argument(claim, bindings(other, a, b))?),
        (claim, argument(claim, bindings(rule, b, a))?),
        (free, argument(free, duplicate)?),
        (free, argument(free, unused)?),
        (free, argument(free, missing)?),
        (free, argument(free, bindings(rule, a, wrong_scope))?),
    ];
    let head = study.db.snapshot_id("binding", Default::default())?;
    for (target, arg) in cases.into_iter().chain([(claim, correct)]) {
        let q = serde_json::from_value(
            json!({"target":target,"arguments":[arg],"policy":policy,"budget":1000}),
        )?;
        let (id, report) = study.db.assess_and_deposit(head, &q)?;
        let expected = if arg == correct {
            Standing::Supported
        } else {
            Standing::Unresolved
        };
        assert_eq!(report.result, Some(expected));
        assert_eq!(report.branches.is_empty(), arg != correct);
        assert!(study.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn nested_calls_stop_at_the_limit_without_changing_the_archive() -> Result<()> {
    use naome_protocol::science::{MAX_DEPTH, Problem};
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
    let raw = study.number(unit, 1)?;
    let mut functions = Vec::new();
    for _ in 0..=MAX_DEPTH {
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
    let inside = study.derive(functions[MAX_DEPTH - 2], &[("x", raw)])?;
    let outside = study.derive(functions[MAX_DEPTH - 1], &[("x", raw)])?;
    let policy = study.policy(None)?;
    let head = study.db.snapshot_id("nested", Default::default())?;
    let compute = |id| study.db.compute(head, policy, id, None, 1000);
    assert_eq!(compute(inside)?.value, compute(raw)?.value);
    assert_eq!(
        compute(outside).unwrap_err().downcast::<Problem>()?,
        Problem::Depth
    );
    assert_eq!(study.db.snapshot_id("nested", Default::default())?, head);
    Ok(())
}

#[test]
fn admission_cannot_reveal_withheld_or_later_sources() -> Result<()> {
    use naome_protocol::{evaluation::assess_with_coverage, profile::PUBLIC, science::Problem};
    let mut study = Study::new()?;
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
    let rule = study.define(
        json!({
            "type":"rule","parameters":["x"],"steps":[
                {"op":"input","name":"x"},{"op":"equal","left":0,"right":0}
            ]
        }),
        vec![named("parameter", "x", qty)],
    )?;
    let policy = study
        .db
        .science_policy("reader", &study.definitions, Id::blob(READ_ONLY))?;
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
        study.db.blob(b"available later", Id::blob(READ_ONLY))?.id,
        later
    );
    let after = study.db.snapshot("after", [before.id()?].into())?;
    for (view, query, input, source) in [
        (&before, &a, withheld, hidden),
        (&before, &b, pending, later),
        (&after, &a, withheld, hidden),
    ] {
        let err = study
            .db
            .compute(view.id()?, policy, input, None, 1000)
            .unwrap_err();
        assert_eq!(err.downcast::<Problem>()?, Problem::Unavailable(source));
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
    let study = Study::new()?;
    let reading = study.put(
        Kind::Occurrence,
        json!({"positions":[2,9],"unit":"ms"}),
        vec![],
    )?;
    let policy = study.policy(None)?;
    let assess = |role| -> Result<_> {
        let c = study.put(
            Kind::Claim,
            json!({"predicate":"raw-change-above","unit":"ms","threshold":3}),
            vec![link(role, study.source)],
        )?;
        let a = study.put(
            Kind::Argument,
            json!({"method":"recorded-difference"}),
            vec![link("claim", c), link("reading", reading)],
        )?;
        let q = serde_json::from_value(
            json!({"target":c,"arguments":[a],"policy":policy,"budget":1000}),
        )?;
        let head = study.db.snapshot_id("binding", Default::default())?;
        let (id, report) = study.db.assess_and_deposit(head, &q)?;
        assert!(study.db.replay_local_assessment(id)?.matches);
        Ok(report.result)
    };
    assert_eq!(assess("rule")?, Some(Standing::Supported));
    assert_eq!(assess("science-rule")?, Some(Standing::Unresolved));
    Ok(())
}

#[path = "science/foundations.rs"]
mod foundations;
