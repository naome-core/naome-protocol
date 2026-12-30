#[cfg(not(repository_tests))]
compile_error!("Repository tests must include the private fixture-based checks.");

pub mod fixture;
mod measurement;
pub mod proof;
use anyhow::Result;
use fixture::Investigation;
use naome_protocol::{
    evaluation::{Check, Impact, OpenTaskKey, Query, Receipt, Standing, assess},
    profile::{Document, Kind, Link},
    review::{RejectionCode, Review, ReviewRequest, ReviewRow},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::Value;

/// A fresh trial for every scenario, including every iteration of a case table.
pub fn seeded() -> Result<(Archive, Investigation)> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    Ok((archive, case))
}

pub fn scoped<'a>(
    db: &'a Archive,
    subject: &'a str,
    scope: &'a str,
) -> impl Fn(Kind, Value, Vec<Link>) -> Result<Id> + Copy + 'a {
    move |kind, fields, links| fixture::put(db, kind, subject, scope, fields, links)
}

#[track_caller]
pub fn assert_task(receipt: &Receipt, matches: impl FnMut(&OpenTaskKey) -> bool) {
    assert!(receipt.open_tasks.keys().any(matches), "{receipt:?}");
}

#[track_caller]
pub fn assert_check(receipt: &Receipt, matches: impl FnMut(&Check) -> bool) {
    assert!(receipt.checks.iter().any(matches), "{receipt:?}");
}

#[track_caller]
pub fn assert_obligation(receipt: &Receipt, fragment: &str) {
    let obligations = receipt.obligations();
    assert!(
        obligations.iter().any(|message| message.contains(fragment)),
        "missing {fragment:?} in {obligations:?}"
    );
}

#[track_caller]
pub fn assert_impact(impact: &Impact, kind: &str, target: Id, expected: bool) {
    assert_eq!(
        impact
            .by_kind
            .get(kind)
            .is_some_and(|ids| ids.contains(&target)),
        expected,
        "{kind} {target} in {impact:?}"
    );
}

#[track_caller]
pub fn assert_rejected(row: &ReviewRow, code: RejectionCode) {
    assert_eq!(
        row.rejection.as_ref().map(|r| r.code),
        Some(code),
        "{row:?}"
    );
}

/// Ordered receipt IDs of eligible rows, regardless of the scientific verdict.
pub fn accepted_receipts(review: &Review) -> Vec<Id> {
    review
        .rows
        .iter()
        .filter(|row| row.rejection.is_none())
        .map(|row| row.receipt)
        .collect()
}

#[track_caller]
pub fn assert_verified(db: &Archive, request: &ReviewRequest, expected: &[Id]) -> Result<()> {
    let report = db.review_evidence(request)?;
    assert_eq!(accepted_receipts(&report), expected, "{:?}", report.rows);
    Ok(())
}

#[track_caller]
pub fn assert_standing(
    db: &Archive,
    head: &Snapshot,
    query: &Query,
    expected: Standing,
) -> Result<()> {
    let report = assess(db, head, query)?;
    assert_eq!(report.result, Some(expected), "{report:?}");
    Ok(())
}

#[track_caller]
pub fn replace_input(doc: &mut Document, role: &str, id: Id) {
    doc.inputs
        .iter_mut()
        .find(|e| e.role == role)
        .unwrap_or_else(|| panic!("no input with role {role}"))
        .target = id;
}

/// Keep the signed links of a historical, single-argument verdict consistent
/// with its reported sources so the recipient must check the actual warrant.
pub fn bind_witnesses(receipt: &mut Document) -> Result<()> {
    let arguments = receipt.fields["original_transcript"]["argument_evidence"]
        .as_array()
        .unwrap();
    assert_eq!(arguments.len(), 1);
    let sources: std::collections::BTreeSet<naome_protocol::evaluation::SourceUse> =
        serde_json::from_value(arguments[0]["sources"].clone())?;
    receipt.inputs.retain(|e| e.role != "source-witness");
    let at = receipt
        .inputs
        .iter()
        .position(|e| e.role == "dependency")
        .unwrap();
    receipt.inputs.splice(
        at..at,
        sources
            .into_iter()
            .map(|s| named("source-witness", s.source.to_string(), s.record)),
    );
    Ok(())
}

pub fn with_argument(query: &Query, argument: Id) -> Query {
    Query {
        arguments: argument.into(),
        ..query.clone()
    }
}

#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "cli")]
pub use cli::run_json;

pub fn review_case(input: Id, receipt: Id, group: &str) -> naome_protocol::review::Case {
    naome_protocol::review::Case {
        inputs: vec![input],
        receipt,
        origin: "synthetic".into(),
        condition: None,
        origin_attestations: Default::default(),
        group: Some(group.into()),
    }
}

pub fn commitment(cutoff: Id, plan: Option<Id>) -> naome_protocol::review::Commitment {
    naome_protocol::review::Commitment {
        cutoff,
        plan,
        bindings: Vec::new(),
        concealed_roles: Default::default(),
    }
}

pub fn review_request(
    cutoff: Id,
    horizon: Id,
    policy: Id,
    cases: Vec<naome_protocol::review::Case>,
) -> ReviewRequest {
    ReviewRequest {
        commitment: Some(commitment(cutoff, None)),
        horizon,
        policy,
        cases,
        standing: Default::default(),
        independent_roles: Default::default(),
    }
}

pub fn definition(db: &Archive, name: &str, body: Value, mut links: Vec<Link>) -> Result<Id> {
    use naome_protocol::profile::{PUBLIC, link};
    let public = Id::blob(PUBLIC);
    links.extend([
        link(
            "source-input",
            db.blob(&serde_json::to_vec(&body)?, public)?.id,
        ),
        link("responsible", db.blob(b"Trial investigators", public)?.id),
    ]);
    fixture::put(
        db,
        Kind::Profile,
        name,
        naome_protocol::science::SCOPE,
        serde_json::json!({"domain":"*", "version":"1", "definition":body}),
        links,
    )
}

pub use naome_protocol::profile::qualified_link as named;

/// A study that designates a single cell by its row in a fixed column.
pub struct Cells {
    pub method: Id,
    names: Id,
}

impl Cells {
    pub fn new(db: &Archive) -> Result<Self> {
        use serde_json::json;
        let names = definition(
            db,
            "cell",
            json!({"type":"vocabulary","terms":["0","1","2","4","7"]}),
            vec![],
        )?;
        let method = definition(
            db,
            "same cell",
            json!({
            "type":"rule", "parameters":["change","use"], "steps":[
                {"op":"input","name":"change"}, {"op":"input","name":"use"},
                {"op":"equal","left":0,"right":1}
            ]}),
            vec![
                named("parameter", "change", names),
                named("parameter", "use", names),
            ],
        )?;
        Ok(Self { method, names })
    }

    pub fn grants(&self) -> [Link; 3] {
        use naome_protocol::profile::link;
        [
            link("admit-definition", self.names),
            link("admit-definition", self.method),
            link("compare-selector", self.method),
        ]
    }

    pub fn pin(&self) -> Link {
        naome_protocol::profile::link("selector-profile", self.method)
    }

    pub fn row(&self, n: usize) -> Value {
        serde_json::json!({"profile":self.method,"selector":n.to_string()})
    }
}

/// A study supplies the checker and all the types of its signed reports.
pub struct Reports {
    pub schema: Id,
    pub rule: Id,
    definitions: Vec<Id>,
}

impl Reports {
    fn new(
        db: &Archive,
        schema: Id,
        cases: Value,
        mut functions: Vec<Link>,
        mut definitions: Vec<Id>,
    ) -> Result<Self> {
        use serde_json::json;
        functions.push(named("parameter", "value", schema));
        let rule = definition(
            db,
            "admissible observation",
            json!({"type":"evaluator","parameters":["value"],"cases":cases}),
            functions,
        )?;
        definitions.extend([schema, rule]);
        Ok(Self {
            schema,
            rule,
            definitions,
        })
    }

    pub fn grants(&self) -> Vec<Link> {
        self.definitions
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|id| naome_protocol::profile::link("admit-definition", id))
            .collect()
    }
    pub fn claim(&self) -> Link {
        naome_protocol::profile::link("report-rule", self.rule)
    }
    pub fn kind(&self) -> Link {
        naome_protocol::profile::link("type", self.schema)
    }
    pub fn method(&self) -> Link {
        naome_protocol::profile::link("science-rule", self.rule)
    }

    pub fn readings(db: &Archive) -> Result<Self> {
        use serde_json::json;
        let text = definition(
            db,
            "reading",
            json!({"type":"text","allow_empty":true}),
            vec![],
        )?;
        let selector = definition(
            db,
            "locator",
            json!({"type":"text","allow_empty":false}),
            vec![],
        )?;
        let schema = definition(
            db,
            "edition",
            json!({"type":"datatype","constructors":{"reading":["text","locator"]}}),
            vec![
                named("component-type", "text", text),
                named("component-type", "locator", selector),
            ],
        )?;
        Self::new(
            db,
            schema,
            json!([{"when":["_"],"then":true}]),
            vec![],
            vec![text, selector],
        )
    }

    pub fn numeric(db: &Archive, unit: &str, kind: &str) -> Result<Self> {
        use naome_protocol::profile::link;
        use serde_json::json;
        let dim = definition(db, unit, json!({"type":"base_dimension"}), vec![])?;
        let q = definition(
            db,
            unit,
            json!({"type":"quantity"}),
            vec![link("dimension", dim)],
        )?;
        let mut definitions = vec![dim, q];
        if kind == "quantity" {
            return Self::new(
                db,
                q,
                json!([{"when":["_"],"then":true}]),
                vec![],
                definitions,
            );
        }
        let mut constructors =
            json!({"not_sampled":[],"unavailable":[],"withdrawn":[],"unknown":[]});
        let mut cases = json!([]);
        let names = if kind == "event" {
            vec!["observed", "right_censored"]
        } else {
            vec![kind]
        };
        let check = if kind == "event" {
            let time = definition(
                db,
                unit,
                json!({"type":"unit","symbol":unit,"factor":1}),
                vec![link("quantity", q)],
            )?;
            definitions.push(time);
            definition(
                db,
                "integer day in range",
                json!({"type":"rule","parameters":["n"],"steps":[
                    {"op":"input","name":"n"},{"op":"constant","value":0},{"op":"constant","value":u64::MAX},
                    {"op":"greater","left":1,"right":0},{"op":"greater","left":0,"right":2},
                    {"op":"or","left":3,"right":4},{"op":"not","input":5},
                    {"op":"is_integer","input":0},{"op":"and","left":6,"right":7}
                ]}),
                vec![
                    named("parameter", "n", q),
                    named("unit", "1", time),
                    named("unit", "2", time),
                ],
            )?
        } else {
            definition(
                db,
                "ordered limits",
                json!({"type":"rule","parameters":["a","b"],"steps":[
                    {"op":"input","name":"a"},{"op":"input","name":"b"},
                    {"op":"greater","left":0,"right":1},{"op":"not","input":2}
                ]}),
                vec![named("parameter", "a", q), named("parameter", "b", q)],
            )?
        };
        definitions.push(check);
        for name in names {
            let (params, args) = if kind == "event" {
                (json!(["x"]), json!(["a"]))
            } else {
                (json!(["x", "x"]), json!(["a", "b"]))
            };
            constructors[name] = params;
            let pattern = [json!(name)]
                .into_iter()
                .chain(args.as_array().unwrap().iter().cloned())
                .collect::<Vec<_>>();
            cases
                .as_array_mut()
                .unwrap()
                .push(json!({"when":[pattern],"then":{"call":"check","args":args}}));
        }
        cases
            .as_array_mut()
            .unwrap()
            .push(json!({"when":["_"],"then":true}));
        let schema = definition(
            db,
            kind,
            json!({"type":"datatype","constructors":constructors}),
            vec![named("component-type", "x", q)],
        )?;
        Self::new(
            db,
            schema,
            cases,
            vec![named("function", "check", check)],
            definitions,
        )
    }
}

/// Read the constructor tree with reduced numeric leaves. Check the original
/// record IDs, typed schemas and source witnesses separately.
pub fn values(report: &naome_protocol::science::Report) -> Value {
    use naome_protocol::science::Value as V;
    use serde_json::json;
    fn raw(value: &V) -> Value {
        match value {
            V::Term {
                constructor, args, ..
            } => Value::Array(
                [json!(constructor)]
                    .into_iter()
                    .chain(args.iter().map(raw))
                    .collect(),
            ),
            V::Number { value, .. } => json!(value),
            V::Json { data, .. } => serde_json::from_slice(data).unwrap(),
            other => panic!("unexpected value {other:?}"),
        }
    }
    Value::Object(
        report
            .values
            .iter()
            .map(|(key, value)| (key.clone(), raw(value)))
            .collect(),
    )
}

/// Exercise gaps through a real file and a second independent admission.
pub fn without(source: &Archive, view: &Snapshot, omissions: &[Id]) -> Result<Archive> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("partial.nao");
    let selection = naome_protocol::store::Selection::Except(omissions.iter().copied().collect());
    source.extract(view.id()?, &file, &selection, Default::default())?;
    Ok(Archive::open_verified(file, view.id()?, Default::default())?.0)
}

/// Custom permission on an original. Derived records may convey only read access.
pub fn audit_grant(db: &Archive) -> Result<Id> {
    Ok(db
        .blob(
            br#"{"purposes":["read","audit"],"version":1}"#,
            Id::blob(naome_protocol::profile::PUBLIC),
        )?
        .id)
}

pub fn study_arm(db: &Archive, seed: u8, mut links: Vec<Link>) -> Result<Id> {
    use naome_protocol::profile::{PUBLIC, link};
    let author = db
        .blob(fixture::public_key(seed).as_bytes(), Id::blob(PUBLIC))?
        .id;
    let method = serde_json::json!({"type":"bytes"});
    let source = db.blob(&serde_json::to_vec(&method)?, Id::blob(PUBLIC))?.id;
    links.extend([link("responsible", author), link("source-input", source)]);
    fixture::put(
        db,
        Kind::Profile,
        &format!("method {seed}"),
        naome_protocol::science::SCOPE,
        serde_json::json!({"domain":"*", "version":"1", "definition":method}),
        links,
    )
}
