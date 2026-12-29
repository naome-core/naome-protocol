//! Shared record authors and the measurement study. Signing seeds are public test data.
use anyhow::{Result, ensure};
use ed25519_dalek::SigningKey;
use naome_protocol::{
    evaluation::{Query, Standing},
    profile::{Document, Kind, Link, PUBLIC, attest, link},
    store::Archive,
    wire::Id,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const RESEARCH_POLICY: &str = "research-policy";
pub(crate) const MEASUREMENT_CASES: [&str; 4] = ["score-above", "score-within", "above", "within"];
const SUBJECT: &str = "bar-7";
const SCOPE: &str = "transition-1";

pub fn fixture_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
pub fn public_key(seed: u8) -> String {
    hex::encode(fixture_key(seed).verifying_key().to_bytes())
}
pub fn put(
    store: &Archive,
    kind: Kind,
    subject: &str,
    scope: &str,
    fields: Value,
    links: Vec<Link>,
) -> Result<Id> {
    store.document(
        &Document::new(kind, subject, scope, fields, links)?,
        Id::blob(PUBLIC),
    )
}
pub fn research_policy(
    db: &Archive,
    recipient: &str,
    fields: Value,
    grants: Vec<Link>,
) -> Result<Id> {
    put(db, Kind::Policy, recipient, RESEARCH_POLICY, fields, grants)
}
pub fn bar(store: &Archive, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
    put(store, kind, SUBJECT, SCOPE, fields, links)
}
pub fn sign(store: &Archive, id: Id, scope: &str, role: &str, seed: u8) -> Result<Id> {
    store.document(
        &attest(id, scope, role, RESEARCH_POLICY, &fixture_key(seed))?,
        Id::blob(PUBLIC),
    )
}
pub fn query(claim: Id, policy: Id, arguments: &[Id]) -> Result<Query> {
    budgeted_query(claim, policy, arguments, 1000)
}

pub fn budgeted_query(claim: Id, policy: Id, arguments: &[Id], budget: usize) -> Result<Query> {
    Ok(Query {
        target: claim,
        policy,
        arguments: arguments.to_vec().try_into()?,
        budget,
        byte_limit: naome_protocol::evaluation::default_byte_limit(),
        previous_receipts: vec![],
        required_notices: vec![],
        current_at: None,
    })
}

/// A reusable, independently admitted rule over evidence in an assessment.
pub fn predicate_rule(
    db: &Archive,
    predicate: &str,
    steps: Value,
    recorded: &[&str],
) -> Result<Id> {
    let mut definition = json!({"type":"rule","parameters":[],"predicate":predicate,"steps":steps});
    if !recorded.is_empty() {
        definition["recorded"] = json!(recorded);
    }
    let mut canonical = steps.clone();
    canonical.sort_all_objects();
    let bytes = serde_json::to_vec(&canonical)?;
    let source = db.blob(&bytes, Id::blob(PUBLIC))?.id;
    let author = db.blob(b"Trial investigators", Id::blob(PUBLIC))?.id;
    put(
        db,
        Kind::Profile,
        predicate,
        naome_protocol::science::SCOPE,
        json!({"domain":"*","version":"1","definition":definition}),
        vec![link("source-input", source), link("responsible", author)],
    )
}

pub fn difference(db: &Archive) -> Result<Id> {
    predicate_rule(
        db,
        "raw-change-above",
        json!([
            {"op":"observe","test":"difference","role":"reading","field":"positions","unit":"unit",
             "matching":["gauge","event","mode"],"compare":{"above":"threshold"}}
        ]),
        &["reading"],
    )
}

/// Definitions for the displacement trial. Recipients can inspect, replace or
/// decline each of the two error models and either decision rule.
fn criterion(predicate: &str) -> Value {
    if predicate.ends_with("above") {
        json!({"above":"threshold"})
    } else {
        json!({"within":"band"})
    }
}

pub fn measurement_rules(db: &Archive, signals: &[&str]) -> Result<(Vec<Link>, Vec<Id>)> {
    let source = db.blob(b"Shared offset with simultaneous absolute bounds. Score the envelope and test the intersection.",Id::blob(PUBLIC))?.id;
    let author = db.blob(b"Trial investigators", Id::blob(PUBLIC))?.id;
    let named = |role, name: &str, id| Link {
        qualifier: name.into(),
        ..link(role, id)
    };
    let mut grants = vec![];
    let mut definition = |name: &str, body: Value, mut links: Vec<Link>| -> Result<Id> {
        links.extend([link("responsible", author), link("source-input", source)]);
        let id = put(
            db,
            Kind::Profile,
            name,
            naome_protocol::science::SCOPE,
            json!({"domain":"*","version":"1","definition":body}),
            links,
        )?;
        grants.push(link("admit-definition", id));
        Ok(id)
    };
    let length = definition("Length", json!({"type":"base_dimension"}), vec![])?;
    let q = definition(
        "Displacement",
        json!({"type":"quantity"}),
        vec![link("dimension", length)],
    )?;
    let sequence = definition(
        "Displacements",
        json!({"type":"sequence"}),
        vec![link("item-type", q)],
    )?;
    let mut unit = |name, factor| {
        definition(
            name,
            json!({"type":"unit","symbol":name,"factor":factor}),
            vec![link("quantity", q)],
        )
    };
    let um = unit("um", 1)?;
    let mm = unit("mm", 1000)?;
    let mut endpoint = |name, op| {
        definition(
            name,
            json!({"type":"method","parameters":["change","bias","radius"],"steps":[
                {"op":"input","name":"change"},{"op":"input","name":"bias"},{"op":"subtract","left":0,"right":1},
                {"op":"input","name":"radius"},{"op":op,"left":2,"right":3}
            ]}),
            vec![
                named("parameter", "change", q),
                named("parameter", "bias", q),
                named("parameter", "radius", q),
                link("result-type", q),
            ],
        )
    };
    let lower = endpoint("Lower limit", "subtract")?;
    let upper = endpoint("Upper limit", "add")?;
    let mut rules = Vec::new();
    for predicate in MEASUREMENT_CASES {
        let mut steps = vec![
            json!({"op":"observe","test":"registration","compare":criterion(predicate),"matching":["threshold","band","unit"]}),
            json!({"op":"observe","test":"all","role":"stability","count":1,"field":"stable","value":true}),
            json!({"op":"read","kind":"calibration","role":"calibration","field":"bias","int64":true}),
            json!({"op":"read","kind":"guarantee","role":"guarantee","field":"radius","int64":true,"convert":true,
                "matching":{"type":"simultaneous-absolute"},"links":["calibration"]}),
            json!({"op":"constant","value":0}),
            json!({"op":"greater","left":4,"right":3}),
            json!({"op":"not","input":5}),
            json!({"op":"ranges","role":"reading","field":"positions","difference":true,"distinct":"gauge","minimum":2,"args":[2,3]}),
        ];
        let mut links = vec![
            named("result-kind", "2", um),
            named("result-kind", "3", q),
            named("unit", "4", um),
            named("source-unit", "um", um),
            named("source-unit", "mm", mm),
            named("result-kind", "7", sequence),
            link("range-unit", um),
            link("lower", lower),
            link("upper", upper),
        ];
        let mut push = |v: Value| {
            steps.push(v);
            steps.len() - 1
        };
        let mut at = |index| push(json!({"op":"at","sequence":7,"index":index}));
        let low = at(0);
        let left = at(2);
        let right = at(3);
        let empty = push(json!({"op":"greater","left":left,"right":right}));
        // An empty intersection precludes a physical conclusion. It does
        // not create a missing forecast task when the envelope is known.
        let consistent = if predicate.starts_with("score-") {
            push(json!({"op":"not","input":empty}))
        } else {
            push(json!({"op":"open","condition":empty,"yes":"joint-consistency"}))
        };
        let mut claim = |step| {
            let i = push(step);
            links.push(named("result-kind", &i.to_string(), um));
            i
        };
        let (score, support, refute) = if predicate.ends_with("above") {
            let t = claim(json!({"op":"read","role":"claim","kind":"claim","field":"threshold"}));
            let score = push(json!({"op":"greater","left":low,"right":t}));
            let support = push(json!({"op":"greater","left":left,"right":t}));
            let possible = push(json!({"op":"greater","left":right,"right":t}));
            (score, support, push(json!({"op":"not","input":possible})))
        } else {
            let mut limit = |index| {
                claim(
                    json!({"op":"read","role":"claim","kind":"claim","field":"band","index":index}),
                )
            };
            let a = limit(0);
            let b = limit(1);
            let high = push(json!({"op":"at","sequence":7,"index":1}));
            let mut outside = |lo, hi| {
                let x = push(json!({"op":"greater","left":a,"right":lo}));
                let y = push(json!({"op":"greater","left":hi,"right":b}));
                push(json!({"op":"or","left":x,"right":y}))
            };
            let miss = outside(low, high);
            let overlap = outside(left, right);
            let refute = outside(right, left);
            (
                push(json!({"op":"not","input":miss})),
                push(json!({"op":"not","input":overlap})),
                refute,
            )
        };
        push(json!({"op":"score","input":score}));
        push(json!({"op":"decide","when":consistent,"support":support,"refute":refute}));
        let mut body = json!({"type":"rule","parameters":[],"predicate":predicate,
            "steps":steps,"requires":[0,1,6]});
        if !signals.is_empty() {
            body["unmeasured"] = json!(signals);
        }
        rules.push(definition(predicate, body, links)?);
    }
    Ok((grants, rules))
}

pub(super) fn laboratory_policy(store: &Archive, mut grants: Vec<Link>) -> Result<Id> {
    grants.push(link("admit-definition", difference(store)?));
    research_policy(
        store,
        "synthetic-laboratories",
        json!({
            "acquisition_basis": "admitted-custody",
            "keys": {"calibration":[public_key(1),public_key(2)],"projection":[public_key(3)],"assessor":[public_key(4)],"horizon":[public_key(5)],"release":[public_key(6)],"data-origin":[public_key(7)]},
            "max_age": 60,
            "required_sources": ["West"],
        }),
        grants,
    )
}
#[derive(Serialize)]
pub struct Investigation {
    pub feature_cutoff: Id,
    pub s0: Id,
    pub published: Id,
    pub calibration: Id,
    pub policy: Id,
    pub queries: Vec<Query>,
    pub receipts: Vec<Id>,
    pub control: Id,
}
pub fn seed(store: &Archive) -> Result<Investigation> {
    seed_with_signals(store, &[])
}

pub fn seed_with_signals(store: &Archive, signals: &[&str]) -> Result<Investigation> {
    let (grants, rules) = measurement_rules(store, signals)?;
    let policy = laboratory_policy(store, grants)?;
    let question = bar(
        store,
        Kind::Question,
        json!({"purpose":"test axial displacement","target":"change between fixed measurement windows"}),
        vec![],
    )?;
    let plan = bar(
        store,
        Kind::Plan,
        json!({
            "threshold": 200,
            "band": [210,300],
            "design": "two gauges, shared reference",
            "stopping": "one stable transition",
            "scores": ["strict-hull-lower","inclusive-hull-containment"],
            "unit": "um",
            "budget": {"transitions":1},
        }),
        vec![link("question", question)],
    )?;
    let features = store.snapshot("East", BTreeSet::new())?;
    let feature_cutoff = store.deposit_manifest(&features)?;
    let release = bar(
        store,
        Kind::Occurrence,
        json!({"sealed":1,"released":2,"concealed":true,"source":"synthetic controlled release"}),
        vec![link("plan", plan), link("feature-cutoff", feature_cutoff)],
    )?;
    sign(store, release, SCOPE, "release", 6)?;
    let calibration = bar(
        store,
        Kind::Calibration,
        json!({"unit":"um","bias":0,"mode":"axial","interval":[1,8]}),
        vec![],
    )?;
    let guarantee = bar(
        store,
        Kind::Guarantee,
        json!({"type":"simultaneous-absolute","radius":30,"unit":"um"}),
        vec![link("calibration", calibration)],
    )?;
    let read = |g: &str, b: i64, e: i64, event: i64, scope: &str| {
        let document = Document::new(
            Kind::Occurrence,
            SUBJECT,
            scope,
            json!({"gauge":g,"positions":[b,e],"mode":"axial","event":event,"unit":"um","source":"synthetic"}),
            vec![link("calibration", calibration)],
        )?;
        let access = Id::blob(PUBLIC);
        store.document(&document, access)
    };
    let a = read("A", 10000, 10260, 1, SCOPE)?;
    let b = read("B", 13000, 13250, 1, SCOPE)?;
    let control_scope = "transition-3";
    let control = read("Z", 800, 810, 3, control_scope)?;
    let control_claim = put(
        store,
        Kind::Claim,
        SUBJECT,
        control_scope,
        json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
        vec![link("science-rule", difference(store)?)],
    )?;
    let control_arg = put(
        store,
        Kind::Argument,
        SUBJECT,
        control_scope,
        json!({"method":"defined-rule","origin":"synthetic"}),
        vec![
            link("claim", control_claim),
            link("reading", control),
            link("science-rule", difference(store)?),
        ],
    )?;
    sign(store, control_arg, control_scope, "data-origin", 7)?;
    let stability = bar(
        store,
        Kind::Occurrence,
        json!({"stable":true,"trace":"synthetic station readback"}),
        vec![],
    )?;
    let mut queries = vec![];
    for (predicate, rule) in MEASUREMENT_CASES.into_iter().zip(rules) {
        let claim = bar(
            store,
            Kind::Claim,
            json!({"unit":"um","predicate":predicate,"score_only":predicate.starts_with("score-"),
                "compare":criterion(predicate),"threshold":200,"band":[210,300]}),
            vec![link("evidence-rule", rule)],
        )?;
        let argument = bar(
            store,
            Kind::Argument,
            json!({"method":"defined-rule","event":1,"mode":"axial","origin":"synthetic"}),
            vec![
                link("claim", claim),
                link("science-rule", rule),
                link("plan", plan),
                link("release", release),
                link("calibration", calibration),
                link("reading", a),
                link("reading", b),
                link("guarantee", guarantee),
                link("stability", stability),
            ],
        )?;
        sign(store, argument, SCOPE, "data-origin", 7)?;
        queries.push(Query {
            budget: 10000,
            ..query(claim, policy, &[argument])?
        });
    }
    let s0 = store.snapshot_id("East", [feature_cutoff].into())?;
    let mut receipts = vec![];
    for q in &queries {
        let (id, _) = store.assess_and_deposit(s0, q)?;
        sign(store, id, SCOPE, "assessor", 4)?;
        receipts.push(id);
    }
    let control_query = Query {
        target: control_claim,
        arguments: control_arg.into(),
        ..queries[0].clone()
    };
    let (_, result) = store.assess_and_deposit(s0, &control_query)?;
    ensure!(
        result.result == Some(Standing::Supported),
        "control readback mismatch"
    );
    let published = store.snapshot_id("East", [s0].into())?;
    Ok(Investigation {
        feature_cutoff,
        s0,
        published,
        calibration,
        policy,
        queries,
        receipts,
        control,
    })
}
pub fn notice(store: &Archive, calibration: Id, bias: i64, issuer: u8) -> Result<Id> {
    let lab = format!("lab-{issuer}");
    let report = put(
        store,
        Kind::Occurrence,
        &lab,
        SCOPE,
        json!({"unit":"um","bias":bias,"source":"synthetic reference comparison"}),
        vec![],
    )?;
    let id = put(
        store,
        Kind::Notice,
        &lab,
        SCOPE,
        json!({"unit":"um","bias":bias,"mode":"axial","interval":[1,1],"reason":"shared differential calibration bias"}),
        vec![link("calibration", calibration), link("evidence", report)],
    )?;
    sign(store, id, SCOPE, "calibration", issuer)?;
    Ok(id)
}
