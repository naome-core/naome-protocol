use crate::{
    evaluation::{OpenTaskKey, Query, Receipt, Standing, Status, WarrantBasis, assess},
    profile::{Document, Kind, Link, PUBLIC, RESEARCH_POLICY, attest, link},
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

pub mod manuscript;
pub mod proof;
mod survey;

const SUBJECT: &str = "bar-7";
const SCOPE: &str = "transition-1";

// Each example's definition graph contains only profiles and source blobs.
fn definition_ids(store: &Archive, view: &Snapshot, rule: Id) -> Result<BTreeSet<Id>> {
    let graph = store.explain(
        view,
        &[rule],
        "read",
        view.objects.len(),
        crate::store::EVIDENCE_DEPTH,
    );
    ensure!(graph.frontier.is_empty(), "incomplete example definition");
    Ok(graph
        .visited
        .into_iter()
        .filter(|id| id.is_record())
        .collect())
}

fn withdrawal_tasks(argument: Id, notice: Id) -> Vec<OpenTaskKey> {
    vec![
        OpenTaskKey::new("notice-withdraw", Some(argument), &[notice]),
        OpenTaskKey::new("check", Some(argument), &[]).criterion(None, "argument warrant"),
    ]
}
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
    Ok(Query {
        target: claim,
        policy,
        arguments: arguments.to_vec().try_into()?,
        budget: 1000,
        byte_limit: crate::evaluation::default_byte_limit(),
        previous_receipts: vec![],
        required_notices: vec![],
        current_at: None,
    })
}

/// A reusable, independently admitted rule over evidence in an assessment.
pub fn evidence_rule(db: &Archive, predicate: &str, steps: Value) -> Result<Id> {
    let bytes = crate::profile::unique_json::canonical_bytes(steps.clone())?;
    let source = db.blob(&bytes, Id::blob(PUBLIC))?.id;
    let author = db.blob(b"Trial investigators", Id::blob(PUBLIC))?.id;
    put(
        db,
        Kind::Profile,
        predicate,
        crate::science::SCOPE,
        json!({"domain":"*","version":"1","definition":{"type":"rule","parameters":[],"predicate":predicate,"steps":steps}}),
        vec![link("source-input", source), link("responsible", author)],
    )
}

pub fn difference(db: &Archive) -> Result<Id> {
    evidence_rule(
        db,
        "raw-change-above",
        json!([
            {"op":"observe","test":"difference","field":"positions","unit":"unit",
             "matching":["gauge","event","mode"],"compare":{"above":"threshold"}}
        ]),
    )
}

pub fn count(db: &Archive) -> Result<Id> {
    evidence_rule(
        db,
        "sample-reports",
        json!([
            {"op":"observe","test":"distinct","role":"response","key":"respondent",
             "subject":"population","compare":{"equal":"count"}}
        ]),
    )
}

pub fn independence(db: &Archive) -> Result<Id> {
    evidence_rule(
        db,
        "independent-witnesses",
        json!([
            {"op":"observe","test":"shared","role":"transcription","parent":"manuscript"},
            {"op":"not","input":0},
            {"op":"open","condition":1,"yes":"independent-custody"},
            {"op":"and","left":1,"right":2}
        ]),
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

pub fn measurement_rules(db: &Archive) -> Result<(Vec<Link>, Vec<Id>)> {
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
            crate::science::SCOPE,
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
    for predicate in crate::conformance::MEASUREMENT_CASES {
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
        rules.push(definition(
            predicate,
            json!({"type":"rule","parameters":[],"predicate":predicate,
            "steps":steps,"requires":[0,1,6]}),
            links,
        )?);
    }
    Ok((grants, rules))
}

pub fn policy(store: &Archive) -> Result<Id> {
    let (grants, _) = measurement_rules(store)?;
    laboratory_policy(store, grants)
}

fn laboratory_policy(store: &Archive, mut grants: Vec<Link>) -> Result<Id> {
    grants.push(link("admit-definition", difference(store)?));
    put(
        store,
        Kind::Policy,
        "synthetic-laboratories",
        RESEARCH_POLICY,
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
    let (grants, rules) = measurement_rules(store)?;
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
    for (predicate, rule) in crate::conformance::MEASUREMENT_CASES.into_iter().zip(rules) {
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
fn check_measurement(
    index: usize,
    receipt: &Receipt,
    expected: Standing,
    expected_branches: &[([i128; 2], &str)],
) -> Result<()> {
    ensure!(
        (index < 2 && receipt.result.is_none()) || (index >= 2 && receipt.result == Some(expected)),
        "unexpected assessment: {receipt:?}"
    );
    let mut branches = receipt
        .branches
        .iter()
        .filter(|branch| !matches!(branch, crate::evaluation::ReceiptBranch::Calculation { .. }))
        .map(|branch| match branch {
            crate::evaluation::ReceiptBranch::Measurement { hull, score, .. }
            | crate::evaluation::ReceiptBranch::CertifiedHull { hull, score, .. } => {
                Ok((hull.0, score.as_str()))
            }
            _ => anyhow::bail!("unexpected non-measurement branch"),
        })
        .collect::<Result<Vec<_>>>()?;
    let mut expected = expected_branches.to_vec();
    branches.sort();
    expected.sort();
    ensure!(branches == expected, "branch disagreement");
    Ok(())
}

pub fn trial(directory: &Path) -> Result<Value> {
    std::fs::create_dir_all(directory)?;
    let a_path = directory.join("east.sqlite");
    let b_path = directory.join("west.sqlite");
    let p_path = directory.join("projection.sqlite");
    for path in [&a_path, &b_path, &p_path] {
        ensure!(!path.exists(), "trial requires fresh archive files")
    }
    let case_dir = directory.join("conformance");
    std::fs::create_dir(&case_dir)
        .with_context(|| format!("create fresh conformance directory {}", case_dir.display()))?;
    let mut a = Archive::open(a_path)?;
    let mut b = Archive::open(b_path)?;
    let mut p = Archive::open(p_path)?;
    let i = seed(&a)?;
    let s0 = a.head(i.s0)?;
    let published = a.head(i.published)?;
    b.import_trusted_bundle(&a.export(&published, "read")?)?;
    let native_queries: Vec<_> = i
        .queries
        .iter()
        .zip(&i.receipts)
        .map(|(q, prior)| Query {
            previous_receipts: vec![*prior],
            ..q.clone()
        })
        .collect();
    let run = |store: &Archive,
               view: &Snapshot,
               queries: &[Query],
               expected,
               branches: &[([i128; 2], &str)]|
     -> Result<()> {
        for (index, query) in queries.iter().enumerate() {
            check_measurement(index, &assess(store, view, query)?, expected, branches)?;
        }
        Ok(())
    };
    let full0 = b.head(i.published)?;
    run(
        &b,
        &full0,
        &native_queries,
        Standing::Supported,
        &[([220, 290], "pass")],
    )?;
    let n = notice(&a, i.calibration, 80, 1)?;
    let west = a.snapshot("West", [published.id()?].into())?;
    b.import_trusted_bundle(&a.export(&west, "read")?)?;
    let s1 = b.snapshot("reconciled-S1", [west.id()?, full0.id()?].into())?;
    let mut new_receipts = Vec::new();
    for (index, query) in native_queries.iter().enumerate() {
        let (id, receipt) = b.assess_and_deposit(s1.id()?, query)?;
        check_measurement(index, &receipt, Standing::Refuted, &[([140, 210], "fail")])?;
        new_receipts.push(id);
    }
    let m = notice(&b, i.calibration, 10, 2)?;
    let s2 = b.snapshot("reconciled-S2", [s1.id()?].into())?;
    a.import_trusted_bundle(&b.export(&s2, "read")?)?;
    let original_queries = &i.queries;
    for (archive, queries) in [(&a, original_queries), (&b, &native_queries)] {
        for (index, query) in queries.iter().enumerate() {
            let (_, r) = archive.assess_and_deposit(s2.id()?, query)?;
            check_measurement(
                index,
                &r,
                Standing::Contested,
                &[([140, 210], "fail"), ([210, 280], "pass")],
            )?;
            for branch in r.branches.iter().filter(|b| b.score().is_some()) {
                branch.condition().context("missing calibration notice")?;
            }
        }
    }
    let impact = a.impact(&s2, n, 10000)?;
    for id in &i.receipts {
        ensure!(
            impact.by_kind.values().any(|ids| ids.contains(id)),
            "lost correction descendant"
        );
    }
    ensure!(
        !impact.by_kind.values().any(|ids| ids.contains(&i.control)),
        "negative control flagged"
    );
    run(
        &a,
        &s0,
        &i.queries,
        Standing::Supported,
        &[([220, 290], "pass")],
    )?;
    let disclosure = b.project_hull(&s2, new_receipts[0], &fixture_key(3))?;
    p.import_trusted_bundle(&disclosure.packet)?;
    let restricted = disclosure.packet.snapshot;
    let qs = disclosure.queries;
    run(
        &p,
        &restricted,
        &qs,
        Standing::Unresolved,
        &[([140, 210], "fail")],
    )?;
    use crate::conformance::{
        AdjudicatedCase, Cases, MEASUREMENT_CASES, RequiredCheck, SuiteKey, add_adjudicated_packet,
        save_json,
    };
    let mut cases = Cases::new();
    let mut key = SuiteKey::default();
    // These expectations come from the two recorded intervals and the specified bias.
    let measured_branch = |bias: i64, notice: Option<Id>, score: &str, physical: &str| {
        json!({"calibration":i.calibration,"unit":"um","notice":notice,"mode":"axial","event":1,
            "intervals":[[230-bias,290-bias],[220-bias,280-bias]],
            "hull":[220-bias,290-bias],"joint":[230-bias,280-bias],
            "score":score,"physical":physical})
    };
    let original_branch = measured_branch(0, None, "pass", "supported");
    let corrected_branch = measured_branch(80, Some(n), "fail", "refuted");
    for (name, archive, view, qs, want, branches, notices) in [
        (
            "source",
            &a,
            &s0,
            i.queries.as_slice(),
            ["pass", "pass", "supported", "supported"],
            vec![original_branch.clone()],
            vec![],
        ),
        (
            "native",
            &b,
            &full0,
            native_queries.as_slice(),
            ["pass", "pass", "supported", "supported"],
            vec![original_branch.clone()],
            vec![],
        ),
        (
            "corrected",
            &b,
            &s1,
            native_queries.as_slice(),
            ["fail", "fail", "refuted", "refuted"],
            vec![corrected_branch.clone()],
            vec![n],
        ),
        (
            "rivals",
            &a,
            &s2,
            original_queries.as_slice(),
            ["fail+pass", "fail+pass", "contested", "contested"],
            vec![
                corrected_branch,
                measured_branch(10, Some(m), "pass", "supported"),
            ],
            vec![n, m],
        ),
        (
            "restricted",
            &p,
            &restricted,
            qs.as_slice(),
            ["fail", "fail", "unresolved", "unresolved"],
            vec![json!({"mode":"axial","event":1,"hull":[140,210],"score":"fail"})],
            vec![],
        ),
    ] {
        let mut entries = Vec::new();
        for ((suffix, q), outcome) in MEASUREMENT_CASES.into_iter().zip(qs).zip(want) {
            let argument = q.arguments[0];
            let inputs = archive.read(view, argument, "read")?;
            let (method, basis, source_roles): (_, _, &[&str]) = if name == "restricted" {
                ("certified-hull", WarrantBasis::Attested, &["projection"])
            } else {
                (
                    "defined-rule",
                    WarrantBasis::Computed,
                    &[
                        "plan",
                        "release",
                        "calibration",
                        "reading",
                        "guarantee",
                        "stability",
                    ],
                )
            };
            let mut checks = Vec::new();
            if name == "restricted" {
                let (test, status) = if outcome == "unresolved" {
                    ("physical warrant", Status::Unknown)
                } else {
                    ("certified hull score", Status::Fail)
                };
                checks.push(
                    RequiredCheck::new(argument, test, status, vec![inputs.one("projection")?])
                        .with_branches(branches.clone())?,
                );
            } else {
                let release = inputs.one("release")?;
                let plan = inputs.one("plan")?;
                checks.push(RequiredCheck::new(
                    argument,
                    "acquisition policy",
                    Status::Pass,
                    vec![release],
                ));
                checks.push(RequiredCheck::new(
                    argument,
                    "scope and exposure",
                    Status::Pass,
                    vec![
                        inputs.one("calibration")?,
                        plan,
                        release,
                        inputs.one("guarantee")?,
                        inputs.one("stability")?,
                    ],
                ));
                let rule = inputs.one("science-rule")?;
                let definitions = definition_ids(archive, view, rule)?;
                let value = if branches.len() > 1 {
                    json!({"type":"unknown"})
                } else {
                    json!({"type":"truth","value":branches[0]["physical"]=="supported"})
                };
                let sources: BTreeSet<_> = source_roles
                    .iter()
                    .flat_map(|role| inputs.roles(role))
                    .map(|source| (argument, source))
                    .collect();
                // Bind the rule once. Each correction then reads the same sources
                // and runs both endpoint functions and the decision program.
                let (bind, evaluate) = if suffix.ends_with("above") {
                    (23, 55)
                } else {
                    (24, 65)
                };
                let operations = bind + branches.len() * evaluate;
                checks.push(
                    RequiredCheck::new(
                        argument,
                        crate::science::METHOD,
                        Status::Pass,
                        vec![argument, rule],
                    )
                    .with_branches(vec![
                        json!({"calculation":{"value":value,"definitions":definitions,
                        "sources":sources,"operations":operations,"derivations":{}}}),
                    ])?,
                );
                for branch in &branches {
                    checks.push(
                        RequiredCheck::new(
                            argument,
                            "arithmetic replay",
                            Status::Pass,
                            inputs.roles("reading").collect(),
                        )
                        .with_branches(vec![branch.clone()])?,
                    );
                    if suffix.starts_with("score-") {
                        checks.push(RequiredCheck::new(
                            argument,
                            "forecast score",
                            serde_json::from_value(branch["score"].clone())?,
                            vec![plan],
                        ));
                    }
                }
            }
            for &notice in &notices {
                let report = archive.read(view, notice, "read")?.one("evidence")?;
                checks.push(RequiredCheck::new(
                    argument,
                    "notice authority",
                    Status::Pass,
                    vec![notice, report],
                ));
            }
            let tasks = match outcome {
                "contested" => vec![OpenTaskKey::new("adjudicate-conflict", None, &[])],
                "unresolved" => vec![
                    OpenTaskKey::new(
                        "joint-bound-warrant",
                        Some(argument),
                        &[inputs.one("projection")?],
                    ),
                    OpenTaskKey::new("establish-warrant", None, &[]),
                ],
                _ => vec![],
            };
            entries.push(
                AdjudicatedCase::single(suffix, q, outcome, method, basis, checks, tasks)?.sources(
                    argument,
                    source_roles.iter().flat_map(|role| inputs.roles(role)),
                ),
            );
        }
        add_adjudicated_packet(
            &case_dir,
            "metrology",
            name,
            archive,
            view,
            entries,
            (&mut cases, &mut key),
        )?;
    }
    manuscript::add_to_suite(&case_dir, &mut cases, &mut key)?;
    proof::add_to_suite(&case_dir, &mut cases, &mut key)?;
    survey::add_to_suite(&case_dir, &mut cases, &mut key)?;
    save_json(&case_dir.join("cases.json"), &cases)?;
    save_json(&case_dir.join("evidence.json"), &key)?;
    Ok(json!({
        "fixture": i,
        "native_queries": native_queries,
        "N": n,
        "M": m,
        "S1": s1.id()?,
        "S2": s2.id()?,
        "corrected_receipts": new_receipts,
        "verified": ["S0","S1","S2","historic replay","correction impact","isolated projection"],
    }))
}
