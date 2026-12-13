use crate::learning::LabelSelector;
use crate::{
    evaluation::{OpenTaskKey, Query, Receipt, Standing, Status, WarrantBasis, assess},
    learning::{Example, TrainingRequest},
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
mod proof;
mod survey;

const SUBJECT: &str = "bar-7";
const SCOPE: &str = "transition-1";
fn withdrawal_tasks(argument: Id, notice: Id) -> Vec<OpenTaskKey> {
    vec![
        OpenTaskKey::new("notice-withdraw", Some(argument), &[notice]),
        OpenTaskKey::new("check", Some(argument), &[]).criterion(None, "argument warrant"),
    ]
}
pub fn fixture_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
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
fn bar(store: &Archive, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
    put(store, kind, SUBJECT, SCOPE, fields, links)
}
pub fn sign(store: &Archive, id: Id, scope: &str, role: &str, seed: u8) -> Result<Id> {
    store.document(
        &attest(id, scope, role, RESEARCH_POLICY, &fixture_key(seed))?,
        Id::blob(PUBLIC),
    )
}
fn query(claim: Id, policy: Id, arguments: &[Id]) -> Result<Query> {
    Ok(serde_json::from_value(
        json!({"target": claim, "policy": policy, "arguments": arguments, "budget": 1000}),
    )?)
}

pub fn policy(store: &Archive) -> Result<Id> {
    let pk = |n| hex::encode(fixture_key(n).verifying_key().to_bytes());
    put(
        store,
        Kind::Policy,
        "synthetic-laboratories",
        RESEARCH_POLICY,
        json!({
            "acquisition_basis": "admitted-custody",
            "keys": {"calibration":[pk(1),pk(2)],"projection":[pk(3)],"assessor":[pk(4)],"horizon":[pk(5)],"release":[pk(6)],"data-origin":[pk(7)]},
            "max_age": 60,
            "required_sources": ["West"],
        }),
        vec![],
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
    pub labels: Vec<Id>,
    pub training: Id,
    pub model: Id,
    pub control: Id,
    pub control_label: Id,
}
pub fn seed(store: &Archive) -> Result<Investigation> {
    let policy = policy(store)?;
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
        vec![],
    )?;
    let control_arg = put(
        store,
        Kind::Argument,
        SUBJECT,
        control_scope,
        json!({"method":"recorded-difference","origin":"synthetic"}),
        vec![link("claim", control_claim), link("reading", control)],
    )?;
    sign(store, control_arg, control_scope, "data-origin", 7)?;
    let stability = bar(
        store,
        Kind::Occurrence,
        json!({"stable":true,"trace":"synthetic station readback"}),
        vec![],
    )?;
    let mut queries = vec![];
    for predicate in ["score-above", "score-within", "above", "within"] {
        let claim = bar(
            store,
            Kind::Claim,
            json!({"unit":"um","predicate":predicate,"threshold":200,"band":[210,300]}),
            vec![],
        )?;
        let argument = bar(
            store,
            Kind::Argument,
            json!({"method":"simultaneous-bounds","event":1,"mode":"axial","origin":"synthetic"}),
            vec![
                link("claim", claim),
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
            target: claim,
            arguments: argument.into(),
            policy,
            budget: 10000,
            byte_limit: 64 * 1024 * 1024,
            previous_receipts: vec![],
            required_notices: vec![],
            current_at: None,
        });
    }
    let s0 = store.snapshot_id("East", [feature_cutoff].into())?;
    let mut receipts = vec![];
    let mut labels = vec![];
    for q in &queries {
        let (id, _) = store.assess_and_deposit(s0, q)?;
        sign(store, id, SCOPE, "assessor", 4)?;
        receipts.push(id);
        let receipt_head = store.snapshot("East receipts", [s0].into())?;
        labels.push(store.label(&receipt_head, id, "synthetic", LabelSelector::Claim)?);
        if labels.len() == 1 {
            store.label(
                &receipt_head,
                id,
                "synthetic",
                LabelSelector::Check("arithmetic replay"),
            )?;
        }
    }
    let control_query = Query {
        target: control_claim,
        arguments: control_arg.into(),
        ..queries[0].clone()
    };
    let (id, result) = store.assess_and_deposit(s0, &control_query)?;
    ensure!(
        result.result == Some(Standing::Supported),
        "control readback mismatch"
    );
    let control_label = store.label(
        &store.snapshot("control readback", [s0].into())?,
        id,
        "synthetic",
        LabelSelector::Claim,
    )?;
    let labeled = store.snapshot("East", [s0].into())?;
    let extraction = store.training_manifest(&TrainingRequest {
        feature_cutoff,
        forecast_plan: Some(plan),
        label_head: labeled.id()?,
        policy,
        standing: Default::default(),
        project: None,
        examples: labels
            .iter()
            .map(|id| Example {
                label: *id,
                features: vec![plan],
                partition: "train".into(),
            })
            .collect(),
        independent_roles: ["calibration".into()].into(),
        binary: true,
    })?;
    ensure!(
        extraction.included().count() == 4,
        "fixture training labels withheld: {:?}",
        extraction.rows
    );
    let training = extraction.manifest;
    let mut positives = 0;
    for id in extraction.included() {
        let label = store.read(&labeled, id, "train")?;
        if matches!(
            label.field::<String>("value")?.as_str(),
            "supported" | "pass"
        ) {
            positives += 1;
        }
    }
    let weights = store
        .blob(
            &serde_json::to_vec(&[positives + 1, extraction.included().count() + 2])?,
            Id::blob(PUBLIC),
        )?
        .id;
    let model = bar(
        store,
        Kind::Model,
        json!({"name":"synthetic label-frequency model","estimator":"Laplace-smoothed positive fraction","encoding":"integer numerator and denominator"}),
        vec![link("training", training), link("weights", weights)],
    )?;
    let published = store.snapshot("East", [labeled.id()?].into())?.id()?;
    Ok(Investigation {
        feature_cutoff,
        s0,
        published,
        calibration,
        policy,
        queries,
        receipts,
        labels,
        training,
        model,
        control,
        control_label,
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
    let scored = b.snapshot("West labels", [s1.id()?].into())?;
    for &id in &new_receipts {
        b.label(&scored, id, "synthetic", LabelSelector::Claim)?;
    }
    let m = notice(&b, i.calibration, 10, 2)?;
    let s2 = b.snapshot("reconciled-S2", [s1.id()?].into())?;
    a.import_trusted_bundle(&b.export(&s2, "read")?)?;
    let original_queries = &i.queries;
    for (archive, queries) in [(&a, original_queries), (&b, &native_queries)] {
        for (index, query) in queries.iter().enumerate() {
            let (receipt, r) = archive.assess_and_deposit(s2.id()?, query)?;
            check_measurement(
                index,
                &r,
                Standing::Contested,
                &[([140, 210], "fail"), ([210, 280], "pass")],
            )?;
            let head = archive.snapshot("conflict receipts", [s2.id()?].into())?;

            archive.label(&head, receipt, "synthetic", LabelSelector::Claim)?;
            for branch in &r.branches {
                let condition: Id = branch.condition().context("missing calibration notice")?;
                archive.label(
                    &head,
                    receipt,
                    "synthetic",
                    LabelSelector::Condition(condition),
                )?;
            }
        }
    }
    let impact = a.impact(&s2, n, 10000)?;
    for id in i.labels.iter().chain([&i.training, &i.model]) {
        ensure!(
            impact.by_kind.values().any(|ids| ids.contains(id)),
            "lost correction descendant"
        );
    }
    ensure!(
        !impact
            .by_kind
            .values()
            .any(|ids| ids.contains(&i.control) || ids.contains(&i.control_label)),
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
        AdjudicatedCase, Cases, ExpectedArgument, MEASUREMENT_CASES, RequiredCheck, SuiteKey,
        add_adjudicated_packet, save_json,
    };
    let mut cases = Cases::new();
    let mut key = SuiteKey::default();
    // These expectations come from the two recorded intervals and the specified bias.
    let measured_branch = |bias: i64, notice: Option<Id>, score: &str, physical: &str| {
        json!({"bias":bias,"notice":notice,"mode":"axial","event":1,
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
            let source_roles: &[&str] = if name == "restricted" {
                &["projection"]
            } else {
                &[
                    "plan",
                    "release",
                    "calibration",
                    "reading",
                    "guarantee",
                    "stability",
                ]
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
                        .with_branches(branches.clone()),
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
                for branch in &branches {
                    checks.push(
                        RequiredCheck::new(
                            argument,
                            "arithmetic replay",
                            Status::Pass,
                            inputs.roles("reading").collect(),
                        )
                        .with_branches(vec![branch.clone()]),
                    );
                    if crate::evaluation::check_only(suffix) {
                        checks.push(RequiredCheck::new(
                            argument,
                            suffix,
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
            entries.push(AdjudicatedCase {
                name: suffix,
                query: q,
                verdict: outcome,
                checks,
                tasks: match outcome {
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
                },
                arguments: vec![
                    ExpectedArgument::new(
                        argument,
                        if name == "restricted" {
                            "certified-hull"
                        } else {
                            "simultaneous-bounds"
                        },
                        if name == "restricted" {
                            WarrantBasis::Attested
                        } else {
                            WarrantBasis::Computed
                        },
                        match outcome {
                            "supported" => Some(Standing::Supported),
                            "refuted" => Some(Standing::Refuted),
                            "unresolved" => Some(Standing::Unresolved),
                            "contested" => Some(Standing::Contested),
                            _ => None,
                        },
                    )
                    .with_sources(
                        argument,
                        source_roles.iter().flat_map(|role| inputs.roles(role)),
                    ),
                ],
            });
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
