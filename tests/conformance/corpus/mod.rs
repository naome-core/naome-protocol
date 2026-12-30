//! Generate the original blind cases in a fresh directory. The grader sees only
//! the catalogue, evidence key and pinned files, as it would for any other author.
mod key;
pub mod manuscript;
mod proof;
mod survey;
use crate::support::fixture::{
    MEASUREMENT_CASES, count, fixture_key, independence, notice, public_key, put, query, seed, sign,
};
use anyhow::{Context, Result, ensure};
use key::{AdjudicatedCase, RequiredCheck, add_adjudicated_archive, save_json, task};
use naome_protocol::{
    conformance::{Cases, SuiteKey},
    evaluation::{OpenTaskKey, Query, Receipt, Standing, Status, WarrantBasis, assess},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

// Each example's definition graph contains only profiles and source blobs.
fn definition_ids(store: &Archive, view: &Snapshot, rule: Id) -> Result<BTreeSet<Id>> {
    let graph = store.explain(
        view,
        &[rule],
        "read",
        view.objects.len(),
        view.objects.len(),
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
        task("notice-withdraw", Some(argument), &[notice]),
        key::criterion("check", argument, &[], "argument warrant"),
    ]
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
        .filter(|branch| {
            !matches!(
                branch,
                naome_protocol::evaluation::ReceiptBranch::Calculation { .. }
            )
        })
        .map(|branch| match branch {
            naome_protocol::evaluation::ReceiptBranch::Measurement { hull, score, .. }
            | naome_protocol::evaluation::ReceiptBranch::CertifiedHull { hull, score, .. } => {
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

pub fn generate(directory: &Path) -> Result<Value> {
    std::fs::create_dir_all(directory)?;
    let a_path = directory.join("east.nao");
    let b_path = directory.join("west.nao");
    let p_path = directory.join("projection.nao");
    for path in [&a_path, &b_path, &p_path] {
        ensure!(!path.exists(), "trial requires fresh archive files")
    }
    let case_dir = directory.join("conformance");
    std::fs::create_dir(&case_dir)
        .with_context(|| format!("create fresh conformance directory {}", case_dir.display()))?;
    let a = Archive::open(a_path)?;
    let b = Archive::open(b_path)?;
    let p = Archive::open(p_path)?;
    let i = seed(&a)?;
    let s0 = a.head(i.s0)?;
    let published = a.head(i.published)?;
    b.merge_head(&a, published.id()?)?;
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
    b.merge_head(&a, west.id()?)?;
    let s1 = b.snapshot("reconciled-S1", [west.id()?, full0.id()?].into())?;
    let mut new_receipts = Vec::new();
    for (index, query) in native_queries.iter().enumerate() {
        let (id, receipt) = b.assess_and_deposit(s1.id()?, query)?;
        check_measurement(index, &receipt, Standing::Refuted, &[([140, 210], "fail")])?;
        new_receipts.push(id);
    }
    let m = notice(&b, i.calibration, 10, 2)?;
    let s2 = b.snapshot("reconciled-S2", [s1.id()?].into())?;
    a.merge_head(&b, s2.id()?)?;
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
    let impact = a.impact(&s2, n, 10000, None)?;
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
    let disclosure = b.project(
        &s2,
        new_receipts[0],
        &fixture_key(3),
        Id::blob(naome_protocol::profile::PUBLIC),
        None,
    )?;
    p.merge_head(&disclosure.archive, disclosure.head)?;
    let restricted = p.head(disclosure.head)?;
    let qs = disclosure.queries;
    run(
        &p,
        &restricted,
        &qs,
        Standing::Unresolved,
        &[([140, 210], "fail")],
    )?;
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
            vec![original_branch],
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
                        naome_protocol::science::METHOD,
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
                "contested" => vec![task("adjudicate-conflict", None, &[])],
                "unresolved" => vec![
                    task(
                        "joint-bound-warrant",
                        Some(argument),
                        &[inputs.one("projection")?],
                    ),
                    task("establish-warrant", None, &[]),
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
        add_adjudicated_archive(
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
