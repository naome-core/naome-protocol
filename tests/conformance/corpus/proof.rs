use super::{put, sign, withdrawal_tasks};
use crate::corpus::key::{AdjudicatedCase, RequiredCheck, add_adjudicated_archive, task};
use crate::support::proof::{STUDY, seed};
use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, SuiteKey},
    evaluation::{Query, Status, WarrantBasis},
    profile::{Kind, link},
    science::{METHOD, RULE_ROLE},
    store::Archive,
};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn add_to_suite(dir: &Path, cases: &mut Cases, key: &mut SuiteKey) -> Result<()> {
    let db = Archive::memory()?;
    let [theorem, extension] = seed(&db)?;
    let proved = db.snapshot("Published proof", Default::default())?;
    let read = |id| db.read(&proved, id, "read");
    let argument = theorem.arguments[0];
    let proof = read(argument)?.one("input")?;
    let withdrawal = put(
        &db,
        Kind::Notice,
        &read(proof)?.subject,
        STUDY,
        json!({"action":"withdraw","reason":"The editor withdrew this proof pending review."}),
        vec![link("target", proof)],
    )?;
    sign(&db, withdrawal, STUDY, "notice", 9)?;
    let revised = db.snapshot("Proof withdrawn", [proved.id()?].into())?;
    let observed = |q: &Query, value: Value, operations| -> Result<_> {
        let arg = q.arguments[0];
        let doc = read(arg)?;
        let rule = doc.one(RULE_ROLE)?;
        let input = doc.one("input")?;
        let source = read(input)?.one("source-input")?;
        let definitions = super::definition_ids(&db, &proved, rule)?;
        let mut calculation = json!({"value":value,"definitions":definitions,"sources":[[input,source]],"operations":operations,"derivations":{}});
        if q.target == theorem.target {
            calculation["assumptions"] = json!([read(rule)?.one("assumption")?]);
        }
        let check = RequiredCheck::new(arg, METHOD, Status::Pass, vec![arg, rule])
            .with_branches(vec![json!({"calculation":calculation})])?;
        Ok((check, input, source))
    };
    let schema = read(proof)?.one("type")?;
    let atom = |tag| json!({"type":"term","schema":schema,"constructor":tag,"args":[]});
    let (check, input, source) = observed(
        &theorem,
        json!({"type":"term","schema":schema,"constructor":"least","args":[atom("zero"),atom("containing-zero")]}),
        64,
    )?;
    let name = "restricted-theorem";
    let initial = AdjudicatedCase::single(
        name,
        &theorem,
        "supported",
        METHOD,
        WarrantBasis::Computed,
        vec![check],
        vec![],
    )?
    .sources(input, [source]);
    let mut tasks = withdrawal_tasks(argument, withdrawal);
    tasks.push(task("establish-warrant", None, &[]));
    let withdrawn = AdjudicatedCase::single(
        name,
        &theorem,
        "unresolved",
        METHOD,
        WarrantBasis::Computed,
        vec![RequiredCheck::new(
            argument,
            "scoped notice",
            Status::Pass,
            vec![withdrawal],
        )],
        tasks,
    )?;
    for (archive_name, head, case) in [
        ("finite-set-proof", &proved, initial),
        ("finite-set-proof-revised", &revised, withdrawn),
    ] {
        let (check, input, source) =
            observed(&extension, json!({"type":"truth","value":false}), 29)?;
        let gap = AdjudicatedCase::single(
            "domain-extension",
            &extension,
            "refuted",
            METHOD,
            WarrantBasis::Computed,
            vec![check],
            vec![],
        )?
        .sources(input, [source]);
        add_adjudicated_archive(
            dir,
            "mathematics",
            archive_name,
            &db,
            head,
            [case, gap],
            (cases, key),
        )?;
    }
    Ok(())
}
