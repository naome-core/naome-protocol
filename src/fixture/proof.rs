//! A finite-set proof, a counterexample to its generalization, and a withdrawn derivation.
use super::{put, query, sign, withdrawal_tasks};
use crate::{
    conformance::{
        AdjudicatedCase, Cases, ExpectedArgument, RequiredCheck, SuiteKey, add_adjudicated_packet,
    },
    evaluation::{OpenTaskKey, Standing, Status, WarrantBasis},
    profile::{Kind, RESEARCH_POLICY, link},
    store::Archive,
};
use anyhow::Result;
use serde_json::json;
use std::path::Path;

pub(super) fn add_to_suite(dir: &Path, cases: &mut Cases, key: &mut SuiteKey) -> Result<()> {
    let db = Archive::memory()?;
    let subject = "Least element of a finite set of natural numbers";
    let record = |kind, fields, edges| put(&db, kind, subject, "finite sets", fields, edges);
    let notice_key = hex::encode(super::fixture_key(9).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        RESEARCH_POLICY,
        json!({"keys":{"notice":[notice_key]}}),
        vec![],
    )?;
    let restricted = record(
        Kind::Claim,
        json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0}),
        vec![],
    )?;
    let proof = record(
        Kind::Derivation,
        json!({"kernel":"nat-order-zero","conclusion":{"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0},"steps":["member-zero","zero-le-every-nat","least-intro"]}),
        vec![],
    )?;
    let argument = record(
        Kind::Argument,
        json!({"method":"least-zero"}),
        vec![link("claim", restricted), link("proof", proof)],
    )?;
    let theorem = query(restricted, policy, &[argument])?;

    let extension = record(
        Kind::Claim,
        json!({"predicate":"covers-domain","domain":"nonempty-finite-nat-sets","restricted_domain":"finite-nat-sets-containing-zero"}),
        vec![],
    )?;
    let counterexample = record(
        Kind::Argument,
        json!({"method":"domain-inclusion","witness":[3]}),
        vec![link("claim", extension), link("restricted", restricted)],
    )?;
    let coverage = query(extension, policy, &[counterexample])?;
    let proof_check = RequiredCheck::new(argument, "least-zero", Status::Pass, vec![proof])
        .with_branches(vec![json!({"conclusion":{"predicate":"least-element",
            "domain":"finite-nat-sets-containing-zero","witness":0}})]);
    let coverage_check = || {
        RequiredCheck::new(counterexample, "domain-inclusion", Status::Pass, vec![restricted])
        .with_branches(vec![json!({"counterexample":[3],"conclusion":{"predicate":"covers-domain",
            "domain":"nonempty-finite-nat-sets","restricted_domain":"finite-nat-sets-containing-zero"}})])
    };
    let proved = db.snapshot("Published proof", Default::default())?;
    add_adjudicated_packet(
        dir,
        "mathematics",
        "finite-set-proof",
        &db,
        &proved,
        [
            AdjudicatedCase {
                name: "restricted-theorem",
                query: &theorem,
                verdict: "supported",
                checks: vec![proof_check],
                tasks: vec![],
                arguments: vec![
                    ExpectedArgument::new(
                        argument,
                        "least-zero",
                        WarrantBasis::Computed,
                        Some(Standing::Supported),
                    )
                    .with_sources(argument, [proof]),
                ],
            },
            AdjudicatedCase {
                name: "domain-extension",
                query: &coverage,
                verdict: "refuted",
                checks: vec![coverage_check()],
                tasks: vec![],
                arguments: vec![
                    ExpectedArgument::new(
                        counterexample,
                        "domain-inclusion",
                        WarrantBasis::Computed,
                        Some(Standing::Refuted),
                    )
                    .with_sources(counterexample, [restricted]),
                ],
            },
        ],
        (cases, key),
    )?;

    let withdrawal = record(
        Kind::Notice,
        json!({"action":"withdraw","reason":"The editor withdrew this derivation pending review."}),
        vec![link("target", proof)],
    )?;
    sign(&db, withdrawal, "finite sets", "notice", 9)?;
    let revised = db.snapshot("Derivation withdrawn", [proved.id()?].into())?;
    add_adjudicated_packet(
        dir,
        "mathematics",
        "finite-set-proof-revised",
        &db,
        &revised,
        [
            AdjudicatedCase {
                name: "restricted-theorem",
                query: &theorem,
                verdict: "unresolved",
                checks: vec![RequiredCheck::new(
                    argument,
                    "scoped notice",
                    Status::Pass,
                    vec![withdrawal],
                )],
                tasks: {
                    let mut tasks = withdrawal_tasks(argument, withdrawal);
                    tasks.push(OpenTaskKey::new("establish-warrant", None, &[]));
                    tasks
                },
                arguments: vec![ExpectedArgument::new(
                    argument,
                    "least-zero",
                    WarrantBasis::Computed,
                    Some(Standing::Unresolved),
                )],
            },
            AdjudicatedCase {
                name: "domain-extension",
                query: &coverage,
                verdict: "refuted",
                checks: vec![coverage_check()],
                tasks: vec![],
                arguments: vec![
                    ExpectedArgument::new(
                        counterexample,
                        "domain-inclusion",
                        WarrantBasis::Computed,
                        Some(Standing::Refuted),
                    )
                    .with_sources(counterexample, [restricted]),
                ],
            },
        ],
        (cases, key),
    )
}
