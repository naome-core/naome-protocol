//! A finite-set proof, a counterexample to its generalization, and a withdrawn derivation.
use super::{put, query, sign};
use crate::{
    conformance::{Answers, Cases, add_packet},
    profile::{Kind, RESEARCH_POLICY, link},
    store::Archive,
};
use anyhow::Result;
use serde_json::json;
use std::path::Path;

pub(super) fn add_to_suite(dir: &Path, cases: &mut Cases, answers: &mut Answers) -> Result<()> {
    let db = Archive::memory()?;
    let subject = "Least element of a finite set of natural numbers";
    let record = |kind, fields, edges| put(&db, kind, subject, "finite sets", fields, edges);
    let key = hex::encode(super::fixture_key(9).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        RESEARCH_POLICY,
        json!({"keys":{"notice":[key]}}),
        vec![],
    )?;
    let restricted = record(
        Kind::Claim,
        json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","statement":"Zero is the least element of every finite natural-number set containing zero."}),
        vec![],
    )?;
    let proof = record(
        Kind::Derivation,
        json!({"kernel":"nat-order-zero","steps":["member-zero","zero-le-every-nat","least-intro"]}),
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
        json!({"predicate":"covers-domain","domain":"nonempty-finite-nat-sets","statement":"The proved domain covers every nonempty finite set of natural numbers."}),
        vec![],
    )?;
    let counterexample = record(
        Kind::Argument,
        json!({"method":"domain-inclusion","witness":[3]}),
        vec![link("claim", extension), link("restricted", restricted)],
    )?;
    let coverage = query(extension, policy, &[counterexample])?;
    let proved = db.snapshot("Published proof", Default::default())?;
    add_packet(
        dir,
        "finite-set-proof",
        &db,
        &proved,
        [
            ("restricted-theorem", &theorem, "supported"),
            ("domain-extension", &coverage, "refuted"),
        ],
        (cases, answers),
    )?;

    let withdrawal = record(
        Kind::Notice,
        json!({"action":"withdraw","reason":"The editor withdrew this derivation pending review."}),
        vec![link("target", proof)],
    )?;
    sign(&db, withdrawal, "finite sets", "notice", 9)?;
    let revised = db.snapshot("Derivation withdrawn", [proved.id()?].into())?;
    add_packet(
        dir,
        "finite-set-proof-revised",
        &db,
        &revised,
        [
            ("restricted-theorem", &theorem, "unresolved"),
            ("domain-extension", &coverage, "refuted"),
        ],
        (cases, answers),
    )
}
