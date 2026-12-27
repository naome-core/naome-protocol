//! Two independent checks. Withdrawing the proof leaves the counterexample intact.
use super::fixture::{public_key, put, query};
use crate::support::fixture::RESEARCH_POLICY;
use anyhow::Result;
use naome_protocol::{
    evaluation::Query,
    profile::{Kind, Link, PUBLIC, link},
    science::{ADMISSION_ROLE, METHOD, RULE_ROLE, SCOPE},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};

pub const STUDY: &str = "finite sets";

/// Author a restricted theorem and a refutation of its proposed domain extension.
pub fn seed(db: &Archive) -> Result<[Query; 2]> {
    let subject = "Least element of a finite set of natural numbers";
    let record = |kind, fields, edges| put(db, kind, subject, STUDY, fields, edges);
    let blob = |bytes: &[u8]| db.blob(bytes, Id::blob(PUBLIC)).map(|b| b.id);
    let author = blob(b"Example mathematics group")?;
    let reference = blob(b"Natural order. A positive singleton starts with binary 1, followed by its remaining bits. Union preserves nonemptiness and exclusion of zero.")?;
    let named = |role, name: &str, id| Link {
        qualifier: name.into(),
        ..link(role, id)
    };
    let mut admitted = vec![];
    let mut define = |body, mut edges: Vec<Link>| -> Result<Id> {
        edges.extend([link("responsible", author), link("source-input", reference)]);
        let id = put(
            db,
            Kind::Profile,
            subject,
            SCOPE,
            json!({"definition":body,"domain":STUDY,"version":"1"}),
            edges,
        )?;
        admitted.push(link(ADMISSION_ROLE, id));
        Ok(id)
    };
    let terms = define(
        json!({"type":"datatype","constructors":{
            "zero":[],"one":[],"containing-zero":[],"least":["self","self"],
            "member-zero":[],"lower-bound":["self"],"least-intro":["self","self"]
        }}),
        vec![],
    )?;
    let order = define(
        json!({"type":"assumption","value":["lower-bound",["zero"]]}),
        vec![link("type", terms)],
    )?;
    let intro = define(
        json!({"type":"evaluator","parameters":["proof","order"],"cases":[
            {"when":[["least-intro",["member-zero"],"bound"],"bound"],"then":["least",["zero"],["containing-zero"]]}
        ]}),
        vec![
            named("parameter", "proof", terms),
            named("parameter", "order", terms),
            link("result-type", terms),
        ],
    )?;
    let check = define(
        json!({"type":"evaluator","parameters":["proof"],"cases":[
            {"when":["p"],"then":{"call":"intro","args":["p",{"assume":"order"}]}}
        ]}),
        vec![
            named("parameter", "proof", terms),
            named("function", "intro", intro),
            named("assumption", "order", order),
            link("result-type", terms),
        ],
    )?;

    // A witness is a nonempty union of positive singletons. A balanced
    // concatenation expresses the suffix of even a 64-bit natural in six levels.
    let bits = define(
        json!({"type":"datatype","constructors":{
            "empty":[],"0":[],"1":[],"concat":["self","self"]
        }}),
        vec![],
    )?;
    let set = define(
        json!({"type":"datatype","constructors":{
            "singleton-0":[],"singleton-1":["bits"],"union":["self","self"]
        }}),
        vec![named("component-type", "bits", bits)],
    )?;
    let positive = define(
        json!({"type":"evaluator","parameters":["s"],"cases":[
            {"when":[["singleton-1","_"]],"then":true},
            {"when":[["union","l","r"]],"guard":{"call":"self","args":["l"]},"then":{"call":"self","args":["r"]}}
        ]}),
        vec![named("parameter", "s", set)],
    )?;
    let coverage = define(
        json!({"type":"rule","parameters":["witness"],"requires":[1],"steps":[
            {"op":"input","name":"witness"},{"op":"call","args":[0]},{"op":"not","input":1}
        ]}),
        vec![
            named("parameter", "witness", set),
            named("function", "1", positive),
        ],
    )?;
    let key = public_key(9);
    let policy = put(
        db,
        Kind::Policy,
        subject,
        RESEARCH_POLICY,
        json!({"keys":{"notice":[key]}}),
        admitted,
    )?;
    let submit = |claim, rule, name, schema, value: Value| {
        let source = blob(&serde_json::to_vec(&value)?)?;
        let input = record(
            Kind::Occurrence,
            json!({"value":value}),
            vec![link("type", schema), link("source-input", source)],
        )?;
        let argument = record(
            Kind::Argument,
            json!({"method":METHOD}),
            vec![
                link("claim", claim),
                link(RULE_ROLE, rule),
                named("input", name, input),
            ],
        )?;
        query(claim, policy, &[argument])
    };
    let restricted = record(
        Kind::Claim,
        json!({"predicate":"derivable","goal":["least",["zero"],["containing-zero"]]}),
        vec![link(RULE_ROLE, check)],
    )?;
    let extension = record(
        Kind::Claim,
        json!({"predicate":"every-nonempty-set-contains-zero"}),
        vec![link(RULE_ROLE, coverage), link("restricted", restricted)],
    )?;
    Ok([
        submit(
            restricted,
            check,
            "proof",
            terms,
            json!(["least-intro", ["member-zero"], ["lower-bound", ["zero"]]]),
        )?,
        submit(
            extension,
            coverage,
            "witness",
            set,
            json!(["singleton-1", ["1"]]),
        )?,
    ])
}
