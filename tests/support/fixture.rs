pub use super::measurement::*;
use anyhow::Result;
use naome_protocol::{store::Archive, wire::Id};
use serde_json::json;

pub fn evidence_rule(db: &Archive, predicate: &str, steps: serde_json::Value) -> Result<Id> {
    predicate_rule(db, predicate, steps, &[])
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

pub fn policy(store: &Archive) -> Result<Id> {
    let (grants, _) = measurement_rules(store, &[])?;
    super::measurement::laboratory_policy(store, grants)
}
