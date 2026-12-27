//! A synthetic household survey. Duplicate forms and blank responses have distinct effects.
use super::key::{AdjudicatedCase, RequiredCheck, add_adjudicated_archive, task};
use super::{public_key, put, query, sign};
use crate::support::fixture::RESEARCH_POLICY;
use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, SuiteKey},
    evaluation::{Status, WarrantBasis},
    profile::{Kind, link},
    store::Archive,
};
use serde_json::json;
use std::path::Path;

pub(super) fn add_to_suite(dir: &Path, cases: &mut Cases, key: &mut SuiteKey) -> Result<()> {
    let db = Archive::memory()?;
    let subject = "Households on the survey roster";
    let scope = "Transport proposal ballot";
    let record = |kind, fields, links| put(&db, kind, subject, scope, fields, links);
    let profile = put(
        &db,
        Kind::Profile,
        subject,
        "reviewed-warrant",
        json!({
            "predicate":"household-majority","reviewer_role":"survey-reviewer",
            "polarity":"pro","criteria":{"majority":"Is a majority established under the named eligibility rule?"}
        }),
        vec![],
    )?;
    let rule = super::count(&db)?;
    let reviewer_key = public_key(10);
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        RESEARCH_POLICY,
        json!({
            "source_required_for":["household-majority"],"keys":{"survey-reviewer":[reviewer_key]}
        }),
        vec![
            link("warrant-profile", profile),
            link("admit-definition", rule),
        ],
    )?;
    let mut forms = Vec::new();
    // Six yes, four no and five blank forms. The final record is a second copy of household 1's form.
    for (copy, household) in (1..=15).chain([1]).enumerate() {
        let response = match household {
            1..=6 => "yes",
            7..=10 => "no",
            _ => "blank",
        };
        forms.push(record(Kind::Occurrence, json!({
            "respondent":format!("household-{household}"),"population":subject,"response":response,"sheet":copy+1
        }),vec![])?);
    }
    let count = record(
        Kind::Claim,
        json!({"predicate":"sample-reports","count":15}),
        vec![link("science-rule", rule)],
    )?;
    let mut inputs: Vec<_> = forms.iter().map(|&id| link("response", id)).collect();
    inputs.extend([link("claim", count), link("science-rule", rule)]);
    let count_arg = record(Kind::Argument, json!({"method":"defined-rule"}), inputs)?;
    let reported = query(count, policy, &[count_arg])?;
    let majority = |eligibility: &str, status: &str, reason: &str| -> Result<_> {
        let claim = record(
            Kind::Claim,
            json!({"predicate":"household-majority","statement":"A majority of eligible households favours the proposal.","eligibility":eligibility}),
            vec![],
        )?;
        let mut citations: Vec<_> = forms.iter().map(|&id| link("source-input", id)).collect();
        citations.extend([link("claim", claim), link("warrant-profile", profile)]);
        let review = record(
            Kind::Assessment,
            json!({
                "criterion":"majority","status":status,"observation":"Six yes, four no, five blank. One yes form is duplicated.",
                "reason":reason,"assumptions":[eligibility],"limits":"Only the households on this roster."
            }),
            citations,
        )?;
        sign(&db, review, scope, "survey-reviewer", 10)?;
        let arg = record(
            Kind::Argument,
            json!({"method":"reviewed-warrant"}),
            vec![
                link("claim", claim),
                link("warrant-profile", profile),
                link("review", review),
            ],
        )?;
        Ok((query(claim, policy, &[arg])?, review))
    };
    let (answered, answered_review) = majority(
        "Only completed ballots are eligible.",
        "pass",
        "Six of ten completed ballots favour the proposal.",
    )?;
    let (roster, roster_review) = majority(
        "All rostered households are eligible.",
        "unknown",
        "Between six and eleven of fifteen may favour the proposal.",
    )?;
    let head = db.snapshot("Household ballot returns", Default::default())?;
    let reviewed = |arg, review, status| {
        vec![
            RequiredCheck::new(arg, "review signature", Status::Pass, vec![review]),
            RequiredCheck::new(
                arg,
                format!("warrant criterion {profile}/majority"),
                status,
                vec![review],
            ),
        ]
    };
    add_adjudicated_archive(
        dir,
        "survey-research",
        "household-survey",
        &db,
        &head,
        [
            AdjudicatedCase::single(
                "distinct-households",
                &reported,
                "supported",
                "defined-rule",
                WarrantBasis::Computed,
                vec![RequiredCheck::observation(
                    count_arg,
                    rule,
                    true,
                    18,
                    forms.iter().map(|&id| (count_arg, id)),
                    json!({"records":16,"distinct":15,"missing":0}),
                )?],
                vec![],
            )?
            .sources(count_arg, forms.iter().copied()),
            AdjudicatedCase::single(
                "majority-completed-ballots",
                &answered,
                "supported",
                "reviewed-warrant",
                WarrantBasis::Reviewed,
                reviewed(answered.arguments[0], answered_review, Status::Pass),
                vec![],
            )?
            .required_sources(answered_review, forms.iter().copied()),
            AdjudicatedCase::single(
                "majority-all-eligible",
                &roster,
                "unresolved",
                "reviewed-warrant",
                WarrantBasis::Reviewed,
                reviewed(roster.arguments[0], roster_review, Status::Unknown),
                vec![
                    super::key::criterion(
                        "review-criterion",
                        roster.arguments[0],
                        &[profile],
                        "majority",
                    ),
                    task("establish-warrant", None, &[]),
                ],
            )?
            .required_sources(roster_review, forms),
        ],
        (cases, key),
    )
}
