//! A synthetic critical edition with two readings of a single manuscript passage.
use super::key::{AdjudicatedCase, ExpectedArgument, RequiredCheck, add_adjudicated_archive, task};
use super::{public_key, put, query, sign, withdrawal_tasks};
use crate::support::fixture::RESEARCH_POLICY;
use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, SuiteKey},
    evaluation::{Query, Standing, Status, WarrantBasis},
    profile::{Kind, Link, PUBLIC, link},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::json;
use std::path::Path;

const MANUSCRIPT: &str = "MS Alder, Itinerarium";
const PASSAGE: &str = "fol. 12r, De itinere, line 7";
const PREDICATE: &str = "belongs-to-main-text";
const METHOD: &str = "reviewed-warrant";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reviews {
    Both,
    SecondTranscription,
    ObjectionOnly,
}

pub struct Editions {
    pub original: Snapshot,
    pub corrected: Snapshot,
    pub erratum: Id,
    pub query: Query,
    pub transcription_independence: Option<Query>,
}

fn citation(source: Id, locator: &str) -> Link {
    Link {
        qualifier: locator.into(),
        ..link("source-input", source)
    }
}

struct Reading {
    polarity: &'static str,
    criterion: &'static str,
    observation: &'static str,
    reason: &'static str,
    text: &'static str,
    reviewer: u8,
}

impl Reading {
    fn profile(&self, db: &Archive) -> Result<Id> {
        put(
            db,
            Kind::Profile,
            MANUSCRIPT,
            METHOD,
            json!({
                "predicate": PREDICATE, "polarity": self.polarity, "reviewer_role": "editor",
                "criteria": {"reading": self.criterion}
            }),
            vec![],
        )
    }

    fn argument(&self, db: &Archive, claim: Id, profile: Id, mut sources: Vec<Link>) -> Result<Id> {
        sources.extend([link("claim", claim), link("warrant-profile", profile)]);
        let review = put(
            db,
            Kind::Assessment,
            MANUSCRIPT,
            PASSAGE,
            json!({
                "criterion": "reading", "status": "pass", "reading": self.text,
                "observation": self.observation, "reason": self.reason,
                "assumptions": [], "limits": "Only the cited passage is under review."
            }),
            sources,
        )?;
        sign(db, review, PASSAGE, "editor", self.reviewer)?;
        put(
            db,
            Kind::Argument,
            MANUSCRIPT,
            PASSAGE,
            json!({"method": METHOD}),
            vec![
                link("claim", claim),
                link("warrant-profile", profile),
                link("review", review),
            ],
        )
    }
}

fn independent_transcriptions(db: &Archive, policy: Id, first: Id, second: Id) -> Result<Query> {
    let rule = super::independence(db)?;
    let claim = put(
        db,
        Kind::Claim,
        MANUSCRIPT,
        PASSAGE,
        json!({
            "predicate": "independent-witnesses",
            "statement": "The two transcriptions provide independent manuscript witnesses."
        }),
        vec![link("science-rule", rule)],
    )?;
    let argument = put(
        db,
        Kind::Argument,
        MANUSCRIPT,
        PASSAGE,
        json!({"method": "defined-rule"}),
        vec![
            link("science-rule", rule),
            link("claim", claim),
            link("transcription", first),
            link("transcription", second),
        ],
    )?;
    query(claim, policy, &[argument])
}

/// Deposit two editions in a fresh archive. Both horizons use the same policy and query.
pub fn seed(db: &Archive, reviews: Reviews) -> Result<Editions> {
    let inclusion = Reading {
        polarity: "pro",
        criterion: "Does the insertion mark place the marginal word in the line?",
        observation: "The mark beside marginal non matches the caret between iter and patet.",
        reason: "The paired signs place non at the caret in the main text.",
        text: "iter non patet",
        reviewer: 10,
    };
    let objection = Reading {
        polarity: "con",
        criterion: "Does the apparatus assign the marginal word to a later hand?",
        observation: "The apparatus entry for this passage attributes non to a later hand.",
        reason: "Under that attribution, the marginal addition is excluded from the main text.",
        text: "iter patet",
        reviewer: 11,
    };
    let pro = inclusion.profile(db)?;
    let con = objection.profile(db)?;
    let mut admitted = vec![link("warrant-profile", pro), link("warrant-profile", con)];
    if reviews == Reviews::SecondTranscription {
        admitted.push(link("admit-definition", super::independence(db)?));
    }
    let policy = put(
        db,
        Kind::Policy,
        "Critical edition",
        RESEARCH_POLICY,
        json!({
            "acquisition_basis": "admitted-custody", "source_required_for": [PREDICATE],
            "statement": "One admitted, unchallenged editorial argument suffices for its reading. Opposing admitted arguments leave the passage contested.",
            "keys": {"editor": [public_key(inclusion.reviewer), public_key(objection.reviewer)], "notice": [public_key(12)]}
        }),
        admitted,
    )?;
    let question = put(
        db,
        Kind::Question,
        MANUSCRIPT,
        PASSAGE,
        json!({
            "title": "Does the marginal word non belong to the main text of this passage?"
        }),
        vec![],
    )?;
    let claim = put(
        db,
        Kind::Claim,
        MANUSCRIPT,
        PASSAGE,
        json!({
            "predicate": PREDICATE, "statement": "The main text reads iter non patet."
        }),
        vec![link("question", question)],
    )?;
    let folio = put(
        db,
        Kind::Occurrence,
        MANUSCRIPT,
        PASSAGE,
        json!({
            "line": "iter ^ patet", "margin": "non ^"
        }),
        vec![],
    )?;
    let transcribe = |text| {
        put(
            db,
            Kind::Derivation,
            MANUSCRIPT,
            PASSAGE,
            json!({"transcription": text}),
            vec![link("manuscript", folio)],
        )
    };
    let first = transcribe("iter ^ patet [margin: non ^]")?;
    let note = db
        .blob(
            b"Apparatus, fol. 12r, line 7: marginal non is in a later hand.",
            Id::blob(PUBLIC),
        )?
        .id;
    let mut citations = vec![citation(folio, PASSAGE), citation(first, PASSAGE)];
    let transcription_independence = if reviews == Reviews::SecondTranscription {
        let second = transcribe("iter [caret] patet, marginal non with matching sign")?;
        citations.push(citation(second, PASSAGE));
        Some(independent_transcriptions(db, policy, first, second)?)
    } else {
        None
    };
    let mut arguments = Vec::new();
    if reviews != Reviews::ObjectionOnly {
        arguments.push(inclusion.argument(db, claim, pro, citations.clone())?);
    }
    citations.push(citation(note, "Apparatus to fol. 12r, line 7"));
    arguments.push(objection.argument(db, claim, con, citations)?);
    let query = query(claim, policy, &arguments)?;
    let original = db.snapshot("Original edition", Default::default())?;
    let erratum = put(
        db,
        Kind::Notice,
        MANUSCRIPT,
        PASSAGE,
        json!({
            "action": "withdraw",
            "reason": "The apparatus misplaced the later-hand note under fol. 12r, line 7. It belongs to fol. 13r, line 7."
        }),
        vec![link("target", note)],
    )?;
    sign(db, erratum, PASSAGE, "notice", 12)?;
    let corrected = db.snapshot("Corrected edition", [original.id()?].into())?;
    Ok(Editions {
        original,
        corrected,
        erratum,
        query,
        transcription_independence,
    })
}

pub(super) fn add_to_suite(dir: &Path, cases: &mut Cases, key: &mut SuiteKey) -> Result<()> {
    for (reviews, name, before, after) in [
        (Reviews::Both, "manuscript", "contested", "supported"),
        (
            Reviews::SecondTranscription,
            "manuscript-second-transcription",
            "contested",
            "supported",
        ),
        (
            Reviews::ObjectionOnly,
            "manuscript-objection-only",
            "refuted",
            "unresolved",
        ),
    ] {
        let db = Archive::memory()?;
        let edition = seed(&db, reviews)?;
        let mut reversed = edition.query.clone();
        reversed.arguments.reverse();
        for (suffix, horizon, want) in [
            ("s0", &edition.original, before),
            ("s1", &edition.corrected, after),
        ] {
            let objection = *edition
                .query
                .arguments
                .last()
                .expect("edition always has an objection");
            let mut tasks = if suffix == "s1" {
                withdrawal_tasks(objection, edition.erratum)
            } else {
                vec![]
            };
            match want {
                "contested" => tasks.push(task("adjudicate-conflict", None, &[])),
                "unresolved" => tasks.push(task("establish-warrant", None, &[])),
                _ => {}
            }
            let reading = |name, query| -> Result<_> {
                let mut checks = Vec::new();
                let mut arguments = Vec::new();
                for &id in edition.query.arguments.iter() {
                    let arg = db.read(horizon, id, "read")?;
                    let review = arg.one("review")?;
                    let (standing, sources) = if id == objection && suffix == "s1" {
                        checks.push(RequiredCheck::new(
                            id,
                            "scoped notice",
                            Status::Pass,
                            vec![edition.erratum],
                        ));
                        (Standing::Unresolved, Vec::new())
                    } else {
                        let profile = arg.one("warrant-profile")?;
                        checks.push(RequiredCheck::new(
                            id,
                            "review signature",
                            Status::Pass,
                            vec![review],
                        ));
                        checks.push(RequiredCheck::new(
                            id,
                            format!("warrant criterion {profile}/reading"),
                            Status::Pass,
                            vec![review],
                        ));
                        let sources = db
                            .read(horizon, review, "read")?
                            .roles("source-input")
                            .collect();
                        let standing = if id == objection {
                            Standing::Refuted
                        } else {
                            Standing::Supported
                        };
                        (standing, sources)
                    };
                    arguments.push(
                        ExpectedArgument::new(id, METHOD, WarrantBasis::Reviewed, Some(standing))
                            .with_required_sources(review, sources),
                    );
                }
                Ok(AdjudicatedCase {
                    name,
                    query,
                    verdict: want,
                    checks,
                    tasks: tasks.clone(),
                    arguments,
                })
            };
            let mut entries = vec![reading("reading", &edition.query)?];
            if reviews == Reviews::Both {
                entries.push(reading("reversed-reviews", &reversed)?);
            }
            if let Some(independence) = &edition.transcription_independence {
                let argument = independence.arguments[0];
                let witnesses: Vec<_> = db
                    .read(horizon, argument, "read")?
                    .roles("transcription")
                    .collect();
                let parent = db.read(horizon, witnesses[0], "read")?.one("manuscript")?;
                let citations = witnesses
                    .iter()
                    .flat_map(|&id| [(argument, id), (id, parent)]);
                let check = RequiredCheck::observation(
                    argument,
                    super::independence(&db)?,
                    false,
                    9,
                    citations,
                    json!({"records":2,"parents":1,"shared":parent}),
                )?;
                let mut case = AdjudicatedCase::single(
                    "independent-witnesses",
                    independence,
                    "refuted",
                    "defined-rule",
                    WarrantBasis::Computed,
                    vec![check],
                    vec![],
                )?
                .sources(argument, witnesses.iter().copied());
                for transcription in witnesses {
                    let manuscript = db.read(horizon, transcription, "read")?.one("manuscript")?;
                    case = case.sources(transcription, [manuscript]);
                }
                entries.push(case);
            }
            add_adjudicated_archive(
                dir,
                "textual-scholarship",
                &format!("{name}-{suffix}"),
                &db,
                horizon,
                entries,
                (cases, key),
            )?;
        }
    }
    Ok(())
}
