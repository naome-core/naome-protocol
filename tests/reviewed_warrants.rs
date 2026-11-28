#![cfg(feature = "cli")]

use anyhow::{Result, ensure};
use naome_protocol::{
    evaluation::{Query, Standing, assess},
    fixture::{self, fixture_key, put, sign},
    profile::{Document, Kind, Link, PUBLIC, link},
    store::Archive,
    wire::{Format, Id},
};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

const SCOPE: &str = "bridge opening";
const METHOD: &str = "reviewed-warrant";

fn record(db: &Archive, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
    put(db, Format::B, kind, "bridge", SCOPE, fields, links)
}

fn profile(db: &Archive, polarity: &str, criteria: Value) -> Result<Id> {
    put(
        db,
        Format::B,
        Kind::Profile,
        "register interpretation",
        METHOD,
        json!({"predicate":"historical-attribution","polarity":polarity,"reviewer_role":"archivist","criteria":criteria}),
        vec![],
    )
}

fn policy(db: &Archive, profiles: &[Id], correction_source: Id) -> Result<Id> {
    let key = |seed| hex::encode(fixture_key(seed).verifying_key().to_bytes());
    put(
        db,
        Format::B,
        Kind::Policy,
        "recipient",
        "research-policy-1",
        json!({"acquisition_basis":"admitted-custody","keys":{"archivist":[key(10)]},
               "source_required_for":["historical-attribution"],
               "rules":{"dating":{"predicate":"historical-attribution","polarity":"pro","role":"archivist",
                                   "scientific":["date"],"required":["date"],"exemptions":{}}},
               "input_correction_keys":{SCOPE:{(correction_source.to_string()):[key(11)]}}}),
        profiles
            .iter()
            .map(|&id| link("warrant-profile", id))
            .collect(),
    )
}

fn review(
    claim: Id,
    profile: Id,
    source: Id,
    locator: &str,
    observation: &str,
    reason: &str,
) -> Result<Document> {
    let mut citation = link("source-input", source);
    citation.qualifier = locator.to_owned();
    Document::new(
        Kind::Assessment,
        "bridge",
        SCOPE,
        json!({"criterion":"dating","status":"pass","observation":observation,"reason":reason,
               "assumptions":["The cited edition faithfully transcribes the original."],
               "limits":"This judgement covers only the dated entry."}),
        vec![
            link("claim", claim),
            link("warrant-profile", profile),
            citation,
        ],
    )
}

fn submit(db: &Archive, review: &Document, seed: u8) -> Result<(Id, Id)> {
    let id = db.document(review, Format::B, Id::blob(PUBLIC))?;
    Ok((id, sign(db, Format::B, id, SCOPE, "archivist", seed)?))
}

fn argument(db: &Archive, claim: Id, profile: Id, reviews: &[Id]) -> Result<Id> {
    let mut edges = vec![link("claim", claim), link("warrant-profile", profile)];
    edges.extend(reviews.iter().map(|&id| link("review", id)));
    record(db, Kind::Argument, json!({"method":METHOD}), edges)
}

fn query(target: Id, policy: Id, arguments: &[Id]) -> Result<Query> {
    Ok(serde_json::from_value(
        json!({"target":target,"arguments":arguments,"policy":policy,"budget":1000}),
    )?)
}

fn cli(path: &Path, args: &[&str]) -> Result<Value> {
    let out = Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(path)
        .args(["--db", "trial.sqlite"])
        .args(args)
        .output()?;
    ensure!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn assess_cli(archive_dir: &Path, head: Id, q: &Query, explain: bool) -> Result<Value> {
    fs::write(archive_dir.join("q.json"), serde_json::to_vec(q)?)?;
    let head = head.to_string();
    let mut args = vec!["assess", &head, "q.json"];
    if explain {
        args.push("--explain-warrants");
    }
    cli(archive_dir, &args)
}

#[test]
fn the_same_assess_command_explains_a_measurement_and_two_distinct_historical_claims() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = Archive::open(root.join("trial.sqlite"))?;
    let calibration = fixture::seed(&db, Format::A)?;
    let physical = assess_cli(root, calibration.s0, &calibration.queries[2], true)?;
    assert_eq!(physical["receipt"]["result"], "supported");
    assert!(
        physical["receipt"]["branches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.get("joint").is_some())
    );
    assert_eq!(
        physical["receipt"]["argument_evidence"][0]["basis"],
        "computed"
    );
    assert!(
        physical["warrant_records"]
            .as_object()
            .unwrap()
            .contains_key(&calibration.queries[2].arguments[0].to_string())
    );

    let public = Id::blob(PUBLIC);
    let minutes = db.blob(
        b"Resolution 12. Council orders the bridge opened on 1 June.",
        public,
    )?;
    let register = db.blob(b"date,event\n1 June,bridge opened\n", public)?;
    let warrant = profile(
        &db,
        "pro",
        json!({"dating":"Does the cited entry document the event in the claim on the stated date?"}),
    )?;
    let policy = policy(&db, &[warrant], register)?;
    let claim = |text| {
        record(
            &db,
            Kind::Claim,
            json!({"predicate":"historical-attribution","proposition":text}),
            vec![],
        )
    };
    let order = claim("The council ordered the bridge opened on 1 June.")?;
    let opening = claim("The bridge opened on 1 June.")?;
    let council = review(
        order,
        warrant,
        minutes,
        "folio 4, resolution 12",
        "The entry records a council resolution.",
        "The decision fixes the intended date. It gives no observation of an opening.",
    )?;
    let (order_review, order_signature) = submit(&db, &council, 10)?;
    let order_arg = argument(&db, order, warrant, &[order_review])?;
    let order_query = query(order, policy, &[order_arg])?;
    let extent = json!({"profile":"table-rows-1","selector":{"ranges":[[0,1]],"columns":["date"]}});
    let watch = review(
        opening,
        warrant,
        register,
        &extent.to_string(),
        "The watch register records the opening on 1 June.",
        "The dated event entry records the action as carried out.",
    )?;
    let (watch_review, _) = submit(&db, &watch, 10)?;
    let watch_arg = argument(&db, opening, warrant, &[watch_review])?;
    let watch_query = query(opening, policy, &[watch_arg])?;
    let mut minutes_on_opening = review(
        opening,
        warrant,
        minutes,
        "folio 4, resolution 12",
        "The council ordered an opening on 1 June.",
        "The resolution gives no evidence that the order was carried out.",
    )?;
    minutes_on_opening
        .fields
        .insert("status".into(), json!("unknown"));
    let (minutes_review, _) = submit(&db, &minutes_on_opening, 10)?;
    let minutes_arg = argument(&db, opening, warrant, &[minutes_review])?;
    let signoff = record(
        &db,
        Kind::Assessment,
        json!({"rule":"dating","test":"date","status":"pass"}),
        vec![link("claim", opening)],
    )?;
    sign(&db, Format::B, signoff, SCOPE, "archivist", 10)?;
    let uncited = record(
        &db,
        Kind::Argument,
        json!({"method":"signed-tests","rule":"dating"}),
        vec![link("test", signoff), link("claim", opening)],
    )?;
    let mixed_query = query(opening, policy, &[watch_arg, uncited])?;
    let initial = db.snapshot_id("sources", Default::default())?;
    let open = assess_cli(
        root,
        initial,
        &query(opening, policy, &[minutes_arg])?,
        true,
    )?;
    assert_eq!(open["receipt"]["result"], "unresolved");
    assert_eq!(
        open["receipt"]["argument_evidence"][0]["reviews"][0]["status"],
        "unknown"
    );
    let order_result = assess_cli(root, initial, &order_query, true)?;
    let compact = assess_cli(root, initial, &order_query, false)?;
    assert_eq!(compact["id"], order_result["id"]);
    assert_eq!(compact["receipt"], order_result["receipt"]);
    assert!(compact.get("warrant_records").is_none());
    assert!(!compact.to_string().contains("The decision fixes"));
    let trace = &compact["receipt"]["argument_evidence"][0]["reviews"][0];
    assert_eq!(compact["receipt"]["result"], "supported");
    assert_eq!(trace["signature"], json!(order_signature));
    assert_eq!(trace["sources"], json!([minutes]));
    assert_eq!(trace["review"], json!(order_review));
    let details = &order_result["warrant_records"];
    assert_eq!(
        details[order_review.to_string()],
        serde_json::to_value(&council)?
    );
    assert!(details[warrant.to_string()]["fields"]["criteria"]["dating"].is_string());
    assert_eq!(
        assess_cli(root, initial, &query(opening, policy, &[order_arg])?, false)?["receipt"]["result"],
        "unresolved"
    );
    let opening_result = assess_cli(root, initial, &watch_query, true)?;
    assert_eq!(opening_result["receipt"]["result"], "supported");

    let mixed_result = assess_cli(root, initial, &mixed_query, false)?;
    let contributions = &mixed_result["receipt"]["argument_evidence"];
    assert_eq!(contributions[0]["result"], "supported");
    assert_eq!(contributions[1]["result"], "unresolved");
    assert_eq!(contributions[1]["source_required"], true);

    let revised = db.blob(b"date,event\n1 July,bridge opened\n", public)?;
    let notice = record(
        &db,
        Kind::Notice,
        json!({"action":"correct-input","coverage":extent,"reason":"June was a transcription error."}),
        vec![link("source-version", register), link("evidence", revised)],
    )?;
    sign(&db, Format::B, notice, SCOPE, "input-correction", 11)?;
    let amended = db.snapshot("amended watch register", [initial].into())?;
    let after = amended.id()?.to_string();
    let reader_dir = tempfile::tempdir()?;
    let mut reader = Archive::open(reader_dir.path().join("trial.sqlite"))?;
    let original_head = db.head(initial)?;
    reader.import(&db.export(&original_head, "read")?)?;
    reader.import(&db.export(&amended, "read")?)?;
    assert_eq!(
        reader.resolve_head(initial, register, "read")?,
        b"date,event\n1 June,bridge opened\n"
    );
    assert_eq!(
        assess_cli(reader_dir.path(), initial, &watch_query, true)?,
        opening_result
    );
    for (original, standing) in [
        (&order_result, "supported"),
        (&opening_result, "unresolved"),
        (&mixed_result, "unresolved"),
    ] {
        let id = original["id"].as_str().unwrap();
        let successor = cli(root, &["reassess", id, "--head", &after])?;
        assert_eq!(successor["receipt"]["result"], standing, "{successor}");
        assert_eq!(successor["previous"], id);
        assert_eq!(
            successor["receipt"]["applicable_notices"]
                .as_array()
                .unwrap()
                .contains(&json!(notice)),
            standing == "unresolved"
        );
        assert_eq!(
            cli(
                reader_dir.path(),
                &["replay", id, "--head", &after, "--require-match"]
            )?["matches"],
            true
        );
    }
    Ok(())
}

#[test]
fn only_admitted_profiles_complete_signed_criteria_and_matching_sources_can_support_a_claim()
-> Result<()> {
    let db = Archive::memory()?;
    let source = db.blob(b"original record", Id::blob(PUBLIC))?;
    let pro = profile(&db, "pro", json!({"dating":"Check the recorded date."}))?;
    let con = profile(
        &db,
        "con",
        json!({"dating":"Check evidence for the contrary date."}),
    )?;
    let multiple = profile(
        &db,
        "pro",
        json!({"dating":"Check the date.","identity":"Identify the edition."}),
    )?;
    let policy = policy(&db, &[pro, con, multiple], source)?;
    let claim = record(
        &db,
        Kind::Claim,
        json!({"predicate":"historical-attribution"}),
        vec![],
    )?;
    let make = |profile| {
        review(
            claim,
            profile,
            source,
            "",
            "Dated entry.",
            "The entry specifies the event date.",
        )
    };
    let valid = make(pro)?;
    let (good, _) = submit(&db, &valid, 10)?;
    let decide = |profile, ids: &[Id]| -> Result<_> {
        let arg = argument(&db, claim, profile, ids)?;
        assess(
            &db,
            &db.snapshot("review", Default::default())?,
            &query(claim, policy, &[arg])?,
        )
    };
    let denied = |result: naome_protocol::evaluation::Receipt, reason: &str| {
        assert_eq!(result.result, Some(Standing::Unresolved));
        assert!(
            result.obligations.iter().any(|s| s.contains(reason)),
            "{:?}",
            result.obligations
        );
    };
    let alien = profile(&db, "pro", json!({"dating":"Different edition criteria."}))?;
    denied(
        decide(alien, &[submit(&db, &make(alien)?, 10)?.0])?,
        "not admitted",
    );
    denied(
        decide(pro, &[submit(&db, &make(con)?, 10)?.0])?,
        "does not match",
    );
    denied(
        decide(multiple, &[submit(&db, &make(multiple)?, 10)?.0])?,
        "missing review for identity",
    );
    let dating_review = make(multiple)?;
    let mut identity_review = dating_review.clone();
    identity_review
        .fields
        .insert("criterion".into(), json!("identity"));
    let (identity, _) = submit(&db, &identity_review, 10)?;
    let (dating, _) = submit(&db, &dating_review, 10)?;
    let complete = decide(multiple, &[identity, dating])?;
    assert_eq!(complete.result, Some(Standing::Supported));
    assert_eq!(complete.argument_evidence[0].reviews.len(), 2);
    let mut incomplete = dating_review;
    incomplete.fields.remove("reason");
    let partial = decide(multiple, &[identity, submit(&db, &incomplete, 10)?.0])?;
    assert_eq!(partial.argument_evidence[0].reviews.len(), 1);
    assert_eq!(partial.argument_evidence[0].reviews[0].review, identity);
    denied(partial, "missing reason");
    for (field, value, reason) in [
        ("status", json!("unknown"), "left criterion dating open"),
        ("reason", json!("  "), "missing review reason"),
        ("criterion", json!("extra"), "does not match"),
    ] {
        let mut review = valid.clone();
        review.fields.insert(field.into(), value);
        denied(decide(pro, &[submit(&db, &review, 10)?.0])?, reason);
    }
    let mut other = valid.clone();
    other.fields.insert(
        "reason".into(),
        json!("A different reading of the same entry."),
    );
    let (untrusted, _) = submit(&db, &other, 12)?;
    denied(
        decide(pro, &[untrusted])?,
        "no admissible archivist signature",
    );
    submit(&db, &other, 10)?;
    denied(decide(pro, &[good, untrusted])?, "duplicate criterion");
    let mut without_source = valid.clone();
    without_source.inputs.retain(|l| l.role != "source-input");
    denied(
        decide(pro, &[submit(&db, &without_source, 10)?.0])?,
        "requires a cited source",
    );
    let mut fail = valid.clone();
    fail.fields.insert("status".into(), json!("fail"));
    let rejected = decide(pro, &[submit(&db, &fail, 10)?.0])?;
    assert_eq!(rejected.result, Some(Standing::Unresolved));
    let opposed = argument(&db, claim, con, &[submit(&db, &make(con)?, 10)?.0])?;
    let supported = argument(&db, claim, pro, &[good])?;
    let head = db.snapshot("disagreement", Default::default())?;
    assert_eq!(
        assess(&db, &head, &query(claim, policy, &[opposed])?)?.result,
        Some(Standing::Refuted)
    );
    let contested = assess(&db, &head, &query(claim, policy, &[supported, opposed])?)?;
    assert_eq!(contested.result, Some(Standing::Contested));
    assert_eq!(
        contested
            .argument_evidence
            .iter()
            .map(|a| a.reviews.len())
            .sum::<usize>(),
        2
    );
    db.withdraw(source)?;
    let missing = assess(&db, &head, &query(claim, policy, &[supported])?)?;
    assert_eq!(missing.result, Some(Standing::Unresolved));
    assert!(missing.frontier.contains(&source));
    Ok(())
}
