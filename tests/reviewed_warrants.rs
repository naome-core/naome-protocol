pub mod support;
use support::{Cells, scoped};

use crate::support::fixture::{public_key, put, query, sign};
use anyhow::Result;
use naome_protocol::{
    evaluation::{Standing, Status, assess},
    profile::{Document, Kind, Link, PUBLIC, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
#[cfg(feature = "cli")]
use std::{fs, path::Path};

const SCOPE: &str = "bridge opening";
const METHOD: &str = "reviewed-warrant";

fn record(db: &Archive, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
    put(db, kind, "bridge", SCOPE, fields, links)
}

fn attribution(db: &Archive) -> Result<Id> {
    record(
        db,
        Kind::Claim,
        json!({"predicate":"historical-attribution"}),
        vec![],
    )
}

fn profile(db: &Archive, polarity: &str, criteria: Value) -> Result<Id> {
    put(
        db,
        Kind::Profile,
        "register interpretation",
        METHOD,
        json!({"predicate":"historical-attribution","polarity":polarity,"reviewer_role":"archivist","criteria":criteria}),
        vec![],
    )
}

fn policy(db: &Archive, profiles: &[Id], correction_source: Id) -> Result<Id> {
    put(
        db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"acquisition_basis":"admitted-custody","keys":{"archivist":[public_key(10)]},
               "source_required_for":["historical-attribution"],
               "rules":{"dating":{"predicate":"historical-attribution","polarity":"pro","role":"archivist",
                                   "scientific":["date"],"required":["date"],"exemptions":{}}},
               "input_correction_keys":{SCOPE:{(correction_source.to_string()):[public_key(11)]}}}),
        profiles
            .iter()
            .map(|&id| link("warrant-profile", id))
            .chain(Cells::new(db)?.grants())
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
    let id = db.document(review, Id::blob(PUBLIC))?;
    Ok((id, sign(db, id, SCOPE, "archivist", seed)?))
}

fn argument(db: &Archive, claim: Id, profile: Id, reviews: &[Id]) -> Result<Id> {
    let mut edges = vec![link("claim", claim), link("warrant-profile", profile)];
    edges.extend(reviews.iter().map(|&id| link("review", id)));
    record(db, Kind::Argument, json!({"method":METHOD}), edges)
}

#[cfg(feature = "cli")]
fn cli(path: &Path, args: &[&str]) -> Result<Value> {
    support::run_json(path, "trial.nao", args)
}

#[cfg(feature = "cli")]
fn assess_cli(
    archive_dir: &Path,
    head: Id,
    q: &naome_protocol::evaluation::Query,
    explain: bool,
) -> Result<Value> {
    fs::write(archive_dir.join("q.json"), serde_json::to_vec(q)?)?;
    let head = head.to_string();
    let mut args = vec!["assess", &head, "q.json"];
    if explain {
        args.push("--explain-warrants");
    }
    cli(archive_dir, &args)
}

#[cfg(feature = "cli")]
#[test]
fn the_same_assess_command_explains_a_measurement_and_two_distinct_historical_claims() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = Archive::open(root.join("trial.nao"))?;
    let calibration = support::fixture::seed(&db)?;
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
    let minutes = db
        .blob(
            b"Resolution 12. Council orders the bridge opened on 1 June.",
            public,
        )?
        .id;
    let register = db.blob(b"date,event\n1 June,bridge opened\n", public)?.id;
    let warrant = profile(
        &db,
        "pro",
        json!({"dating":"Does the cited entry document the event in the claim on the stated date?"}),
    )?;
    let policy = policy(&db, &[warrant], register)?;
    let question = record(
        &db,
        Kind::Question,
        json!({"title":"What does the register establish?"}),
        vec![],
    )?;
    let claim = |text| {
        record(
            &db,
            Kind::Claim,
            json!({"predicate":"historical-attribution","proposition":text}),
            vec![link("question", question)],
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
    let selector = Cells::new(&db)?;
    let extent = selector.row(0);
    let mut watch = review(
        opening,
        warrant,
        register,
        &extent.to_string(),
        "The watch register records the opening on 1 June.",
        "The dated event entry records the action as carried out.",
    )?;
    watch.inputs.push(selector.pin());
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
    sign(&db, signoff, SCOPE, "archivist", 10)?;
    let uncited = record(
        &db,
        Kind::Argument,
        json!({"method":"signed-tests","rule":"dating"}),
        vec![link("test", signoff), link("claim", opening)],
    )?;
    let mixed_query = query(opening, policy, &[watch_arg, uncited])?;
    let initial = db.snapshot_id("sources", Default::default())?;
    let view = db.question_view(&db.head(initial)?, question, 1000)?;
    for (id, proposition) in [
        (order, "The council ordered the bridge opened on 1 June."),
        (opening, "The bridge opened on 1 June."),
    ] {
        assert_eq!(
            view.records
                .iter()
                .find(|row| row.id == id)
                .and_then(|row| row.text.as_deref()),
            Some(proposition)
        );
    }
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

    let revised = db.blob(b"date,event\n1 July,bridge opened\n", public)?.id;
    let notice = record(
        &db,
        Kind::Notice,
        json!({"action":"correct-input","coverage":extent,"reason":"June was a transcription error."}),
        vec![
            link("source-version", register),
            link("evidence", revised),
            selector.pin(),
        ],
    )?;
    sign(&db, notice, SCOPE, "input-correction", 11)?;
    let mut unverified = db.read_head(initial, policy, "read")?;
    unverified.inputs.retain(|e| e.role != "compare-selector");
    let optional = query(opening, db.document(&unverified, public)?, &[watch_arg])?;
    let amended = db.snapshot("amended watch register", [initial].into())?;
    let after = amended.id()?.to_string();
    let reader_dir = tempfile::tempdir()?;
    let reader = Archive::open(reader_dir.path().join("trial.nao"))?;
    let original_head = db.head(initial)?;
    reader.merge_head(&db, original_head.id()?)?;
    reader.merge_head(&db, amended.id()?)?;
    assert_eq!(
        reader.resolve_head(initial, register, "read")?,
        b"date,event\n1 June,bridge opened\n"
    );
    assert_eq!(
        assess_cli(reader_dir.path(), initial, &watch_query, true)?,
        opening_result
    );
    let unknown = assess_cli(root, amended.id()?, &optional, false)?;
    assert_eq!(
        assess_cli(reader_dir.path(), amended.id()?, &optional, false)?,
        unknown
    );
    assert_eq!(
        unknown["coverage_reasons"],
        json!({"unresolved_notice":[notice]})
    );
    assert_eq!(unknown["receipt"]["applicable_notices"], json!([]));
    assert_eq!(unknown["receipt"]["result"], "unresolved");
    assert!(unknown["receipt"].get("coverage_reasons").is_none());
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
    let source = db.blob(b"original record", Id::blob(PUBLIC))?.id;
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
    let claim = attribution(&db)?;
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
            result.obligations().iter().any(|s| s.contains(reason)),
            "{:?}",
            result.obligations()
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

fn alternative(condition: Id, polarity: &str) -> Link {
    let mut edge = link("alternative", condition);
    edge.qualifier = polarity.into();
    edge
}

#[cfg(feature = "cli")]
#[test]
fn grading_separates_a_missing_review_from_a_signed_open_judgement() -> Result<()> {
    grade_open_review(false, false)
}

#[cfg(feature = "cli")]
#[test]
fn grading_distinguishes_a_submitted_unverified_review() -> Result<()> {
    grade_open_review(true, false)
}

#[cfg(feature = "cli")]
#[test]
fn grading_keeps_the_signature_when_only_the_context_was_cited() -> Result<()> {
    grade_open_review(true, true)
}

#[cfg(feature = "cli")]
fn grade_open_review(supply: bool, context_only: bool) -> Result<()> {
    use naome_protocol::conformance::{Case, CaseReceipt, Cases, Submissions, SuiteKey, grade};

    let db = Archive::memory()?;
    let source = db.blob(b"1 June: bridge opening", Id::blob(PUBLIC))?.id;
    let claim = attribution(&db)?;
    let condition = |kind| record(&db, Kind::Claim, json!({"entry":kind}), vec![]);
    let first = condition("event")?;
    let second = condition("plan")?;
    let profile = put(
        &db,
        Kind::Profile,
        "dating",
        "reviewed-alternatives",
        json!({"predicate":"historical-attribution","reviewer_role":"archivist",
            "criteria":{"dating":"Does the entry document an actual opening?"}}),
        vec![alternative(first, "pro"), alternative(second, "con")],
    )?;
    let policy = policy(&db, &[profile], source)?;
    let mut entry = review(
        claim,
        profile,
        source,
        "line 1",
        "An opening is listed.",
        "The heading is missing.",
    )?;
    entry.fields.insert("status".into(), json!("unknown"));
    entry.inputs.push(link("condition", first));
    let mut margin = link("source-input", source);
    margin.qualifier = "margin".into();
    entry.inputs.push(margin);
    let (review, signature) = submit(&db, &entry, 10)?;
    let mut submitted = vec![review];
    let mut signed_failure = None;
    if supply {
        for edge in &mut entry.inputs {
            if edge.role == "condition" {
                edge.target = second;
            }
            if edge.role == "source-input" && context_only {
                edge.target = claim;
            }
        }
        let attempted = db.document(&entry, Id::blob(PUBLIC))?;
        submitted.push(attempted);
        if context_only {
            signed_failure = Some(sign(&db, attempted, SCOPE, "archivist", 10)?);
        }
    }
    let arg = argument(&db, claim, profile, &submitted)?;
    let q = query(claim, policy, &[arg])?;
    let view = db.snapshot("partial review", Default::default())?;
    let head = view.id()?;
    let receipt = assess(&db, &view, &q)?;
    let cases = Cases::try_from([(
        "dating".into(),
        Case {
            family: "reading".into(),
            archive: "register.nao".into(),
            head,
            query: q.clone(),
        },
    )])?;
    let mut reports = Submissions::try_from([(
        "dating".into(),
        CaseReceipt {
            head,
            query: q,
            receipt,
        },
    )])?;
    let mut conditions = [first, second];
    conditions.sort();
    let test = |id: Id| format!("warrant criterion {profile}/{id}/dating");
    let open = |id: Id| {
        json!({"code":"review-criterion","argument":arg,"inputs":[profile],
                              "criterion":"dating","condition":id})
    };
    let mut expected = json!({"dating":{
        "head":head,"verdict":"unresolved","visible_notices":[],"notice_classifications":{},
        "tasks":[open(first),open(second),{"code":"establish-warrant"}],
        "checks":[
            {"argument":arg,"test":"warrant profile","status":"pass",
             "inputs":[arg,profile,conditions[0],conditions[1]],"branches":[
                 {"condition":first,"result":"unresolved"},{"condition":second,"result":"unresolved"}]},
            {"argument":arg,"test":"review signature","status":"pass","inputs":[review],"branches":[]},
            {"argument":arg,"test":test(first),"status":"unknown","inputs":[review],"branches":[]},
            {"argument":arg,"test":test(second),"status":"unknown","inputs":[arg,second],"branches":[]}],
        "arguments":[{"id":arg,"method":METHOD,"basis":"reviewed","result":"unresolved",
             "source_required":true,"sources":[{"record":review,"source":source}],
             "uncited_required_tests":[],"applicable_notices":[],"reviews":[{
                 "review":review,"profile":profile,"condition":first,"criterion":"dating",
                 "status":"unknown","polarity":"pro","signatures":[signature]}]}]
    }});
    if supply {
        expected["dating"]["checks"][3]["inputs"] = json!([arg, profile, submitted[1]]);
        if let Some(sig) = signed_failure {
            expected["dating"]["checks"].as_array_mut().unwrap().push(json!({
                "argument":arg,"test":"review signature","status":"pass","inputs":[arg,profile,submitted[1],sig],"branches":[]}));
        }
    }
    let key: SuiteKey = serde_json::from_value(expected.clone())?;
    let receipt = &mut reports.get_mut("dating").unwrap().receipt;
    assert_eq!(
        receipt.argument_evidence[0].reviews[0].sources,
        [source, source]
    );
    receipt.checks.reverse();
    let result = grade(&cases, &key, &reports)?;
    assert_eq!(result.correct, 1, "{:?}", result.evidence_failures);
    if supply {
        expected["dating"]["checks"][3]["inputs"] = json!([arg, profile]);
        let partial: SuiteKey = serde_json::from_value(expected.clone())?;
        assert_eq!(grade(&cases, &partial, &reports)?.correct, 0);
        if signed_failure.is_some() {
            expected["dating"]["checks"][3]["inputs"] = json!([arg, profile, submitted[1]]);
            expected["dating"]["checks"].as_array_mut().unwrap().pop();
            assert_eq!(
                grade(&cases, &serde_json::from_value(expected)?, &reports)?.correct,
                0
            );
        }
    }
    let original = serde_json::to_value(&reports)?;
    for (name, extra) in [
        (test(first), second),
        (test(second), review),
        ("warrant profile".into(), first),
    ] {
        let mut changed: Submissions = serde_json::from_value(original.clone())?;
        let check = changed
            .get_mut("dating")
            .unwrap()
            .receipt
            .checks
            .iter_mut()
            .find(|c| c.test == name)
            .unwrap();
        check.inputs.push(extra);
        assert_eq!(grade(&cases, &key, &changed)?.correct, 0, "{name}");
    }
    reports.get_mut("dating").unwrap().receipt.argument_evidence[0]
        .reviews
        .clear();
    assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    Ok(())
}

#[test]
fn coverage_reports_the_argument_when_alternative_checks_exceed_the_budget() -> Result<()> {
    use naome_protocol::evaluation::ReassessmentLimits;

    let db = Archive::memory()?;
    let criteria = (0..20)
        .map(|n| (format!("entry-{n}"), json!("Verify the cited entry.")))
        .collect::<serde_json::Map<_, _>>();
    let condition = |date| record(&db, Kind::Claim, json!({"date":date}), vec![]);
    let profile = put(
        &db,
        Kind::Profile,
        "dating",
        "reviewed-alternatives",
        json!({"predicate":"historical-attribution","reviewer_role":"archivist","criteria":criteria}),
        vec![
            alternative(condition(1800)?, "pro"),
            alternative(condition(1801)?, "con"),
        ],
    )?;
    let source = db.blob(b"ledger", Id::blob(PUBLIC))?.id;
    let claim = attribution(&db)?;
    let arg = argument(&db, claim, profile, &[])?;
    let mut q = query(claim, policy(&db, &[profile], source)?, &[arg])?;
    q.budget = 32;
    let head = db.snapshot_id("before", Default::default())?;
    let report = db.assess_and_deposit_report(head, &q)?;
    assert!(report.receipt.horizon_complete && report.receipt.frontier.is_empty());
    assert!(report.receipt.branches.is_empty());
    assert_eq!(json!(report.coverage_reasons), json!({"step_budget":[arg]}));
    let replay = db.replay_local_assessment(report.id)?;
    assert!(replay.matches);
    assert_eq!(replay.coverage_reasons, report.coverage_reasons);
    let next = db.snapshot_id("after", [head].into())?;
    let retry = db.reassess_with_limits(
        next,
        report.id,
        &[],
        None,
        ReassessmentLimits {
            budget: Some(40),
            byte_limit: None,
        },
    )?;
    assert_eq!(retry.coverage_reasons, Default::default());
    assert_eq!(retry.receipt.branches.len(), 2);
    assert_eq!(retry.receipt.result, Some(Standing::Unresolved));
    Ok(())
}

#[test]
fn bridge_ledger_preserves_planned_and_completed_readings_after_exchange() -> Result<()> {
    check_interpretations_after_exchange(
        "bridge ledger",
        "The bridge opened on 3 June.",
        "3 June: opening. Column heading lost.",
        (
            "The column records completed events.",
            "The entry records the actual opening date.",
        ),
        (
            "The column records planned events.",
            "A plan leaves the execution date open.",
            Status::Unknown,
        ),
    )
}

#[test]
fn graph_connectivity_depends_on_the_missing_legend_after_exchange() -> Result<()> {
    check_interpretations_after_exchange(
        "graph",
        "The three vertices form a connected graph.",
        "AB present, AC absent, BC marked X. Legend lost.",
        (
            "X means an edge is present.",
            "AB and BC connect all three vertices.",
        ),
        (
            "X means the pair has not been inspected.",
            "BC may be absent, leaving C isolated.",
            Status::Unknown,
        ),
    )
}

#[test]
fn survey_majority_depends_on_the_eligibility_of_blank_forms_after_exchange() -> Result<()> {
    check_interpretations_after_exchange(
        "survey",
        "A majority of eligible households favours the proposal.",
        "Six yes, four no, five blank. Form edition unknown.",
        ("Blank forms are ineligible.", "Six of ten is a majority."),
        (
            "Blank forms are eligible nonresponses.",
            "Six to eleven of fifteen may favour the proposal.",
            Status::Unknown,
        ),
    )
}

#[test]
fn an_incomplete_review_does_not_dispute_a_documented_rate_within_a_stratum() -> Result<()> {
    check_interpretations_after_exchange(
        "Charig et al., BMJ 1986, tables I and II",
        "The observed success proportion for open procedures exceeds that for percutaneous treatment in the selected group.",
        "Group 1: 81/87 and 234/270. Group 2: 192/263 and 55/80.",
        ("Group 2", "192 times 80 exceeds 55 times 263."),
        (
            "Group 1",
            "81 times 270 exceeds 234 times 87.",
            Status::Pass,
        ),
    )
}

fn check_interpretations_after_exchange(
    subject: &str,
    proposition: &str,
    evidence: &str,
    (a, reason_a): (&str, &str),
    (b, reason_b, second_status): (&str, &str, Status),
) -> Result<()> {
    let root = tempfile::tempdir()?;
    let db = Archive::open(root.path().join("trial.nao"))?;
    let public = Id::blob(PUBLIC);
    let source = db.blob(evidence.as_bytes(), public)?.id;
    let scope = "source interpretation";
    let deposit = scoped(&db, subject, scope);
    let assumption = |proposition: &str| {
        deposit(
            Kind::Claim,
            json!({"predicate":"source-interpretation","proposition":proposition}),
            vec![],
        )
    };
    let first = assumption(a)?;
    let second = assumption(b)?;
    let profile = put(
        &db,
        Kind::Profile,
        subject,
        "reviewed-alternatives",
        json!({"predicate":"interpretation","reviewer_role":"reviewer",
                   "criteria":{"meaning":"Does the source warrant the claim under the named assumption?"}}),
        vec![alternative(first, "pro"), alternative(second, "pro")],
    )?;
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        "research-policy",
        json!({
            "source_required_for": ["interpretation"],
            "keys": {"reviewer": [public_key(10)], "data-origin": [public_key(7)]}
        }),
        vec![link("warrant-profile", profile)],
    )?;
    let claim = deposit(
        Kind::Claim,
        json!({"predicate":"interpretation","proposition":proposition}),
        vec![],
    )?;
    let signed_review = |condition, status, reason| -> Result<Id> {
        let doc = Document::new(
            Kind::Assessment,
            subject,
            scope,
            json!({
                "criterion": "meaning", "status": status, "observation": evidence,
                "reason": reason, "assumptions": [], "limits": "Only under the cited interpretation."
            }),
            vec![
                link("claim", claim),
                link("warrant-profile", profile),
                link("condition", condition),
                link("source-input", source),
            ],
        )?;
        let id = db.document(&doc, public)?;
        sign(&db, id, scope, "reviewer", 10)?;
        Ok(id)
    };
    let yes = signed_review(first, Status::Pass, reason_a)?;
    let make = |reviews: &[Id]| -> Result<Id> {
        let mut inputs = vec![link("claim", claim), link("warrant-profile", profile)];
        inputs.extend(reviews.iter().map(|id| link("review", *id)));
        let id = deposit(
            Kind::Argument,
            json!({"method":METHOD,"origin":"synthetic"}),
            inputs,
        )?;
        sign(&db, id, scope, "data-origin", 7)?;
        Ok(id)
    };
    let subset = make(&[yes])?;
    let partial = db.snapshot("first review only", Default::default())?;
    let second_review = signed_review(second, second_status, reason_b)?;
    let full = make(&[yes, second_review])?;
    let complete = db.snapshot("both reviews", [partial.id()?].into())?;

    let full_result = if second_status == Status::Pass {
        "supported"
    } else {
        "unresolved"
    };
    for (head, args, expected) in [
        (&partial, vec![subset], "unresolved"),
        (&complete, vec![full], full_result),
        (&complete, vec![full, subset], full_result),
        (&complete, vec![subset, full], full_result),
    ] {
        let peer = tempfile::tempdir()?;
        let recipient = Archive::open(peer.path().join("trial.nao"))?;
        recipient.merge_head(&db, head.id()?)?;
        assert_eq!(
            recipient.read(head, second_review, "read").is_ok(),
            args.contains(&full)
        );
        let q = query(claim, policy, &args)?;
        #[cfg(feature = "cli")]
        let result = {
            let result = assess_cli(peer.path(), head.id()?, &q, true)?;
            assert_eq!(result, assess_cli(root.path(), head.id()?, &q, true)?);
            let details = &result["warrant_records"];
            assert_eq!(details[first.to_string()]["fields"]["proposition"], a);
            assert_eq!(details[second.to_string()]["fields"]["proposition"], b);
            result
        };
        #[cfg(not(feature = "cli"))]
        let result = json!(recipient.assess_and_deposit_report(head.id()?, &q)?);
        let receipt = &result["receipt"];
        assert_eq!(receipt["result"], expected, "{receipt}");
        for proof in receipt["argument_evidence"].as_array().unwrap() {
            let reviews = proof["reviews"].as_array().unwrap();
            let complete = proof["argument"] == json!(full);
            assert_eq!(reviews.len(), if complete { 2 } else { 1 });
            assert_eq!(
                proof["conditional_result"].as_str(),
                if !complete || second_status == Status::Unknown {
                    Some("supported")
                } else {
                    None
                }
            );
            assert!(
                reviews
                    .iter()
                    .any(|r| r["review"] == json!(yes) && r["condition"] == json!(first))
            );
        }
        assert_eq!(
            receipt["branches"].as_array().unwrap().len(),
            2 * args.len()
        );
        let id = result["id"].as_str().unwrap().parse()?;
        let assessed = recipient.snapshot("assessed", [head.id()?].into())?;
        for (condition, expected) in [
            (None, expected),
            (Some(first), "supported"),
            (Some(second), expected),
        ] {
            recipient.verify_origin(&assessed, id, "synthetic")?;
            assert_eq!(
                json!(
                    recipient
                        .replay_assessment(&assessed, id)?
                        .replayed
                        .claim_standing(condition)?
                ),
                expected
            );
        }
        assert!(recipient.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn reassessment_keeps_an_unexamined_review_open_across_partial_snapshots() -> Result<()> {
    let db = Archive::memory()?;
    let ledger = db.blob(b"entry", Id::blob(PUBLIC))?.id;
    let profile = profile(&db, "pro", json!({"dating":"Check the date"}))?;
    let policy = policy(&db, &[profile], ledger)?;
    let claim = attribution(&db)?;
    let arg = argument(&db, claim, profile, &[])?;
    let mut q = query(claim, policy, &[arg])?;
    q.budget = 32;
    let head = db.snapshot_id("initial", Default::default())?;
    let (mut previous, receipt) = db.assess_and_deposit(head, &q)?;
    assert!(receipt.horizon_complete);
    let task = receipt
        .open_tasks
        .keys()
        .find(|task| task.code == "review-criterion")
        .unwrap();
    for i in 0..q.budget {
        record(&db, Kind::Occurrence, json!({"number":i}), vec![])?;
    }
    for _ in 0..2 {
        let larger = db.snapshot_id("expanded", Default::default())?;
        let next = db.reassess(larger, previous, &[], None)?;
        assert!(!next.receipt.horizon_complete);
        assert!(next.receipt.unscanned_records_from.is_some());
        assert!(next.receipt.argument_evidence.is_empty());
        assert!(!next.receipt.open_tasks.contains_key(task));
        assert!(next.carried_open_tasks.contains_key(task));
        assert!(!next.cleared_open_tasks.contains_key(task));
        assert!(!next.new_open_tasks.contains_key(task));
        let replay = db.replay_local_assessment(next.id)?;
        assert!(replay.matches);
        assert_eq!(replay.assessment_scope.reassessed_from, Some(previous));
        assert!(!replay.replayed.open_tasks.contains_key(task));
        assert_eq!(replay.carried_open_tasks, next.carried_open_tasks);
        previous = next.id;
    }
    Ok(())
}

#[test]
fn reassessment_keeps_a_check_open_when_a_notice_blocks_its_argument() -> Result<()> {
    let db = Archive::memory()?;
    let claim = attribution(&db)?;
    let issuer = public_key(10);
    let policy = put(
        &db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({
            "acquisition_basis":"admitted-custody",
            "keys":{"archivist":[issuer],"notice":[issuer]},
            "rules":{"dating":{"predicate":"historical-attribution","polarity":"pro","role":"archivist",
                               "scientific":["date"],"required":["date"],"exemptions":{}}}
        }),
        vec![],
    )?;
    let arg = record(
        &db,
        Kind::Argument,
        json!({"method":"signed-tests","rule":"dating"}),
        vec![link("claim", claim)],
    )?;
    let head = db.snapshot_id("before challenge", Default::default())?;
    let (previous, receipt) = db.assess_and_deposit(head, &query(claim, policy, &[arg])?)?;
    let task = receipt
        .open_tasks
        .keys()
        .find(|task| task.criterion.as_deref() == Some("date"))
        .expect("missing required date check");
    assert_eq!(task.argument, Some(arg));

    let notice = record(
        &db,
        Kind::Notice,
        json!({"action":"challenge","reason":"The warrant is disputed."}),
        vec![link("target", arg)],
    )?;
    sign(&db, notice, SCOPE, "notice", 10)?;
    let later = db.snapshot_id("after challenge", [head].into())?;
    let next = db.reassess(later, previous, &[], None)?;
    assert!(next.receipt.horizon_complete && next.receipt.frontier.is_empty());
    assert!(next.receipt.applicable_notices.contains(&notice));
    assert!(!next.cleared_open_tasks.contains_key(task));
    assert!(!next.receipt.open_tasks.contains_key(task));
    assert!(next.carried_open_tasks.contains_key(task));
    assert!(db.replay_local_assessment(next.id)?.matches);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn reassessment_closes_only_the_resolved_review_condition_and_rejects_obsolete_receipts()
-> Result<()> {
    let root = tempfile::tempdir()?;
    let db = Archive::open(root.path().join("trial.nao"))?;
    let public = Id::blob(PUBLIC);
    let ledger = db
        .blob(b"register entry", Id::blob(naome_protocol::profile::PUBLIC))?
        .id;
    let first = db.blob(b"calendar A", public)?.id;
    let second = db.blob(b"calendar B", public)?.id;
    let profile = put(
        &db,
        Kind::Profile,
        "date conventions",
        "reviewed-alternatives",
        json!({"predicate":"historical-attribution","reviewer_role":"archivist","criteria":{"dating":"Verify the opening date."}}),
        vec![alternative(first, "pro"), alternative(second, "pro")],
    )?;
    let policy = policy(&db, &[profile], ledger)?;
    let claim = attribution(&db)?;
    let unsigned = |condition| -> Result<Id> {
        let mut doc = review(
            claim,
            profile,
            ledger,
            "entry",
            "A date is present.",
            "The calendar matches.",
        )?;
        doc.inputs.push(link("condition", condition));
        db.document(&doc, public)
    };
    let (first_review, second_review) = (unsigned(first)?, unsigned(second)?);
    let arg = argument(&db, claim, profile, &[first_review, second_review])?;
    let original = db.snapshot_id("unsigned readings", Default::default())?;
    let assessed = assess_cli(root.path(), original, &query(claim, policy, &[arg])?, false)?;
    let current: Id = serde_json::from_value(assessed["id"].clone())?;
    let open = assessed["receipt"]["open_tasks"].as_array().unwrap();
    let reviews: Vec<_> = open
        .iter()
        .filter(|task| task["key"]["criterion"] == "dating")
        .collect();
    assert_eq!(reviews.len(), 2);
    assert_eq!(reviews[0]["message"], reviews[1]["message"]);
    assert_ne!(
        reviews[0]["key"]["condition"],
        reviews[1]["key"]["condition"]
    );
    let view = db.snapshot("written assessment", [original].into())?;
    let mut previous = db.read(&view, current, "read")?;
    let alternate_copy = db.document(&previous, support::audit_grant(&db)?)?;
    assert_ne!(alternate_copy, current);
    previous
        .fields
        .get_mut("original_transcript")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("open_tasks");
    let legacy = db.document(&previous, public)?;
    sign(&db, first_review, SCOPE, "archivist", 10)?;
    let after = db
        .snapshot_id("first signature", [view.id()?].into())?
        .to_string();
    let reject = |args: &[&str]| {
        let out = support::cli::explicit(root.path(), "trial.nao", args).output()?;
        support::cli::failure(&out)
    };
    for operation in ["replay", "reassess"] {
        let issue = reject(&[operation, &legacy.to_string(), "--head", &after])?;
        assert_eq!(issue["code"], "invalid_receipt");
        assert_eq!(issue["field"], "original_transcript");
    }
    let copy = alternate_copy.to_string();
    let status = cli(root.path(), &["replay", &copy, "--head", &after])?;
    assert_eq!(status["matches"], false);
    let issue = reject(&["replay", &copy, "--head", &after, "--require-match"])?;
    assert_eq!(issue["code"], "replay_mismatch");
    assert_eq!(issue["data"], status);
    assert_eq!(
        cli(
            root.path(),
            &[
                "replay",
                &current.to_string(),
                "--head",
                &after,
                "--require-match"
            ]
        )?["matches"],
        true
    );
    let updated = cli(
        root.path(),
        &["reassess", &current.to_string(), "--head", &after],
    )?;
    assert!(updated.get("new_obligations").is_none());
    assert!(updated.get("cleared_obligations").is_none());
    let cleared = updated["cleared_open_tasks"].as_array().unwrap();
    assert!(
        cleared
            .iter()
            .any(|task| task["key"]["condition"] == json!(first))
    );
    assert!(
        cleared
            .iter()
            .all(|task| task["key"]["condition"] != json!(second))
    );
    let remaining = updated["receipt"]["open_tasks"].as_array().unwrap();
    assert!(
        remaining
            .iter()
            .any(|task| task["key"]["condition"] == json!(second))
    );
    assert!(
        remaining
            .iter()
            .all(|task| task["key"]["condition"] != json!(first))
    );
    Ok(())
}

#[test]
fn a_review_is_valid_only_for_its_signed_case_and_declared_polarity() -> Result<()> {
    use Standing::{Contested, Refuted, Supported, Unresolved};
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let ledger = db
        .blob(b"Entry dates differ under the two calendars.", public)?
        .id;
    let first = db.blob(b"Calendar A", public)?.id;
    let second = db.blob(b"Calendar B", public)?.id;
    let claim = attribution(&db)?;
    for (a, b, expected) in [
        ("pro", "pro", Supported),
        ("con", "con", Refuted),
        ("pro", "con", Contested),
    ] {
        let profile = put(
            &db,
            Kind::Profile,
            "date conventions",
            "reviewed-alternatives",
            json!({"predicate":"historical-attribution","reviewer_role":"archivist","criteria":{"dating":"Check the claimed opening date against the cited calendar."}}),
            vec![alternative(first, a), alternative(second, b)],
        )?;
        let policy = policy(&db, &[profile], ledger)?;
        let mut first_review = review(
            claim,
            profile,
            ledger,
            "",
            "The ledger supplies a date.",
            "The calendar conversion yields the declared polarity.",
        )?;
        first_review.inputs.push(link("condition", first));
        let mut second_review = first_review.clone();
        second_review.inputs.retain(|edge| edge.role != "condition");
        second_review.inputs.push(link("condition", second));
        let (signed_first, _) = submit(&db, &first_review, 10)?;
        let unsigned_second = db.document(&second_review, public)?;
        let decide = |reviews: &[Id]| -> Result<_> {
            let arg = argument(&db, claim, profile, reviews)?;
            assess(
                &db,
                &db.snapshot("review", Default::default())?,
                &query(claim, policy, &[arg])?,
            )
        };
        let unsigned = decide(&[signed_first, unsigned_second])?;
        assert_eq!(unsigned.result, Some(Unresolved));
        assert_eq!(
            unsigned.argument_evidence[0].conditional_result,
            Some(if a == "pro" { Supported } else { Refuted })
        );
        assert!(
            unsigned
                .obligations()
                .iter()
                .any(|s| s.contains("no admissible archivist signature"))
        );
        let (signed_second, _) = submit(&db, &second_review, 10)?;
        assert_eq!(
            decide(&[signed_first, signed_second])?.result,
            Some(expected)
        );

        if expected == Contested {
            let mut invalid = second_review.clone();
            invalid.inputs.retain(|edge| edge.role != "source-input");
            invalid.inputs.push(link("source-input", second));
            let circular = decide(&[signed_first, submit(&db, &invalid, 10)?.0])?;
            assert_eq!(circular.result, Some(Unresolved));
            assert_eq!(
                circular.argument_evidence[0].conditional_result,
                Some(Supported)
            );
            let unbound = review(
                claim,
                profile,
                ledger,
                "",
                "Ledger date.",
                "Unqualified review.",
            )?;
            for condition in [None, Some(ledger), Some(first)] {
                let mut incorrect = unbound.clone();
                incorrect
                    .inputs
                    .extend(condition.map(|id| link("condition", id)));
                let rejected = decide(&[signed_first, submit(&db, &incorrect, 10)?.0])?;
                assert_eq!(rejected.result, Some(Unresolved));
                assert_eq!(rejected.argument_evidence[0].conditional_result, None);
                assert!(rejected.branches.is_empty());
                assert!(rejected.obligations().iter().any(|s| s.contains(
                    if condition == Some(first) {
                        "duplicate criterion review"
                    } else {
                        "does not match the declared alternatives"
                    }
                )));
            }
        }
    }
    Ok(())
}

#[test]
fn a_forwarded_review_retains_opposition_under_an_independent_assumption() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let source = db.blob(b"three independent date estimates", public)?.id;
    let claim = attribution(&db)?;
    let make_argument = |method, mut edges: Vec<Link>| -> Result<Id> {
        edges.push(link("claim", claim));
        let id = record(
            &db,
            Kind::Argument,
            json!({"method":method,"origin":"synthetic"}),
            edges,
        )?;
        sign(&db, id, SCOPE, "data-origin", 7)?;
        Ok(id)
    };
    let mut profiles = Vec::new();
    let mut routes = Vec::new();
    let mut withheld = Vec::new();
    for (instrument, side) in [("first", "pro"), ("second", "con"), ("third", "pro")] {
        let mut cases = Vec::new();
        if instrument != "third" {
            let open = db
                .blob(format!("withhold {instrument}").as_bytes(), public)?
                .id;
            let used = db
                .blob(format!("admit {instrument}").as_bytes(), public)?
                .id;
            cases.extend([alternative(used, side), alternative(open, side)]);
            withheld.push(open);
        }
        let mut fields = json!({"predicate":"historical-attribution","reviewer_role":"archivist","criteria":{"dating":"Does this estimate favor the assigned date?"}});
        let scope = if cases.is_empty() {
            fields["polarity"] = json!(side);
            METHOD
        } else {
            "reviewed-alternatives"
        };
        let used = cases.first().map(|edge| edge.target);
        let profile = put(&db, Kind::Profile, instrument, scope, fields, cases)?;
        profiles.push(profile);
        let mut evidence = review(
            claim,
            profile,
            source,
            "",
            "The register dates the event.",
            "The admitted estimate supports the assigned polarity.",
        )?;
        evidence
            .inputs
            .extend(used.map(|condition| link("condition", condition)));
        let (signed, _) = submit(&db, &evidence, 10)?;
        routes.push(make_argument(
            METHOD,
            vec![link("warrant-profile", profile), link("review", signed)],
        )?);
    }
    let policy = put(
        &db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"source_required_for":["historical-attribution"],"keys":{"archivist":[public_key(10)],"data-origin":[public_key(7)],"assessor":[public_key(4)]}}),
        profiles
            .into_iter()
            .map(|p| link("warrant-profile", p))
            .collect(),
    )?;
    let mut arguments = routes[..2].to_vec();
    for _ in 0..3 {
        let head = db.snapshot_id("evidence", Default::default())?;
        let (pair, _) = db.assess_and_deposit(head, &query(claim, policy, &arguments)?)?;
        let mut together = arguments.clone();
        together.push(routes[2]);
        let (all, receipt) = db.assess_and_deposit(head, &query(claim, policy, &together)?)?;
        assert_eq!(receipt.result, Some(Standing::Contested));
        let assessed = db.snapshot("assessed", [head].into())?;
        for (condition, expected) in [(withheld[0], "contested"), (withheld[1], "supported")] {
            db.verify_origin(&assessed, all, "synthetic")?;
            assert_eq!(json!(receipt.claim_standing(Some(condition))?), expected);
        }
        sign(&db, pair, SCOPE, "assessor", 4)?;
        arguments = vec![make_argument("delegated", vec![link("receipt", pair)])?];
    }
    Ok(())
}

#[test]
fn a_corrected_source_cell_withholds_only_its_dependent_review_case() -> Result<()> {
    let db = Archive::memory()?;
    let source = db
        .blob(b"edition with two dated entries", Id::blob(PUBLIC))?
        .id;
    let cells = [
        db.blob(b"first row", Id::blob(PUBLIC))?.id,
        db.blob(b"second row", Id::blob(PUBLIC))?.id,
    ];
    let selector = Cells::new(&db)?;
    let claim = attribution(&db)?;
    let warrant = put(
        &db,
        Kind::Profile,
        "table",
        "reviewed-alternatives",
        json!({"predicate":"historical-attribution","reviewer_role":"archivist","criteria":{"dating":"Check the date in this entry."}}),
        cells.iter().map(|&c| alternative(c, "pro")).collect(),
    )?;
    let policy = put(
        &db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"keys":{"archivist":[public_key(10)], "data-origin":[public_key(7)], "assessor":[public_key(4)]},
               "input_correction_keys":{SCOPE:{(source.to_string()):[public_key(11)]}}}),
        std::iter::once(link("warrant-profile", warrant))
            .chain(selector.grants())
            .collect(),
    )?;
    let mut reviews = Vec::new();
    for (row, &cell) in cells.iter().enumerate() {
        let mut doc = review(
            claim,
            warrant,
            source,
            &selector.row(row).to_string(),
            "The date appears in the entry.",
            "The entry matches the event.",
        )?;
        doc.inputs.extend([link("condition", cell), selector.pin()]);
        reviews.push(submit(&db, &doc, 10)?.0);
    }
    let submit_reviews = |records: &[Id]| -> Result<Id> {
        let mut edges = vec![link("claim", claim), link("warrant-profile", warrant)];
        edges.extend(records.iter().map(|&id| link("review", id)));
        let id = record(
            &db,
            Kind::Argument,
            json!({"method":METHOD,"origin":"inferred"}),
            edges,
        )?;
        sign(&db, id, SCOPE, "data-origin", 7)?;
        Ok(id)
    };
    let bundled = submit_reviews(&reviews)?;
    let split = reviews
        .iter()
        .map(|id| submit_reviews(&[*id]))
        .collect::<Result<Vec<_>>>()?;
    let notice = record(
        &db,
        Kind::Notice,
        json!({"action":"correct-input","coverage":selector.row(1)}),
        vec![
            link("source-version", source),
            link("evidence", cells[1]),
            selector.pin(),
        ],
    )?;
    sign(&db, notice, SCOPE, "input-correction", 11)?;
    let head = db.snapshot("admitted correction", Default::default())?;
    let mut unverified = db.read(&head, policy, "read")?;
    let labels = support::definition(
        &db,
        "conditional verdict",
        json!({"type":"datatype","constructors":{"supported":[]}}),
        vec![],
    )?;
    let method = support::definition(
        &db,
        "read one verdict",
        json!({"type":"method","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
        vec![
            support::named("parameter", "x", labels),
            link("result-type", labels),
        ],
    )?;
    let mut interpreted = unverified.clone();
    interpreted.inputs.extend([
        link("admit-definition", labels),
        link("admit-definition", method),
    ]);
    for (name, all, independent) in [
        ("explicit", false, false),
        ("all", true, false),
        ("independent", false, true),
    ] {
        let alias = if all {
            bundled.to_string()
        } else {
            "entry".into()
        };
        let mut links = vec![link("method", method)];
        if !all {
            links.push(support::named("argument", &alias, bundled));
        }
        if independent {
            links.push(link(
                "plan",
                record(
                    &db,
                    Kind::Plan,
                    json!({}),
                    vec![link("source-input", source)],
                )?,
            ));
        }
        let selection = record(
            &db,
            Kind::Derivation,
            json!({"facts":{"x":["conditional",alias]},"all_arguments":all}),
            links,
        )?;
        interpreted
            .inputs
            .push(support::named("synthesis", name, selection));
    }
    let interpreted = db.document(&interpreted, Id::blob(PUBLIC))?;
    let selection = db.snapshot_id("compare selections", [head.id()?].into())?;
    let (id, verdict) =
        db.assess_and_deposit(selection, &query(claim, interpreted, &[bundled])?)?;
    assert_eq!(
        verdict.argument_evidence[0].conditional_result,
        Some(Standing::Supported)
    );
    assert!(verdict.applicable_notices.contains(&notice));
    for name in ["all", "explicit"] {
        assert_eq!(
            verdict.interpretations[name]
                .issued()
                .map(|s| s.facts["x"].as_str()),
            Some("supported"),
            "{name}"
        );
    }
    assert!(verdict.interpretations["independent"].issued().is_none());
    assert!(db.replay_local_assessment(id)?.matches);
    unverified.inputs.retain(|e| e.role != "compare-selector");
    let unverified = db.document(&unverified, Id::blob(PUBLIC))?;
    let optional = db.snapshot_id("open selector", [head.id()?].into())?;
    for args in [vec![bundled], split] {
        let open = db.assess_and_deposit_report(optional, &query(claim, unverified, &args)?)?;
        assert_eq!(open.coverage_reasons.unresolved_notice, [notice].into());
        assert!(open.receipt.applicable_notices.is_empty());
        let mut q = query(claim, policy, &args)?;
        q.required_notices.push(notice);
        let (receipt_id, receipt) = db.assess_and_deposit(head.id()?, &q)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert!(receipt.applicable_notices.contains(&notice));
        let accepted: Vec<_> = receipt
            .argument_evidence
            .iter()
            .flat_map(|p| &p.reviews)
            .map(|r| r.review)
            .collect();
        assert_eq!(accepted, [reviews[0]]);
        assert!(
            receipt
                .branches
                .iter()
                .any(|b| b.condition() == Some(cells[0])
                    && b.standing() == Some(Standing::Supported))
        );
        assert!(
            receipt
                .branches
                .iter()
                .all(|b| b.condition() != Some(cells[1])
                    || b.standing() == Some(Standing::Unresolved))
        );
        let assessed = db.snapshot("assessed", [head.id()?].into())?;
        sign(&db, receipt_id, SCOPE, "assessor", 4)?;
        let forward = record(
            &db,
            Kind::Argument,
            json!({"method":"delegated","origin":"inferred"}),
            vec![link("claim", claim), link("receipt", receipt_id)],
        )?;
        sign(&db, forward, SCOPE, "data-origin", 7)?;
        let signed = db.snapshot_id("signed reassessment", [assessed.id()?].into())?;
        let (forwarded, carried) =
            db.assess_and_deposit(signed, &query(claim, policy, &[forward])?)?;
        assert_eq!(carried.applicable_notices, receipt.applicable_notices);
        let assessed = db.snapshot("direct and forwarded reassessment", [signed].into())?;
        for receipt_id in [receipt_id, forwarded] {
            db.verify_origin(&assessed, receipt_id, "inferred")?;
            let result = db.replay_assessment(&assessed, receipt_id)?.replayed;
            assert_eq!(result.claim_standing(Some(cells[1]))?, Standing::Unresolved);
            for (feature, admitted) in [(cells[0], true), (reviews[1], false)] {
                let request = serde_json::from_value(
                    json!({"feature_cutoff":head.id()?,"horizon":assessed.id()?,
                "policy":policy,"independent_roles":[],
                "cases":[{"features":[feature],"receipt":receipt_id,"origin":"inferred","condition":cells[0],"partition":"test"}]}),
                )?;
                assert_eq!(
                    db.review_evidence(&request)?.rows[0].rejection.is_none(),
                    admitted
                );
            }
        }
    }
    Ok(())
}

#[test]
fn selecting_a_case_preserves_the_typed_outcome_and_all_attested_origins() -> Result<()> {
    let db = Archive::memory()?;
    let source = db
        .blob(b"two tables of a numerical simulation", Id::blob(PUBLIC))?
        .id;
    let cells = [
        db.blob(b"table A", Id::blob(PUBLIC))?.id,
        db.blob(b"table B", Id::blob(PUBLIC))?.id,
    ];
    let target = support::Reports::numeric(&db, "1", "quantity")?;
    let profile = put(
        &db,
        Kind::Profile,
        "transcription",
        "reviewed-alternatives",
        json!({"predicate":"observed-coordinate","reviewer_role":"archivist","criteria":{"dating":"Check the entry in the corresponding table."}}),
        cells.iter().map(|&id| alternative(id, "pro")).collect(),
    )?;
    let policy = put(
        &db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"keys":{"archivist":[public_key(10)],"data-origin":[public_key(7)],"outcome":[public_key(8)],"assessor":[public_key(4)]}}),
        [vec![link("warrant-profile", profile)], target.grants()].concat(),
    )?;
    let claim = record(
        &db,
        Kind::Claim,
        json!({"predicate":"observed-coordinate"}),
        vec![target.claim()],
    )?;
    let argument = |method, origin, mut edges: Vec<Link>| -> Result<Id> {
        edges.push(link("claim", claim));
        let id = record(
            &db,
            Kind::Argument,
            json!({"method":method,"origin":origin}),
            edges,
        )?;
        sign(&db, id, SCOPE, "data-origin", 7)?;
        Ok(id)
    };
    let mut inputs = vec![link("warrant-profile", profile)];
    for cell in cells {
        let mut doc = review(
            claim,
            profile,
            source,
            "",
            "The entry is present.",
            "The printed table supplies a value.",
        )?;
        doc.inputs.push(link("condition", cell));
        inputs.push(link("review", submit(&db, &doc, 10)?.0));
    }
    let table = argument(METHOD, "simulated", inputs)?;
    let value = |ticks| json!({"position":if ticks==483 {[483,10]}else{[242,5]}});
    let report = |ticks| -> Result<Id> {
        let event = record(
            &db,
            Kind::Occurrence,
            json!({"values":value(ticks)}),
            vec![target.kind()],
        )?;
        sign(&db, event, SCOPE, "outcome", 8)?;
        argument(
            "defined-rule",
            "simulated",
            vec![link("outcome", event), target.method()],
        )
    };
    let first = report(483)?;
    let other = report(484)?;
    let head = db.snapshot_id("review alone", Default::default())?;
    let (review_id, _) = db.assess_and_deposit(head, &query(claim, policy, &[table])?)?;
    sign(&db, review_id, SCOPE, "assessor", 4)?;
    let forwarded_table = argument("delegated", "simulated", vec![link("receipt", review_id)])?;
    for (args, expected, origin_count) in [
        (vec![first, table], json!([value(483)]), 3),
        (vec![first, forwarded_table], json!([value(483)]), 4),
        (
            vec![first, other, forwarded_table],
            json!([value(483), value(484)]),
            5,
        ),
        (
            vec![first, other, table],
            json!([value(483), value(484)]),
            4,
        ),
    ] {
        let head = db.snapshot_id("simulation", Default::default())?;
        let (id, _) = db.assess_and_deposit(head, &query(claim, policy, &args)?)?;
        sign(&db, id, SCOPE, "assessor", 4)?;
        for origin in ["simulated", "observed"] {
            let wrapper = argument("delegated", origin, vec![link("receipt", id)])?;
            let signed = db.snapshot_id("delegation", [head].into())?;
            let (forwarded, _) =
                db.assess_and_deposit(signed, &query(claim, policy, &[wrapper])?)?;
            let assessed = db.snapshot("assessed", [signed].into())?;
            let peer = Archive::memory()?;
            peer.merge_head(&db, assessed.id()?)?;
            let view = peer.head(assessed.id()?)?;
            let origins = peer.verify_origin(&view, forwarded, origin);
            if origin == "observed" {
                assert!(origins.unwrap_err().to_string().contains("declared origin"));
                continue;
            }
            assert_eq!(origins?.len(), origin_count);
            let replay = peer.replay_assessment(&view, forwarded)?;
            assert!(replay.matches);
            let receipt = replay.replayed;
            assert!(receipt.outcomes(Some(source)).is_err());
            for case in cells {
                // Both tables establish that a value was reported, even if the values disagree.
                assert_eq!(receipt.claim_standing(Some(case))?, Standing::Supported);
                let mut observed = receipt
                    .outcomes(Some(case))?
                    .unwrap()
                    .iter()
                    .map(support::values)
                    .collect::<Vec<_>>();
                let mut expected = expected.as_array().unwrap().clone();
                observed.sort_by_key(Value::to_string);
                expected.sort_by_key(Value::to_string);
                assert_eq!(observed, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn competing_stratigraphic_assumptions_cannot_supply_each_others_field_evidence() -> Result<()> {
    let db = Archive::memory()?;
    let subject = "Pit 14";
    let scope = "Floor deposition";
    let rec = scoped(&db, subject, scope);
    let assumption = |text| {
        rec(
            Kind::Claim,
            json!({"predicate":"assumption","proposition":text}),
            vec![],
        )
    };
    let primary = assumption("The fill is primary.")?;
    let disturbed = assumption("The fill is redeposited.")?;
    let claim = rec(
        Kind::Claim,
        json!({"predicate":"sealed-before-floor"}),
        vec![],
    )?;
    let profile = put(
        &db,
        Kind::Profile,
        subject,
        "reviewed-alternatives",
        json!({"predicate":"sealed-before-floor","reviewer_role":"field-reviewer",
            "criteria":{"seal":"A field observation establishes the sealing relationship."}}),
        vec![alternative(primary, "pro"), alternative(disturbed, "pro")],
    )?;
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        "research-policy",
        json!({"source_required_for":["sealed-before-floor"],"keys":{"field-reviewer":[public_key(12)],"assessor":[public_key(4)]}}),
        vec![link("warrant-profile", profile)],
    )?;
    for (citations, grounded) in [
        ([vec![], vec![]], false),
        ([vec![primary], vec![disturbed]], false),
        ([vec![disturbed], vec![primary]], false),
        ([vec![disturbed], vec![primary]], true),
        ([vec![], vec![]], true),
    ] {
        let drawing = if grounded {
            Some(rec(
                Kind::Occurrence,
                json!({"entry":"The floor seals the pit.","locator":"section E"}),
                vec![],
            )?)
        } else {
            None
        };
        let mut inputs = vec![link("claim", claim), link("warrant-profile", profile)];
        let mut reviews = vec![];
        for (condition, sources) in [primary, disturbed].into_iter().zip(&citations) {
            let mut edges = vec![
                link("claim", claim),
                link("warrant-profile", profile),
                link("condition", condition),
            ];
            edges.extend(
                sources
                    .iter()
                    .copied()
                    .chain(drawing)
                    .map(|id| link("source-input", id)),
            );
            let review = rec(
                Kind::Assessment,
                json!({"criterion":"seal","status":"pass",
                "observation":"The floor is continuous.","reason":"The fill lies beneath the floor.",
                "assumptions":[],"limits":"This trench only."}),
                edges,
            )?;
            sign(&db, review, scope, "field-reviewer", 12)?;
            inputs.push(link("review", review));
            reviews.push(review);
        }
        let arg = rec(Kind::Argument, json!({"method":METHOD}), inputs)?;
        let cut = db.snapshot("stratigraphic reviews", Default::default())?;
        let q = query(claim, policy, &[arg])?;
        let (receipt, r) = db.assess_and_deposit(cut.id()?, &q)?;
        let expected = if grounded {
            Standing::Supported
        } else {
            Standing::Unresolved
        };
        assert!(r.horizon_complete);
        assert_eq!(r.result, Some(expected));
        assert_eq!(r.branches.len(), 2);
        assert!(r.branches.iter().all(|b| b.standing() == Some(expected)));
        assert_eq!(
            r.argument_evidence[0]
                .sources
                .iter()
                .map(|c| c.source)
                .collect::<std::collections::BTreeSet<_>>(),
            drawing.into_iter().collect()
        );

        if !grounded && citations == [vec![disturbed], vec![primary]] {
            // The previous evaluator recorded the sibling conditions as signed source witnesses.
            let head = db.snapshot("recorded verdict", [cut.id()?].into())?;
            let mut old = db.read(&head, receipt, "read")?;
            let mut historical = json!(r);
            historical["argument_evidence"][0]["sources"] = json!([
                {"record":reviews[0],"source":disturbed},
                {"record":reviews[1],"source":primary},
            ]);
            for branch in historical["branches"].as_array_mut().unwrap() {
                branch["result"] = json!("supported");
            }
            historical["argument_evidence"][0]["result"] = json!("supported");
            historical["result"] = json!("supported");
            old.fields.insert("original_transcript".into(), historical);
            old.fields.insert("result".into(), json!("supported"));
            support::bind_witnesses(&mut old)?;
            let signed = db.document(&old, Id::blob(PUBLIC))?;
            sign(&db, signed, scope, "assessor", 4)?;
            let forwarded = rec(
                Kind::Argument,
                json!({"method":"delegated"}),
                vec![link("claim", claim), link("receipt", signed)],
            )?;
            let later = db.snapshot("historical review shared", [head.id()?].into())?;
            let peer = Archive::memory()?;
            peer.merge_head(&db, later.id()?)?;
            assert!(!peer.replay_assessment(&later, signed)?.matches);
            let received = assess(&peer, &later, &query(claim, policy, &[forwarded])?)?;
            assert_eq!(received.result, Some(Standing::Unresolved));
            assert!(
                received
                    .obligations()
                    .iter()
                    .any(|s| s.contains("source witness"))
            );
        }
        let peer = Archive::memory()?;
        peer.merge_head(&db, cut.id()?)?;
        assert_eq!(peer.assess_and_deposit(cut.id()?, &q)?, (receipt, r));
    }
    Ok(())
}

#[test]
fn one_review_case_is_also_bounded_by_the_argument_budget() -> Result<()> {
    let db = Archive::memory()?;
    let entries = (0..33)
        .map(|i| (format!("criterion-{i}"), json!("Check entry.")))
        .collect::<serde_json::Map<_, _>>();
    let profile = profile(&db, "pro", json!(entries))?;
    let source = db.blob(b"ledger", Id::blob(PUBLIC))?.id;
    let claim = attribution(&db)?;
    let arg = argument(&db, claim, profile, &[])?;
    let mut q = query(claim, policy(&db, &[profile], source)?, &[arg])?;
    let head = db.snapshot_id("before", Default::default())?;
    for budget in [33, 32] {
        q.budget = budget;
        let result = db.assess_and_deposit_report(head, &q)?;
        assert!(result.receipt.horizon_complete);
        assert!(db.replay_local_assessment(result.id)?.matches);
        let work = result
            .receipt
            .open_tasks
            .keys()
            .filter(|k| k.code == "review-criterion")
            .count();
        if budget == 33 {
            assert_eq!(work, 33);
        } else {
            assert_eq!(json!(result.coverage_reasons), json!({"step_budget":[arg]}));
            assert_eq!(work, 0);
        }
    }
    Ok(())
}
