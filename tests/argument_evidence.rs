pub mod support;
use crate::support::fixture::{public_key, put, query, sign};
use anyhow::Result;
use naome_protocol::{
    evaluation::{SourceUse, Standing, WarrantBasis},
    profile::{Kind, Link, PUBLIC, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
use support::Cells;

const SCOPE: &str = "bridge opening";
const PREDICATE: &str = "score-concert";

fn record(db: &Archive, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
    put(db, kind, "source archive", SCOPE, fields, links)
}

fn opening_date(db: &Archive) -> Result<Id> {
    record(db, Kind::Claim, json!({"predicate":"opening-date"}), vec![])
}

fn policy(db: &Archive, required_for: Value, source: Id, predicate: &str) -> Result<Id> {
    let key = public_key(19);
    put(
        db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"keys":{"archivist":[key],"assessor":[key]},
            "source_required_for":required_for,
            "input_correction_keys":{SCOPE:{(source.to_string()):[key]}},
            "rules":{"date":{"predicate":predicate,"polarity":"pro","role":"archivist",
                "scientific":["date","corroboration"],"required":["date"],"exemptions":{}}}
        }),
        Cells::new(db)?.grants().to_vec(),
    )
}

fn check(db: &Archive, target: Id, test: &str, citations: &[Link]) -> Result<Id> {
    let mut links = vec![link("claim", target)];
    links.extend_from_slice(citations);
    let id = record(
        db,
        Kind::Assessment,
        json!({"rule":"date","test":test,"status":"pass"}),
        links,
    )?;
    sign(db, id, SCOPE, "archivist", 19)?;
    Ok(id)
}

fn signed_argument(db: &Archive, target: Id, tests: &[Id], extra: &[Link]) -> Result<Id> {
    let mut links = vec![link("claim", target)];
    links.extend(tests.iter().map(|id| link("test", *id)));
    links.extend_from_slice(extra);
    record(
        db,
        Kind::Argument,
        json!({"method":"signed-tests","rule":"date"}),
        links,
    )
}

fn delegate(db: &Archive, target: Id, receipt: Id) -> Result<Id> {
    sign(db, receipt, SCOPE, "assessor", 19)?;
    record(
        db,
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", target), link("receipt", receipt)],
    )
}

#[test]
fn signed_rules_reject_duplicate_members_before_they_can_supply_a_warrant() -> Result<()> {
    let db = Archive::memory()?;
    let target = opening_date(&db)?;
    let source = db.blob(b"original", Id::blob(PUBLIC))?.id;
    let test = check(&db, target, "date", &[link("source-input", source)])?;
    let arg = signed_argument(&db, target, &[test], &[])?;
    let policy = policy(&db, json!(["opening-date"]), source, "opening-date")?;
    let cut = db.snapshot("original", Default::default())?;
    support::assert_standing(
        &db,
        &cut,
        &query(target, policy, &[arg])?,
        Standing::Supported,
    )?;
    let original = db.read(&cut, policy, "read")?;
    let mut capitalized = original.clone();
    capitalized.fields.get_mut("keys").unwrap()["archivist"][0] =
        json!(public_key(19).to_ascii_uppercase());
    let grant = db.document(&capitalized, Id::blob(PUBLIC))?;
    let head = db.snapshot_id("noncanonical policy", Default::default())?;
    let (_, receipt) = db.assess_and_deposit(head, &query(target, grant, &[arg])?)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(receipt.checks.iter().any(|c| c.basis == "invalid keys"));
    for (field, path, diagnostic) in [
        ("rules", "/date/required", "invalid rules"),
        ("rules", "/date/scientific", "invalid rules"),
        ("keys", "/archivist", "invalid keys"),
        ("source_required_for", "", "invalid source_required_for"),
        (
            "input_correction_keys",
            &format!("/{SCOPE}/{source}"),
            "invalid input_correction_keys",
        ),
    ] {
        let mut malformed = original.clone();
        let entries = malformed
            .fields
            .get_mut(field)
            .unwrap()
            .pointer_mut(path)
            .unwrap()
            .as_array_mut()
            .unwrap();
        entries.push(entries[0].clone());
        let grant = db.document(&malformed, Id::blob(PUBLIC))?;
        let head = db.snapshot_id("duplicates", Default::default())?;
        let (id, receipt) = db.assess_and_deposit(head, &query(target, grant, &[arg])?)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved), "{field}{path}");
        assert!(
            receipt.checks.iter().any(|c| c.basis == diagnostic),
            "{field}{path} {receipt:?}"
        );
        assert!(db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn signed_native_links_must_match_the_recorded_query_and_evidence() -> Result<()> {
    use naome_protocol::evaluation::{AssessmentStatus, assess};
    let db = Archive::memory()?;
    let question = record(&db, Kind::Question, json!({}), vec![])?;
    let claim = record(
        &db,
        Kind::Claim,
        json!({"predicate":"opening-date"}),
        vec![link("question", question)],
    )?;
    let source = db.blob(b"original", Id::blob(PUBLIC))?.id;
    let test = check(&db, claim, "date", &[link("source-input", source)])?;
    let arg = signed_argument(&db, claim, &[test], &[])?;
    let policy = policy(&db, json!([]), source, "opening-date")?;
    let head = db.snapshot_id("historical", Default::default())?;
    let (issued, _) = db.assess_and_deposit(head, &query(claim, policy, &[arg])?)?;
    let original = db.read(&db.snapshot("issued", [head].into())?, issued, "read")?;
    let mut cases = vec![];
    for change in [
        "none",
        "annotation",
        "swapped",
        "extra-witness",
        "tasks",
        "argument",
        "qualified",
        "dependency",
        "source-witness",
        "query",
    ] {
        let mut d = original.clone();
        match change {
            "none" => {}
            "annotation" => d.inputs.push(link("supporting-map", source)),
            "swapped" => d.inputs.swap(0, 1),
            "extra-witness" => {
                d.inputs
                    .push(support::named("source-witness", &source.to_string(), arg))
            }
            "tasks" => {
                d.fields.insert("carried_open_tasks".into(), json!([]));
            }
            "argument" => d.inputs.push(Link {
                qualifier: "again".into(),
                ..link("argument", arg)
            }),
            "qualified" => d.inputs[1].qualifier = "other".into(),
            "query" => {
                d.fields
                    .get_mut("original_query")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove("current_at")
                    .unwrap();
            }
            role => {
                let n = d.inputs.len();
                d.inputs.retain(|e| e.role != role);
                assert!(d.inputs.len() < n);
            }
        }
        let id = db.document(&d, Id::blob(PUBLIC))?;
        cases.push((change, id, delegate(&db, claim, id)?));
    }
    let cut = db.snapshot_id("received", [head].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&db, cut)?;
    let view = peer.head(cut)?;
    let reports = peer.question_view(&view, question, 1000)?;
    for (change, id, delegated) in cases {
        assert_eq!(
            peer.replay_assessment(&view, id)?.matches,
            change == "none",
            "{change}"
        );
        let forwarded = assess(&peer, &view, &query(claim, policy, &[delegated])?)?;
        let status = reports
            .records
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .assessment_status;
        let (expected, kind) = match change {
            "none" | "annotation" => (Standing::Supported, AssessmentStatus::Native),
            _ => (Standing::Unresolved, AssessmentStatus::InvalidNative),
        };
        assert_eq!(forwarded.result, Some(expected), "{change}");
        assert_eq!(status, Some(kind), "{change}");
    }
    Ok(())
}

#[test]
fn repeated_observations_share_inputs_but_not_policy_authority() -> Result<()> {
    let db = Archive::memory()?;
    let read = json!({"op":"observe", "test":"all", "role":"entry", "field":"active","value":true});
    let rule = crate::support::fixture::evidence_rule(
        &db,
        "open",
        json!([read, read, {"op":"and","left":0,"right":1}]),
    )?;
    let input = record(&db, Kind::Occurrence, json!({"active":true}), vec![])?;
    let pins = [link("science-rule", rule), link("entry", input)];
    let claim = record(&db, Kind::Claim, json!({"predicate":"open"}), pins.to_vec())?;
    let argument = record(
        &db,
        Kind::Argument,
        json!({"method":"defined-rule"}),
        [vec![link("claim", claim)], pins.to_vec()].concat(),
    )?;
    let mut baseline = None;
    for fields in [
        json!({}),
        json!({"rules":false, "keys":{"unused":[public_key(1),public_key(1)]}}),
    ] {
        let policy = put(
            &db,
            Kind::Policy,
            "recipient",
            "research-policy",
            fields,
            vec![link("admit-definition", rule)],
        )?;
        let head = db.snapshot_id("rule", Default::default())?;
        let (id, receipt) = db.assess_and_deposit(head, &query(claim, policy, &[argument])?)?;
        assert_eq!(receipt.result, Some(Standing::Supported), "{receipt:?}");
        assert!(db.replay_local_assessment(id)?.matches);
        if let Some(expected) = &baseline {
            assert_eq!(expected, &receipt.branches);
        }
        baseline = Some(receipt.branches);
    }
    Ok(())
}

#[test]
fn unregistered_methods_remain_recordable_and_do_not_gain_a_native_warrant() -> Result<()> {
    let db = Archive::memory()?;
    let claim = opening_date(&db)?;
    let policy = put(
        &db,
        Kind::Policy,
        "recipient",
        "research-policy",
        json!({"keys":{}}),
        vec![],
    )?;
    for (fields, name, reason) in [
        (json!({}), None, "missing method"),
        (json!({"method":42}), None, "invalid method"),
        (
            json!({"method":"Signed-Tests"}),
            Some("Signed-Tests"),
            "unknown predicate or scientific evaluator",
        ),
    ] {
        let argument = record(&db, Kind::Argument, fields, vec![link("claim", claim)])?;
        let head = db.snapshot_id("declared method", Default::default())?;
        let (receipt, result) = db.assess_and_deposit(head, &query(claim, policy, &[argument])?)?;
        assert_eq!(result.result, Some(Standing::Unresolved));
        let evidence = &result.argument_evidence[0];
        assert_eq!(evidence.method.as_deref(), name);
        assert_eq!(evidence.basis, None);
        assert!(
            result.checks[evidence.checks.clone()]
                .iter()
                .any(|check| check.test == "argument warrant" && check.basis == reason)
        );
        assert!(db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn a_correction_reopens_the_claim_when_a_citation_is_mandatory() -> Result<()> {
    let db = Archive::memory()?;
    let source = db.blob(b"date,event\nJune,opening\n", Id::blob(PUBLIC))?.id;
    let target = opening_date(&db)?;
    let strict = policy(&db, json!(["opening-date"]), source, "opening-date")?;
    let optional = policy(&db, json!(["another-predicate"]), source, "opening-date")?;
    let malformed = policy(&db, json!({"opening-date":true}), source, "opening-date")?;
    let cells = Cells::new(&db)?;
    let extent = cells.row(0);
    let mut citation = link("source-input", source);
    citation.qualifier = extent.to_string();
    let citations = [citation.clone(), cells.pin()];
    let sourced = check(&db, target, "date", &citations)?;
    let bare = check(&db, target, "date", &[])?;
    let corroboration = check(&db, target, "corroboration", &citations)?;
    let grounded = signed_argument(&db, target, &[sourced], &[])?;
    // A citation added outside the signed judgement cannot change what the signer relied on.
    let ungrounded = signed_argument(&db, target, &[bare], std::slice::from_ref(&citation))?;
    let mixed = signed_argument(&db, target, &[bare, corroboration], &[])?;
    let before = db.snapshot_id("before", Default::default())?;
    let assess =
        |head, policy, args: &[Id]| db.assess_and_deposit(head, &query(target, policy, args)?);
    let (_, combined) = assess(before, strict, &[ungrounded, grounded])?;
    assert_eq!(combined.result, Some(Standing::Supported));
    let [first, second] = combined.argument_evidence.as_slice() else {
        panic!("expected two argument receipts")
    };
    assert_eq!(first.result, Some(Standing::Unresolved));
    assert!(first.source_required && first.sources.is_empty());
    assert_eq!(second.basis, Some(WarrantBasis::Attested));
    assert_eq!(
        second.sources,
        [SourceUse {
            record: sourced,
            source
        }]
        .into()
    );
    assert_eq!(first.checks.end, second.checks.start);
    assert_eq!(second.result, Some(Standing::Supported));
    assert!(!assess(before, malformed, &[grounded])?.1.horizon_complete);
    assert_eq!(
        assess(before, strict, &[mixed])?.1.result,
        Some(Standing::Unresolved)
    );
    let (bare_receipt, _) = assess(before, optional, &[mixed])?;
    let (sourced_receipt, _) = assess(before, strict, &[grounded])?;
    let bare_delegation = delegate(&db, target, bare_receipt)?;
    let sourced_delegation = delegate(&db, target, sourced_receipt)?;
    let signed_head = db.snapshot_id("signed receipts", [before].into())?;
    let (_, reused) = assess(signed_head, strict, &[sourced_delegation, bare_delegation])?;
    assert_eq!(
        reused.argument_evidence[0].basis,
        Some(WarrantBasis::Delegated)
    );
    assert_eq!(reused.argument_evidence[0].sources, second.sources);
    assert_eq!(
        reused.argument_evidence[0].result,
        Some(Standing::Supported)
    );
    assert_eq!(
        reused.argument_evidence[1].result,
        Some(Standing::Unresolved)
    );
    assert_eq!(
        assess(signed_head, optional, &[bare_delegation])?.1.result,
        Some(Standing::Supported)
    );

    let revised = db.blob(b"date,event\nJuly,opening\n", Id::blob(PUBLIC))?.id;
    let notice = record(
        &db,
        Kind::Notice,
        json!({"action":"correct-input","coverage":extent,"reason":"The month was transcribed incorrectly."}),
        vec![
            link("source-version", source),
            link("evidence", revised),
            cells.pin(),
        ],
    )?;
    sign(&db, notice, SCOPE, "input-correction", 19)?;
    let after = db.snapshot_id("corrected", [signed_head].into())?;
    // The bare assertion with no citation at all remains independent of this correction.
    // Use it in a new query beside the now corrected source-grounded assertion.
    let plain = signed_argument(&db, target, &[bare], &[])?;
    let head = db.snapshot_id("all arguments", [after].into())?;
    let args = [grounded, plain, sourced_delegation];
    assert_eq!(
        assess(head, strict, &args)?.1.result,
        Some(Standing::Unresolved)
    );
    assert_eq!(
        assess(head, optional, &args)?.1.result,
        Some(Standing::Supported)
    );
    assert!(db.replay_local_assessment(sourced_receipt)?.matches);
    Ok(())
}

#[test]
fn a_claim_cannot_supply_its_own_source() -> Result<()> {
    let db = Archive::memory()?;
    let target = opening_date(&db)?;
    let strict = policy(&db, json!(["opening-date"]), target, "opening-date")?;
    let test = check(&db, target, "date", &[link("source-input", target)])?;
    let arg = signed_argument(&db, target, &[test], &[])?;
    let query = query(target, strict, &[arg])?;
    let head = db.snapshot_id("mapped claim and signed judgement", Default::default())?;
    let (_, receipt) = db.assess_and_deposit(head, &query)?;
    assert!(receipt.horizon_complete);
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(receipt.argument_evidence[0].sources.is_empty());
    Ok(())
}

#[test]
fn score_only_is_independent_of_the_predicate_name() -> Result<()> {
    let db = Archive::memory()?;
    let evidence = db.blob(b"source text", Id::blob(PUBLIC))?.id;
    for (predicate, expected) in [
        (PREDICATE, Some(Standing::Supported)),
        ("score-above-local", Some(Standing::Supported)),
        ("score-above", Some(Standing::Supported)),
        ("score-within", Some(Standing::Supported)),
        ("forecast-window", None),
        ("score-above", None),
        ("score-within", None),
    ] {
        let mut fields = json!({"predicate":predicate});
        if expected.is_none() {
            fields["score_only"] = json!(true);
        }
        let target = record(&db, Kind::Claim, fields, vec![])?;
        let p = policy(&db, json!([predicate]), evidence, predicate)?;
        let test = check(&db, target, "date", &[link("source-input", evidence)])?;
        let arg = signed_argument(&db, target, &[test], &[])?;
        let head = db.snapshot_id(predicate, Default::default())?;
        let (id, receipt) = db.assess_and_deposit(head, &query(target, p, &[arg])?)?;
        assert!(receipt.horizon_complete);
        assert_eq!(receipt.result, expected, "{predicate}");
        assert_eq!(receipt.argument_evidence[0].result, expected);
        assert!(db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn receipt_branches_preserve_explicit_target_attribution_and_reject_mixed_warrants() -> Result<()> {
    use naome_protocol::evaluation::ReceiptBranch;
    let condition = Id::blob(b"field evidence");
    let delegated = json!({"condition":condition, "result":"supported", "conditional_result":null});
    let target = json!({"occurrence":Id::record(b"observed"),"values":{"p":{"type":"number","value":[1,2],"quantity":Id::record(b"measure")}}});
    let mut cases = vec![
        delegated.clone(),
        json!({"report":target}),
        json!({"report":target,"condition":condition}),
        json!({"mapping":"exact","limits":[{"upper":9,"lower":1}]}),
    ];
    for values in [json!(null), json!([]), json!([target])] {
        let mut branch = delegated.clone();
        branch["reports"] = values;
        cases.push(branch);
    }
    for mut source in cases {
        let typed: ReceiptBranch = serde_json::from_value(source.clone())?;
        // The reference bytes use sorted keys even when the caller preserves insertion order.
        source.sort_all_objects();
        assert_eq!(serde_json::to_vec(&typed)?, serde_json::to_vec(&source)?);
    }
    for malformed in [
        json!({"condition":condition, "result":"supported", "score":"pass"}),
        json!({"condition":condition, "result":"supported", "training_targets":[]}),
        json!({"training_target":{"kind":"quantity","unit":"mm","scale":0,"ticks":1}}),
        json!({"report":false}),
        json!({"result":"supported","condition":condition,"reports":[target]}),
        json!({"reports":[]}),
        json!({"training_target":false}),
    ] {
        assert!(serde_json::from_value::<ReceiptBranch>(malformed).is_err());
    }
    Ok(())
}
