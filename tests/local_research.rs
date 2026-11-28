#![cfg(feature = "cli")]

use anyhow::{Result, ensure};
use naome_protocol::{
    evaluation::{assess, default_byte_limit, deposit_receipt},
    fixture,
    profile::{Document, Kind, PUBLIC, READ_ONLY, link},
    store::Archive,
    wire::{Format, Id},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn invoke(archive: &Path, cwd: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(cwd)
        .env("NAO_ARCHIVE", archive)
        .env_remove("NAOME_SEARCH_MODEL")
        .args(args)
        .output()?)
}

fn run(archive: &Path, cwd: &Path, args: &[&str]) -> Result<Value> {
    let output = invoke(archive, cwd, args)?;
    ensure!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn identifier(value: &Value) -> &str {
    value.as_str().expect("expected serialized identifier")
}

#[test]
fn one_archive_reports_pending_work_and_continues_the_full_snapshot() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.sqlite");
    let other = root.join("second session");
    fs::create_dir(&other)?;
    assert_eq!(run(&archive, root, &["status"])?["archive"], Value::Null);
    assert!(!archive.exists());

    fs::write(root.join("reading.txt"), "original signal")?;
    let original = run(&archive, root, &["capture", "reading.txt", "text/plain"])?;
    let first = run(&archive, root, &["snapshot", "research"])?;
    fs::write(other.join("reading.txt"), "revised measurement")?;
    let revised = run(&archive, &other, &["capture", "reading.txt", "text/plain"])?;
    assert!(!other.join("evidence.sqlite").exists());
    let before = fs::read(&archive)?;
    let status = run(&archive, &other, &["status"])?;
    assert_eq!(
        Path::new(identifier(&status["path"])).canonicalize()?,
        archive.canonicalize()?
    );
    assert_eq!(status["archive"]["search_head"], first);
    assert_eq!(status["archive"]["pending_objects"], 2);
    assert_eq!(fs::read(&archive)?, before);

    let selected = run(
        &archive,
        &other,
        &["snapshot", "research", "--root", identifier(&revised)],
    )?;
    assert_eq!(run(&archive, &other, &["search-head"])?, first);
    assert_eq!(
        run(
            &archive,
            &other,
            &[
                "find",
                identifier(&original),
                "--head",
                identifier(&selected)
            ]
        )?["hits"],
        json!([])
    );
    let next = run(&archive, &other, &["snapshot", "--continue"])?;
    assert_ne!(next, first);
    assert_eq!(
        run(&archive, &other, &["find", identifier(&revised)])?["hits"][0]["id"],
        revised
    );
    assert_eq!(
        run(&archive, &other, &["status"])?["archive"]["pending_objects"],
        0
    );
    let store = Archive::open_for_read(&archive)?;
    assert_eq!(
        store.custody_head(identifier(&next).parse()?)?.parent,
        Some(identifier(&first).parse()?)
    );
    let explicit = run(&archive, root, &["--db", "other.sqlite", "status"])?;
    let explicit_path = Path::new(identifier(&explicit["path"]));
    assert_eq!(
        explicit_path.parent().unwrap().canonicalize()?,
        root.canonicalize()?
    );
    assert_eq!(explicit_path.file_name().unwrap(), "other.sqlite");
    assert_eq!(explicit["archive"], Value::Null);

    fs::write(root.join("field.txt"), "independent field observation")?;
    run(
        &archive,
        root,
        &["custody", "append", "field-lab", "--file", "field.txt"],
    )?;
    assert_eq!(
        run(&archive, root, &["status"])?["archive"]["full_snapshot"]["id"],
        next
    );
    let continued = run(&archive, root, &["snapshot", "--continue"])?;
    assert_eq!(
        store.custody_head(identifier(&continued).parse()?)?.parent,
        Some(identifier(&next).parse()?)
    );

    run(&archive, root, &["snapshot", "other research"])?;
    let before = fs::read(&archive)?;
    let ambiguous = invoke(&archive, root, &["snapshot", "--continue"])?;
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("exactly one full local tip"));
    assert_eq!(fs::read(&archive)?, before);
    assert_eq!(
        run(&archive, root, &["snapshot", "research", "--continue"])?,
        continued
    );
    run(
        &archive,
        root,
        &["custody", "append", "research", "--file", "field.txt"],
    )?;
    let competing = invoke(&archive, root, &["snapshot", "research", "--continue"])?;
    assert!(!competing.status.success());
    assert!(String::from_utf8_lossy(&competing.stderr).contains("exactly one full local tip"));
    assert!(!invoke(&archive, root, &["snapshot"])?.status.success());
    Ok(())
}

fn document(root: &Path, archive: &Path, value: Value) -> Result<Value> {
    fs::write(root.join("record.json"), serde_json::to_vec(&value)?)?;
    run(archive, root, &["put", "record.json"])
}

#[test]
fn verified_page_import_keeps_question_links_at_the_same_budget() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let sender = root.join("sender.sqlite");
    let receiver = root.join("receiver.sqlite");
    let archive = Archive::open(&sender)?;
    let deposit = |kind, fields, edges| {
        archive.document(
            &Document::new(kind, "synthetic notebook", "finite sets", fields, edges)?,
            Format::A,
            Id::blob(PUBLIC),
        )
    };
    let question = deposit(
        Kind::Question,
        json!({"statement":"Which element is least?"}),
        vec![],
    )?;
    let plan = deposit(
        Kind::Plan,
        json!({"title":"Sort the items"}),
        vec![link("question", question)],
    )?;
    for index in 0..48 {
        deposit(
            Kind::Question,
            json!({"statement":format!("Independent experiment {index}")}),
            vec![],
        )?;
    }
    let head = archive
        .snapshot_id("notebook", Default::default())?
        .to_string();
    drop(archive);

    let question = question.to_string();
    let args = ["question", &question, "--head", &head, "--budget", "2"];
    let expected = run(&sender, root, &args)?;
    assert_eq!(expected["limited_coverage"], false);
    assert!(
        expected["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == json!(plan))
    );

    let mut cursor = None;
    let mut supplied = 0;
    for index in 0..16 {
        let file = format!("part-{index}.json");
        let mut export = vec!["export", &head, &file, "--paged", "--limit", "8"];
        if let Some(cursor) = &cursor {
            export.extend(["--after", identifier(cursor)]);
        }
        let sent = run(&sender, root, &export)?;
        if index == 0 {
            let unpinned = invoke(&receiver, root, &["import", &file, "--paged"])?;
            assert!(!unpinned.status.success());
            assert!(String::from_utf8_lossy(&unpinned.stderr).contains("--expected-head"));
            let wrong = Id::blob(b"another snapshot").to_string();
            let substituted = invoke(
                &receiver,
                root,
                &["import", &file, "--paged", "--expected-head", &wrong],
            )?;
            assert!(!substituted.status.success());
            assert!(!receiver.exists());
        }
        let received = run(
            &receiver,
            root,
            &["import", &file, "--paged", "--expected-head", &head],
        )?;
        assert_eq!(sent, received);
        if index == 1 {
            let resumed = run(
                &receiver,
                root,
                &["import", "part-0.json", "--paged", "--expected-head", &head],
            )?;
            assert_eq!(resumed["continuation"], received["continuation"]);
        }
        supplied += received["packets"].as_u64().unwrap();
        let before = fs::read(&receiver)?;
        let status = run(&receiver, root, &["import-status", &head])?;
        assert_eq!(fs::read(&receiver)?, before);
        assert_eq!(status["head"], head);
        let checkpoint = &status["sessions"][0];
        assert_eq!(checkpoint["verified"], true);
        assert_eq!(checkpoint["examined"], supplied);
        assert_eq!(checkpoint["supplied"], supplied);
        assert_eq!(checkpoint["omitted"], 0);
        assert_eq!(checkpoint["complete"], received["complete"]);
        if received["complete"] == true {
            assert_eq!(run(&receiver, root, &args)?, expected);
            return Ok(());
        }
        assert!(!invoke(&receiver, root, &args)?.status.success());
        assert_eq!(checkpoint["cursor"], received["continuation"]);
        cursor = Some(received["continuation"].clone());
    }
    anyhow::bail!("verified transfer did not complete")
}

#[test]
fn linked_capture_recovers_a_question_and_its_declared_evidence() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.sqlite");
    let put = |kind, fields, inputs| {
        document(
            root,
            &archive,
            json!({
                "kind":kind,"subject":"finite sets","scope":"ordinal study","fields":fields,"inputs":inputs
            }),
        )
    };
    let question = put(
        "question",
        json!({"statement":"Does the finite set have a least member?"}),
        json!([]),
    )?;
    let other_question = put(
        "question",
        json!({"statement":"What is the greatest member?"}),
        json!([]),
    )?;
    let derivation = put(
        "derivation",
        json!({"kernel":"nat-order-zero-v1","steps":["member-zero","zero-le-every-nat","least-intro"]}),
        json!([]),
    )?;
    let claim = put(
        "claim",
        json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero"}),
        json!([{"role":"question","target":question}]),
    )?;
    let other_claim = put(
        "claim",
        json!({"predicate":"greatest-element"}),
        json!([{"role":"question","target":other_question}]),
    )?;
    let add_argument = |target: &Value| {
        put(
            "argument",
            json!({"method":"least-zero"}),
            json!([{"role":"claim","target":target},{"role":"proof","target":derivation}]),
        )
    };
    let argument = add_argument(&claim)?;
    let unrelated = add_argument(&other_claim)?;

    fs::write(root.join("evidence.txt"), "Retained scratch work")?;
    let plain = run(&archive, root, &["capture", "evidence.txt", "text/plain"])?;
    let linked = run(
        &archive,
        root,
        &[
            "capture",
            "evidence.txt",
            "text/plain",
            "--for",
            identifier(&derivation),
            "--note",
            "Independent derivation notes",
        ],
    )?;
    assert_eq!(linked["descriptor"], plain);
    assert_ne!(linked["occurrence"], plain);
    let policy = document(
        root,
        &archive,
        json!({"kind":"policy","subject":"local evaluator","scope":"research-policy-1","fields":{"keys":{}}}),
    )?;
    let first = run(&archive, root, &["snapshot", "research"])?;
    fs::write(
        root.join("query.json"),
        serde_json::to_vec(
            &json!({"target":claim,"arguments":[argument],"policy":policy,"budget":100}),
        )?,
    )?;
    let assessment = run(
        &archive,
        root,
        &["assess", identifier(&first), "query.json"],
    )?;
    let receipt = identifier(&assessment["id"]);
    let before = fs::read(&archive)?;
    assert_eq!(run(&archive, root, &["replay", receipt])?["matches"], true);
    assert!(
        !invoke(
            &archive,
            root,
            &["replay", receipt, "--head", identifier(&first)]
        )?
        .status
        .success()
    );
    assert_eq!(fs::read(&archive)?, before);
    let head = run(&archive, root, &["snapshot", "research", "--continue"])?;

    let question_args = ["question", identifier(&question), "--budget", "16"];
    let overview = run(&archive, root, &question_args)?;
    assert_eq!(overview["head"], head);
    assert_eq!(overview["limited_coverage"], false);
    let records = overview["records"].as_array().unwrap();
    let record = |id: &Value| records.iter().find(|record| &record["id"] == id);
    assert_eq!(
        record(&assessment["id"]).unwrap()["reported_standing"],
        "supported"
    );
    assert_eq!(
        record(&linked["occurrence"]).unwrap()["text"],
        "Independent derivation notes"
    );
    assert!(record(&plain).is_some());
    assert!(record(&other_question).is_none() && record(&unrelated).is_none());
    let limited = run(
        &archive,
        root,
        &["question", identifier(&question), "--budget", "1"],
    )?;
    assert_eq!(limited["limited_coverage"], true);
    assert!(limited["unscanned_records_from"].is_null());

    let store = Archive::open(&archive)?;
    for index in 0..128 {
        store.document(
            &Document::new(
                Kind::Question,
                "unrelated",
                "separate study",
                json!({"statement":format!("Independent question {index}")}),
                vec![],
            )?,
            Format::A,
            Id::blob(PUBLIC),
        )?;
    }
    drop(store);
    let expanded = run(&archive, root, &["snapshot", "--continue"])?;
    let expanded_overview = run(&archive, root, &question_args)?;
    assert_eq!(expanded_overview["head"], expanded);
    assert_eq!(expanded_overview["records"], overview["records"]);
    assert_eq!(expanded_overview["limited_coverage"], false);

    let migration = run(
        &archive,
        root,
        &[
            "--format",
            "b",
            "migrate",
            identifier(&expanded),
            "test lab",
        ],
    )?;
    assert!(migration["mapping"].is_string());
    run(&archive, root, &["snapshot", "--continue"])?;
    let limited = run(&archive, root, &question_args)?;
    assert_eq!(limited["limited_coverage"], true);
    assert!(limited["unscanned_records_from"].is_string());
    assert_eq!(limited["records"], overview["records"]);
    let fallback = run(&archive, root, &["question", identifier(&question)])?;
    assert_eq!(fallback["records"], overview["records"]);
    assert_eq!(fallback["limited_coverage"], false);

    fs::write(root.join("failed.txt"), "Do not deposit this file")?;
    let before = fs::read(&archive)?;
    assert!(
        !invoke(
            &archive,
            root,
            &[
                "capture",
                "failed.txt",
                "text/plain",
                "--for",
                identifier(&claim)
            ]
        )?
        .status
        .success()
    );
    assert_eq!(fs::read(&archive)?, before);
    Ok(())
}

#[test]
fn capture_keeps_a_public_payloads_link_to_read_only_research_read_only() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let question = archive
        .document(
            &Document::new(
                Kind::Question,
                "local observation",
                "research",
                json!({}),
                vec![],
            )?,
            Format::A,
            Id::blob(READ_ONLY),
        )?
        .to_string();
    drop(archive);
    fs::write(
        root.join("reading.txt"),
        "Public reading used in a read-only study",
    )?;
    let plain = run(&path, root, &["capture", "reading.txt", "text/plain"])?;
    let public = Id::blob(PUBLIC).to_string();
    let capture_args = [
        "capture",
        "reading.txt",
        "text/plain",
        "--for",
        &question,
        "--access",
        &public,
    ];
    let linked = run(&path, root, &capture_args)?;
    assert_eq!(linked["descriptor"], plain);
    assert_eq!(run(&path, root, &capture_args)?, linked);
    let head = run(&path, root, &["snapshot", "research"])?;
    let show = ["show", identifier(&head), identifier(&linked["occurrence"])];
    assert_eq!(run(&path, root, &show)?["kind"], "occurrence");
    assert!(
        !invoke(
            &path,
            root,
            &[show[0], show[1], show[2], "--purpose", "train"]
        )?
        .status
        .success()
    );
    assert_eq!(
        run(
            &path,
            root,
            &[
                "show",
                identifier(&head),
                identifier(&plain),
                "--purpose",
                "train"
            ]
        )?["kind"],
        "descriptor"
    );
    Ok(())
}

#[test]
fn replay_uses_the_saved_evaluator_and_reassessment_records_changed_standing() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path: PathBuf = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let unrelated = archive.blob(b"unrelated observation", Id::blob(PUBLIC))?;
    let case = fixture::seed(&archive, Format::A)?;
    fixture::notice(&archive, Format::A, case.calibration, 80, 1)?;
    let corrected = archive.snapshot_id("local review", [case.published].into())?;
    let corrected = corrected.to_string();
    let receipt = case.receipts[2].to_string();
    drop(archive);

    let before = fs::read(&path)?;
    let replay = run(&path, root, &["replay", &receipt, "--head", &corrected])?;
    assert_eq!(replay["matches"], true);
    assert_eq!(replay["head"], json!(case.s0));
    assert_eq!(replay["replayed"]["result"], "supported");
    assert_eq!(fs::read(&path)?, before);

    let changed = run(&path, root, &["reassess", &receipt, "--head", &corrected])?;
    assert_eq!(changed["previous_standing"], "supported");
    assert_eq!(changed["receipt"]["result"], "refuted");
    assert_eq!(changed["head"], corrected);
    assert_ne!(changed["id"], receipt);
    assert_eq!(
        run(&path, root, &["replay", identifier(&changed["id"])])?["matches"],
        true
    );
    assert_eq!(
        run(&path, root, &["reassess", &receipt, "--head", &corrected])?["id"],
        changed["id"]
    );
    let head = run(&path, root, &["snapshot", "local review", "--continue"])?;
    let record = run(
        &path,
        root,
        &["show", identifier(&head), identifier(&changed["id"])],
    )?;
    assert!(
        record["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["role"] == "reassessed-from" && edge["target"] == receipt)
    );
    assert_eq!(
        run(
            &path,
            root,
            &[
                "replay",
                identifier(&changed["id"]),
                "--head",
                identifier(&head)
            ]
        )?["matches"],
        true
    );
    assert_eq!(
        run(
            &path,
            root,
            &["replay", &receipt, "--head", identifier(&head)]
        )?["matches"],
        true
    );

    let original = run(&path, root, &["show", identifier(&head), &receipt])?;
    let mut comparisons = original["fields"]["original_query"].clone();
    comparisons["previous_receipts"] = json!([receipt]);
    fs::write(
        root.join("comparisons.json"),
        serde_json::to_vec(&comparisons)?,
    )?;
    let explicit = run(
        &path,
        root,
        &["assess", identifier(&head), "comparisons.json"],
    )?;
    let mut previous = explicit["id"].clone();
    let mut last_predecessor = previous.clone();
    for _ in 0..5 {
        let active = run(&path, root, &["snapshot", "local review", "--continue"])?;
        let next = run(
            &path,
            root,
            &[
                "reassess",
                identifier(&previous),
                "--head",
                identifier(&active),
            ],
        )?;
        let with_receipt = run(&path, root, &["snapshot", "local review", "--continue"])?;
        let record = run(
            &path,
            root,
            &["show", identifier(&with_receipt), identifier(&next["id"])],
        )?;
        let links = |role: &str| -> Vec<Value> {
            record["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|edge| edge["role"] == role)
                .map(|edge| edge["target"].clone())
                .collect()
        };
        assert_eq!(links("reassessed-from"), std::slice::from_ref(&previous));
        assert_eq!(links("previous-receipt"), vec![json!(receipt)]);
        assert_eq!(
            run(&path, root, &["replay", identifier(&next["id"])])?["matches"],
            true
        );
        last_predecessor = previous;
        previous = next["id"].clone();
    }

    assert!(
        invoke(&path, root, &["withdraw", &unrelated.to_string()])?
            .status
            .success()
    );
    let after_withdrawal = run(&path, root, &["snapshot", "local review", "--continue"])?;
    assert!(
        !invoke(
            &path,
            root,
            &["replay", &receipt, "--head", identifier(&after_withdrawal)]
        )?
        .status
        .success()
    );
    let default_replay = run(&path, root, &["replay", &receipt])?;
    assert_eq!(default_replay, replay);

    let archive = Archive::open(&path)?;
    let snapshot = archive.head(identifier(&after_withdrawal).parse()?)?;
    let migrated = archive.migrate(&snapshot, Format::B, "local review")?;
    let migrated_receipt = migrated.pairs[&identifier(&previous).parse::<Id>()?];
    assert_eq!(
        archive
            .read_head(migrated.native_head, migrated_receipt, "read")?
            .one("reassessed-from")?,
        identifier(&last_predecessor).parse::<Id>()?
    );
    Ok(())
}

#[test]
fn paged_assessment_preserves_receipt_ids_across_record_and_byte_limits() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive, Format::A)?;
    for index in 0..170 {
        fixture::put(
            &archive,
            Format::B,
            Kind::Occurrence,
            "page boundary",
            "trial",
            json!({"sequence": index}),
            vec![],
        )?;
    }
    let head = archive.snapshot("mixed record pages", [case.published].into())?;
    for (steps, bytes) in [
        (0, 0),
        (1, 500),
        (127, default_byte_limit()),
        (128, default_byte_limit()),
        (129, default_byte_limit()),
        (1000, 4000),
        (1000, default_byte_limit()),
    ] {
        let mut query = case.queries[2].clone();
        query.budget = steps;
        query.byte_limit = bytes;
        let transcript = assess(&archive, &head, &query)?;
        for format in [Format::A, Format::B] {
            let expected = deposit_receipt(&archive, &head, &query, &transcript, format)?;
            let (id, actual) = archive.assess_and_deposit(head.id()?, &query, format)?;
            assert_eq!(
                serde_json::to_value(actual)?,
                serde_json::to_value(&transcript)?
            );
            assert_eq!(id, expected);
            assert!(archive.replay_local_assessment(id)?.matches);
        }
    }
    Ok(())
}

#[test]
fn failed_assess_leaves_no_pending_manifest_and_can_be_retried() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    let notice = fixture::notice(&archive, Format::A, case.calibration, 80, 1)?;
    let head = archive
        .snapshot("atomic receipt", Default::default())?
        .id()?
        .to_string();
    let mut query = case.queries[2].clone();
    drop(archive);
    let status = run(&path, root, &["status"])?;
    assert_eq!(status["archive"]["pending_objects"], 0);
    query.required_notices = vec![notice, notice];
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    for _ in 0..2 {
        let failed = invoke(&path, root, &["assess", &head, "query.json"])?;
        assert!(!failed.status.success());
        assert!(String::from_utf8_lossy(&failed.stderr).contains("duplicate or empty role"));
        assert_eq!(run(&path, root, &["status"])?, status);
        assert_eq!(run(&path, root, &["snapshot", "atomic receipt"])?, head);
    }
    query.required_notices.pop();
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    let receipt = run(&path, root, &["assess", &head, "query.json"])?;
    assert_eq!(run(&path, root, &["assess", &head, "query.json"])?, receipt);
    assert_eq!(
        run(
            &path,
            root,
            &["replay", identifier(&receipt["id"]), "--require-match"]
        )?["matches"],
        true
    );
    Ok(())
}

#[test]
fn receipt_limits_and_strict_replay_share_the_same_cli_contract() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let case = fixture::seed(&archive, Format::A)?;
    let mut query = case.queries[2].clone();
    let evidence = archive.blob(b"Independent measurement evidence", public)?;
    let mut argument = archive.read_head(case.s0, query.arguments[0], "read")?;
    argument.inputs.push(link("evidence", evidence));
    query.arguments = vec![archive.document(&argument, Format::A, public)?];
    let snapshot = archive.snapshot("receipt budget", Default::default())?;
    let head = snapshot.id()?.to_string();
    let transcript = assess(&archive, &snapshot, &query)?;
    assert!(transcript.dependencies.contains(&evidence));
    let before = fs::read(&path)?;
    for (steps, bytes) in [
        (100_001, default_byte_limit()),
        (100_000, default_byte_limit() + 1),
    ] {
        query.budget = steps;
        query.byte_limit = bytes;
        assert!(deposit_receipt(&archive, &snapshot, &query, &transcript, Format::A).is_err());
        fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
        let rejected = invoke(&path, root, &["assess", &head, "query.json"])?;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("receipt evaluation budget"));
        assert_eq!(fs::read(&path)?, before);
    }
    drop(archive);

    query.budget = 100_000;
    query.byte_limit = default_byte_limit();
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    let saved = run(&path, root, &["assess", &head, "query.json"])?;
    let receipt = identifier(&saved["id"]);
    assert_eq!(
        run(&path, root, &["replay", receipt, "--require-match"])?["matches"],
        true
    );

    let withdrawn = invoke(&path, root, &["withdraw", &evidence.to_string()])?;
    assert!(withdrawn.status.success());
    let ordinary = run(&path, root, &["replay", receipt])?;
    assert_eq!(ordinary["matches"], false);
    let strict = invoke(&path, root, &["replay", receipt, "--require-match"])?;
    assert!(!strict.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&strict.stdout)?, ordinary);
    Ok(())
}

#[test]
fn compact_explanation_reads_the_same_records_as_the_materialized_view() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let claim = archive.document(
        &Document::new(Kind::Claim, "claim", "scope", json!({}), vec![])?,
        Format::A,
        public,
    )?;
    let readonly = archive.document(
        &Document::new(
            Kind::Argument,
            "argument",
            "scope",
            json!({}),
            vec![link("claim", claim)],
        )?,
        Format::A,
        Id::blob(READ_ONLY),
    )?;
    for n in 0..18 {
        archive.document(
            &Document::new(
                Kind::Notice,
                "notice",
                "scope",
                json!({"ordinal":n}),
                vec![link("target", claim)],
            )?,
            if n % 2 == 0 { Format::A } else { Format::B },
            public,
        )?;
    }
    let snapshot = archive.snapshot("mixed record formats", Default::default())?;
    let head = snapshot.id()?.to_string();
    let target = claim.to_string();
    let before = fs::read(&path)?;
    for purpose in ["read", "train"] {
        let mut after = None;
        let mut seen = 0;
        let mut finished = false;
        for _ in 0..8 {
            let args = [
                "explain",
                &head,
                &target,
                "--compact",
                "--budget",
                "3",
                "--purpose",
                purpose,
            ];
            let mut command = args.to_vec();
            let cursor = after.map(|id: Id| id.to_string());
            if let Some(cursor) = &cursor {
                command.extend(["--after", cursor]);
            }
            let received = run(&path, root, &command)?;
            let expected = archive.argument_graph_page(&snapshot, claim, purpose, 3, 32, after)?;
            assert_eq!(received, expected);
            if received["unsearched"]
                .as_array()
                .unwrap()
                .contains(&json!(readonly))
            {
                assert_eq!(purpose, "train");
                seen += 1;
            }
            if received["unscanned"].is_null() {
                finished = true;
                break;
            }
            after = serde_json::from_value(received["unscanned"]["after"].clone())?;
        }
        assert!(finished);
        assert_eq!(seen, usize::from(purpose == "train"));
    }
    let invalid = invoke(
        &path,
        root,
        &[
            "explain",
            &head,
            &target,
            "--compact",
            "--after",
            &public.to_string(),
        ],
    )?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("cursor is outside"));
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn recovery_publishes_only_complete_verified_payloads() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let content = vec![0x48; 700_000];
    let descriptor = archive.capture(
        content.as_slice(),
        "application/octet-stream",
        300_000,
        Id::blob(READ_ONLY),
        Format::A,
    )?;
    let head = archive.snapshot_id("capture", Default::default())?;
    let chunk = archive
        .read_head(head, descriptor, "read")?
        .roles("chunk")
        .last()
        .unwrap();
    let head = head.to_string();
    let descriptor = descriptor.to_string();
    let recover = |name| {
        invoke(
            &path,
            root,
            &["recover", &head, &descriptor, name, "--bytes", "700000"],
        )
    };

    let before = fs::read(&path)?;
    let recovered = recover("complete.bin")?;
    assert!(recovered.status.success());
    assert_eq!(serde_json::from_slice::<u64>(&recovered.stdout)?, 700_000);
    assert_eq!(fs::read(root.join("complete.bin"))?, content);
    assert!(!recover("complete.bin")?.status.success());
    assert_eq!(fs::read(root.join("complete.bin"))?, content);
    assert_eq!(fs::read(&path)?, before);

    archive.withdraw(chunk)?;
    let incomplete = recover("incomplete.bin")?;
    assert!(!incomplete.status.success());
    assert!(!root.join("incomplete.bin").exists());
    Ok(())
}

#[test]
fn historical_receipts_replay_with_their_original_limits() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    let historical = archive.head(case.s0)?;
    let recorded = archive.read_head(case.published, case.receipts[2], "read")?;
    let original_query: naome_protocol::evaluation::Query = recorded.field("original_query")?;
    let mut receipts = Vec::new();
    for (budget, byte_limit) in [
        (100_001, default_byte_limit()),
        (100_000, default_byte_limit() + 1),
    ] {
        let mut query = original_query.clone();
        query.budget = budget;
        query.byte_limit = byte_limit;
        let mut transcript = serde_json::to_value(assess(&archive, &historical, &query)?)?;
        // The historical writer predates per-argument evidence. All shared fields must match.
        assert!(
            transcript
                .as_object_mut()
                .unwrap()
                .remove("argument_evidence")
                .is_some()
        );
        assert_eq!(transcript, recorded.fields["original_transcript"]);
        // Historical writers could save this assessment with its original limits.
        let mut receipt = recorded.clone();
        receipt
            .fields
            .insert("original_query".into(), serde_json::to_value(query)?);
        receipts.push(archive.document(&receipt, Format::A, Id::blob(PUBLIC))?);
    }
    let selected = archive.snapshot("historical assessment replay", [case.published].into())?;
    let head = selected.id()?.to_string();
    drop(archive);
    let before = fs::read(&path)?;
    for receipt in receipts {
        let receipt = receipt.to_string();
        let local = run(&path, root, &["replay", &receipt, "--require-match"])?;
        assert_eq!(local["matches"], true);
        assert_eq!(local["head"], case.s0.to_string());
        assert_eq!(
            run(
                &path,
                root,
                &["replay", &receipt, "--head", &head, "--require-match"]
            )?,
            local
        );
    }
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn a_detached_receipt_uses_its_verified_enclosing_snapshot() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("receipt recipient.sqlite");
    let source = Archive::memory()?;
    let case = fixture::seed(&source, Format::A)?;
    let receipt = case.receipts[0];
    let mut receiver = Archive::open(&path)?;
    let page = source.export_exchange_page(case.published, None, 1024)?;
    assert!(
        receiver
            .import_pinned_exchange_page(case.published, &page)?
            .complete
    );
    assert!(receiver.replay_local_assessment(receipt).is_err());
    assert!(
        receiver
            .replay_assessment(&receiver.head(case.published)?, receipt)?
            .matches
    );
    drop(receiver);

    let receipt = receipt.to_string();
    let direct = invoke(&path, directory.path(), &["replay", &receipt])?;
    assert!(!direct.status.success());
    assert!(String::from_utf8_lossy(&direct.stderr).contains("specify its enclosing snapshot"));
    let selected = run(
        &path,
        directory.path(),
        &[
            "replay",
            &receipt,
            "--head",
            &case.published.to_string(),
            "--require-match",
        ],
    )?;
    assert_eq!(selected["head"], json!(case.s0));
    assert_eq!(selected["matches"], true);

    let mut receiver = Archive::open(&path)?;
    let original = source.export_exchange_page(case.s0, None, 1024)?;
    assert!(
        receiver
            .import_pinned_exchange_page(case.s0, &original)?
            .complete
    );
    drop(receiver);
    assert_eq!(
        run(
            &path,
            directory.path(),
            &["replay", &receipt, "--require-match"]
        )?,
        selected
    );
    Ok(())
}

#[test]
fn explicit_replay_matches_the_materialized_view_with_a_mapping() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    let published = archive.head(case.published)?;
    let mapping = archive.migrate(&published, Format::B, "mapped evidence")?;
    let horizon = archive.snapshot("receipt horizon", Default::default())?;
    let mut query = case.queries[2].clone();
    query.mappings.push(mapping.mapping);
    let result = assess(&archive, &horizon, &query)?;
    let receipt = deposit_receipt(&archive, &horizon, &query, &result, Format::A)?;
    let selected = archive.snapshot("explicit view", Default::default())?;

    let expected = serde_json::to_value(archive.replay_assessment(&selected, receipt)?)?;
    assert_eq!(expected["matches"], true);
    let received = run(
        &path,
        root,
        &[
            "replay",
            &receipt.to_string(),
            "--head",
            &selected.id()?.to_string(),
            "--require-match",
        ],
    )?;
    assert_eq!(received, expected);
    Ok(())
}

#[test]
fn question_view_includes_the_measurement_trials_plan_linked_claims() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    let head = case.published.to_string();
    let snapshot = archive.head(case.published)?;
    let argument = archive.read(&snapshot, case.queries[2].arguments[0], "read")?;
    let plan = archive.read(&snapshot, argument.one("plan")?, "read")?;
    let question = plan.one("question")?.to_string();
    let overview = run(&path, root, &["question", &question, "--head", &head])?;
    let reviewed_ids = overview["records"].as_array().unwrap();
    for required in [
        case.queries[2].target,
        case.queries[2].arguments[0],
        case.receipts[2],
    ] {
        assert!(
            reviewed_ids
                .iter()
                .any(|record| record["id"] == json!(required))
        );
    }
    Ok(())
}

#[test]
fn replay_preserves_assessment_obligations_for_unresolved_mappings() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    drop(archive);

    let mut receipts = Vec::new();
    for mapping in [
        Id::record(Format::A, b"unavailable mapping"),
        case.queries[2].target,
    ] {
        let mut query = case.queries[2].clone();
        query.mappings.push(mapping);
        fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
        let saved = run(&path, root, &["assess", &case.s0.to_string(), "query.json"])?;
        assert_eq!(saved["receipt"]["horizon_complete"], false);
        assert!(
            saved["receipt"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|check| check["test"] == "query completeness")
        );
        receipts.push((saved, mapping));
    }
    let selected = run(&path, root, &["snapshot", "unresolved mapping replay"])?;
    let head = identifier(&selected);
    let before = fs::read(&path)?;
    for (saved, mapping) in receipts {
        let id = identifier(&saved["id"]);
        let local = run(&path, root, &["replay", id, "--require-match"])?;
        assert_eq!(local["matches"], true);
        assert_eq!(local["replayed"], saved["receipt"]);
        assert_eq!(
            run(
                &path,
                root,
                &["replay", id, "--head", head, "--require-match"]
            )?,
            local
        );
        let explicitly_invalid = invoke(
            &path,
            root,
            &[
                "replay",
                id,
                "--head",
                head,
                "--mapping",
                &mapping.to_string(),
                "--require-match",
            ],
        )?;
        assert!(!explicitly_invalid.status.success());
    }
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn replay_and_reassess_a_migrated_receipt_using_its_separate_mapping() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive, Format::A)?;
    let published = archive.head(case.published)?;
    let migration = archive.migrate(&published, Format::B, "receipt interchange")?;
    let receipt = migration.pairs[&case.receipts[2]].to_string();
    let exchange = migration.exchange_head.to_string();
    let mapping = migration.mapping.to_string();
    let report = run(
        &path,
        root,
        &[
            "replay",
            &receipt,
            "--head",
            &exchange,
            "--mapping",
            &mapping,
            "--require-match",
        ],
    )?;
    assert_eq!(report["matches"], true);
    assert_eq!(report["head"], json!(case.s0));
    let invalid = case.published.to_string();
    let wrong_scope = invoke(
        &path,
        root,
        &[
            "replay",
            &receipt,
            "--head",
            &invalid,
            "--mapping",
            &mapping,
            "--require-match",
        ],
    )?;
    assert!(!wrong_scope.status.success());

    let reassessed = run(
        &path,
        root,
        &[
            "reassess",
            &receipt,
            "--head",
            &exchange,
            "--mapping",
            &mapping,
        ],
    )?;
    assert_eq!(reassessed["previous"], receipt);
    let replay = run(
        &path,
        root,
        &["replay", identifier(&reassessed["id"]), "--require-match"],
    )?;
    assert_eq!(replay["matches"], true);
    Ok(())
}

#[test]
fn blob_reports_withdrawal_for_inline_and_extent_payloads_after_reopen() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive.sqlite");
    for size in [32, naome_protocol::store::custody::BLOCK + 1] {
        let data = vec![21; size];
        fs::write(root.join("bytes"), &data)?;
        let id = run(&path, root, &["blob", "bytes"])?;
        let reported = |availability| json!({"id": id, "availability": availability});
        assert_eq!(
            run(&path, root, &["blob", "bytes", "--status"])?,
            reported("available")
        );
        assert!(
            invoke(&path, root, &["withdraw", identifier(&id)])?
                .status
                .success()
        );
        let failed = invoke(&path, root, &["blob", "bytes"])?;
        assert!(!failed.status.success() && failed.stdout.is_empty());
        assert!(String::from_utf8_lossy(&failed.stderr).contains(identifier(&id)));
        assert_eq!(
            run(&path, root, &["blob", "bytes", "--status"])?,
            reported("withdrawn")
        );
        let wrong_access = Id::blob(READ_ONLY).to_string();
        assert!(
            !invoke(
                &path,
                root,
                &["blob", "bytes", "--status", "--access", &wrong_access]
            )?
            .status
            .success()
        );
    }
    Ok(())
}

#[test]
fn stream_capture_continues_short_and_full_blocks_and_retries_from_the_pinned_parent() -> Result<()>
{
    use naome_protocol::store::custody::BLOCK;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("source.sqlite");
    fs::write(root.join("instrument"), b"axial gauge")?;
    let stream = run(&db, root, &["blob", "instrument"])?;
    let first = run(
        &db,
        root,
        &["custody", "append", "lab", "--file", "instrument"],
    )?;
    let capture = |head: &str, offset: Option<usize>| {
        let mut args = vec![
            "custody",
            "capture",
            "lab",
            identifier(&stream),
            "part",
            "--parent",
            head,
        ];
        let offset = offset.map(|n| n.to_string());
        if let Some(offset) = &offset {
            args.extend(["--append-at", offset.as_str()]);
        }
        invoke(&db, root, &args)
    };
    let success = |out: Output| -> Result<Value> {
        ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    fs::write(root.join("part"), b"abc")?;
    let short = success(capture(identifier(&first["head"]), None)?)?;
    let head = identifier(&short["head"]);
    assert_eq!(short["start_offset"], 0);
    assert_eq!(short["end_offset"], 3);
    assert!(!capture(head, None)?.status.success());
    assert!(!capture(head, Some(2))?.status.success());
    fs::write(root.join("part"), [])?;
    assert!(!capture(head, Some(3))?.status.success());
    fs::write(root.join("part"), vec![42; BLOCK - 3])?;
    let full = success(capture(head, Some(3))?)?;
    assert_eq!(full["end_offset"], BLOCK);
    assert_eq!(full["length"], BLOCK - 3);
    assert_eq!(success(capture(head, Some(3))?)?, full);
    let blocked = invoke(
        &db,
        root,
        &[
            "custody",
            "capture",
            "lab",
            identifier(&stream),
            "part",
            "--parent",
            head,
            "--append-at",
            "3",
            "--access",
            &Id::blob(READ_ONLY).to_string(),
        ],
    )?;
    assert!(!blocked.status.success());
    fs::write(root.join("part"), b"xyz")?;
    let continued = success(capture(identifier(&full["head"]), Some(BLOCK))?)?;
    assert_eq!(continued["start_offset"], BLOCK);
    assert_eq!(continued["end_offset"], BLOCK + 3);
    let final_head = identifier(&continued["head"]);
    let stream: Id = identifier(&stream).parse()?;
    let read = Archive::open_for_read(&db)?;
    assert_eq!(read.custody_range(head.parse()?, stream, 0, 3)?, b"abc");
    assert!(read.custody_range(head.parse()?, stream, 0, 4).is_err());
    assert_eq!(
        read.custody_range(final_head.parse()?, stream, 0, 4)?,
        b"abc*"
    );
    assert_eq!(
        read.custody_range(final_head.parse()?, stream, (BLOCK - 1) as u64, 4)?,
        b"*xyz"
    );
    assert!(
        invoke(&db, root, &["custody", "share", final_head])?
            .status
            .success()
    );
    let receiver = root.join("receiver.sqlite");
    run(
        &receiver,
        root,
        &[
            "custody",
            "pull",
            "source.sqlite",
            final_head,
            "--until-complete",
        ],
    )?;
    let replica = Archive::open_for_read(receiver)?;
    assert_eq!(
        replica.custody_range(final_head.parse()?, stream, (BLOCK - 1) as u64, 4)?,
        b"*xyz"
    );
    assert_eq!(replica.custody_stream_end(head.parse()?, stream)?, 3);
    Ok(())
}
