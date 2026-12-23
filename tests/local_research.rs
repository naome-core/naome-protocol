#![cfg(feature = "cli")]

use anyhow::{Result, ensure};
use naome_protocol::learning::LabelSelector;
use naome_protocol::{
    evaluation::{
        MAX_EVALUATION_BYTE_LIMIT, QuestionCoverageReason, ReadStatus, assess,
        assess_with_coverage, default_byte_limit, deposit_receipt,
    },
    fixture,
    profile::{Document, Kind, PUBLIC, READ_ONLY, link},
    store::{Archive, ArchiveError},
    wire::Id,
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

fn invoke_stdin(archive: &Path, cwd: &Path, args: &[&str], data: &[u8]) -> Result<Output> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(cwd)
        .env("NAO_ARCHIVE", archive)
        .env_remove("NAOME_SEARCH_MODEL")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(data)?;
    Ok(child.wait_with_output()?)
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
    run(&archive, root, &["init"])?;
    let empty = invoke(&archive, root, &["snapshot", "--continue"])?;
    assert!(!empty.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&empty.stderr)?["code"],
        "no_full_tip"
    );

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
    assert_eq!(
        serde_json::from_slice::<Value>(&ambiguous.stderr)?["code"],
        "ambiguous_tip"
    );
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
    assert_eq!(
        serde_json::from_slice::<Value>(&competing.stderr)?["code"],
        "ambiguous_tip"
    );
    assert!(!invoke(&archive, root, &["snapshot"])?.status.success());
    Ok(())
}

fn document(root: &Path, archive: &Path, value: Value) -> Result<Value> {
    fs::write(root.join("record.json"), serde_json::to_vec(&value)?)?;
    run(archive, root, &["put", "record.json"])
}

#[test]
fn question_view_exposes_the_recorded_question_when_no_title_is_present() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let db = root.join("research.sqlite");
    let archive = Archive::open(&db)?;
    let mut cases = Vec::new();
    for (fields, expected) in [
        (
            json!({"question":"Which material was used?"}),
            json!("Which material was used?"),
        ),
        (
            json!({"title":"Material study","question":"Which material was used?"}),
            json!("Material study"),
        ),
    ] {
        let doc = Document::new(Kind::Question, "materials", "study", fields, vec![])?;
        cases.push((archive.document(&doc, Id::blob(PUBLIC))?, expected));
    }
    let head = archive
        .snapshot_id("recorded questions", Default::default())?
        .to_string();
    drop(archive);
    for (id, expected) in cases {
        let result = run(&db, root, &["question", &id.to_string(), "--head", &head])?;
        assert_eq!(result["records"][0]["id"], json!(id));
        assert_eq!(result["records"][0]["text"], expected);
    }
    Ok(())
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
            Id::blob(PUBLIC),
        )
    };
    let question = deposit(
        Kind::Question,
        json!({"statement":"Which element is least?"}),
        vec![],
    )?;
    let data = archive.blob(b"3,1,2", Id::blob(PUBLIC))?.id;
    let mut source = link("source-input", data);
    source.qualifier = "column 1".into();
    let plan = deposit(
        Kind::Plan,
        json!({"title":"Sort the items"}),
        vec![link("question", question), source.clone()],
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
            .any(|entry| entry["id"] == json!(plan)
                && entry["links"].as_array().unwrap().contains(&json!(source)))
    );

    let mut cursor = None;
    let mut supplied = 0;
    for index in 0..16 {
        let file = format!("part-{index}.json");
        let mut export = vec!["export", &head, &file, "--limit", "8"];
        if let Some(cursor) = &cursor {
            export.extend(["--after", identifier(cursor)]);
        }
        let sent = run(&sender, root, &export)?;
        if index == 0 {
            for args in [
                vec!["export", &head, "obsolete.json", "--paged"],
                vec!["import", &file, "--expected-head", &head, "--paged"],
            ] {
                let obsolete = invoke(&receiver, root, &args)?;
                assert!(!obsolete.status.success());
                assert!(
                    String::from_utf8_lossy(&obsolete.stderr)
                        .contains("unexpected argument '--paged'")
                );
            }
            let unpinned = invoke(&receiver, root, &["import", &file])?;
            assert!(!unpinned.status.success());
            assert!(String::from_utf8_lossy(&unpinned.stderr).contains("--expected-head"));
            let wrong = Id::blob(b"another snapshot").to_string();
            let substituted = invoke(
                &receiver,
                root,
                &["import", &file, "--expected-head", &wrong],
            )?;
            assert!(!substituted.status.success());
            assert!(!receiver.exists());
        }
        let received = run(
            &receiver,
            root,
            &["import", &file, "--expected-head", &head],
        )?;
        assert_eq!(received["trust_basis"], "pinned-custody");
        for key in ["head", "continuation", "complete", "packets"] {
            assert_eq!(sent[key], received[key]);
        }
        if index == 1 {
            let resumed = run(
                &receiver,
                root,
                &["import", "part-0.json", "--expected-head", &head],
            )?;
            assert_eq!(resumed["continuation"], received["continuation"]);
            assert_eq!(resumed["checkpoint"], received["checkpoint"]);
        }
        supplied += received["packets"].as_u64().unwrap();
        let before = fs::read(&receiver)?;
        let status = run(&receiver, root, &["import-status", &head])?;
        assert_eq!(fs::read(&receiver)?, before);
        assert_eq!(status["head"], head);
        assert!(status.get("sessions").is_none());
        let checkpoint = &status["checkpoint"];
        assert_eq!(received.get("checkpoint"), Some(checkpoint));
        assert!(sent.get("checkpoint").is_none());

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
        json!({"kernel":"nat-order-zero","conclusion":{"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0},"steps":["member-zero","zero-le-every-nat","least-intro"]}),
        json!([]),
    )?;
    let claim = put(
        "claim",
        json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0}),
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
        json!({"kind":"policy","subject":"local evaluator","scope":"research-policy","fields":{"keys":{}}}),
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
    assert_eq!(
        assessment["assessment_scope"],
        json!({
            "evidence_head":first,"target":claim,"policy":policy,"selected_arguments":[argument],
            "budget":100,"byte_limit":default_byte_limit(),
            "freshness_at":null,"reassessed_from":null
        })
    );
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
    assert_eq!(overview["coverage_reasons"], json!([]));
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
    assert_eq!(record(&plain).unwrap()["chunk_availability"], "readable");
    assert_eq!(record(&assessment["id"]).unwrap()["open_tasks"], json!([]));
    assert_eq!(
        record(&assessment["id"]).unwrap()["assessment_scope"],
        assessment["assessment_scope"]
    );
    assert!(record(&other_question).is_none() && record(&unrelated).is_none());
    let limited = run(
        &archive,
        root,
        &["question", identifier(&question), "--budget", "1"],
    )?;
    assert_eq!(limited["limited_coverage"], true);
    assert!(limited["unscanned_records_from"].is_null());
    assert!(
        limited["coverage_reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("candidate_budget"))
    );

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
            Id::blob(PUBLIC),
        )?;
    }
    drop(store);
    let expanded = run(&archive, root, &["snapshot", "--continue"])?;
    let expanded_overview = run(&archive, root, &question_args)?;
    assert_eq!(expanded_overview["head"], expanded);
    assert_eq!(expanded_overview["records"], overview["records"]);
    assert_eq!(expanded_overview["limited_coverage"], false);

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
    let next = run(
        &archive,
        root,
        &["reassess", receipt, "--head", identifier(&head)],
    )?;
    let with_next = run(&archive, root, &["snapshot", "--continue"])?;
    let inspect = |cut: &Value| {
        run(
            &archive,
            root,
            &["question", identifier(&question), "--head", identifier(cut)],
        )
    };
    for (cut, visible) in [(&head, Value::Null), (&with_next, json!([next["id"]]))] {
        let view = inspect(cut)?;
        let rows = view["records"].as_array().unwrap();
        let original = rows
            .iter()
            .find(|row| row["id"] == assessment["id"])
            .unwrap();
        assert_eq!(original["visible_reassessments"], visible);
        if cut == &with_next {
            let successor = rows.iter().find(|row| row["id"] == next["id"]).unwrap();
            assert_eq!(successor["assessment_scope"]["reassessed_from"], receipt);
            assert_eq!(successor["assessment_scope"]["evidence_head"], head);
        }
    }
    let chunk = Id::blob(b"Retained scratch work").to_string();
    assert!(
        invoke(&archive, root, &["withdraw", &chunk])?
            .status
            .success()
    );
    let withdrawn = run(&archive, root, &question_args)?;
    let descriptor = withdrawn["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["id"] == plain)
        .unwrap();
    assert_eq!(descriptor["chunk_availability"], "unavailable");
    assert_eq!(withdrawn["limited_coverage"], true);
    assert!(
        withdrawn["coverage_reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("unavailable_input"))
    );
    assert!(
        withdrawn["unavailable_inputs"]
            .as_array()
            .unwrap()
            .contains(&json!(chunk))
    );
    Ok(())
}

#[test]
fn question_distinguishes_unexamined_file_chunks_from_readable_chunks() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.sqlite");
    fs::write(root.join("samples"), b"ABCDEFGH")?;
    let descriptor = run(
        &archive,
        root,
        &["capture", "samples", "text/plain", "--chunk-size", "1"],
    )?;
    let question = document(
        root,
        &archive,
        json!({
            "kind":"question", "subject":"samples", "scope":"capture", "fields":{},
            "inputs":[{"role":"evidence","target":descriptor}]
        }),
    )?;
    let head = run(&archive, root, &["snapshot", "lab"])?;
    for (budget, availability, limited) in [("3", "unexamined", true), ("100", "readable", false)] {
        let view = run(
            &archive,
            root,
            &[
                "question",
                identifier(&question),
                "--head",
                identifier(&head),
                "--budget",
                budget,
            ],
        )?;
        let record = view["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == descriptor)
            .unwrap();
        assert_eq!(record["chunk_availability"], availability);
        assert_eq!(record["links"], json!([]));
        assert_eq!(view["limited_coverage"], limited);
        assert_eq!(
            view["coverage_reasons"],
            if limited {
                json!(["dependency_budget"])
            } else {
                json!([])
            }
        );
        assert_eq!(view["unavailable_inputs"], json!([]));
    }
    Ok(())
}

#[test]
fn question_reports_a_known_missing_chunk_after_the_dependency_budget_is_spent() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let first = archive.capture(&b"AM"[..], "text/plain", 1, public)?;
    let second = archive.capture(&b"BM"[..], "text/plain", 1, public)?;
    let question = fixture::put(
        &archive,
        Kind::Question,
        "samples",
        "capture",
        json!({}),
        vec![link("evidence", first), link("evidence", second)],
    )?;
    let head = archive.snapshot("samples", Default::default())?;
    let missing = Id::blob(b"M");
    archive.withdraw(missing)?;
    // Two descriptors and the two chunks of whichever descriptor sorts first fill the budget.
    let view = archive.question_view(&head, question, 4)?;
    assert_eq!(view.unavailable_inputs, [missing].into());
    for descriptor in [first, second] {
        let file = view.records.iter().find(|r| r.id == descriptor).unwrap();
        assert_eq!(file.chunk_availability, Some(ReadStatus::Unavailable));
    }
    assert!(
        view.coverage_reasons
            .contains(&QuestionCoverageReason::DependencyBudget)
    );
    Ok(())
}

#[test]
fn question_shows_nonexecution_and_its_scoped_readback_signer() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.sqlite");
    let put = |kind, fields, inputs| {
        document(
            root,
            &archive,
            json!({
                "kind":kind, "scope":"session", "subject":"instrument", "fields":fields, "inputs":inputs
            }),
        )
    };
    let question = put("question", json!({}), json!([]))?;
    let decision = put(
        "decision",
        json!({}),
        json!([{"role":"question","target":question}]),
    )?;
    let occurrence = put(
        "occurrence",
        json!({"attempt":"one","execution":"not-executed"}),
        json!([{"role":"decision","target":decision}]),
    )?;
    let unsigned = run(&archive, root, &["snapshot", "operator"])?;
    let signer = run(&archive, root, &["keygen", "witness.key"])?;
    let signature = run(
        &archive,
        root,
        &[
            "sign",
            identifier(&unsigned),
            identifier(&occurrence),
            "witness.key",
            "readback",
            "session",
        ],
    )?;
    let signed = run(&archive, root, &["snapshot", "--continue"])?;
    for head in [&unsigned, &signed] {
        let view = run(
            &archive,
            root,
            &[
                "question",
                identifier(&question),
                "--head",
                identifier(head),
            ],
        )?;
        let records = view["records"].as_array().unwrap();
        let record = records.iter().find(|row| row["id"] == occurrence).unwrap();
        assert_eq!(record["execution_status"], "not-executed");
        let expected = (head == &signed).then(|| json!([{"id":signature,"signer":signer,"signature_valid":true,"signer_trusted":null}]));
        assert_eq!(record.get("readback_attestations"), expected.as_ref());
        let attestation = records.iter().find(|row| row["id"] == signature);
        assert_eq!(
            attestation.map(|row| &row["subject"]),
            (head == &signed).then_some(&signer)
        );
    }
    let uppercase = json!(identifier(&signer).to_ascii_uppercase());
    assert_eq!(
        run(
            &archive,
            root,
            &[
                "verify",
                identifier(&signed),
                identifier(&signature),
                identifier(&occurrence),
                "readback",
                "session",
                identifier(&uppercase)
            ]
        )?,
        "pass"
    );
    let other = run(&archive, root, &["keygen", "another.key"])?;
    for (trusted, expected) in [(&signer, true), (&uppercase, true), (&other, false)] {
        let view = run(
            &archive,
            root,
            &[
                "question",
                identifier(&question),
                "--head",
                identifier(&signed),
                "--trusted-readback-key",
                identifier(trusted),
            ],
        )?;
        let row = view["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == occurrence)
            .unwrap();
        assert_eq!(row["readback_attestations"][0]["signer_trusted"], expected);
        assert_eq!(row["readback_attestations"][0]["signature_valid"], true);
        assert_eq!(row["execution_status"], "not-executed");
    }
    assert_eq!(
        run(
            &archive,
            root,
            &[
                "verify",
                identifier(&signed),
                identifier(&signature),
                identifier(&occurrence),
                "readback",
                "session",
                identifier(&signer)
            ]
        )?,
        "pass"
    );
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
    let unrelated = archive.blob(b"unrelated observation", Id::blob(PUBLIC))?.id;
    let case = fixture::seed(&archive)?;
    fixture::notice(&archive, case.calibration, 80, 1)?;
    let corrected = archive.snapshot_id("local review", [case.published].into())?;
    let corrected = corrected.to_string();
    let receipt = case.receipts[2].to_string();
    drop(archive);

    let before = fs::read(&path)?;
    let replay = run(&path, root, &["replay", &receipt, "--head", &corrected])?;
    assert_eq!(replay["matches"], true);
    assert_eq!(replay["head"], json!(case.s0));
    assert_eq!(replay["replayed"]["result"], "supported");
    assert_eq!(replay["verification"], "historical-replay-only");
    assert_eq!(replay["assessment_scope"]["evidence_head"], json!(case.s0));
    assert_eq!(
        replay["assessment_scope"]["selected_arguments"],
        json!(case.queries[2].arguments)
    );
    assert_eq!(replay["assessment_scope"]["reassessed_from"], Value::Null);
    assert_eq!(fs::read(&path)?, before);

    let changed = run(&path, root, &["reassess", &receipt, "--head", &corrected])?;
    assert_eq!(changed["previous_standing"], "supported");
    assert_eq!(changed["receipt"]["result"], "refuted");
    assert_eq!(changed["assessment_scope"]["evidence_head"], corrected);
    assert_eq!(changed["assessment_scope"]["reassessed_from"], receipt);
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
    let mut repeated = original.clone();
    let argument = case.queries[2].arguments[0];
    let query = &mut repeated["fields"]["original_query"];
    query["arguments"] = json!([argument, argument]);
    let invalid_query = serde_json::to_vec(query)?;
    let repeated = document(root, &path, repeated)?;
    let before_rejection = fs::read(&path)?;
    for rejected in [
        invoke_stdin(
            &path,
            root,
            &["assess", identifier(&head), "-"],
            &invalid_query,
        )?,
        invoke(&path, root, &["replay", identifier(&repeated)])?,
    ] {
        assert!(!rejected.status.success());
        let error: Value = serde_json::from_slice(&rejected.stderr)?;
        assert_eq!(error["code"], "duplicate_argument");
        assert_eq!(error["argument"], json!(argument));
    }
    assert_eq!(fs::read(&path)?, before_rejection);
    for field in ["previous_receipts", "required_notices"] {
        let mut query = original["fields"]["original_query"].clone();
        query[field] = json!([argument, argument]);
        let rejected = invoke_stdin(
            &path,
            root,
            &["assess", identifier(&head), "-"],
            &serde_json::to_vec(&query)?,
        )?;
        assert!(!rejected.status.success());
        let error: Value = serde_json::from_slice(&rejected.stderr)?;
        assert_eq!(error["code"], "duplicate_query_reference");
        assert_eq!(error["field"], field);
        assert_eq!(error["id"], json!(argument));
    }
    assert_eq!(fs::read(&path)?, before_rejection);
    let mut obsolete = original.clone();
    obsolete["fields"]["original_transcript"]["obligations"] = json!([]);
    let obsolete = document(root, &path, obsolete)?;
    let rejected = invoke(&path, root, &["replay", identifier(&obsolete)])?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("obligations"));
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
    assert_eq!(
        archive
            .read_head(
                identifier(&after_withdrawal).parse()?,
                identifier(&previous).parse()?,
                "read"
            )?
            .one("reassessed-from")?,
        identifier(&last_predecessor).parse::<Id>()?
    );
    Ok(())
}

#[test]
fn coverage_distinguishes_the_same_frontier_and_mixed_causes_without_changing_receipts()
-> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    query.byte_limit = 128 * 1024;
    let large = fixture::put(
        &archive,
        Kind::Occurrence,
        "long trace",
        "trial",
        json!({"trace": "x".repeat(256 * 1024)}),
        vec![],
    )?;
    let other = fixture::put(
        &archive,
        Kind::Occurrence,
        "second trace",
        "trial",
        json!({}),
        vec![],
    )?;
    let horizon = archive.snapshot("additional observations", [case.published].into())?;
    let head = horizon.id()?;
    let complete = archive.assess_and_deposit_report(head, &query)?;
    assert_eq!(complete.coverage_reasons.byte_budget, [large].into());
    assert!(complete.coverage_reasons.unavailable_record.is_empty());
    assert_eq!(complete.receipt.frontier, [large].into());
    assert_eq!(
        complete.id,
        deposit_receipt(&archive, &horizon, &query, &complete.receipt)?
    );
    let replay = archive.replay_local_assessment(complete.id)?;
    assert!(replay.matches);
    assert_eq!(replay.coverage_reasons, complete.coverage_reasons);

    let receive_without = |missing| -> Result<Archive> {
        let mut bundle = archive.export(&horizon, "read")?;
        bundle.packets.retain(|packet| packet.id != missing);
        bundle.omitted.insert(missing);
        let mut peer = Archive::memory()?;
        peer.import_trusted_bundle(&bundle)?;
        Ok(peer)
    };
    let peer = receive_without(large)?;
    let sparse = peer.assess_and_deposit_report(head, &query)?;
    assert_eq!(sparse.receipt.frontier, complete.receipt.frontier);
    assert!(sparse.coverage_reasons.byte_budget.is_empty());
    assert_eq!(sparse.coverage_reasons.unavailable_record, [large].into());

    let mixed = receive_without(other)?;
    let horizon = mixed.head(head)?;
    let (partial, reasons) = assess_with_coverage(&mixed, &horizon, &query)?;
    assert_eq!(partial.frontier, [large, other].into());
    assert_eq!(reasons.byte_budget, [large].into());
    assert_eq!(reasons.unavailable_record, [other].into());
    query.byte_limit = default_byte_limit();
    let (partial, reasons) = assess_with_coverage(&mixed, &horizon, &query)?;
    assert!(!partial.horizon_complete);
    assert_eq!(partial.frontier, [other].into());
    assert!(reasons.byte_budget.is_empty());
    assert_eq!(reasons.unavailable_record, [other].into());

    query.budget = 0;
    query.byte_limit = 0;
    let (partial, reasons) = assess_with_coverage(&mixed, &horizon, &query)?;
    let first = partial.unscanned_records_from.unwrap();
    assert_eq!(reasons.byte_budget, [first].into());
    assert_eq!(reasons.step_budget, [first].into());
    assert!(reasons.unavailable_record.is_empty());
    Ok(())
}

#[test]
fn coverage_keeps_argument_limits_separate_from_unavailable_inputs() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    let mut argument = archive.read_head(case.s0, query.arguments[0], "read")?;
    let public = Id::blob(PUBLIC);
    let mut chain = case.calibration;
    for _ in 0..50 {
        chain = fixture::put(
            &archive,
            Kind::Derivation,
            "trace",
            "study",
            json!({}),
            vec![link("input", chain)],
        )?;
    }
    argument.inputs.push(link("trace", chain));
    for index in 0..160u16 {
        let id = archive.blob(&index.to_be_bytes(), public)?.id;
        argument.inputs.push(link("source-input", id));
    }
    query.arguments = archive.document(&argument, public)?.into();
    let view = archive.snapshot("extended argument", [case.published].into())?;
    query.budget = view.objects.iter().filter(|id| id.is_record()).count();
    let (receipt, gaps) = assess_with_coverage(&archive, &view, &query)?;
    assert!(receipt.horizon_complete && !receipt.frontier.is_empty());
    assert_eq!(receipt.frontier, gaps.step_budget);
    assert!(gaps.unavailable_input.is_empty());
    query.budget = 10000;
    let (receipt, gaps) = assess_with_coverage(&archive, &view, &query)?;
    assert_eq!(gaps.depth_limit.len(), 1);
    assert_eq!(receipt.frontier, gaps.depth_limit);
    assert!(gaps.step_budget.is_empty() && gaps.unavailable_input.is_empty());

    let mut required = case.queries[2].clone();
    required.required_notices = vec![Id::record(b"first"), Id::record(b"second")];
    let (receipt, gaps) = assess_with_coverage(&archive, &view, &required)?;
    assert!(!receipt.horizon_complete);
    assert_eq!(
        gaps.unresolved_notice,
        required.required_notices.into_iter().collect()
    );
    Ok(())
}

#[test]
fn reassessment_overrides_only_requested_limits_and_replays_every_generation() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    query.budget = 1;
    query.byte_limit = 128 * 1024;
    let (first, original) = archive.assess_and_deposit(case.s0, &query)?;
    let large = fixture::put(
        &archive,
        Kind::Occurrence,
        "additional trace",
        "trial",
        json!({"trace": "x".repeat(256 * 1024)}),
        vec![],
    )?;
    let head = archive
        .snapshot_id("new evidence", [case.published].into())?
        .to_string();
    let first = first.to_string();
    let base = ["reassess", &first, "--head", &head];
    let unchanged = run(&path, root, &base)?;
    let start = &unchanged["receipt"]["unscanned_records_from"];
    assert!(start.is_string());
    assert_eq!(
        unchanged["coverage_reasons"],
        json!({"step_budget":[start]})
    );
    let steps = run(&path, root, &[&base[..], &["--budget", "100000"]].concat())?;
    assert_eq!(steps["coverage_reasons"], json!({"byte_budget":[large]}));
    assert_eq!(steps["receipt"]["result"], "unresolved");
    assert_eq!(steps["cleared_open_tasks"], json!([]));
    let later = archive
        .snapshot_id("new assessment", [head.parse()?].into())?
        .to_string();
    let previous = identifier(&steps["id"]);
    let next = run(
        &path,
        root,
        &[
            "reassess",
            previous,
            "--head",
            &later,
            "--byte-limit",
            "134217728",
        ],
    )?;
    assert_eq!(next["coverage_reasons"], json!({}));
    assert_eq!(next["receipt"]["result"], "supported");
    assert_eq!(next["assessment_scope"]["reassessed_from"], previous);
    assert_eq!(next["cleared_open_tasks"], steps["receipt"]["open_tasks"]);
    assert_eq!(next["carried_open_tasks"], json!([]));
    let issued = archive
        .snapshot_id("all reports", [later.parse()?].into())?
        .to_string();
    for (id, budget, bytes, prior) in [
        (first.as_str(), 1, query.byte_limit, None),
        (
            identifier(&unchanged["id"]),
            1,
            query.byte_limit,
            Some(first.as_str()),
        ),
        (previous, 100000, query.byte_limit, Some(first.as_str())),
        (
            identifier(&next["id"]),
            100000,
            MAX_EVALUATION_BYTE_LIMIT,
            Some(previous),
        ),
    ] {
        let doc = run(&path, root, &["show", &issued, id])?;
        let saved = &doc["fields"]["original_query"];
        assert_eq!(saved["budget"], budget);
        assert_eq!(saved["byte_limit"], bytes);
        assert_eq!(saved["previous_receipts"], json!([]));
        let replay = run(&path, root, &["replay", id, "--require-match"])?;
        assert_eq!(replay["matches"], true);
        assert_eq!(replay["assessment_scope"]["budget"], budget);
        assert_eq!(replay["assessment_scope"]["byte_limit"], bytes);
        assert_eq!(replay["assessment_scope"]["reassessed_from"], json!(prior));
        if id == first {
            assert_eq!(replay["replayed"], json!(original));
        }
    }

    let before = fs::read(&path)?;
    for (flag, value, field, maximum) in [
        ("--budget", "100001", "budget", 100000),
        (
            "--byte-limit",
            "134217729",
            "byte_limit",
            MAX_EVALUATION_BYTE_LIMIT,
        ),
    ] {
        let failed = invoke(&path, root, &[&base[..], &[flag, value]].concat())?;
        assert!(!failed.status.success());
        let error: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(error["code"], "assessment_limit_exceeded");
        assert_eq!(error["field"], field);
        assert_eq!(error["maximum"], maximum);
        assert_eq!(error["requested"], maximum + 1);
    }
    let failed = invoke(&path, root, &[&base[..], &["--byte-limit", "1"]].concat())?;
    assert!(!failed.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&failed.stderr)?["code"],
        "byte_budget_exhausted"
    );
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn paged_assessment_preserves_receipt_ids_across_record_and_byte_limits() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    for index in 0..170 {
        fixture::put(
            &archive,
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
        {
            let expected = deposit_receipt(&archive, &head, &query, &transcript);
            let paged = archive.assess_and_deposit(head.id()?, &query);
            if bytes < default_byte_limit() {
                assert!(
                    expected
                        .unwrap_err()
                        .to_string()
                        .contains("budget exhausted")
                );
                assert!(paged.unwrap_err().to_string().contains("budget exhausted"));
                continue;
            }
            let expected = expected?;
            let (id, actual) = paged?;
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
fn assessment_charges_the_scan_and_grant_reads_to_one_byte_limit_on_both_peers() -> Result<()> {
    let sender = Archive::memory()?;
    let trial = fixture::seed(&sender)?;
    let evidence = sender.head(trial.s0)?;
    let published = sender.head(trial.published)?;
    let recorded = sender.read(&published, trial.receipts[2], "read")?;
    let roots: Vec<_> = recorded
        .inputs
        .iter()
        .filter(|edge| edge.role != "snapshot")
        .map(|edge| edge.target)
        .collect();
    let graph = sender.explain(&evidence, &roots, "read", 1000, 48);
    assert!(graph.frontier.is_empty());
    let record_bytes = |ids: &std::collections::BTreeSet<Id>| -> Result<usize> {
        ids.iter()
            .filter(|id| id.is_record())
            .try_fold(0, |sum, &id| {
                Ok(sum + sender.resolve(&evidence, id, "read")?.len())
            })
    };
    // Every source in this original fixture uses the same public descriptor.
    let scan = record_bytes(&evidence.objects)?;
    let permissions = record_bytes(&graph.visited)? + PUBLIC.len();
    let exact = scan + permissions;
    let mut receiver = Archive::memory()?;
    receiver.import_trusted_bundle(&sender.export(&published, "read")?)?;
    let mut receipts = std::collections::BTreeSet::new();
    for peer in [&sender, &receiver] {
        let evidence = peer.head(trial.s0)?;
        let mut query = trial.queries[2].clone();
        for limit in [scan, exact - 1, exact] {
            query.byte_limit = limit;
            let result = assess(peer, &evidence, &query)?;
            assert!(result.horizon_complete);
            let before = peer.snapshot_id("budget control", Default::default())?;
            let paged = peer.assess_and_deposit(trial.s0, &query);
            let split = deposit_receipt(peer, &evidence, &query, &result);
            if limit < exact {
                assert!(paged.unwrap_err().to_string().contains("budget exhausted"));
                assert!(split.unwrap_err().to_string().contains("budget exhausted"));
                assert_eq!(
                    peer.snapshot_id("budget control", Default::default())?,
                    before
                );
            } else {
                let id = paged?.0;
                assert_eq!(split?, id);
                receipts.insert(id);
                let issued = peer.snapshot("at the limit", [trial.s0].into())?;
                assert!(peer.replay_assessment(&issued, id)?.matches);
                assert!(
                    peer.label(&issued, id, "synthetic", LabelSelector::Claim)
                        .unwrap_err()
                        .to_string()
                        .contains("budget exhausted")
                );
            }
        }
    }
    assert_eq!(receipts.len(), 1);
    Ok(())
}

#[test]
fn question_links_only_show_checked_readable_sources_within_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let withheld = archive.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let first = archive.blob(b"first", public)?.id;
    let second = archive.blob(b"second", public)?.id;
    let private = archive.blob(b"private", withheld)?.id;
    let question = fixture::put(
        &archive,
        Kind::Question,
        "samples",
        "lab",
        json!({}),
        vec![
            link("source-input", first),
            link("source-input", second),
            link("source-input", private),
        ],
    )?;
    let head = archive.snapshot("samples", Default::default())?;
    let limited = archive.question_view(&head, question, 1)?;
    assert_eq!(limited.records[0].links, [link("source-input", first)]);
    assert!(
        limited
            .coverage_reasons
            .contains(&QuestionCoverageReason::DependencyBudget)
    );
    assert!(limited.unavailable_inputs.is_empty());
    let checked = archive.question_at(Some(head.id()?), question, 3)?;
    assert_eq!(
        checked.records[0].links,
        [link("source-input", first), link("source-input", second)]
    );
    assert_eq!(checked.unavailable_inputs, [private].into());
    assert!(
        checked
            .coverage_reasons
            .contains(&QuestionCoverageReason::UnavailableInput)
    );
    // The access grant still exists, but the bytes no longer match their identifier.
    let storage = rusqlite::Connection::open(&path)?;
    assert_eq!(
        storage.execute(
            "UPDATE objects SET data=zeroblob(length(data)) WHERE id=?",
            [second.to_string()]
        )?,
        1
    );
    assert!(archive.resolve_head(head.id()?, second, "read").is_err());
    let damaged = archive.question_at(Some(head.id()?), question, 3)?;
    assert_eq!(damaged.records[0].links, [link("source-input", first)]);
    assert_eq!(damaged.unavailable_inputs, [private, second].into());
    Ok(())
}

#[test]
fn question_finds_source_corrections_before_and_after_payload_withdrawal() -> Result<()> {
    for captured in [false, true] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let path = root.join("archive.sqlite");
        let archive = Archive::open(&path)?;
        let put =
            |kind, fields, links| fixture::put(&archive, kind, "series", "lab", fields, links);
        let question = put(Kind::Question, json!({}), vec![])?;
        let csv = b"sample,value\n1,6\n".as_slice();
        let data = if captured {
            archive.capture(csv, "text/csv", 1024, Id::blob(PUBLIC))?
        } else {
            archive.blob(csv, Id::blob(PUBLIC))?.id
        };
        let rows =
            json!({"profile":"table-rows","selector":{"ranges":[[1,2]],"columns":["value"]}});
        let mut source = link("source-input", data);
        source.qualifier = rows.to_string();
        let observation = put(
            Kind::Occurrence,
            json!({}),
            vec![link("question", question), source.clone()],
        )?;
        let old = archive.snapshot_id("measurements", Default::default())?;
        let evidence = archive
            .blob(b"row 1 was transcribed twice", Id::blob(PUBLIC))?
            .id;
        let correct = |target| {
            put(
                Kind::Notice,
                json!({"action":"correct-input","reason":"transcription error","coverage":rows}),
                vec![link("source-version", target), link("evidence", evidence)],
            )
        };
        let notice = correct(data)?;
        let payload = Id::blob(csv);
        let payload_notice = correct(payload)?;
        let signature = fixture::sign(&archive, notice, "lab", "input-correction", 1)?;
        let key = hex::encode(fixture::fixture_key(1).verifying_key().to_bytes());
        let policy = fixture::put(
            &archive,
            Kind::Policy,
            "series",
            "research-policy",
            json!({"input_correction_keys":{"lab":{(data.to_string()):[key]}}}),
            vec![],
        )?;
        let corrected = archive.snapshot_id("measurements", [old].into())?;
        let impact = archive.impact_head(corrected, notice, 100, Some(policy))?;
        assert_eq!(impact.correction_authority, Some(signature));
        assert_eq!(impact.by_kind["occurrence"], [observation].into());
        let inspect = |head: Id, budget| {
            run(
                &path,
                root,
                &[
                    "question",
                    &question.to_string(),
                    "--head",
                    &head.to_string(),
                    "--budget",
                    budget,
                ],
            )
        };
        let has_link = |records: &[Value], id, edge: &naome_protocol::profile::Link| {
            records.iter().any(|r| {
                r["id"] == json!(id) && r["links"].as_array().unwrap().contains(&json!(edge))
            })
        };
        for (head, expected) in [(old, false), (corrected, true)] {
            let report = inspect(head, "100")?;
            assert_eq!(report["limited_coverage"], false);
            let records = report["records"].as_array().unwrap();
            assert!(records.iter().any(|r| r["id"] == json!(observation)));
            assert!(has_link(records, observation, &source));
            assert_eq!(
                has_link(records, notice, &link("source-version", data)),
                expected
            );
            assert_eq!(
                has_link(records, payload_notice, &link("source-version", payload)),
                expected
            );
            assert_eq!(records.iter().any(|r| r["id"] == json!(notice)), expected);
            assert_eq!(
                records.iter().any(|r| r["id"] == json!(payload_notice)),
                expected
            );
        }
        let limited = inspect(corrected, "1")?;
        assert_eq!(limited["limited_coverage"], true);
        // Reading the descriptor costs a record. The raw blob instead reaches the backlink scan.
        let expected_limit = if captured {
            "record_budget"
        } else {
            "candidate_budget"
        };
        assert!(
            limited["coverage_reasons"]
                .as_array()
                .unwrap()
                .contains(&json!(expected_limit))
        );

        archive.withdraw(payload)?;
        let withdrawn = archive.snapshot_id("measurements", [corrected].into())?;
        let report = inspect(withdrawn, "100")?;
        assert_eq!(report["limited_coverage"], true);
        assert_eq!(report["unavailable_inputs"], json!([payload]));
        assert!(
            report["coverage_reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("unavailable_input"))
        );
        let records = report["records"].as_array().unwrap();
        assert!(records.iter().any(|r| r["id"] == json!(observation)));
        assert!(records.iter().any(|r| r["id"] == json!(notice)));
        assert!(records.iter().any(|r| r["id"] == json!(payload_notice)));
        assert_eq!(has_link(records, observation, &source), captured);
        assert_eq!(
            has_link(records, notice, &link("source-version", data)),
            captured
        );
        assert!(!has_link(
            records,
            payload_notice,
            &link("source-version", payload)
        ));
    }
    Ok(())
}

#[test]
fn select_reports_unavailable_inputs_and_retries_at_a_complete_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let put = |kind, fields, links| fixture::put(&archive, kind, "series", "lab", fields, links);
    let before_question = archive.snapshot_id("empty", Default::default())?;
    let question = put(
        Kind::Question,
        json!({"objective":"loss","loss_unit":"points","losses":[[0,10],[10,0]],"prior_masses":[1,1]}),
        vec![],
    )?;
    let plan = json!({"action_type":"observation","objective":"loss","costs":{},
        "observation_model":{"losses":[[0,10],[10,0]],"joint_masses":[[1,0],[0,1]],
        "loss_unit":"points","acquisition_cost":1}});
    let first = put(Kind::Plan, plan.clone(), vec![link("question", question)])?;
    let original = archive.snapshot_id("plans", Default::default())?;
    let source = Id::blob(b"calibration");
    let second = put(
        Kind::Plan,
        plan,
        vec![link("question", question), link("source-input", source)],
    )?;
    let incomplete = archive.snapshot_id("plans", [original].into())?;
    let request = json!({"question":question,"proposals":[first,second],"ceilings":{},
        "objective":"loss","loss_unit":"points"});
    fs::write(root.join("request.json"), serde_json::to_vec(&request)?)?;
    for (head, missing) in [
        (before_question, question),
        (original, second),
        (incomplete, source),
    ] {
        let before = run(&path, root, &["status"])?;
        let failed = invoke(&path, root, &["select", &head.to_string(), "request.json"])?;
        assert!(!failed.status.success());
        let error: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(error["code"], "selection_inputs_unavailable");
        assert_eq!(error["inputs"], json!([missing]));
        assert_eq!(run(&path, root, &["status"])?, before);
    }
    archive.blob(b"calibration", Id::blob(PUBLIC))?;
    let complete = archive.snapshot_id("plans", [incomplete].into())?;
    let mut invalid = request.clone();
    invalid["question"] = json!(first);
    let rejected = invoke_stdin(
        &path,
        root,
        &["select", &complete.to_string(), "-"],
        &serde_json::to_vec(&invalid)?,
    )?;
    assert!(!rejected.status.success());
    assert_ne!(
        serde_json::from_slice::<Value>(&rejected.stderr)?["code"],
        "selection_inputs_unavailable"
    );
    for field in ["loss_unit", "objective"] {
        let mut wrong = request.clone();
        wrong[field] = json!("unregistered");
        let before = fs::read(&path)?;
        let failed = invoke_stdin(
            &path,
            root,
            &["select", &complete.to_string(), "-"],
            &serde_json::to_vec(&wrong)?,
        )?;
        assert!(!failed.status.success());
        let error: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(error["code"], "selection_request_mismatch");
        assert_eq!(error["field"], field);
        assert_eq!(fs::read(&path)?, before);
    }
    let selection = run(
        &path,
        root,
        &["select", &complete.to_string(), "request.json"],
    )?;
    let result = archive.snapshot_id("plans", [complete].into())?;
    let shown = run(
        &path,
        root,
        &["show", &result.to_string(), identifier(&selection)],
    )?;
    assert_eq!(shown["fields"]["status"], "selected");
    Ok(())
}

#[test]
fn label_selectors_are_exclusive_at_every_horizon_and_on_training_readback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("labels.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    query.budget = 8;
    let (partial, receipt) = archive.assess_and_deposit(case.s0, &query)?;
    assert!(!receipt.horizon_complete);
    let view = archive.snapshot("receipts", [case.published].into())?;
    for id in [partial, case.receipts[2]] {
        for name in ["", "  "] {
            let failed = invoke(
                &path,
                root,
                &[
                    "label",
                    &view.id()?.to_string(),
                    &id.to_string(),
                    "synthetic",
                    "--check",
                    name,
                ],
            )?;
            assert!(!failed.status.success());
            assert_eq!(
                serde_json::from_slice::<Value>(&failed.stderr)?["code"],
                "invalid_label_selector"
            );
        }
        let before = fs::read(&path)?;
        let failed = invoke(
            &path,
            root,
            &[
                "label",
                &view.id()?.to_string(),
                &id.to_string(),
                "synthetic",
                "--check",
                "arithmetic replay",
                "--condition",
                &case.calibration.to_string(),
            ],
        )?;
        assert!(!failed.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&failed.stderr)?["code"],
            "invalid_label_selector"
        );
        assert_eq!(fs::read(&path)?, before);
    }

    // Reconstruct a label accepted by the former writer on an incomplete horizon.
    let check = archive.label(
        &view,
        partial,
        "synthetic",
        LabelSelector::Check("arithmetic replay"),
    )?;
    let labels = archive.snapshot("labels", [view.id()?].into())?;
    let mut mixed = archive.read(&labels, check, "read")?;
    assert_eq!(mixed.fields["value"], "unknown");
    mixed.inputs.push(link("condition", case.calibration));
    let mixed = archive.document(&mixed, Id::blob(PUBLIC))?;
    let head = archive.snapshot_id("historical labels", [labels.id()?].into())?;
    let plan = archive
        .read(&view, query.arguments[0], "read")?
        .one("plan")?;
    for standing in ["historical", "current"] {
        let request = json!({"feature_cutoff":case.feature_cutoff, "label_head":head,
            "policy":case.policy, "examples":[{"features":[plan], "label":mixed, "partition":"train"}],
            "standing":standing, "independent_roles":[], "binary":false});
        let output = invoke_stdin(&path, root, &["train", "-"], &serde_json::to_vec(&request)?)?;
        assert!(output.status.success());
        let training: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            training["rows"][0]["rejection"]["code"],
            "invalid_label_selector"
        );
    }
    Ok(())
}

#[test]
fn question_distinguishes_external_and_malformed_assessments_from_native_reports() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("question.sqlite");
    let archive = Archive::open(&path)?;
    let put =
        |kind, fields, links| fixture::put(&archive, kind, "field survey", "study", fields, links);
    let policy = fixture::put(
        &archive,
        Kind::Policy,
        "review",
        "research-policy",
        json!({"keys":{}}),
        vec![],
    )?;
    let question = put(
        Kind::Question,
        json!({"title":"What does the survey establish?"}),
        vec![],
    )?;
    let claim = put(
        Kind::Claim,
        json!({"predicate":"raw-change-above","threshold":10,"unit":"um"}),
        vec![link("question", question)],
    )?;
    let reading = put(
        Kind::Occurrence,
        json!({"positions":[0,20],"unit":"um"}),
        vec![],
    )?;
    let argument = put(
        Kind::Argument,
        json!({"method":"recorded-difference"}),
        vec![link("claim", claim), link("reading", reading)],
    )?;
    let original = archive.snapshot_id("original", Default::default())?;
    let q = serde_json::from_value(
        json!({"target":claim,"arguments":[argument],"policy":policy,"budget":100}),
    )?;
    let (native, _) = archive.assess_and_deposit(original, &q)?;
    let head = archive.snapshot("receipt", [original].into())?;
    let valid = archive.read(&head, native, "read")?;
    let mut reports = vec![(native, "native")];
    let task = json!({"key":{"code":"review"},"message":"Review the evidence"});
    for (path, value) in [
        ("/open_tasks", json!([task, task])),
        ("/argument_evidence/0/checks/end", json!(99)),
        ("/argument_evidence/0/branches/end", json!(99)),
        ("/argument_evidence/0/branches/end", json!(0)),
    ] {
        let mut malformed = valid.clone();
        *malformed
            .fields
            .get_mut("original_transcript")
            .unwrap()
            .pointer_mut(path)
            .unwrap() = value;
        reports.push((
            archive.document(&malformed, Id::blob(PUBLIC))?,
            "invalid_native",
        ));
    }
    let mut incomplete = valid.clone();
    incomplete.fields.get_mut("original_transcript").unwrap()["unscanned_records_from"] =
        json!(argument);
    reports.push((
        archive.document(&incomplete, Id::blob(PUBLIC))?,
        "invalid_native",
    ));
    let external = put(
        Kind::Assessment,
        json!({"predicate":"observed","result":"unresolved"}),
        vec![link("claim", claim)],
    )?;
    let head = archive.snapshot_id("reports", [head.id()?].into())?;
    let view = run(
        &path,
        root,
        &[
            "question",
            &question.to_string(),
            "--head",
            &head.to_string(),
        ],
    )?;
    assert_eq!(view["coverage_reasons"], json!([]));
    assert_eq!(view["limited_coverage"], false);
    reports.push((external, "external"));
    for (id, status) in reports {
        let record = view["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == json!(id))
            .unwrap();
        assert_eq!(record["assessment_status"], status);
        assert_eq!(
            record["reported_standing"].as_str(),
            (id == native).then_some("supported")
        );
    }
    Ok(())
}

#[test]
fn withdrawn_manifest_prevents_receipt_deposit_on_both_inventory_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let snapshot = archive.head(case.s0)?;
    let mut query = case.queries[2].clone();
    let (original, _) = archive.assess_and_deposit(case.s0, &query)?;
    assert!(archive.replay_local_assessment(original)?.matches);
    query.budget += 1;
    let receipt = assess(&archive, &snapshot, &query)?;
    archive.withdraw(case.s0)?;
    let before = fs::read(&path)?;
    let rejected = invoke_stdin(
        &path,
        root,
        &["assess", &case.s0.to_string(), "-"],
        &serde_json::to_vec(&query)?,
    )?;
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&rejected.stderr)?["code"],
        "snapshot_manifest_withdrawn"
    );
    let error = deposit_receipt(&archive, &snapshot, &query, &receipt).unwrap_err();
    assert_eq!(
        error.downcast_ref::<ArchiveError>(),
        Some(&ArchiveError::SnapshotManifestWithdrawn)
    );
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn repeated_query_references_fail_at_every_public_assessment_entry_point() -> Result<()> {
    use naome_protocol::evaluation::DuplicateQueryReference;
    let db = Archive::memory()?;
    let case = fixture::seed(&db)?;
    let head = db.head(case.s0)?;
    let receipt = assess(&db, &head, &case.queries[2])?;
    for (field, id) in [
        ("previous_receipts", case.receipts[2]),
        ("required_notices", case.calibration),
    ] {
        let mut query = case.queries[2].clone();
        if field == "previous_receipts" {
            query.previous_receipts = vec![id, id];
        } else {
            query.required_notices = vec![id, id];
        }
        for error in [
            assess(&db, &head, &query).unwrap_err(),
            deposit_receipt(&db, &head, &query, &receipt).unwrap_err(),
            db.assess_and_deposit(case.s0, &query).unwrap_err(),
        ] {
            let duplicate = error.downcast_ref::<DuplicateQueryReference>().unwrap();
            assert_eq!((duplicate.field, duplicate.id), (field, id));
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
    let case = fixture::seed(&archive)?;
    let notice = fixture::notice(&archive, case.calibration, 80, 1)?;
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
        let error: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(error["code"], "duplicate_query_reference");
        assert_eq!(error["field"], "required_notices");
        assert_eq!(error["id"], json!(notice));
        assert_eq!(run(&path, root, &["status"])?, status);
        assert_eq!(run(&path, root, &["snapshot", "atomic receipt"])?, head);
    }
    query.required_notices.pop();
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    let receipt = run(&path, root, &["assess", &head, "query.json"])?;
    let piped = invoke_stdin(
        &path,
        root,
        &["assess", &head, "-"],
        &serde_json::to_vec(&query)?,
    )?;
    assert!(piped.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&piped.stdout)?, receipt);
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
    let help = invoke(&path, root, &["assess", "--help"])?;
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout)?;
    let limits = &run(&path, root, &["capabilities"])?["assessment_limits"];
    let mib = |field: &str| limits[field].as_u64().unwrap() >> 20;
    assert!(help.contains(&format!("defaults to {} MiB", mib("default_bytes"))));
    assert!(help.contains(&format!("up to {} MiB", mib("max_bytes"))));
    assert!(!help.contains(&format!("up to {} MiB", mib("default_bytes"))));
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    let evidence = archive
        .blob(b"Independent measurement evidence", public)?
        .id;
    let mut argument = archive.read_head(case.s0, query.arguments[0], "read")?;
    argument.inputs.push(link("evidence", evidence));
    query.arguments = archive.document(&argument, public)?.into();
    let snapshot = archive.snapshot("receipt budget", Default::default())?;
    let head = snapshot.id()?.to_string();
    let transcript = assess(&archive, &snapshot, &query)?;
    assert!(transcript.dependencies.contains(&evidence));
    let before = fs::read(&path)?;
    for (steps, bytes) in [
        (100_001, default_byte_limit()),
        (100_000, MAX_EVALUATION_BYTE_LIMIT + 1),
    ] {
        query.budget = steps;
        query.byte_limit = bytes;
        assert!(deposit_receipt(&archive, &snapshot, &query, &transcript).is_err());
        fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
        let rejected = invoke(&path, root, &["assess", &head, "query.json"])?;
        assert!(!rejected.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&rejected.stderr)?["code"],
            "assessment_limit_exceeded"
        );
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
fn json_sessions_recover_per_line_and_stop_at_the_same_byte_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sessions.sqlite");
    let archive = Archive::open(&path)?;
    let study = fixture::seed(&archive)?;
    let head = study.s0;
    drop(archive);
    for (command, request) in [
        (
            "assess-session",
            json!({"head":head, "query":study.queries[2]}),
        ),
        (
            "search-session",
            json!({"op":"find","head":head,"query":study.queries[2].target}),
        ),
    ] {
        let good = serde_json::to_vec(&request)?;
        let mut line = good.clone();
        line.resize(65_535, b' ');
        let input = [line.as_slice(), b"\n\xff\n{\n", &good].concat();
        let out = invoke_stdin(&path, dir.path(), &[command], &input)?;
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let replies: Vec<Value> = String::from_utf8(out.stdout)?
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        assert_eq!(replies.len(), 4);
        assert!(replies[0].get("ok").is_some(), "{command}: {}", replies[0]);
        assert_eq!(replies[1]["code"], "invalid_json");
        assert_eq!(replies[2]["code"], "invalid_json");
        assert!(replies[3].get("ok").is_some());
        // The delimiter counts. A terminal error never executes a truncated request.
        line.extend_from_slice(b" \n");
        let out = invoke_stdin(&path, dir.path(), &[command], &line)?;
        assert!(!out.status.success() && out.stdout.is_empty());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "session_request_too_large");
        assert_eq!(err["maximum_bytes"], 65_536);
        assert_eq!(err["terminal"], true);
    }
    Ok(())
}

#[test]
fn assessment_session_reuses_verified_records_at_new_heads_and_observes_withdrawal() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let path = root.join("session.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let public = Id::blob(PUBLIC);
    let mut query = case.queries[2].clone();
    let evidence = archive.blob(b"Additional field observation", public)?.id;
    let mut argument = archive.read_head(case.s0, query.arguments[0], "read")?;
    let mut stability = archive.read_head(case.s0, argument.one("stability")?, "read")?;
    stability.inputs.push(link("source-input", evidence));
    let stability = archive.document(&stability, public)?;
    argument
        .inputs
        .iter_mut()
        .find(|edge| edge.role == "stability")
        .unwrap()
        .target = stability;
    query.arguments = archive.document(&argument, public)?.into();
    let first = archive.snapshot_id("before correction", [case.published].into())?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(root)
        .env("NAO_ARCHIVE", &path)
        .arg("assess-session")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut requests = child.stdin.take().unwrap();
    let mut responses = BufReader::new(child.stdout.take().unwrap());
    let mut score = |head: Id, query: &naome_protocol::evaluation::Query| -> Result<Value> {
        serde_json::to_writer(&mut requests, &json!({"head": head, "query": query}))?;
        requests.write_all(b"\n")?;
        requests.flush()?;
        let mut line = String::new();
        responses.read_line(&mut line)?;
        let response: Value = serde_json::from_str(&line)?;
        ensure!(response["ok"].is_object(), "{response}");
        let cold = invoke_stdin(
            &path,
            root,
            &["assess", &head.to_string(), "-"],
            &serde_json::to_vec(query)?,
        )?;
        ensure!(
            cold.status.success(),
            "{}",
            String::from_utf8_lossy(&cold.stderr)
        );
        let cold: Value = serde_json::from_slice(&cold.stdout)?;
        assert_eq!(response["ok"]["id"], cold["id"]);
        assert_eq!(response["ok"]["receipt"], cold["receipt"]);
        assert_eq!(response["ok"]["coverage_reasons"], cold["coverage_reasons"]);
        Ok(response["ok"].clone())
    };

    let original = score(first, &query)?;
    assert_eq!(original["receipt"]["result"], "supported");
    assert_eq!(original["notice_scan_work"]["reused_records"], 0);

    let notice = fixture::notice(&archive, case.calibration, 80, 1)?;
    let updated = archive.snapshot_id("after correction", [first].into())?;
    let newer = score(updated, &query)?;
    assert_eq!(newer["receipt"]["result"], "refuted");
    assert_eq!(newer["receipt"]["applicable_notices"], json!([notice]));
    assert_eq!(
        newer["notice_scan_work"]["reused_records"],
        original["notice_scan_work"]["decoded_records"]
    );
    assert!(
        newer["notice_scan_work"]["decoded_records"]
            .as_u64()
            .unwrap()
            >= 3
    );

    let historical = score(first, &query)?;
    assert_eq!(historical["id"], original["id"]);
    assert_eq!(historical["notice_scan_work"]["decoded_records"], 0);
    let mut limited = query.clone();
    limited.budget = 1;
    let partial = score(first, &limited)?;
    assert_eq!(partial["receipt"]["horizon_complete"], false);
    assert_eq!(
        partial["coverage_reasons"],
        json!({"step_budget": [partial["receipt"]["unscanned_records_from"]]})
    );

    archive.withdraw(evidence)?;
    let after_withdrawal = score(updated, &query)?;
    assert_eq!(after_withdrawal["notice_scan_work"]["reused_records"], 0);
    assert_eq!(after_withdrawal["receipt"]["result"], "unresolved");
    assert_eq!(
        after_withdrawal["coverage_reasons"],
        json!({"unavailable_input":[evidence]})
    );
    assert!(
        after_withdrawal["receipt"]["frontier"]
            .as_array()
            .unwrap()
            .contains(&json!(evidence))
    );

    drop(requests);
    assert!(child.wait()?.success());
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
            public,
        )?;
    }
    let snapshot = archive.snapshot("question inventory", Default::default())?;
    let head = snapshot.id()?.to_string();
    let target = claim.to_string();
    let before = fs::read(&path)?;
    let page = run(&path, root, &["discover", &head, "--budget", "3"])?;
    let graph = run(&path, root, &["explain", &head, &target, "--budget", "3"])?;
    assert_eq!(page["after"], graph["unscanned"]["after"]);
    let cursor = page["after"].as_str().unwrap();
    let next = run(
        &path,
        root,
        &["discover", &head, "--budget", "3", "--after", cursor],
    )?;
    let graph = run(
        &path,
        root,
        &[
            "explain", &head, &target, "--budget", "3", "--after", cursor,
        ],
    )?;
    assert_eq!(next["after"], graph["unscanned"]["after"]);
    for purpose in ["read", "train"] {
        let mut after = None;
        let mut seen = 0;
        let mut finished = false;
        for _ in 0..8 {
            let args = [
                "explain",
                &head,
                &target,
                "--budget",
                "3",
                "--purpose",
                purpose,
            ];
            let mut command = args.to_vec();
            let cursor =
                after.map(|cursor: naome_protocol::store::RecordCursor| cursor.to_string());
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
    let zero = invoke(&path, root, &["explain", &head, &target, "--budget", "0"])?;
    assert!(!zero.status.success());
    assert!(String::from_utf8_lossy(&zero.stderr).contains("positive page budget"));
    assert!(
        archive
            .argument_graph(&snapshot, claim, "read", 0, 32)
            .is_err()
    );
    let invalid = invoke(
        &path,
        root,
        &["explain", &head, &target, "--after", &public.to_string()],
    )?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("scan cursor"));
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
    )?;
    let withheld = archive
        .blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
        .id;
    let private = archive.capture(&b"restricted"[..], "text/plain", 10, withheld)?;
    let head = archive.snapshot_id("capture", Default::default())?;
    let document = archive.read_head(head, descriptor, "read")?;
    assert_eq!(document.scope, "ordered-chunks");
    let chunk = document.roles("chunk").last().unwrap();
    let recover = |id: Id, name: &str, budget: &str| {
        invoke(
            &path,
            root,
            &[
                "recover",
                &head.to_string(),
                &id.to_string(),
                name,
                "--bytes",
                budget,
            ],
        )
    };
    let failure = |id, name: &str, budget: &str, code: &str| -> Result<Value> {
        let output = recover(id, name, budget)?;
        assert!(!output.status.success() && output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr)?;
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["head"], json!(head));
        assert_eq!(error["descriptor"], json!(id));
        Ok(error)
    };

    let before = fs::read(&path)?;
    let short = failure(
        descriptor,
        "complete.bin",
        "699999",
        "payload_budget_exhausted",
    )?;
    assert_eq!(short["budget_bytes"], 699_999);
    assert_eq!(short["required_bytes"], 700_000);
    assert_eq!(short["next_action"], "increase_byte_budget");
    assert!(!root.join("complete.bin").exists());
    let recovered = recover(
        descriptor,
        "complete.bin",
        &short["required_bytes"].to_string(),
    )?;
    assert!(recovered.status.success());
    assert_eq!(serde_json::from_slice::<u64>(&recovered.stdout)?, 700_000);
    assert_eq!(fs::read(root.join("complete.bin"))?, content);
    fs::write(root.join("existing.bin"), b"keep original bytes")?;
    let exists = failure(descriptor, "existing.bin", "700000", "output_exists")?;
    assert_eq!(exists["next_action"], "choose_new_output");
    assert_eq!(fs::read(root.join("existing.bin"))?, b"keep original bytes");
    failure(chunk, "invalid.bin", "700000", "invalid_payload_descriptor")?;
    assert!(!root.join("invalid.bin").exists());
    let denied = failure(private, "private.bin", "0", "payload_input_unavailable")?;
    assert_eq!(denied["input"], json!(private));
    assert!(denied.get("required_bytes").is_none());
    assert!(
        !denied
            .to_string()
            .contains(&Id::blob(b"restricted").to_string())
    );
    assert!(!root.join("private.bin").exists());
    assert_eq!(fs::read(&path)?, before);

    archive.withdraw(chunk)?;
    let incomplete = failure(
        descriptor,
        "incomplete.bin",
        "700000",
        "payload_input_unavailable",
    )?;
    assert_eq!(incomplete["input"], json!(chunk));
    assert_eq!(incomplete["next_action"], "obtain_readable_input");
    assert!(!root.join("incomplete.bin").exists());
    Ok(())
}

#[test]
fn a_detached_receipt_uses_its_verified_enclosing_snapshot() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("receipt recipient.sqlite");
    let source = Archive::memory()?;
    let case = fixture::seed(&source)?;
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

    let narrow_path = directory.path().join("selected recipient.sqlite");
    let narrow = source
        .selected_snapshot("receipt inputs", Default::default(), [receipt].into())?
        .id()?;
    let mut narrow_recipient = Archive::open(&narrow_path)?;
    let only_inputs = source.export_exchange_page(narrow, None, 1024)?;
    assert!(
        narrow_recipient
            .import_pinned_exchange_page(narrow, &only_inputs)?
            .complete
    );
    drop(narrow_recipient);

    let receipt = receipt.to_string();
    let direct = invoke(&path, directory.path(), &["replay", &receipt])?;
    let outside = invoke(
        &narrow_path,
        directory.path(),
        &["replay", &receipt, "--head", &narrow.to_string()],
    )?;
    for (rejected, code) in [
        (direct, "receipt_horizon_not_admitted"),
        (outside, "receipt_inventory_outside_view"),
    ] {
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&rejected.stderr)?["code"],
            code
        );
    }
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
fn question_view_includes_the_measurement_trials_plan_linked_claims() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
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
fn blob_reports_withdrawal_for_inline_and_extent_payloads_after_reopen() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive.sqlite");
    for size in [32, naome_protocol::store::custody::BLOCK + 1] {
        let data = vec![21; size];
        fs::write(root.join("bytes"), &data)?;
        let id = Id::blob(&data).to_string();
        let reported = |availability| json!({"id": id, "availability": availability});
        assert_eq!(run(&path, root, &["blob", "bytes"])?, reported("available"));
        assert!(invoke(&path, root, &["withdraw", &id])?.status.success());
        assert_eq!(run(&path, root, &["blob", "bytes"])?, reported("withdrawn"));
        let wrong_access = Id::blob(READ_ONLY).to_string();
        assert!(
            !invoke(&path, root, &["blob", "bytes", "--access", &wrong_access])?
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
            identifier(&stream["id"]),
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
            identifier(&stream["id"]),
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
    let stream: Id = identifier(&stream["id"]).parse()?;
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

#[test]
fn put_respects_explicit_profile_for_identical_observation_fields() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("observations.sqlite");
    let caps = run(&db, root, &["capabilities"])?;
    let general = identifier(&caps["profile"]);
    let measurement = identifier(&caps["measurement_profile"]);
    let observation = json!({"kind":"occurrence","subject":"edition","scope":"editorial",
        "fields":{"gauge":"A","positions":[1,2],"mode":"verse","event":2,"unit":"line","source":"folio 1"},
        "inputs":[]});
    fs::write(
        root.join("observation.json"),
        serde_json::to_vec(&observation)?,
    )?;
    let put = |profile| {
        run(
            &db,
            root,
            &["put", "observation.json", "--profile", profile],
        )
    };
    let research = put(general)?;
    let paired = put(measurement)?;
    assert_ne!(research, paired);
    assert_eq!(run(&db, root, &["put", "observation.json"])?, paired);
    let head = run(&db, root, &["snapshot", "declared profiles"])?;
    run(
        &db,
        root,
        &["export", identifier(&head), "observations.json"],
    )?;
    let recipient = root.join("recipient.sqlite");
    assert_eq!(
        run(
            &recipient,
            root,
            &[
                "import",
                "observations.json",
                "--expected-head",
                identifier(&head)
            ]
        )?["head"],
        head
    );
    for (id, profile) in [(&research, general), (&paired, measurement)] {
        let doc = run(
            &recipient,
            root,
            &["show", identifier(&head), identifier(id)],
        )?;
        let mut expected = observation.clone();
        if profile == general {
            expected["profile"] = json!(general);
        }
        assert_eq!(doc, expected);
        fs::write(root.join("observation.json"), serde_json::to_vec(&doc)?)?;
        assert_eq!(&run(&recipient, root, &["put", "observation.json"])?, id);
        if profile == general {
            assert!(put(measurement).is_err());
        }
    }
    let mut unrelated = observation;
    unrelated["fields"]["verse form"] = json!("sestina");
    fs::write(
        root.join("observation.json"),
        serde_json::to_vec(&unrelated)?,
    )?;
    assert!(put(measurement).is_err());
    assert!(put(general).is_ok());
    Ok(())
}

#[test]
fn put_rejects_duplicate_keys_before_deposit_including_inside_arrays() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("study.sqlite");
    let write = |fields: &str| {
        fs::write(
            root.join("doc.json"),
            format!(
                r#"{{"kind":"question","subject":"verse","scope":"edition","fields":{fields}}}"#
            ),
        )
    };
    for fields in [
        r#"{"threshold":1,"threshold":2}"#,
        r#"{"readings":[{"threshold":1,"thresh\u006fld":2}]}"#,
    ] {
        write(fields)?;
        let output = invoke(&db, root, &["put", "doc.json"])?;
        assert!(!output.status.success());
        let piped = invoke_stdin(&db, root, &["put", "-"], &fs::read(root.join("doc.json"))?)?;
        assert!(!piped.status.success());
        let report: Value = serde_json::from_slice(&piped.stderr)?;
        assert_eq!(piped.stderr, output.stderr);
        assert_eq!(report["code"], "invalid_json");
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("duplicate key \"threshold\"")
        );
        assert!(!db.exists());
    }
    write(r#"{"é":[{"threshold":1},{"threshold":2}],"e\u0301":null}"#)?;
    let id = run(&db, root, &["put", "doc.json"])?;
    let piped = invoke_stdin(&db, root, &["put", "-"], &fs::read(root.join("doc.json"))?)?;
    assert!(piped.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&piped.stdout)?, id);
    let head = run(&db, root, &["snapshot", "edition"])?;
    let read = run(&db, root, &["show", identifier(&head), identifier(&id)])?;
    assert_eq!(
        read["fields"],
        json!({"é":[{"threshold":1},{"threshold":2}],"e\u{301}":null})
    );
    Ok(())
}

#[test]
fn json_import_accepts_only_manifests_the_archive_can_reopen() -> Result<()> {
    use naome_protocol::store::Manifest;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("recipient.db");
    let bytes = include_bytes!("../spec/examples/exchange.json");
    let mut bundle: Value = serde_json::from_slice(bytes)?;
    let mut manifest: Manifest = serde_json::from_value(bundle["snapshot"].clone())?;
    manifest.source.clear();
    bundle["head"] = json!(manifest.id()?);
    bundle["snapshot"] = json!(manifest);
    fs::write(root.join("transfer.json"), serde_json::to_vec(&bundle)?)?;
    let untrusted = invoke(&path, root, &["import", "transfer.json"])?;
    assert!(!untrusted.status.success() && !path.exists());
    assert!(String::from_utf8_lossy(&untrusted.stderr).contains("--expected-head"));
    let refused = invoke(&path, root, &["import", "transfer.json", "--trust-sender"])?;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("invalid snapshot commitment"));
    let payload = identifier(&bundle["packets"][1]["id"]);
    let db = rusqlite::Connection::open(&path)?;
    let admitted: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE id=?)",
        [payload],
        |row| row.get(0),
    )?;
    assert!(!admitted);

    fs::write(root.join("transfer.json"), bytes)?;
    let accepted = run(&path, root, &["import", "transfer.json", "--trust-sender"])?;
    assert_eq!(accepted["trust_basis"], "sender-supplied-blob-access");
    let reader = Archive::open_for_read(path)?;
    assert_eq!(
        reader.head(identifier(&accepted["head"]).parse()?)?.source,
        serde_json::from_slice::<Value>(bytes)?["snapshot"]["source"]
            .as_str()
            .unwrap()
    );
    Ok(())
}

#[test]
fn import_reports_the_receivers_cursor_and_resumes_after_reopen() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let source = root.join("source");
    let path = root.join("receiver");
    let sender = Archive::open(&source)?;
    for i in 0..6u8 {
        sender.blob(&[i], Id::blob(PUBLIC))?;
    }
    let head = sender.snapshot_id("paged", Default::default())?.to_string();
    let export = |name, after: &Value, limit| {
        let mut args = vec!["export", &head, name, "--limit", limit];
        if let Some(after) = after.as_str() {
            args.extend(["--after", after]);
        }
        run(&source, root, &args)
    };
    let import = |name| run(&path, root, &["import", name, "--expected-head", &head]);
    let status = || run(&path, root, &["import-status", &head]);
    let mismatch = |name, expected: &Value, received: &Value| -> Result<Value> {
        let before = status()?;
        let failed = invoke(
            &path,
            root,
            &[
                "import",
                name,
                "--expected-head",
                &head,
                "--max-staged-bytes",
                "1",
            ],
        )?;
        assert!(!failed.status.success() && failed.stdout.is_empty());
        let error: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(error["code"], "exchange_cursor_mismatch", "{error}");
        assert_eq!(error["head"], head);
        assert_eq!(error.get("expected_after"), Some(expected));
        assert_eq!(error.get("received_after"), Some(received));
        assert_eq!(
            error["next_action"],
            if expected.is_null() {
                "request_first_page"
            } else {
                "request_page_after_cursor"
            }
        );
        assert_eq!(status()?, before);
        assert!(Archive::open_for_read(&path)?.head(head.parse()?).is_err());
        Ok(error)
    };
    run(&path, root, &["init"])?;
    let first = export("first", &Value::Null, "2")?;
    let next = &first["continuation"];
    let second = export("second", next, "2")?;
    export("overlap", &Value::Null, "3")?;
    export("tail", &second["continuation"], "1024")?;
    mismatch("second", &Value::Null, next)?;
    let acknowledged = import("first")?;
    assert_eq!(acknowledged["continuation"], *next);
    assert_eq!(import("first")?, acknowledged);
    mismatch("tail", next, &second["continuation"])?;
    let error = mismatch("overlap", next, &Value::Null)?;
    export("resumed", &error["expected_after"], "2")?;
    assert_eq!(import("resumed")?["continuation"], second["continuation"]);
    assert_eq!(
        run(&path, root, &["import-cancel", &head])?["cancelled"],
        true
    );
    mismatch("second", &Value::Null, next)?;
    import("first")?;
    import("second")?;
    let complete = import("tail")?;
    assert_eq!(complete["complete"], true);
    assert_eq!(import("first")?["checkpoint"], complete["checkpoint"]);
    assert_eq!(status()?["staging"]["charged_bytes"], 0);
    let receiver = Archive::open_for_read(&path)?;
    assert_eq!(
        receiver.resolve_head(head.parse()?, Id::blob(&[5]), "read")?,
        [5]
    );
    Ok(())
}

#[test]
fn paged_import_quota_and_cancel_survive_reopen_and_protect_shared_bytes() -> Result<()> {
    use std::collections::BTreeMap;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("recipient.db");
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut data = BTreeMap::new();
    for n in 0..6u8 {
        let bytes = vec![n; 1024];
        data.insert(source.blob(&bytes, public)?.id, bytes);
    }
    let ids: Vec<_> = data.keys().copied().collect();
    let first = source.seal_members(
        "first",
        Default::default(),
        [public, ids[0], ids[1], ids[2], ids[5]].into(),
    )?;
    let second = source.seal_members(
        "second",
        Default::default(),
        [public, ids[0], ids[3], ids[5]].into(),
    )?;
    let write_pages = |cut: &naome_protocol::store::Snapshot, name: &str| -> Result<String> {
        let head = cut.id()?;
        let start = source.export_exchange_page(head, None, cut.objects.len() - 1)?;
        let end = source.export_exchange_page(head, start.progress().continuation, 16)?;
        assert!(!start.progress().complete);
        assert!(end.progress().complete);
        fs::write(
            root.join(format!("{name}-start")),
            serde_json::to_vec(&start)?,
        )?;
        fs::write(root.join(format!("{name}-end")), serde_json::to_vec(&end)?)?;
        Ok(head.to_string())
    };
    let a = write_pages(&first, "first")?;
    let b = write_pages(&second, "second")?;
    let status = |head: &str| run(&path, root, &["import-status", head]);
    let import = |head: &str, file: &str, limit: Option<&str>| {
        let mut args = vec!["import", file, "--expected-head", head];
        if let Some(limit) = limit {
            args.extend(["--max-staged-bytes", limit]);
        }
        invoke(&path, root, &args)
    };
    let concurrent = std::thread::scope(|scope| {
        let first = scope.spawn(|| import(&a, "first-start", None));
        let retry = scope.spawn(|| import(&a, "first-start", None));
        [first.join().unwrap(), retry.join().unwrap()]
    });
    for output in concurrent {
        let output = output?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let charge = status(&a)?["staging"]["charged_bytes"].as_u64().unwrap();
    assert!(charge > 3 * 1024);
    assert!(
        import(&a, "first-start", Some(&charge.to_string()))?
            .status
            .success()
    );
    assert_eq!(status(&a)?["staging"]["charged_bytes"], charge);
    let over = import(&b, "second-start", None)?;
    assert!(!over.status.success());
    let diagnostic: Value = serde_json::from_slice(&over.stderr)?;
    assert_eq!(diagnostic["code"], "staging_limit_exceeded");
    assert_eq!(status(&a)?["staging"]["charged_bytes"], charge);
    assert_eq!(status(&b)?.get("checkpoint"), Some(&Value::Null));
    assert!(
        import(&b, "second-start", Some("1000000"))?
            .status
            .success()
    );
    Archive::open(&path)?.blob(&data[&ids[2]], public)?;
    let second_charge = status(&b)?["checkpoint"]["staged_bytes"].as_u64().unwrap();

    let cancel = |head: &str| run(&path, root, &["import-cancel", head]);
    assert_eq!(cancel(&a)?["cancelled"], true);
    assert_eq!(cancel(&a)?["cancelled"], false);
    assert_eq!(status(&a)?.get("checkpoint"), Some(&Value::Null));
    assert_eq!(status(&a)?["staging"]["charged_bytes"], second_charge);
    let db = rusqlite::Connection::open(&path)?;
    let retained = |id: Id| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM archive_extents WHERE id=?1)
             OR EXISTS(SELECT 1 FROM archive_extent_blocks WHERE id=?1)",
            [id.to_string()],
            |row| row.get::<_, bool>(0),
        )
    };
    assert!(retained(ids[0])?);
    assert!(!retained(ids[1])?);
    assert!(retained(ids[2])?);
    let archive = Archive::open(&path)?;
    let local = archive.snapshot_id("local admission", Default::default())?;
    assert_eq!(archive.resolve_head(local, ids[2], "read")?, data[&ids[2]]);
    assert!(import(&b, "second-end", None)?.status.success());
    assert!(cancel(&b).is_err());
    assert_eq!(status(&b)?["staging"]["charged_bytes"], 0);
    assert_eq!(
        Archive::open_for_read(&path)?.resolve_head(second.id()?, ids[0], "read")?,
        data[&ids[0]]
    );

    let previous = root.join("previous.db");
    run(&previous, root, &["init"])?;
    // The preceding release did not create the paged-import accounting schema.
    rusqlite::Connection::open(&previous)?.execute_batch(
        "DROP TABLE archive_exchange_staged_pages;
         DROP TABLE archive_exchange_usage;
         DROP TABLE archive_exchange_staging_limit;
         DROP INDEX archive_exchange_staged_object;",
    )?;
    let bytes = fs::read(&previous)?;
    for args in [
        vec!["init"],
        vec!["status"],
        vec!["import-status", &a],
        vec!["import", "first-start", "--expected-head", &a],
        vec!["import-cancel", &a],
    ] {
        let rejected = invoke(&previous, root, &args)?;
        assert!(!rejected.status.success());
        let diagnostic: Value = serde_json::from_slice(&rejected.stderr)?;
        assert_eq!(diagnostic["code"], "unsupported_archive_schema");
        assert_eq!(fs::read(&previous)?, bytes);
    }
    Ok(())
}

#[test]
fn import_cancel_preserves_a_missing_path_and_rejects_an_empty_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("archive.sqlite");
    let head = Id::blob(b"import head").to_string();
    let args = ["import-cancel", &head];
    assert_eq!(run(&path, root, &args)?["cancelled"], false);
    assert!(!path.exists());
    fs::File::create_new(&path)?;
    let rejected = invoke(&path, root, &args)?;
    assert!(!rejected.status.success());
    let diagnostic: Value = serde_json::from_slice(&rejected.stderr)?;
    assert_eq!(diagnostic["code"], "unsupported_archive_schema");
    assert!(fs::read(&path)?.is_empty());
    Ok(())
}

#[test]
fn search_failures_have_the_same_codes_on_stderr_and_in_session_responses() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.sqlite");
    run(&path, root, &["init"])?;
    let head = Id::blob(b"unregistered snapshot");
    let query = Id::record(b"exact lookup");
    let request = serde_json::to_string(&json!({"op":"find","head":head,"query":query}))?;
    for code in ["unknown_snapshot", "unsupported_archive_schema"] {
        if code == "unsupported_archive_schema" {
            rusqlite::Connection::open(&path)?
                .execute_batch("DROP TABLE archive_exchange_usage")?;
        }
        let before = fs::read(&path)?;
        let failed = invoke(
            &path,
            root,
            &["find", &query.to_string(), "--head", &head.to_string()],
        )?;
        assert!(!failed.status.success());
        let diagnostic: Value = serde_json::from_slice(&failed.stderr)?;
        assert_eq!(diagnostic["code"], code);
        let session = invoke_stdin(
            &path,
            root,
            &["search-session"],
            format!("{{}}\n{request}\n").as_bytes(),
        )?;
        assert!(session.status.success());
        let responses = String::from_utf8(session.stdout)?;
        let responses: Vec<Value> = responses
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["code"], "invalid_json");
        for response in &responses {
            assert!(response["error"].as_str().is_some_and(|s| !s.is_empty()));
        }
        assert_eq!(responses[1], diagnostic);
        assert_eq!(fs::read(&path)?, before);
    }
    Ok(())
}

#[test]
fn archive_open_checks_object_definitions_with_and_without_a_search_index() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let current = root.join("current.sqlite");
    run(&current, root, &["init"])?;
    let db = rusqlite::Connection::open(&current)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        0
    );
    db.pragma_update(None, "user_version", 42)?;
    db.execute_batch(
        "DROP VIEW available_releases;
         CREATE VIEW available_releases AS SELECT head FROM releases
         -- Exclude withdrawn releases.
         except /* set difference */ SELECT head FROM suspended_releases;",
    )?;
    drop(db);
    run(&current, root, &["snapshot", "working"])?;
    let status = run(&current, root, &["status"])?;
    run(&current, root, &["prepare-search", "--lexical"])?;
    rusqlite::Connection::open(&current)?.execute_batch(
        "DROP INDEX rep_search_sources_entry;
         CREATE INDEX REP_SEARCH_SOURCES_ENTRY on rep_search_sources ( entry );",
    )?;
    assert_eq!(run(&current, root, &["status"])?, status);
    run(&current, root, &["init"])?;

    for change in [
        "ALTER TABLE archive_exchange_usage ADD COLUMN obsolete TEXT",
        "ALTER TABLE attempts DROP COLUMN closure",
        "DROP TRIGGER archive_catalog_append",
        "DROP TABLE reservation_ledger",
        "DROP VIEW available_releases; CREATE VIEW available_releases AS SELECT head FROM releases",
        "ALTER TABLE rep_search_entries RENAME COLUMN has_omissions TO coverage",
        "DROP INDEX rep_search_sources_entry",
        "DROP INDEX custody_restricted_heads;
         CREATE INDEX custody_restricted_heads ON custody_heads(id)
         WHERE json_extract(CAST(data AS TEXT),'$.restricted ')=1",
        "CREATE TABLE rep_search_schema(version INTEGER PRIMARY KEY CHECK(version=8));
         INSERT INTO rep_search_schema VALUES(8)",
        "CREATE TABLE obsolete(value TEXT)",
        "PRAGMA application_id=0",
    ] {
        let path = root.join("incompatible.sqlite");
        fs::copy(&current, &path)?;
        rusqlite::Connection::open(&path)?.execute_batch(change)?;
        let before = fs::read(&path)?;
        for args in [["status"], ["init"]] {
            let output = invoke(&path, root, &args)?;
            assert!(!output.status.success(), "{args:?} accepted {change}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("unsupported archive schema"),
                "{args:?} with {change}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(fs::read(&path)?, before, "{args:?} changed the archive");
        }
    }
    Ok(())
}

#[test]
fn research_handoffs_include_followups_to_followups_at_the_pinned_horizon() -> Result<()> {
    for (field, subject, method, first, second) in [
        (
            "astronomy",
            "Orbital period",
            "Transit timing",
            "Clock calibration",
            "Barycentric time adjustment",
        ),
        (
            "epigraphy",
            "Letter reading",
            "Compare rubbings",
            "Revised tracing",
            "Dating of the revised tracing",
        ),
    ] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let source = root.join("source.sqlite");
        let peer = root.join("peer.sqlite");
        let put = |kind: &str, text: &str, inputs: Value| {
            document(
                root,
                &source,
                json!({
                    "kind": kind, "subject": subject, "scope": field,
                    "fields": {"statement":text}, "inputs":inputs
                }),
            )
        };
        let question = put("question", subject, json!([]))?;
        let proof = put("derivation", method, json!([]))?;
        let claim = put(
            "claim",
            subject,
            json!([{"role":"question","target":question}]),
        )?;
        put(
            "argument",
            method,
            json!([{"role":"claim","target":claim},{"role":"proof","target":proof}]),
        )?;
        let notice = put("notice", first, json!([{"role":"target","target":proof}]))?;
        fs::write(root.join("source.txt"), first)?;
        let capture = |context| {
            run(
                &source,
                root,
                &["capture", "source.txt", "text/plain", "--for", context],
            )
        };
        let evidence = capture(identifier(&proof))?;
        let old = run(&source, root, &["snapshot", field])?;
        let correction = put("notice", second, json!([{"role":"target","target":notice}]))?;
        fs::write(root.join("source.txt"), second)?;
        let followup = capture(identifier(&evidence["occurrence"]))?;
        let head = run(&source, root, &["snapshot", "--continue"])?;
        for (cut, name, complete_chain) in
            [(&old, "first.json", false), (&head, "second.json", true)]
        {
            run(&source, root, &["export", identifier(cut), name])?;
            run(
                &peer,
                root,
                &["import", name, "--expected-head", identifier(cut)],
            )?;
            for db in [&source, &peer] {
                let inspect = |budget| {
                    run(
                        db,
                        root,
                        &[
                            "question",
                            identifier(&question),
                            "--head",
                            identifier(cut),
                            "--budget",
                            budget,
                        ],
                    )
                };
                let view = inspect("1000")?;
                assert_eq!(view["limited_coverage"], false);
                let shown = |id: &Value| {
                    view["records"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["id"] == *id)
                };
                assert!(shown(&notice) && shown(&evidence["occurrence"]));
                assert_eq!(shown(&correction), complete_chain);
                assert_eq!(shown(&followup["occurrence"]), complete_chain);
                assert_eq!(inspect("1")?["limited_coverage"], true);
            }
        }
    }
    Ok(())
}

#[test]
fn search_and_preparation_require_an_existing_archive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("absent.sqlite");
    for args in [
        &["find", "stratigraphy"][..],
        &["find", "stratigraphy", "--prepare"],
        &["prepare-search", "--lexical", "--rebuild-index"],
    ] {
        assert!(!invoke(&path, dir.path(), args)?.status.success());
        assert!(!path.exists());
    }
    fs::write(&path, b"")?;
    assert!(
        !invoke(&path, dir.path(), &["find", "stratigraphy"])?
            .status
            .success()
    );
    assert_eq!(fs::metadata(&path)?.len(), 0);
    Ok(())
}

#[test]
fn failed_inputs_and_clearing_an_unset_pin_leave_the_archive_absent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = root.join("destination");
    let head = Id::blob(b"head").to_string();
    for args in [
        vec!["blob", "missing-input"],
        vec!["wire", "missing-input"],
        vec!["custody", "pull", "missing-origin", &head],
        vec!["search-head", &head],
        vec!["discover", &head, "--kind", "typo"],
        vec!["find", "term", "--kind", "typo"],
    ] {
        let output = invoke(&db, root, &args)?;
        assert!(!output.status.success(), "{args:?}");
        if args.contains(&"--kind") {
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr)?["code"],
                "invalid_arguments"
            );
        }
        assert!(!db.exists(), "{args:?}");
    }
    assert!(run(&db, root, &["search-head", "--clear"])?.is_null());
    assert!(!db.exists());
    run(&db, root, &["init"])?;
    assert!(run(&db, root, &["search-head", "--clear"])?.is_null());
    Ok(())
}

#[test]
fn federation_identifies_each_source_open_failure_even_with_a_saved_receipt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let unsupported = root.join("incompatible");
    fs::write(&unsupported, [])?;
    let missing = root.join("missing");
    let first = Id::blob(b"first").to_string();
    let second = Id::blob(b"second").to_string();
    let federation = json!([{"head":first, "db":unsupported}, {"head":second,"db":missing}]);
    let response = invoke_stdin(
        &root.join("review"),
        root,
        &["custody", "review", "-", &first, "--receipt"],
        &serde_json::to_vec(&federation)?,
    )?;
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    let value: Value = serde_json::from_slice(&response.stdout)?;
    assert!(value["receipt"].is_string());
    let report = &value["report"];
    assert_eq!(report["standing"], "open");
    assert_eq!(
        report["source_errors"][&first],
        "unsupported_archive_schema"
    );
    assert_eq!(report["source_errors"][&second], "archive_not_found");
    assert!(!missing.exists());
    assert!(fs::read(unsupported)?.is_empty());
    Ok(())
}

#[test]
fn ranked_search_distinguishes_an_exact_fit_from_a_truncated_list() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive");
    let db = Archive::open(&path)?;
    let mut requests = Vec::new();
    let mut expected = Vec::new();
    for (count, coverage) in [(10, "complete"), (12, "truncated")] {
        for i in 0..count {
            fixture::put(
                &db,
                Kind::Claim,
                &format!("polarbear {i}"),
                "survey",
                json!({"title":"polarbear","text":"polarbear"}),
                vec![],
            )?;
        }
        let head = db.snapshot_id("survey", Default::default())?.to_string();
        let report = run(&path, root, &["find", "polarbear", "--head", &head])?;
        assert_eq!(report["hits"].as_array().unwrap().len(), 10);
        assert_eq!(report["index_complete"], true);
        assert_eq!(report["limited_coverage"], false);
        assert_eq!(report["lexical_shortlist_limited"], false);
        assert_eq!(report["result_coverage"], coverage);
        serde_json::to_writer(
            &mut requests,
            &json!({"op":"find","query":"polarbear","head":head}),
        )?;
        requests.push(b'\n');
        expected.push(json!({"ok":report}));
        let all = run(
            &path,
            root,
            &["find", "polarbear", "--head", &head, "--limit", "12"],
        )?;
        assert_eq!(all["hits"].as_array().unwrap().len(), count);
        assert_eq!(all["result_coverage"], "complete");
        assert_eq!(
            &all["hits"].as_array().unwrap()[..10],
            report["hits"].as_array().unwrap()
        );
    }
    let output = invoke_stdin(&path, root, &["search-session"], &requests)?;
    assert!(output.status.success());
    let responses: Vec<Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<serde_json::Result<_>>()?;
    assert_eq!(responses, expected);
    Ok(())
}

#[test]
fn search_limits_agree_across_capabilities_commands_and_sessions() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive");
    let limits = &run(&path, root, &["capabilities"])?["search_limits"];
    assert_eq!(limits["max_text_query_bytes"], 4096);
    assert_eq!(limits["max_media_bytes"], 32 * 1024 * 1024);
    assert_eq!(limits["max_query_passages"], 24);
    assert_eq!(limits["default_links"], 8);
    assert_eq!(limits["max_link_candidates"], 64);
    assert_eq!(limits["default_limit"], 10);
    assert_eq!(limits["default_index_budget"], 512);
    assert_eq!(limits["default_vector_budget"], 50_000);
    assert!(!path.exists());
    let db = Archive::open(&path)?;
    let id = db.blob(b"pond", Id::blob(PUBLIC))?.id.to_string();
    db.snapshot("limits", Default::default())?;
    drop(db);

    let mut input = Vec::new();
    let mut expected = Vec::new();
    for (field, requested, minimum, maximum) in [
        ("limit", 0, 1, Some(100)),
        ("limit", 101, 1, Some(100)),
        ("link_limit", 65, 0, Some(64)),
        ("index_budget", 0, 1, None),
        ("vector_budget", 0, 1, None),
    ] {
        assert_eq!(limits[format!("min_{field}")], minimum);
        assert_eq!(limits.get(format!("max_{field}")), Some(&json!(maximum)));
        let option = format!("--{}", field.replace('_', "-"));
        let value = requested.to_string();
        for query in ["pond", id.as_str()] {
            let output = invoke(&path, root, &["find", query, &option, &value])?;
            assert!(!output.status.success());
            let error: Value = serde_json::from_slice(&output.stderr)?;
            assert_eq!(error["code"], "search_limit_exceeded");
            assert_eq!(error["field"], field);
            assert_eq!(error["requested"], requested);
            assert_eq!(error["minimum"], minimum);
            assert_eq!(error.get("maximum"), Some(&json!(maximum)));
            expected.push(error);
            serde_json::to_writer(
                &mut input,
                &json!({"op":"find","query":query,(field):requested}),
            )?;
            input.push(b'\n');
        }
        if field == "index_budget" {
            let output = invoke(
                &path,
                root,
                &["prepare-search", "--lexical", &option, &value],
            )?;
            assert!(!output.status.success());
            let error: Value = serde_json::from_slice(&output.stderr)?;
            assert_eq!(Some(&error), expected.last());
            expected.push(error);
            input.extend_from_slice(
                b"{\"op\":\"prepare_search\",\"index_budget\":0,\"lexical\":true}\n",
            );
        }
    }
    // Even an invalid explicit model must not start a worker before checking limits.
    let output = invoke(
        &path,
        root,
        &["find", "pond", "--model", "absent", "--limit", "0"],
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr)?,
        expected[0]
    );
    let output = invoke(&path, root, &["find", "--input", "absent", "--limit", "0"])?;
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr)?,
        expected[0]
    );
    let max_query = "é".repeat(2048);
    for (query, requested) in [
        (" \t\u{2003}".to_owned(), 0),
        (format!(" {max_query}x "), 4097),
    ] {
        let output = invoke(&path, root, &["find", &query, "--model", "absent"])?;
        assert!(!output.status.success());
        let error: Value = serde_json::from_slice(&output.stderr)?;
        assert_eq!(error["code"], "search_limit_exceeded", "{error}");
        assert_eq!(error["field"], "text_query_bytes");
        assert_eq!(error["requested"], requested);
        assert_eq!(error["minimum"], 1);
        assert_eq!(error["maximum"], 4096);
        expected.push(error);
        serde_json::to_writer(
            &mut input,
            &json!({"op":"find","query":query,"model":"absent"}),
        )?;
        input.push(b'\n');
    }
    assert_eq!(limits["min_text_query_bytes"], 1);
    let padded = format!(" {max_query}\t");
    let accepted = run(&path, root, &["find", &padded])?;
    serde_json::to_writer(&mut input, &json!({"op":"find","query":padded}))?;
    input.push(b'\n');
    expected.push(json!({"ok":accepted}));
    serde_json::to_writer(
        &mut input,
        &json!({"op":"find","query":id,"limit":100,
        "link_limit":64,"index_budget":1,"vector_budget":1}),
    )?;
    let output = invoke_stdin(&path, root, &["search-session"], &input)?;
    assert!(output.status.success());
    let responses: Vec<Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<serde_json::Result<_>>()?;
    assert_eq!(responses.len(), expected.len() + 1);
    assert_eq!(responses[..expected.len()], expected);
    assert_eq!(responses.last().unwrap()["ok"]["hits"][0]["id"], id);
    Ok(())
}

#[test]
fn search_previews_skip_hidden_links_and_avoid_unrequested_payload_reads() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive");
    let db = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let withheld = db.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let private = db.blob(b"private", withheld)?.id;
    let visible = db.blob(b"visible", public)?.id;
    let mut links = (0..7)
        .map(|n| link("ref", Id::blob(&[n])))
        .collect::<Vec<_>>();
    links.extend([link("ref", private), link("ref", visible)]);
    let doc = Document::new(Kind::Claim, "linkexample", "study", json!({}), links)?;
    let id = db.document(&doc, public)?.to_string();
    let head = db.snapshot("links", Default::default())?;
    db.prepare_search(&head, 50, None)?;
    drop(db);
    let conn = rusqlite::Connection::open(&path)?;
    // Permission checks must precede any linked payload access.
    conn.execute(
        "UPDATE objects SET data=x'00' WHERE id=?",
        [private.to_string()],
    )?;
    for query in [&*id, "linkexample"] {
        let report = run(&path, root, &["find", query])?;
        let hit = &report["hits"][0];
        assert_eq!(hit["id"], id);
        assert_eq!(hit["links"], json!([link("ref", visible)]));
        assert_eq!(hit["link_preview"], "unavailable");
        assert!(!report.to_string().contains(&private.to_string()));
    }

    conn.execute(
        "UPDATE objects SET data=x'00' WHERE id=?",
        [visible.to_string()],
    )?;
    drop(conn);
    for query in [&*id, "linkexample"] {
        let damaged = invoke(&path, root, &["find", query])?;
        assert!(!damaged.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&damaged.stderr)?["code"],
            "archive_read_failed"
        );
        let report = run(&path, root, &["find", query, "--link-limit", "0"])?;
        assert_eq!(report["hits"][0]["id"], id);
        assert_eq!(report["hits"][0]["links"], json!([]));
        assert_eq!(report["hits"][0]["link_preview"], "omitted");
        let request = json!({"op":"find","query":query,"link_limit":0});
        let output = invoke_stdin(
            &path,
            root,
            &["search-session"],
            &serde_json::to_vec(&request)?,
        )?;
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout)?["ok"],
            report
        );
    }
    Ok(())
}

#[test]
fn exact_search_distinguishes_unreadable_content_from_an_absent_or_withheld_member() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("archive");
    let db = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let withheld = db.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let private = db.blob(b"private", withheld)?.id;
    let visible = db.blob(b"visible", public)?.id;
    let head = db
        .snapshot_id("data quality", Default::default())?
        .to_string();
    drop(db);
    let lookup = |id: Id| invoke(&path, root, &["find", &id.to_string(), "--head", &head]);
    let intact = lookup(visible)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&intact.stdout)?["hits"][0]["id"],
        json!(visible)
    );
    // Simulate content that no longer matches the stored checksum in this disposable archive.
    let conn = rusqlite::Connection::open(&path)?;
    for id in [visible, private] {
        assert_eq!(
            conn.execute("UPDATE objects SET data=x'00' WHERE id=?", [id.to_string()])?,
            1
        );
    }
    drop(conn);
    let damaged = lookup(visible)?;
    assert!(!damaged.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&damaged.stderr)?["code"],
        "archive_read_failed"
    );
    let absent = lookup(Id::blob(b"absent"))?;
    let hidden = lookup(private)?;
    assert!(absent.status.success() && hidden.status.success());
    assert_eq!(absent.stdout, hidden.stdout);
    assert_eq!(
        serde_json::from_slice::<Value>(&hidden.stdout)?["hits"],
        json!([])
    );
    Ok(())
}

#[test]
fn search_session_refreshes_withdrawals_schema_and_replaced_archives_between_lines() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };
    for journal in ["delete", "wal"] {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let path = root.join("archive");
        let public = Id::blob(PUBLIC);
        let db = Archive::open(&path)?;
        let conn = rusqlite::Connection::open(&path)?;
        let selected: String =
            conn.pragma_update_and_check(None, "journal_mode", journal, |row| row.get(0))?;
        assert_eq!(selected, journal);
        let id = db.blob(b"reading", public)?.id;
        let head = db.snapshot_id("first", Default::default())?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
            .args(["--db"])
            .arg(&path)
            .arg("search-session")
            .env_remove("NAOME_SEARCH_MODEL")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut request = |id: Id| -> Result<Value> {
            writeln!(input, "{}", json!({"op":"find","query":id}))?;
            let mut line = String::new();
            output.read_line(&mut line)?;
            Ok(serde_json::from_str(&line)?)
        };
        assert_eq!(request(id)?["ok"]["head"], json!(head));
        db.withdraw(id)?;
        assert_eq!(request(id)?["ok"]["hits"], json!([]));
        drop(db);
        conn.execute_batch("CREATE TABLE unrelated (id INTEGER)")?;
        assert_eq!(request(id)?["code"], "unsupported_archive_schema");
        conn.execute_batch("DROP TABLE unrelated")?;
        assert_eq!(request(id)?["ok"]["head"], json!(head));
        drop(conn);
        fs::rename(&path, root.join("previous"))?;
        let replacement = Archive::open(&path)?;
        let next = replacement.blob(b"new reading", public)?.id;
        let new_head = replacement.snapshot_id("second", Default::default())?;
        let result = request(next)?;
        assert_eq!(result["ok"]["head"], json!(new_head));
        assert_eq!(result["ok"]["hits"][0]["id"], json!(next));
        drop(input);
        assert!(child.wait()?.success());
    }
    Ok(())
}
