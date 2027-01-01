#![cfg(feature = "cli")]

pub mod support;
use support::{
    cli::{Cli, data as response_data, failure},
    replace_input, scoped,
};

use crate::support::fixture::{self, research_policy};
use anyhow::{Result, ensure};
use naome_protocol::{
    evaluation::{
        MAX_EVALUATION_BYTE_LIMIT, QuestionCoverageReason, ReadStatus, assess,
        assess_with_coverage, default_byte_limit, deposit_receipt,
    },
    profile::{Document, Kind, PUBLIC, link},
    store::{Archive, ArchiveError},
    wire::Id,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

impl Cli<'_> {
    fn records<'a>(
        &'a self,
        subject: &'a str,
        scope: &'a str,
    ) -> impl Fn(&str, Value, Value) -> Result<Value> + 'a {
        move |kind, fields, inputs| {
            document(
                self.1,
                self.0,
                json!({
                    "kind":kind,"subject":subject,"scope":scope,"fields":fields,"inputs":inputs
                }),
            )
        }
    }
}

fn identifier(value: &Value) -> &str {
    value.as_str().expect("expected serialized identifier")
}

#[test]
fn diagnostics_identify_the_request_problem_without_reading_display_text() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("unopened.nao");
    let cli = Cli(&path, dir.path());
    for (args, reason, arguments) in [
        (&["join"][..], "missing_argument", json!(["heads"])),
        (
            &["merge", "--source", "a"],
            "value_count",
            json!(["--source"]),
        ),
        (
            &["merge", "--source", "a", "missing"],
            "invalid_value",
            json!(["--source"]),
        ),
        (
            &["merge", "--expected-head", "pin"],
            "unknown_argument",
            json!(["--expected-head"]),
        ),
        (
            &["specification", "--module"],
            "missing_value",
            json!(["--module"]),
        ),
        (&["show", "?", "?"], "invalid_value", json!(["head"])),
        (&["init", "--other"], "unknown_argument", json!(["--other"])),
        (
            &["custody", "append", "s", "--record"],
            "missing_argument",
            json!(["--file"]),
        ),
        (
            &["custody", "append", "s", "a", "--file", "b"],
            "conflict",
            json!(["manifest"]),
        ),
        (&["science"], "missing_command", Value::Null),
        (&["custody", "appned"], "unknown_command", Value::Null),
    ] {
        let reply = cli.reject(args, "invalid_arguments")?;
        assert_eq!(reply["next_action"], "check_arguments");
        assert_eq!(reply["reason"], reason, "{args:?}");
        assert_eq!(reply["arguments"], arguments, "{args:?}");
        if reason == "conflict" {
            assert_eq!(reply["prior_arguments"], json!(["--file"]));
        }
        if reason == "unknown_command" {
            assert_eq!(reply["command"], "appned");
        }
    }
    for (data, reason) in [
        (&b"{\n"[..], "incomplete"),
        (b"{}", "invalid_data"),
        (b"{!", "syntax"),
    ] {
        let out = cli.stdin(&["put", "-"], data)?;
        let reply = failure(&out)?;
        assert_eq!(reply["code"], "invalid_json");
        assert_eq!(reply["next_action"], "check_json");
        assert_eq!(reply["reason"], reason, "{reply}");
        assert!(reply["line"].is_number() && reply["column"].is_number());
    }
    let missing = cli.reject(&["blob", "missing"], "file_not_found")?;
    assert_eq!(missing["next_action"], "check_file");
    cli.reject(
        &["specification", "--module", "absent", "--resolve"],
        "unknown_module",
    )?;
    assert!(!path.exists());
    Ok(())
}

#[test]
fn one_archive_reports_pending_work_and_continues_the_full_snapshot() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.nao");
    let cli = Cli(&archive, root);
    let other = root.join("second session");
    fs::create_dir(&other)?;
    assert_eq!(cli.run(&["status"])?["archive"], Value::Null);
    assert!(!archive.exists());
    cli.run(&["init"])?;
    cli.reject(&["snapshot", "--continue"], "no_full_tip")?;

    fs::write(root.join("reading.txt"), "original signal")?;
    let original = cli.run(&["capture", "file", "reading.txt", "text/plain"])?;
    let first = cli.run(&["snapshot", "research"])?;
    fs::write(other.join("reading.txt"), "revised measurement")?;
    let elsewhere = Cli(&archive, &other);
    let revised = elsewhere.run(&["capture", "file", "reading.txt", "text/plain"])?;
    assert!(!other.join("evidence.nao").exists());
    let before = fs::read(&archive)?;
    let status = elsewhere.run(&["status"])?;
    assert_eq!(
        Path::new(identifier(&status["path"])).canonicalize()?,
        archive.canonicalize()?
    );
    assert_eq!(status["archive"]["full_snapshot"]["id"], first);
    assert_eq!(status["archive"]["pending_objects"], 2);
    assert_eq!(fs::read(&archive)?, before);

    let selected = elsewhere.run(&["snapshot", "research", "--root", identifier(&revised)])?;
    assert_eq!(
        elsewhere.run(&["status"])?["archive"]["full_snapshot"]["id"],
        first
    );
    elsewhere.reject(
        &["show", identifier(&selected), identifier(&original)],
        "unavailable_input",
    )?;
    let next = elsewhere.run(&["snapshot", "--continue"])?;
    assert_ne!(next, first);
    // A successful capture and a newer full snapshot do not widen an earlier pin.
    let unavailable = elsewhere.reject(
        &["show", identifier(&first), identifier(&revised)],
        "unavailable_input",
    )?;
    assert_eq!(unavailable["next_action"], "obtain_readable_input");
    assert!(unavailable.get("data").is_none());
    for (pin, expected) in [(&first, &original), (&selected, &revised)] {
        let page = elsewhere.run(&["search", "--inventory", "2", "--head", identifier(pin)])?;
        assert_eq!(page["head"], *pin);
        assert_eq!(page["ids"], json!([expected]));
        assert_eq!(page["limited"], false);
        assert!(page["after"].is_null());
        let shown = elsewhere.run(&["show", identifier(pin), identifier(expected)])?;
        assert_eq!(
            elsewhere.run(&["show", identifier(&next), identifier(expected)])?,
            shown
        );
    }
    assert_eq!(elsewhere.run(&["status"])?["archive"]["pending_objects"], 0);
    let store = Archive::open_for_read(&archive)?;
    assert_eq!(
        store.custody_head(identifier(&next).parse()?)?.parent,
        Some(identifier(&first).parse()?)
    );
    let explicit = cli.run(&["--db", "other.nao", "status"])?;
    let explicit_path = Path::new(identifier(&explicit["path"]));
    assert_eq!(
        explicit_path.parent().unwrap().canonicalize()?,
        root.canonicalize()?
    );
    assert_eq!(explicit_path.file_name().unwrap(), "other.nao");
    assert_eq!(explicit["archive"], Value::Null);

    fs::write(root.join("field.txt"), "independent field observation")?;
    cli.run(&["custody", "append", "field-lab", "--file", "field.txt"])?;
    assert_eq!(
        cli.run(&["status"])?["archive"]["full_snapshot"]["id"],
        next
    );
    let continued = cli.run(&["snapshot", "--continue"])?;
    assert_eq!(
        store.custody_head(identifier(&continued).parse()?)?.parent,
        Some(identifier(&next).parse()?)
    );

    cli.run(&["snapshot", "other research"])?;
    let before = fs::read(&archive)?;
    cli.reject(&["snapshot", "--continue"], "ambiguous_tip")?;
    assert_eq!(fs::read(&archive)?, before);
    assert_eq!(cli.run(&["snapshot", "research", "--continue"])?, continued);
    cli.run(&["custody", "append", "research", "--file", "field.txt"])?;
    cli.reject(&["snapshot", "research", "--continue"], "ambiguous_tip")?;
    cli.reject(&["snapshot"], "invalid_arguments")?;
    Ok(())
}

fn question_record<'a>(view: &'a Value, id: &Value) -> Option<&'a Value> {
    view["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| &r["id"] == id)
}

fn document(root: &Path, archive: &Path, value: Value) -> Result<Value> {
    fs::write(root.join("record.json"), serde_json::to_vec(&value)?)?;
    Cli(archive, root).run(&["put", "record.json"])
}

#[test]
fn question_view_exposes_the_recorded_question_when_no_title_is_present() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let db = root.join("research.nao");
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
        let result = Cli(&db, root).run(&["question", &id.to_string(), "--head", &head])?;
        assert_eq!(result["records"][0]["id"], json!(id));
        assert_eq!(result["records"][0]["text"], expected);
    }
    Ok(())
}

#[test]
fn selected_and_joint_snapshots_charge_the_exact_closure_before_committing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("budget.nao");
    let db = Archive::open(&path)?;
    let a = db.blob(b"a", Id::blob(PUBLIC))?.id;
    let b = db.blob(b"b", Id::blob(PUBLIC))?.id;
    drop(db);
    let cli = Cli(&path, dir.path());
    let bounded = |args: &[&str], bytes: usize, steps: usize| -> Result<Id> {
        let before = fs::read(&path)?;
        for (limit, work, code) in [
            (bytes - 1, steps, "byte_limit"),
            (bytes, steps - 1, "step_limit"),
        ] {
            let options = [
                "--max-bytes",
                &limit.to_string(),
                "--max-steps",
                &work.to_string(),
            ];
            cli.reject(&[args, &options].concat(), code)?;
            assert!(fs::read(&path)? == before);
        }
        let options = [
            "--max-bytes",
            &bytes.to_string(),
            "--max-steps",
            &steps.to_string(),
        ];
        Ok(serde_json::from_value(
            cli.run(&[args, &options].concat())?,
        )?)
    };
    // Each selection traverses the payload and its public, self-governing policy.
    let left = bounded(
        &["snapshot", "A", "--root", &a.to_string()],
        1 + 3 * PUBLIC.len(),
        6,
    )?;
    let right = bounded(
        &["snapshot", "B", "--root", &b.to_string()],
        1 + 3 * PUBLIC.len(),
        6,
    )?;
    let db = Archive::open_for_read(&path)?;
    let headers =
        db.snapshot_manifest(left)?.bytes()?.len() + db.snapshot_manifest(right)?.bytes()?.len();
    drop(db);
    // Join scans both occurrences of the shared policy but admits its bytes once.
    let joint = bounded(
        &["join", &left.to_string(), &right.to_string()],
        headers + 2 + 4 * PUBLIC.len(),
        12,
    )?;
    let db = Archive::open_for_read(&path)?;
    assert_eq!(db.head(joint)?.objects, [a, b, Id::blob(PUBLIC)].into());
    assert_eq!(db.head(joint)?.parents, [left, right].into());
    Ok(())
}

#[test]
fn verified_merge_keeps_question_links_at_the_same_budget() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let sender = root.join("sender.nao");
    let receiver = root.join("receiver.nao");
    let cli = Cli(&receiver, root);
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
    let source = support::named("source-input", "column 1", data);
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
    let expected = Cli(&sender, root).run(&args)?;
    assert_eq!(expected["limited_coverage"], false);
    assert!(
        expected["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == json!(plan)
                && entry["links"].as_array().unwrap().contains(&json!(source)))
    );

    let file = "published.nao";
    let sent = Cli(&sender, root).run(&["extract", &head, file])?;
    assert!(sent["complete"] == true);
    cli.reject(&["merge", file], "invalid_arguments")?;
    cli.reject(
        &[
            "merge",
            "--source",
            file,
            &Id::blob(b"elsewhere").to_string(),
        ],
        "pin_mismatch",
    )?;
    assert!(!receiver.exists());
    let received = cli.run(&["merge", "--source", file, &head])?;
    assert_eq!(received[0], sent);
    assert_eq!(cli.run(&args)?, expected);
    // Both selections leave a gap. Together they restore the whole notebook
    // and its verified reverse links without requiring the original file.
    let combined = root.join("combined.nao");
    let cli = Cli(&combined, root);
    for (name, omit) in [
        ("first.nao", plan.to_string()),
        ("second.nao", question.clone()),
    ] {
        Cli(&sender, root).run(&["extract", &head, name, "--omit", &omit])?;
        let report = cli.run(&["merge", "--source", name, &head])?;
        assert_eq!(report[0]["omitted"], 1);
        if name == "first.nao" {
            assert_eq!(cli.run(&args)?["limited_coverage"], true);
        }
    }
    assert_eq!(cli.run(&args)?, expected);
    cli.run(&["merge", "--source", "first.nao", &head])?;
    assert_eq!(cli.run(&args)?, expected);
    Ok(())
}

#[test]
fn linked_capture_recovers_a_question_and_its_declared_evidence() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.nao");
    let cli = Cli(&archive, root);
    let db = Archive::open(&archive)?;
    let [example, _] = crate::support::proof::seed(&db)?;
    let base = db.snapshot("research", Default::default())?;
    let theorem = db.read(&base, example.target, "read")?;
    let mut submission = db.read(&base, example.arguments[0], "read")?;
    let proof = json!(submission.one("input")?);
    let put = cli.records(&theorem.subject, &theorem.scope);
    drop(db);
    let ask = |text| put("question", json!({"statement":text}), json!([]));
    let question = ask("Does the finite set have a least member?")?;
    let other_question = ask("What is the greatest member?")?;
    let rule = theorem.one("science-rule")?;
    let claim = put(
        "claim",
        json!(theorem.fields),
        json!([{"role":"question","target":question},{"role":"science-rule","target":rule}]),
    )?;
    let other_claim = put(
        "claim",
        json!({"predicate":"greatest-element"}),
        json!([{"role":"question","target":other_question}]),
    )?;
    let mut add_argument = |target: &Value| {
        replace_input(
            &mut submission,
            "claim",
            serde_json::from_value(target.clone())?,
        );
        put(
            "argument",
            json!(submission.fields),
            json!(submission.inputs),
        )
    };
    let argument = add_argument(&claim)?;
    let unrelated = add_argument(&other_claim)?;

    fs::write(root.join("evidence.txt"), "Retained scratch work")?;
    let plain = cli.run(&["capture", "file", "evidence.txt", "text/plain"])?;
    let linked = cli.run(&[
        "capture",
        "file",
        "evidence.txt",
        "text/plain",
        "--for",
        identifier(&proof),
        "--note",
        "Independent derivation notes",
    ])?;
    assert_eq!(linked["descriptor"], plain);
    assert_ne!(linked["occurrence"], plain);
    let policy = example.policy;
    let first = cli.run(&["snapshot", "research", "--continue"])?;
    fs::write(
        root.join("query.json"),
        serde_json::to_vec(
            &json!({"target":claim,"arguments":[argument],"policy":policy,"budget":100}),
        )?,
    )?;
    let assessment = cli.run(&["assess", identifier(&first), "query.json"])?;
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
    assert_eq!(cli.run(&["replay", receipt])?["matches"], true);
    cli.reject(
        &["replay", receipt, "--head", identifier(&first)],
        "unavailable_input",
    )?;
    assert_eq!(fs::read(&archive)?, before);
    let head = cli.run(&["snapshot", "research", "--continue"])?;

    // The checker and its imports add backlinks to the proof graph.
    let question_args = |budget| ["question", identifier(&question), "--budget", budget];
    let partial = cli.run(&question_args("16"))?;
    assert_eq!(partial["coverage_reasons"], json!(["candidate_budget"]));
    let question_args = question_args("64");
    let overview = cli.run(&question_args)?;
    assert_eq!(overview["head"], head);
    assert_eq!(overview["limited_coverage"], false);
    assert_eq!(overview["coverage_reasons"], json!([]));
    let record = |id: &Value| question_record(&overview, id);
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
    let limited = cli.run(&["question", identifier(&question), "--budget", "1"])?;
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
    let expanded = cli.run(&["snapshot", "--continue"])?;
    let expanded_overview = cli.run(&question_args)?;
    assert_eq!(expanded_overview["head"], expanded);
    assert_eq!(expanded_overview["records"], overview["records"]);
    assert_eq!(expanded_overview["limited_coverage"], false);

    fs::write(root.join("failed.txt"), "Do not deposit this file")?;
    let before = fs::read(&archive)?;
    cli.reject(
        &[
            "capture",
            "file",
            "failed.txt",
            "text/plain",
            "--for",
            identifier(&claim),
        ],
        "invalid_capture_context",
    )?;
    assert_eq!(fs::read(&archive)?, before);
    let next = cli.run(&["reassess", receipt, "--head", identifier(&head)])?;
    let with_next = cli.run(&["snapshot", "--continue"])?;
    let inspect =
        |cut: &Value| cli.run(&["question", identifier(&question), "--head", identifier(cut)]);
    for (cut, visible) in [(&head, Value::Null), (&with_next, json!([next["id"]]))] {
        let view = inspect(cut)?;
        let original = question_record(&view, &assessment["id"]).unwrap();
        assert_eq!(original["visible_reassessments"], visible);
        if cut == &with_next {
            let successor = question_record(&view, &next["id"]).unwrap();
            assert_eq!(successor["assessment_scope"]["reassessed_from"], receipt);
            assert_eq!(successor["assessment_scope"]["evidence_head"], head);
        }
    }
    let chunk = Id::blob(b"Retained scratch work").to_string();
    assert_eq!(cli.run(&["withdraw", &chunk])?, Value::Null);
    let withdrawn = cli.run(&question_args)?;
    let descriptor = question_record(&withdrawn, &plain).unwrap();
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
    let archive = root.join("archive.nao");
    let cli = Cli(&archive, root);
    fs::write(root.join("samples"), b"ABCDEFGH")?;
    let descriptor = cli.run(&[
        "capture",
        "file",
        "samples",
        "text/plain",
        "--chunk-size",
        "1",
    ])?;
    let question = document(
        root,
        &archive,
        json!({
            "kind":"question", "subject":"samples", "scope":"capture", "fields":{},
            "inputs":[{"role":"evidence","target":descriptor}]
        }),
    )?;
    let head = cli.run(&["snapshot", "lab"])?;
    for (budget, availability, limited) in [("3", "unexamined", true), ("100", "readable", false)] {
        let view = cli.run(&[
            "question",
            identifier(&question),
            "--head",
            identifier(&head),
            "--budget",
            budget,
        ])?;
        let record = question_record(&view, &descriptor).unwrap();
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
    let view = archive.question(&head, question, 4, None)?;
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
fn notice_exclusion_requires_the_advertised_scope_on_both_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = root.join("review.nao");
    let cli = Cli(&db, root);
    let caps = cli.run(&["describe", "--capabilities"])?;
    let role = identifier(&caps["notice_coverage"]["role"]);
    let scope = identifier(&caps["notice_coverage"]["scope"]);
    let record = cli.records("source", "scope")("question", json!({}), json!([]))?;
    let id = identifier(&record);
    let original = cli.run(&["snapshot", "source"])?;
    let head = identifier(&original);
    let key = cli.run(&["keygen", "witness"])?;
    assert_eq!(identifier(&key).len(), 2624);
    let file = fs::read(root.join("witness"))?;
    assert_eq!(file.len(), 45);
    assert!(file.starts_with(b"ML-DSA-44-v1\0"));
    fs::write(root.join("legacy"), [42; 32])?;
    cli.reject(
        &["sign", head, id, "legacy", role, scope],
        "invalid_signing_seed",
    )?;
    let code = "invalid_attestation_scope";
    cli.reject(&["sign", head, id, "witness", role, "other"], code)?;
    let signed = cli.run(&["sign", head, id, "witness", role, scope])?;
    assert_eq!(
        signed,
        cli.run(&["sign", head, id, "witness", role, scope])?
    );
    let sealed = cli.run(&["snapshot", "--continue"])?;
    let (at, proof, key) = (identifier(&sealed), identifier(&signed), identifier(&key));
    cli.reject(&["verify", at, proof, id, role, "other", key], code)?;
    assert_eq!(
        cli.run(&["verify", at, proof, id, role, scope, key])?,
        Value::Null
    );
    Ok(())
}

#[test]
fn question_shows_nonexecution_and_its_scoped_readback_signer() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let archive = root.join("archive.nao");
    let cli = Cli(&archive, root);
    let put = cli.records("instrument", "session");
    let question = put("question", json!({}), json!([]))?;
    let decision = put(
        "decision",
        json!({}),
        json!([{"role":"question","target":question}]),
    )?;
    let occurrence = put(
        "occurrence",
        json!({"attempt":"one","execution":"not-executed"}),
        json!([{"role":"decision","qualifier":"execution","target":decision}]),
    )?;
    let unsigned = cli.run(&["snapshot", "operator"])?;
    let signer = cli.run(&["keygen", "witness.key"])?;
    let signature = cli.run(&[
        "sign",
        identifier(&unsigned),
        identifier(&occurrence),
        "witness.key",
        "readback",
        "session",
    ])?;
    let other_session = cli.run(&[
        "sign",
        identifier(&unsigned),
        identifier(&occurrence),
        "witness.key",
        "readback",
        "other",
    ])?;
    let notice = |target: &Value| {
        put(
            "notice",
            json!({"action":"withdraw"}),
            json!([{"role":"target","target":target}]),
        )
    };
    let visible = notice(&signature)?;
    let unrelated = notice(&other_session)?;
    let signed = cli.run(&["snapshot", "--continue"])?;
    for head in [&unsigned, &signed] {
        let view = cli.run(&[
            "question",
            identifier(&question),
            "--head",
            identifier(head),
        ])?;
        assert!(question_record(&view, &other_session).is_none());
        assert!(question_record(&view, &unrelated).is_none());
        assert_eq!(question_record(&view, &visible).is_some(), head == &signed);
        let record = question_record(&view, &occurrence).unwrap();
        assert_eq!(record["execution_status"], "not-executed");
        let expected = (head == &signed).then(|| json!([{"id":signature,"signer":signer,"signature_valid":true,"signer_trusted":null}]));
        assert_eq!(record.get("readback_attestations"), expected.as_ref());
        let attestation = question_record(&view, &signature);
        assert_eq!(
            attestation.map(|row| &row["subject"]),
            (head == &signed).then_some(&signer)
        );
    }
    let uppercase = json!(identifier(&signer).to_ascii_uppercase());
    let other = cli.run(&["keygen", "another.key"])?;
    for (trusted, expected) in [(&signer, true), (&uppercase, true), (&other, false)] {
        let view = cli.run(&[
            "question",
            identifier(&question),
            "--head",
            identifier(&signed),
            "--trusted-readback-key",
            identifier(trusted),
        ])?;
        let row = question_record(&view, &occurrence).unwrap();
        assert_eq!(row["readback_attestations"][0]["signer_trusted"], expected);
        assert_eq!(row["readback_attestations"][0]["signature_valid"], true);
        assert_eq!(row["execution_status"], "not-executed");
    }
    for key in [&signer, &uppercase] {
        assert_eq!(
            cli.run(&[
                "verify",
                identifier(&signed),
                identifier(&signature),
                identifier(&occurrence),
                "readback",
                "session",
                identifier(key)
            ])?,
            Value::Null
        );
    }
    Ok(())
}

#[test]
fn capture_keeps_a_public_payloads_link_to_read_only_research_read_only() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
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
            Id::blob(PUBLIC),
        )?
        .to_string();
    drop(archive);
    fs::write(
        root.join("reading.txt"),
        "Public reading used in a read-only study",
    )?;
    let plain = cli.run(&["capture", "file", "reading.txt", "text/plain"])?;
    let public = Id::blob(PUBLIC).to_string();
    let capture_args = [
        "capture",
        "file",
        "reading.txt",
        "text/plain",
        "--for",
        &question,
        "--access",
        &public,
    ];
    let linked = cli.run(&capture_args)?;
    assert_eq!(linked["descriptor"], plain);
    assert_eq!(cli.run(&capture_args)?, linked);
    let head = cli.run(&["snapshot", "research"])?;
    let show = ["show", identifier(&head), identifier(&linked["occurrence"])];
    assert_eq!(cli.run(&show)?["kind"], "occurrence");
    cli.reject(
        &[show[0], show[1], show[2], "--purpose", "train"],
        "unavailable_input",
    )?;
    assert_eq!(
        cli.run(&[
            "show",
            identifier(&head),
            identifier(&plain),
            "--purpose",
            "read"
        ])?["kind"],
        "descriptor"
    );
    Ok(())
}

#[test]
fn replay_uses_the_saved_evaluator_and_reassessment_records_changed_standing() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path: PathBuf = root.join("archive.nao");
    let cli = Cli(&path, root);
    let archive = Archive::open(&path)?;
    let unrelated = archive.blob(b"unrelated observation", Id::blob(PUBLIC))?.id;
    let case = fixture::seed(&archive)?;
    let correction = fixture::notice(&archive, case.calibration, 80, 1)?;
    let corrected = archive.snapshot_id("local review", [case.published].into())?;
    let corrected = corrected.to_string();
    let receipt = case.receipts[2].to_string();
    drop(archive);

    let before = fs::read(&path)?;
    let replay = cli.run(&["replay", &receipt, "--head", &corrected])?;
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

    // Locate the newly recorded correction, follow the structural witness and
    // replay the affected receipt at its historical, independently bound horizon.
    let pin = &corrected[4..16];
    let short = &receipt[4..16];
    let request = json!({"filter":{"all":[
        {"kind":"notice"},
        {"link":{"direction":"out","role":"calibration","filter":{"id":case.calibration}}},
        {"link":{"direction":"out","role":"evidence","filter":{"text":{"phrase":"reference comparison"}}}}
    ]},"since":case.published});
    cli.run(&["index", "--head", pin])?;
    let indexed = fs::read(&path)?;
    let result = response_data(&cli.stdin(
        &["search", "-", "--head", pin],
        &serde_json::to_vec(&request)?,
    )?)?;
    let hits = result["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["id"], json!(correction));
    let notice = identifier(&hits[0]["id"]);
    let impact = cli.run(&["impact", pin, notice])?;
    assert_eq!(impact["policy_applied"], false);
    assert_eq!(impact["byte_limit_reached"], false);
    let policy = case.queries[2].policy.to_string();
    let trace = |steps, bytes| {
        support::cli::report(&cli.invoke(&[
            "impact",
            pin,
            notice,
            "--policy",
            &policy,
            "--budget",
            steps,
            "--byte-limit",
            bytes,
        ])?)
    };
    let complete = trace("10000", "67108864")?;
    assert_eq!(complete["data"]["policy_applied"], true);
    for (steps, bytes, action) in [
        ("1", "67108864", "increase_budget"),
        ("10000", "0", "increase_byte_budget"),
    ] {
        let partial = trace(steps, bytes)?;
        assert_eq!(partial["status"], "partial");
        assert_eq!(partial["next_action"], action);
        let data = &partial["data"];
        assert_eq!(data["snapshot"], corrected);
        assert_eq!(data["notice"], notice);
        assert_eq!(data["policy_applied"], false);
        assert_eq!(data["budget"], steps.parse::<usize>()?);
        assert_eq!(data["byte_limit"], bytes.parse::<usize>()?);
        assert_eq!(data["byte_limit_reached"], bytes == "0");
    }
    assert!(
        impact["by_kind"]["assessment"]
            .as_array()
            .unwrap()
            .contains(&json!(receipt))
    );
    assert_eq!(
        cli.run(&["replay", short, "--head", pin, "--require-match"])?,
        replay
    );
    assert_eq!(cli.run(&["replay", short, "--require-match"])?, replay);
    assert_eq!(fs::read(&path)?, indexed);
    let changed = cli.run(&["reassess", short, "--head", pin])?;
    assert_eq!(changed["previous_standing"], "supported");
    assert_eq!(changed["receipt"]["result"], "refuted");
    assert_eq!(changed["assessment_scope"]["evidence_head"], corrected);
    assert_eq!(changed["assessment_scope"]["reassessed_from"], receipt);
    assert_eq!(changed["head"], corrected);
    assert_ne!(changed["id"], receipt);
    assert_eq!(
        cli.run(&["replay", identifier(&changed["id"])])?["matches"],
        true
    );
    assert_eq!(
        cli.run(&["reassess", &receipt, "--head", &corrected])?["id"],
        changed["id"]
    );
    let head = cli.run(&["snapshot", "local review", "--continue"])?;
    let record = cli.run(&["show", identifier(&head), identifier(&changed["id"])])?;
    assert!(
        record["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["role"] == "reassessed-from" && edge["target"] == receipt)
    );
    assert_eq!(
        cli.run(&[
            "replay",
            identifier(&changed["id"]),
            "--head",
            identifier(&head)
        ])?["matches"],
        true
    );
    assert_eq!(
        cli.run(&["replay", &receipt, "--head", identifier(&head)])?["matches"],
        true
    );

    let original = cli.run(&["show", identifier(&head), &receipt])?;
    let mut repeated = original.clone();
    let argument = case.queries[2].arguments[0];
    let query = &mut repeated["fields"]["original_query"];
    query["arguments"] = json!([argument, argument]);
    let invalid_query = serde_json::to_vec(query)?;
    let repeated = document(root, &path, repeated)?;
    let before_rejection = fs::read(&path)?;
    for rejected in [
        cli.stdin(&["assess", identifier(&head), "-"], &invalid_query)?,
        cli.invoke(&["replay", identifier(&repeated)])?,
    ] {
        let error = failure(&rejected)?;
        assert_eq!(error["code"], "duplicate_argument");
        assert_eq!(error["argument"], json!(argument));
    }
    assert_eq!(fs::read(&path)?, before_rejection);
    for field in ["previous_receipts", "required_notices"] {
        let mut query = original["fields"]["original_query"].clone();
        query[field] = json!([argument, argument]);
        let rejected = cli.stdin(
            &["assess", identifier(&head), "-"],
            &serde_json::to_vec(&query)?,
        )?;
        let error = failure(&rejected)?;
        assert_eq!(error["code"], "duplicate_query_reference");
        assert_eq!(error["field"], field);
        assert_eq!(error["id"], json!(argument));
    }
    assert_eq!(fs::read(&path)?, before_rejection);
    let mut obsolete = original.clone();
    obsolete["fields"]["original_transcript"]["obligations"] = json!([]);
    let obsolete = document(root, &path, obsolete)?;
    let invalid = cli.reject(&["replay", identifier(&obsolete)], "invalid_receipt")?;
    assert_eq!(invalid["field"], "original_transcript");
    assert!(invalid["error"].as_str().unwrap().contains("obligations"));
    let mut comparisons = original["fields"]["original_query"].clone();
    comparisons["previous_receipts"] = json!([receipt]);
    fs::write(
        root.join("comparisons.json"),
        serde_json::to_vec(&comparisons)?,
    )?;
    let explicit = cli.run(&["assess", identifier(&head), "comparisons.json"])?;
    let mut previous = explicit["id"].clone();
    let mut last_predecessor = previous.clone();
    for _ in 0..5 {
        let active = cli.run(&["snapshot", "local review", "--continue"])?;
        let next = cli.run(&[
            "reassess",
            identifier(&previous),
            "--head",
            identifier(&active),
        ])?;
        let with_receipt = cli.run(&["snapshot", "local review", "--continue"])?;
        let record = cli.run(&["show", identifier(&with_receipt), identifier(&next["id"])])?;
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
            cli.run(&["replay", identifier(&next["id"])])?["matches"],
            true
        );
        last_predecessor = previous;
        previous = next["id"].clone();
    }

    assert_eq!(cli.run(&["withdraw", &unrelated.to_string()])?, Value::Null);
    let after_withdrawal = cli.run(&["snapshot", "local review", "--continue"])?;
    cli.reject(
        &["replay", &receipt, "--head", identifier(&after_withdrawal)],
        "receipt_inventory_outside_view",
    )?;
    let default_replay = cli.run(&["replay", &receipt])?;
    assert_eq!(default_replay, replay);

    let archive = Archive::open(&path)?;
    assert_eq!(
        archive
            .read(
                identifier(&after_withdrawal).parse::<Id>()?,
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
    let (archive, case) = support::seeded()?;
    let mut query = case.queries[2].clone();
    // Include ML-DSA witnesses while excluding the oversized trace.
    query.byte_limit = 256 * 1024;
    let large = fixture::put(
        &archive,
        Kind::Occurrence,
        "long trace",
        "trial",
        json!({"trace": "x".repeat(2 * query.byte_limit)}),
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

    let receive_without =
        |missing| -> Result<Archive> { support::without(&archive, &horizon, &[missing]) };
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
    let (archive, case) = support::seeded()?;
    let mut query = case.queries[2].clone();
    let mut argument = archive.read(case.s0, query.arguments[0], "read")?;
    let public = Id::blob(PUBLIC);
    let mut chain = case.calibration;
    let mut midpoint = chain;
    for level in 0..50 {
        chain = fixture::put(
            &archive,
            Kind::Derivation,
            "trace",
            "study",
            json!({}),
            vec![link("input", chain)],
        )?;
        if level == 24 {
            midpoint = chain;
        }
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

    // The full graph can reach the middle through the reading. Its value
    // alone leaves the same long trace as the only route to that premise.
    let raw = fixture::bar(
        &archive,
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
        vec![link("science-rule", fixture::difference(&archive)?)],
    )?;
    let reading = fixture::bar(
        &archive,
        Kind::Occurrence,
        json!({"unit":"um","positions":[0,1]}),
        vec![link("source-input", midpoint)],
    )?;
    let arg = fixture::bar(
        &archive,
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("science-rule", fixture::difference(&archive)?),
            link("claim", raw),
            link("reading", reading),
            link("trace", chain),
        ],
    )?;
    let extended = archive.snapshot("short provenance", [view.id()?].into())?;
    let q = fixture::query(raw, query.policy, &[arg])?;
    let (result, coverage) = assess_with_coverage(&archive, &extended, &q)?;
    assert_eq!(coverage.depth_limit, gaps.depth_limit);
    assert_eq!(
        result.result,
        Some(naome_protocol::evaluation::Standing::Unresolved)
    );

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
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    query.budget = 1;
    // Include ML-DSA witnesses while excluding the oversized trace.
    query.byte_limit = 256 * 1024;
    let (first, original) = archive.assess_and_deposit(case.s0, &query)?;
    let large = fixture::put(
        &archive,
        Kind::Occurrence,
        "additional trace",
        "trial",
        json!({"trace": "x".repeat(2 * query.byte_limit)}),
        vec![],
    )?;
    let head = archive
        .snapshot_id("new evidence", [case.published].into())?
        .to_string();
    let first = first.to_string();
    let base = ["reassess", &first, "--head", &head];
    let unchanged = cli.run(&base)?;
    let start = &unchanged["receipt"]["unscanned_records_from"];
    assert!(start.is_string());
    assert_eq!(
        unchanged["coverage_reasons"],
        json!({"step_budget":[start]})
    );
    let steps = cli.run(&[&base[..], &["--budget", "100000"]].concat())?;
    assert_eq!(steps["coverage_reasons"], json!({"byte_budget":[large]}));
    assert_eq!(steps["receipt"]["result"], "unresolved");
    assert_eq!(steps["cleared_open_tasks"], json!([]));
    let later = archive
        .snapshot_id("new assessment", [head.parse()?].into())?
        .to_string();
    let previous = identifier(&steps["id"]);
    let next = cli.run(&[
        "reassess",
        previous,
        "--head",
        &later,
        "--byte-limit",
        "134217728",
    ])?;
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
        let doc = cli.run(&["show", &issued, id])?;
        let saved = &doc["fields"]["original_query"];
        assert_eq!(saved["budget"], budget);
        assert_eq!(saved["byte_limit"], bytes);
        assert_eq!(saved["previous_receipts"], json!([]));
        let replay = cli.run(&["replay", id, "--require-match"])?;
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
        let error = cli.reject(
            &[&base[..], &[flag, value]].concat(),
            "assessment_limit_exceeded",
        )?;
        assert_eq!(error["field"], field);
        assert_eq!(error["maximum"], maximum);
        assert_eq!(error["requested"], maximum + 1);
    }
    cli.reject(
        &[&base[..], &["--byte-limit", "1"]].concat(),
        "byte_budget_exhausted",
    )?;
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn paged_assessment_preserves_receipt_ids_across_record_and_byte_limits() -> Result<()> {
    let (archive, case) = support::seeded()?;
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
    let (sender, trial) = support::seeded()?;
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
    let receiver = Archive::memory()?;
    receiver.merge_head(&sender, published.id()?)?;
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
                    peer.verify_origin(&issued, id, "synthetic")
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
fn a_named_checker_links_its_study_without_granting_a_verdict() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.nao");
    let db = Archive::open(&path)?;
    let put = |kind, subject: &str, fields, links| {
        fixture::put(&db, kind, subject, "stratigraphy", fields, links)
    };
    let question = put(Kind::Question, "Layer order", json!({}), vec![])?;
    let note = put(Kind::Plan, "Site survey", json!({}), vec![])?;
    let claim = put(
        Kind::Claim,
        "Later fill",
        json!({"predicate":"above"}),
        vec![],
    )?;
    let profile = put(Kind::Profile, "Local model", json!({}), vec![])?;
    let argument = |method: &str, checker: bool| {
        let mut links = vec![link("question", question), link("context", note)];
        if checker {
            links.push(link("checker", profile));
        }
        put(Kind::Argument, method, json!({"method":method}), links)
    };
    let candidate = put(
        Kind::Argument,
        "Deposits",
        json!({"method":"interleaving"}),
        vec![
            link("checker", profile),
            link("question", question),
            link("context", note),
            link("claim", claim),
        ],
    )?;
    let unrelated = [argument("notes", false)?, argument("signed-tests", true)?];
    let head = db.snapshot_id("field", Default::default())?;
    let result = db.question(head, question, 64, None)?;
    let ids: std::collections::BTreeSet<_> = result.records.iter().map(|r| r.id).collect();
    assert_eq!(ids, [question, note, claim, candidate, profile].into());
    assert!(!result.limited_coverage);
    for row in &result.records {
        assert!(row.reported_standing.is_none() && row.judgment.is_none());
        assert!(!unrelated.contains(&row.id));
    }
    let prefix = &question.to_string()[4..16];
    let cli = Cli(&path, dir.path());
    assert_eq!(
        cli.run(&["question", prefix, "--head", "@field", "--budget", "64"])?,
        json!(result)
    );
    Ok(())
}

#[test]
fn question_links_only_show_checked_readable_sources_within_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.nao");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let withheld = archive.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let first = archive.blob(b"first", public)?.id;
    let second = archive.blob(b"second", public)?.id;
    let private = archive.blob(b"private", withheld)?.id;
    // The chunk and the standalone source are the same bytes. Seeing the
    // descriptor first grants no shortcut when exposing the source link.
    let descriptor = archive.capture(&b"second"[..], "text/plain", 6, public)?;
    let citation = fixture::put(
        &archive,
        Kind::Occurrence,
        "citation",
        "lab",
        json!({}),
        vec![link("source-input", second)],
    )?;
    let mixed = fixture::put(
        &archive,
        Kind::Question,
        "independent source verification",
        "lab",
        json!({}),
        vec![link("evidence", descriptor), link("evidence", citation)],
    )?;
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
    let limited = archive.question(&head, question, 1, None)?;
    assert_eq!(limited.records[0].links, [link("source-input", first)]);
    assert!(
        limited
            .coverage_reasons
            .contains(&QuestionCoverageReason::DependencyBudget)
    );
    assert!(limited.unavailable_inputs.is_empty());
    let checked = archive.question(head.id()?, question, 3, None)?;
    assert_eq!(
        checked.records[0].links,
        [link("source-input", first), link("source-input", second)]
    );
    assert_eq!(checked.unavailable_inputs, [private].into());
    let inspect = || archive.question(head.id()?, mixed, 16, None);
    let before = inspect()?;
    assert!(!before.limited_coverage);
    assert_eq!(
        before
            .records
            .iter()
            .find(|r| r.id == citation)
            .unwrap()
            .links,
        [link("source-input", second)]
    );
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
            [second]
        )?,
        1
    );
    assert!(archive.resolve(head.id()?, second, "read").is_err());
    let damaged = archive.question(head.id()?, question, 3, None)?;
    assert_eq!(damaged.records[0].links, [link("source-input", first)]);
    assert_eq!(damaged.unavailable_inputs, [private, second].into());
    let after = inspect()?;
    assert_eq!(after.unavailable_inputs, [second].into());
    assert!(
        after
            .records
            .iter()
            .find(|r| r.id == citation)
            .unwrap()
            .links
            .is_empty()
    );
    Ok(())
}

#[test]
fn question_finds_source_corrections_before_and_after_payload_withdrawal() -> Result<()> {
    for captured in [false, true] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let path = root.join("archive.nao");
        let archive = Archive::open(&path)?;
        let put = scoped(&archive, "series", "lab");
        let question = put(Kind::Question, json!({}), vec![])?;
        let csv = b"sample,value\n1,6\n".as_slice();
        let data = if captured {
            archive.capture(csv, "text/csv", 1024, Id::blob(PUBLIC))?
        } else {
            archive.blob(csv, Id::blob(PUBLIC))?.id
        };
        let cells = support::Cells::new(&archive)?;
        let rows = cells.row(1);
        let source = support::named("source-input", rows.to_string(), data);
        let observation = put(
            Kind::Occurrence,
            json!({}),
            vec![link("question", question), source.clone(), cells.pin()],
        )?;
        let old = archive.snapshot_id("measurements", Default::default())?;
        let evidence = archive
            .blob(b"row 1 was transcribed twice", Id::blob(PUBLIC))?
            .id;
        let correct = |target| {
            put(
                Kind::Notice,
                json!({"action":"correct-input","reason":"transcription error","coverage":rows}),
                vec![
                    link("source-version", target),
                    link("evidence", evidence),
                    cells.pin(),
                ],
            )
        };
        let notice = correct(data)?;
        let payload = Id::blob(csv);
        let payload_notice = correct(payload)?;
        let signature = fixture::sign(&archive, notice, "lab", "input-correction", 1)?;
        let key = fixture::public_key(1);
        let policy = research_policy(
            &archive,
            "series",
            json!({"keys":{},"input_correction_keys":{"lab":{(data.to_string()):[key]}}}),
            cells.grants().to_vec(),
        )?;
        let corrected = archive.snapshot_id("measurements", [old].into())?;
        let impact = archive.impact(corrected, notice, 100, Some(policy))?;
        assert_eq!(impact.correction_authority, Some(signature));
        assert_eq!(impact.by_kind["occurrence"], [observation].into());
        let inspect = |head: Id, budget| {
            Cli(&path, root).run(&[
                "question",
                &question.to_string(),
                "--head",
                &head.to_string(),
                "--budget",
                budget,
            ])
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
fn question_distinguishes_external_and_malformed_assessments_from_native_reports() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("question.nao");
    let archive = Archive::open(&path)?;
    let put = scoped(&archive, "field survey", "study");
    let policy = research_policy(
        &archive,
        "review",
        json!({"keys":{}}),
        vec![link("admit-definition", fixture::difference(&archive)?)],
    )?;
    let question = put(
        Kind::Question,
        json!({"title":"What does the survey establish?"}),
        vec![],
    )?;
    let claim = put(
        Kind::Claim,
        json!({"predicate":"raw-change-above","threshold":10,"unit":"um"}),
        vec![
            link("question", question),
            link("science-rule", fixture::difference(&archive)?),
        ],
    )?;
    let reading = put(
        Kind::Occurrence,
        json!({"positions":[0,20],"unit":"um"}),
        vec![],
    )?;
    let argument = put(
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("science-rule", fixture::difference(&archive)?),
            link("claim", claim),
            link("reading", reading),
        ],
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
    let mut incomplete = valid;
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
    let view = Cli(&path, root).run(&[
        "question",
        &question.to_string(),
        "--head",
        &head.to_string(),
    ])?;
    assert_eq!(view["coverage_reasons"], json!([]));
    assert_eq!(view["limited_coverage"], false);
    reports.push((external, "external"));
    for (id, status) in reports {
        let record = question_record(&view, &json!(id)).unwrap();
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
    let path = root.join("archive.nao");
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
    let rejected = Cli(&path, root).stdin(
        &["assess", &case.s0.to_string(), "-"],
        &serde_json::to_vec(&query)?,
    )?;
    assert_eq!(failure(&rejected)?["code"], "snapshot_manifest_withdrawn");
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
    let (db, case) = support::seeded()?;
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
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let notice = fixture::notice(&archive, case.calibration, 80, 1)?;
    let head = archive
        .snapshot("atomic receipt", Default::default())?
        .id()?
        .to_string();
    let mut query = case.queries[2].clone();
    drop(archive);
    let status = cli.run(&["status"])?;
    assert_eq!(status["archive"]["pending_objects"], 0);
    query.required_notices = vec![notice, notice];
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    for _ in 0..2 {
        let error = cli.reject(
            &["assess", &head, "query.json"],
            "duplicate_query_reference",
        )?;
        assert_eq!(error["field"], "required_notices");
        assert_eq!(error["id"], json!(notice));
        assert_eq!(cli.run(&["status"])?, status);
        assert_eq!(cli.run(&["snapshot", "atomic receipt"])?, head);
    }
    query.required_notices.pop();
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    let receipt = cli.run(&["assess", &head, "query.json"])?;
    let piped = cli.stdin(&["assess", &head, "-"], &serde_json::to_vec(&query)?)?;
    assert_eq!(response_data(&piped)?, receipt);
    assert_eq!(
        cli.run(&["replay", identifier(&receipt["id"]), "--require-match"])?["matches"],
        true
    );
    Ok(())
}

#[test]
fn receipt_limits_and_strict_replay_share_the_same_cli_contract() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
    let help = cli.invoke(&["assess", "--help"])?;
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout)?;
    let limits = &cli.run(&["describe", "--capabilities"])?["assessment_limits"];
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
    let mut argument = archive.read(case.s0, query.arguments[0], "read")?;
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
        let rejected = cli.reject(
            &["assess", &head, "query.json"],
            "assessment_limit_exceeded",
        )?;
        assert!(
            rejected["error"]
                .as_str()
                .unwrap()
                .contains("receipt evaluation budget")
        );
        assert_eq!(fs::read(&path)?, before);
    }
    drop(archive);

    query.budget = 100_000;
    query.byte_limit = default_byte_limit();
    fs::write(root.join("query.json"), serde_json::to_vec(&query)?)?;
    let saved = cli.run(&["assess", &head, "query.json"])?;
    let receipt = identifier(&saved["id"]);
    assert_eq!(
        cli.run(&["replay", receipt, "--require-match"])?["matches"],
        true
    );

    assert_eq!(cli.run(&["withdraw", &evidence.to_string()])?, Value::Null);
    let framed = cli.report(&["replay", receipt])?;
    assert_eq!(framed["data"]["matches"], false);
    assert_eq!(framed["status"], "open");
    assert_eq!(framed["next_action"], "check_results");
    let failure = cli.reject(&["replay", receipt, "--require-match"], "replay_mismatch")?;
    assert_eq!(failure["effect"], "none");
    assert_eq!(failure["data"], framed["data"]);
    Ok(())
}

#[test]
fn assessment_session_recovers_per_line_and_stops_at_the_byte_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sessions.nao");
    let cli = Cli(&path, dir.path());
    let archive = Archive::open(&path)?;
    let study = fixture::seed(&archive)?;
    let head = study.s0;
    drop(archive);
    {
        let session = |input: &[u8], terminal: bool| -> Result<_> {
            let output = cli.stdin(&["assess-session"], input)?;
            assert_eq!(output.status.code(), Some(if terminal { 1 } else { 0 }));
            assert_eq!(output.stderr.is_empty(), !terminal);
            let frames = std::str::from_utf8(&output.stdout)?
                .lines()
                .map(serde_json::from_str)
                .collect::<serde_json::Result<Vec<Value>>>()?;
            Ok((frames, output.stderr))
        };
        let request = json!({"head":head,"query":study.queries[2]});
        let good = serde_json::to_vec(&request)?;
        let q = &study.queries[2];
        let positional = json!([q.target, q.arguments, q.policy, q.budget]);
        assert!(
            serde_json::from_value::<naome_protocol::evaluation::Query>(positional.clone())
                .is_err()
        );
        let forms = [
            json!([head, q]),
            json!({"head":head,"query":positional}),
            request.clone(),
        ];
        let data = forms
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let (rows, _) = session(data.as_bytes(), false)?;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["code"], "invalid_json");
        assert_eq!(rows[1]["code"], "invalid_json");
        assert_eq!(rows[2]["effect"], "receipt_saved");
        assert!(rows[2].get("ok").is_none());

        let mut line = good.clone();
        line.resize(65_535, b' ');
        let input = [line.as_slice(), b"\n\xff\n{\n", &good].concat();
        let (replies, _) = session(&input, false)?;
        assert_eq!(replies.len(), 4);
        assert_eq!(replies[0], rows[2]);
        assert_eq!(replies[1]["code"], "invalid_json");
        assert_eq!(replies[2]["code"], "invalid_json");
        assert_eq!(replies[2]["reason"], "incomplete");
        assert_eq!(replies[2]["next_action"], "check_json");
        assert_eq!(replies[2]["status"], "failed");
        let mut warm = replies[0].clone();
        let work = &mut warm["data"]["notice_scan_work"];
        assert!(work["decoded_records"].as_u64().unwrap() > 0);
        for (decoded, reused) in [
            ("decoded_records", "reused_records"),
            ("decoded_record_bytes", "reused_record_bytes"),
        ] {
            assert_eq!(work[reused], 0);
            work[reused] = work[decoded].take();
            work[decoded] = json!(0);
        }
        assert_eq!(replies[3], warm);
        // The delimiter counts. A terminal error never executes a truncated request.
        line.extend_from_slice(b" \n");
        let (empty, diagnostic) = session(&line, true)?;
        assert!(empty.is_empty());
        let err: Value = serde_json::from_slice(&diagnostic)?;
        assert_eq!(err["code"], "session_request_too_large");
        assert_eq!(err["maximum_bytes"], 65_536);
        assert_eq!(err["terminal"], true);
        assert_eq!(err["status"], "failed");
        assert_eq!(err["next_action"], "split_request");

        let mut partial = request;
        partial["query"]["budget"] = json!(1);
        let short = serde_json::to_vec(&partial)?;
        let input = [good.as_slice(), b"\n{\n", &short, b"\n", &line].concat();
        let (frames, diagnostic) = session(&input, true)?;
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0], replies[0]);
        assert_eq!(frames[0]["effect"], "receipt_saved");
        assert_eq!(frames[1]["status"], "failed");
        assert_eq!(frames[1]["effect"], "none");
        assert_eq!(frames[2]["effect"], "receipt_saved");
        assert_eq!(frames[2]["status"], "partial");
        assert_eq!(frames[2]["next_action"], "increase_budget");
        let failure: Value = serde_json::from_slice(&diagnostic)?;
        assert_eq!(failure["code"], "session_request_too_large");
        assert_eq!(
            failure["session"],
            json!({"frames_written":3,"receipts_saved":2})
        );
        let id = identifier(&frames[2]["data"]["id"]);
        let replay = cli.report(&["replay", id, "--require-match"])?;
        assert_eq!(replay["status"], "partial");
        assert_eq!(replay["effect"], "none");
        assert_eq!(replay["data"]["matches"], true);
        assert_eq!(replay["data"]["replayed"], frames[2]["data"]["receipt"]);
    }
    Ok(())
}

#[test]
fn aborted_assessments_do_not_publish_cached_read_decisions() -> Result<()> {
    use naome_protocol::evaluation::AssessmentSession;
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = &case.queries[2];
    let stable = archive.snapshot_id("accepted cut", Default::default())?;
    let withdrawn = archive.snapshot("withdrawn header", Default::default())?;
    let missing = archive.deposit_manifest(&withdrawn)?;
    archive.withdraw(missing)?;
    let mut session = AssessmentSession::new(&archive);
    let (id, receipt, first) = session.assess_and_deposit(stable, query)?;
    assert!(first.decoded_records > 0);
    for _ in 0..2 {
        let error = session.assess_and_deposit(missing, query).unwrap_err();
        assert_eq!(
            error.downcast_ref::<ArchiveError>(),
            Some(&ArchiveError::SnapshotManifestWithdrawn)
        );
    }
    let (retry, checked, work) = session.assess_and_deposit(stable, query)?;
    assert_eq!((id, receipt), (retry, checked));
    assert_eq!(work, first);
    let (_, _, warm) = session.assess_and_deposit(stable, query)?;
    assert_eq!(warm.reused_records, first.decoded_records);
    assert_eq!(warm.reused_record_bytes, first.decoded_record_bytes);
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
    let path = root.join("session.nao");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let public = Id::blob(PUBLIC);
    let mut query = case.queries[2].clone();
    let evidence = archive.blob(b"Additional field observation", public)?.id;
    let mut argument = archive.read(case.s0, query.arguments[0], "read")?;
    let mut stability = archive.read(case.s0, argument.one("stability")?, "read")?;
    stability.inputs.push(link("source-input", evidence));
    let stability = archive.document(&stability, public)?;
    replace_input(&mut argument, "stability", stability);
    query.arguments = archive.document(&argument, public)?.into();
    let first = archive.snapshot_id("before correction", [case.published].into())?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(root)
        .env("NAO_ARCHIVE", &path)
        .args(["--full-ids", "assess-session"])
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
        ensure!(response["data"].is_object(), "{response}");
        let cold = Cli(&path, root).stdin(
            &["assess", &head.to_string(), "-"],
            &serde_json::to_vec(query)?,
        )?;
        let cold = response_data(&cold)?;
        assert_eq!(response["data"]["id"], cold["id"]);
        assert_eq!(response["data"]["receipt"], cold["receipt"]);
        assert_eq!(
            response["data"]["coverage_reasons"],
            cold["coverage_reasons"]
        );
        Ok(response["data"].clone())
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
fn dependency_gaps_distinguish_both_limits_from_unreadable_inputs() -> Result<()> {
    use naome_protocol::store::{Closure, DependencyGap::*};
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("gaps.nao");
    let cli = Cli(&path, temp.path());
    let db = Archive::open(&path)?;
    let access = Id::blob(PUBLIC);
    let blob = db.blob(b"sample", access)?.id;
    let record = db.document(
        &Document::new(
            Kind::Occurrence,
            "x",
            "s",
            json!({}),
            vec![link("source-input", blob)],
        )?,
        access,
    )?;
    let snapshot = db.snapshot("gaps", Default::default())?;
    db.withdraw(blob)?;
    let before = fs::read(&path)?;
    for (steps, depth, expected) in [
        (1, 0, vec![StepBudget, DepthLimit]),
        (1, 1, vec![StepBudget]),
        (8, 0, vec![DepthLimit]),
        (8, 1, vec![UnavailableInput]),
    ] {
        let closure = db.explain(&snapshot, &[record], "read", steps, depth);
        assert_eq!(closure.frontier[&blob], expected);
        let report = cli.run(&[
            "explain",
            &snapshot.id()?.to_string(),
            &record.to_string(),
            "--budget",
            &steps.to_string(),
            "--depth",
            &depth.to_string(),
        ])?;
        assert_eq!(report["dependencies"], json!(closure));
    }
    let old = json!({"visited":[],"frontier":{blob.to_string():"search limit"}});
    assert!(serde_json::from_value::<Closure>(old).is_err());
    assert_eq!(fs::read(path)?, before);
    Ok(())
}

#[test]
fn compact_explanation_reads_the_same_records_as_the_materialized_view() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
    let archive = Archive::open(&path)?;
    let public = support::audit_grant(&archive)?;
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
        Id::blob(PUBLIC),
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
    let page = cli.run(&["search", "--head", &head, "--inventory", "3"])?;
    let graph = cli.run(&["explain", &head, &target, "--budget", "3"])?;
    assert_eq!(page["after"], graph["unscanned"]["after"]);
    let cursor = page["after"].as_str().unwrap();
    let next = cli.run(&[
        "search",
        "--head",
        &head,
        "--inventory",
        "3",
        "--after",
        cursor,
    ])?;
    let graph = cli.run(&[
        "explain", &head, &target, "--budget", "3", "--after", cursor,
    ])?;
    assert_eq!(next["after"], graph["unscanned"]["after"]);
    for purpose in ["read", "audit"] {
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
            let received = cli.run(&command)?;
            let expected = archive.argument_graph(&snapshot, claim, purpose, 3, 32, after)?;
            assert_eq!(received, json!(expected));
            if received["unsearched"]
                .as_array()
                .unwrap()
                .contains(&json!(readonly))
            {
                assert_eq!(purpose, "audit");
                seen += 1;
            }
            if received["unscanned"].is_null() {
                finished = true;
                break;
            }
            after = serde_json::from_value(received["unscanned"]["after"].clone())?;
        }
        assert!(finished);
        assert_eq!(seen, usize::from(purpose == "audit"));
    }
    let zero = cli.invoke(&["explain", &head, &target, "--budget", "0"])?;
    assert_eq!(failure(&zero)?["code"], "invalid_page_budget");
    assert!(String::from_utf8_lossy(&zero.stderr).contains("positive page budget"));
    assert!(
        archive
            .argument_graph(&snapshot, claim, "read", 0, 32, None)
            .is_err()
    );
    let invalid = cli.invoke(&["explain", &head, &target, "--after", &public.to_string()])?;
    assert_eq!(failure(&invalid)?["code"], "invalid_arguments");
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("scan cursor"));
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn recovery_publishes_only_complete_verified_payloads() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.nao");
    let archive = Archive::open(&path)?;
    let content = vec![0x48; 700_000];
    let descriptor = archive.capture(
        content.as_slice(),
        "application/octet-stream",
        300_000,
        Id::blob(PUBLIC),
    )?;
    let withheld = archive
        .blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
        .id;
    let private = archive.capture(&b"restricted"[..], "text/plain", 10, withheld)?;
    let head = archive.snapshot_id("capture", Default::default())?;
    let document = archive.read(head, descriptor, "read")?;
    assert_eq!(document.scope, "ordered-chunks");
    let chunk = document.roles("chunk").last().unwrap();
    let recover = |id: Id, name: &str, budget: &str| {
        Cli(&path, root).invoke(&[
            "recover",
            "file",
            &head.to_string(),
            &id.to_string(),
            name,
            "--bytes",
            budget,
        ])
    };
    let failure = |id, name: &str, budget: &str, code: &str| -> Result<Value> {
        let output = recover(id, name, budget)?;
        let error = failure(&output)?;
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["head"], json!(head));
        assert_eq!(error["descriptor"], json!(id));
        for field in ["budget_bytes", "required_bytes"] {
            assert_eq!(
                error.get(field).is_some(),
                code == "payload_budget_exhausted"
            );
        }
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
    let local = Cli(&path, root)
        .local()
        .args([
            "recover",
            "file",
            &head.to_string()[4..16],
            &descriptor.to_string()[4..16],
            "complete.bin",
            "--bytes",
            "699999",
        ])
        .output()?;
    let issue = support::cli::failure(&local)?;
    assert_eq!(issue["head"], &head.to_string()[4..16]);
    assert_eq!(issue["descriptor"], &descriptor.to_string()[4..16]);
    for field in [
        "code",
        "next_action",
        "budget_bytes",
        "required_bytes",
        "effect",
    ] {
        assert_eq!(issue[field], short[field]);
    }
    assert!(!root.join("complete.bin").exists());
    let recovered = recover(
        descriptor,
        "complete.bin",
        &short["required_bytes"].to_string(),
    )?;
    assert_eq!(response_data(&recovered)?, 700_000);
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
    let path = directory.path().join("receipt recipient.nao");
    let cli = Cli(&path, directory.path());
    let (source, case) = support::seeded()?;
    let receipt = case.receipts[0];
    let receiver = Archive::open(&path)?;
    receiver.merge_head(&source, case.published)?;
    assert!(receiver.replay_local_assessment(receipt).is_err());
    assert!(
        receiver
            .replay_assessment(&receiver.head(case.published)?, receipt)?
            .matches
    );
    drop(receiver);

    let narrow_path = directory.path().join("selected recipient.nao");
    let narrow = source
        .selected_snapshot("receipt inputs", Default::default(), [receipt].into())?
        .id()?;
    let narrow_recipient = Archive::open(&narrow_path)?;
    narrow_recipient.merge_head(&source, narrow)?;
    drop(narrow_recipient);

    let receipt = receipt.to_string();
    cli.reject(&["replay", &receipt], "receipt_horizon_not_admitted")?;
    Cli(&narrow_path, directory.path()).reject(
        &["replay", &receipt, "--head", &narrow.to_string()],
        "receipt_inventory_outside_view",
    )?;
    let selected = cli.run(&[
        "replay",
        &receipt,
        "--head",
        &case.published.to_string(),
        "--require-match",
    ])?;
    assert_eq!(selected["head"], json!(case.s0));
    assert_eq!(selected["matches"], true);

    let receiver = Archive::open(&path)?;
    receiver.merge_head(&source, case.s0)?;
    drop(receiver);
    assert_eq!(cli.run(&["replay", &receipt, "--require-match"])?, selected);
    Ok(())
}

#[test]
fn question_view_includes_the_measurement_trials_plan_linked_claims() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("archive.nao");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    let head = case.published.to_string();
    let snapshot = archive.head(case.published)?;
    let argument = archive.read(&snapshot, case.queries[2].arguments[0], "read")?;
    let plan = archive.read(&snapshot, argument.one("plan")?, "read")?;
    let question = plan.one("question")?.to_string();
    let overview = Cli(&path, root).run(&["question", &question, "--head", &head])?;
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
fn blob_reports_withdrawal_for_small_and_large_payloads_after_reopen() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let path = root.join("archive.nao");
    let cli = Cli(&path, root);
    for size in [32, naome_protocol::store::custody::BLOCK + 1] {
        let data = vec![21; size];
        fs::write(root.join("bytes"), &data)?;
        let id = Id::blob(&data).to_string();
        let reported = |availability| json!({"id": id, "availability": availability});
        assert_eq!(cli.run(&["blob", "bytes"])?, reported("available"));
        assert_eq!(cli.run(&["withdraw", &id])?, Value::Null);
        assert_eq!(cli.run(&["blob", "bytes"])?, reported("withdrawn"));
        let wrong_access = Id::blob(b"other access").to_string();
        cli.reject(
            &["blob", "bytes", "--access", &wrong_access],
            "object_conflict",
        )?;
    }
    Ok(())
}

#[test]
fn stream_capture_continues_short_and_full_blocks_and_retries_from_the_pinned_parent() -> Result<()>
{
    use naome_protocol::store::custody::BLOCK;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("source.nao");
    let cli = Cli(&db, root);
    fs::write(root.join("instrument"), b"axial gauge")?;
    let stream = cli.run(&["blob", "instrument"])?;
    let first = cli.run(&["custody", "append", "lab", "--file", "instrument"])?;
    let capture = |head: &str, offset: Option<usize>| {
        let mut args = vec![
            "capture",
            "stream",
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
        cli.invoke(&args)
    };
    fs::write(root.join("part"), b"abc")?;
    let short = response_data(&capture(identifier(&first["head"]), None)?)?;
    let head = identifier(&short["head"]);
    assert_eq!(short["start_offset"], 0);
    assert_eq!(short["end_offset"], 3);
    for offset in [None, Some(2)] {
        let issue = failure(&capture(head, offset)?)?;
        assert_eq!(issue["code"], "stream_offset_mismatch");
        assert_eq!(issue["end_offset"], 3);
    }
    fs::write(root.join("part"), [])?;
    assert_eq!(failure(&capture(head, Some(3))?)?["code"], "empty_stream");
    fs::write(root.join("part"), vec![42; BLOCK - 3])?;
    let full = response_data(&capture(head, Some(3))?)?;
    assert_eq!(full["end_offset"], BLOCK);
    assert_eq!(full["length"], BLOCK - 3);
    use sha2::{Digest, Sha256};
    assert_eq!(
        full["sha256"],
        hex::encode(Sha256::digest(vec![42; BLOCK - 3]))
    );
    assert_eq!(response_data(&capture(head, Some(3))?)?, full);
    let blocked = cli.invoke(&[
        "capture",
        "stream",
        "lab",
        identifier(&stream["id"]),
        "part",
        "--parent",
        head,
        "--append-at",
        "3",
        "--access",
        &Id::blob(b"other access").to_string(),
    ])?;
    assert_eq!(failure(&blocked)?["code"], "stream_conflict");
    fs::write(root.join("part"), b"xyz")?;
    let continued = response_data(&capture(identifier(&full["head"]), Some(BLOCK))?)?;
    assert_eq!(continued["start_offset"], BLOCK);
    assert_eq!(continued["end_offset"], BLOCK + 3);
    let final_head = identifier(&continued["head"]);
    let stream_id = identifier(&stream["id"]);
    let offset = (BLOCK - 1).to_string();
    let range = |length| {
        cli.invoke(&[
            "recover", "stream", final_head, stream_id, &offset, length, "range",
        ])
    };
    assert_eq!(failure(&range("5")?)?["code"], "invalid_stream_range");
    assert!(!root.join("range").exists());
    assert!(response_data(&range("4")?)?.is_null());
    assert_eq!(failure(&range("4")?)?["code"], "output_exists");
    assert_eq!(fs::read(root.join("range"))?, b"*xyz");
    let stream: Id = stream_id.parse()?;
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
    cli.run(&["extract", final_head, "measurements.nao"])?;
    let receiver = root.join("receiver.nao");
    Cli(&receiver, root).run(&["merge", "--source", "measurements.nao", final_head])?;
    let peer = Archive::open_for_read(receiver)?;
    assert_eq!(
        peer.custody_range(final_head.parse()?, stream, (BLOCK - 1) as u64, 4)?,
        b"*xyz"
    );
    assert_eq!(peer.custody_stream_end(head.parse()?, stream)?, 3);
    Ok(())
}

#[test]
fn put_rejects_the_retired_profile_and_uses_one_layout_for_all_observations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("observations.nao");
    let cli = Cli(&db, root);
    let caps = cli.run(&["describe", "--capabilities"])?;
    let general = identifier(&caps["profile"]);
    assert!(caps.get("measurement_profile").is_none());
    let measurement = "1:1:4cc4186304700f17de71970c103911736ddee7161fa78ceb0f492cff6aef18df";
    let observation = json!({"kind":"occurrence","subject":"edition","scope":"editorial",
        "fields":{"gauge":"A","positions":[1,2],"mode":"verse","event":2,"unit":"line","source":"folio 1"},
        "inputs":[]});
    fs::write(
        root.join("observation.json"),
        serde_json::to_vec(&observation)?,
    )?;
    let put = |profile| ["put", "observation.json", "--profile", profile];
    let research = cli.run(&put(general))?;
    cli.reject(&put(measurement), "invalid_document")?;
    cli.reject(
        &put("1:1:c91fd687d45f55db9c11a22a020a0831921402bc455016fcb876eda782f5e851"),
        "invalid_document",
    )?;
    assert_eq!(cli.run(&["put", "observation.json"])?, research);
    let head = cli.run(&["snapshot", "declared profiles"])?;
    cli.run(&["extract", identifier(&head), "published.nao"])?;
    let recipient = root.join("recipient.nao");
    assert_eq!(
        Cli(&recipient, root).run(&["merge", "--source", "published.nao", identifier(&head)])?[0]["head"],
        head
    );
    let doc = Cli(&recipient, root).run(&["show", identifier(&head), identifier(&research)])?;
    assert_eq!(doc, observation);
    fs::write(root.join("observation.json"), serde_json::to_vec(&doc)?)?;
    assert_eq!(
        Cli(&recipient, root).run(&["put", "observation.json"])?,
        research
    );
    let mut pinned = doc;
    pinned["profile"] = json!(general);
    fs::write(root.join("observation.json"), serde_json::to_vec(&pinned)?)?;
    cli.reject(&put(measurement), "profile_conflict")?;
    assert_eq!(cli.run(&put(general))?, research);
    let mut unrelated = observation;
    unrelated["fields"]["verse form"] = json!("sestina");
    fs::write(
        root.join("observation.json"),
        serde_json::to_vec(&unrelated)?,
    )?;
    cli.reject(&put(measurement), "invalid_document")?;
    cli.run(&put(general))?;
    Ok(())
}

#[test]
fn put_rejects_duplicate_keys_before_deposit_including_inside_arrays() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let db = root.join("study.nao");
    let cli = Cli(&db, root);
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
        let output = cli.invoke(&["put", "doc.json"])?;
        let piped = cli.stdin(&["put", "-"], &fs::read(root.join("doc.json"))?)?;
        let report = failure(&piped)?;
        assert_eq!(failure(&output)?, report);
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
    let id = cli.run(&["put", "doc.json"])?;
    let piped = cli.stdin(&["put", "-"], &fs::read(root.join("doc.json"))?)?;
    assert_eq!(response_data(&piped)?, id);
    let head = cli.run(&["snapshot", "edition"])?;
    let read = cli.run(&["show", identifier(&head), identifier(&id)])?;
    assert_eq!(
        read["fields"],
        json!({"é":[{"threshold":1},{"threshold":2}],"e\u{301}":null})
    );
    Ok(())
}

#[test]
fn archive_open_checks_object_definitions_and_rejects_retired_layouts() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let current = root.join("current.nao");
    let cli = Cli(&current, root);
    cli.run(&["init"])?;
    let db = rusqlite::Connection::open(&current)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        0
    );
    db.pragma_update(None, "user_version", 42)?;
    db.execute_batch(
        "DROP INDEX archive_seals_lookup;
         CREATE INDEX archive_seals_lookup ON archive_seals
         -- Match the complete local revision.
         (source,parents,high_water, /* erased */ withdrawal_serial);",
    )?;
    drop(db);
    cli.run(&["snapshot", "working"])?;
    let status = cli.run(&["status"])?;
    rusqlite::Connection::open(&current)?.execute_batch(
        "DROP INDEX archive_seals_lookup;
         CREATE INDEX archive_seals_lookup on archive_seals (source,parents,high_water,withdrawal_serial);",
    )?;
    assert_eq!(cli.run(&["status"])?, status);
    cli.run(&["init"])?;

    for change in [
        "DROP TRIGGER search_revoke; ALTER TABLE objects DROP COLUMN unpacked",
        "DROP TABLE custody_imports",
        "DROP TABLE search_builds",
        "DROP TRIGGER search_invalidate",
        "DROP TABLE custody_pages;
         CREATE TABLE custody_pages(id BLOB PRIMARY KEY NOT NULL, data BLOB NOT NULL)",
        "DROP TABLE search_pages;
         CREATE TABLE search_pages(id BLOB PRIMARY KEY NOT NULL, data BLOB NOT NULL
             CHECK(typeof(data)='BLOB' AND length(data)>0))",
        "DROP TABLE custody_tips;
         CREATE TABLE custody_tips(source TEXT,head TEXT,PRIMARY KEY(source,head)) WITHOUT ROWID",
        "ALTER TABLE archive_omissions ADD COLUMN obsolete TEXT",
        "CREATE TABLE attempts(id TEXT PRIMARY KEY,request BLOB)",
        "DELETE FROM objects WHERE access=id",
        "UPDATE objects SET data=x'00' WHERE access!=id",
        "UPDATE objects SET point_only=1 WHERE access=id",
        "UPDATE objects SET access=id WHERE access!=id",
        "DROP TRIGGER custody_log_absence",
        "CREATE TABLE archive_deposits(serial INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE)",
        "CREATE TABLE archive_point_only(id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID",
        "CREATE TABLE reservation_ledger(singleton INTEGER PRIMARY KEY, id TEXT)",
        "CREATE TABLE archive_exchange_sessions(head TEXT PRIMARY KEY)",
        "CREATE TABLE rep_search_selection(singleton INTEGER PRIMARY KEY,head TEXT)",
        "DROP INDEX archive_seals_lookup",
        "CREATE TRIGGER archive_seal_index_parents AFTER INSERT ON archive_seals
         BEGIN INSERT OR IGNORE INTO archive_seal_parents SELECT NEW.source,value FROM json_each(NEW.parents,'$ '); END",
        "CREATE INDEX custody_restricted_heads ON custody_heads(id)",
        "CREATE TABLE rep_search_schema(version INTEGER PRIMARY KEY CHECK(version=8));
         INSERT INTO rep_search_schema VALUES(8)",
        "CREATE TABLE obsolete(value TEXT)",
        "PRAGMA application_id=0",
    ] {
        let path = root.join("incompatible.nao");
        fs::copy(&current, &path)?;
        rusqlite::Connection::open(&path)?.execute_batch(change)?;
        let before = fs::read(&path)?;
        for args in [["status"], ["init"]] {
            Cli(&path, root).reject(&args, "unsupported_archive_schema")?;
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
        let source = root.join("source.nao");
        let cli = Cli(&source, root);
        let peer = root.join("peer.nao");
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
            cli.run(&[
                "capture",
                "file",
                "source.txt",
                "text/plain",
                "--for",
                context,
            ])
        };
        let evidence = capture(identifier(&proof))?;
        let old = cli.run(&["snapshot", field])?;
        let correction = put("notice", second, json!([{"role":"target","target":notice}]))?;
        fs::write(root.join("source.txt"), second)?;
        let followup = capture(identifier(&evidence["occurrence"]))?;
        let head = cli.run(&["snapshot", "--continue"])?;
        for (cut, name, complete_chain) in [(&old, "first.nao", false), (&head, "second.nao", true)]
        {
            cli.run(&["extract", identifier(cut), name])?;
            Cli(&peer, root).run(&["merge", "--source", name, identifier(cut)])?;
            for db in [&source, &peer] {
                let inspect = |budget| {
                    Cli(db, root).run(&[
                        "question",
                        identifier(&question),
                        "--head",
                        identifier(cut),
                        "--budget",
                        budget,
                    ])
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
fn failed_inputs_leave_the_archive_absent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = root.join("destination");
    let cli = Cli(&db, root);
    let head = Id::blob(b"head").to_string();
    fs::write(root.join("reading"), b"reading")?;
    fs::write(root.join("batch"), b"[")?;
    for args in [
        vec!["blob", "missing-input"],
        vec!["withdraw", &head],
        vec!["snapshot", "--continue"],
        vec!["snapshot", "lab", "--root", &head],
        vec![
            "capture",
            "file",
            "reading",
            "text/plain",
            "--chunk-size",
            "0",
        ],
        vec!["capture", "file", "reading", "text/plain", "--for", &head],
        vec!["custody", "append", "lab", "batch"],
        vec!["custody", "append", "lab", "--file", "missing-input"],
        vec![
            "custody",
            "append",
            "lab",
            "--file",
            "reading",
            "--expected",
            &head,
        ],
        vec![
            "capture", "stream", "lab", &head, "reading", "--parent", &head,
        ],
        vec!["assess-session"],
        vec!["sign", &head, &head, "missing-key", "review", "scope"],
        vec!["propose", &head, &head, "batch"],
        vec!["wire", "missing-input"],
        vec!["custody", "pull", "missing-origin", &head],
        vec!["search", "--head", &head, "--inventory", "typo"],
    ] {
        let issue = failure(&cli.invoke(&args)?)?;
        if args.contains(&"--inventory") {
            assert_eq!(issue["code"], "invalid_arguments");
        }
        assert!(!db.exists(), "{args:?}");
    }
    Ok(())
}

#[test]
fn archive_selection_is_only_required_by_local_operations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let cli = Cli(Path::new("relative.nao"), root);
    fs::write(root.join("evidence.sqlite"), b"unrelated file")?;
    let target = Id::blob(b"unavailable").to_string();
    let sources = json!([{"head":target, "db":"absent.nao"}]);
    fs::write(root.join("sources"), serde_json::to_vec(&sources)?)?;
    for inherited in [true, false] {
        let call = |args: &[&str]| {
            let mut command = cli.command(args);
            if !inherited {
                command.env_remove("NAO_ARCHIVE");
            }
            command.output()
        };
        for args in [
            &["describe", "--capabilities"][..],
            &["specification"],
            &["custody", "trace", "sources", &target],
        ] {
            response_data(&call(args)?)?;
        }
        for args in [
            &["status"][..],
            &["custody", "trace", "sources", &target, "--receipt"],
        ] {
            assert_eq!(failure(&call(args)?)?["code"], "ambiguous_archive_path");
        }
        assert_eq!(
            response_data(&call(&["--db", "explicit", "status"])?)?["archive"],
            Value::Null
        );
    }
    assert_eq!(fs::read(root.join("evidence.sqlite"))?, b"unrelated file");
    assert_eq!(fs::read_dir(root)?.count(), 2);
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
    let response = Cli(&root.join("review"), root).stdin(
        &["custody", "trace", "-", &first, "--receipt"],
        &serde_json::to_vec(&federation)?,
    )?;
    let value = response_data(&response)?;
    assert!(value["receipt"].is_string());
    let db = root.join("review");
    let client = Cli(&db, root);
    let short = support::cli::pipe(
        client
            .local()
            .args(["custody", "trace", "-", &first, "--receipt"]),
        &serde_json::to_vec(&federation)?,
    )?;
    let local = response_data(&short)?;
    let name = local["receipt"].as_str().unwrap();
    assert_eq!(name, &value["receipt"].as_str().unwrap()[4..16]);
    assert_eq!(local["report"], value["report"]);
    assert_eq!(
        client.run(&["refs", "--receipts", name])?,
        json!([value["receipt"]])
    );
    let receipt = client.run(&["custody", "receipt", name])?;
    assert_eq!(
        receipt,
        client.run(&["custody", "receipt", value["receipt"].as_str().unwrap()])?
    );
    client.reject(&["refs", "--snapshots", name], "unknown_snapshot")?;
    client.reject(&["refs", "--receipts", "@"], "invalid_arguments")?;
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
fn removed_commands_and_record_kinds_are_unavailable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive");
    let cli = Cli(&path, dir.path());
    let help = String::from_utf8(cli.invoke(&["--help"])?.stdout)?.to_ascii_lowercase();
    assert!(help.contains("assess-session"));
    for name in [
        "find",
        "search-head",
        "search-session",
        "prepare-search",
        "value",
        "select",
        "execute",
        "reserve",
        "resource",
        "readback",
        "revoke",
        "external",
        "label",
        "train",
        "adopt",
    ] {
        cli.reject(&[name, "--help"], "invalid_arguments")?;
        if name.contains('-') {
            assert!(!help.contains(name), "{name}");
        }
    }
    let head = Id::blob(b"pinned head").to_string();
    cli.reject(
        &["extract", &head, "removed.nao", "--train"],
        "invalid_arguments",
    )?;
    assert!(!dir.path().join("removed.nao").exists());
    for name in ["extract", "compare", "review"] {
        let output = cli.invoke(&[name, "--help"])?;
        assert!(output.status.success());
        let usage = String::from_utf8(output.stdout)?;
        for retired in ["--train", "training", "project to check", "parents for"] {
            assert!(!usage.contains(retired), "{name}: {usage}");
        }
    }
    let capabilities = cli.run(&["describe", "--capabilities"])?;
    for key in [
        "compiled_search_modes",
        "search_limits",
        "reservation_ledger",
    ] {
        assert!(capabilities.get(key).is_none());
    }
    assert_eq!(
        capabilities["public"],
        Id::blob(br#"{"purposes":["read"],"version":1}"#).to_string()
    );
    for kind in ["model", "label", "authority", "closure", "selection"] {
        let retired = json!({"kind":kind,"subject":"legacy","scope":"archive","fields":{}});
        assert!(serde_json::from_value::<Document>(retired.clone()).is_err());
        let outcome = cli.stdin(&["put", "-"], &serde_json::to_vec(&retired)?)?;
        assert_eq!(failure(&outcome)?["code"], "invalid_json", "{kind}");
        assert!(!path.exists());
    }
    for n in [13, 15, 20, 21, 22] {
        assert!(naome_protocol::profile::Kind::decode(n).is_err());
    }
    assert!(!path.exists());
    Ok(())
}

#[test]
fn compute_reads_captured_bytes_without_the_original_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("evidence.sqlite");
    let cli = Cli(&path, root);
    let insert = cli.records("trace", "run");
    let data = b"\x00ABCDEFGHIJK\xff";
    fs::write(root.join("input.bin"), data)?;
    let mut files = vec![];
    for width in ["2", "5"] {
        files.push(cli.run(&[
            "capture",
            "file",
            "input.bin",
            "application/octet-stream",
            "--chunk-size",
            width,
        ])?);
    }
    fs::remove_file(root.join("input.bin"))?;
    let schema = support::definition(
        &Archive::open(&path)?,
        "native",
        json!({"type":"bytes"}),
        vec![],
    )?;
    let request = json!({"receiver":"reader", "definitions":[schema], "permissions":{"require_source_bytes":true}});
    fs::write(root.join("admit.json"), serde_json::to_vec(&request)?)?;
    let policy = cli.run(&["science", "admit", "admit.json"])?;
    let mut inputs = vec![];
    for file in files {
        let read = |end: u64| {
            insert(
                "occurrence",
                json!({"byte_range":[1,end]}),
                json!([
                    {"role":"type","target":schema},{"role":"source-input","target":file}
                ]),
            )
        };
        inputs.push((read(12)?, read(u64::MAX)?, file));
    }
    let first = insert(
        "occurrence",
        json!({"byte_range":[0,1]}),
        json!([
            {"role":"type","target":schema},{"role":"source-input","target":inputs[0].2}
        ]),
    )?;
    let head = cli.run(&["snapshot", "run"])?;
    let crossing = inputs[0].0.clone();
    for (input, invalid, file) in inputs {
        let args = [
            "science",
            "compute",
            identifier(&head),
            identifier(&policy),
            identifier(&input),
        ];
        let output = cli.run(&args)?;
        assert_eq!(output["value"]["hex"], hex::encode(&data[1..12]));
        assert_eq!(output["sources"], json!([[input, file]]));
        assert_eq!(
            output["source_reads"][identifier(&input)],
            json!({"byte_range":[1,12],"total_bytes":13,"payload_sha256_verified":false})
        );
        let mut bad = args;
        bad[4] = identifier(&invalid);
        let failure = cli.reject(&bad, "invalid_source_range")?;
        assert_eq!(failure["input"], invalid);
    }
    // Damage an unselected block in this disposable database without
    // changing its recorded length. Only the crossing read needs its bytes.
    let broken = Id::blob(&data[4..6]);
    assert_eq!(
        rusqlite::Connection::open(&path)?
            .execute("UPDATE objects SET data=x'0000' WHERE id=?", [broken])?,
        1
    );
    let args = [
        "science",
        "compute",
        identifier(&head),
        identifier(&policy),
        identifier(&first),
    ];
    assert_eq!(cli.run(&args)?["value"]["hex"], "00");
    let mut bad = args;
    bad[4] = identifier(&crossing);
    let failure = cli.reject(&bad, "science_input_unavailable")?;
    assert_eq!(failure["input"], json!(broken));
    Ok(())
}

#[test]
#[cfg(unix)]
fn status_returns_a_single_error_for_a_path_that_json_cannot_represent() -> Result<()> {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let d = tempfile::tempdir()?;
    let path = d
        .path()
        .join(OsString::from_vec(b"trial-\xff.nao".to_vec()));
    let error = Cli(&path, d.path()).reject(&["status"], "invalid_archive_path_encoding")?;
    assert!(!path.exists());
    assert_eq!(error["next_action"], "select_archive_explicitly");
    assert_eq!(error["effect"], "none");
    Ok(())
}

#[test]
fn local_assessment_session_and_replay_expand_to_the_same_canonical_receipt() -> Result<()> {
    use support::cli::{pipe, report};
    let root = tempfile::tempdir()?;
    let path = root.path().join("evidence.nao");
    let cli = Cli(&path, root.path());
    let archive = Archive::open(&path)?;
    let study = fixture::seed(&archive)?;
    let pin = study.s0;
    let head = &pin.to_string()[4..16];
    let names = archive.references(Some(pin), "read");
    let q = &study.queries[2];
    let compact = names.compact("AssessmentQuery", q)?;
    assert_eq!(identifier(&compact["target"]).len(), 12);
    assert_eq!(compact["policy"], json!(q.policy));
    assert_eq!(names.expand("AssessmentQuery", compact.clone())?, json!(q));
    let bytes = serde_json::to_vec(&compact)?;
    assert!(serde_json::from_slice::<naome_protocol::evaluation::Query>(&bytes).is_err());
    let request = |value: &Value| {
        pipe(
            cli.local().args(["assess", head, "-"]),
            &serde_json::to_vec(value)?,
        )
    };
    let unchanged = fs::read(&path)?;
    let mut invalid = compact.clone();
    invalid["policy"] = json!(&q.policy.to_string()[4..16]);
    assert_eq!(failure(&request(&invalid)?)?["code"], "invalid_json");
    let mut duplicate = compact.clone();
    let repeated = duplicate["arguments"][0].clone();
    duplicate["arguments"] = json!([repeated, q.arguments[0]]);
    let problem = failure(&request(&duplicate)?)?;
    assert_eq!(problem["code"], "duplicate_argument");
    assert_eq!(problem["argument"], repeated);
    assert!(!problem.to_string().contains(&q.arguments[0].to_string()));
    assert_eq!(fs::read(&path)?, unchanged);
    let response = report(&request(&compact)?)?;
    let local = &response["data"];
    let receipt = identifier(&local["id"]);
    assert_eq!(receipt.len(), 12);
    assert_eq!(local["assessment_scope"]["evidence_head"], head);
    assert_eq!(local["assessment_scope"]["target"], compact["target"]);
    let exact = names.expand("AssessmentReport", local.clone())?;
    let id: Id = serde_json::from_value(exact["id"].clone())?;
    assert_eq!(id, archive.local_record_ref(&receipt.parse()?)?);
    let canonical =
        response_data(&cli.stdin(&["assess", &pin.to_string(), "-"], &serde_json::to_vec(q)?)?)?;
    assert_eq!(exact, canonical);
    let warrants = response_data(&pipe(
        cli.local()
            .args(["assess", head, "-", "--explain-warrants"]),
        &bytes,
    )?)?;
    let original = response_data(&cli.stdin(
        &["assess", head, "-", "--explain-warrants"],
        &serde_json::to_vec(q)?,
    )?)?;
    assert_eq!(names.expand("WarrantReport", warrants)?, original);
    let frame = json!({"head":head,"query":compact});
    let session = report(&pipe(
        cli.local().arg("assess-session"),
        &serde_json::to_vec(&frame)?,
    )?)?;
    let restored = names.expand("AssessmentReport", session["data"].clone())?;
    assert_eq!(restored["receipt"], exact["receipt"]);
    assert_eq!(restored["id"], exact["id"]);
    let replay = response_data(
        &cli.local()
            .args(["replay", receipt, "--require-match"])
            .output()?,
    )?;
    assert_eq!(replay["matches"], true);
    assert_eq!(
        names.expand("LocalReplay", replay)?,
        json!(archive.replay_local_assessment(id)?)
    );
    let joint = archive.snapshot_id("joint", [pin].into())?;
    let joint_pin = joint.to_string();
    let scope = archive.references(Some(joint), "read");
    let at = &joint_pin[4..16];
    let argv = ["replay", receipt, "--head", at, "--require-match"];
    let linked = response_data(&cli.local().args(argv).output()?)?;
    assert_eq!(scope.expand("ReceiptReplay", linked)?, cli.run(&argv)?);
    let next = ["reassess", receipt, "--head", at];
    let follow = response_data(&cli.local().args(next).output()?)?;
    let expanded = scope.expand("Reassessment", follow.clone())?;
    assert_eq!(expanded, cli.run(&next)?);
    assert_eq!(expanded["previous"], json!(id));
    let successor = archive.local_record_ref(&identifier(&follow["id"]).parse()?)?;
    assert!(archive.replay_local_assessment(successor)?.matches);
    let saved = archive.read(joint, id, "read")?;
    let raw = serde_json::to_string(&saved)?;
    assert!(raw.contains(&q.target.to_string()));
    assert!(raw.contains(&q.arguments[0].to_string()));
    assert!(raw.contains(&pin.to_string()));
    assert!(!raw.contains(&format!("\\\"{head}\\\"")));
    Ok(())
}
