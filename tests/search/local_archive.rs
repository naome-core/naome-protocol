use super::*;

#[test]
fn prepared_text_search_and_session_can_read_during_a_reserved_write() -> Result<()> {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    let directory = tempfile::tempdir()?;
    let database = directory.path().join("archive.sqlite");
    let archive = Archive::open(&database)?;
    let id = claim(
        &archive,
        "Readings",
        "instrument calibration",
        Id::blob(PUBLIC),
    )?;
    let snapshot = archive.snapshot("readings", BTreeSet::new())?;
    assert!(archive.prepare_search(&snapshot, 100, None)?.index_complete);
    let mut writer = rusqlite::Connection::open(&database)?;
    let lock = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    for (args, request) in [
        (&["find", "calibration"][..], None),
        (
            &["search-session"][..],
            Some(b"{\"op\":\"find\",\"query\":\"calibration\"}\n".as_slice()),
        ),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(directory.path())
            .arg("--db")
            .arg(&database)
            .env_remove("NAOME_SEARCH_MODEL")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(request) = request {
            child
                .stdin
                .take()
                .expect("piped input")
                .write_all(request)?;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                anyhow::bail!("{args:?} did not finish while the archive had a reserved writer");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let report = if request.is_some() {
            &report["ok"]
        } else {
            &report
        };
        assert_eq!(report["index_complete"], true);
        assert_eq!(report["hits"][0]["id"], json!(id));
    }
    lock.rollback()?;
    Ok(())
}

#[test]
fn invalid_cli_search_preserves_the_index_and_session_validation() -> Result<()> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let directory = tempfile::tempdir()?;
    let database = directory.path().join("archive.sqlite");
    let archive = Archive::open(&database)?;
    let id = claim(
        &archive,
        "Readings",
        "instrument calibration",
        Id::blob(PUBLIC),
    )?;
    let snapshot = archive.snapshot("readings", BTreeSet::new())?;
    let nao = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nao"));
        command
            .current_dir(directory.path())
            .arg("--db")
            .arg(&database)
            .env_remove("NAOME_SEARCH_MODEL");
        command
    };
    let run = |args: &[&str]| nao().args(args).output();
    let connection = rusqlite::Connection::open(&database)?;
    assert!(
        !run(&["find", "calibration", "--limit", "0"])?
            .status
            .success()
    );
    let index_created: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='rep_search_heads')",
        [],
        |row| row.get(0),
    )?;
    assert!(!index_created);

    let id_argument = id.to_string();
    let direct = run(&["find", &id_argument, "--mode", "semantic"])?;
    assert!(direct.status.success());
    let direct: serde_json::Value = serde_json::from_slice(&direct.stdout)?;
    assert_eq!(direct["hits"][0]["id"], json!(id));
    assert_eq!(direct["hits"][0]["exact_id"], true);
    assert!(direct["hits"][0].get("semantic_rank").is_none());
    assert_eq!(direct["mode"], "exact_id");
    assert_eq!(direct.as_object().unwrap().len(), 3); // head, mode and hits
    let absent = run(&[
        "find",
        &Id::blob(b"outside").to_string(),
        "--mode",
        "hybrid",
    ])?;
    assert!(absent.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&absent.stdout)?,
        json!({"head": snapshot.id()?, "mode": "exact_id", "hits": []})
    );
    let old_alias = run(&["search", &snapshot.id()?.to_string()])?;
    assert!(!old_alias.status.success());
    assert!(
        String::from_utf8_lossy(&old_alias.stderr).contains("unrecognized subcommand 'search'")
    );
    {
        let result = run(&["find", &id_argument, "--prepare"])?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("prepare-search"));
    }
    let index_created: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='rep_search_heads')",
        [],
        |row| row.get(0),
    )?;
    assert!(!index_created);

    let prepared = archive.prepare_search(&snapshot, 100, None)?;
    assert!(prepared.index_complete);
    let model = "missing model";
    for args in [
        &["find", "calibration", "--limit", "0", "--prepare"][..],
        &["find", "calibration", "--model", model, "--prepare"][..],
        &["find", &id_argument, "--rebuild-index"][..],
        &["prepare-search", "--index-budget", "0", "--rebuild-index"][..],
        &["prepare-search", "--model", model, "--rebuild-index"][..],
    ] {
        let result = run(args)?;
        assert!(!result.status.success(), "{args:?}");
        let report = archive.search_prepared(
            &snapshot,
            naome_protocol::search::SearchInput::Text("calibration"),
            SearchOptions::default(),
            None,
        )?;
        assert!(report.ranking().unwrap().index_complete, "{args:?}");
        assert_eq!(report.hits.first().map(|hit| hit.id), Some(id), "{args:?}");
    }

    let mut session = nao()
        .arg("search-session")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = session.stdin.take().expect("piped session input");
    writeln!(
        input,
        r#"{{"op":"find","query":"calibration","media_type":"text/plain"}}"#
    )?;
    writeln!(
        input,
        r#"{{"op":"find","query":"calibration","rebuild_index":true}}"#
    )?;
    writeln!(input, r#"{{"op":"prepare_search","index_bugdet":1}}"#)?;
    writeln!(input, r#"{{"op":"find","query":"calibration"}}"#)?;
    drop(input);
    let session = session.wait_with_output()?;
    assert!(session.status.success());
    let output: Vec<serde_json::Value> = String::from_utf8(session.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<_>>()?;
    assert_eq!(output.len(), 4);
    assert_eq!(output[0]["error"], "a media type requires --input FILE");
    assert!(
        output[1]["error"]
            .as_str()
            .unwrap()
            .contains("rebuild_index")
    );
    assert_eq!(output[2]["code"], "invalid_json");
    assert!(
        output[2]["error"]
            .as_str()
            .unwrap()
            .contains("index_bugdet")
    );
    assert_eq!(output[3]["ok"]["hits"][0]["id"], json!(id));
    Ok(())
}

#[test]
fn offline_imports_preserve_search_context_across_reopen() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let database = directory.path().join("search.sqlite");
    let mut local = Archive::open(&database)?;
    let mut mirror = Archive::memory()?;
    let peer = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let own = claim(&local, "latticeclear", "latticeclear", public)?;
    let work = local.snapshot("local work", Default::default())?;
    let work_id = work.id()?;
    let draft = claim(&peer, "otherlab", "otherlab", public)?;
    let first = peer.selected_snapshot("first peer", Default::default(), [draft].into())?;
    let first_id = first.id()?;
    let latest = peer.selected_snapshot("second peer", [first_id].into(), [draft].into())?;
    let latest_id = latest.id()?;
    let first_packet = peer.export(&first, "read")?;
    let mut stream = Vec::new();
    peer.export_stream(&latest, "read", &mut stream)?;
    for recipient in [&mut local, &mut mirror] {
        assert_eq!(recipient.import_trusted_bundle(&first_packet)?, first_id);
        assert_eq!(
            recipient.import_trusted_stream(stream.as_slice())?,
            latest_id
        );
    }
    assert_eq!(mirror.search_head(None)?.id()?, first_id);
    // A round trip of a local snapshot should not turn it into a remote default.
    let ours = local.export(&work, "read")?;
    assert_eq!(local.import_trusted_bundle(&ours)?, work_id);
    drop(local);

    let local = Archive::open(&database)?;
    let command = |args: &[&str]| -> Result<serde_json::Value> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg("--db")
            .arg(&database)
            .args(args)
            .env_remove("NAOME_SEARCH_MODEL")
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let result = command(&["find", "latticeclear"])?;
    assert_eq!(result["head"], json!(work_id));
    assert_eq!(result["hits"][0]["id"], json!(own));
    assert_eq!(
        command(&["find", "otherlab", "--head", &latest_id.to_string()])?["head"],
        json!(latest_id)
    );

    local.set_search_head(Some(first_id))?;
    let new_local = local.snapshot("reconciled working inventory", [work_id, latest_id].into())?;
    assert_eq!(local.search_head(None)?.id()?, first_id);
    local.set_search_head(None)?;
    assert_eq!(local.search_head(None)?.id()?, new_local.id()?);
    Ok(())
}
