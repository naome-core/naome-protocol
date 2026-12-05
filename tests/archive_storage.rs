#![cfg(feature = "cli")]
use anyhow::Result;
use naome_protocol::{
    profile::{PUBLIC, READ_ONLY},
    store::Archive,
    wire::Id,
};
use rusqlite::Connection;
use std::fs;

#[test]
fn a_full_parent_seals_only_new_catalog_rows_and_withdrawal_starts_a_new_cut() -> Result<()> {
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let retained = a.blob(b"before", public)?.id;
    for n in 0u64..180 {
        a.blob(&n.to_le_bytes(), public)?;
    }
    let base = a.snapshot_id("lab", Default::default())?;
    let outside = a.blob(b"withdrawn before sealing", public)?.id;
    a.withdraw(outside)?;
    let continued = a.continue_snapshot("lab")?;
    let descriptor = a.custody_head(continued)?;
    assert_eq!(descriptor.parent, Some(base));
    assert!(descriptor.delta.is_empty());
    assert!(!a.head(continued)?.objects.contains(&outside));
    assert_eq!(a.continue_snapshot("lab")?, continued);

    let added = a.blob(b"after", public)?.id;
    let child = a.snapshot_id("lab", [continued].into())?;
    let descriptor = a.custody_head(child)?;
    assert_eq!(descriptor.parent, Some(continued));
    assert_eq!(descriptor.delta.len(), 1);
    assert_eq!(descriptor.delta[0].id, added);
    assert_eq!(a.snapshot_id("lab", [continued].into())?, child);
    assert!(a.resolve_head(base, added, "read").is_err());
    assert_eq!(a.resolve_head(child, retained, "read")?, b"before");
    a.withdraw(added)?;
    let next = a.snapshot_id("lab", [child].into())?;
    assert_ne!(a.custody_head(next)?.parent, Some(child));
    assert!(!a.head(next)?.objects.contains(&added));
    assert!(a.head(child)?.objects.contains(&added));
    assert!(a.resolve_head(child, added, "read").is_err());

    a.withdraw(a.blob(b"second withdrawal before sealing", public)?.id)?;
    let settled = a.continue_snapshot("lab")?;
    // Both the earlier withdrawal and the newer unsealed blob are outside this cut.
    assert_eq!(a.custody_head(settled)?.parent, Some(next));
    Ok(())
}

#[test]
fn cli_admits_and_transfers_a_large_single_logical_payload() -> Result<()> {
    use std::process::Command;
    let dir = tempfile::tempdir()?;
    let origin = dir.path().join("lab.sqlite");
    let data = vec![13; 5 * 1024 * 1024 + 3];
    let id = Id::blob(&data);
    fs::write(dir.path().join("large.bin"), &data)?;
    fs::write(
        dir.path().join("members.json"),
        serde_json::to_vec(&serde_json::json!([{
            "id":id,"access":Id::blob(PUBLIC),"file":"large.bin"
        }]))?,
    )?;
    let out = Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(dir.path())
        .arg("--db")
        .arg(&origin)
        .args(["custody", "append", "lab", "members.json"])
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let admitted: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let head: Id = serde_json::from_value(admitted["head"].clone())?;
    let source = Archive::open(origin)?;
    source.custody_share(head, true)?;
    let receiver = Archive::memory()?;
    let transfer = receiver.custody_pull(&source, head, 1)?;
    assert!(transfer.complete);
    assert_eq!(transfer.payload_bytes, data.len());
    assert_eq!(receiver.resolve_head(head, id, "read")?, data);
    Ok(())
}

#[test]
fn continuation_reuses_a_unique_full_tip_and_refuses_ambiguity() -> Result<()> {
    let a = Archive::memory()?;
    let first = a.snapshot_id("local", Default::default())?;
    assert_eq!(a.continue_snapshot("local")?, first);
    let raw = a.blob(b"second", Id::blob(PUBLIC))?.id;
    let second = a.continue_snapshot("local")?;
    assert_eq!(a.custody_head(second)?.parent, Some(first));
    assert_eq!(a.resolve_head(second, raw, "read")?, b"second");
    assert_eq!(a.continue_snapshot("local")?, second);
    a.custody_append(
        "local",
        Some(first),
        &[naome_protocol::store::custody::Item::blob(
            b"sibling".to_vec(),
            Id::blob(PUBLIC),
        )],
    )?;
    assert!(a.continue_snapshot("local").is_err());
    Ok(())
}

#[test]
fn cli_captures_sixteen_blocks_in_one_child_and_exchanges_a_single_member() -> Result<()> {
    use std::process::Command;
    let dir = tempfile::tempdir()?;
    let run = |db: &str, args: &[&str]| -> Result<serde_json::Value> {
        let out = Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(dir.path())
            .args(["--db", db])
            .args(args)
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let payload = b"stream descriptor";
    fs::write(dir.path().join("stream"), payload)?;
    let stream = Id::blob(payload);
    let root = run(
        "a.sqlite",
        &[
            "custody",
            "append",
            "lab",
            "--file",
            "stream",
            "--access",
            &Id::blob(READ_ONLY).to_string(),
            "--expected",
            &stream.to_string(),
        ],
    )?;
    let parent = root["head"].as_str().unwrap();
    let data: Vec<_> = (0u8..16)
        .flat_map(|i| std::iter::repeat_n(i, 256 * 1024))
        .collect();
    fs::write(dir.path().join("blocks"), &data)?;
    let captured = run(
        "a.sqlite",
        &[
            "custody",
            "capture",
            "lab",
            &stream.to_string(),
            "blocks",
            "--parent",
            parent,
        ],
    )?;
    let head = captured["head"].as_str().unwrap();
    let db = Archive::open_for_read(dir.path().join("a.sqlite"))?;
    let h = db.custody_head(head.parse()?)?;
    assert_eq!(h.parent, Some(parent.parse()?));
    assert_eq!(h.delta.len(), 16);
    assert!(h.delta.iter().all(|m| m.access == Id::blob(READ_ONLY)));
    assert!(
        db.custody_resolve(head.parse()?, h.delta[0].id, "train")
            .is_err()
    );
    assert_eq!(
        db.custody_range(head.parse()?, stream, 0, data.len())?,
        data
    );
    let exported = run(
        "a.sqlite",
        &[
            "export",
            head,
            "proof.json",
            "--member",
            &stream.to_string(),
        ],
    )?;
    assert_eq!(
        exported,
        serde_json::json!({"head": head, "members": [stream]})
    );
    let imported = run("b.sqlite", &["import", "proof.json", "--member-head", head])?;
    assert_eq!(imported["members"], exported["members"]);
    let b = Archive::open_for_read(dir.path().join("b.sqlite"))?;
    let block = h.delta[0].id.to_string();
    let stream_id = stream.to_string();
    let exported = run(
        "a.sqlite",
        &[
            "export",
            head,
            "group.json",
            "--member",
            &stream_id,
            "--member",
            &block,
        ],
    )?;
    let imported = run("b.sqlite", &["import", "group.json", "--member-head", head])?;
    assert_eq!(imported["members"], exported["members"]);
    assert_eq!(imported["trust_basis"], "pinned-member-proof");
    let origin = Archive::open(dir.path().join("a.sqlite"))?;
    origin.custody_share(head.parse()?, true)?;
    let pull = run(
        "c.sqlite",
        &["custody", "pull", "a.sqlite", head, "--until-complete"],
    )?;
    assert_eq!(pull["cursor"], head);
    assert_eq!(pull["batches"], 2);
    let repeat = run(
        "c.sqlite",
        &["custody", "pull", "a.sqlite", head, "--until-complete"],
    )?;
    assert_eq!(repeat["batches"], 0);
    assert_eq!(b.resolve_head(head.parse()?, stream, "read")?, payload);
    assert!(b.head(head.parse()?).is_err());
    Ok(())
}

#[test]
fn bounded_discovery_matches_the_materialized_inventory_at_every_cursor() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for i in 0_u32..80 {
        db.blob(&i.to_le_bytes(), public)?;
        let d = naome_protocol::profile::Document::new(
            naome_protocol::profile::Kind::Claim,
            "point page",
            "test",
            serde_json::json!({"i":i}),
            vec![],
        )?;
        db.document(&d, public)?;
    }
    let snapshot = db.snapshot("page comparison", Default::default())?;
    let mut cursor = None;
    let mut records_examined = 0;
    let mut pages = 0;
    loop {
        let full = db.discover(&snapshot, None, Some("point page"), None, "read", 7, cursor)?;
        let page = db.discover_head(
            snapshot.id()?,
            None,
            Some("point page"),
            None,
            "read",
            7,
            cursor,
        )?;
        assert_eq!(serde_json::to_value(&full)?, serde_json::to_value(&page)?);
        assert_eq!(page.examined, page.ids.len());
        records_examined += page.examined;
        pages += 1;
        cursor = page.after;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!((records_examined, pages), (80, 12));
    let head = snapshot.id()?;
    let last = snapshot
        .objects
        .iter()
        .copied()
        .rfind(|id| id.is_record())
        .unwrap();
    let cursor = naome_protocol::store::RecordCursor { head, record: last };
    let page = db.discover_head(head, None, None, None, "read", 1, Some(cursor))?;
    assert_eq!((page.examined, page.after), (0, None));
    for invalid in [
        naome_protocol::store::RecordCursor {
            head: db.snapshot_id("another view", Default::default())?,
            ..cursor
        },
        naome_protocol::store::RecordCursor {
            record: public,
            ..cursor
        },
        naome_protocol::store::RecordCursor {
            record: Id::record(b"outside"),
            ..cursor
        },
    ] {
        for error in [
            db.discover_head(head, None, None, None, "read", 1, Some(invalid))
                .unwrap_err(),
            db.discover(&snapshot, None, None, None, "read", 1, Some(invalid))
                .unwrap_err(),
            db.argument_graph_page(&snapshot, last, "read", 1, 4, Some(invalid))
                .unwrap_err(),
        ] {
            assert_eq!(
                error.downcast_ref(),
                Some(&naome_protocol::store::ArchiveError::InvalidRecordCursor)
            );
        }
    }
    Ok(())
}

#[test]
fn continuation_follows_a_rebuilt_full_seal_but_rejects_a_real_fork() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("archive.sqlite");
    let a = Archive::open(&file)?;
    let public = Id::blob(PUBLIC);
    let removed = a.blob(b"removed", public)?.id;
    let old = a.snapshot_id("local", Default::default())?;
    a.withdraw(removed)?;
    let rebuilt = a.continue_snapshot("local")?;
    assert_eq!(a.custody_head(rebuilt)?.parent, None);
    assert_eq!(a.head(rebuilt)?.parents, [old].into());
    assert!(!a.head(rebuilt)?.objects.contains(&removed));
    drop(a);
    let a = Archive::open(&file)?;
    assert_eq!(a.continue_snapshot("local")?, rebuilt);
    let added = a.blob(b"next", public)?.id;
    let next = a.continue_snapshot("local")?;
    assert_eq!(a.custody_head(next)?.parent, Some(rebuilt));
    assert_eq!(a.resolve_head(next, added, "read")?, b"next");
    a.snapshot_id("local", [old].into())?;
    assert!(a.continue_snapshot("local").is_err());
    Ok(())
}

#[test]
fn old_layouts_are_rejected_without_modifying_the_archive() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("old.sqlite");
    Connection::open(&path)?.execute_batch(
        "CREATE TABLE objects(id TEXT PRIMARY KEY, data BLOB, access TEXT NOT NULL)",
    )?;
    let original = std::fs::read(&path)?;
    assert!(Archive::open(&path).is_err());
    assert!(Archive::open_for_read(&path).is_err());
    assert!(Archive::custody_reader(&path).is_err());
    assert_eq!(std::fs::read(path)?, original);
    Ok(())
}
