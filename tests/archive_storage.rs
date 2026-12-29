#![cfg(feature = "cli")]
use naome_protocol::store::search::Filter;
pub mod support;

use anyhow::Result;
use naome_protocol::{profile::PUBLIC, store::Archive, wire::Id};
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
    let dir = tempfile::tempdir()?;
    let origin = dir.path().join("lab.nao");
    let data = vec![13; 5 * 1024 * 1024 + 3];
    let id = Id::blob(&data);
    fs::write(dir.path().join("large.bin"), &data)?;
    fs::write(
        dir.path().join("members.json"),
        serde_json::to_vec(&serde_json::json!([{
            "id":id,"access":Id::blob(PUBLIC),"file":"large.bin"
        }]))?,
    )?;
    let admitted = support::run_json(
        dir.path(),
        &origin,
        &["custody", "append", "lab", "members.json"],
    )?;
    let head: Id = serde_json::from_value(admitted["head"].clone())?;
    let source = Archive::open(origin)?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&source, head)?;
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
    let dir = tempfile::tempdir()?;
    let run = |db: &str, args: &[&str]| support::run_json(dir.path(), db, args);
    let payload = b"stream descriptor";
    fs::write(dir.path().join("stream"), payload)?;
    let stream = Id::blob(payload);
    let root = run(
        "a.nao",
        &[
            "custody",
            "append",
            "lab",
            "--file",
            "stream",
            "--access",
            &Id::blob(PUBLIC).to_string(),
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
        "a.nao",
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
    let db = Archive::open_for_read(dir.path().join("a.nao"))?;
    let h = db.custody_head(head.parse()?)?;
    assert_eq!(h.parent, Some(parent.parse()?));
    assert_eq!(h.delta.len(), 16);
    assert!(h.delta.iter().all(|m| m.access == Id::blob(PUBLIC)));
    assert!(
        db.custody_resolve(head.parse()?, h.delta[0].id, "train")
            .is_err()
    );
    assert_eq!(
        db.custody_range(head.parse()?, stream, 0, data.len())?,
        data
    );
    let block = h.delta[0].id.to_string();
    let stream_id = stream.to_string();
    let sent = run(
        "a.nao",
        &[
            "extract",
            head,
            "proof.nao",
            "--member",
            &stream_id,
            "--member",
            &block,
        ],
    )?;
    assert_eq!(sent["point_read"], true);
    let received = run(
        "b.nao",
        &[
            "merge",
            "--source",
            "proof.nao",
            head,
            "--member",
            &stream_id,
            "--member",
            &block,
        ],
    )?;
    assert_eq!(received[0], sent);
    let b = Archive::open_for_read(dir.path().join("b.nao"))?;
    let merged = run("c.nao", &["merge", "--source", "a.nao", head])?;
    assert_eq!(merged[0]["complete"], true);
    assert_eq!(run("c.nao", &["merge", "--source", "a.nao", head])?, merged);
    let c = Archive::open_for_read(dir.path().join("c.nao"))?;
    assert_eq!(c.custody_range(head.parse()?, stream, 0, data.len())?, data);
    assert_eq!(b.resolve_head(head.parse()?, stream, "read")?, payload);
    assert!(b.head(head.parse()?).is_err());
    Ok(())
}

#[test]
fn paged_and_materialized_discovery_apply_the_same_record_and_profile_rights() -> Result<()> {
    use naome_protocol::profile::{Document, Kind, PROFILE};
    let db = Archive::memory()?;
    let claim = |value| {
        Document::new(
            Kind::Claim,
            "sample",
            "test",
            serde_json::json!({"n":value}),
            vec![],
        )
    };
    let allowed = db.document(&claim(1)?, support::audit_grant(&db)?)?;
    let denied = db.document(&claim(2)?, Id::blob(PUBLIC))?;
    let view = db.snapshot("discovery", Default::default())?;
    db.index_search(view.id()?, false)?;
    let local = Filter::Not(Box::new(Filter::Id(allowed)));
    let denied_only = db.search_records(&view, &local, "audit", 7, None)?;
    assert!(denied_only.ids.is_empty());
    assert_eq!((denied_only.examined, denied_only.excluded), (2, 1));
    let other = db.search_records(view.id()?, &local, "read", 7, None)?;
    assert_eq!(other.ids, [denied]);
    let head = view.id()?;
    for (purpose, expected) in [("audit", vec![allowed]), ("other", vec![])] {
        assert!(db.read_head(head, denied, purpose).is_err());
        assert_eq!(
            db.read_head(head, allowed, purpose).is_ok(),
            !expected.is_empty()
        );
        let full = db.search_records(&view, &Filter::All(vec![]), purpose, 7, None)?;
        assert_eq!(full.ids, expected);
        let page = db.search_records(head, &Filter::All(vec![]), purpose, 7, None)?;
        assert_eq!(serde_json::to_value(page)?, serde_json::to_value(full)?);
    }
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("no-profile.nao");
    db.extract(
        head,
        &file,
        &naome_protocol::store::Selection::Except([Id::blob(PROFILE)].into()),
        Default::default(),
    )?;
    let peer = Archive::open_for_read(&file)?;
    assert!(peer.read_head(head, allowed, "audit").is_err());
    assert_eq!(
        peer.search_records(head, &Filter::All(vec![]), "audit", 7, None)?
            .excluded,
        2
    );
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
        let full = db.search_records(
            &snapshot,
            &Filter::Subject("point page".into()),
            "read",
            7,
            cursor,
        )?;
        let page = db.search_records(
            snapshot.id()?,
            &Filter::Subject("point page".into()),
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
    let page = db.search_records(head, &Filter::All(vec![]), "read", 1, Some(cursor))?;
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
            db.search_records(head, &Filter::All(vec![]), "read", 1, Some(invalid))
                .unwrap_err(),
            db.search_records(&snapshot, &Filter::All(vec![]), "read", 1, Some(invalid))
                .unwrap_err(),
            db.argument_graph(&snapshot, last, "read", 1, 4, Some(invalid))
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
    let file = dir.path().join("archive.nao");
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
    let path = directory.path().join("old.nao");
    Connection::open(&path)?.execute_batch(
        "CREATE TABLE objects(id TEXT PRIMARY KEY, data BLOB, access TEXT NOT NULL)",
    )?;
    let original = std::fs::read(&path)?;
    assert!(Archive::open(&path).is_err());
    assert!(Archive::open_for_read(&path).is_err());
    assert!(Archive::open_verified(&path, Id::blob(b"pinned"), Default::default()).is_err());
    assert_eq!(std::fs::read(path)?, original);
    Ok(())
}

#[test]
fn rejected_files_neither_create_nor_consume_neighboring_journals() -> Result<()> {
    use support::cli::{explicit, failure};
    let dir = tempfile::tempdir()?;
    let run = |db: &str, args: &[&str]| -> Result<_> {
        Ok(failure(&explicit(dir.path(), db, args).output()?)?["code"].take())
    };
    let wal = dir.path().join("log.nao");
    let a = Archive::open(&wal)?;
    let pin = a.snapshot_id("working", Default::default())?.to_string();
    drop(a);
    Connection::open(&wal)?.execute_batch("PRAGMA journal_mode=WAL")?;
    let original = fs::read(&wal)?;
    for args in [vec!["status"], vec!["init"], vec!["open", &pin]] {
        assert_eq!(run("log.nao", &args)?, "unsupported_archive_schema");
        assert_eq!(fs::read(&wal)?, original);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    }
    assert_eq!(run("absent.nao", &["open", &pin])?, "archive_not_found");
    assert!(!dir.path().join("absent.nao").exists());

    let good = Archive::open(dir.path().join("source.nao"))?;
    let head = good.snapshot_id("source", Default::default())?.to_string();
    drop(good);
    let source = fs::read(dir.path().join("source.nao"))?;
    let truncated = dir.path().join("truncated.nao");
    fs::write(&truncated, &source[..200])?;
    for args in [vec!["status"], vec!["init"], vec!["open", &head]] {
        assert_eq!(run("truncated.nao", &args)?, "archive_read_failed");
        assert_eq!(fs::read(&truncated)?, &source[..200]);
    }
    for suffix in ["-wal", "-journal", "-shm"] {
        let path = dir.path().join(format!("new.nao{suffix}"));
        fs::write(&path, b"unrelated file")?;
        assert_eq!(run("new.nao", &["init"])?, "output_exists");
        assert_eq!(
            run("source.nao", &["extract", &head, "new.nao"])?,
            "output_exists"
        );
        assert_eq!(fs::read(&path)?, b"unrelated file");
        assert!(!dir.path().join("new.nao").exists());
        let neighbor = dir.path().join(format!("source.nao{suffix}"));
        fs::rename(&path, &neighbor)?;
        for args in [vec!["status"], vec!["init"], vec!["open", &head]] {
            assert_eq!(run("source.nao", &args)?, "unsupported_archive_schema");
            assert_eq!(fs::read(&neighbor)?, b"unrelated file");
            assert_eq!(fs::read(dir.path().join("source.nao"))?, source);
        }
        fs::remove_file(neighbor)?;
    }
    Ok(())
}
