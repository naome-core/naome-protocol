//! Independent, bounded readers and writers of a single archive.
#[cfg(feature = "cli")]
pub mod support;

use anyhow::Result;
use naome_protocol::{
    profile::{Document, Kind, PROFILE, PUBLIC, link},
    store::{
        Archive, ArchiveFailure, ArchiveLimits, Selection,
        custody::{Item, MEMBERS},
        search::Filter,
    },
    wire::{Id, IdSet},
};
use serde_json::json;
#[cfg(feature = "cli")]
use support::cli::{explicit, pipe, report};

fn source(db: &Archive, n: u32) -> Result<(Id, IdSet)> {
    let ids = (0..n)
        .map(|x| db.blob(&x.to_be_bytes(), Id::blob(PUBLIC)).map(|d| d.id))
        .collect::<Result<_>>()?;
    Ok((db.snapshot_id("data", Default::default())?, ids))
}

#[test]
fn independent_pages_verify_shared_paths_without_claiming_unselected_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.nao");
    let db = Archive::open(&path)?;
    let (pin, ids) = source(&db, 100)?;
    let limits = ArchiveLimits::default();
    let mut singleton_cost = 0;
    for &id in &ids {
        let single = db.verify_members(pin, &[id].into(), None, 1, limits)?;
        singleton_cost += single.used.unwrap().bytes;
    }
    for count in [64, 65, 100] {
        let wanted = ids.iter().take(count).copied().collect();
        let all = db.verify_members(pin, &wanted, None, count, limits)?;
        let exact = all.used.unwrap();
        assert_eq!(all.verified.len(), count);
        assert!(
            all.verified
                .iter()
                .all(|v| v.bytes == 4 && v.inputs_selected.is_none())
        );
        assert!(all.after.is_none() && all.unavailable.is_empty());
        assert_eq!(
            db.verify_members(pin, &wanted, None, count, exact)?
                .verified
                .len(),
            count
        );
        let short = db.verify_members(
            pin,
            &wanted,
            None,
            count,
            ArchiveLimits {
                bytes: exact.bytes - 1,
                ..exact
            },
        )?;
        assert!(short.after.is_some() && short.verified.len() < count);
        let first = db.verify_members(pin, &wanted, None, 64, limits)?;
        assert_eq!(first.after.is_some(), count > 64);
        if let Some(after) = first.after {
            let second = Archive::open_for_read(&path)?.verify_members(
                pin,
                &wanted,
                Some(after),
                64,
                limits,
            )?;
            let found: IdSet = first
                .verified
                .iter()
                .chain(&second.verified)
                .map(|v| v.id)
                .collect();
            assert_eq!(found, wanted);
            assert!(second.after.is_none());
            assert!(
                db.verify_members(pin, &[Id::blob(PUBLIC)].into(), Some(after), 1, limits)
                    .is_err()
            );
        }
        if count == 100 {
            assert!(exact.bytes < singleton_cost);
        }
    }
    let too_small = ArchiveLimits { bytes: 1, ..limits };
    let err = db
        .verify_members(pin, &ids, None, 1, too_small)
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref(),
        Some(ArchiveFailure::ByteLimit)
    ));
    let full = Archive::open_verified(&path, pin, limits)?.1;
    assert!(full.complete && full.supplied == 102);
    let mut next = None;
    let mut actual = Vec::new();
    loop {
        let page = db.inventory_page(pin, next, 11)?;
        assert!(page.ids.len() <= 11 && !page.limited);
        actual.extend(page.ids);
        next = page.after;
        if next.is_none() {
            break;
        }
    }
    let mut expected = ids;
    expected.extend([Id::blob(PUBLIC), Id::blob(PROFILE)]);
    assert!(actual.into_iter().eq(expected));
    Ok(())
}

#[test]
fn selected_records_are_not_full_file_or_dependency_proofs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("cut.nao");
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let payload = db.blob(b"original", public)?.id;
    let other = db.blob(b"replacement", public)?.id;
    let id = db.document(
        &Document::new(
            Kind::Claim,
            "result",
            "interpretation",
            json!({}),
            vec![link("input", payload)],
        )?,
        public,
    )?;
    let pin = db.snapshot_id("data", Default::default())?;
    db.extract(
        pin,
        &file,
        &Selection::Except([payload].into()),
        Default::default(),
    )?;
    let partial = Archive::open_for_read(&file)?;
    let verify = |ids: IdSet| partial.verify_members(pin, &ids, None, 20, Default::default());
    let wrong = verify([id, other].into())?;
    let record = &wrong.verified[0];
    assert_eq!(record.id, id);
    assert_eq!(record.verified_profile, Some(Id::blob(PROFILE)));
    assert!(record.interpreted);
    assert_eq!(record.inputs_selected, Some(false));
    let selected = verify([id, payload].into())?;
    assert_eq!(selected.verified[0].inputs_selected, Some(true));
    assert_eq!(selected.unavailable, [payload]);
    assert!(selected.used.is_none());
    assert!(
        !Archive::open_verified(&file, pin, Default::default())?
            .1
            .complete
    );
    let unsupported = dir.path().join("no-profile.nao");
    db.extract(
        pin,
        &unsupported,
        &Selection::Except([Id::blob(PROFILE)].into()),
        Default::default(),
    )?;
    let page = Archive::open_for_read(unsupported)?.verify_members(
        pin,
        &[id].into(),
        None,
        1,
        Default::default(),
    )?;
    assert_eq!(page.verified[0].verified_profile, None);
    assert!(!page.verified[0].interpreted);
    Ok(())
}

#[test]
fn granted_and_missing_pages_do_not_return_hidden_cursors_or_costs() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let grant = db
        .blob(br#"{"purposes":["audit"],"version":1}"#, public)?
        .id;
    let transient = db.blob(b"observations", public)?.id;
    let document = |i| Document::new(Kind::Question, "case", "open", json!({"i":i}), vec![]);
    let denied: IdSet = (0..16)
        .map(|i| db.document(&document(i)?, grant))
        .collect::<Result<_>>()?;
    let one = db.document(&document(20)?, public)?;
    let two = db.document(&document(21)?, public)?;
    let head = db.snapshot_id("access", Default::default())?;
    let all = Filter::All(vec![]);
    let first = db.search_records(head, &all, "read", 1, None)?;
    assert_eq!(first.examined, 1);
    assert_eq!(first.after.unwrap().record, one.min(two));
    let next = db.search_records(head, &all, "read", 1, first.after)?;
    assert_eq!(next.examined, 1);
    assert!(next.after.is_none() && (first.limited || next.limited));
    let page = db.inventory_page(head, None, 1)?;
    assert_eq!(page.ids, [one.min(two)]);
    let private = db.verify_members(head, &denied, None, 16, Default::default())?;
    assert!(private.used.is_none() && private.verified.is_empty());
    let selected = [transient, one, two].into();
    let resume = db
        .verify_members(head, &selected, None, 1, Default::default())?
        .after;
    db.withdraw(transient)?;
    assert!(db.inventory_page(head, page.after, 1).is_err());
    assert!(
        db.search_records(head, &all, "read", 1, first.after)
            .is_err()
    );
    assert!(
        db.verify_members(head, &selected, resume, 1, Default::default())
            .is_err()
    );
    let check = db.verify_members(head, &selected, None, 3, Default::default())?;
    assert_eq!(check.unavailable, [transient]);
    assert_eq!(check.verified.len(), 2);
    Ok(())
}

#[test]
#[cfg(feature = "cli")]
fn cli_inventory_and_verify_resume_in_fresh_processes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("single.nao");
    let (pin, ids) = source(&Archive::open(&path)?, 65)?;
    let head = pin.to_string();
    let listing = |args: &[&str]| report(&explicit(root, &path, args).output()?);
    let a = listing(&["custody", "inventory", &head, "--limit", "64"])?;
    let b = listing(&[
        "custody",
        "inventory",
        &head,
        "--after",
        a["data"]["after"].as_str().unwrap(),
    ])?;
    assert_eq!(a["data"]["ids"].as_array().unwrap().len(), 64);
    assert_eq!(b["data"]["ids"].as_array().unwrap().len(), 3);
    assert_eq!(b["status"], "complete");
    let send = |value| {
        let mut command = explicit(root, &path, &["custody", "verify", &head, "-"]);
        report(&pipe(&mut command, &serde_json::to_vec(&value)?)?)
    };
    let first = send(json!({"members":ids}))?;
    assert_eq!(first["next_action"], "continue_verification");
    let last = send(json!({"members":ids,"after":first["data"]["after"]}))?;
    assert_eq!(last["data"]["verified"].as_array().unwrap().len(), 1);
    assert_eq!(last["status"], "complete");
    Ok(())
}

#[test]
#[cfg(feature = "cli")]
fn selected_readers_report_invalid_archive_evidence_without_returning_proof_ids() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    for fault in ["member", "grant", "inventory", "descriptor"] {
        let path = root.join(format!("{fault}.nao"));
        let db = Archive::open(&path)?;
        let grant = db
            .blob(
                br#"{"purposes":["read","lab"],"version":1}"#,
                Id::blob(PUBLIC),
            )?
            .id;
        let member = db.blob(b"selected", grant)?.id;
        let pin = db.snapshot_id("data", Default::default())?;
        assert_eq!(
            db.verify_members(pin, &[member].into(), None, 1, Default::default())?
                .verified[0]
                .access,
            grant
        );
        let inventory = db.head(pin)?.manifest().inventory;
        drop(db);
        let sql = rusqlite::Connection::open(&path)?;
        let (table, id) = match fault {
            "member" => ("objects", member),
            "grant" => ("objects", grant),
            "inventory" => ("custody_pages", inventory),
            _ => ("custody_heads", pin),
        };
        assert_eq!(
            sql.execute(&format!("UPDATE {table} SET data=x'ff' WHERE id=?"), [id])?,
            1
        );
        drop(sql);
        let head = pin.to_string();
        let mut verify = explicit(root, &path, &["custody", "verify", &head, "-"]);
        let input = serde_json::to_vec(&json!({"members":[member]}))?;
        let issue = support::cli::failure(&pipe(&mut verify, &input)?)?;
        assert_eq!(issue["code"], "invalid_evidence", "{fault}: {issue}");
        assert_eq!(issue["next_action"], "verify_source_archive");
        assert!(issue.get("expected").is_none());
        assert!(!issue.to_string().contains(&grant.to_string()));
        assert!(!issue.to_string().contains(&inventory.to_string()));
        if fault == "inventory" {
            let list = explicit(root, &path, &["custody", "inventory", &head]).output()?;
            let issue = support::cli::failure(&list)?;
            assert_eq!(issue["code"], "invalid_evidence", "{issue}");
            assert_eq!(issue["next_action"], "verify_source_archive");
        }
    }
    Ok(())
}

#[test]
fn a_linear_batch_retries_the_original_delivery_across_reopen_and_competing_writers() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("import.nao");
    let db = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let entries: Vec<_> = (0..MEMBERS)
        .map(|i| Item::blob(i.to_be_bytes().to_vec(), public))
        .collect();
    let initial = db.custody_import_batch("study", None, &entries)?;
    assert!(!initial.replayed && initial.added == MEMBERS as u64);
    let again = Archive::open(&path)?.custody_import_batch("study", None, &entries)?;
    assert!(again.replayed && again.head == initial.head && again.batch == initial.batch);
    let mut bad = Item::blob(b"incorrect".to_vec(), public);
    bad.member.id = entries[0].member.id;
    assert!(
        db.custody_import_batch("study", Some(initial.head), &[bad])
            .is_err()
    );
    let parent = Some(initial.head);
    let (r1, r2) = std::thread::scope(|s| {
        let append = |k| {
            Archive::open(&path)?.custody_import_batch(
                "study",
                parent,
                &[Item::blob(vec![k], public)],
            )
        };
        let a = s.spawn(move || append(1));
        let b = s.spawn(move || append(2));
        (a.join().unwrap(), b.join().unwrap())
    });
    let head = match (r1, r2) {
        (Ok(a), Err(e)) | (Err(e), Ok(a)) => {
            assert_eq!(
                e.downcast_ref(),
                Some(&naome_protocol::store::ArchiveError::StaleImportParent)
            );
            a.head
        }
        other => panic!("unexpected results: {other:?}"),
    };
    assert_eq!(db.custody_tips("study", None, 2)?, [head]);
    let again = db.custody_import_batch("study", None, &entries)?;
    assert!(again.replayed && again.head == initial.head);
    assert_eq!(db.custody_tips("study", None, 2)?, [head]);
    Ok(())
}

#[test]
#[cfg(feature = "cli")]
fn import_frames_quarantine_atomic_batches_and_resume_the_committed_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let public = Id::blob(PUBLIC);
    let entry = |name: &str| json!({"file":name,"id":Id::blob(name.as_bytes()),"access":public});
    for name in ["first", "second", "new", "old"] {
        std::fs::write(root.join(name), name)?;
    }
    let one = json!([entry("first")]);
    let two = json!([entry("second"), entry("first")]);
    let bad = json!([entry("old"),{"file":"second","id":Id::blob(b"incorrect"),"access":public}]);
    let line = |database: &str, data: &str| {
        let mut command = explicit(root, database, &["custody", "import", "stream"]);
        pipe(&mut command, data.as_bytes())
    };
    let disrupted = line("retry.nao", &format!("{one}\n{two}"))?;
    assert!(!disrupted.status.success());
    let last: serde_json::Value = serde_json::from_slice(&disrupted.stderr)?;
    assert_eq!(last["import_progress"]["committed"], 1);
    assert_eq!(last["effect"], "batch_admitted");
    for (rejected, complete) in [
        (String::new(), true),
        (format!("{bad}\n"), true),
        (one.to_string(), false),
    ] {
        let result = line("reject.nao", &rejected)?;
        assert_eq!(result.status.success(), complete);
        assert!(!root.join("reject.nao").exists());
    }
    let feed = format!("{one}\n{bad}\nno json\n[{}]\n{two}\n", entry("absent"));
    let frames = |database, data: &str| -> Result<Vec<serde_json::Value>> {
        let output = line(database, data)?;
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        Ok(serde_json::Deserializer::from_slice(&output.stdout)
            .into_iter()
            .collect::<serde_json::Result<_>>()?)
    };
    let r = frames("retry.nao", &feed)?;
    assert_eq!(r.len(), 5);
    assert_eq!(r[0]["data"]["admitted"]["replayed"], true);
    assert_eq!(r[0]["data"]["admitted"]["added"], 0);
    assert_eq!(r[0]["effect"], "none");
    for (i, reason) in ["invalid_member", "manifest", "file"]
        .into_iter()
        .enumerate()
    {
        let frame = &r[i + 1];
        assert_eq!(frame["status"], "partial");
        assert_eq!(frame["effect"], "none");
        assert_eq!(frame["data"]["quarantined"], reason);
        assert_eq!(frame["data"]["head"], r[0]["data"]["head"]);
        assert_eq!(frame["data"]["start"], r[i]["data"]["end"]);
    }
    assert_eq!(r[4]["data"]["end"], feed.len());
    assert_eq!(r[4]["data"]["admitted"]["added"], 1);
    let clean = frames("clean.nao", &format!("{one}\n{two}\n"))?;
    assert_eq!(r[4]["data"]["head"], clean[1]["data"]["head"]);
    let head: Id = serde_json::from_value(r[4]["data"]["head"].clone())?;
    let archive = Archive::open(root.join("retry.nao"))?;
    assert_eq!(archive.custody_head(head)?.count, 4);
    assert!(archive.resolve(head, Id::blob(b"old"), "read").is_err());
    let repeated = frames("retry.nao", &feed)?;
    assert_eq!(repeated[4]["data"]["admitted"]["replayed"], true);
    let before = std::fs::read(root.join("retry.nao"))?;
    for _ in 0..2 {
        let competing = line("retry.nao", &format!("[{}]\n", entry("new")))?;
        assert!(!competing.status.success());
        assert!(competing.stdout.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&competing.stderr)?;
        assert_eq!(report["code"], "stale_import_parent");
        assert_eq!(report["next_action"], "reconcile_import_checkpoint");
        assert_eq!(report["effect"], "none");
        assert_eq!(report["import_progress"]["offset"], 0);
        assert!(report.get("retry").is_none());
        assert_eq!(std::fs::read(root.join("retry.nao"))?, before);
    }
    assert_eq!(archive.custody_tips("stream", None, 2)?, [head]);
    Ok(())
}

#[test]
fn compressed_objects_have_exact_physical_boundaries_and_original_logical_cost() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("encoded.nao");
    let db = Archive::open(&path)?;
    let bytes = b"same bytes on every line\n".repeat(10_000);
    let id = db.blob(&bytes, Id::blob(PUBLIC))?.id;
    let pin = db.snapshot_id("sample", Default::default())?;
    let sql = rusqlite::Connection::open(&path)?;
    let (packed, size): (Vec<u8>, i64) = sql.query_row(
        "SELECT data,unpacked FROM objects WHERE id=?",
        [id],
        |row| row.try_into(),
    )?;
    assert_eq!(size as usize, bytes.len());
    assert_eq!(packed[0], 1);
    assert!(packed.len() < size as usize / 10);
    let verify = || db.verify_members(pin, &[id].into(), None, 1, Default::default());
    let used = verify()?.used.unwrap();
    assert!(used.bytes > size as u64);
    let check = || db.resolve(pin, id, "read");
    assert_eq!(check()?, bytes);
    for (invalid, logical) in [
        ([&packed[..], &[0]].concat(), size),
        (packed[..packed.len() - 1].to_vec(), size),
        (packed.clone(), size - 1),
        (packed.clone(), size + 1),
        (vec![8, 1, 2], size),
    ] {
        sql.execute(
            "UPDATE objects SET data=?1,unpacked=?2 WHERE id=?3",
            rusqlite::params![invalid, logical, id],
        )?;
        assert!(check().is_err() && verify().is_err());
    }
    sql.execute(
        "UPDATE objects SET data=?1,unpacked=NULL WHERE id=?2",
        rusqlite::params![bytes, id],
    )?;
    assert_eq!(check()?, bytes);
    let plain = verify()?.used.unwrap();
    assert_eq!((plain.bytes, plain.steps), (used.bytes, used.steps));
    Ok(())
}
