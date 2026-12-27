#![cfg(feature = "cli")]

pub mod support;

use anyhow::Result;
use naome_protocol::{profile::PUBLIC, store::Archive, wire::Id};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::{
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

fn cli(path: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_nao"))
        .arg("--db")
        .arg(path)
        .args(args)
        .output()?)
}

fn failed_recovery(path: &Path, head: Id, descriptor: Id, budget: u64) -> Result<Vec<u8>> {
    let destination = path.parent().unwrap().join("recovered");
    let result = cli(
        path,
        &[
            "recover",
            &head.to_string(),
            &descriptor.to_string(),
            destination.to_str().unwrap(),
            "--bytes",
            &budget.to_string(),
        ],
    )?;
    assert!(!result.status.success());
    assert!(!destination.exists());
    Ok(result.stderr)
}

#[test]
fn capture_rolls_back_when_a_chunk_has_been_withdrawn() -> Result<()> {
    let dir = tempdir()?;
    let db = dir.path().join("archive.sqlite");
    let mut archive = Archive::open(&db)?;
    let public = Id::blob(PUBLIC);
    let retired = archive.blob(b"ret", public)?.id;
    let original =
        archive.selected_snapshot("original chunk", BTreeSet::new(), [retired].into())?;
    let bundle = archive.export(&original, "read")?;
    archive.withdraw(retired)?;
    let before = archive.snapshot("before capture", BTreeSet::new())?;

    let err = archive
        .capture(&b"newret"[..], "text/plain", 3, public)
        .unwrap_err();
    assert!(err.to_string().contains("locally withdrawn chunk"), "{err}");
    assert!(err.to_string().contains(&retired.to_string()));
    archive.import_trusted_bundle(&bundle)?;
    drop(archive);

    let archive = Archive::open(&db)?;
    let after = archive.snapshot("after failed capture", BTreeSet::new())?;
    assert_eq!(after.objects, before.objects);
    assert!(!after.objects.contains(&Id::blob(b"new")));
    assert!(archive.resolve(&original, retired, "read").is_err());
    Ok(())
}

#[test]
fn payload_checks_distinguish_budget_descriptor_and_integrity_failures() -> Result<()> {
    for (field, value, budget, outcome) in [
        ("length", json!(8), 4, "budget-exhausted"),
        ("sha256", json!("00".repeat(32)), 8, "integrity-mismatch"),
        ("sha256", json!("bad digest"), 8, "invalid-descriptor"),
    ] {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let id = archive.capture(&b"abcdefgh"[..], "text/plain", 4, public)?;
        let mut descriptor =
            archive.read(&archive.snapshot("input", Default::default())?, id, "read")?;
        descriptor.fields.insert(field.into(), value);
        let target = archive.document(&descriptor, public)?;
        let head = archive.snapshot("reported", Default::default())?;
        for _ in 0..2 {
            let error = archive
                .materialize(&head, target, "read", budget, std::io::sink())
                .unwrap_err();
            assert_eq!(
                json!(
                    error
                        .downcast_ref::<naome_protocol::payload::PayloadCheckOutcome>()
                        .unwrap()
                ),
                outcome
            );
        }
    }
    Ok(())
}

#[test]
fn payload_readers_report_hash_mismatches_for_inline_and_block_storage() -> Result<()> {
    use naome_protocol::payload::PayloadCheckOutcome;
    use naome_protocol::store::custody::BLOCK;

    let dir = tempdir()?;
    let path = dir.path().join("archive.sqlite");
    let archive = Archive::open(&path)?;
    let storage = rusqlite::Connection::open(&path)?;
    for size in [4, BLOCK + 1] {
        let bytes = vec![1u8; size];
        let descriptor = archive.capture(
            &bytes[..],
            "application/octet-stream",
            size,
            Id::blob(PUBLIC),
        )?;
        let head = archive.snapshot("input", Default::default())?;
        // Simulate storage damage after capture, preserving the indexed length.
        let chunk = Id::blob(&bytes).to_string();
        let changed = if size <= BLOCK {
            storage.execute(
                "UPDATE objects SET data=zeroblob(length(data)) WHERE id=?",
                [&chunk],
            )?
        } else {
            storage.execute("UPDATE archive_extent_blocks SET data=zeroblob(length(data)) WHERE id=? AND ordinal=0", [&chunk])?
        };
        assert_eq!(changed, 1);
        let mut output = Vec::new();
        let error = archive
            .materialize(&head, descriptor, "read", size as u64, &mut output)
            .unwrap_err();
        assert_eq!(
            error.downcast_ref(),
            Some(&PayloadCheckOutcome::IntegrityMismatch),
            "{error:#}"
        );
        assert!(output.is_empty());
        let error = failed_recovery(&path, head.id()?, descriptor, size as u64)?;
        let failure: Value = serde_json::from_slice(&error)?;
        assert_eq!(failure["code"], "payload_integrity_mismatch");
        assert_eq!(failure["input"], chunk);
        archive.withdraw(Id::blob(&bytes))?;
    }
    Ok(())
}

#[test]
fn payload_length_is_checked_before_the_next_extent_is_read() -> Result<()> {
    use naome_protocol::payload::PayloadCheckOutcome;

    let dir = tempdir()?;
    let path = dir.path().join("payload.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let chunk_size = naome_protocol::store::custody::BLOCK + 1;
    let first = vec![1_u8; chunk_size];
    let last = vec![2_u8; chunk_size];
    let bytes = [first.as_slice(), last.as_slice()].concat();
    let budget = bytes.len() as u64;
    let original = archive.capture(&bytes[..], "application/octet-stream", first.len(), public)?;
    let before = archive.snapshot("input", Default::default())?;
    let mut document = archive.read(&before, original, "read")?;
    document.fields.insert("length".into(), json!(budget - 1));
    let shorter = archive.document(&document, public)?;
    let head = archive.snapshot("lengths", [before.id()?].into())?;

    // A missing physical block makes a fetch observable while its length is still indexed.
    let db = rusqlite::Connection::open(&path)?;
    assert_eq!(
        db.execute(
            "DELETE FROM archive_extent_blocks WHERE id=? AND ordinal=1",
            [Id::blob(&last).to_string()]
        )?,
        1
    );
    for (descriptor, expected) in [
        (shorter, PayloadCheckOutcome::IntegrityMismatch),
        (original, PayloadCheckOutcome::InputUnavailable),
    ] {
        let mut output = Vec::new();
        let error = archive
            .materialize(&head, descriptor, "read", budget, &mut output)
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&expected), "{error:#}");
        assert_eq!(output, first);
        let error = failed_recovery(&path, head.id()?, descriptor, budget)?;
        assert!(String::from_utf8_lossy(&error).contains(&expected.to_string()));
    }
    Ok(())
}
