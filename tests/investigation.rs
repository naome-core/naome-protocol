#![cfg(feature = "cli")]

pub mod support;

use anyhow::Result;
use naome_protocol::{profile::PUBLIC, store::Archive, wire::Id};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use support::cli;
use tempfile::tempdir;

fn failed_recovery(path: &Path, head: Id, descriptor: Id, budget: u64) -> Result<Value> {
    let directory = path.parent().unwrap();
    let destination = directory.join("recovered");
    let result = cli::explicit(
        directory,
        path,
        &[
            "recover",
            "file",
            &head.to_string(),
            &descriptor.to_string(),
            destination.to_str().unwrap(),
            "--bytes",
            &budget.to_string(),
        ],
    )
    .output()?;
    assert!(!destination.exists());
    cli::failure(&result)
}

#[test]
fn short_reads_and_interruption_preserve_atomic_capture_boundaries() -> Result<()> {
    use std::io::{self, Read};
    struct Fragmented<'a> {
        bytes: &'a [u8],
        interrupt: bool,
        fail: bool,
    }
    impl Read for Fragmented<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.fail && self.bytes.is_empty() {
                return Err(io::Error::other("stopped"));
            }
            self.bytes.read(&mut buf[..1])
        }
    }
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = b"0123456789";
    let parts = |fail| Fragmented {
        bytes,
        interrupt: false,
        fail,
    };
    let root = db.snapshot_id("empty", Default::default())?;
    assert!(db.capture(parts(true), "data", 4, public).is_err());
    assert_eq!(db.snapshot_id("empty", Default::default())?, root);
    for width in [1, 4, 5, 12] {
        let captured = db.capture(parts(false), "data", width, public)?;
        assert_eq!(db.capture(&bytes[..], "data", width, public)?, captured);
        let head = db.snapshot_id("complete", Default::default())?;
        let mut output = vec![];
        assert_eq!(db.materialize(head, captured, "read", 10, &mut output)?, 10);
        assert_eq!(output, bytes);
    }
    Ok(())
}

#[test]
fn capture_rolls_back_when_a_chunk_has_been_withdrawn() -> Result<()> {
    let dir = tempdir()?;
    let db = dir.path().join("archive.nao");
    let archive = Archive::open(&db)?;
    let public = Id::blob(PUBLIC);
    let retired = archive.blob(b"ret", public)?.id;
    let original =
        archive.selected_snapshot("original chunk", BTreeSet::new(), [retired].into())?;
    let saved = Archive::memory()?;
    saved.merge_head(&archive, original.id()?)?;
    archive.withdraw(retired)?;
    let before = archive.snapshot("before capture", BTreeSet::new())?;

    let err = archive
        .capture(&b"newret"[..], "text/plain", 3, public)
        .unwrap_err();
    assert!(
        matches!(err.downcast_ref::<naome_protocol::payload::CaptureFailure>(),
        Some(naome_protocol::payload::CaptureFailure::WithdrawnChunk {input}) if *input == retired)
    );
    archive.merge_head(&saved, original.id()?)?;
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
    let path = dir.path().join("archive.nao");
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
        let changed = storage.execute(
            "UPDATE objects SET data=zeroblob(length(data)) WHERE id=?",
            [&chunk],
        )?;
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
        let failure = failed_recovery(&path, head.id()?, descriptor, size as u64)?;
        assert_eq!(failure["code"], "payload_integrity_mismatch");
        assert_eq!(failure["input"], chunk);
        archive.withdraw(Id::blob(&bytes))?;
    }
    Ok(())
}

#[test]
fn payload_length_is_checked_before_the_next_chunk_is_read() -> Result<()> {
    use naome_protocol::payload::PayloadCheckOutcome;

    let dir = tempdir()?;
    let path = dir.path().join("payload.nao");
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

    // An invalid storage class makes a fetch observable without changing length.
    let db = rusqlite::Connection::open(&path)?;
    assert_eq!(
        db.execute(
            "UPDATE objects SET data=CAST(data AS TEXT) WHERE id=?",
            [Id::blob(&last).to_string()]
        )?,
        1
    );
    for (descriptor, expected, code) in [
        (
            shorter,
            PayloadCheckOutcome::IntegrityMismatch,
            "payload_integrity_mismatch",
        ),
        (
            original,
            PayloadCheckOutcome::InputUnavailable,
            "payload_input_unavailable",
        ),
    ] {
        let mut output = Vec::new();
        let error = archive
            .materialize(&head, descriptor, "read", budget, &mut output)
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&expected), "{error:#}");
        assert_eq!(output, first);
        let error = failed_recovery(&path, head.id()?, descriptor, budget)?;
        assert_eq!(error["code"], code);
        assert!(
            error["error"]
                .as_str()
                .unwrap()
                .contains(&expected.to_string())
        );
    }
    Ok(())
}
