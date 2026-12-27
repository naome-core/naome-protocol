use anyhow::Result;
use naome_protocol::{
    kit,
    profile::PUBLIC,
    store::{Archive, Bundle},
    wire::{Id, Record, Term},
};
use serde_json::json;
use std::collections::BTreeSet;

#[test]
fn rejected_range_identifies_the_pinned_head_and_the_receivers_cursor() -> Result<()> {
    use naome_protocol::store::ExchangeCursorMismatch;

    let sender = Archive::memory()?;
    for i in 0..4 {
        sender.blob(&[i], Id::blob(PUBLIC))?;
    }
    let head = sender.snapshot_id("ranges", BTreeSet::new())?;
    let first = sender.export_exchange_page(head, None, 1)?;
    let skip = sender.export_exchange_page(head, None, 2)?;
    let after = skip.progress().continuation;
    let tail = sender.export_exchange_page(head, after, 64)?;
    let mut receiver = Archive::memory()?;
    for expected_after in [None, first.progress().continuation] {
        let before = receiver.exchange_import_status(head)?;
        let error = receiver
            .import_pinned_exchange_page(head, &tail)
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref(),
            Some(&ExchangeCursorMismatch {
                head,
                expected_after,
                received_after: after
            })
        );
        assert_eq!(receiver.exchange_import_status(head)?, before);
        let page = sender.export_exchange_page(head, expected_after, 1)?;
        receiver.import_pinned_exchange_page(head, &page)?;
    }
    assert!(receiver.import_pinned_exchange_page(head, &tail)?.complete);
    Ok(())
}

#[test]
fn redelivered_records_repair_only_their_own_question_index_gaps() -> Result<()> {
    use naome_protocol::{
        profile::{Document, Kind, link},
        store::ExchangePage,
    };
    let sender = Archive::memory()?;
    let add = |kind, subject, links| {
        sender.document(
            &Document::new(kind, subject, "scope", json!({}), links)?,
            Id::blob(PUBLIC),
        )
    };
    let question = add(Kind::Question, "question", vec![])?;
    let plan = add(Kind::Plan, "plan", vec![link("question", question)])?;
    let unrelated = add(Kind::Question, "independent", vec![])?;
    let head = sender.snapshot_id("notebook", BTreeSet::new())?;
    let expected = serde_json::to_value(sender.question_at(Some(head), question, 1)?)?;
    assert_eq!(expected["limited_coverage"], false);
    let page = |limit, omitted: &[Id]| -> Result<ExchangePage> {
        let mut wire = serde_json::to_value(sender.export_exchange_page(head, None, limit)?)?;
        wire["packets"]
            .as_array_mut()
            .unwrap()
            .retain(|p| !omitted.iter().any(|&id| p["id"] == json!(id)));
        Ok(serde_json::from_value(wire)?)
    };
    // The three records precede bootstrap blobs in the inventory.
    let records = page(3, &[plan, unrelated])?;
    let tail = sender.export_exchange_page(head, records.progress().continuation, 64)?;
    for (first, last, pending) in [(plan, unrelated, false), (unrelated, plan, true)] {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("receiver.sqlite");
        let mut receiver = Archive::open(&path)?;
        assert!(
            !receiver
                .import_pinned_exchange_page(head, &records)?
                .complete
        );
        if !pending {
            assert!(receiver.import_pinned_exchange_page(head, &tail)?.complete);
        }
        let checkpoint = receiver.exchange_import_status(head)?.unwrap();
        let partial = page(3, &[last])?;
        if pending {
            assert!(
                receiver
                    .import_pinned_exchange_page_with_limit(
                        head,
                        &partial,
                        Some(checkpoint.staged_bytes),
                    )
                    .is_err()
            );
            assert_eq!(
                receiver.exchange_import_status(head)?.as_ref(),
                Some(&checkpoint)
            );
        }
        let progress = receiver.import_pinned_exchange_page(head, &partial)?;
        let retry = receiver.import_pinned_exchange_page(head, &partial)?;
        assert_eq!(retry.checkpoint, progress.checkpoint);
        if pending {
            assert_eq!(
                progress.checkpoint.unwrap().supplied,
                checkpoint.supplied + 1
            );
            assert!(receiver.import_pinned_exchange_page(head, &tail)?.complete);
        } else {
            assert_eq!(progress.checkpoint, Some(checkpoint));
        }
        let frozen = receiver.exchange_import_status(head)?;
        assert!(receiver.read_head(head, first, "read").is_ok());
        assert!(receiver.read_head(head, last, "read").is_err());
        assert!(
            receiver
                .question_at(Some(head), question, 1)?
                .limited_coverage
        );

        let mut broken = serde_json::to_value(page(64, &[first])?)?;
        broken["packets"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["hex"] = json!("01");
        assert!(
            receiver
                .import_pinned_exchange_page(head, &serde_json::from_value(broken)?)
                .is_err()
        );
        drop(receiver);
        let mut receiver = Archive::open(&path)?;
        assert!(
            receiver
                .question_at(Some(head), question, 1)?
                .limited_coverage
        );
        for delivery in [&page(64, &[first])?, &records] {
            let progress = receiver.import_pinned_exchange_page(head, delivery)?;
            assert_eq!(progress.checkpoint, frozen);
            assert_eq!(
                serde_json::to_value(receiver.question_at(Some(head), question, 1)?)?,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn textual_identifiers_accept_only_the_canonical_representation() -> Result<()> {
    let digest = "ab".repeat(32);
    for prefix in ["1:0", "1:1"] {
        let canonical = format!("{prefix}:{digest}");
        let id: Id = canonical.parse()?;
        assert_eq!(id.to_string(), canonical);
        assert_eq!(serde_json::to_value(id)?, json!(canonical));
    }
    for invalid in [
        format!("01:0:{digest}"),
        format!("+1:0:{digest}"),
        format!("1:00:{digest}"),
        format!("2:0:{digest}"),
        format!("2:1:{digest}"),
        format!("1:0:{}", digest.to_ascii_uppercase()),
        format!("1:0:{digest}:"),
        format!("1:0:{}", &digest[..62]),
        format!("1:0:{digest}00"),
    ] {
        assert!(invalid.parse::<Id>().is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn logical_parents_require_manifest_ids_even_when_their_history_is_unavailable() -> Result<()> {
    use naome_protocol::store::{ExchangePage, Manifest, custody::Head};

    let source = Archive::memory()?;
    let remote = Archive::memory()?.snapshot_id("remote", BTreeSet::new())?;
    let record = Id::record(b"record class");
    assert!(source.snapshot_id("sample", [record].into()).is_err());
    let head = source.snapshot_id("sample", [remote].into())?;
    let page = source.export_exchange_page(head, None, 1024)?;
    let mut recipient = Archive::memory()?;
    let mut wire = serde_json::to_value(&page)?;
    let mut descriptor: Head = serde_json::from_value(wire["descriptor"].take())?;
    let mut manifest: Manifest = serde_json::from_value(wire["manifest"].take())?;
    descriptor.origins = [record].into();
    manifest.parents = descriptor.origins.clone();
    manifest.custody = Id::blob(&serde_json::to_vec(&descriptor)?);
    let invalid = manifest.id()?;
    assert!(manifest.verify(invalid).is_err());
    wire["descriptor"] = json!(descriptor);
    wire["manifest"] = json!(manifest);
    wire["head"] = json!(invalid);
    let forged: ExchangePage = serde_json::from_value(wire)?;
    assert!(
        recipient
            .import_pinned_exchange_page(invalid, &forged)
            .is_err()
    );
    assert!(recipient.exchange_import_status(invalid)?.is_none());
    assert!(recipient.import_pinned_exchange_page(head, &page)?.complete);
    assert!(recipient.import_pinned_exchange_page(head, &page)?.complete);
    assert_eq!(recipient.head(head)?.parents, [remote].into());
    assert!(recipient.head(remote).is_err());
    Ok(())
}

#[test]
fn published_offline_exchange_matches_native_export_and_import() -> Result<()> {
    let example = Bundle::read(&include_bytes!("../spec/examples/exchange.json")[..])?;
    let source = Archive::memory()?;
    let id = source.blob(b"OK\n", Id::blob(PUBLIC))?.id;
    let head = source.selected_snapshot("bench", BTreeSet::new(), [id].into())?;
    assert_eq!(
        serde_json::to_value(source.export(&head, "read")?)?,
        serde_json::to_value(&example)?
    );

    let mut recipient = Archive::memory()?;
    let imported = recipient.import_trusted_bundle(&example)?;
    assert_eq!(imported, head.id()?);
    assert_eq!(
        recipient.resolve(&recipient.head(imported)?, id, "read")?,
        b"OK\n"
    );
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_export_preserves_exchange_bytes_and_existing_files() -> Result<()> {
    use std::{fs, process::Command};

    let directory = tempfile::tempdir()?;
    let db = directory.path().join("source.sqlite");
    let path = directory.path().join("exchange.json");
    let source = Archive::open(&db)?;
    let id = source.blob(b"OK\n", Id::blob(PUBLIC))?.id;
    let head = source.selected_snapshot("bench", BTreeSet::new(), [id].into())?;
    let example = Bundle::read(&include_bytes!("../spec/examples/exchange.json")[..])?;
    let bytes = serde_json::to_vec(&example)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_nao"));
    command
        .arg("--db")
        .arg(&db)
        .arg("export")
        .arg("--trusted-bundle")
        .arg(head.id()?.to_string())
        .arg(&path);
    let first = command.output()?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(fs::read(&path)?, bytes);

    fs::write(&path, b"keep this file")?;
    assert!(!command.output()?.status.success());
    assert_eq!(fs::read(&path)?, b"keep this file");
    Ok(())
}

#[test]
fn bootstrap_kit_and_published_record_identity() -> Result<()> {
    let digest = "48367bebac79d394b4e13f004988c1141c977b295574ceafd716f29e39732dab";
    let len = 80;
    let package: serde_json::Value = serde_json::from_slice(kit::bytes())?;
    assert_eq!(package[0], "REP-kit");
    let cases = kit::test(kit::bytes(), &kit::pin())?;
    assert_eq!(cases.len(), 7);
    assert!(cases.iter().all(|c| c.matches));
    assert!(kit::test(kit::bytes(), "untrusted").is_err());
    for name in ["profile", "public"] {
        let mut incomplete = package.clone();
        incomplete[6]
            .as_array_mut()
            .unwrap()
            .retain(|resource| resource[0] != name);
        let bytes = serde_json::to_vec(&incomplete)?;
        let pin = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
        let result = kit::test(&bytes, &pin);
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("missing bootstrap")
        );
    }
    let r = Record {
        kind: 0,
        profile: format!("1:1:{}", "00".repeat(32)).parse()?,
        body: Term::Uint(200),
        access: format!("1:1:{}", "00".repeat(32)).parse()?,
        edges: vec![],
        critical: vec![],
    };
    let bytes = r.encode();
    assert_eq!(bytes.len(), len);
    assert!(Id::record(&bytes).to_string().ends_with(digest));
    assert_eq!(Record::decode(&bytes)?, r);
    for n in [0, 23, 24, 255, 256, 65535, 65536, u32::MAX as u64, u64::MAX] {
        let t = Term::Uint(n);
        assert_eq!(Term::decode(&t.encode())?, t);
    }
    let t = Term::Text("line\n\u{0001}ß😀\u{2028}".into());
    assert_eq!(Term::decode(&t.encode())?, t);
    Ok(())
}

#[test]
fn readings_use_the_research_envelope_and_reject_the_retired_layout() -> Result<()> {
    use naome_protocol::profile::{Document, Kind, PROFILE};
    use sha2::{Digest, Sha256};
    let fields = json!({"gauge":"A","positions":[i64::MIN,i64::MAX],"mode":"axial","event":-1,"unit":"um","source":"fixture"});
    let doc = Document::new(Kind::Occurrence, "s", "p", fields, vec![])?;
    let measurement = doc.encode(Id::blob(PUBLIC))?;
    assert_eq!(measurement.profile, Id::blob(PROFILE));
    let bytes = measurement.encode();
    assert_eq!(Document::decode(&Record::decode(&bytes)?)?, doc);
    assert_eq!(
        Id::record(&bytes).to_string(),
        "1:0:886b964991dc631e3a4552b22b52485394e54025b4bc800157df82ed3525ffee"
    );
    // The superseded profile encoded these same fields positionally.
    let old = hex::decode(
        "860483010158204cc4186304700f17de71970c103911736ddee7161fa78ceb0f492cff6aef18df88617361706141821bffffffffffffffff1bfffffffffffffffe65617869616c0162756d67666978747572658083010158204f1d4ad15e92011997ed709942128761a50c9d4374a50421c279f8ce9b5abae080",
    )?;
    let retired = Record::decode(&old)?;
    assert_ne!(Id::record(&old), Id::record(&bytes));
    assert!(Document::decode(&retired).is_err());
    let db = Archive::memory()?;
    assert!(db.record(&retired).is_err());
    assert!(
        db.selected_snapshot("rejected", Default::default(), [Id::record(&old)].into())
            .is_err()
    );
    let mut package: serde_json::Value = serde_json::from_slice(kit::bytes())?;
    let resources = package[6].as_array_mut().unwrap();
    resources.extend([
        json!(["reading", hex::encode(bytes)]),
        json!(["known", hex::encode(b"known-profile")]),
        json!(["retired", hex::encode(old)]),
    ]);
    resources.sort_by(|left, right| left[0].as_str().cmp(&right[0].as_str()));
    package[5].as_array_mut().unwrap().extend([
        json!([
            "current",
            "interpretation",
            "reading",
            "base",
            "pass",
            "known"
        ]),
        json!([
            "former",
            "interpretation",
            "retired",
            "base",
            "unknown",
            "missing"
        ]),
    ]);
    let bytes = serde_json::to_vec(&package)?;
    let results = kit::test(&bytes, &hex::encode(Sha256::digest(&bytes)))?;
    assert!(results.iter().all(|result| result.matches));
    Ok(())
}

#[test]
fn opaque_records_travel_partial_search_reports_frontier_and_withdrawal_survives_reimport()
-> Result<()> {
    let a = Archive::memory()?;
    let mut b = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let r = Record {
        kind: 42,
        profile: Id::blob(b"unpublished"),
        access: public,
        edges: vec![],
        critical: vec![99],
        body: Term::Uint(0),
    };
    let id = a.record(&r)?;
    let blob = a.blob(b"retirable", public)?.id;
    let s = a.snapshot("archive", BTreeSet::new())?;
    let bundle = a.export(&s, "read")?;
    b.import_trusted_bundle(&bundle)?;
    assert_eq!(b.resolve(&s, id, "read")?, r.encode());
    assert!(b.read(&s, id, "read").is_err());
    let limited = b.explain(&s, &[id], "read", 1, 10);
    assert!(limited.frontier.contains_key(&r.profile));
    let page = b.discover(&s, None, None, None, "read", 1, None)?;
    assert_eq!((page.examined, page.excluded, page.after), (1, 1, None));
    assert!(page.ids.is_empty());
    b.withdraw(blob)?;
    b.import_trusted_bundle(&bundle)?;
    assert!(b.resolve(&s, blob, "read").is_err());
    let mut broken = a.export(&s, "read")?;
    broken.packets.last_mut().unwrap().hex.push_str("01");
    let mut fresh = Archive::memory()?;
    assert!(fresh.import_trusted_bundle(&broken).is_err());
    assert!(fresh.head(s.id()?).is_err());
    assert!(
        !fresh
            .snapshot("empty", BTreeSet::new())?
            .objects
            .contains(&id)
    );
    Ok(())
}

#[test]
fn custody_exchange_converges_on_the_same_inventory() -> Result<()> {
    let a = Archive::memory()?;
    let mut b = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for i in 0..8 {
        a.blob(&[i], public)?;
    }
    let s = a.snapshot("shared", BTreeSet::new())?;
    let mut after = None;
    let mut transferred = BTreeSet::new();
    loop {
        let page = a.export_page(&s, "read", after, 2)?;
        assert!(page.packets.len() <= 2);
        assert!(page.packets.iter().all(|p| transferred.insert(p.id)));
        b.import_trusted_bundle(&page)?;
        after = page.continuation;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(transferred, s.objects);
    for &id in &s.objects {
        assert_eq!(a.resolve(&s, id, "read")?, b.resolve(&s, id, "read")?);
    }
    Ok(())
}

#[test]
fn offline_selection_and_exchange_support_payloads_above_the_network_limit() -> Result<()> {
    use naome_protocol::store::sharing::MAX_MEMBER_BYTES;

    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = vec![1; MAX_MEMBER_BYTES + 1];
    let selected = source.blob(&bytes, public)?.id;
    let unrelated = source.blob(b"unrelated", public)?.id;
    let snapshot = source.selected_snapshot("offline", BTreeSet::new(), [selected].into())?;
    assert!(!snapshot.objects.contains(&unrelated));

    let mut receiver = Archive::memory()?;
    let head = receiver.import_trusted_bundle(&source.export(&snapshot, "read")?)?;
    assert_eq!(
        receiver.resolve(&receiver.head(head)?, selected, "read")?,
        bytes
    );
    for archive in [&source, &receiver] {
        let err = archive.release(head).unwrap_err();
        assert!(err.to_string().contains("network limit"), "{err}");
        assert!(archive.observed_releases()?.is_empty());
    }
    Ok(())
}

#[test]
fn streaming_exchange_preserves_identity_omissions_and_atomic_import() -> Result<()> {
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let private = source
        .blob(br#"{"purposes":["custody"],"version":1}"#, public)?
        .id;
    let withheld = source.blob(b"withheld content", private)?.id;
    let payload = source.blob(b"permitted content", public)?.id;
    let snapshot = source.snapshot("streaming", BTreeSet::new())?;
    let mut stream = Vec::new();
    let count = source.export_stream(&snapshot, "read", &mut stream)?;
    assert_eq!(count, source.export(&snapshot, "read")?.packets.len());
    let mut recipient = Archive::memory()?;
    assert!(
        recipient
            .import_trusted_stream(&stream[..stream.len() - 5])
            .is_err()
    );
    assert!(recipient.head(snapshot.id()?).is_err());
    assert!(
        recipient
            .selected_snapshot("probe", BTreeSet::new(), [payload].into())
            .is_err()
    );
    let head = recipient.import_trusted_stream(stream.as_slice())?;
    assert_eq!(head, snapshot.id()?);
    let received = recipient.head(head)?;
    assert_eq!(received.objects, snapshot.objects);
    assert_eq!(
        recipient.resolve(&received, payload, "read")?,
        b"permitted content"
    );
    assert!(recipient.resolve(&received, withheld, "read").is_err());
    assert_eq!(recipient.import_trusted_stream(stream.as_slice())?, head);
    Ok(())
}

#[test]
fn research_numbers_round_trip_through_canonical_bytes_and_offline_exchange() -> Result<()> {
    use naome_protocol::profile::{Document, Kind};
    let fields = json!({
        "values":[0.9787509232384021_f64, -0.0, 1.0, 1e-5, 1e-6, 1e15, 1e16,
                  f64::from_bits(1), f64::MAX, i64::MIN, u64::MAX]
    });
    let document = Document::new(Kind::Occurrence, "s", "p", fields, vec![])?;
    let sender = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let id = sender.document(&document, public)?;
    let head = sender.selected_snapshot("numbers", Default::default(), [id].into())?;
    let bytes = sender.resolve(&head, id, "read")?;
    let expected = br#"["s","p",{"values":[0.9787509232384021,-0.0,1.0,0.00001,1e-6,1000000000000000.0,1e+16,5e-324,1.7976931348623157e+308,-9223372036854775808,18446744073709551615]}]"#;
    assert_eq!(Record::decode(&bytes)?.body, Term::Bytes(expected.to_vec()));

    let mut receiver = Archive::memory()?;
    let received = receiver.import_trusted_bundle(&sender.export(&head, "read")?)?;
    let decoded = receiver.read_head(received, id, "read")?;
    assert_eq!(decoded.encode(public)?.encode(), bytes);
    assert_eq!(receiver.document(&decoded, public)?, id);
    Ok(())
}
