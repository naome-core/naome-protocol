pub mod support;
use anyhow::Result;
use naome_protocol::{
    kit,
    profile::{self, PUBLIC},
    store::{Archive, ArchiveLimits, Selection},
    wire::{DecodeLimit, Id, Record, Term},
};
use serde_json::json;
use std::collections::BTreeSet;

#[test]
fn replay_of_a_stream_extension_respects_the_selected_head_and_preserves_earlier_omissions()
-> Result<()> {
    use naome_protocol::store::custody::{Federation, Item, Position, ReviewOutcome};
    let source = Archive::memory()?;
    let stream = Id::blob(b"stream");
    let public = Id::blob(PUBLIC);
    let block = |bytes: &[u8]| {
        let mut item = Item::blob(bytes.to_vec(), public);
        item.member.position = Some(Position { stream, block: 0 });
        item
    };
    let history = |prefix: &[u8]| -> Result<_> {
        let parent = source
            .custody_append(
                "history",
                None,
                &[Item::blob(b"stream".to_vec(), public), block(prefix)],
            )?
            .head;
        let child = source
            .custody_append("history", Some(parent), &[block(b"abc")])?
            .head;
        let cost = Archive::memory()?.merge(&[(&source, child)], ArchiveLimits::default())?[0].used;
        Ok((parent, child, cost))
    };
    let (parent, child, exact) = history(b"a")?;
    let (_, _, longer) = history(b"ab")?;
    // One extra byte on admission, in the original batch and in the extension check.
    assert_eq!(longer.steps, exact.steps);
    assert_eq!(longer.bytes, exact.bytes + 3);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("partial.nao");
    let report = source.extract(
        parent,
        &path,
        &Selection::Except([Id::blob(b"a")].into()),
        ArchiveLimits::default(),
    )?;
    assert_eq!(report.omitted, 1);
    let partial = Archive::open_for_read(&path)?;
    let federation = Federation::new([parent].into())?;
    let prefix = Id::blob(b"a");
    for first in [false, true] {
        let db = Archive::memory()?;
        if first {
            db.merge_head(&source, child)?;
        }
        db.merge_head(&partial, parent)?;
        for short in [
            ArchiveLimits {
                bytes: exact.bytes - 1,
                ..exact
            },
            ArchiveLimits {
                steps: exact.steps - 1,
                ..exact
            },
        ] {
            assert!(db.merge(&[(&source, child)], short).is_err());
            assert_eq!(db.custody_range(child, stream, 0, 3).is_ok(), first);
        }
        for _ in 0..2 {
            assert!(db.merge(&[(&source, child)], exact)?[0].complete);
            assert_eq!(db.custody_range(child, stream, 0, 3)?, b"abc");
            assert!(db.custody_range(parent, stream, 0, 1).is_err());
            for result in [
                federation.review(&[(&db, parent)], prefix, 100)?,
                federation.corrections(&[(&db, parent)], prefix, 100)?,
            ] {
                assert!(matches!(result.outcome, ReviewOutcome::Open { .. }));
                assert!(result.dependents.is_empty());
            }
            assert!(
                db.custody_append("history", Some(parent), &[block(b"ac")])
                    .is_err()
            );
        }
        db.merge_head(&source, parent)?;
        assert_eq!(
            federation
                .corrections(&[(&db, parent)], prefix, 100)?
                .outcome,
            ReviewOutcome::Outside
        );
        assert_eq!(db.custody_range(parent, stream, 0, 1)?, b"a");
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
    let source = Archive::memory()?;
    let remote = Archive::memory()?.snapshot_id("remote", BTreeSet::new())?;
    let record = Id::record(b"record class");
    assert!(source.snapshot_id("sample", [record].into()).is_err());
    let head = source.snapshot_id("sample", [remote].into())?;
    let recipient = Archive::memory()?;
    let mut descriptor = source.custody_head(head)?;
    let mut manifest = descriptor.manifest()?;
    descriptor.origins = [record].into();
    manifest.parents = descriptor.origins.clone();
    manifest.custody = Id::blob(&serde_json::to_vec(&descriptor)?);
    let invalid = manifest.id()?;
    assert!(manifest.verify(invalid).is_err());
    assert!(descriptor.manifest().is_err());
    recipient.merge_head(&source, head)?;
    recipient.merge_head(&source, head)?;
    assert_eq!(recipient.head(head)?.parents, [remote].into());
    assert!(recipient.head(remote).is_err());
    Ok(())
}

#[test]
fn decoder_limits_are_typed_and_leave_bootstrap_vectors_unknown() -> Result<()> {
    use sha2::{Digest, Sha256};
    let spec = naome_protocol::specification::resolve(None)?;
    let limits = &spec["generated"]["capabilities"]["wire_limits"];
    let depth = limits["depth"].as_u64().unwrap() as usize;
    let terms = u32::try_from(limits["terms"].as_u64().unwrap())?;
    let mut nested = vec![0x81; depth];
    nested.push(0);
    assert_eq!(Term::decode(&nested)?.encode(), nested);
    nested.insert(0, 0x81);
    let mut wide = vec![0x9a];
    wide.extend(terms.to_be_bytes());
    // An array consumes a term itself. A truncated array still fails on structure first.
    assert!(!Term::decode(&wide).unwrap_err().is::<DecodeLimit>());
    wide.resize(wide.len() + terms as usize, 0);
    for (input, cause) in [
        (nested.as_slice(), DecodeLimit::Depth),
        (wide.as_slice(), DecodeLimit::Terms),
        (
            &vec![0; naome_protocol::wire::MAX_BYTES + 1],
            DecodeLimit::Bytes,
        ),
    ] {
        let err = Term::decode(input).unwrap_err();
        assert_eq!(err.downcast_ref::<DecodeLimit>(), Some(&cause));
    }
    let mut package: serde_json::Value = serde_json::from_slice(kit::bytes())?;
    let resources = package[6].as_array_mut().unwrap();
    resources.extend([
        json!(["nested", hex::encode(&nested)]),
        json!(["exhausted", hex::encode(b"decoder-limit")]),
    ]);
    resources.sort_by(|x, y| x[0].as_str().cmp(&y[0].as_str()));
    package[5].as_array_mut().unwrap().push(json!([
        "too-deep",
        "term",
        "nested",
        "base",
        "unknown",
        "exhausted"
    ]));
    let bytes = serde_json::to_vec(&package)?;
    let results = kit::test(&bytes, &hex::encode(Sha256::digest(&bytes)))?;
    assert!(results.iter().all(|r| r.matches));
    assert_eq!(results.last().unwrap().status, "unknown");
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
    let mut invalid = package.clone();
    invalid[5].as_array_mut().unwrap().push(json!([
        "bad-budget",
        "budget",
        "probe",
        "base",
        "fail",
        "invalid"
    ]));
    let bytes = serde_json::to_vec(&invalid)?;
    let pin = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
    assert!(kit::test(&bytes, &pin).is_err());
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
    for n in [
        0,
        23,
        24,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ] {
        let t = Term::Uint(n);
        assert_eq!(Term::decode(&t.encode())?, t);
    }
    let t = Term::Text("line\n\u{0001}ß😀\u{2028}".into());
    assert_eq!(Term::decode(&t.encode())?, t);
    Ok(())
}

#[test]
fn nested_cbor_arguments_require_the_shortest_width() {
    // Every supported major type can carry a non-minimal zero.
    for major in [0, 2, 3, 4] {
        for code in 24..=27 {
            let mut bytes = vec![0x81, (major << 5) | code];
            bytes.extend(vec![0; 1 << (code - 24)]);
            assert_eq!(
                Term::decode(&bytes).unwrap_err().to_string(),
                "noncanonical encoding"
            );
            bytes.push(0);
            assert_eq!(
                Term::decode(&bytes).unwrap_err().to_string(),
                "trailing bytes"
            );
        }
    }
    for (code, largest_shorter) in [(24, 23_u64), (25, 255), (26, 65535), (27, 4294967295)] {
        let mut bytes = vec![code];
        bytes.extend_from_slice(&largest_shorter.to_be_bytes()[8 - (1 << (code - 24))..]);
        assert!(Term::decode(&bytes).is_err());
        assert_eq!(Term::Uint(largest_shorter + 1).encode()[0], code);
    }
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
        "1:0:ba9504674379073737adfb725ada18ae38dd43ac66dd52f703aba519162d732c"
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
    let mut previous = measurement;
    previous.profile =
        "1:1:c91fd687d45f55db9c11a22a020a0831921402bc455016fcb876eda782f5e851".parse()?;
    for kind in [4, 13, 15] {
        previous.kind = kind;
        assert!(Document::decode(&previous).is_err());
        assert!(db.record(&previous).is_err());
    }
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
    let b = Archive::memory()?;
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

    b.merge_head(&a, s.id()?)?;
    assert_eq!(b.resolve(&s, id, "read")?, r.encode());
    assert!(b.read(&s, id, "read").is_err());
    let limited = b.explain(&s, &[id], "read", 1, 10);
    assert!(limited.frontier.contains_key(&r.profile));
    let page = b.search_records(
        &s,
        &naome_protocol::store::search::Filter::All(vec![]),
        "read",
        1,
        None,
    )?;
    assert_eq!((page.examined, page.limited, page.after), (0, true, None));
    assert!(page.ids.is_empty());
    b.withdraw(blob)?;
    b.merge_head(&a, s.id()?)?;
    assert!(b.resolve(&s, blob, "read").is_err());
    Ok(())
}

#[test]
fn selected_archives_support_large_individual_payloads() -> Result<()> {
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = vec![1; 1024 * 1024 + 1];
    let selected = source.blob(&bytes, public)?.id;
    let unrelated = source.blob(b"unrelated", public)?.id;
    let snapshot = source.selected_snapshot("offline", BTreeSet::new(), [selected].into())?;
    assert!(!snapshot.objects.contains(&unrelated));

    let receiver = Archive::memory()?;
    let head = receiver.merge_head(&source, snapshot.id()?)?;
    assert_eq!(
        receiver.resolve(&receiver.head(head)?, selected, "read")?,
        bytes
    );
    Ok(())
}

#[test]
fn research_json_depth_counts_the_body_and_fields_before_deposit() -> Result<()> {
    use naome_protocol::profile::{Document, Kind, MAX_JSON_DEPTH};
    use serde_json::Value;
    let sender = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut document = Document::new(Kind::Occurrence, "s", "p", json!({}), vec![])?;
    let mut value = json!("[]");
    for _ in 2..MAX_JSON_DEPTH {
        value = Value::Array(vec![value]);
    }
    document.fields.insert("custom".into(), value.clone());
    let id = sender.document(&document, public)?;
    let head = sender.snapshot("nested fields", Default::default())?;
    assert_eq!(sender.read(&head, id, "read")?.fields, document.fields);
    document
        .fields
        .insert("custom".into(), Value::Array(vec![value]));
    assert!(sender.document(&document, public).is_err());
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

    let receiver = Archive::memory()?;
    let received = receiver.merge_head(&sender, head.id()?)?;
    let decoded = receiver.read(received, id, "read")?;
    assert_eq!(decoded.encode(public)?.encode(), bytes);
    assert_eq!(receiver.document(&decoded, public)?, id);
    Ok(())
}

#[test]
fn selection_rejects_denied_and_unavailable_dependencies() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let private = archive.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let denied = archive.blob(b"private reading", private)?.id;
    let erased = archive.blob(b"erased reading", public)?.id;
    archive.withdraw(erased)?;
    for (dependency, reason) in [
        (denied, "use withheld"),
        (erased, "unavailable"),
        (Id::blob(b"never deposited"), "unavailable"),
    ] {
        let record = profile::Document::new(
            profile::Kind::Occurrence,
            "sample",
            "run",
            serde_json::json!({}),
            vec![profile::link("source", dependency)],
        )?;
        let root = archive.document(&record, public)?;
        let err = archive
            .selected_snapshot("selected", Default::default(), [root].into())
            .unwrap_err();
        assert!(err.to_string().contains(reason), "{err}");
    }
    Ok(())
}

#[test]
fn admission_verifies_an_archived_ed25519_attestation() -> Result<()> {
    // Issued by nao at 790df3b using ed25519-dalek 2.2.0.
    let source = Archive::memory()?;
    let access = Id::blob(PUBLIC);
    let target = source.blob(b"archived calibration", access)?.id;
    let issuer = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    let signature = concat!(
        "d2d9023ff0168b9b26d9465ef88e869750b0d0e72afddc6c22c55b070cfbfd8e",
        "c711a53eb0d3e14b89d7dee7b05ff457fab84d693c43ca43f7cc4ac84445f50e"
    );
    let document = profile::Document::new(
        profile::Kind::Attestation,
        issuer,
        "bench",
        serde_json::json!({"scheme":"Ed25519","role":"calibration","context":"research-policy","signature":signature}),
        vec![profile::link("signed-original", target)],
    )?;
    let attestation = source.document(&document, access)?;
    assert_eq!(
        attestation.to_string(),
        "1:0:4c547cc1b2a920ff1ab0459567ed34467524964a0246f850e848c726f145593a"
    );
    let snapshot = source.snapshot("signed", Default::default())?;
    let peer = Archive::memory()?;
    let head = peer.merge_head(&source, snapshot.id()?)?;
    let archived = peer.read(head, attestation, "read")?;
    assert_eq!(
        archived.encode(access)?.encode(),
        document.encode(access)?.encode()
    );
    assert_eq!(
        archived.verify_archived_signature()?,
        profile::SignatureKind::HistoricalEd25519
    );
    assert!(issuer.parse::<profile::PublicKey>().is_err());
    assert!(
        profile::verify_attestation(
            &archived,
            target,
            "bench",
            "calibration",
            "research-policy",
            &[profile::SigningKey::from_seed([1; 32]).verifying_key()].into()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn access_conflicts_and_bad_signatures_roll_back_the_whole_archive() -> Result<()> {
    let source = Archive::memory()?;
    let dest = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let id = source.blob(b"prior protected sample", public)?.id;
    let new = source.blob(b"another sample", public)?.id;
    dest.blob(b"prior protected sample", support::audit_grant(&dest)?)?;
    let s = source.snapshot("first", Default::default())?;
    assert!(dest.merge_head(&source, s.id()?).is_err());
    assert!(dest.resolve(&s, new, "read").is_err());
    assert!(dest.resolve(&s, id, "audit").is_err());

    let mut attestation = profile::attest(
        id,
        "bench",
        "calibration",
        "research-policy",
        &naome_protocol::profile::SigningKey::from_seed([1; 32]),
    )?;
    attestation
        .fields
        .insert("signature".into(), "00".repeat(64).into());
    source.document(&attestation, public)?;
    let forged = source.snapshot("bad signature", Default::default())?;
    let clean = Archive::memory()?;
    assert!(clean.merge_head(&source, forged.id()?).is_err());
    assert!(clean.head(forged.id()?).is_err());
    assert!(clean.resolve(&forged, new, "read").is_err());
    Ok(())
}

#[test]
fn an_authentic_but_unadmitted_correction_does_not_change_the_judgment() -> Result<()> {
    use crate::support::fixture;
    use naome_protocol::evaluation::{Standing, assess};
    let source = Archive::memory()?;
    let dest = Archive::memory()?;
    let case = fixture::seed(&source)?;
    let notice = fixture::notice(&source, case.calibration, 80, 9)?;
    let s = source.snapshot("other laboratory", [case.published].into())?;
    dest.merge_head(&source, s.id()?)?;
    let result = assess(&dest, &s, &case.queries[2])?;
    assert!(result.visible_notices.contains(&notice));
    assert!(!result.applicable_notices.contains(&notice));
    assert_eq!(result.result, Some(Standing::Supported));
    Ok(())
}

#[test]
fn merged_heads_do_not_replace_the_local_full_snapshot() -> Result<()> {
    let source = Archive::memory()?;
    let target = Archive::memory()?;
    let work = target.snapshot("local work", Default::default())?.id()?;
    let peer = source.snapshot("peer release", Default::default())?;
    let peer_id = target.merge_head(&source, peer.id()?)?;

    assert_eq!(target.status()?.full_snapshot.unwrap().id, work);
    assert_eq!(target.head(peer_id)?.id()?, peer_id);
    Ok(())
}

#[test]
fn selected_records_can_be_transferred_before_their_access_descriptor() -> Result<()> {
    use naome_protocol::store::custody::MEMBERS;
    use std::collections::BTreeSet;
    let source = Archive::memory()?;
    let mut records = BTreeSet::new();
    for n in 0..MEMBERS {
        let doc = profile::Document::new(
            profile::Kind::Occurrence,
            "sample",
            "bench",
            serde_json::json!({"index": n}),
            vec![],
        )?;
        records.insert(source.document(&doc, Id::blob(PUBLIC))?);
    }
    let selected = source.selected_snapshot("selected", Default::default(), records.clone())?;
    let target = selected.id()?;
    let portable = Archive::memory()?;
    portable.merge_head(&source, target)?;
    assert_eq!(portable.head(target)?, selected);
    Ok(())
}

#[test]
fn point_admission_preserves_selection_and_rolls_back_a_late_limit() -> Result<()> {
    use naome_protocol::store::{ArchiveFailure, ArchiveInput};
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let selected = [
        source.blob(b"one", public)?.id,
        source.blob(b"two", public)?.id,
    ];
    let extra = source.blob(b"unrequested", public)?.id;
    let head = source.snapshot_id("only these members", Default::default())?;
    let exact = Archive::memory()?
        .merge_points(&source, head, selected.into(), Default::default())?
        .used;
    let dest = Archive::memory()?;
    for (members, limits, failure) in [
        (BTreeSet::new(), exact, ArchiveFailure::InvalidSelection),
        (
            selected.into(),
            ArchiveLimits {
                bytes: exact.bytes - 1,
                ..exact
            },
            ArchiveFailure::ByteLimit,
        ),
        (
            selected.into(),
            ArchiveLimits {
                steps: exact.steps - 1,
                ..exact
            },
            ArchiveFailure::StepLimit,
        ),
    ] {
        let error = dest
            .merge_points(&source, head, members, limits)
            .unwrap_err();
        let input = error.downcast_ref::<ArchiveInput>().unwrap();
        assert_eq!((input.source_index, input.expected_head), (0, head));
        assert_eq!(
            error.downcast_ref::<ArchiveFailure>().unwrap().to_string(),
            failure.to_string()
        );
        assert!(dest.custody_head(head).is_err());
        assert!(
            selected
                .iter()
                .all(|&id| dest.resolve(head, id, "read").is_err())
        );
    }
    for _ in 0..2 {
        let report = dest.merge_points(&source, head, selected.into(), exact)?;
        assert!(report.point_read && !report.complete);
        assert_eq!(dest.resolve(head, selected[1], "read")?, b"two");
        assert!(dest.resolve(head, extra, "read").is_err());
    }
    Ok(())
}

#[test]
fn points_never_grant_custom_access_relay_or_a_different_horizon() -> Result<()> {
    use profile::{Document, Kind, link};
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let data = b"point scope only";
    let public = Id::blob(PUBLIC);
    let sample = origin.blob(data, support::audit_grant(&origin)?)?.id;
    let record = origin.document(
        &Document::new(
            Kind::Occurrence,
            "observatory",
            "field",
            json!({}),
            vec![link("sample", sample)],
        )?,
        public,
    )?;
    let head = origin.snapshot_id("exact", Default::default())?;
    let other = origin.snapshot_id("different", Default::default())?;
    let file = dir.path().join("point.nao");
    let requested = BTreeSet::from([sample, record]);
    let points = Selection::Points(requested.clone());
    origin.extract(head, &file, &points, ArchiveLimits::default())?;
    let path = dir.path().join("recipient.nao");
    let dest = Archive::open(&path)?;
    let source = Archive::open_for_read(&file)?;
    assert!(source.head(head).is_err());
    assert!(source.resolve(head, sample, "audit").is_err());
    assert!(
        source
            .extract(
                head,
                dir.path().join("relay.nao"),
                &points,
                Default::default()
            )
            .is_err()
    );
    assert!(dest.merge_head(&source, head).is_err());
    assert!(
        dest.merge_points(&source, other, requested.clone(), Default::default())
            .is_err()
    );
    assert!(dest.resolve(head, sample, "read").is_err());
    for id in [head, other] {
        let missing = dir.path().join(format!("missing-{}.nao", id == head));
        origin.extract(
            id,
            &missing,
            &Selection::Except(requested.clone()),
            Default::default(),
        )?;
        dest.merge_head(&Archive::open_for_read(missing)?, id)?;
        assert!(dest.resolve(id, sample, "read").is_err());
    }
    for _ in 0..2 {
        let receipt = dest.merge_points(&source, head, requested.clone(), Default::default())?;
        assert!(receipt.point_read && !receipt.complete);
    }
    drop(dest);
    let dest = Archive::open(&path)?;
    assert_eq!(dest.read(head, record, "read")?.one("sample")?, sample);
    assert_eq!(dest.resolve(head, sample, "read")?, data);
    for id in &requested {
        assert!(dest.resolve(head, *id, "audit").is_err());
        assert!(dest.resolve(other, *id, "read").is_err());
        assert!(
            !dest
                .snapshot("working", Default::default())?
                .objects
                .contains(id)
        );
    }
    let joint = dest.joint_snapshot([head, other].into())?;
    assert!(dest.resolve(joint, sample, "read").is_err());
    let relay = dir.path().join("forward.nao");
    dest.extract(head, &relay, &Selection::All, Default::default())?;
    assert!(!std::fs::read(relay)?.windows(data.len()).any(|w| w == data));
    // An intervening ordinary deposit advances the local seal past the point rows.
    dest.blob(b"independent local note", public)?;
    let before = dest.continue_snapshot("working")?;
    assert!(requested.is_disjoint(&dest.head(before)?.objects));
    assert_eq!(dest.status()?.pending_objects, 0);
    dest.merge_head(&origin, head)?;
    assert_eq!(dest.status()?.pending_objects, 2);
    let after = dest.continue_snapshot("working")?;
    assert!(requested.is_subset(&dest.head(after)?.objects));
    assert!(requested.is_disjoint(&dest.head(before)?.objects));
    assert_eq!(dest.status()?.pending_objects, 0);
    assert_eq!(dest.resolve(head, sample, "audit")?, data);
    assert!(dest.resolve(other, sample, "read").is_err());
    dest.withdraw(sample)?;
    assert!(
        dest.merge_points(&source, head, requested, Default::default())
            .is_err()
    );
    dest.merge_head(&origin, head)?;
    assert!(dest.resolve(head, sample, "read").is_err());
    Ok(())
}

#[test]
fn roots_include_signed_corrections_and_later_withdrawals_without_stray_bytes() -> Result<()> {
    use profile::{Document, Kind, link};
    let dir = tempfile::tempdir()?;
    let source = Archive::open(dir.path().join("source.nao"))?;
    let public = Id::blob(PUBLIC);
    let denied = source
        .blob(br#"{"purposes":["custody"],"version":1}"#, public)?
        .id;
    let secret = b"confidential source-to-publication mapping";
    let unrelated = b"unrelated experiment outside selection";
    let erased = b"confidential obsolete bytes";
    let removed = source.blob(erased, public)?.id;
    source.withdraw(removed)?;
    let raw = source.blob(secret, denied)?.id;
    let outside = source.blob(unrelated, public)?.id;
    let put = |kind, fields, links| {
        source.document(
            &Document::new(kind, "sample", "study", fields, links)?,
            public,
        )
    };
    let external = Id::blob(b"outside this laboratory");
    let reading = put(
        Kind::Occurrence,
        json!({"unit":"um","uncertainty":2}),
        vec![link("raw", raw), link("external", external)],
    )?;
    let mut relevant = vec![reading];
    for dependency in [raw, external] {
        relevant.push(put(
            Kind::Notice,
            json!({"action":"withdraw"}),
            vec![link("target", dependency)],
        )?);
    }
    let notice = put(
        Kind::Notice,
        json!({"action":"challenge"}),
        vec![link("target", reading)],
    )?;
    let signature = source.document(
        &profile::attest(
            notice,
            "study",
            "notice",
            "research-policy",
            &naome_protocol::profile::SigningKey::from_seed([2; 32]),
        )?,
        public,
    )?;
    let later = put(
        Kind::Notice,
        json!({"action":"withdraw"}),
        vec![link("target", signature)],
    )?;
    let head = source.snapshot_id("lab", Default::default())?;
    let path = dir.path().join("selected.nao");
    let report = source.extract(
        head,
        &path,
        &Selection::Roots([reading].into()),
        Default::default(),
    )?;
    assert!(!report.complete);
    assert!(report.gaps.contains_key(&outside) && report.gaps.contains_key(&raw));
    let bytes = std::fs::read(&path)?;
    for marker in [unrelated.as_slice(), secret.as_slice(), erased.as_slice()] {
        assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    }
    assert!(
        source
            .extract(head, &path, &Selection::All, Default::default())
            .is_err()
    );
    assert_eq!(bytes, std::fs::read(&path)?);
    let copy = dir.path().join("alone.nao");
    std::fs::write(&copy, &bytes)?;
    let (reader, checked) = Archive::open_verified(copy, head, Default::default())?;
    assert!(!checked.complete);
    assert_eq!(checked.external_references, 2);
    assert_eq!(checked.gaps[&external], "external_reference");
    assert_eq!(reader.head(head)?.objects, source.head(head)?.objects);
    relevant.extend([notice, signature, later]);
    for id in relevant {
        assert_eq!(
            reader.resolve(head, id, "read")?,
            source.resolve(head, id, "read")?
        );
    }
    for id in [outside, raw] {
        assert!(reader.resolve(head, id, "read").is_err());
    }
    assert!(
        reader
            .explain(&reader.head(head)?, &[reading], "read", 64, 8)
            .frontier
            .contains_key(&raw)
    );
    Ok(())
}

#[test]
fn agent_defined_learning_content_is_ordinary_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = Archive::open(dir.path().join("source.nao"))?;
    let public = Id::blob(PUBLIC);
    let fields = json!({"model":"field model", "training_target":"wind speed",
                        "training":{"project":"weather"}, "decision":"adopt"});
    let document = profile::Document::new(
        profile::Kind::Occurrence,
        "learning report",
        "weather",
        fields,
        vec![],
    )?;
    let record = source.document(&document, public)?;
    let head = source.snapshot_id("field observations", Default::default())?;
    let peer = Archive::open(dir.path().join("recipient.nao"))?;
    peer.merge_head(&source, head)?;
    for db in [&source, &peer] {
        assert_eq!(db.read(head, record, "read")?, document);
        assert!(db.read(head, record, "train").is_err());
    }
    Ok(())
}

#[test]
fn omitting_the_public_grant_also_withholds_indirect_users() -> Result<()> {
    let archive = Archive::memory()?;
    let marker = b"observation with a separately granted purpose";
    let policy = support::audit_grant(&archive)?;
    let reading = archive.blob(marker, policy)?.id;
    let head = archive.snapshot_id("observations", Default::default())?;
    let dir = tempfile::tempdir()?;
    for grant in [Id::blob(PUBLIC), policy] {
        let path = dir.path().join(format!("{}.nao", grant == policy));
        let sent = archive.extract(
            head,
            &path,
            &Selection::Except([grant].into()),
            Default::default(),
        )?;
        let (receiver, got) = Archive::open_verified(&path, head, Default::default())?;
        assert_eq!((sent.supplied, sent.omitted), (got.supplied, got.omitted));
        assert_eq!(sent.gaps[&reading], "not_selected");
        assert!(
            !std::fs::read(path)?
                .windows(marker.len())
                .any(|bytes| bytes == marker)
        );
        assert!(receiver.resolve(head, reading, "read").is_err());
    }
    Ok(())
}

#[test]
fn research_json_requires_objects_for_documents_and_links() -> Result<()> {
    use profile::{Document, Link};
    let id = Id::blob(PUBLIC);
    let doc = json!({"kind":"claim","subject":"x","scope":"s","fields":{},
                     "inputs":[{"role":"source-input","target":id}]});
    let _: Document = serde_json::from_value(doc)?;
    assert!(serde_json::from_value::<Link>(json!(["source-input", id, ""])).is_err());
    assert!(serde_json::from_value::<Document>(json!([null, "claim", "x", "s", {}, []])).is_err());
    Ok(())
}

#[test]
fn obsolete_grants_are_inert_across_extraction_and_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let sample = origin.blob(b"open observation", public)?.id;
    let mut hidden = Vec::new();
    for (i, policy) in [
        r#"[1,["read"]]"#,
        r#"{"purposes":["read","train"],"version":1}"#,
        r#"{"purposes":["train"],"version":1}"#,
        r#"{"purposes":["read","audit","train"],"version":1}"#,
        r#"{"purposes":["read"],"version":1,"training":{"project":"optics","not_before":0,"expires":20}}"#,
        r#"{"purposes":["read","train"],"version":1,"training":null}"#,
        r#"{"purposes":["read"],"version":1,"training":null}"#,
        r#"{"purposes":[],"version":1}"#,
    ].iter().enumerate() {
        let grant = origin.blob(policy.as_bytes(), public)?.id;
        let secret = format!("withheld observation {i}");
        let id = origin.blob(secret.as_bytes(), grant)?.id;
        for purpose in ["read", "audit", "train"] {
            assert!(!profile::allows(policy.as_bytes(), purpose));
        }
        hidden.push((id, secret));
    }
    let head = origin.snapshot_id("access", Default::default())?;
    let file = dir.path().join("evidence.nao");
    let report = origin.extract(head, &file, &Selection::All, Default::default())?;
    let bytes = std::fs::read(&file)?;
    let (other, checked) = Archive::open_verified(file, head, Default::default())?;
    assert_eq!(report.omitted as usize, hidden.len());
    assert_eq!(checked.omitted, report.omitted);
    for (id, secret) in hidden {
        assert_eq!(report.gaps[&id], "withheld");
        assert!(!bytes.windows(secret.len()).any(|b| b == secret.as_bytes()));
        for db in [&origin, &other] {
            for purpose in ["read", "audit", "train"] {
                assert!(db.resolve(head, id, purpose).is_err());
            }
        }
    }
    for db in [&origin, &other] {
        assert_eq!(db.resolve(head, sample, "read")?, b"open observation");
        assert!(db.resolve(head, sample, "train").is_err());
    }
    Ok(())
}

#[test]
fn merge_is_one_transaction_across_labs_and_budgets_are_aggregate() -> Result<()> {
    use naome_protocol::store::ArchiveFailure;
    let dir = tempfile::tempdir()?;
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let marker = b"first lab observation";
    let public = Id::blob(PUBLIC);
    let first = a.blob(marker, public)?.id;
    let head = a.snapshot_id("A", Default::default())?;
    let second = b.blob(b"second observation", public)?.id;
    let later = b.snapshot_id("B", [head].into())?;
    let path = dir.path().join("local.nao");
    let local = Archive::open(&path)?;
    let before = std::fs::read(&path)?;
    for limits in [
        ArchiveLimits {
            bytes: 0,
            ..Default::default()
        },
        ArchiveLimits {
            steps: 1,
            ..Default::default()
        },
    ] {
        let error = local.merge(&[(&a, head), (&b, later)], limits).unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(ArchiveFailure::ByteLimit | ArchiveFailure::StepLimit)
        ));
        assert_eq!(before, std::fs::read(&path)?);
        let output = dir.path().join("failure.nao");
        assert!(a.extract(head, &output, &Selection::All, limits).is_err());
        assert!(!output.exists());
    }
    assert!(
        local
            .merge(&[(&a, head), (&b, head)], Default::default())
            .is_err()
    );
    assert_eq!(before, std::fs::read(&path)?);
    assert!(local.head(head).is_err());
    for _ in 0..2 {
        let result = local.merge(&[(&a, head), (&b, later)], Default::default())?;
        assert!(result.iter().all(|r| r.complete));
        let union = local.joint_snapshot([head, later].into())?;
        assert_eq!(local.head(union)?.parents, [head, later].into());
        assert_eq!(local.resolve(union, first, "read")?, marker);
        assert!(local.resolve(head, second, "read").is_err());
    }
    Ok(())
}

#[test]
fn substituted_policy_missing_bytes_and_damaged_inventory_are_rejected() -> Result<()> {
    use rusqlite::{Connection, params};
    let dir = tempfile::tempdir()?;
    let original = dir.path().join("origin.nao");
    let a = Archive::open(&original)?;
    let marker = b"policy-bound evidence";
    let id = a.blob(marker, support::audit_grant(&a)?)?.id;
    let head = a.snapshot_id("laboratory", Default::default())?;
    let root = a.custody_head(head)?.inventory;
    drop(a);
    for sql in [
        "UPDATE objects SET access=?2 WHERE id=?1",
        "DELETE FROM objects WHERE id=?1 AND ?2 IS NOT NULL",
        "UPDATE objects SET data=x'00' WHERE id=?1 AND ?2 IS NOT NULL",
        "DELETE FROM custody_pages WHERE id=?2 AND ?1 IS NOT NULL",
    ] {
        let bad = dir.path().join("damaged.nao");
        std::fs::copy(&original, &bad)?;
        let change = if sql.contains("custody_pages") {
            root
        } else {
            Id::blob(PUBLIC)
        };
        assert_eq!(
            Connection::open(&bad)?.execute(sql, params![id, change])?,
            1
        );
        let bytes = std::fs::read(&bad)?;
        let clean = Archive::memory()?;
        assert!(
            clean
                .merge_head(&Archive::open_for_read(&bad)?, head)
                .is_err()
        );
        assert_eq!(std::fs::read(&bad)?, bytes);
        assert!(clean.head(head).is_err());
        assert!(
            !clean
                .snapshot("clean", Default::default())?
                .objects
                .contains(&id)
        );
    }
    // A foreign rebuilt flag cannot certify a partial predecessor on its own.
    let omitted = dir.path().join("omitted.nao");
    Archive::open_for_read(&original)?.extract(
        head,
        &omitted,
        &Selection::Except([id].into()),
        Default::default(),
    )?;
    Connection::open(&omitted)?
        .execute_batch("DELETE FROM heads; UPDATE custody_heads SET rebuilt=1")?;
    assert!(Archive::open_verified(&omitted, head, Default::default()).is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn implicit_paths_never_shadow_a_legacy_archive_and_retired_inputs_fail() -> Result<()> {
    use std::{fs, process::Command};
    use support::cli;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let legacy = dir.path().join("evidence.sqlite");
    fs::write(&legacy, b"legacy")?;
    let cmd = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(dir.path())
            .env_remove("NAO_ARCHIVE")
            .args(args)
            .output()
    };
    assert_eq!(
        cli::failure(&cmd(&["init"])?)?["code"],
        "ambiguous_archive_path"
    );
    assert!(!path.exists());
    assert_eq!(fs::read(&legacy)?, b"legacy");
    fs::remove_file(legacy)?;
    assert_eq!(cli::report(&cmd(&["init"])?)?["effect"], "archive_ready");
    let before = fs::read(&path)?;
    for args in [
        vec!["export"],
        vec!["import"],
        vec!["import-status"],
        vec!["import-cancel"],
        vec!["publish"],
        vec!["heads"],
        vec!["custody", "share"],
        vec!["custody", "pull"],
        vec!["custody", "export-step"],
        vec!["custody", "import-step"],
    ] {
        assert_eq!(cli::failure(&cmd(&args)?)?["code"], "invalid_arguments");
    }
    for bytes in [
        b"NAOF".as_slice(),
        br#"{"snapshot":{},"packets":[]}"#,
        br#"{"format":"naome-exchange-page"}"#,
    ] {
        fs::write(dir.path().join("invalid.nao"), bytes)?;
        let head = Id::blob(b"pinned").to_string();
        let rejected = cli::failure(&cmd(&["merge", "--source", "invalid.nao", &head])?)?;
        assert_eq!(rejected["code"], "unsupported_archive_schema");
        assert_eq!(rejected["expected_head"], head);
        assert_eq!(fs::read(dir.path().join("invalid.nao"))?, bytes);
        assert_eq!(fs::read(&path)?, before);
    }
    Ok(())
}

#[test]
fn explicit_absence_survives_later_equal_bytes_and_a_new_archive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let lab = Archive::memory()?;
    let bytes = b"not yet disclosed when the archive was sealed";
    let missing = Id::blob(bytes);
    let public = Id::blob(PUBLIC);
    let early = lab.seal_members("before", Default::default(), [public, missing].into())?;
    let pin = early.id()?;
    lab.blob(bytes, public)?;
    let later = lab.snapshot_id("new evidence", [pin].into())?;
    assert_eq!(lab.resolve(later, missing, "read")?, bytes);
    assert!(lab.resolve(pin, missing, "read").is_err());
    let path = dir.path().join("before.nao");
    let report = lab.extract(pin, &path, &Selection::All, Default::default())?;
    assert_eq!(report.gaps.get(&missing), Some(&"absent"));
    assert!(
        !std::fs::read(&path)?
            .windows(bytes.len())
            .any(|w| w == bytes)
    );
    let local = Archive::memory()?;
    local.merge_head(&lab, later)?;
    local.merge_head(&Archive::open_for_read(&path)?, pin)?;
    assert!(local.resolve(pin, missing, "read").is_err());
    assert_eq!(local.resolve(later, missing, "read")?, bytes);
    Ok(())
}

#[test]
fn complementary_selections_restore_a_multi_page_study_without_a_source_catalog() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let mut ids = Vec::new();
    let audit = support::audit_grant(&origin)?;
    for i in 0..154u32 {
        ids.push(origin.blob(&i.to_be_bytes(), audit)?.id);
    }
    let base = origin.snapshot_id("observe", Default::default())?;
    let last = origin.blob(b"one more reading", Id::blob(PUBLIC))?.id;
    let head = origin.snapshot_id("observe", [base].into())?;
    let inputs = [dir.path().join("even.nao"), dir.path().join("odd.nao")];
    for (n, file) in inputs.iter().enumerate() {
        let omitted = ids.iter().copied().skip(n).step_by(2).collect();
        let report = origin.extract(head, file, &Selection::Except(omitted), Default::default())?;
        assert!(report.gaps_truncated && !report.complete);
    }
    let destination = Archive::memory()?;
    let [even, odd] = inputs;
    let one = Archive::open_for_read(even)?;
    let two = Archive::open_for_read(odd)?;
    let restricted = Archive::memory()?;
    restricted.merge_head(&one, head)?;
    restricted.merge_points(&origin, head, [ids[0]].into(), Default::default())?;
    restricted.merge_head(&one, head)?;
    assert!(restricted.custody_head(head).is_err());
    assert!(restricted.resolve(head, ids[0], "audit").is_err());
    restricted.withdraw(ids[1])?;
    restricted.merge_head(&two, head)?;
    assert!(restricted.custody_head(head).is_err());
    restricted.merge_head(&origin, head)?;
    assert!(restricted.resolve(head, ids[1], "read").is_err());
    assert!(restricted.custody_head(head).is_err());
    // A point proof can be extended to a partial inventory and finally to
    // a reconstructed lineage. Only an ordinary supply grants audit access.
    destination.merge_points(&origin, head, [ids[1]].into(), Default::default())?;
    assert!(destination.head(head).is_err());
    assert!(destination.resolve(head, ids[1], "audit").is_err());
    destination.merge_head(&one, head)?;
    assert_eq!(
        destination.resolve(head, ids[1], "audit")?,
        1u32.to_be_bytes()
    );
    assert!(destination.resolve(head, ids[0], "read").is_err());
    assert!(destination.custody_head(head).is_err());
    // Completing a cut also charges the recipient for batch reconstruction.
    let standalone = Archive::memory()?
        .merge(&[(&two, head)], Default::default())?
        .remove(0);
    assert!(destination.merge(&[(&two, head)], standalone.used).is_err());
    assert!(destination.resolve(head, ids[0], "read").is_err());
    let completed = destination
        .merge(&[(&two, head)], Default::default())?
        .remove(0);
    assert!(!completed.complete && completed.used.bytes > standalone.used.bytes);
    destination.merge_head(&one, head)?;
    assert_eq!(destination.custody_head(head)?, origin.custody_head(head)?);
    // A subsequent append commits every ancestor jump, including those
    // that were inadmissible while only the header was known.
    let append = |db: &Archive| {
        let next = naome_protocol::store::custody::Item::blob(b"next".to_vec(), Id::blob(PUBLIC));
        db.custody_append("observe", Some(head), &[next])
            .map(|a| a.head)
    };
    assert_eq!(append(&destination)?, append(&origin)?);
    for (n, &id) in ids.iter().enumerate() {
        assert_eq!(
            destination.resolve(head, id, "read")?,
            (n as u32).to_be_bytes()
        );
    }
    let complete = dir.path().join("whole.nao");
    assert!(
        destination
            .extract(head, &complete, &Selection::All, Default::default())?
            .complete
    );
    // Forged working state must not be used by a reader rebuilding the pinned evidence.
    let receipt = Id::blob(b"unverified judgment");
    let db = rusqlite::Connection::open(&complete)?;
    db.execute(
        "INSERT INTO custody_receipts VALUES(?, ?)",
        rusqlite::params![receipt, b"unverified judgment"],
    )?;
    db.execute("INSERT INTO custody_tips VALUES('observe', ?)", [head])?;
    db.execute(
        "INSERT INTO archive_seals VALUES(?,'observe',zeroblob(0),1,0)",
        [head],
    )?;
    db.execute("UPDATE heads SET local=1", [])?;
    db.execute("UPDATE custody_jumps SET ancestor=?", [receipt])?;
    db.execute("UPDATE objects SET serial=-serial", [])?;
    drop(db);
    let (checked, report) = Archive::open_verified(&complete, head, Default::default())?;
    assert!(checked.custody_receipt(receipt).is_err());
    assert!(report.complete);
    assert_eq!(checked.custody_head(head)?, origin.custody_head(head)?);
    assert_eq!(
        checked.custody_resolve(head, last, "read")?,
        b"one more reading"
    );
    assert!(checked.custody_tips("observe", None, 10)?.is_empty());
    assert!(checked.status()?.full_snapshot.is_none());
    Ok(())
}

#[test]
fn point_read_with_a_private_policy_is_local_even_when_another_lab_has_identical_bytes()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = br#"{"purposes":["read","inspect","audit"],"version":1}"#;
    let acl = origin.blob(policy, public)?.id;
    let bytes = b"scoped observation";
    let item = origin.blob(bytes, acl)?.id;
    let head = origin.snapshot_id("first", Default::default())?;
    let file = dir.path().join("point.nao");
    origin.extract(
        head,
        &file,
        &Selection::Points([item].into()),
        Default::default(),
    )?;
    let source = Archive::open_for_read(file)?;
    for duplicate in [false, true] {
        let receiver = Archive::memory()?;
        if duplicate {
            receiver.blob(policy, public)?;
            receiver.blob(bytes, acl)?;
            let cut = receiver.snapshot_id("independent", Default::default())?;
            assert_eq!(receiver.resolve(cut, item, "inspect")?, bytes);
        }
        receiver.merge_points(&source, head, [item].into(), Default::default())?;
        assert_eq!(receiver.resolve(head, item, "read")?, bytes);
        for purpose in ["inspect", "audit"] {
            assert!(receiver.resolve(head, item, purpose).is_err());
        }
        let relay = Archive::memory()?;
        assert!(
            relay
                .merge_points(&receiver, head, [item].into(), Default::default())
                .is_err()
        );
        assert!(relay.merge_head(&receiver, head).is_err());
        assert!(
            receiver
                .extract(
                    head,
                    dir.path().join("refused.nao"),
                    &Selection::All,
                    Default::default()
                )
                .is_err()
        );
        assert!(!dir.path().join("refused.nao").exists());
    }
    Ok(())
}

#[test]
fn aggregate_work_has_an_exact_boundary_and_retry_does_not_discount_verified_bytes() -> Result<()> {
    use naome_protocol::store::ArchiveFailure;
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    a.blob(b"one", public)?;
    b.blob(b"two", public)?;
    let left = a.snapshot_id("left", Default::default())?;
    let right = b.snapshot_id("right", Default::default())?;
    let target = Archive::memory()?;
    let inputs = [(&a, left), (&b, right)];
    let reports = target.merge(&inputs, Default::default())?;
    let exact = ArchiveLimits {
        bytes: reports.iter().map(|r| r.used.bytes).sum(),
        steps: reports.iter().map(|r| r.used.steps).sum(),
    };
    let clean = Archive::memory()?;
    for (limits, reason) in [
        (
            ArchiveLimits {
                bytes: exact.bytes - 1,
                ..exact
            },
            ArchiveFailure::ByteLimit,
        ),
        (
            ArchiveLimits {
                steps: exact.steps - 1,
                ..exact
            },
            ArchiveFailure::StepLimit,
        ),
    ] {
        let error = clean.merge(&inputs, limits).unwrap_err();
        assert_eq!(
            error.downcast_ref::<ArchiveFailure>().unwrap().to_string(),
            reason.to_string()
        );
        assert!(clean.head(left).is_err() && clean.head(right).is_err());
    }
    for db in [&target, &clean] {
        assert_eq!(
            serde_json::to_value(db.merge(&inputs, exact)?)?,
            serde_json::to_value(&reports)?
        );
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn killing_a_multi_lab_merge_recovers_the_preceding_commit_and_allows_retry() -> Result<()> {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("working.nao");
    let original = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let local = original.blob(b"existing lab", public)?.id;
    let cut = original.snapshot_id("local", Default::default())?;
    drop(original);
    let source = Archive::open(dir.path().join("source.nao"))?;
    let sample = source.blob(b"first evidence", public)?.id;
    let first = source.snapshot_id("A", Default::default())?;
    drop(source);
    let source = Archive::open(dir.path().join("second.nao"))?;
    for index in 0..8 {
        source.blob(&vec![index; 512 * 1024], public)?;
    }
    let second = source.snapshot_id("B", [first].into())?;
    drop(source);
    let run = |last: Id| {
        support::cli::explicit(
            dir.path(),
            "working.nao",
            &[
                "merge",
                "--source",
                "source.nao",
                &first.to_string(),
                "--source",
                "second.nao",
                &last.to_string(),
            ],
        )
    };
    let before = std::fs::read(&path)?;
    let multiple = run(second)
        .args(["--member", &sample.to_string()])
        .output()?;
    assert_eq!(
        support::cli::failure(&multiple)?["code"],
        "invalid_selection"
    );
    assert_eq!(before, std::fs::read(&path)?);
    let failure = support::cli::failure(&run(first).output()?)?;
    assert_eq!(failure["code"], "pin_mismatch");
    assert_eq!(failure["source_index"], 1);
    assert_eq!(failure["expected_head"], json!(first));
    assert_eq!(failure["next_action"], "verify_source_pin");
    assert_eq!(before, std::fs::read(&path)?);
    let journal = dir.path().join("working.nao-journal");
    let mut child = run(second).stdout(Stdio::null()).spawn()?;
    let start = Instant::now();
    loop {
        if journal.metadata().is_ok_and(|m| m.len() > 512) {
            break;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("merge ended before an active write could be observed: {status}");
        }
        if start.elapsed() > Duration::from_secs(30) {
            child.kill()?;
            child.wait()?;
            anyhow::bail!("no active SQLite transaction");
        }
        std::thread::yield_now();
    }
    child.kill()?;
    assert!(!child.wait()?.success());
    let recovered = Archive::open(&path)?;
    assert_eq!(recovered.resolve(cut, local, "read")?, b"existing lab");
    assert!(recovered.head(first).is_err() && recovered.head(second).is_err());
    assert_eq!(recovered.status()?.pending_objects, 0);
    drop(recovered);
    let mut previous = None;
    for _ in 0..2 {
        let data = support::cli::data(&run(second).output()?)?;
        let result: Vec<serde_json::Value> = serde_json::from_value(data)?;
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|r| r["complete"] == true));
        let committed = (result, std::fs::read(&path)?);
        if let Some(before) = previous {
            assert!(
                before == committed,
                "retry changed the result or database bytes"
            );
        }
        previous = Some(committed);
        assert!(!journal.exists());
        let database = Archive::open_for_read(&path)?;
        assert_eq!(database.resolve(first, sample, "read")?, b"first evidence");
        assert_eq!(
            database
                .resolve(second, Id::blob(&vec![7; 512 * 1024]), "read")?
                .len(),
            512 * 1024
        );
    }
    Ok(())
}

#[test]
fn a_linked_inventory_requires_its_pages_and_reports_an_undisclosed_history() -> Result<()> {
    use rusqlite::Connection;
    let dir = tempfile::tempdir()?;
    let original = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for n in 0u32..70 {
        original.blob(&n.to_le_bytes(), public)?;
    }
    let old = original.snapshot("historical", Default::default())?;
    let link = original.deposit_manifest(&old)?;
    let cut = original.selected_snapshot("citation", [link].into(), [link].into())?;
    let head = cut.id()?;
    let path = dir.path().join("citation.nao");
    let report = original.extract(head, &path, &Selection::All, Default::default())?;
    assert!(report.complete);
    let dst = Archive::memory()?;
    let partial = dir.path().join("partial.nao");
    std::fs::copy(&path, &partial)?;
    let remove = |sql, key| -> Result<()> {
        assert_eq!(Connection::open(&partial)?.execute(sql, [key])?, 1);
        Ok(())
    };
    remove("DELETE FROM custody_pages WHERE id=?", old.inventory)?;
    let bytes = std::fs::read(&partial)?;
    assert!(
        dst.merge_head(&Archive::open_for_read(&partial)?, head)
            .is_err()
    );
    assert_eq!(std::fs::read(&partial)?, bytes);
    assert!(dst.head(head).is_err());
    assert!(
        !dst.snapshot("local", Default::default())?
            .objects
            .contains(&link)
    );

    // The manifest itself is evidence even when its separate witness is absent.
    remove("DELETE FROM custody_heads WHERE id=?", link)?;
    let result = dst
        .merge(
            &[(&Archive::open_for_read(&partial)?, head)],
            Default::default(),
        )?
        .remove(0);
    assert!(!result.complete);
    assert_eq!(result.missing_histories, 1);
    assert_eq!(result.gaps[&link], "missing_history");
    assert!(dst.head(link).is_err());
    assert_eq!(dst.resolve(head, link, "read")?, old.manifest().bytes()?);
    let retry = dst
        .merge(
            &[(&Archive::open_for_read(&path)?, head)],
            Default::default(),
        )?
        .remove(0);
    assert!(retry.complete);
    assert_eq!(retry.used.bytes, report.used.bytes);
    assert!(dst.head(link).is_err());
    Ok(())
}

#[test]
fn an_explicit_local_seal_can_adopt_an_identical_merged_head_only_once() -> Result<()> {
    let source = Archive::memory()?;
    let head = source.snapshot_id("common", Default::default())?;
    let recipient = Archive::memory()?;
    recipient.merge_head(&source, head)?;
    assert!(recipient.continue_snapshot("common").is_err());
    assert_eq!(recipient.snapshot_id("common", Default::default())?, head);
    assert_eq!(recipient.continue_snapshot("common")?, head);
    recipient.blob(b"new local observation", Id::blob(PUBLIC))?;
    let child = recipient.continue_snapshot("common")?;
    assert_ne!(child, head);
    recipient.merge_head(&source, head)?;
    assert_eq!(recipient.custody_tips("common", None, 10)?, [child]);
    assert_eq!(recipient.continue_snapshot("common")?, child);
    Ok(())
}

#[test]
fn the_policy_chain_must_be_readable_at_the_same_pin() -> Result<()> {
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = support::audit_grant(&a)?;
    let marker = b"scientific record with a bounded policy chain";
    let sample = a.blob(marker, policy)?.id;
    let dir = tempfile::tempdir()?;
    for (name, members, readable) in [
        ("bound", vec![public, policy, sample], true),
        ("no root", vec![policy, sample], false),
        ("no grant", vec![public, sample], false),
    ] {
        let view = a.seal_members(name, Default::default(), members.into_iter().collect())?;
        let pin = view.id()?;
        let path = dir.path().join(format!("{name}.nao"));
        let sent = a.extract(pin, &path, &Selection::All, Default::default())?;
        let (receiver, got) = Archive::open_verified(&path, pin, Default::default())?;
        assert_eq!(
            (sent.supplied, sent.omitted),
            (got.supplied, got.omitted),
            "{name}"
        );
        assert_eq!(
            std::fs::read(path)?
                .windows(marker.len())
                .any(|bytes| bytes == marker),
            readable
        );
        for purpose in ["read", "audit"] {
            assert_eq!(a.resolve(&view, sample, purpose).is_ok(), readable);
            assert_eq!(a.resolve(pin, sample, purpose).is_ok(), readable);
            assert_eq!(receiver.resolve(pin, sample, purpose).is_ok(), readable);
        }
        assert_eq!(a.custody_stream_access(pin, sample).is_ok(), readable);
    }
    Ok(())
}

#[test]
fn an_independent_complete_snapshot_can_fill_its_own_pin() -> Result<()> {
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let sample = source.blob(b"original", public)?.id;
    let pin = source.snapshot_id("common", Default::default())?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("partial.nao");
    source.extract(
        pin,
        &path,
        &Selection::Except([sample].into()),
        Default::default(),
    )?;
    let recipient = Archive::memory()?;
    recipient.merge_head(&Archive::open_for_read(&path)?, pin)?;
    assert!(recipient.resolve(pin, sample, "read").is_err());
    recipient.blob(b"original", public)?;
    let other = recipient.snapshot_id("different", Default::default())?;
    assert_eq!(recipient.resolve(other, sample, "read")?, b"original");
    assert!(recipient.resolve(pin, sample, "read").is_err());
    assert_eq!(recipient.snapshot_id("common", Default::default())?, pin);
    assert_eq!(recipient.resolve(pin, sample, "read")?, b"original");
    Ok(())
}

#[test]
fn a_point_read_does_not_change_the_export_of_a_cited_manifest() -> Result<()> {
    // A point can incidentally prove every page of a tiny inventory.
    // It still carries no independent historical witness.
    for count in [1_u32, 130] {
        let source = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        for i in 0..count {
            source.blob(&i.to_le_bytes(), public)?;
        }
        let old = source.snapshot("experiment", Default::default())?;
        let id = old.id()?;
        let sample = Id::blob(&(count - 1).to_le_bytes());
        let dir = tempfile::tempdir()?;
        for point in [false, true] {
            let lab = Archive::memory()?;
            if point {
                lab.merge_points(&source, id, [sample].into(), Default::default())?;
                assert_eq!(lab.resolve(id, sample, "read")?, (count - 1).to_le_bytes());
            }
            assert_eq!(lab.deposit_manifest(&old)?, id);
            let head = lab.snapshot_id("citation", Default::default())?;
            let path = dir.path().join(format!("history-{point}.nao"));
            let export = lab.extract(head, &path, &Selection::All, Default::default())?;
            assert_eq!(export.missing_histories, 1);
            assert!(!export.complete);
            let (peer, report) = Archive::open_verified(&path, head, Default::default())?;
            assert_eq!(report.missing_histories, 1);
            assert!(peer.resolve(id, sample, "read").is_err());
            assert!(peer.resolve(head, id, "read").is_ok());
            // A complete linked witness can fill the gap without authorizing
            // direct replay at the older pin. Later point reads cannot demote it.
            source.deposit_manifest(&old)?;
            let witness = source.selected_snapshot("citation", Default::default(), [id].into())?;
            lab.merge_head(&source, witness.id()?)?;
            lab.merge_points(&source, id, [sample].into(), Default::default())?;
            assert!(lab.head(id).is_err());
            let linked = dir.path().join(format!("linked-{point}.nao"));
            let report = lab.extract(head, &linked, &Selection::All, Default::default())?;
            assert!(report.complete);
            assert_eq!(report.missing_histories, 0);
            let (recipient, received) = Archive::open_verified(&linked, head, Default::default())?;
            assert!(received.complete);
            assert!(recipient.resolve(id, sample, "read").is_err());
            lab.merge_head(&source, id)?;
            assert!(lab.custody_head(id).is_ok());
            let complete = dir.path().join(format!("complete-{point}.nao"));
            let report = lab.extract(head, &complete, &Selection::All, Default::default())?;
            assert_eq!(report.missing_histories, 0);
        }
    }
    Ok(())
}

#[test]
fn an_unreconstructed_predecessor_carries_no_inventory_witness() -> Result<()> {
    use naome_protocol::store::custody::Item;
    let origin = Archive::memory()?;
    let dir = tempfile::tempdir()?;
    let add = |parent, value: &[u8]| {
        origin.custody_append(
            "readings",
            parent,
            &[Item::blob(value.to_vec(), Id::blob(PUBLIC))],
        )
    };
    let parent = add(None, b"initial")?.head;
    let child = add(Some(parent), b"later")?.head;
    let path = dir.path().join("child.nao");
    origin.extract(
        child,
        &path,
        &Selection::Except([Id::blob(b"later")].into()),
        Default::default(),
    )?;
    let (reader, partial) = Archive::open_verified(&path, child, Default::default())?;
    assert_eq!(partial.omitted, 1);
    assert!(reader.head(parent).is_err());
    reader.deposit_manifest(&origin.head(parent)?)?;
    let citation = reader.snapshot_id("citation", Default::default())?;
    for (stage, missing) in [("before", 1), ("after", 0)] {
        let output = dir.path().join(format!("{stage}.nao"));
        let sent = reader.extract(citation, &output, &Selection::All, Default::default())?;
        assert_eq!(sent.missing_histories, missing);
        let (_, received) = Archive::open_verified(&output, citation, Default::default())?;
        assert_eq!(received.missing_histories, missing);
        if missing != 0 {
            reader.merge_head(&origin, child)?;
        }
    }
    Ok(())
}

#[test]
fn an_independent_append_supplies_exactly_the_reproduced_head() -> Result<()> {
    use naome_protocol::store::custody::Item;
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let entry = |value: &[u8]| Item::blob(value.to_vec(), public);
    let base = a.custody_append("lab", None, &[entry(b"first")])?.head;
    let newest = Id::blob(b"new");
    let child = a.custody_append("lab", Some(base), &[entry(b"new")])?.head;
    let dir = tempfile::tempdir()?;
    let partial = dir.path().join("partial.nao");
    let sent = a.extract(
        child,
        &partial,
        &Selection::Except([newest].into()),
        Default::default(),
    )?;
    assert_eq!(sent.omitted, 1);
    let b = Archive::memory()?;
    b.merge_head(&a, base)?;
    let cut = Archive::open_for_read(&partial)?;
    b.merge_head(&cut, child)?;
    assert!(b.resolve(child, newest, "read").is_err());
    let other = b
        .custody_append("lab", Some(base), &[entry(b"new"), entry(b"other")])?
        .head;
    assert_ne!(other, child);
    assert_eq!(b.resolve(other, newest, "read")?, b"new");
    assert!(b.resolve(child, newest, "read").is_err());
    for _ in 0..2 {
        assert_eq!(
            b.custody_append("lab", Some(base), &[entry(b"new")])?.head,
            child
        );
        assert_eq!(b.resolve(child, newest, "read")?, b"new");
        assert_eq!(b.custody_resolve(child, newest, "read")?, b"new");
        assert!(b.resolve(base, newest, "read").is_err());
        b.merge_head(&cut, child)?;
    }
    // A sibling may reconstruct the parent's index while the parent and
    // child still lack permission for the inherited first entry.
    let first = Id::blob(b"first");
    let isolated = Archive::memory()?;
    for (pin, excluded) in [(base, vec![first]), (child, vec![first, newest])] {
        let path = dir.path().join(format!("partial-{}.nao", excluded.len()));
        a.extract(
            pin,
            &path,
            &Selection::Except(excluded.into_iter().collect()),
            Default::default(),
        )?;
        isolated.merge_head(&Archive::open_for_read(&path)?, pin)?;
    }
    isolated.merge_head(&b, other)?;
    assert!(isolated.resolve(child, newest, "read").is_err());
    assert_eq!(
        isolated
            .custody_append("lab", Some(base), &[entry(b"new")])?
            .head,
        child
    );
    assert_eq!(isolated.custody_resolve(child, newest, "read")?, b"new");
    for pin in [base, child] {
        assert!(isolated.custody_resolve(pin, first, "read").is_err());
        assert!(isolated.resolve(pin, first, "read").is_err());
    }
    isolated.merge_head(&a, child)?;
    assert_eq!(isolated.resolve(child, first, "read")?, b"first");
    assert!(isolated.resolve(base, first, "read").is_err());
    Ok(())
}

#[test]
fn decoding_needs_the_profile_at_the_same_pin_as_the_record() -> Result<()> {
    use profile::{Document, Kind, PROFILE};
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let doc = Document::new(Kind::Occurrence, "core sample", "field", json!({}), vec![])?;
    let policy = support::audit_grant(&origin)?;
    let record = origin.document(&doc, policy)?;
    let profile = Id::blob(PROFILE);
    let pin = origin.snapshot_id("sample", Default::default())?;
    let other = origin.snapshot_id("other", Default::default())?;
    assert_eq!(origin.read(pin, record, "audit")?, doc);
    let path = dir.path().join("without-profile.nao");
    origin.extract(
        pin,
        &path,
        &Selection::Except([profile].into()),
        Default::default(),
    )?;
    let local = Archive::open(&path)?;
    assert_eq!(
        local.resolve(pin, record, "audit")?,
        doc.encode(policy)?.encode()
    );
    let snapshot = local.head(pin)?;
    for purpose in ["read", "audit"] {
        assert!(local.read(pin, record, purpose).is_err());
        assert!(local.read(&snapshot, record, purpose).is_err());
    }
    local.merge_head(&origin, other)?;
    assert_eq!(local.read(other, record, "audit")?, doc);
    assert!(local.read(pin, record, "audit").is_err());
    local.merge_points(&origin, pin, [profile].into(), Default::default())?;
    for purpose in ["read", "audit"] {
        assert_eq!(local.read(pin, record, purpose)?, doc);
        assert_eq!(local.read(&snapshot, record, purpose)?, doc);
    }
    assert!(local.read(pin, record, "training").is_err());
    Ok(())
}

#[test]
fn an_immutable_snapshot_keeps_its_commitment_but_never_a_read_grant() -> Result<()> {
    let source = Archive::memory()?;
    let item = source.blob(b"one measurement", Id::blob(PUBLIC))?.id;
    let original = source.snapshot("collection", Default::default())?;
    let head = Id::blob(&serde_json::to_vec(original.manifest())?);
    let loaded = source.head(head)?;
    assert_eq!(loaded, original);
    assert_eq!(loaded.id()?, head);
    assert_eq!(
        serde_json::to_value(&loaded)?,
        json!({"manifest": original.manifest()})
    );

    let mut amended = loaded.manifest().clone();
    amended.source.push_str(" amendment");
    assert_ne!(amended.id()?, head);
    assert!(amended.verify(head).is_err());
    assert_eq!(source.deposit_manifest(&loaded)?, head);
    assert_eq!(source.resolve(&loaded, item, "read")?, b"one measurement");

    source.withdraw(item)?;
    assert!(source.resolve(&loaded, item, "read").is_err());
    assert!(source.resolve(head, item, "read").is_err());
    assert_eq!(loaded.id()?, head);
    Ok(())
}
