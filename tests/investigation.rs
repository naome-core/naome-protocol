#![cfg(feature = "cli")]

use anyhow::Result;
use naome_protocol::{
    executor::{Dispatch, Request},
    fixture::{self, put},
    profile::{Kind, PUBLIC, READ_ONLY, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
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

#[test]
fn resource_maps_require_one_amount_per_named_unit() -> Result<()> {
    use naome_protocol::investigation::Selection;
    let id = Id::blob(b"input");
    let request = json!({"attempt":"one","actor":"lab","subject":"sample","operation":"observe",
        "decision":id,"authority":id,"signature":id,"costs":{"samples":1}});
    let selection = json!({"question":id,"proposals":[],"ceilings":{"samples":1},
        "objective":"observation","loss_unit":"points"});
    for (value, reserve) in [(request, true), (selection, false)] {
        let bytes = serde_json::to_string(&value)?;
        let parse = |raw: &str| {
            if reserve {
                serde_json::from_str::<Request>(raw).map(drop)
            } else {
                serde_json::from_str::<Selection>(raw).map(drop)
            }
        };
        parse(&bytes)?;
        let ambiguous = bytes.replace(r#""samples":1"#, r#""samples":2,"samples":1"#);
        assert!(
            parse(&ambiguous)
                .unwrap_err()
                .to_string()
                .contains("duplicate key")
        );
    }
    Ok(())
}

#[test]
fn ambiguous_execution_survives_restart_and_shared_reservations() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("state");
    let mut a = Archive::open(&path)?;
    a.resource("samples", 3)?;
    let key = fixture::fixture_key(17);
    let trusted = BTreeSet::from([naome_protocol::profile::PublicKey::from(
        key.verifying_key(),
    )]);
    let auth = put(
        &a,
        Kind::Authority,
        "sample",
        "lab",
        json!({"reservation_ledger":a.reservation_ledger()?,"actor":"station","operation":"observe","valid":[10,20],"ceilings":{"samples":2}}),
        vec![],
    )?;
    let sig = fixture::sign(&a, auth, "lab", "executor", 17)?;
    let decision = |name: &str| {
        put(
            &a,
            Kind::Decision,
            "sample",
            "lab",
            json!({"operation":"observe","attempt":name}),
            vec![link("authority", auth)],
        )
    };
    let mut req = Request {
        attempt: "1".into(),
        actor: "station".into(),
        subject: "sample".into(),
        operation: "observe".into(),
        decision: decision("1")?,
        authority: auth,
        signature: sig,
        costs: BTreeMap::from([("samples".into(), 1)]),
    };
    let second = decision("2")?;
    let prior = Request {
        attempt: "prior".into(),
        decision: decision("prior")?,
        ..serde_json::from_slice(&serde_json::to_vec(&req)?)?
    };
    let s = a.snapshot("station", BTreeSet::new())?;
    let ledger = a.reservation_ledger()?;
    let mut peer = Archive::open(dir.path().join("peer.sqlite"))?;
    assert_ne!(peer.reservation_ledger()?, ledger);
    peer.resource("samples", 3)?;
    let peer_head = peer.import_trusted_bundle(&a.export(&s, "read")?)?;
    let peer_snapshot = peer.head(peer_head)?;
    let denied = peer
        .reserve(&peer_snapshot, &prior, &trusted, 12)
        .unwrap_err();
    assert!(denied.to_string().contains("different reservation ledger"));
    assert_eq!(a.reserve(&s, &prior, &trusted, 12)?, Dispatch::Reserved);
    drop(a);
    let mut a = Archive::open(&path)?;
    assert_eq!(a.reservation_ledger()?, ledger);
    assert!(a.reserve(&s, &req, &trusted, 21).is_err());
    // General read access does not grant the public authority required for dispatch.
    let approved = req.decision;
    req.decision = a.document(&a.read(&s, approved, "read")?, Id::blob(READ_ONLY))?;
    let restricted = a.snapshot("readable decision", [s.id()?].into())?;
    assert!(a.read(&restricted, req.decision, "read").is_ok());
    assert!(a.reserve(&restricted, &req, &trusted, 12).is_err());
    req.decision = approved;
    assert_eq!(a.reserve(&s, &req, &trusted, 12)?, Dispatch::Reserved);
    drop(a);
    let mut a = Archive::open(&path)?;
    assert_eq!(
        a.reserve(&s, &req, &trusted, 13)?,
        Dispatch::AlreadyRecorded {
            state: "execution-unknown".into(),
            witness: None
        }
    );
    let witness = put(
        &a,
        Kind::Occurrence,
        "sample",
        "lab",
        json!({"execution":"observed","attempt":"1"}),
        vec![link("decision", req.decision)],
    )?;
    let signed = fixture::sign(&a, witness, "lab", "readback", 17)?;
    let s = a.snapshot("station", [s.id()?].into())?;
    a.reconcile_attempt(&s, "1", witness, signed, &trusted)?;
    assert!(matches!(
        a.reserve(&s, &req, &trusted, 13)?,
        Dispatch::AlreadyRecorded {
            witness: Some(_),
            ..
        }
    ));
    req.decision = second;
    req.attempt = "2".into();
    assert_eq!(
        a.reserve(&s, &req, &trusted, 13).unwrap_err().to_string(),
        "authority quota exceeded"
    );
    Ok(())
}

fn payload_check_request(archive: &Archive, descriptor: Id, attempt: &str) -> Result<Request> {
    let question = put(
        archive,
        Kind::Question,
        "sample",
        "session",
        json!({"purpose":"verify retained bytes"}),
        vec![],
    )?;
    let plan = put(
        archive,
        Kind::Plan,
        "sample",
        "session",
        json!({"planned_count":1,"stopping":"one-payload","predicate":"exact-bytes"}),
        vec![link("descriptor", descriptor), link("question", question)],
    )?;
    let auth = put(
        archive,
        Kind::Authority,
        "sample",
        "session",
        json!({"reservation_ledger":archive.reservation_ledger()?,"actor":"analyst","operation":"verify-payload","valid":[0,100],"ceilings":{"bytes":16}}),
        vec![],
    )?;
    let sig = fixture::sign(archive, auth, "session", "executor", 8)?;
    let d = put(
        archive,
        Kind::Decision,
        "sample",
        "session",
        json!({"attempt":attempt,"operation":"verify-payload"}),
        vec![link("authority", auth), link("plan", plan)],
    )?;
    Ok(Request {
        attempt: attempt.into(),
        actor: "analyst".into(),
        subject: "sample".into(),
        operation: "verify-payload".into(),
        decision: d,
        authority: auth,
        signature: sig,
        costs: [("bytes".into(), 8)].into(),
    })
}

#[test]
fn reservation_rejections_identify_the_decision_and_resource() -> Result<()> {
    let mut archive = Archive::memory()?;
    let payload = archive.capture(&b"data"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let mut request = payload_check_request(&archive, payload, "first")?;
    let next = payload_check_request(&archive, payload, "second")?;
    let snapshot = archive.snapshot("authorized", BTreeSet::new())?;
    let keys = [fixture::fixture_key(8).verifying_key().into()].into();
    archive.resource("bytes", 8)?;
    let rejected = |archive: &mut Archive, request: &Request| {
        let err = archive.reserve(&snapshot, request, &keys, 12).unwrap_err();
        naome_protocol::cli::error_report(&err)
    };
    request.costs.insert("bytes".into(), 17);
    let quota = rejected(&mut archive, &request);
    assert_eq!(quota["code"], "authority_quota_exceeded");
    assert_eq!(quota["resource"], "bytes");
    request.costs.insert("bytes".into(), 8);
    assert_eq!(
        archive.reserve(&snapshot, &request, &keys, 12)?,
        Dispatch::Reserved
    );
    let exhausted = rejected(&mut archive, &next);
    assert_eq!(exhausted["code"], "shared_resource_unavailable");
    assert_eq!(exhausted["resource"], "bytes");
    archive.revoke(request.authority)?;
    assert_eq!(rejected(&mut archive, &next)["code"], "authority_revoked");
    assert!(matches!(
        archive.reserve(&snapshot, &request, &keys, 12)?,
        Dispatch::AlreadyRecorded { .. }
    ));
    Ok(())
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
fn retry_returns_a_not_executed_readback_after_reopening() -> Result<()> {
    let dir = tempdir()?;
    let db = dir.path().join("archive.sqlite");
    let mut a = Archive::open(&db)?;
    let descriptor = a.capture(&b"abcabcab"[..], "text/plain", 3, Id::blob(PUBLIC))?;
    let request = payload_check_request(&a, descriptor, "original")?;
    let follow_up = payload_check_request(&a, descriptor, "follow-up")?;
    assert_eq!(request.authority, follow_up.authority);
    let key = fixture::fixture_key(8);
    let keys = [naome_protocol::profile::PublicKey::from(
        key.verifying_key(),
    )]
    .into();
    a.resource("bytes", 16)?;

    let before = a.snapshot("fixture", BTreeSet::new())?;
    assert_eq!(a.reserve(&before, &request, &keys, 50)?, Dispatch::Reserved);
    let witness = put(
        &a,
        Kind::Occurrence,
        "sample",
        "session",
        json!({"attempt":"original","execution":"not-executed"}),
        vec![link("decision", request.decision)],
    )?;
    let signature = fixture::sign(&a, witness, "session", "readback", 8)?;
    let head = a.snapshot("readback", [before.id()?].into())?;
    let reconciled = cli(
        &db,
        &[
            "readback",
            &head.id()?.to_string(),
            &request.attempt,
            &witness.to_string(),
            &signature.to_string(),
            &hex::encode(key.verifying_key().to_bytes()),
        ],
    )?;
    assert!(
        reconciled.status.success(),
        "{}",
        String::from_utf8_lossy(&reconciled.stderr)
    );
    let reconciled: Value = serde_json::from_slice(&reconciled.stdout)?;
    assert_eq!(reconciled["execution_status"], "not-executed");
    assert_eq!(reconciled["attestation"]["signature_valid"], true);
    assert_eq!(reconciled["attestation"]["signer_trusted"], true);
    assert_eq!(reconciled["occurrence"], json!(witness));
    drop(a);

    let mut a = Archive::open(&db)?;
    for now in [51, 52] {
        let retry = a.execute_payload_check(&before, &request, &keys, &key, now)?;
        assert_eq!(retry.state, "not-executed");
        assert_eq!(retry.occurrence, Some(witness));
        assert!(retry.closure.is_none());
    }
    assert_eq!(
        a.snapshot("after retry", BTreeSet::new())?.objects,
        head.objects
    );
    a.withdraw(Id::blob(b"abc"))?;
    let after_withdrawal = a.execute_payload_check(&before, &request, &keys, &key, 53)?;
    assert_eq!(after_withdrawal.state, "not-executed");
    assert_eq!(after_withdrawal.occurrence, Some(witness));
    assert!(after_withdrawal.closure.is_none());
    assert_eq!(a.reserve(&head, &follow_up, &keys, 53)?, Dispatch::Reserved);
    Ok(())
}

#[test]
fn capture_compute_close_and_retry_without_redispatch() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("research.sqlite");
    let mut a = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let bytes = b"abcabcab";
    let descriptor = a.capture(&bytes[..], "text/plain", 3, public)?;
    let req = payload_check_request(&a, descriptor, "capture-1")?;
    let key = fixture::fixture_key(8);
    let keys = [naome_protocol::profile::PublicKey::from(
        key.verifying_key(),
    )]
    .into();
    a.resource("bytes", 8)?;
    let s = a.snapshot("fixture", BTreeSet::new())?;
    let mut output = vec![];
    a.materialize(&s, descriptor, "read", 8, &mut output)?;
    assert_eq!(output, bytes);
    assert!(
        a.materialize(&s, descriptor, "read", 7, std::io::sink())
            .is_err()
    );
    let mut altered = a.read(&s, descriptor, "read")?;
    altered.inputs.swap(0, 1);
    let invalid = a.document(&altered, public)?;
    assert!(
        a.materialize(
            &a.snapshot("altered", BTreeSet::new())?,
            invalid,
            "read",
            8,
            std::io::sink()
        )
        .is_err()
    );
    let first = a.execute_payload_check(&s, &req, &keys, &key, 50)?;
    assert_eq!(first.state, "observed");
    let closed = first.closure.unwrap();
    let again = a.execute_payload_check(&s, &req, &keys, &key, 51)?;
    assert_eq!(again.closure, Some(closed));
    let head = a.snapshot("complete", [s.id()?].into())?;
    assert_eq!(
        a.read(&head, closed, "read")?.field::<String>("result")?,
        "success"
    );
    let occurrence = first.occurrence.unwrap();
    assert_eq!(
        a.read(&head, occurrence, "read")?
            .field::<String>("payload_outcome")?,
        "verified"
    );
    assert!(a.read(&head, occurrence, "train").is_ok());
    assert!(a.read(&head, closed, "train").is_ok());
    let plan = a.read(&head, closed, "read")?.one("plan")?;
    let question = a.read(&head, plan, "read")?.one("question")?;
    let readback_only =
        a.selected_snapshot("readback only", BTreeSet::new(), [occurrence].into())?;
    for (snapshot, has_readback, has_closure) in [
        (s.id()?, false, false),
        (readback_only.id()?, true, false),
        (head.id()?, true, true),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg("--db")
            .arg(&path)
            .args([
                "question",
                &question.to_string(),
                "--head",
                &snapshot.to_string(),
            ])
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let view: Value = serde_json::from_slice(&output.stdout)?;
        let records = view["records"].as_array().unwrap();
        let record = |id: Id| records.iter().find(|row| row["id"] == json!(id));
        assert_eq!(
            record(occurrence).map(|r| &r["text"]),
            has_readback.then_some(&json!("verified 8 bytes"))
        );
        assert_eq!(
            record(closed).map(|r| &r["text"]),
            has_closure.then_some(&json!("success"))
        );
        if let Some(closure) = record(closed) {
            assert!(
                closure["links"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|l| l["role"] == "occurrence" && l["target"] == json!(occurrence))
            );
        }
    }
    Ok(())
}

#[test]
fn execution_and_retry_leave_the_working_head_for_explicit_continuation() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("execution.sqlite");
    let mut archive = Archive::open(&path)?;
    let target = archive.capture(&b"abcdefgh"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let request = payload_check_request(&archive, target, "work")?;
    archive.resource("bytes", 8)?;
    let key = fixture::fixture_key(8);
    let keys = [key.verifying_key().into()].into();
    let before = archive.snapshot("work", Default::default())?;
    let first = archive.execute_payload_check(&before, &request, &keys, &key, 50)?;
    drop(archive);
    let mut archive = Archive::open(&path)?;
    for now in [51, 52] {
        let status = archive.status()?;
        assert_eq!(status.search_head, Some(before.id()?));
        assert_eq!(status.full_snapshot.unwrap().id, before.id()?);
        assert_eq!(status.pending_objects, 3);
        let retry = archive.execute_payload_check(&before, &request, &keys, &key, now)?;
        assert_eq!(
            (retry.occurrence, retry.closure),
            (first.occurrence, first.closure)
        );
    }
    let complete = archive.continue_local_tip(None)?;
    assert_eq!(archive.head(complete)?.parents, [before.id()?].into());
    assert_eq!(archive.status()?.pending_objects, 0);
    let closure = archive.read_head(complete, first.closure.unwrap(), "read")?;
    assert_eq!(closure.one("occurrence")?, first.occurrence.unwrap());
    assert_eq!(closure.field::<String>("result")?, "success");
    Ok(())
}

#[test]
fn observed_retry_keeps_the_original_closure_after_source_withdrawal() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("research.sqlite");
    let mut archive = Archive::open(&path)?;
    let descriptor = archive.capture(&b"data"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let request = payload_check_request(&archive, descriptor, "observed")?;
    let key = fixture::fixture_key(8);
    let keys = [naome_protocol::profile::PublicKey::from(
        key.verifying_key(),
    )]
    .into();
    archive.resource("bytes", 8)?;
    let head = archive.snapshot("before", Default::default())?;
    let original = archive.execute_payload_check(&head, &request, &keys, &key, 50)?;
    let closure = original.closure.unwrap();
    archive.withdraw(Id::blob(b"data"))?;
    drop(archive);

    let mut reopened = Archive::open(&path)?;
    let before_retry = reopened.snapshot("withdrawn", Default::default())?;
    let retry = reopened.execute_payload_check(&head, &request, &keys, &key, 51)?;
    assert_eq!(retry.state, "observed");
    assert_eq!(retry.occurrence, original.occurrence);
    assert_eq!(retry.closure, Some(closure));
    assert_eq!(
        reopened
            .read(&before_retry, closure, "read")?
            .field::<String>("result")?,
        "success"
    );
    assert_eq!(
        reopened
            .snapshot("after retry", Default::default())?
            .objects,
        before_retry.objects
    );
    Ok(())
}

#[test]
fn payload_checks_distinguish_budget_descriptor_and_integrity_failures() -> Result<()> {
    for (field, value, budget, outcome) in [
        ("length", json!(8), 4, "budget-exhausted"),
        ("sha256", json!("00".repeat(32)), 8, "integrity-mismatch"),
        ("sha256", json!("bad digest"), 8, "invalid-descriptor"),
    ] {
        let mut archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let id = archive.capture(&b"abcdefgh"[..], "text/plain", 4, public)?;
        let mut descriptor =
            archive.read(&archive.snapshot("input", Default::default())?, id, "read")?;
        descriptor.fields.insert(field.into(), value);
        let target = archive.document(&descriptor, public)?;
        let mut request = payload_check_request(&archive, target, "check")?;
        request.costs.insert("bytes".into(), budget);
        archive.resource("bytes", budget)?;
        let key = fixture::fixture_key(8);
        let keys = [key.verifying_key().into()].into();
        let head = archive.snapshot("plan", Default::default())?;
        let first = archive.execute_payload_check(&head, &request, &keys, &key, 50)?;
        let retry = archive.execute_payload_check(&head, &request, &keys, &key, 51)?;
        assert_eq!(
            (first.occurrence, first.closure),
            (retry.occurrence, retry.closure)
        );
        let result = archive.snapshot("result", Default::default())?;
        let occurrence = archive.read(&result, first.occurrence.unwrap(), "read")?;
        assert_eq!(occurrence.field::<String>("payload_outcome")?, outcome);
        assert!(!occurrence.field::<bool>("passed")?);
        assert_eq!(
            archive
                .read(&result, first.closure.unwrap(), "read")?
                .field::<String>("result")?,
            "inconclusive"
        );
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
        let destination = dir.path().join("recovered");
        let result = cli(
            &path,
            &[
                "recover",
                &head.id()?.to_string(),
                &descriptor.to_string(),
                destination.to_str().unwrap(),
                "--bytes",
                &size.to_string(),
            ],
        )?;
        assert!(!result.status.success());
        let failure: Value = serde_json::from_slice(&result.stderr)?;
        assert_eq!(failure["code"], "payload_integrity_mismatch");
        assert_eq!(failure["input"], chunk);
        assert!(!destination.exists());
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
        let destination = dir.path().join("recovered");
        let result = cli(
            &path,
            &[
                "recover",
                &head.id()?.to_string(),
                &descriptor.to_string(),
                destination.to_str().unwrap(),
                "--bytes",
                &budget.to_string(),
            ],
        )?;
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(&expected.to_string()));
        assert!(!destination.exists());
    }
    Ok(())
}

#[test]
fn external_payload_readback_binds_the_authorized_scope_and_outcome() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("research.sqlite");
    let mut archive = Archive::open(&path)?;
    let descriptor = archive.capture(&b"data"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let req = payload_check_request(&archive, descriptor, "external")?;
    let key = fixture::fixture_key(8);
    let public_key = hex::encode(key.verifying_key().to_bytes());
    let trusted = [public_key.parse()?].into();
    archive.resource("bytes", 16)?;
    let before = archive.snapshot("reserved", BTreeSet::new())?;
    assert_eq!(
        archive.reserve(&before, &req, &trusted, 50)?,
        Dispatch::Reserved
    );

    for (scope, execution, passed, outcome, error) in [
        (
            "other session",
            "observed",
            Some(true),
            None,
            Some("wrong readback"),
        ),
        (
            "session",
            "not-executed",
            Some(true),
            Some("verified"),
            Some("non-execution"),
        ),
        (
            "session",
            "not-executed",
            Some(true),
            None,
            Some("non-execution"),
        ),
        (
            "session",
            "not-executed",
            None,
            Some("budget-exhausted"),
            Some("non-execution"),
        ),
        (
            "session",
            "observed",
            None,
            None,
            Some("requires a boolean passed result"),
        ),
        (
            "session",
            "observed",
            Some(true),
            Some("budget-exhausted"),
            Some("payload outcome disagrees"),
        ),
        (
            "session",
            "observed",
            Some(false),
            Some("unknown-code"),
            Some("invalid payload_outcome"),
        ),
        ("session", "observed", Some(false), None, None),
    ] {
        let mut fields = json!({"attempt":req.attempt,"execution":execution});
        if let Some(passed) = passed {
            fields["passed"] = json!(passed);
        }
        if let Some(outcome) = outcome {
            fields["payload_outcome"] = json!(outcome);
        }
        let occurrence = put(
            &archive,
            Kind::Occurrence,
            &req.subject,
            scope,
            fields,
            vec![link("decision", req.decision)],
        )?;
        let signature = fixture::sign(&archive, occurrence, scope, "readback", 8)?;
        let head = archive.snapshot("readback", [before.id()?].into())?;
        let result = cli(
            &path,
            &[
                "readback",
                &head.id()?.to_string(),
                &req.attempt,
                &occurrence.to_string(),
                &signature.to_string(),
                &public_key,
            ],
        )?;
        if let Some(message) = error {
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains(message));
            assert_eq!(
                archive.reserve(&before, &req, &trusted, 51)?,
                Dispatch::AlreadyRecorded {
                    state: "execution-unknown".into(),
                    witness: None
                }
            );
        } else {
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let retry = archive.execute_payload_check(&before, &req, &trusted, &key, 52)?;
            let current = archive.snapshot("closed", [head.id()?].into())?;
            assert_eq!(
                archive
                    .read(&current, retry.closure.unwrap(), "read")?
                    .field::<String>("result")?,
                "inconclusive"
            );
        }
    }
    Ok(())
}

#[test]
fn readback_reconciliation_checks_explicit_action_and_payload_before_recording() -> Result<()> {
    let mut archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let descriptor = archive.capture(&b"sample A"[..], "text/plain", 4, public)?;
    let other = archive.capture(&b"sample B"[..], "text/plain", 4, public)?;
    let request = payload_check_request(&archive, descriptor, "paired samples")?;
    let witness = fixture::fixture_key(8);
    let trusted = [witness.verifying_key().into()].into();
    archive.resource("bytes", 8)?;
    let before = archive.snapshot("reservation", BTreeSet::new())?;
    assert_eq!(
        archive.reserve(&before, &request, &trusted, 50)?,
        Dispatch::Reserved
    );

    for (operation, descriptors, expected_error) in [
        ("observe", vec![descriptor], Some("operation differs")),
        ("verify-payload", vec![other], Some("descriptor differs")),
        (
            "verify-payload",
            vec![descriptor, other],
            Some("ambiguous descriptor"),
        ),
        ("verify-payload", vec![descriptor], None),
    ] {
        let mut links = vec![link("decision", request.decision)];
        links.extend(descriptors.into_iter().map(|id| link("descriptor", id)));
        let report = put(
            &archive,
            Kind::Occurrence,
            &request.subject,
            "session",
            json!({"attempt":request.attempt,"execution":"observed","passed":true,"operation":operation}),
            links,
        )?;
        let signature = fixture::sign(&archive, report, "session", "readback", 8)?;
        let head = archive.snapshot("readback", [before.id()?].into())?;
        let result =
            archive.reconcile_attempt(&head, &request.attempt, report, signature, &trusted);
        if let Some(message) = expected_error {
            let err = result
                .err()
                .expect("contradictory readback must stay pending");
            assert!(err.to_string().contains(message), "{err:#}");
            assert_eq!(
                archive.reserve(&before, &request, &trusted, 51)?,
                Dispatch::AlreadyRecorded {
                    state: "execution-unknown".into(),
                    witness: None
                }
            );
        } else {
            assert_eq!(result?.occurrence, report);
            let retry = archive.execute_payload_check(&before, &request, &trusted, &witness, 52)?;
            assert_eq!(retry.occurrence, Some(report));
            let current = archive.snapshot("completed", [head.id()?].into())?;
            assert_eq!(
                archive
                    .read(&current, retry.closure.unwrap(), "read")?
                    .field::<String>("result")?,
                "success"
            );
        }
    }
    Ok(())
}

#[test]
fn execute_revalidates_stored_observations_before_returning_a_closure() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("older.sqlite");
    let mut archive = Archive::open(&path)?;
    let descriptor = archive.capture(&b"data"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let req = payload_check_request(&archive, descriptor, "old")?;
    let key = fixture::fixture_key(8);
    let public_key = hex::encode(key.verifying_key().to_bytes());
    archive.resource("bytes", 8)?;
    let incomplete = put(
        &archive,
        Kind::Occurrence,
        &req.subject,
        "session",
        json!({"attempt":req.attempt,"execution":"observed"}),
        vec![link("decision", req.decision)],
    )?;
    let another = archive.capture(&b"other"[..], "text/plain", 4, Id::blob(PUBLIC))?;
    let contradictory = put(
        &archive,
        Kind::Occurrence,
        &req.subject,
        "session",
        json!({"attempt":req.attempt,"execution":"observed","passed":true}),
        vec![link("decision", req.decision), link("descriptor", another)],
    )?;
    let incompatible_state = put(
        &archive,
        Kind::Occurrence,
        &req.subject,
        "session",
        json!({"attempt":req.attempt,"execution":"not-executed","passed":true,"payload_outcome":"verified"}),
        vec![link("decision", req.decision)],
    )?;
    for witness in [incomplete, contradictory, incompatible_state] {
        fixture::sign(&archive, witness, "session", "readback", 8)?;
    }
    let cached = put(
        &archive,
        Kind::Closure,
        &req.subject,
        "session",
        json!({"result":"success"}),
        vec![link("occurrence", contradictory)],
    )?;
    let head = archive.snapshot("older archive", BTreeSet::new())?;
    archive.reserve(&head, &req, &[public_key.parse()?].into(), 50)?;
    let inputs = dir.path().join("request.json");
    let seed = dir.path().join("witness.key");
    std::fs::write(&inputs, serde_json::to_vec(&req)?)?;
    std::fs::write(&seed, key.to_bytes())?;
    let db = rusqlite::Connection::open(&path)?;
    for (state, witness, closure, error) in [
        ("not-executed", incompatible_state, None, "non-execution"),
        ("observed", incomplete, None, "passed"),
        ("observed", contradictory, None, "descriptor differs"),
        (
            "observed",
            contradictory,
            Some(cached.to_string()),
            "descriptor differs",
        ),
    ] {
        // Model the previously persisted attempt, including an already cached closure.
        db.execute(
            "UPDATE attempts SET state=?, witness=?, closure=? WHERE id=?",
            rusqlite::params![state, witness.to_string(), closure, req.attempt],
        )?;
        let output = cli(
            &path,
            &[
                "execute",
                &head.id()?.to_string(),
                inputs.to_str().unwrap(),
                &public_key,
                seed.to_str().unwrap(),
            ],
        )?;
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }
    Ok(())
}

#[test]
fn execution_and_externally_supplied_readbacks_respect_source_rights_during_cli_retrieval()
-> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("rights.sqlite");
    let mut archive = Archive::open(&path)?;
    let readonly = Id::blob(READ_ONLY);
    let public = Id::blob(PUBLIC);
    let descriptor = archive.capture(&b"data"[..], "text/plain", 4, readonly)?;
    let req = payload_check_request(&archive, descriptor, "protected")?;
    let key = fixture::fixture_key(8);
    let before = archive.snapshot("before", BTreeSet::new())?;
    archive.resource("bytes", 8)?;
    let result = archive.execute_payload_check(
        &before,
        &req,
        &[naome_protocol::profile::PublicKey::from(
            key.verifying_key(),
        )]
        .into(),
        &key,
        50,
    )?;
    let occurrence = result.occurrence.unwrap();
    let closure = result.closure.unwrap();
    let current = archive.snapshot("current", [before.id()?].into())?;
    let proof = naome_protocol::profile::attest(
        occurrence,
        "session",
        "readback",
        "research-policy",
        &key,
    )?;
    let signature = Id::record(&proof.encode(readonly)?.encode());
    for id in [occurrence, signature, closure] {
        let raw = archive.resolve(&current, id, "read")?;
        assert_eq!(naome_protocol::wire::Record::decode(&raw)?.access, readonly);
    }
    // A supplied record may declare wider rights than the inputs permit.
    let old_occurrence = archive.document(&archive.read(&current, occurrence, "read")?, public)?;
    let old_signature = fixture::sign(&archive, old_occurrence, "session", "readback", 8)?;
    let mut old_closure = archive.read(&current, closure, "read")?;
    old_closure
        .inputs
        .iter_mut()
        .find(|e| e.role == "occurrence")
        .unwrap()
        .target = old_occurrence;
    let old_closure = archive.document(&old_closure, public)?;
    let mixed = archive.snapshot("with supplied records", [current.id()?].into())?;
    let seed = dir.path().join("witness.key");
    std::fs::write(&seed, key.to_bytes())?;
    let signed = cli(
        &path,
        &[
            "sign",
            &mixed.id()?.to_string(),
            &old_occurrence.to_string(),
            seed.to_str().unwrap(),
            "readback",
            "session",
        ],
    )?;
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let new_signature: Id = serde_json::from_slice(&signed.stdout)?;
    let mixed = archive.snapshot("resigned", [mixed.id()?].into())?;
    assert_eq!(
        naome_protocol::wire::Record::decode(&archive.resolve(&mixed, new_signature, "read")?)?
            .access,
        readonly
    );
    for id in [
        occurrence,
        signature,
        closure,
        old_occurrence,
        old_signature,
        old_closure,
        new_signature,
    ] {
        let show = |purpose| {
            cli(
                &path,
                &[
                    "show",
                    &mixed.id()?.to_string(),
                    &id.to_string(),
                    "--purpose",
                    purpose,
                ],
            )
        };
        assert!(show("read")?.status.success(), "{id}");
        let blocked = show("train")?;
        assert!(!blocked.status.success(), "{id}");
        assert!(
            String::from_utf8_lossy(&blocked.stderr).contains("withheld"),
            "{id}"
        );
    }
    Ok(())
}

#[test]
fn finite_observation_value_uses_posterior_best_decisions() -> Result<()> {
    use naome_protocol::investigation::ObservationModel;
    let m = ObservationModel {
        losses: vec![vec![0, 10], vec![10, 0]],
        joint_masses: vec![vec![1, 0], vec![0, 1]],
        loss_unit: "points".into(),
        acquisition_cost: 1,
    };
    let value = m.evaluate()?;
    assert_eq!(
        (
            value.prior_loss_numerator,
            value.posterior_loss_numerator,
            value.net_gain_numerator,
            value.denominator
        ),
        (10, 0, 8, 2)
    );
    let uninformative = ObservationModel {
        joint_masses: vec![vec![1, 1]],
        ..m
    };
    assert_eq!(uninformative.evaluate()?.net_gain_numerator, -2);
    Ok(())
}

#[test]
fn observation_value_reduces_equivalent_masses_when_raw_losses_overflow() -> Result<()> {
    use naome_protocol::investigation::ObservationModel;
    let base = 5_000_000_000_000_000_000;
    let model = |weight| ObservationModel {
        losses: vec![vec![base, base + 6], vec![base + 6, base]],
        joint_masses: vec![vec![weight, 0], vec![0, weight]],
        loss_unit: "points".into(),
        acquisition_cost: 1,
    };
    let expected = model(1).evaluate()?;
    assert_eq!((expected.net_gain_numerator, expected.denominator), (4, 2));
    assert_eq!(model(u64::MAX).evaluate()?, expected);
    let mut split = model(u64::MAX);
    split.joint_masses[1][1] -= 1;
    split.joint_masses.push(vec![0, 1]);
    let value = split.evaluate()?;
    assert_eq!(
        value.prior_loss_numerator,
        (i128::from(base) + 3) * value.denominator
    );
    assert_eq!(
        value.posterior_loss_numerator,
        i128::from(base) * value.denominator
    );
    assert_eq!(value.net_gain_numerator, 2 * value.denominator);
    Ok(())
}

#[test]
fn observation_value_is_invariant_to_outcome_order_and_dominated_decisions() -> Result<()> {
    use naome_protocol::investigation::ObservationModel;
    let w = u64::MAX;
    let loss = i64::MAX;
    let mut model = ObservationModel {
        losses: vec![vec![loss, -loss, loss], vec![loss - 1, -loss + 3, loss - 1]],
        joint_masses: vec![vec![w, 0, 0], vec![0, w - 2, 0], vec![0, 0, w - 1]],
        loss_unit: "points".into(),
        acquisition_cost: 0,
    };
    let expected = model.evaluate()?;
    assert_eq!(expected.net_gain_numerator, 2 * i128::from(w) - 1);
    model.joint_masses.swap(1, 2);
    assert_eq!(model.evaluate()?, expected);
    model.losses.push(vec![loss; 3]);
    assert_eq!(model.evaluate()?, expected);
    Ok(())
}

#[test]
fn planner_keeps_infeasible_and_uninformative_alternatives() -> Result<()> {
    use naome_protocol::investigation::{ProposalOutcome, ProposalRejection, Selection};
    let a = Archive::memory()?;
    let q = put(
        &a,
        Kind::Question,
        "reference",
        "one event",
        json!({"objective":"decision loss","loss_unit":"points","losses":[[0,10],[10,0]],"prior_masses":[1,1]}),
        vec![],
    )?;
    let plan = |cost: u64, joint: Value| {
        put(
            &a,
            Kind::Plan,
            "reference",
            "one event",
            json!({"action_type":"observation","objective":"decision loss","costs":{"samples":cost},"observation_model":{"losses":[[0,10],[10,0]],"joint_masses":joint,"loss_unit":"points","acquisition_cost":1}}),
            vec![link("question", q)],
        )
    };
    let chosen = plan(1, json!([[1, 0], [0, 1]]))?;
    let other = plan(1, json!([[1, 1]]))?;
    let costly = plan(3, json!([[1, 0], [0, 1]]))?;
    let s = a.snapshot("selection", BTreeSet::new())?;
    let restricted = a.document(&a.read(&s, costly, "read")?, Id::blob(READ_ONLY))?;
    let options = a.snapshot("available options", [s.id()?].into())?;
    for (alternative, grant) in [(costly, PUBLIC), (restricted, READ_ONLY)] {
        let request = Selection {
            question: q,
            proposals: [chosen, other, alternative].into(),
            ceilings: [("samples".into(), 1)].into(),
            objective: "decision loss".into(),
            loss_unit: "points".into(),
        };
        let selection = a.select(&options, &request)?;
        assert_eq!(a.select_at(options.id()?, &request)?, selection);
        let result = a.snapshot("result", [options.id()?].into())?;
        let d = a.read(&result, selection, "read")?;
        assert_eq!(d.one("selected")?, chosen);
        let outcomes: Vec<ProposalOutcome> = d.field("proposal_outcomes")?;
        assert_eq!(outcomes.len(), 3);
        let mut proposals = [chosen, other, alternative];
        proposals.sort();
        assert!(d.roles("proposal").eq(proposals));
        for (proposal, outcome) in proposals.into_iter().zip(outcomes) {
            let expected = if proposal == alternative {
                ProposalOutcome::Ineligible {
                    reason: ProposalRejection::ResourceCeiling,
                }
            } else {
                ProposalOutcome::Scored {
                    gain_numerator: if proposal == chosen { 8 } else { -2 },
                    denominator: 2u128.try_into()?,
                }
            };
            assert_eq!(outcome, expected);
        }
        assert_eq!(
            naome_protocol::wire::Record::decode(&a.resolve(&result, selection, "read")?)?.access,
            Id::blob(grant)
        );
        // Older selections can carry a public envelope even for restricted proposals.
        let public_envelope = a.document(&d, Id::blob(PUBLIC))?;
        let exported = a.snapshot("training export", [result.id()?].into())?;
        let training = a.export(&exported, "train")?;
        for id in [selection, public_envelope] {
            assert_eq!(
                a.resolve_head(exported.id()?, id, "train").is_ok(),
                grant == PUBLIC
            );
            assert_eq!(
                training.packets.iter().any(|packet| packet.id == id),
                grant == PUBLIC
            );
        }
    }
    Ok(())
}

#[test]
fn planner_compares_large_gains_under_the_same_prior() -> Result<()> {
    use naome_protocol::investigation::Selection;

    let archive = Archive::memory()?;
    let mass = 1_000_000_000_000u64;
    let loss = 10_000_000_000_000_000i64;
    let losses = [[0, loss], [loss, 0]];
    let question = put(
        &archive,
        Kind::Question,
        "choice",
        "test",
        json!({"objective":"loss","loss_unit":"points","losses":losses,"prior_masses":[mass,mass]}),
        vec![],
    )?;
    let plan = |weight, cost| {
        put(
            &archive,
            Kind::Plan,
            "choice",
            "test",
            json!({"action_type":"observation","objective":"loss","costs":{"samples":1},
               "observation_model":{"losses":losses,"joint_masses":[[weight,0],[0,weight]],
               "loss_unit":"points","acquisition_cost":cost}}),
            vec![link("question", question)],
        )
    };
    let lower = plan(2 * mass, 1)?;
    let higher = plan(mass, 0)?;
    let snapshot = archive.snapshot("options", Default::default())?;
    let result = archive.select(
        &snapshot,
        &Selection {
            question,
            proposals: [lower, higher].into(),
            ceilings: [("samples".into(), 1)].into(),
            objective: "loss".into(),
            loss_unit: "points".into(),
        },
    )?;
    let after = archive.snapshot("choice", [snapshot.id()?].into())?;
    assert_eq!(
        archive.read(&after, result, "read")?.one("selected")?,
        higher
    );
    Ok(())
}

#[test]
fn scaled_probability_tables_preserve_plan_choice_and_question_history() -> Result<()> {
    use naome_protocol::investigation::Selection;
    let archive = Archive::memory()?;
    let losses = [[0, 10, 7], [10, 0, 7]];
    let question = put(
        &archive,
        Kind::Question,
        "optics",
        "inspection",
        json!({"objective":"decision loss","loss_unit":"points","losses": losses, "prior_masses":[4,4,0]}),
        vec![],
    )?;
    let plan = |weights: [[u64; 3]; 2], cost| {
        put(
            &archive,
            Kind::Plan,
            "optics",
            "inspection",
            json!({"action_type":"observation","objective":"decision loss","costs":{"samples":1},
                "observation_model":{"losses":losses,"joint_masses":weights,
                    "loss_unit":"points","acquisition_cost":cost}}),
            vec![link("question", question)],
        )
    };
    let noisy = plan([[3, 1, 0], [1, 3, 0]], 1)?;
    let scaled = plan([[6, 2, 0], [2, 6, 0]], 1)?;
    let precise = plan([[4, 0, 0], [0, 4, 0]], 4)?;
    let different = plan([[3, 1, 0], [0, 3, 1]], 0)?;
    let snapshot = archive.snapshot("plans", Default::default())?;
    let mut decisions = Vec::new();
    for (proposals, expected) in [
        (vec![noisy, precise, different], Some(noisy)),
        (vec![scaled, precise, different], Some(scaled)),
        (vec![noisy, scaled], Some(noisy.min(scaled))),
        (vec![different], None),
    ] {
        let selection = archive.select(
            &snapshot,
            &Selection {
                question,
                proposals: proposals.into_iter().collect(),
                ceilings: [("samples".into(), 1)].into(),
                objective: "decision loss".into(),
                loss_unit: "points".into(),
            },
        )?;
        decisions.push((selection, expected));
    }
    let head = archive.snapshot("selections", [snapshot.id()?].into())?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&archive.export(&head, "read")?)?;
    for db in [&archive, &peer] {
        let view = db.question_view(&db.head(head.id()?)?, question, 1000)?;
        assert!(!view.limited_coverage);
        for &(id, expected) in &decisions {
            let entry = view
                .records
                .iter()
                .find(|r| r.id == id)
                .expect("visible selection");
            assert_eq!(entry.kind, Kind::Selection);
            let status = if expected.is_some() {
                "selected"
            } else {
                "abstained"
            };
            assert_eq!(entry.selection_status.as_deref(), Some(status));
            assert_eq!(
                entry
                    .links
                    .iter()
                    .find(|e| e.role == "selected")
                    .map(|e| e.target),
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn survey_gain_uses_the_unit_of_the_registered_losses() -> Result<()> {
    use naome_protocol::investigation::Selection;

    let db = Archive::memory()?;
    let record =
        |kind, fields, links| put(&db, kind, "marsh habitat", "field survey", fields, links);
    let losses = [[0, 10], [10, 0]];
    let question = record(
        Kind::Question,
        json!({"losses":losses,"prior_masses":[1,1],
        "objective":"habitat loss","loss_unit":"hectare-days"}),
        vec![],
    )?;
    for (plan_unit, requested_unit, cost, selected) in [
        ("hectare-days", "hectare-days", 1, true),
        ("EUR", "hectare-days", 1, false),
        ("EUR", "EUR", 1, false),
        ("hectare-days", "EUR", 1, false),
        ("hectare-days", "hectare-days", 6, false),
    ] {
        let plan = record(
            Kind::Plan,
            json!({"action_type":"observation","objective":"habitat loss",
            "costs":{"surveys":1},"observation_model":{"losses":losses,"joint_masses":[[1,0],[0,1]],
            "loss_unit":plan_unit,"acquisition_cost":cost}}),
            vec![link("question", question)],
        )?;
        let head = db.snapshot("proposed survey", Default::default())?;
        let selection = db.select(
            &head,
            &Selection {
                question,
                proposals: [plan].into(),
                ceilings: [("surveys".into(), 1)].into(),
                objective: "habitat loss".into(),
                loss_unit: requested_unit.into(),
            },
        );
        if requested_unit != "hectare-days" {
            assert_eq!(
                selection.unwrap_err().downcast_ref(),
                Some(&naome_protocol::investigation::SelectionRequestMismatch::LossUnit)
            );
            continue;
        }
        let id = selection?;
        let result = db.read(&db.snapshot("selection", [head.id()?].into())?, id, "read")?;
        assert_eq!(result.roles("selected").next(), selected.then_some(plan));
        assert_eq!(
            result.fields["status"],
            if selected { "selected" } else { "abstained" }
        );
        let score = &result.fields["proposal_outcomes"][0];
        if plan_unit == "hectare-days" && plan_unit == requested_unit {
            assert_eq!(score["outcome"], "scored");
            assert_eq!(score["denominator"], "2");
            assert_eq!(score["gain_numerator"], if selected { "8" } else { "-2" });
        } else {
            assert_eq!(
                score,
                &json!({"outcome":"ineligible","reason":"loss_unit_mismatch"})
            );
        }
    }
    Ok(())
}

#[test]
fn proposal_scores_require_canonical_integers_and_a_positive_denominator() {
    use naome_protocol::investigation::ProposalOutcome;
    for (numerator, denominator) in [
        ("00", "1"),
        ("-0", "1"),
        ("1", "+2"),
        ("1", "0"),
        ("1", "-2"),
    ] {
        assert!(
            serde_json::from_value::<ProposalOutcome>(json!({
                "outcome":"scored", "gain_numerator":numerator, "denominator":denominator
            }))
            .is_err()
        );
    }
}
