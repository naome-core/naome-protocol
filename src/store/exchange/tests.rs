use super::{Bundle, decode_packet_hex};
use anyhow::Result;

#[test]
fn inventory_walk_and_member_paths_agree_on_page_boundaries() -> Result<()> {
    use super::{Manifest, Pages, inventory::Page, member};
    use crate::wire::Id;

    let mut keys: Vec<_> = (0..33u8).map(|i| Id::blob(&[i])).collect();
    keys.sort();
    let check = |members: &[Id], depth: usize, valid: bool| -> Result<()> {
        let mut pages = Pages::new();
        let mut page = Page::Leaf(members.iter().map(|id| (id.to_string(), *id)).collect());
        let first = members[0].to_string();
        let mut root = Id::blob(&serde_json::to_vec(&page)?);
        for _ in 0..depth {
            pages.insert(root, page);
            page = Page::Branch(vec![(first.clone(), root)]);
            root = Id::blob(&serde_json::to_vec(&page)?);
        }
        pages.insert(root, page);
        let manifest = Manifest {
            inventory: root,
            count: members.len() as u64,
            source: "test".into(),
            parents: Default::default(),
            custody: Id::blob(b"custody"),
        };
        let load = |id| Ok(pages[&id].clone());
        assert_eq!(manifest.walk(load, |_| Ok(())).is_ok(), valid);
        let found = member::path(root, &first, load);
        assert_eq!(found.is_ok(), valid);
        if valid {
            assert_eq!(found?, members[0]);
        }
        Ok(())
    };
    check(&keys[..32], 32, true)?;
    check(&keys[..32], 33, false)?;
    check(&keys, 0, false)?;
    check(&[keys[0], keys[0]], 1, false)?;
    check(&[keys[1], keys[0]], 1, false)
}

#[test]
fn import_limit_counts_trailing_whitespace_and_rejects_truncated_json() -> Result<()> {
    let input = include_bytes!("../../../spec/examples/exchange.json");
    let limit = input.len() as u64;
    let parsed = Bundle::read_bounded(&input[..], limit)?;
    assert_eq!(parsed.head, parsed.snapshot.id()?);

    let mut oversized = input.to_vec();
    oversized.push(b' ');
    let err = Bundle::read_bounded(&oversized[..], limit).unwrap_err();
    assert_eq!(err.to_string(), "exchange byte limit");

    let complete = input.iter().rposition(|byte| *byte == b'}').unwrap();
    assert!(Bundle::read_bounded(&input[..complete], limit).is_err());
    Ok(())
}

#[test]
fn packet_hex_matches_the_standard_decoder_and_reuses_the_output() {
    let mut buffer = Vec::new();
    for encoded in [
        "0012abCD ef",
        "0123456789aAbBcCdDeEfF",
        "a",
        "41é",
        "aZ",
        "",
        "ff",
        "00",
    ] {
        let expected = hex::decode(encoded);
        let actual = decode_packet_hex(encoded, &mut buffer);
        assert_eq!(actual.map(|()| buffer.clone()), expected, "{encoded:?}");
    }
}

#[test]
fn bundle_membership_requires_exact_ordered_packets() -> Result<()> {
    let mut bundle = Bundle::read(&include_bytes!("../../../spec/examples/exchange.json")[..])?;
    bundle.packets.reverse();
    assert!(bundle.verify_inventory().is_err());
    bundle.packets.reverse();
    let omitted = bundle.packets.pop().unwrap();
    bundle.omitted.insert(omitted.id);
    bundle.verify_inventory()?;
    bundle.omitted.remove(&omitted.id);
    bundle
        .omitted
        .insert(crate::wire::Id::blob(b"outside this inventory"));
    assert!(bundle.verify_inventory().is_err());
    bundle.omitted.clear();
    bundle.packets.push(omitted);
    bundle.packets[1].id = bundle.packets[0].id;
    assert!(bundle.verify_inventory().is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn both_offline_writers_share_the_callers_custody_view() -> Result<()> {
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.sqlite");
    let reader = Archive::open(&path)?;
    reader.db.pragma_update(None, "journal_mode", "WAL")?;
    let writer = Archive::open(&path)?;
    let payload = reader.blob(b"research observation", Id::blob(PUBLIC))?.id;
    let snapshot = reader.snapshot("custody view", Default::default())?;

    reader.with_read_view(|| {
        reader.resolve(&snapshot, payload, "read")?;
        writer.withdraw(payload)?;
        let page = reader.export(&snapshot, "read")?;
        assert!(page.packets.iter().any(|packet| packet.id == payload));
        let mut stream = Vec::new();
        reader.export_stream(&snapshot, "read", &mut stream)?;
        let mut recipient = Archive::memory()?;
        recipient.import_trusted_stream(stream.as_slice())?;
        assert_eq!(
            recipient.resolve(&snapshot, payload, "read")?,
            b"research observation"
        );
        Ok(())
    })?;
    assert!(reader.export(&snapshot, "read")?.omitted.contains(&payload));
    Ok(())
}

#[test]
fn stream_budget_commits_the_complete_input_or_nothing() -> Result<()> {
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let source = Archive::memory()?;
    let reading = source.blob(b"reading at noon", Id::blob(PUBLIC))?.id;
    let snapshot = source.snapshot("wire budget", Default::default())?;
    let mut stream = Vec::new();
    source.export_stream(&snapshot, "read", &mut stream)?;
    let mut receiver = Archive::memory()?;
    let maximum = stream.len() as u64;
    assert!(
        receiver
            .import_trusted_stream_with_limit(stream.as_slice(), maximum - 1)
            .is_err()
    );
    assert!(receiver.raw(reading)?.is_none());
    assert!(receiver.head(snapshot.id()?).is_err());
    assert_eq!(
        receiver.import_trusted_stream_with_limit(stream.as_slice(), maximum)?,
        snapshot.id()?
    );
    assert_eq!(
        receiver.resolve_head(snapshot.id()?, reading, "read")?,
        b"reading at noon"
    );
    Ok(())
}

#[test]
fn acknowledged_ranges_resume_after_reopen_and_retry_without_advancing_twice() -> Result<()> {
    use super::ExchangePage;
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::Archive,
        wire::Id,
    };
    let origin = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut readings = Vec::new();
    for ordinal in 0..75u32 {
        let access = if ordinal == 1 {
            Id::blob(READ_ONLY)
        } else {
            public
        };
        readings.push(origin.blob(&ordinal.to_be_bytes(), access)?.id);
    }
    let snapshot = origin.snapshot("paged read", Default::default())?;
    let head = snapshot.id()?;
    let withheld = readings[7];
    origin.withdraw(withheld)?;
    let fetch = |after| -> Result<ExchangePage> {
        let encoded = serde_json::to_vec(&origin.export_exchange_page(head, after, 6)?)?;
        ExchangePage::read(encoded.as_slice())
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receiver.sqlite");
    let first = fetch(None)?;
    assert_eq!(
        serde_json::to_value(&first)?["format"],
        "naome-inventory-page"
    );
    let next = fetch(first.progress().continuation)?;
    let mut receiver = Archive::open(&path)?;
    assert!(
        receiver
            .import_pinned_exchange_page(Id::blob(b"other snapshot"), &first)
            .is_err()
    );

    assert!(receiver.import_pinned_exchange_page(head, &next).is_err());
    assert!(receiver.head(head).is_err());
    let initial = receiver.import_pinned_exchange_page(head, &first)?;
    assert_eq!(initial.continuation, first.progress().continuation);
    let status = Archive::open_for_read(&path)?
        .exchange_import_status(head)?
        .unwrap();

    assert_eq!(initial.checkpoint.as_ref(), Some(&status));
    assert_eq!(status.cursor, initial.continuation);
    assert_eq!(status.examined, 6);
    assert_eq!(status.supplied, initial.packets as u64);
    assert!(!status.complete);
    assert!(
        readings
            .iter()
            .all(|id| receiver.raw(*id).unwrap().is_none())
    );
    assert!(receiver.head(head).is_err());
    assert!(receiver.backlink_index(head)?.is_none());
    drop(receiver);
    let mut receiver = Archive::open(&path)?;
    let local = receiver.snapshot("local research", Default::default())?;
    assert!(readings.iter().all(|id| !local.objects.contains(id)));
    let mut progress = receiver.import_pinned_exchange_page(head, &next)?;
    assert_eq!(
        receiver
            .import_pinned_exchange_page(head, &first)?
            .continuation,
        progress.continuation
    );
    while !progress.complete {
        assert!(receiver.head(head).is_err());
        progress = receiver.import_pinned_exchange_page(head, &fetch(progress.continuation)?)?;
    }
    assert!(receiver.import_pinned_exchange_page(head, &next)?.complete);
    assert!(progress.continuation.is_none());
    let status = receiver.exchange_import_status(head)?.unwrap();
    assert!(status.complete);
    assert_eq!(status.examined, snapshot.objects.len() as u64);
    assert_eq!(status.supplied, status.examined - 1);
    assert_eq!(status.omitted, 1);
    assert_eq!(progress.checkpoint.as_ref(), Some(&status));
    assert_eq!(
        receiver
            .import_pinned_exchange_page(head, &first)?
            .checkpoint,
        Some(status)
    );
    assert!(receiver.backlink_index(head)?.unwrap().complete);
    assert_eq!(receiver.head(head)?.objects, snapshot.objects);
    assert!(receiver.resolve_head(head, readings[1], "train").is_err());
    let mut relay = Archive::memory()?;
    let forwarded = receiver.export_exchange_page(head, None, 6)?;
    assert_eq!(
        relay
            .import_pinned_exchange_page(head, &forwarded)?
            .continuation,
        first.progress().continuation
    );
    for (ordinal, id) in readings.into_iter().enumerate() {
        if id == withheld {
            assert!(receiver.resolve_head(head, id, "read").is_err());
        } else {
            assert_eq!(
                receiver.resolve_head(head, id, "read")?,
                (ordinal as u32).to_be_bytes()
            );
        }
    }
    Ok(())
}

#[test]
fn verified_exchange_with_an_omitted_record_keeps_backlink_coverage_open() -> Result<()> {
    use crate::{
        profile::{Document, Kind, PUBLIC, link},
        store::Archive,
        wire::Id,
    };
    use serde_json::json;

    let sender = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let question = sender.document(
        &Document::new(Kind::Question, "example", "scope", json!({}), vec![])?,
        public,
    )?;
    let plan = sender.document(
        &Document::new(
            Kind::Plan,
            "example",
            "scope",
            json!({}),
            vec![link("question", question)],
        )?,
        public,
    )?;
    sender.document(
        &Document::new(Kind::Question, "independent", "scope", json!({}), vec![])?,
        public,
    )?;
    let head = sender.snapshot_id("notebook", Default::default())?;
    // Model a sender whose inventory is pinned but whose record bytes are unavailable.
    sender.db.execute(
        "UPDATE objects SET data=NULL WHERE id=?",
        [plan.to_string()],
    )?;

    let mut receiver = Archive::memory()?;
    let page = sender.export_exchange_page(head, None, 64)?;
    assert!(receiver.import_pinned_exchange_page(head, &page)?.complete);
    assert!(!receiver.backlink_index(head)?.unwrap().complete);
    let limited = receiver.question_at(Some(head), question, 1)?;
    assert!(limited.unscanned_records_from.is_some());
    assert!(
        limited
            .coverage_reasons
            .contains(&crate::evaluation::QuestionCoverageReason::RecordBudget)
    );
    let view = receiver.question_at(Some(head), question, 2)?;
    assert!(view.limited_coverage);
    assert_eq!(
        view.coverage_reasons,
        [crate::evaluation::QuestionCoverageReason::UnavailableRecord].into()
    );
    assert!(receiver.read_head(head, plan, "read").is_err());
    Ok(())
}

#[test]
fn custody_witness_distinguishes_read_only_and_public_evidence() -> Result<()> {
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::{Archive, custody::tree::Tree},
        wire::Id,
    };
    let archive = Archive::memory()?;
    let read_only = Id::blob(READ_ONLY);
    let reading = archive.blob(b"permitted for reading", read_only)?.id;
    let snapshot =
        archive.selected_snapshot("access check", Default::default(), [reading].into())?;
    let descriptor = archive.custody_head(snapshot.id()?)?;
    let mut tree = Tree::new(&archive.db);
    super::page::verify_access(&descriptor, reading, read_only, |id| tree.read(id))?;
    assert!(
        super::page::verify_access(&descriptor, reading, Id::blob(PUBLIC), |id| tree.read(id))
            .is_err()
    );
    Ok(())
}

#[test]
fn import_preserves_available_history_after_skipping_an_unavailable_witness() -> Result<()> {
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let origin = Archive::memory()?;
    let remote = Archive::memory()?;
    let access = Id::blob(PUBLIC);
    for sample in 0u8..40 {
        origin.blob(&[0, sample], access)?;
        remote.blob(&[1, sample], access)?;
    }
    let local = origin.snapshot("available historical inventory", Default::default())?;
    let local_id = local.id()?;
    let mut unavailable = None;
    for attempt in 0..256 {
        let candidate =
            remote.snapshot(&format!("remote history {attempt}"), Default::default())?;
        if candidate.id()? < local_id {
            unavailable = Some(candidate);
            break;
        }
    }
    let unavailable = unavailable.expect("a remote manifest sorts before the local manifest");
    let unavailable_id = unavailable.id()?;
    assert_eq!(
        origin.blob(&local.manifest().bytes()?, access)?.id,
        local_id
    );
    assert_eq!(
        origin.blob(&unavailable.manifest().bytes()?, access)?.id,
        unavailable_id
    );
    let current = origin.selected_snapshot(
        "current inventory",
        Default::default(),
        [unavailable_id, local_id].into(),
    )?;
    let head = current.id()?;

    let mut paged = Archive::memory()?;
    let page = origin.export_exchange_page(head, None, 32)?;
    let done = paged.import_pinned_exchange_page(head, &page)?;
    assert!(done.complete);
    assert_eq!(
        paged.import_pinned_exchange_page(head, &page)?.checkpoint,
        done.checkpoint
    );

    let mut bundled = Archive::memory()?;
    assert_eq!(
        bundled.import_trusted_bundle(&origin.export(&current, "read")?)?,
        head
    );
    let mut streamed = Archive::memory()?;
    let mut bytes = Vec::new();
    origin.export_stream_head(head, "read", &mut bytes)?;
    assert_eq!(streamed.import_trusted_stream(bytes.as_slice())?, head);

    for recipient in [paged, bundled, streamed] {
        let imported = recipient.head(head)?;
        assert_eq!(
            recipient.linked_snapshot(&imported, local_id)?.id()?,
            local_id
        );
        assert!(
            recipient
                .linked_snapshot(&imported, unavailable_id)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn disclosed_historical_inventory_is_reachable_in_each_read_exchange() -> Result<()> {
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let origin = Archive::memory()?;
    for sample in 0u32..40 {
        origin.blob(&sample.to_le_bytes(), Id::blob(PUBLIC))?;
    }
    let historical = origin.snapshot("instrument history", Default::default())?;
    let horizon = origin.deposit_manifest(&historical)?;
    let disclosure =
        origin.selected_snapshot("receipt inputs", Default::default(), [horizon].into())?;
    let head = disclosure.id()?;
    for mode in ["bundle", "stream", "pages"] {
        let mut receiver = Archive::memory()?;
        match mode {
            "bundle" => {
                receiver.import_trusted_bundle(&origin.export(&disclosure, "read")?)?;
            }
            "stream" => {
                let mut wire = Vec::new();
                origin.export_stream_head(head, "read", &mut wire)?;
                receiver.import_trusted_stream(wire.as_slice())?;
            }
            _ => {
                let mut cursor = None;
                loop {
                    let page = origin.export_exchange_page(head, cursor, 1)?;
                    let ack = receiver.import_pinned_exchange_page(head, &page)?;
                    if ack.complete {
                        break;
                    }
                    cursor = ack.continuation;
                }
            }
        }
        assert_eq!(
            receiver.resolve_head(head, horizon, "read")?,
            historical.bytes()?
        );
        let (members, _) = historical.manifest().read(&receiver.db)?;
        assert_eq!(members, historical.objects);
    }
    Ok(())
}

#[test]
fn a_witness_needs_a_verified_inventory_before_commit() -> Result<()> {
    use super::{Archive, Witnesses, inventory::Page};
    use crate::wire::Id;
    let mut receiver = Archive::memory()?;
    let count = |archive: &Archive| {
        archive
            .db
            .query_row("SELECT count(*) FROM custody_pages", [], |r| {
                r.get::<_, i64>(0)
            })
    };
    let before = count(&receiver)?;
    {
        let tx = receiver.db.transaction()?;
        let pending = Witnesses::begin(&tx)?;
        let page = Page::Leaf(Vec::new());
        pending.install(Id::blob(&serde_json::to_vec(&page)?), &page)?;
        assert!(pending.finish().is_err());
    }
    assert_eq!(count(&receiver)?, before);
    Ok(())
}

#[test]
fn pending_imports_share_bytes_and_respect_intervening_admission_and_withdrawal() -> Result<()> {
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::Archive,
        wire::Id,
    };
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut payloads = std::collections::BTreeMap::new();
    for n in 0..10u8 {
        let bytes = vec![n; 24];
        payloads.insert(source.blob(&bytes, public)?.id, bytes);
    }
    let (&payload, bytes) = payloads.first_key_value().unwrap();
    let first = source.snapshot("first transfer", Default::default())?;
    let second = source.snapshot("second transfer", Default::default())?;
    let heads = [first.id()?, second.id()?];
    let limit = first.objects.len() - 1;
    let mut receiver = Archive::memory()?;
    let mut pages = Vec::new();
    for head in heads {
        let start = source.export_exchange_page(head, None, limit)?;
        let progress = receiver.import_pinned_exchange_page(head, &start)?;
        assert!(!progress.complete);
        assert!(receiver.raw(payload)?.is_none());
        pages.push((
            start,
            source.export_exchange_page(head, progress.continuation, limit)?,
        ));
    }
    let copies: i64 = receiver.db.query_row(
        "SELECT (SELECT count(*) FROM archive_extent_blocks WHERE id=?1)
              + (SELECT count(*) FROM archive_extents WHERE id=?1 AND inline_data IS NOT NULL)",
        [payload.to_string()],
        |row| row.get(0),
    )?;
    assert_eq!(copies, 1);

    assert_eq!(receiver.blob(bytes, public)?.id, payload);
    assert_eq!(&receiver.resolve_local(payload)?, bytes);
    receiver.withdraw(payload)?;
    for (head, (initial, last)) in heads.into_iter().zip(&pages) {
        assert!(
            !receiver
                .import_pinned_exchange_page(head, initial)?
                .complete
        );
        assert!(receiver.import_pinned_exchange_page(head, last)?.complete);
        assert!(
            receiver
                .import_pinned_exchange_page(head, initial)?
                .complete
        );
        assert!(receiver.resolve_head(head, payload, "read").is_err());
        let status = receiver.exchange_import_status(head)?.unwrap();
        assert_eq!(status.supplied, status.examined);
    }
    let retained: bool = receiver.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM archive_extents WHERE id=?1)
             OR EXISTS(SELECT 1 FROM archive_extent_blocks WHERE id=?1)",
        [payload.to_string()],
        |row| row.get(0),
    )?;
    assert!(!retained);

    {
        let mut conflicted = Archive::memory()?;
        let head = heads[0];
        let export = |after| source.export_exchange_page(head, after, limit);
        let import =
            |archive: &mut Archive, page: &_| archive.import_pinned_exchange_page(head, page);
        let initial = export(None)?;
        let pending = import(&mut conflicted, &initial)?;
        conflicted.blob(bytes, Id::blob(READ_ONLY))?;
        let last = export(pending.continuation)?;
        assert!(import(&mut conflicted, &last)?.complete);
        assert!(import(&mut conflicted, &initial)?.complete);
        let status = conflicted.exchange_import_status(head)?.unwrap();
        assert_eq!(status.omitted, 1);
        assert_eq!(status.supplied, status.examined - 1);
        assert!(conflicted.resolve_head(head, payload, "read").is_err());
        assert_eq!(conflicted.resolve_local(payload)?, *bytes);
        for &other in payloads.keys().filter(|&&id| id != payload) {
            assert_eq!(
                conflicted.resolve_head(head, other, "read")?,
                payloads[&other]
            );
        }
    }
    Ok(())
}

#[test]
fn omitted_blobs_cannot_inherit_a_conflicting_local_acl() -> Result<()> {
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::Archive,
        wire::Id,
    };
    let source = Archive::memory()?;
    let bytes = b"read-only from the publisher, public only in the local archive";
    let payload = source.blob(bytes, Id::blob(READ_ONLY))?.id;
    let historical = source.snapshot("publisher historical snapshot", Default::default())?;
    let historical_id = source.deposit_manifest(&historical)?;
    let cut = source.snapshot("publisher", [historical_id].into())?;
    let head = cut.id()?;
    source.withdraw(payload)?;

    let mut receiver = Archive::memory()?;
    assert_eq!(receiver.blob(bytes, Id::blob(PUBLIC))?.id, payload);
    let local = receiver.snapshot("local", Default::default())?;
    let page = source.export_exchange_page(head, None, 64)?;
    assert!(receiver.import_pinned_exchange_page(head, &page)?.complete);
    assert!(receiver.release(head).is_err());
    assert!(receiver.releases()?.is_empty());
    assert!(receiver.released_member(head, payload).is_err());
    let scoped = receiver.head(head)?;
    assert!(receiver.resolve_head(head, payload, "train").is_err());
    assert!(receiver.resolve(&scoped, payload, "train").is_err());
    assert!(receiver.readable(&scoped, payload).is_err());
    let linked = receiver.linked_snapshot(&scoped, historical_id)?;
    assert!(receiver.resolve(&linked, payload, "train").is_err());
    assert_eq!(receiver.resolve(&local, payload, "train")?, bytes);
    Ok(())
}

#[test]
fn point_grant_restores_only_read_access_after_verified_paged_import() -> Result<()> {
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let source = Archive::memory()?;
    let mut payloads = std::collections::BTreeMap::new();
    for n in 0..160 {
        let bytes = format!("supplemental observation {n}").into_bytes();
        payloads.insert(source.blob(&bytes, Id::blob(PUBLIC))?.id, bytes);
    }
    let head = source.snapshot_id("supplemental point grant", Default::default())?;
    let disclosures: Vec<_> = payloads
        .keys()
        .step_by(16)
        .map(|&id| Ok((id, source.export_member(head, id)?)))
        .collect::<Result<_>>()?;
    for &id in payloads.keys() {
        source.withdraw(id)?;
    }

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("point grant.sqlite");
    let mut receiver = Archive::open(&path)?;
    let page = source.export_exchange_page(head, None, 1024)?;
    assert!(receiver.import_pinned_exchange_page(head, &page)?.complete);
    let (payload, disclosure) = disclosures
        .into_iter()
        .find(|(id, _)| {
            receiver
                .require_exchange_access(head, *id, Id::blob(PUBLIC), false)
                .is_err()
        })
        .expect("a custody leaf omitted from the paged exchange");
    let bytes = &payloads[&payload];
    assert_eq!(receiver.blob(bytes, Id::blob(PUBLIC))?.id, payload);
    assert!(receiver.resolve_head(head, payload, "read").is_err());
    let status = receiver.exchange_import_status(head)?;

    assert_eq!(receiver.import_member(head, &disclosure)?, payload);
    assert_eq!(receiver.import_member(head, &disclosure)?, payload);
    assert_eq!(receiver.exchange_import_status(head)?, status);
    let snapshot = receiver.head(head)?;
    assert_eq!(receiver.resolve(&snapshot, payload, "read")?, *bytes);
    assert!(receiver.resolve(&snapshot, payload, "train").is_err());
    assert_eq!(receiver.inventory_reader(head)?.resolve(payload)?.0, *bytes);
    drop(receiver);
    let receiver = Archive::open_for_read(&path)?;
    assert_eq!(receiver.resolve_head(head, payload, "read")?, *bytes);
    assert!(receiver.resolve_head(head, payload, "train").is_err());
    drop(receiver);

    Ok(())
}

#[test]
fn point_only_bytes_do_not_become_independently_admitted_until_a_full_packet_arrives() -> Result<()>
{
    use crate::{profile::PUBLIC, store::Archive, wire::Id};
    let source = Archive::memory()?;
    let bytes = b"omitted observation with its ACL already authenticated";
    let id = source.blob(bytes, Id::blob(PUBLIC))?.id;
    let head = source.snapshot_id("complete disclosure", Default::default())?;
    let other = source.snapshot_id("separate disclosure", Default::default())?;
    let admission = source.snapshot_id("independent admission", Default::default())?;
    let point = source.export_member(head, id)?;
    let full_page = source.export_exchange_page(admission, None, 64)?;
    source.withdraw(id)?;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("recipient.sqlite");
    let mut receiver = Archive::open(&path)?;
    for cut in [head, other] {
        let page = source.export_exchange_page(cut, None, 64)?;
        assert!(receiver.import_pinned_exchange_page(cut, &page)?.complete);
        receiver.require_exchange_access(cut, id, Id::blob(PUBLIC), false)?;
    }
    assert_eq!(receiver.import_member(head, &point)?, id);
    assert_eq!(receiver.resolve_head(head, id, "read")?, bytes);
    assert!(receiver.resolve_head(head, id, "train").is_err());
    assert!(receiver.resolve_head(other, id, "read").is_err());
    let snapshot = receiver.head(head)?;
    assert!(receiver.resolve(&snapshot, id, "train").is_err());
    assert!(receiver.release(head).is_err());
    assert!(!receiver.has_observed_release(head)?);
    // A release catalog entry alone cannot grant access to a point-only payload.
    receiver
        .db
        .execute("INSERT INTO releases VALUES(?)", [head.to_string()])?;
    assert!(receiver.released_manifest(head).is_err());
    assert!(receiver.released_member(head, id).is_err());
    assert!(
        !receiver
            .snapshot("independent local inventory", Default::default())?
            .objects
            .contains(&id)
    );
    let relayed = serde_json::to_value(receiver.export_exchange_page(head, None, 64)?)?;
    assert!(
        relayed["packets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|packet| packet["id"] != serde_json::json!(id))
    );
    drop(receiver);
    let mut receiver = Archive::open(&path)?;
    assert_eq!(receiver.resolve_head(head, id, "read")?, bytes);
    assert!(receiver.resolve_head(head, id, "train").is_err());

    assert!(
        receiver
            .import_pinned_exchange_page(admission, &full_page)?
            .complete
    );
    assert_eq!(receiver.resolve_head(head, id, "train")?, bytes);
    assert_eq!(receiver.resolve_head(other, id, "read")?, bytes);
    receiver.release(head)?;
    let mut replica = crate::store::sharing::Replica::new(head, receiver.released_manifest(head)?)?;
    while let Some(member) = replica.next_member() {
        replica.accept(member, receiver.released_member(head, member)?)?;
    }
    let replica_store = Archive::memory()?;
    replica.commit(&replica_store)?;
    assert_eq!(replica_store.resolve_head(head, id, "train")?, bytes);
    assert!(
        receiver
            .snapshot("independent local inventory", Default::default())?
            .objects
            .contains(&id)
    );
    Ok(())
}

#[test]
fn a_completed_page_retry_refreshes_prepared_search_gaps() -> Result<()> {
    use crate::{
        profile::PUBLIC,
        search::{SearchInput, SearchOptions},
        store::Archive,
        wire::Id,
    };
    let source = Archive::memory()?;
    let mut receiver = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut records = Vec::new();
    for n in 0..96 {
        let text = format!("retrywitness{n}");
        let capture =
            |archive: &Archive| archive.capture(text.as_bytes(), "text/plain", text.len(), public);
        let id = capture(&source)?;
        assert_eq!(capture(&receiver)?, id);
        records.push((id, text));
    }
    let head = source.snapshot_id("retry witnesses", Default::default())?;
    let mirror = source.snapshot_id("shared retry witnesses", Default::default())?;
    assert_eq!(
        source.custody_head(head)?.tree,
        source.custody_head(mirror)?.tree
    );
    let complete = source.export_exchange_page(head, None, 1024)?;
    for (_, text) in &records {
        source.withdraw(Id::blob(text.as_bytes()))?;
    }
    for cut in [head, mirror] {
        let omitted = source.export_exchange_page(cut, None, 1024)?;
        assert!(
            receiver
                .import_pinned_exchange_page(cut, &omitted)?
                .complete
        );
    }
    let (id, text) = records
        .into_iter()
        .find(|(_, text)| {
            receiver
                .resolve_head(head, Id::blob(text.as_bytes()), "read")
                .is_err()
        })
        .expect("a payload with an omitted access witness");
    let options = SearchOptions::default();
    let status = receiver.exchange_import_status(head)?;
    let mirror_status = receiver.exchange_import_status(mirror)?;
    let query = SearchInput::Text(&text);
    for cut in [head, mirror] {
        let snapshot = receiver.head(cut)?;
        let prepared = receiver.prepare_search(&snapshot, 128, None)?;
        assert!(prepared.index_complete && prepared.limited_coverage);
        assert!(
            receiver
                .search_prepared(&snapshot, query, options, None)?
                .hits
                .iter()
                .all(|hit| hit.id != id)
        );
    }

    assert!(
        receiver
            .import_pinned_exchange_page(head, &complete)?
            .complete
    );
    assert_eq!(receiver.exchange_import_status(head)?, status);
    assert_eq!(receiver.exchange_import_status(mirror)?, mirror_status);
    for cut in [head, mirror] {
        assert_eq!(
            receiver.resolve_head(cut, Id::blob(text.as_bytes()), "read")?,
            text.as_bytes()
        );
        let snapshot = receiver.head(cut)?;
        let prepared = receiver.prepare_search(&snapshot, 128, None)?;
        assert!(prepared.index_complete && !prepared.limited_coverage);
        assert!(
            receiver
                .search_prepared(&snapshot, query, options, None)?
                .hits
                .iter()
                .any(|hit| hit.id == id)
        );
    }
    assert!(
        receiver
            .import_pinned_exchange_page(head, &complete)?
            .complete
    );
    assert_eq!(receiver.exchange_import_status(head)?, status);
    let snapshot = receiver.head(head)?;
    assert!(
        receiver
            .search_prepared(&snapshot, query, options, None)?
            .ranking()
            .unwrap()
            .index_complete
    );
    Ok(())
}

#[test]
fn conflicting_packet_does_not_advance_either_exchange_mode() -> Result<()> {
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::Archive,
        wire::Id,
    };
    let source = Archive::memory()?;
    let bytes = b"access conflict before the first page";
    let key = source.blob(bytes, Id::blob(READ_ONLY))?.id;
    let cut = source.snapshot("source", Default::default())?;
    let head = cut.id()?;
    {
        let mut receiver = Archive::memory()?;
        receiver.blob(bytes, Id::blob(PUBLIC))?;
        let export = |source: &Archive| source.export_exchange_page(head, None, 64);
        let import =
            |receiver: &mut Archive, page: &_| receiver.import_pinned_exchange_page(head, page);
        let page = export(&source)?;
        assert!(import(&mut receiver, &page).is_err());
        assert!(receiver.exchange_import_status(head)?.is_none());
        assert!(receiver.head(head).is_err());
    }
    source.withdraw(key)?;
    let mut receiver = Archive::memory()?;
    receiver.blob(bytes, Id::blob(PUBLIC))?;
    let page = source.export_exchange_page(head, None, 64)?;
    assert!(receiver.import_pinned_exchange_page(head, &page)?.complete);
    assert!(receiver.resolve_head(head, key, "read").is_err());
    Ok(())
}
