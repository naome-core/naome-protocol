use super::*;
use crate::profile::{Kind, link};

use serde_json::json;

fn public() -> Id {
    Id::blob(PUBLIC)
}

#[test]
fn ordered_tree_scans_match_a_sorted_map_across_page_boundaries() -> Result<()> {
    let db = Archive::memory()?;
    let mut tree = Tree::new(&db.db);
    let ids = (0u32..2200)
        .map(|i| Id::blob(&i.to_be_bytes()))
        .collect::<BTreeSet<_>>();
    let entries = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (format!("{}/{id}", i / 1100), *id))
        .collect::<BTreeMap<_, _>>();
    let root = tree.apply(None, entries.clone())?;
    let rows: Vec<_> = entries.iter().collect();
    for pos in [0, 1, 31, 32, 33, 1023, 1024, 1099, 1100, 1101, 2199] {
        let (key, id) = rows[pos];
        let prefix = &key[..2];
        let hi = &rows[(pos + 43).min(rows.len() - 1)].0;
        for limit in [0, 1, 32, 99, 2201] {
            let range = entries
                .iter()
                .filter(|(k, _)| *k >= key && *k < *hi)
                .map(|(_, v)| *v);
            assert!(
                tree.range(root, key, |k| k < hi.as_str(), limit)?
                    .into_iter()
                    .eq(range.take(limit))
            );
            for after in [None, Some(*id)] {
                let expected = entries
                    .iter()
                    .filter(|(k, v)| k.starts_with(prefix) && Some(**v) > after)
                    .map(|(_, v)| *v);
                assert!(
                    tree.prefix_after(root, prefix, after, limit)?
                        .into_iter()
                        .eq(expected.take(limit))
                );
            }
        }
    }
    for probe in entries
        .keys()
        .step_by(13)
        .flat_map(|key| [key.clone(), format!("{key}!")])
        .chain(["", "!", "z"].map(str::to_owned))
    {
        let expected = entries
            .range(..=probe.clone())
            .next_back()
            .map(|(k, v)| (k.clone(), *v));
        assert_eq!(tree.last_at_or_before(root, &probe)?, expected);
        assert_eq!(tree.get(root, &probe)?, entries.get(&probe).copied());
    }
    let empty = tree.apply(None, BTreeMap::new())?;
    assert_eq!(tree.get(empty, "a")?, None);
    assert!(tree.range(empty, "", |_| true, 1)?.is_empty());
    Ok(())
}

#[test]
fn tree_reads_reject_an_invalid_leaf_before_returning_its_first_match() -> Result<()> {
    use tree::Page;
    let db = Archive::memory()?;
    let mut tree = Tree::new(&db.db);
    let save = |page: Page| page.store(&db.db, |_, _| Ok(())).map(|triple| triple.0);
    let id = public();
    // The upper bound is inherited from the grandparent. A sibling after
    // the requested interval is deliberately unavailable.
    for keys in [vec!["a", "z"], vec!["a", "a"], vec!["b"], vec![]] {
        let leaf = save(Page::Leaf(
            keys.into_iter().map(|k| (k.into(), id)).collect(),
        ))?;
        let branch = save(Page::Branch(vec![("a".into(), leaf)]))?;
        let root = save(Page::Branch(vec![("a".into(), branch), ("z".into(), id)]))?;
        assert!(tree.range(root, "a", |k| k < "b", 1).is_err());
        assert!(tree.get(root, "a").is_err());
        assert!(tree.last_at_or_before(root, "a").is_err());
        assert!(crate::store::point::path(root, "a", |p| tree.cached(p)).is_err());
    }
    Ok(())
}

fn specimen(n: u64, kind: Kind, input: Option<(Id, &str)>) -> Item {
    let links = input
        .into_iter()
        .map(|(target, role)| link(role, target))
        .collect();
    let record = Document::new(
        kind,
        "specimen",
        "local-scale-qualification",
        json!({"ordinal":n}),
        links,
    )
    .unwrap()
    .encode(public())
    .unwrap();
    let bytes = record.encode();
    Item {
        member: Member {
            id: Id::record(&bytes),
            access: public(),
            position: None,
            absent: false,
        },
        bytes,
    }
}

#[track_caller]
fn assert_open(review: &Review, reason: ReviewOpenReason) {
    assert_eq!(review.outcome, ReviewOutcome::Open { reason });
}

fn view(heads: &[Id]) -> Federation {
    Federation::new(heads.iter().copied().collect()).unwrap()
}

#[test]
fn exact_coverage_corrections_and_historical_receipts() -> Result<()> {
    let a = Archive::memory()?;
    let raw = Item::blob(b"raw".to_vec(), public());
    let source = raw.member.id;
    let reading = specimen(0, Kind::Occurrence, Some((source, "source-input")));
    let read = reading.member.id;
    let conclusion = specimen(1, Kind::Claim, Some((read, "evidence")));
    let claim = conclusion.member.id;
    let control = specimen(2, Kind::Claim, None);
    let unrelated = control.member.id;
    let base = a
        .custody_append("lab-A", None, &[reading, conclusion, control])?
        .head;
    assert_open(
        &view(&[base]).review(&[(&a, base)], read, 100)?,
        ReviewOpenReason::UnresolvedDependency,
    );
    let closed = a.custody_append("lab-A", Some(base), &[raw])?.head;
    let deps = view(&[closed]).review(&[(&a, closed)], source, 100)?;
    assert_eq!(deps.dependents, BTreeSet::from([read, claim]));
    assert_eq!(deps.outcome, ReviewOutcome::Review);
    let review = |head, target, budget| view(&[head]).corrections(&[(&a, head)], target, budget);
    let missing = review(closed, Id::blob(b"outside"), 100)?;
    assert_open(&missing, ReviewOpenReason::TargetOutsideView);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&missing.receipt()?)?["reason"],
        "target_outside_view"
    );
    let initial = review(closed, claim, 100)?;
    assert_eq!(initial.outcome, ReviewOutcome::Outside);
    let saved = a.custody_save_receipt(&initial)?;
    let notice = specimen(3, Kind::Notice, Some((source, "source-version")));
    let notice_id = notice.member.id;
    let updated = a.custody_append("lab-A", Some(closed), &[notice])?.head;
    let current = review(updated, claim, 100)?;
    assert_eq!(current.notices, BTreeSet::from([notice_id]));
    assert_eq!(current.outcome, ReviewOutcome::Review);
    assert_eq!(
        review(updated, unrelated, 100)?.outcome,
        ReviewOutcome::Outside
    );
    assert_open(
        &review(updated, claim, 1)?,
        ReviewOpenReason::BudgetExhausted,
    );
    assert_eq!(
        review(closed, claim, 100)?.receipt()?,
        a.custody_receipt(saved)?
    );
    assert_open(
        &view(&[closed, updated]).review(&[(&a, updated)], claim, 100)?,
        ReviewOpenReason::MissingPinnedSource,
    );
    a.withdraw(source)?;
    assert_open(
        &review(updated, claim, 100)?,
        ReviewOpenReason::WithdrawnMember,
    );
    assert!(a.custody_resolve(closed, source, "read").is_err());
    assert_eq!(a.custody_receipt(saved)?, initial.receipt()?);
    Ok(())
}

#[test]
fn receiver_admits_verified_batches_preserves_forks_and_rechecks_grants() -> Result<()> {
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let lab = "origin";
    let seed = Item::blob(vec![0; BLOCK], public());
    let raw = seed.member.id;
    let first = a.custody_append(lab, None, &[seed])?.head;
    let child = |n| {
        a.custody_append(
            lab,
            Some(first),
            &[specimen(n, Kind::Claim, Some((raw, "evidence")))],
        )
    };
    let left = child(1)?.head;
    let right = child(2)?.head;
    assert_eq!(
        a.custody_tips(lab, None, 10)?
            .into_iter()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([left, right])
    );
    b.merge(&[(&a, left), (&a, right)], Default::default())?;
    b.merge_head(&a, left)?;
    assert!(b.custody_tips(lab, None, 10)?.is_empty());
    assert_eq!(
        view(&[left, right])
            .review(&[(&b, left), (&b, right)], raw, 100)?
            .dependents
            .len(),
        2
    );
    a.withdraw(raw)?;
    assert!(!b.merge(&[(&a, right)], Default::default())?[0].complete);
    // The independent archive retains its own custody state.
    assert_eq!(b.custody_resolve(right, raw, "read")?.len(), BLOCK);
    Ok(())
}

#[test]
fn raw_ranges_restrictions_and_failed_admissions() -> Result<()> {
    let a = Archive::memory()?;
    let stream = Id::blob(b"scope");
    let mut blocks = Vec::new();
    for (block, data) in [vec![4; BLOCK], vec![9; 17]].into_iter().enumerate() {
        let mut item = Item::blob(data, public());
        item.member.position = Some(Position {
            stream,
            block: block as u64,
        });
        blocks.push(item);
    }
    let id = blocks[0].member.id;
    blocks.push(Item::blob(b"scope".to_vec(), public()));
    let head = a.custody_append("a", None, &blocks)?.head;
    assert_eq!(
        a.custody_range(head, stream, BLOCK as u64 - 2, 5)?,
        [4, 4, 9, 9, 9]
    );
    assert!(a.custody_range(head, stream, BLOCK as u64, 18).is_err());
    assert!(a.custody_resolve(head, id, "audit").is_err());
    let mut invalid = Item::blob(b"complete".to_vec(), public());
    invalid.bytes.pop();
    assert!(
        a.custody_append(
            "a",
            Some(head),
            &[Item::blob(b"prefix".to_vec(), public()), invalid]
        )
        .is_err()
    );
    assert!(a.raw(Id::blob(b"prefix"))?.is_none());
    let hidden = Item::blob(br#"{"purposes":[],"version":1}"#.to_vec(), public());
    let denied = Item::blob(b"private".to_vec(), hidden.member.id);
    let restricted = a.custody_append("a", Some(head), &[hidden, denied])?.head;
    assert!(!Archive::memory()?.merge(&[(&a, restricted)], Default::default())?[0].complete);
    assert_open(
        &view(&[restricted]).review(&[(&a, restricted)], id, 50)?,
        ReviewOpenReason::IncompleteCoverage,
    );
    let root = a.custody_head(head)?.tree;
    a.db.execute("DELETE FROM custody_pages WHERE id=?", [root.to_string()])?;
    assert_open(
        &view(&[head]).review(&[(&a, head)], id, 50)?,
        ReviewOpenReason::InventoryUnavailable,
    );
    Ok(())
}

#[test]
fn submitted_byte_budget_is_identical_at_genesis_and_on_a_child() -> Result<()> {
    let archive = Archive::memory()?;
    let half = BATCH_BYTES / 2;
    let inputs = [
        Item::blob(vec![1; half], public()),
        Item::blob(vec![2; half], public()),
    ];
    let genesis = archive.custody_append("batch limit", None, &inputs)?.head;
    let child = archive
        .custody_append("batch limit", Some(genesis), &inputs)?
        .head;
    for head in [genesis, child] {
        for input in &inputs {
            assert_eq!(
                archive.custody_resolve(head, input.member.id, "read")?,
                input.bytes
            );
        }
    }
    let outside = [
        Item::blob(vec![1; half], public()),
        Item::blob(vec![2; half + 1], public()),
    ];
    for parent in [None, Some(genesis)] {
        let error = archive
            .custody_append("batch limit", parent, &outside)
            .err()
            .unwrap();
        assert_eq!(
            error.downcast_ref(),
            Some(&crate::store::ArchiveError::CustodyBatchByteLimit)
        );
    }
    Ok(())
}

/// Successive small commits force repeated changes to formerly shared upper pages.
fn history_sample(archive: &Archive, commits: usize) -> Result<serde_json::Value> {
    let mut parent = None;
    let mut checkpoints = Vec::new();
    let mut io = PageIo::default();
    for step in 0..commits {
        let items: Vec<_> = (0..8)
            .map(|i| specimen((8 * step + i) as u64, Kind::Occurrence, None))
            .collect();
        let admission = archive.custody_append("history-lab", parent, &items)?;
        io += admission.io;
        parent = Some(admission.head);
        if step % 64 == 0 || step + 1 == commits {
            checkpoints.push((admission.head, items[0].member.id, items[0].bytes.clone()));
        }
    }
    if commits == 512 {
        // The independent writer starts with the research profile and the public read grant.
        assert_eq!(
            parent.unwrap().to_string(),
            "1:1:05b23ca5eb0d8265146993a5ede5c8d5568de8679c23ffc1909f79b057372eb9"
        );
        assert_eq!(io.backing_reads, io.reads);
    }
    for (index, (head, member, bytes)) in checkpoints.iter().enumerate() {
        assert_eq!(archive.custody_resolve(*head, *member, "read")?, *bytes);
        if let Some((_, later, _)) = checkpoints.get(index + 1) {
            assert!(archive.custody_resolve(*head, *later, "read").is_err());
        }
    }
    Ok(
        json!({"head":parent,"commits":commits,"records":commits * 8,
              "checked_heads":checkpoints.len(),"io":io}),
    )
}

// The published driver runs each phase in a new process to measure whole-process RSS.
#[test]
#[ignore = "run with tools/scale/qualify.py"]
fn qualification_sample() -> Result<()> {
    use std::{env, fs, path::PathBuf, time::Instant};
    let directory = PathBuf::from(env::var("NAOME_SAMPLE_DIR")?);
    let n: usize = env::var("NAOME_SAMPLE_SIZE")?.parse()?;
    let phase = env::var("NAOME_SAMPLE_PHASE")?;
    let path = directory.join("lab.nao");
    let a = Archive::open(&path)?;
    let started = Instant::now();
    let before = fs::metadata(&path)?.len();
    let tip_file = directory.join("tip");
    let result = match phase.as_str() {
        "mixed" => mixed_bursts(&directory)?,
        "history" => history_sample(&a, n)?,
        "inventory" => {
            let tx = a.db.unchecked_transaction()?;
            let mut tree = Tree::new(&a.db);
            let mut root = None;
            for chunk in (0..n).step_by(256) {
                let changes = (chunk..(chunk + 256).min(n))
                    .map(|i| {
                        let mut digest = [0_u8; 32];
                        digest[24..].copy_from_slice(&(i as u64).to_be_bytes());
                        let id = Id::from_blob_digest(digest);
                        (object(id), id)
                    })
                    .collect();
                root = Some(tree.apply(root, changes)?);
            }
            let root = root.unwrap();
            let initial_io = tree.io;
            let key = Id::from_blob_digest([255; 32]);
            let mut check = Tree::new(&a.db);
            assert!(check.get(root, &object(key))?.is_none());
            let height = check.io.reads;
            let mut delta = Tree::new(&a.db);
            let next = delta.apply(Some(root), BTreeMap::from([(object(key), key)]))?;
            assert!(delta.io.reads <= height && delta.io.writes <= 2 * height + 1);
            assert_eq!(check.get(next, &object(key))?, Some(key));
            assert_eq!(check.get(root, &object(key))?, None);
            tx.commit()?;
            json!({"height":height,"initial_io":initial_io,"delta_io":delta.io,"root":next})
        }
        "first" => {
            let mut parent = None;
            let mut io = PageIo::default();
            let mut payload = 0;
            for start in (0..n).step_by(MEMBERS) {
                let items: Vec<_> = (start..(start + MEMBERS).min(n))
                    .map(|i| specimen(i as u64, Kind::Occurrence, None))
                    .collect();
                payload += items.iter().map(|v| v.bytes.len()).sum::<usize>();
                let receipt = a.custody_append("independent-lab", parent, &items)?;
                io += receipt.io;
                parent = Some(receipt.head);
            }
            let head = parent.unwrap();
            fs::write(tip_file, head.to_string())?;
            json!({"head":head,"payload_bytes":payload,"io":io})
        }
        "point" => {
            let head: Id = fs::read_to_string(&tip_file)?.parse()?;
            let id: Id = scalar(
                &a.db,
                "SELECT min(id) FROM objects WHERE id LIKE '1:0:%'",
                [],
            )?;
            let cut = directory.join("point.nao");
            a.extract(
                head,
                &cut,
                &crate::store::Selection::Points([id].into()),
                Default::default(),
            )?;
            let b = Archive::open_for_read(&cut)?;
            assert_eq!(
                b.read_head(head, id, "read")?,
                a.read_head(head, id, "read")?
            );
            assert!(b.head(head).is_err());
            json!({"head":head,"member":id,"payload_bytes":a.size(id)?,
                "archive_bytes":fs::metadata(&path)?.len(),"point_bytes":fs::metadata(&cut)?.len()})
        }
        "merge" => {
            let head: Id = fs::read_to_string(tip_file)?.parse()?;
            let b = Archive::open(directory.join("receiver.nao"))?;
            b.merge_head(&a, head)?;
            assert_eq!(b.head(head)?, a.head(head)?);
            json!({"members":b.head(head)?.objects.len(),"head":head})
        }
        "append" => {
            let base: Id = fs::read_to_string(&tip_file)?.parse()?;
            let first = specimen(0, Kind::Occurrence, None);
            let next = specimen(u64::MAX, Kind::Claim, Some((first.member.id, "evidence")));
            let target = next.member.id;
            let bytes = next.bytes.clone();
            let receipt = a.custody_append("independent-lab", Some(base), &[next])?;
            assert!(a.custody_resolve(base, target, "read").is_err());
            let (data, read_io) = a.custody_resolve_counted(receipt.head, target, "read")?;
            assert_eq!(data, bytes);
            let report =
                view(&[receipt.head]).review(&[(&a, receipt.head)], first.member.id, 100)?;
            assert_eq!(report.dependents, BTreeSet::from([target]));
            fs::write(tip_file, receipt.head.to_string())?;
            json!({"payload_bytes":bytes.len(),"admit":receipt,"member_io":read_io,"reverse_io":report.io,
                   "receipt_bytes":report.receipt()?.len()})
        }
        _ => anyhow::bail!("unknown qualification phase"),
    };
    println!(
        "SAMPLE {}",
        json!({"phase":phase,"size":n,"elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
        "database_growth":fs::metadata(path)?.len()-before,"result":result})
    );
    Ok(())
}

#[test]
fn federation_charges_withdrawals_and_traversal_to_the_same_review() -> Result<()> {
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let target = Item::blob(b"retained observation".to_vec(), public());
    let id = target.member.id;
    let first = a.custody_append("first", None, &[target])?.head;
    let second = b
        .custody_append("second", None, &[specimen(2, Kind::Claim, None)])?
        .head;
    for archive in [&a, &b] {
        let unrelated = archive.blob(b"retired observation", public())?.id;
        archive.withdraw(unrelated)?;
    }
    let federation = view(&[first, second]);
    let stores = [(&a, first), (&b, second)];
    // Two withdrawal checks, two target probes and one traversal step per head.
    // A correction search also follows the access edge and visits the grant in both heads.
    for (corrections, required) in [(false, 6), (true, 9)] {
        let run = |budget| {
            if corrections {
                federation.corrections(&stores, id, budget)
            } else {
                federation.review(&stores, id, budget)
            }
        };
        assert_open(&run(required - 1)?, ReviewOpenReason::BudgetExhausted);
        assert_eq!(run(required)?.outcome, ReviewOutcome::Outside);
    }
    Ok(())
}

#[test]
fn federation_closes_a_remote_premise_only_when_its_source_is_present() -> Result<()> {
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let raw = Item::blob(b"independent calibration".to_vec(), public());
    let target = raw.member.id;
    let claim = specimen(9, Kind::Claim, Some((target, "evidence")));
    let result = claim.member.id;
    let first = a.custody_append("measurements", None, &[raw])?.head;
    let second = b.custody_append("analyses", None, &[claim])?.head;
    assert_open(
        &view(&[second]).review(&[(&b, second)], result, 100)?,
        ReviewOpenReason::UnresolvedDependency,
    );
    let selected = view(&[first, second]);
    let sources = [(&a, first), (&b, second)];
    assert_eq!(
        selected.review(&sources, target, 100)?.dependents,
        BTreeSet::from([result])
    );
    assert_eq!(
        selected.corrections(&sources, result, 100)?.outcome,
        ReviewOutcome::Outside
    );
    Ok(())
}

fn mixed_bursts(directory: &std::path::Path) -> Result<serde_json::Value> {
    use std::{
        sync::{
            Arc, Barrier,
            mpsc::{TrySendError, sync_channel},
        },
        thread,
        time::{Duration, Instant},
    };
    let start = Instant::now();
    let (send, receive) = sync_channel::<(usize, Id)>(2);
    let barrier = Arc::new(Barrier::new(2));
    let mut writers = Vec::new();
    for lab in 0..2 {
        let signal = send.clone();
        let dir = directory.to_owned();
        let ready = barrier.clone();
        writers.push(thread::spawn(move || -> Result<(u64, usize)> {
            let a = Archive::open(dir.join(format!("lab-{lab}.nao")))?;
            let source = format!("lab-{lab}");
            let mut tip = None;
            let mut stalled = 0;
            let stream = Id::blob(source.as_bytes());
            ready.wait();
            for seq in 0..12_u64 {
                let mut data = vec![lab as u8; if seq % 4 == 3 { BLOCK } else { 1024 }];
                data[..8].copy_from_slice(&seq.to_be_bytes());
                let mut raw = Item::blob(data, public());
                raw.member.position = Some(Position { stream, block: seq });
                let record = specimen(seq, Kind::Occurrence, Some((raw.member.id, "evidence")));
                let mut members = vec![raw, record];
                if tip.is_none() {
                    members.push(Item::blob(source.as_bytes().to_vec(), public()));
                }
                let head = a.custody_append(&source, tip, &members)?.head;
                tip = Some(head);
                if seq % 3 == 2 {
                    match signal.try_send((lab, head)) {
                        Ok(()) => {}
                        Err(TrySendError::Full(msg)) => {
                            stalled += 1;
                            signal.send(msg)?;
                        }
                        Err(err) => anyhow::bail!("{err}"),
                    }
                }
            }
            Ok((start.elapsed().as_micros() as u64, stalled))
        }));
    }
    drop(send);
    let mut received = 0;
    let mut queue_full = 0;
    let mut writer_us = Vec::new();
    let mut payload = 0_i64;
    let mut duplicates = 0;
    let mut largest = 0;
    let mut tips = BTreeMap::new();
    for (lab, head) in receive {
        let origin = Archive::open(directory.join(format!("lab-{lab}.nao")))?;
        let path = directory.join(format!("recipient-{lab}.nao"));
        let db = Archive::open(&path)?;
        let prior = db.archive_revision()?.0;
        db.merge_head(&origin, head)?;
        let bytes: i64 = scalar(
            &db.db,
            "SELECT coalesce(sum(length(data)),0) FROM objects WHERE NOT point_only AND serial>?",
            [prior],
        )?;
        payload += bytes;
        largest = largest.max(bytes);
        received += 1;
        drop(db);
        thread::sleep(Duration::from_millis(3));
        let db = Archive::open(&path)?;
        let before = db.archive_revision()?;
        db.merge_head(&origin, head)?;
        assert_eq!(db.archive_revision()?, before);
        duplicates += 1;
        tips.insert(lab, head);
    }
    for join in writers {
        let (time, stalled) = join.join().expect("writer panicked")?;
        writer_us.push(time);
        queue_full += stalled;
    }
    assert_eq!((received, duplicates, tips.len()), (8, 8, 2));
    let a = Archive::open(directory.join("recipient-0.nao"))?;
    let b = Archive::open(directory.join("recipient-1.nao"))?;
    let heads = [tips[&0], tips[&1]];
    let merged = view(&heads);
    let raw = a.custody_head(heads[0])?.delta[0].id;
    let report = merged.review(&[(&a, heads[0]), (&b, heads[1])], raw, 100)?;
    // Every raw block also contributes to its stream. The measurement links to this particular block.
    assert_eq!(report.dependents.len(), 2);
    let last = a.custody_range(heads[0], Id::blob(b"lab-0"), 11 * BLOCK as u64, 8)?;
    assert_eq!(last, 11_u64.to_be_bytes());
    Ok(json!({"writers":2,"merges":received,"queue_capacity":2,
        "queue_full_events":queue_full,"writer_finish_us":writer_us,"service_pause_ms":3,
        "receiver_reopens":received,"duplicate_deliveries":duplicates,"max_added_bytes":largest,
        "payload_bytes":payload,"elapsed_ms":start.elapsed().as_secs_f64()*1000.0,
        "federated_tips":heads,"review_standing":serde_json::to_value(report.outcome)?["standing"]}))
}

#[test]
fn a_pinned_but_incomplete_index_cannot_exclude_a_notice() -> Result<()> {
    let a = Archive::memory()?;
    let b = Archive::memory()?;
    let original = Item::blob(b"source version".to_vec(), public());
    let target = original.member.id;
    let base = a.custody_append("lab", None, &[original])?.head;
    b.merge_head(&a, base)?;
    let notice = specimen(7, Kind::Notice, Some((target, "source-version")));
    let notice_id = notice.member.id;
    let tip = a.custody_append("lab", Some(base), &[notice])?.head;
    let mut claimed = a.custody_head(tip)?;
    claimed.tree = a.custody_head(base)?.tree;
    let metadata = serde_json::to_vec(&claimed)?;
    let pin = claimed.manifest()?.id()?;
    a.db.execute(
        "INSERT INTO custody_heads VALUES(?,?,1)",
        params![pin, metadata],
    )?;
    a.register_snapshot(&claimed.manifest()?, false)?;
    assert!(b.merge_head(&a, pin).is_err());
    assert!(b.custody_head(pin).is_err());
    assert!(b.raw(notice_id)?.is_none());
    assert!(b.custody_tips("lab", None, 10)?.is_empty());
    assert!(b.custody_head(base).is_ok());
    let unscoped = a
        .custody_append("lab", Some(base), &[specimen(8, Kind::Notice, None)])?
        .head;
    assert_open(
        &view(&[unscoped]).corrections(&[(&a, unscoped)], target, 100)?,
        ReviewOpenReason::IncompleteCoverage,
    );
    Ok(())
}

#[test]
fn repeated_page_identifiers_fit_once_and_still_commit_the_full_page() -> Result<()> {
    let archive = Archive::memory()?;
    let target = public();
    let entries: BTreeMap<_, _> = (0..32_u8)
        .map(|n| {
            let record = Id::record(&[n]);
            (format!("r/{target}/{record}"), record)
        })
        .collect();
    let mut tree = Tree::new(&archive.db);
    let root = tree.apply(None, entries.clone())?;
    let expected = tree::Page::Leaf(entries.into_iter().collect());
    assert_eq!(root, Id::blob(&serde_json::to_vec(&expected)?));
    assert_eq!(tree.read(root)?, expected);
    assert_eq!(tree.io.backing_reads, 1);
    // One digest per distinct ID plus class, row and dictionary references.
    assert!(tree.io.backing_written_bytes <= 1 + 33 * 33 + 3 * 32);
    let mut stored: Vec<u8> = archive.db.query_row(
        "SELECT data FROM custody_pages WHERE id=?",
        [root.to_string()],
        |row| row.get(0),
    )?;
    stored[4] ^= 1;
    for data in [&stored[..], &stored[..stored.len() - 1]] {
        archive.db.execute(
            "UPDATE custody_pages SET data=? WHERE id=?",
            params![data, root.to_string()],
        )?;
        assert!(tree.read(root).is_err());
    }
    Ok(())
}

#[test]
fn independent_pages_preserve_roots_and_need_one_backing_read() -> Result<()> {
    let a = Archive::memory()?;
    let mut tree = Tree::new(&a.db);
    let keys: Vec<_> = (0_u64..100)
        .map(|i| {
            let mut digest = [0; 32];
            digest[24..].copy_from_slice(&i.to_be_bytes());
            let id = Id::from_blob_digest(digest);
            (object(id), id)
        })
        .collect();
    let base = tree.apply(None, keys.into_iter().collect())?;
    let key = Id::from_blob_digest([255; 32]);
    let next = tree.apply(Some(base), BTreeMap::from([(object(key), key)]))?;
    assert_eq!(
        next.to_string(),
        "1:1:099a070fe4dbf60cec1a0cce433c011d4a8455bd11bfd605c1f2d282f6eeaa50"
    );
    let mut head = next;
    for i in 0..20 {
        let id = Id::blob(&[i]);
        head = tree.apply(Some(head), BTreeMap::from([(object(id), id)]))?;
        assert_eq!(tree.get(head, &object(id))?, Some(id));
        assert!(tree.get(base, &object(id))?.is_none());
    }
    assert_eq!(tree.io.backing_reads, tree.io.reads);
    assert!(tree.io.backing_written_bytes < tree.io.written_bytes);
    Ok(())
}

#[test]
fn private_mapping_links_do_not_enter_published_proofs() -> Result<()> {
    use crate::store::Selection;
    let dir = tempfile::tempdir()?;
    let origin = Archive::memory()?;
    let private = origin
        .blob(br#"{"purposes":["custody"],"version":1}"#, public())?
        .id;
    let visible = origin.blob(b"approved summary", public())?.id;
    let internal = Id::blob(b"identifier known only through the private mapping");
    let mapping = origin.document(
        &Document::new(
            Kind::Mapping,
            "custodian",
            "local",
            json!({}),
            vec![link("source", internal), link("target", visible)],
        )?,
        private,
    )?;
    let head = origin.snapshot_id("working", Default::default())?;
    assert_eq!(
        origin.read_head(head, mapping, "custody")?.one("source")?,
        internal
    );
    for (n, selection) in [
        Selection::All,
        Selection::Roots([visible].into()),
        Selection::Points([visible].into()),
    ]
    .iter()
    .enumerate()
    {
        let path = dir.path().join(format!("{n}.nao"));
        origin.extract(head, &path, selection, Default::default())?;
        let copy = Archive::open_for_read(&path)?;
        assert!(copy.raw(mapping)?.is_none());
        let descriptor = copy.descriptor(head, Descriptor::Header)?.unwrap();
        assert!(
            !descriptor.unresolved.contains(&internal),
            "disclosed a private endpoint"
        );
        let mut tree = Tree::new(&copy.db);
        for id in copy
            .db
            .prepare("SELECT id FROM custody_pages")?
            .query_map([], |row| row.get::<_, Id>(0))?
        {
            let page = tree.read(id?)?;
            let proof = serde_json::to_string(&page)?;
            assert!(!proof.contains(&internal.to_string()));
            assert!(!proof.contains(&format!("f/{mapping}/{visible}")));
            assert!(!proof.contains(&format!("r/{visible}/{mapping}")));
        }
    }
    Ok(())
}
