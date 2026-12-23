//! Incremental read exchange. The last acknowledged member determines the shared tree path.
//! Each page persists its verified packets and cursor. The final page admits the staged inventory.
use super::{
    Archive, Manifest, Packet, Pages, Witnesses,
    member::{committed_access, path},
};
use crate::{
    profile::{PUBLIC, READ_ONLY},
    store::{
        custody::{Head, MAX_INDEXED_EDGES, tree::Tree},
        extents, insert,
        snapshot::{Snapshot, save_imported_head},
    },
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{BufReader, Read},
};

const PAGE_LIMIT: usize = 1024;
const WIRE_BYTES: usize = 72 * 1024 * 1024;
const FORMAT: &str = "naome-inventory-page";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangePage {
    format: String,
    manifest: Manifest,
    head: Id,
    after: Option<Id>,
    examined: usize,
    complete: bool,
    pages: Pages,
    packets: Vec<Packet>,
    last: Option<Id>,
    descriptor: Head,
}

#[derive(Serialize)]
pub struct ExchangeProgress {
    pub head: Id,
    pub continuation: Option<Id>,
    pub complete: bool,
    /// Packets in this page, including on redelivery.
    pub packets: usize,
    /// Cumulative receiver state committed by this import. Absent on export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<ExchangeImportStatus>,
}

/// A new range does not start at the pinned receiver's acknowledged position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExchangeCursorMismatch {
    pub head: Id,
    /// Pass this value to export_exchange_page for this head. None requests the first page.
    pub expected_after: Option<Id>,
    /// The position declared by the rejected page, not a verified checkpoint.
    pub received_after: Option<Id>,
}

impl std::fmt::Display for ExchangeCursorMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("exchange page does not follow the acknowledged cursor")
    }
}

impl std::error::Error for ExchangeCursorMismatch {}

/// Durable checkpoint of a paged import.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ExchangeImportStatus {
    /// The last acknowledged inventory member, retained after completion.
    pub cursor: Option<Id>,
    pub examined: u64,
    /// Distinct packets retained at this checkpoint. Completion freezes the admitted count.
    pub supplied: u64,
    /// Examined members with no packet supplied at this checkpoint.
    pub omitted: u64,
    /// Whether the entire inventory range has been acknowledged.
    pub complete: bool,
    /// Logical bytes charged to this pending transfer.
    pub staged_bytes: u64,
}

impl ExchangePage {
    pub fn read(input: impl Read) -> Result<Self> {
        let mut input = input.take(WIRE_BYTES as u64 + 1);
        let page = serde_json::from_reader(BufReader::new(&mut input))?;
        ensure!(input.limit() > 0, "exchange page byte limit");
        Ok(page)
    }
    pub fn progress(&self) -> ExchangeProgress {
        ExchangeProgress {
            head: self.head,
            continuation: if self.complete { None } else { self.last },
            complete: self.complete,
            packets: self.packets.len(),
            checkpoint: None,
        }
    }
}

impl Archive {
    /// Logical bytes charged across all pending page imports and the archive's configured limit.
    pub fn exchange_staging_budget(&self) -> Result<(u64, u64)> {
        self.with_read_view(|| {
            Ok((
                u64::try_from(super::staging::usage(&self.db)?)?,
                u64::try_from(super::staging::limit(&self.db)?)?,
            ))
        })
    }

    /// Cancel an incomplete page import, retaining admitted data and other pending transfers.
    pub fn cancel_exchange_import(&mut self, head: Id) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cancelled = super::staging::cancel(&tx, &head.to_string())?;
        tx.commit()?;
        Ok(cancelled)
    }

    /// The last acknowledged checkpoint for this head, including completed imports.
    pub fn exchange_import_status(&self, head: Id) -> Result<Option<ExchangeImportStatus>> {
        let mut query = self.db.prepare_cached(
            "SELECT cursor,seen,supplied,complete,coalesce(u.bytes,0)
             FROM archive_exchange_sessions s LEFT JOIN archive_exchange_usage u USING(head)
             WHERE s.head=?",
        )?;
        let mut rows = query.query([head.to_string()])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let examined = u64::try_from(row.get::<_, i64>(1)?)?;
        let supplied = u64::try_from(row.get::<_, i64>(2)?)?;
        Ok(Some(ExchangeImportStatus {
            cursor: row
                .get::<_, Option<String>>(0)?
                .map(|id| id.parse())
                .transpose()?,
            examined,
            supplied,
            omitted: examined
                .checked_sub(supplied)
                .context("invalid exchange packet count")?,
            complete: row.get(3)?,
            staged_bytes: u64::try_from(row.get::<_, i64>(4)?)?,
        }))
    }

    /// Export a consecutive range with membership and custody access witnesses.
    pub fn export_exchange_page(
        &self,
        head: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<ExchangePage> {
        ensure!(
            (1..=PAGE_LIMIT).contains(&limit),
            "exchange page limit must be 1 through 1024"
        );
        self.with_read_view(|| {
            let m = self.active_manifest(head)?;
            let head = m.id()?;
            let descriptor = self.exchange_descriptor(head)?;
            ensure!(
                descriptor.manifest()? == m,
                "custody descriptor differs from snapshot"
            );
            ensure!(
                !descriptor.restricted,
                "cannot disclose custody witnesses from a restricted head"
            );
            let mut tree = Tree::new(&self.db);
            let mut known = BTreeSet::new();
            if let Some(cursor) = after {
                let member = path(m.inventory, &cursor.to_string(), |id| {
                    known.insert(id);
                    tree.read(id)
                })?;
                ensure!(member == cursor, "cursor outside inventory");
            }
            let mut pages = Pages::new();
            let mut witness_bytes = 0;
            let mut packet_bytes = 0;
            let mut ids = Vec::new();
            let complete = m.scan_with(
                after,
                |id| {
                    let page = tree.read(id)?;
                    if !known.contains(&id) && !pages.contains_key(&id) {
                        witness_bytes += serde_json::to_vec(&page)?.len() + 96;
                        ensure!(
                            witness_bytes <= 32 * 1024 * 1024,
                            "exchange range witness limit"
                        );
                        pages.insert(id, page.clone());
                    }
                    Ok(page)
                },
                |id| {
                    if ids.len() == limit {
                        return Ok(false);
                    }
                    let reserve = self.size(id)?.saturating_mul(2).saturating_add(512);
                    if !ids.is_empty() && packet_bytes + reserve > 2 * MAX_BYTES + 512 {
                        return Ok(false);
                    }
                    packet_bytes += reserve;
                    ids.push(id);
                    Ok(true)
                },
            )?;
            let mut access = Tree::new(&self.db);
            let mut used =
                witness_bytes + packet_bytes + 32768 + serde_json::to_vec(&descriptor)?.len();
            let mut packets = Vec::new();
            for &id in &ids {
                if let Ok((bytes, policy)) =
                    self.resolve_inventory_member(&m, id, "read", false, &mut access)
                {
                    {
                        verify_access(&descriptor, id, policy, |key| {
                            if let Some(page) = pages.get(&key) {
                                return Ok(page.clone());
                            }
                            let page = tree.read(key)?;
                            used += serde_json::to_vec(&page)?.len() + 96;
                            ensure!(used <= WIRE_BYTES, "exchange custody witness limit");
                            pages.insert(key, page.clone());
                            Ok(page)
                        })?;
                    }
                    let packet = Packet {
                        id,
                        access: policy,
                        hex: hex::encode(bytes),
                    };
                    self.collect_linked_pages(&packet, &mut pages, &mut used, WIRE_BYTES)?;
                    packets.push(packet);
                }
            }
            Ok(ExchangePage {
                format: FORMAT.into(),
                manifest: m,
                head,
                after,
                last: ids.last().copied().or(after),
                examined: ids.len(),
                complete,
                pages,
                packets,
                descriptor,
            })
        })
    }

    fn imported_exchange_descriptor(&self, head: Id) -> Result<Option<Head>> {
        let bytes: Option<Vec<u8>> = self
            .db
            .prepare_cached(
                "SELECT descriptor FROM archive_exchange_sessions
             WHERE head=? AND complete",
            )?
            .query_row([head.to_string()], |row| row.get(0))
            .optional()?;
        let descriptor: Option<Head> = bytes.as_deref().map(serde_json::from_slice).transpose()?;
        if let Some(descriptor) = &descriptor {
            ensure!(
                !descriptor.restricted && descriptor.manifest()?.id()? == head,
                "invalid imported custody descriptor"
            );
        }
        Ok(descriptor)
    }

    fn exchange_descriptor(&self, head: Id) -> Result<Head> {
        if let Some(descriptor) = self.custody_head_if_present(head)? {
            return Ok(descriptor);
        }
        self.imported_exchange_descriptor(head)?
            .context("missing custody descriptor")
    }

    pub(in crate::store) fn exchange_access_scope(&self, head: Id) -> Result<Option<Id>> {
        let scoped = self.native_requires_access_proof(head)?
            || self.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM archive_exchange_sessions WHERE head=? AND complete)")?
                   .query_row([head.to_string()], |row| row.get::<_, bool>(0))?;
        Ok(scoped.then_some(head))
    }

    // Search an authenticated custody path even if the particular member was omitted.
    // The receiver's global object catalog cannot substitute for that proof.
    pub(in crate::store) fn require_exchange_access(
        &self,
        head: Id,
        member: Id,
        access: Id,
        point_read: bool,
    ) -> Result<()> {
        if self.native_requires_access_proof(head)? {
            let descriptor = self.custody_head(head)?;
            let mut tree = Tree::new(&self.db);
            ensure!(
                committed_access(&descriptor, member, |id| tree.read(id))? == access
                    && committed_access(&descriptor, access, |id| tree.read(id))?
                        == Id::blob(PUBLIC),
                crate::store::NotVisible("local ACL differs from authenticated native custody")
            );
        }
        if let Some(descriptor) = self.imported_exchange_descriptor(head)? {
            let mut tree = Tree::new(&self.db);
            let proof = verify_access(&descriptor, member, access, |id| tree.read(id));
            // Imported pages may legitimately omit the access path for this object.
            if let Err(error) = proof {
                if error.is::<crate::store::custody::tree::MissingPage>()
                    || error.is::<crate::store::NotVisible>()
                {
                    if point_read && self.point_access(head, member)? == Some(access) {
                        return Ok(());
                    }
                    // Keep the missing page identity for search-index retries.
                    return Err(error.context(crate::store::NotVisible(
                        "unavailable authenticated exchange access",
                    )));
                }
                return Err(error.context("unavailable authenticated exchange access"));
            }
        }
        Ok(())
    }

    fn native_requires_access_proof(&self, head: Id) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM custody_heads INDEXED BY custody_restricted_heads
             WHERE id=? AND json_extract(CAST(data AS TEXT),'$.restricted')=1)",
            )?
            .query_row([head.to_string()], |row| row.get(0))?)
    }

    pub(in crate::store) fn point_access(&self, head: Id, member: Id) -> Result<Option<Id>> {
        let access: Option<String> = self
            .db
            .prepare_cached("SELECT access FROM archive_point_access WHERE head=? AND member=?")?
            .query_row(params![head.to_string(), member.to_string()], |row| {
                row.get(0)
            })
            .optional()?;
        access.map(|id| id.parse()).transpose()
    }

    /// Verify the page at a head the caller obtained independently of the transfer.
    /// A gap or partial overlap returns [ExchangeCursorMismatch] without advancing
    /// the checkpoint. Already acknowledged ranges can be redelivered.
    pub fn import_pinned_exchange_page(
        &mut self,
        head: Id,
        page: &ExchangePage,
    ) -> Result<ExchangeProgress> {
        self.import_pinned_exchange_page_with_limit(head, page, None)
    }

    /// Verify a page, optionally updating the archive's staging limit on successful admission.
    pub fn import_pinned_exchange_page_with_limit(
        &mut self,
        head: Id,
        page: &ExchangePage,
        max_staged_bytes: Option<u64>,
    ) -> Result<ExchangeProgress> {
        ensure!(
            page.head == head,
            "exchange page does not match expected head"
        );
        ensure!(page.format == FORMAT, "unsupported exchange page format");
        let descriptor = &page.descriptor;
        ensure!(
            !descriptor.restricted && descriptor.manifest()? == page.manifest,
            "invalid exchange custody descriptor"
        );
        ensure!(
            page.examined <= PAGE_LIMIT
                && (page.examined != 0 || page.complete)
                && page.packets.len() <= page.examined,
            "invalid exchange range"
        );
        page.manifest.verify(head)?;
        let key = head.to_string();
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let (cursor, seen, complete, prior_supplied): (Option<String>, i64, bool, i64) = tx
            .query_row(
                "SELECT cursor,seen,complete,supplied FROM archive_exchange_sessions WHERE head=?",
                [&key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .unwrap_or_default();
        let cursor = cursor.map(|s| s.parse::<Id>()).transpose()?;
        let duplicate = complete || (cursor.is_some() && page.last <= cursor);
        ensure!(
            page.after == cursor || duplicate,
            ExchangeCursorMismatch {
                head,
                expected_after: cursor,
                received_after: page.after,
            }
        );
        let pending = (!complete).then_some(key.as_str());
        let witnesses = Witnesses::for_import(&tx, pending)?;
        let mut staged_bytes = 0;
        for (&id, data) in &page.pages {
            staged_bytes += witnesses.install(id, data)?;
        }
        let mut tree = Tree::new(&tx);
        let mut ids = Vec::new();
        let finished = page.manifest.scan_with(
            page.after,
            |id| {
                witnesses.used(id)?;
                tree.read_with_staged(id, pending)
            },
            |id| {
                if ids.len() == page.examined {
                    return Ok(false);
                }
                ids.push(id);
                Ok(true)
            },
        )?;
        ensure!(
            ids.len() == page.examined
                && finished == page.complete
                && ids.last().copied().or(page.after) == page.last,
            "exchange range differs from inventory"
        );
        let mut bytes = Vec::new();
        let mut previous = None;
        let mut link_budget = MAX_INDEXED_EDGES;
        let mut indexed = BTreeSet::new();
        let mut supplied = 0;
        let mut backlinks =
            tx.prepare_cached("INSERT OR IGNORE INTO archive_exchange_backlinks VALUES(?,?,?)")?;
        for p in &page.packets {
            ensure!(
                previous.is_none_or(|last| last < p.id) && ids.binary_search(&p.id).is_ok(),
                "packet outside exchange range"
            );
            {
                verify_access(descriptor, p.id, p.access, |id| {
                    witnesses.used(id)?;
                    tree.read_with_staged(id, pending)
                })?;
            }
            let record = p.decode(&mut bytes)?;
            if conflicts_with_local_access(&tx, p.id, p.access)? {
                // A range acknowledged earlier can be redelivered after local admission
                // made its payload incompatible. Preserve the acknowledgement and omission.
                ensure!(
                    duplicate,
                    "conflicting access for immutable object {}",
                    p.id
                );
                witnesses.link(p.id, &bytes)?;
                previous = Some(p.id);
                continue;
            }
            if complete {
                insert(&tx, p.id, &bytes, p.access)?;
            } else if stage_packet(&tx, &key, p.id, p.access, &bytes)? {
                supplied += 1;
                staged_bytes += bytes.len() + super::staging::ENTRY_BYTES;
            }
            if let Some(record) = record
                && let Some(remaining) = link_budget.checked_sub(record.edges.len())
            {
                link_budget = remaining;
                indexed.insert(p.id);
                let record_id = p.id.to_string();
                for edge in record.edges {
                    staged_bytes += super::staging::ENTRY_BYTES
                        * backlinks.execute(params![key, edge.target.to_string(), record_id])?;
                }
            }
            witnesses.link(p.id, &bytes)?;
            previous = Some(p.id);
        }
        drop(backlinks);
        witnesses.finish()?;
        let encoded_descriptor = serde_json::to_vec(descriptor)?;
        let mut access_changed = false;
        if duplicate {
            // An empty target denotes a record whose outgoing links are still unknown.
            // It cannot match an Id lookup. Only the first verified retry of that
            // particular record earns credit, even for overlapping deliveries.
            let mut repair = tx.prepare_cached(
                "DELETE FROM archive_exchange_backlinks WHERE head=? AND target='' AND record=?",
            )?;
            let mut repaired = 0;
            for id in &indexed {
                repaired += repair.execute(params![key, id.to_string()])?;
            }
            if page.after.is_none()
                && page.last == cursor
                && descriptor.opaque == 0
                && indexed.len() == ids.iter().filter(|id| id.is_record()).count()
            {
                // A verified replay of the entire acknowledged range proves
                // coverage directly, independent of any previous gap accounting.
                tx.execute(
                    "UPDATE archive_exchange_backlink_state SET seen=?,covered=1 WHERE head=?",
                    params![seen, key],
                )?;
            } else if repaired != 0 {
                tx.execute(
                    "UPDATE archive_exchange_backlink_state SET seen=seen+? WHERE head=?",
                    params![i64::try_from(repaired)?, key],
                )?;
            }
            if !complete {
                // Replacing a gap stages either a new packet or its previously
                // budget-limited edges, each charged at least one entry.
                staged_bytes = staged_bytes
                    .checked_sub(repaired * super::staging::ENTRY_BYTES)
                    .context("missing staging charge for repaired backlinks")?;
            }
            if supplied != 0 {
                tx.execute(
                    "UPDATE archive_exchange_sessions SET supplied=supplied+?
                     WHERE head=?",
                    params![supplied, key],
                )?;
            }
        } else {
            let total = u64::try_from(seen)?
                .checked_add(ids.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("inventory count overflow"))?;
            ensure!(
                total <= page.manifest.count && (total == page.manifest.count) == finished,
                "exchange count differs from manifest"
            );
            {
                // Count blobs and fully indexed records separately from the durable
                // cursor. Missing records can be repaired without rescanning the head.
                let mut gaps = 0;
                let mut gap =
                    tx.prepare_cached("INSERT INTO archive_exchange_backlinks VALUES(?,'',?)")?;
                for id in ids
                    .iter()
                    .filter(|id| id.is_record() && !indexed.contains(id))
                {
                    gaps += gap.execute(params![key, id.to_string()])?;
                }
                staged_bytes += gaps * super::staging::ENTRY_BYTES;
                tx.execute(
                    "INSERT INTO archive_exchange_backlink_state VALUES(?,?,?)
                     ON CONFLICT(head) DO UPDATE SET seen=seen+excluded.seen,
                         covered=covered AND excluded.covered",
                    params![
                        key,
                        i64::try_from(ids.len() - gaps)?,
                        descriptor.opaque == 0
                    ],
                )?;
            }
            if finished {
                super::staging::publish_pages(&tx, &key)?;
                let conflicts = publish_packets(&tx, &key)?;
                supplied -= conflicts;
                let snapshot = Snapshot::header(page.manifest.clone());
                save_imported_head(&tx, head, &snapshot)?;
                access_changed = true;
            }
            tx.execute(
                "INSERT INTO archive_exchange_sessions(head,cursor,seen,complete,descriptor,supplied)
                 VALUES(?,?,?,?,?,?) ON CONFLICT(head) DO UPDATE SET
                     cursor=excluded.cursor,seen=excluded.seen,complete=excluded.complete,
                     supplied=excluded.supplied",
                params![
                    key,
                    page.last.map(|id| id.to_string()),
                    i64::try_from(total)?,
                    finished,
                    encoded_descriptor,
                    prior_supplied + supplied,
                ],
            )?;
        }
        if access_changed {
            crate::store::search_index::invalidate_access_scope(&tx, &key)?;
            self.suspend_release_on_exchange_access(head)?;
        }
        super::staging::account(
            &tx,
            &key,
            complete || finished,
            staged_bytes,
            encoded_descriptor.len(),
            max_staged_bytes,
        )?;
        // Read our own acknowledged state before releasing the writer lock.
        let checkpoint = self
            .exchange_import_status(head)?
            .context("missing exchange checkpoint")?;
        let progress = ExchangeProgress {
            head,
            continuation: if checkpoint.complete {
                None
            } else {
                checkpoint.cursor
            },
            complete: checkpoint.complete,
            packets: page.packets.len(),
            checkpoint: Some(checkpoint),
        };
        tx.commit()?;
        Ok(progress)
    }
}

pub(super) fn verify_access(
    descriptor: &Head,
    id: Id,
    access: Id,
    mut load: impl FnMut(Id) -> Result<super::inventory::Page>,
) -> Result<()> {
    let public = Id::blob(PUBLIC);
    ensure!(
        [public, Id::blob(READ_ONLY)].contains(&access)
            && committed_access(descriptor, id, &mut load)? == access
            && committed_access(descriptor, access, load)? == public,
        crate::store::NotVisible("packet access differs from custody commitment")
    );
    Ok(())
}

fn stage_packet(db: &Connection, head: &str, id: Id, access: Id, bytes: &[u8]) -> Result<bool> {
    let id = id.to_string();
    let access = access.to_string();
    let added = db
        .prepare_cached("INSERT OR IGNORE INTO archive_exchange_staged VALUES(?,?,?)")?
        .execute(params![head, id, access])?
        != 0;
    if !added {
        let same: bool = db
            .prepare_cached("SELECT access=? FROM archive_exchange_staged WHERE head=? AND id=?")?
            .query_row(params![access, head, id], |row| row.get(0))?;
        ensure!(same, "conflicting packet in pending exchange");
    } else {
        let admitted: bool = db
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM objects WHERE id=?)")?
            .query_row([&id], |row| row.get(0))?;
        if !admitted {
            extents::store(db, &id, bytes)?;
        }
    }
    Ok(added)
}

fn conflicts_with_local_access(db: &Connection, id: Id, access: Id) -> Result<bool> {
    Ok(db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM objects WHERE id=? AND access<>?)")?
        .query_row([id.to_string(), access.to_string()], |row| row.get(0))?)
}

fn publish_packets(db: &Connection, head: &str) -> Result<i64> {
    // A local admission between pages owns its immutable ACL. Keep the remote member
    // in the pinned inventory, but treat the conflicting payload as omitted.
    let conflicts = db.execute(
        "DELETE FROM archive_exchange_staged AS p WHERE p.head=?
         AND EXISTS(SELECT 1 FROM objects o WHERE o.id=p.id AND o.access<>p.access)",
        [head],
    )?;
    // The content is already in its final storage. Catalog membership controls visibility.
    db.execute(
        "INSERT OR IGNORE INTO objects(id,data,access)
         SELECT id,x'',access FROM archive_exchange_staged WHERE head=? ORDER BY id",
        [head],
    )?;
    crate::store::point::promote_staged(db, head)?;
    db.execute("DELETE FROM archive_exchange_staged WHERE head=?", [head])?;
    Ok(i64::try_from(conflicts)?)
}
