//! Snapshot identity, local catalog storage, and scoped manifest reads.
use super::{Archive, ArchiveError, ObjectAvailability};
use crate::{
    profile::PUBLIC,
    wire::{Id, Record},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
};

use super::{
    Manifest,
    custody::{BATCH_BYTES, Item, MEMBERS, Member, tree::Tree},
    inventory::{self, Pages},
};
use crate::profile::{Document, allows};
use serde::{Deserializer, Serializer};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotView {
    pub source: String,
    pub parents: BTreeSet<Id>,
    pub objects: BTreeSet<Id>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    view: SnapshotView,
    pub(crate) manifest: Manifest,
    pub(crate) pages: Pages,
    inherited_access: Vec<Id>,
}
impl std::ops::Deref for Snapshot {
    type Target = SnapshotView;
    fn deref(&self) -> &SnapshotView {
        &self.view
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Portable<M, P> {
    manifest: M,
    pages: P,
}
impl Serialize for Snapshot {
    fn serialize<S: Serializer>(&self, out: S) -> std::result::Result<S::Ok, S::Error> {
        Portable {
            manifest: &self.manifest,
            pages: &self.pages,
        }
        .serialize(out)
    }
}
impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let Portable { manifest, pages } = Portable::<Manifest, Pages>::deserialize(d)?;
        let (members, _) = manifest.witness(&pages).map_err(serde::de::Error::custom)?;
        Ok(Self::current(manifest, members, pages))
    }
}
impl Snapshot {
    pub(super) fn header(manifest: Manifest) -> Self {
        Self::current(manifest, BTreeSet::new(), Pages::new())
    }
    fn decode_header(id: Id, bytes: &[u8]) -> Result<Self> {
        let snapshot = Self::header(serde_json::from_slice(bytes)?);
        snapshot.manifest.verify(id)?;
        Ok(snapshot)
    }
    fn current(manifest: Manifest, objects: BTreeSet<Id>, pages: Pages) -> Self {
        Self {
            view: SnapshotView {
                source: manifest.source.clone(),
                parents: manifest.parents.clone(),
                objects,
            },
            manifest,
            pages,
            inherited_access: Vec::new(),
        }
    }
    pub(super) fn hydrate(&mut self, pages: &Pages) -> Result<()> {
        (self.view.objects, self.pages) = self.manifest.witness(pages)?;
        Ok(())
    }
    pub(super) fn load_pages(&mut self, db: &Connection) -> Result<()> {
        (self.view.objects, self.pages) = self.manifest.read(db)?;
        Ok(())
    }
    pub(crate) fn replay_header(&self) -> Result<(Vec<u8>, &[Id])> {
        Ok((self.bytes()?, &self.inherited_access))
    }
    pub(crate) fn restore_replay(
        header: &[u8],
        inherited_access: Vec<Id>,
        pages: &Pages,
    ) -> Result<Self> {
        let mut cut = Self::header(serde_json::from_slice(header)?);
        cut.hydrate(pages)?;
        cut.inherited_access = inherited_access;
        Ok(cut)
    }
    pub(crate) fn ensure_hydrated(&self) -> Result<()> {
        ensure!(
            !self.pages.is_empty() && self.manifest.count == self.objects.len() as u64,
            "snapshot inventory witnesses unavailable"
        );
        Ok(())
    }
    /// Compact header committed by the head identifier. A transport snapshot also carries witnesses.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn id(&self) -> Result<Id> {
        Ok(Id::blob(&self.bytes()?))
    }
    pub(super) fn bytes(&self) -> Result<Vec<u8>> {
        self.manifest.bytes()
    }
    fn validate_header(&self) -> Result<()> {
        ensure!(
            self.source == self.manifest.source && self.parents == self.manifest.parents,
            "changed snapshot header"
        );
        Ok(())
    }
    pub(super) fn verify_head(&self, id: Id) -> Result<()> {
        self.validate_header()?;
        self.manifest.verify(id)?;
        let (ids, _) = self.manifest.witness(&self.pages)?;
        ensure!(ids == self.objects, "inconsistent snapshot inventory");
        Ok(())
    }
    pub(crate) fn records(&self) -> impl Iterator<Item = Id> + '_ {
        self.records_after(None)
    }

    pub(crate) fn records_after(&self, after: Option<Id>) -> impl Iterator<Item = Id> + '_ {
        let first_blob = Id::from_blob_digest([0; 32]);
        after
            .is_none_or(|cursor| cursor < first_blob)
            .then(|| {
                self.objects
                    .range((after.map_or(Unbounded, Excluded), Excluded(first_blob)))
            })
            .into_iter()
            .flatten()
            .copied()
    }
}

enum InventoryView<'a> {
    Materialized(&'a Snapshot),
    Paged(Manifest),
}

/// Read an authorized snapshot through either its supplied witnesses or its local pages.
pub(crate) struct InventoryReader<'a> {
    pub(crate) archive: &'a Archive,
    view: InventoryView<'a>,
    pub(super) tree: RefCell<Tree<'a>>,
}

#[derive(Debug)]
pub struct InventoryBudgetExceeded;

impl std::fmt::Display for InventoryBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inventory payload read budget exhausted")
    }
}

impl std::error::Error for InventoryBudgetExceeded {}

/// Logical record and access-descriptor bytes available to this operation.
#[derive(Default)]
pub(crate) struct ByteBudget(usize);

impl ByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self(limit)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.0
    }

    pub(crate) fn charge(&mut self, size: usize) -> Result<()> {
        self.0 = self.0.checked_sub(size).context(InventoryBudgetExceeded)?;
        Ok(())
    }
}

/// Payload bytes and checked policy/profile data for one stable inventory read view.
pub(crate) struct InventoryReadBudget {
    bytes: ByteBudget,
    read_policies: BTreeMap<Id, bool>,
    profiles: BTreeMap<Id, Vec<u8>>,
}

impl InventoryReadBudget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self::with_bytes(ByteBudget::new(bytes))
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut ByteBudget {
        &mut self.bytes
    }

    pub(crate) fn into_bytes(self) -> ByteBudget {
        self.bytes
    }

    pub(crate) fn with_bytes(bytes: ByteBudget) -> Self {
        Self {
            bytes,
            read_policies: BTreeMap::new(),
            profiles: BTreeMap::new(),
        }
    }
}

impl<'a> InventoryReader<'a> {
    pub(crate) fn materialized(archive: &'a Archive, snapshot: &'a Snapshot) -> Self {
        Self {
            archive,
            view: InventoryView::Materialized(snapshot),
            tree: RefCell::new(Tree::new(&archive.db)),
        }
    }

    pub(crate) fn paged(archive: &'a Archive, manifest: Manifest) -> Self {
        Self {
            archive,
            view: InventoryView::Paged(manifest),
            tree: RefCell::new(Tree::new(&archive.db)),
        }
    }

    pub(crate) fn id(&self) -> Result<Id> {
        match &self.view {
            InventoryView::Materialized(snapshot) => snapshot.id(),
            InventoryView::Paged(manifest) => manifest.id(),
        }
    }

    pub(crate) fn member_count(&self) -> usize {
        match &self.view {
            InventoryView::Materialized(snapshot) => snapshot.objects.len(),
            InventoryView::Paged(manifest) => usize::try_from(manifest.count).unwrap_or(usize::MAX),
        }
    }

    pub(crate) fn deposit_manifest(&self) -> Result<Id> {
        let manifest = match &self.view {
            InventoryView::Materialized(snapshot) => snapshot.manifest(),
            InventoryView::Paged(manifest) => manifest,
        };
        self.archive.deposit_manifest_blob(manifest)
    }

    pub(crate) fn may_be_notice(&self, id: Id) -> bool {
        id.is_record() && {
            self.resolve(id)
                .ok()
                .and_then(|(bytes, _)| Record::decode(&bytes).ok())
                .is_none_or(|record| {
                    crate::profile::supported_profile(record.profile).is_none()
                        || record.kind == crate::profile::Kind::Notice as u64
                })
        }
    }

    pub(crate) fn evidence_walk(
        &self,
        roots: &[Id],
        recorded_reading: Option<Id>,
        budget: usize,
    ) -> super::DependencyWalk {
        self.archive.dependency_walk(
            roots,
            budget,
            48,
            |id, _| Some(id) == recorded_reading,
            |key| Ok(self.resolve(key)?.0),
        )
    }

    pub(crate) fn source(&self) -> &str {
        match &self.view {
            InventoryView::Materialized(snapshot) => &snapshot.source,
            InventoryView::Paged(manifest) => &manifest.source,
        }
    }

    pub(crate) fn contains(&self, id: Id) -> Result<bool> {
        match &self.view {
            InventoryView::Materialized(snapshot) => Ok(snapshot.objects.contains(&id)),
            InventoryView::Paged(manifest) => Ok(self
                .tree
                .borrow_mut()
                .get(manifest.inventory, &id.to_string())?
                == Some(id)),
        }
    }

    pub(super) fn has_exchange_scope(&self) -> Result<bool> {
        if let InventoryView::Materialized(snapshot) = &self.view
            && !snapshot.inherited_access.is_empty()
        {
            return Ok(true);
        }
        Ok(self.archive.exchange_access_scope(self.id()?)?.is_some())
    }

    /// Carry this enclosing view's read constraints into a separately committed inner cut.
    pub(crate) fn inherit_access_into(&self, inner: &mut Snapshot) -> Result<()> {
        if let InventoryView::Materialized(parent) = &self.view {
            inner.inherited_access.clone_from(&parent.inherited_access);
        }
        if let Some(scope) = self.archive.exchange_access_scope(self.id()?)?
            && !inner.inherited_access.contains(&scope)
        {
            inner.inherited_access.push(scope);
        }
        Ok(())
    }

    pub(crate) fn covers(&self, required: &Snapshot) -> Result<bool> {
        let manifest = match &self.view {
            InventoryView::Materialized(view) => {
                return Ok(required.objects.is_subset(&view.objects));
            }
            InventoryView::Paged(manifest) => manifest,
        };
        let count = required.objects.len() as u64;
        if count == 0 {
            return Ok(true);
        }
        if count > manifest.count {
            return Ok(false);
        }
        if required.manifest.inventory == manifest.inventory {
            return Ok(count == manifest.count);
        }

        // Sparse horizons are cheaper to verify by authenticated point lookup.
        // For similarly sized cuts, merge the ordered stream without retaining the selected cut.
        if count <= manifest.count / 8 {
            for &id in &required.objects {
                if self
                    .tree
                    .borrow_mut()
                    .get(manifest.inventory, &id.to_string())?
                    != Some(id)
                {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let mut wanted = required.objects.iter().copied();
        let mut next = wanted.next();
        manifest.scan_with(
            None,
            |id| self.tree.borrow_mut().read(id),
            |id| {
                if let Some(target) = next {
                    if id > target {
                        return Ok(false);
                    }
                    if id == target {
                        next = wanted.next();
                    }
                }
                Ok(next.is_some())
            },
        )?;
        Ok(next.is_none())
    }

    pub(crate) fn resolve(&self, id: Id) -> Result<(Vec<u8>, Id)> {
        self.resolve_for(id, "read")
    }

    /// Check the grant and stored length before fetching any bytes of an ordered chunk.
    pub(crate) fn resolve_chunk(
        &self,
        id: Id,
        remaining: u64,
        usage: super::AccessUse<'_>,
    ) -> Result<(Vec<u8>, Id)> {
        use crate::payload::PayloadCheckOutcome::{
            InputUnavailable, IntegrityMismatch, InvalidDescriptor,
        };
        ensure!(!id.is_record(), InvalidDescriptor);
        self.archive.with_read_view(|| {
            let access = self
                .read_access(id, matches!(usage, super::AccessUse::Purpose("read")))
                .context(InputUnavailable)?;
            self.archive
                .check_access(access, |policy| usage.permits(policy))
                .context(InputUnavailable)?;
            ensure!(
                self.archive.size(id).context(InputUnavailable)? as u64 <= remaining,
                IntegrityMismatch
            );
            self.archive
                .raw_catalog_bytes(id)
                .map_err(crate::payload::input_error)?
                .context(InputUnavailable)
        })
    }

    fn resolve_for(&self, id: Id, purpose: &str) -> Result<(Vec<u8>, Id)> {
        match &self.view {
            InventoryView::Materialized(snapshot) => self.archive.resolve_with(
                snapshot,
                id,
                purpose == "read",
                super::AccessUse::Purpose(purpose),
            ),
            InventoryView::Paged(manifest) => self.archive.resolve_member_in(
                manifest,
                id,
                purpose,
                purpose == "read",
                &mut self.tree.borrow_mut(),
            ),
        }
    }

    pub(crate) fn read(&self, id: Id) -> Result<Document> {
        self.read_for(id, "read")
    }

    pub(crate) fn read_with_binding(&self, id: Id) -> Result<(Document, Id, Id)> {
        let (bytes, access) = self.resolve(id)?;
        let (document, profile) =
            Archive::decode_document_with_profile(&bytes, |key| Ok(self.resolve(key)?.0))?;
        Ok((document, profile, access))
    }

    pub(crate) fn read_for(&self, id: Id, purpose: &str) -> Result<Document> {
        self.archive
            .read_document_for(id, purpose, |key, usage| self.resolve_for(key, usage))
    }

    pub(crate) fn read_bounded(
        &self,
        id: Id,
        budget: &mut InventoryReadBudget,
    ) -> Result<Document> {
        self.archive.read_with(id, |key| {
            if let Some(profile) = budget.profiles.get(&key) {
                return Ok(profile.clone());
            }
            let bytes = self.resolve_bounded(key, budget)?;
            if key != id {
                budget.profiles.insert(key, bytes.clone());
            }
            Ok(bytes)
        })
    }

    /// Check membership and permission, then charge before reading and verifying the bytes.
    pub(crate) fn resolve_bounded(
        &self,
        id: Id,
        budget: &mut InventoryReadBudget,
    ) -> Result<Vec<u8>> {
        self.readable_bounded(id, budget)?;
        budget.bytes.charge(self.archive.size(id)?)?;
        Ok(self
            .archive
            .raw_catalog_bytes(id)?
            .context("unavailable")?
            .0)
    }

    pub(crate) fn readable_bounded(&self, id: Id, budget: &mut InventoryReadBudget) -> Result<()> {
        let access = self.read_access(id, true)?;
        let permitted = if let Some(&permitted) = budget.read_policies.get(&access) {
            permitted
        } else {
            budget.bytes.charge(self.archive.size(access)?)?;
            let permitted = self
                .archive
                .check_access(access, |policy| allows(policy, "read"))
                .is_ok();
            budget.read_policies.insert(access, permitted);
            permitted
        };
        ensure!(permitted, "use withheld");
        Ok(())
    }

    pub(crate) fn explain(
        &self,
        roots: &[Id],
        purpose: &str,
        budget: usize,
        depth: usize,
    ) -> super::Closure {
        self.archive
            .dependency_walk(
                roots,
                budget,
                depth,
                |_, _| false,
                |key| Ok(self.resolve_for(key, purpose)?.0),
            )
            .closure
    }

    pub(crate) fn readable(&self, id: Id) -> Result<Id> {
        let access = self.read_access(id, true)?;
        self.archive
            .check_access(access, |policy| allows(policy, "read"))?;
        Ok(access)
    }

    pub(super) fn read_access(&self, id: Id, point_read: bool) -> Result<Id> {
        match &self.view {
            InventoryView::Materialized(snapshot) => {
                self.archive.snapshot_read_access(snapshot, id, point_read)
            }
            InventoryView::Paged(manifest) => self.archive.read_access_with(
                id,
                |key| {
                    Ok(self
                        .tree
                        .borrow_mut()
                        .get(manifest.inventory, &key.to_string())?
                        == Some(key))
                },
                |access| {
                    self.archive.require_point_scope(
                        id,
                        access,
                        point_read.then(|| manifest.id()).transpose()?,
                    )?;
                    self.archive
                        .require_exchange_access(manifest.id()?, id, access, point_read)
                },
            ),
        }
    }

    pub(crate) fn records_after(&self, after: Option<Id>, limit: usize) -> Result<Vec<Id>> {
        match &self.view {
            InventoryView::Materialized(snapshot) => {
                Ok(snapshot.records_after(after).take(limit).collect())
            }
            InventoryView::Paged(manifest) => {
                manifest.record_page(&mut self.tree.borrow_mut(), after, limit)
            }
        }
    }
}

// A caller owns the write transaction. A previously known head retains its local status.
/// Call after verifying and installing every supplied witness in the admission transaction.
pub(super) fn save_imported_head(db: &Connection, head: Id, snapshot: &Snapshot) -> Result<()> {
    let id = head.to_string();
    if db.execute(
        "INSERT OR IGNORE INTO heads VALUES(?,?)",
        params![id, snapshot.bytes()?],
    )? != 0
    {
        db.execute("INSERT INTO rep_imported_heads VALUES(?)", [&id])?;
    }
    Ok(())
}

impl Archive {
    pub(crate) fn inventory_reader(&self, head: Id) -> Result<InventoryReader<'_>> {
        Ok(InventoryReader::paged(self, self.active_manifest(head)?))
    }

    #[cfg(test)]
    pub(crate) fn linked_snapshot(&self, view: &Snapshot, id: Id) -> Result<Snapshot> {
        self.linked_snapshot_in(&InventoryReader::materialized(self, view), id)
    }

    pub(crate) fn linked_snapshot_in(
        &self,
        view: &InventoryReader<'_>,
        id: Id,
    ) -> Result<Snapshot> {
        let mut snapshot = self.load_snapshot_packet(id, &view.resolve(id)?.0)?;
        view.inherit_access_into(&mut snapshot)?;
        Ok(snapshot)
    }

    pub(super) fn require_snapshot_exchange_access(
        &self,
        snapshot: &Snapshot,
        id: Id,
        access: Id,
        point_read: bool,
    ) -> Result<()> {
        self.require_exchange_access(snapshot.manifest.id()?, id, access, point_read)?;
        for &scope in &snapshot.inherited_access {
            self.require_exchange_access(scope, id, access, point_read)?;
        }
        Ok(())
    }

    fn load_snapshot_packet(&self, id: Id, bytes: &[u8]) -> Result<Snapshot> {
        let mut s = Snapshot::decode_header(id, bytes)?;
        s.load_pages(&self.db)?;
        Ok(s)
    }

    /// Store the manifest for later replay. A prior withdrawal returns
    /// `ArchiveError::SnapshotManifestWithdrawn` and keeps the bytes unavailable.
    pub fn deposit_manifest(&self, snapshot: &Snapshot) -> Result<Id> {
        self.deposit_manifest_blob(snapshot.manifest())
    }

    fn deposit_manifest_blob(&self, manifest: &Manifest) -> Result<Id> {
        let deposit = self.blob(&manifest.bytes()?, Id::blob(PUBLIC))?;
        ensure!(
            deposit.availability == ObjectAvailability::Available,
            ArchiveError::SnapshotManifestWithdrawn
        );
        Ok(deposit.id)
    }

    pub fn snapshot(&self, source: &str, parents: BTreeSet<Id>) -> Result<Snapshot> {
        self.head(self.snapshot_id(source, parents)?)
    }

    /// Seal all locally available members without materializing the inventory. A compatible
    /// full parent reuses its trees and reads only catalog rows deposited since that parent.
    pub fn snapshot_id(&self, source: &str, parents: BTreeSet<Id>) -> Result<Id> {
        inventory::validate_parents(&parents)?;
        let tx = self.write_transaction()?;
        let (water, epoch) = self.archive_revision()?;
        let encoded = serde_json::to_string(&parents)?;
        let existing: Option<String> = self
            .db
            .query_row(
                "SELECT id FROM archive_seals
             WHERE source=? AND parents=? AND high_water=? AND epoch=? ORDER BY rowid DESC LIMIT 1",
                params![source, encoded, water, epoch],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            let id = id.parse()?;
            return Ok(id);
        }
        let mut base = None;
        let mut after = 0_i64;
        for parent in &parents {
            if let Some((previous, parent_epoch, withdrawal_serial)) = self
                .db
                .query_row(
                    "SELECT high_water,epoch,withdrawal_serial
                     FROM archive_seals WHERE id=? AND source=?",
                    params![parent.to_string(), source],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()?
                && (base.is_none() || previous > after)
                && (parent_epoch == epoch
                    || self.full_parent_available(*parent, withdrawal_serial)?)
            {
                base = Some(*parent);
                after = previous;
            }
        }
        let mut q = self.db.prepare(
            "SELECT d.id FROM archive_deposits d JOIN objects o ON o.id=d.id
             WHERE d.serial>? AND d.serial<=? AND o.data IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM archive_point_only WHERE id=d.id) ORDER BY d.serial",
        )?;
        let rows = q.query_map(params![after, water], |r| r.get::<_, String>(0))?;
        let ids = rows.map(|r| r?.parse());
        let head = self.seal_ids(source, &parents, base, ids, &BTreeSet::new())?;
        self.db.execute(
            "INSERT INTO archive_seals(id,source,parents,high_water,epoch,withdrawal_serial)
             VALUES(?,?,?,?,?,(SELECT coalesce(max(serial),0) FROM custody_withdrawal_log))
             ON CONFLICT(id) DO UPDATE SET high_water=excluded.high_water,epoch=excluded.epoch,
                 withdrawal_serial=excluded.withdrawal_serial",
            params![head.to_string(), source, encoded, water, epoch],
        )?;
        tx.commit()?;
        Ok(head)
    }

    fn full_parent_available(&self, parent: Id, withdrawal_serial: i64) -> Result<bool> {
        // The parent already excludes withdrawals recorded at its seal.
        let mut query = self.db.prepare_cached(
            "SELECT object FROM custody_withdrawal_log WHERE serial>? ORDER BY serial",
        )?;
        let mut rows = query.query([withdrawal_serial])?;
        let Some(first) = rows.next()? else {
            return Ok(true);
        };
        let inventory = self.custody_head(parent)?.inventory;
        let mut tree = Tree::new(&self.db);
        let mut row = Some(first);
        while let Some(withdrawn) = row {
            let id: String = withdrawn.get(0)?;
            if tree.get(inventory, &id)?.is_some() {
                return Ok(false);
            }
            row = rows.next()?;
        }
        Ok(true)
    }
    /// Continue one explicitly requested full lineage. Resolve the tip and seal under one lock.
    pub fn continue_snapshot(&self, source: &str) -> Result<Id> {
        self.continue_local_tip(Some(source))
    }

    /// Continue a full local tip, inferring the source when only one is eligible.
    pub fn continue_local_tip(&self, source: Option<&str>) -> Result<Id> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        // A withdrawal may rebuild the custody tree. Full seal parents still identify
        // the tips it continued even when the physical ancestry had to be rebuilt.
        let mut query = self.db.prepare(
            "WITH live_tips AS (
                 SELECT t.head,s.high_water,s.epoch,t.source FROM custody_tips t
                 LEFT JOIN archive_seals s ON s.id=t.head
                 WHERE (?1 IS NULL OR t.source=?1) AND NOT EXISTS (
                     SELECT 1 FROM archive_seal_parents p
                     WHERE p.source=t.source AND p.parent=t.head
                 )
             )
             SELECT head,high_water,epoch,source FROM live_tips
             WHERE ?1 IS NOT NULL OR source IN (
                 SELECT source FROM live_tips WHERE high_water IS NOT NULL
             )",
        )?;
        let mut rows = query.query([source])?;
        let mut full = None;
        let mut competing_append = false;
        while let Some(row) = rows.next()? {
            let id: Id = row.get::<_, String>(0)?.parse()?;
            if let Some(water) = row.get::<_, Option<i64>>(1)? {
                ensure!(full.is_none(), ArchiveError::AmbiguousTip);
                full = Some((id, water, row.get::<_, i64>(2)?, row.get::<_, String>(3)?));
            } else {
                let tip = self.custody_head(id)?;
                // Selected cuts build a new tree. Explicit custody appends bootstrap a
                // lineage or name their physical parent as their sole origin.
                let append = tip.bootstrap
                    || tip.parent.is_some_and(|parent| {
                        tip.origins.len() == 1 && tip.origins.contains(&parent)
                    });
                competing_append |= append;
            }
        }
        drop(rows);
        let (parent, water, epoch, source) = full.ok_or(ArchiveError::NoFullTip)?;
        ensure!(!competing_append, ArchiveError::AmbiguousTip);
        self.snapshot_header(parent)?;
        let head = if (water, epoch) == self.archive_revision()? {
            parent
        } else {
            self.snapshot_id(&source, [parent].into())?
        };
        tx.commit()?;
        Ok(head)
    }

    pub(crate) fn archive_revision(&self) -> Result<(i64, i64)> {
        Ok(self.db.query_row(
            "SELECT (SELECT coalesce(max(serial),0) FROM archive_deposits),withdrawn
             FROM archive_epoch WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    pub(super) fn latest_full_seal(&self) -> Result<Option<(Id, String, i64, i64)>> {
        let seal: Option<(String, String, i64, i64)> = self
            .db
            .query_row(
                "SELECT id,source,high_water,epoch FROM archive_seals ORDER BY rowid DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        seal.map(|(id, source, water, epoch)| Ok((id.parse()?, source, water, epoch)))
            .transpose()
    }

    /// Describe the current local work without sealing or preparing search data.
    pub fn status(&self) -> Result<super::ArchiveStatus> {
        self.with_read_view(|| {
            let full = self.latest_full_seal()?;
            let pin = self.search_pin()?;
            let search_head = self.default_search_head(pin, full.as_ref().map(|seal| seal.0))?;

            let pending_objects: i64 = self
                .db
                .prepare_cached(
                    "SELECT count(*) FROM archive_deposits d JOIN objects o ON o.id=d.id
                 WHERE d.serial>? AND o.data IS NOT NULL
                   AND NOT EXISTS(SELECT 1 FROM archive_point_only p WHERE p.id=d.id)",
                )?
                .query_row([full.as_ref().map_or(0, |seal| seal.2)], |row| row.get(0))?;
            let (_, current_epoch) = self.archive_revision()?;
            Ok(super::ArchiveStatus {
                reservation_ledger: self.reservation_ledger()?,
                search_head,
                search_pinned: pin.is_some(),
                pending_objects: u64::try_from(pending_objects)?,
                full_snapshot: full.map(|(id, source, _, epoch)| super::WorkingSnapshot {
                    id,
                    source,
                    withdrawals_since: current_epoch - epoch,
                }),
            })
        })
    }

    pub(super) fn register_snapshot(&self, m: &Manifest, imported: bool) -> Result<()> {
        let id = m.id()?.to_string();
        if self.db.execute(
            "INSERT OR IGNORE INTO heads VALUES(?,?)",
            params![id, m.bytes()?],
        )? != 0
            && imported
        {
            self.db
                .execute("INSERT INTO rep_imported_heads VALUES(?)", [id])?;
        }
        Ok(())
    }
    pub fn seal_members(
        &self,
        source: &str,
        parents: BTreeSet<Id>,
        objects: BTreeSet<Id>,
    ) -> Result<Snapshot> {
        self.seal_members_withheld(source, parents, objects, &BTreeSet::new())
    }

    pub(super) fn seal_members_withheld(
        &self,
        source: &str,
        parents: BTreeSet<Id>,
        objects: BTreeSet<Id>,
        withheld: &BTreeSet<Id>,
    ) -> Result<Snapshot> {
        ensure!(
            withheld.is_subset(&objects),
            "withheld member outside inventory"
        );
        let tx = self.write_transaction()?;
        let head = self.seal_ids(
            source,
            &parents,
            None,
            objects.iter().copied().map(Ok),
            withheld,
        )?;
        let snapshot = self.head(head)?;
        ensure!(snapshot.objects == objects, "sealed inventory differs");
        tx.commit()?;
        Ok(snapshot)
    }
    fn seal_ids(
        &self,
        source: &str,
        parents: &BTreeSet<Id>,
        mut cursor: Option<Id>,
        ids: impl Iterator<Item = Result<Id>>,
        withheld: &BTreeSet<Id>,
    ) -> Result<Id> {
        let mut items = Vec::new();
        let mut total = 0;
        for id in ids {
            let id = id?;
            let review_withheld = withheld.contains(&id);
            let raw = if review_withheld { None } else { self.raw(id)? };
            let absent = raw.is_none();
            let (bytes, access) = match raw {
                Some(pair) => pair,
                None if review_withheld => (Vec::new(), super::sharing::review_withheld_access()),
                None => {
                    let known: Option<String> = self
                        .db
                        .query_row(
                            "SELECT access FROM objects WHERE id=?",
                            [id.to_string()],
                            |r| r.get(0),
                        )
                        .optional()?;
                    (
                        Vec::new(),
                        known.map_or(Ok(Id::blob(PUBLIC)), |s| s.parse())?,
                    )
                }
            };
            if !items.is_empty() && (items.len() == MEMBERS || total + bytes.len() > BATCH_BYTES) {
                cursor = Some(
                    self.admit_batch(source, cursor, &items, parents, false)?
                        .head,
                );
                items.clear();
                total = 0;
            }
            total += bytes.len();
            items.push(Item {
                member: Member {
                    id,
                    access,
                    position: None,
                    absent,
                },
                bytes,
            });
        }
        let head = self
            .admit_batch(source, cursor, &items, parents, false)?
            .head;
        let manifest = self.custody_head(head)?.manifest()?;
        self.register_snapshot(&manifest, false)?;
        Ok(head)
    }
    /// Seal the readable forward dependency closure of explicitly selected objects.
    pub fn selected_snapshot(
        &self,
        source: &str,
        parents: BTreeSet<Id>,
        roots: BTreeSet<Id>,
    ) -> Result<Snapshot> {
        ensure!(!roots.is_empty(), "no snapshot roots selected");
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let mut pending: Vec<_> = roots.iter().copied().collect();
        let mut objects = roots;
        while let Some(id) = pending.pop() {
            let (bytes, access) = self
                .raw(id)?
                .context("selected object or dependency is unavailable")?;
            self.check_access(access, |policy| crate::profile::allows(policy, "read"))?;
            let record = id.is_record().then(|| Record::decode(&bytes)).transpose()?;
            // Blob access is custody metadata outside the hashed payload. Record
            // inputs also carry the profile and each ordered evidence reference.
            for dependency in std::iter::once(access).chain(record.iter().flat_map(Record::inputs))
            {
                if objects.insert(dependency) {
                    pending.push(dependency);
                }
            }
        }
        let snapshot = self.seal_members(source, parents, objects)?;
        tx.commit()?;
        Ok(snapshot)
    }

    pub fn save(&self, s: &Snapshot) -> Result<Id> {
        s.validate_header()?;
        let id = s.id()?;
        s.manifest.verify(id)?;
        // A standalone snapshot supplies no historical manifest packets. Store its main proof.
        let (members, pages) = s.manifest().witness(&s.pages)?;
        ensure!(members == s.objects, "inconsistent snapshot inventory");
        inventory::install(&self.db, &pages)?;
        let bytes = s.bytes()?;
        self.db.execute(
            "INSERT OR IGNORE INTO heads VALUES(?,?)",
            params![id.to_string(), bytes],
        )?;
        Ok(id)
    }
    pub(super) fn active_manifest(&self, head: Id) -> Result<Manifest> {
        Ok(self.snapshot_header(head)?.manifest)
    }
    pub(super) fn resolve_member(
        &self,
        m: &Manifest,
        id: Id,
        purpose: &str,
        point_read: bool,
    ) -> Result<(Vec<u8>, Id)> {
        self.resolve_member_in(
            m,
            id,
            purpose,
            point_read,
            &mut super::custody::tree::Tree::new(&self.db),
        )
    }
    pub(super) fn resolve_member_in(
        &self,
        m: &Manifest,
        id: Id,
        purpose: &str,
        point_read: bool,
        tree: &mut super::custody::tree::Tree<'_>,
    ) -> Result<(Vec<u8>, Id)> {
        ensure!(
            tree.get(m.inventory, &id.to_string())? == Some(id),
            "outside snapshot"
        );
        self.resolve_inventory_member(m, id, purpose, point_read, tree)
    }
    /// The caller has just visited this member in a verified membership walk.
    pub(super) fn resolve_inventory_member(
        &self,
        m: &Manifest,
        id: Id,
        purpose: &str,
        point_read: bool,
        tree: &mut super::custody::tree::Tree<'_>,
    ) -> Result<(Vec<u8>, Id)> {
        let (bytes, access) = self.raw_catalog_bytes(id)?.context("unavailable")?;
        ensure!(
            tree.get(m.inventory, &access.to_string())? == Some(access),
            "missing access descriptor"
        );
        let head = m.id()?;
        self.require_point_scope(id, access, point_read.then_some(head))?;
        self.require_exchange_access(head, id, access, point_read)?;
        let usage = super::AccessUse::Purpose(purpose);
        self.check_access(access, |policy| usage.permits(policy))?;
        usage.check_sources(id, &bytes, || Ok(InventoryReader::paged(self, m.clone())))?;
        Ok((bytes, access))
    }
    /// Check a payload and its access descriptor through their authenticated inventory paths.
    pub fn active_manifest_id(&self, head: Id) -> Result<Id> {
        self.active_manifest(head)?.id()
    }

    /// Resolve and decode both the record and its profile against the same inventory and custody cut.
    pub fn read_head(&self, head: Id, id: Id, purpose: &str) -> Result<crate::profile::Document> {
        self.with_read_view(|| {
            self.read_document_for(id, purpose, |input, usage| {
                self.point_member(head, input, usage)
            })
        })
    }

    pub fn resolve_head(&self, head: Id, id: Id, purpose: &str) -> Result<Vec<u8>> {
        self.with_read_view(|| Ok(self.point_member(head, id, purpose)?.0))
    }
    pub fn head(&self, id: Id) -> Result<Snapshot> {
        let mut snapshot = self.snapshot_header(id)?;
        snapshot.load_pages(&self.db)?;
        Ok(snapshot)
    }

    pub(crate) fn snapshot_header(&self, id: Id) -> Result<Snapshot> {
        let b: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT manifest FROM heads WHERE id=?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if b.is_none()
            && let Some(h) = self.custody_head_if_present(id)?
        {
            return Ok(Snapshot::header(h.manifest()?));
        }
        let b = match b {
            Some(b) => b,
            None => {
                self.raw(id)?
                    .filter(|(_, acl)| *acl == Id::blob(PUBLIC))
                    .context(super::ArchiveError::UnknownSnapshot)?
                    .0
            }
        };
        id.verify(&b)?;
        Snapshot::decode_header(id, &b)
    }

    /// Resolve a linked receipt inventory using only evidence in the caller's view.
    pub(crate) fn receipt_horizon(&self, view: &Snapshot, id: Id) -> Result<Snapshot> {
        self.receipt_horizon_in(&InventoryReader::materialized(self, view), id)
    }

    pub(crate) fn receipt_horizon_in(
        &self,
        view: &InventoryReader<'_>,
        id: Id,
    ) -> Result<Snapshot> {
        let snapshot = self.linked_snapshot_in(view, id)?;
        ensure!(
            view.covers(&snapshot)?,
            super::ArchiveError::ReceiptInventoryOutsideView
        );
        Ok(snapshot)
    }

    pub(crate) fn local_receipt_horizon(&self, id: Id) -> Result<Snapshot> {
        // A linked packet can carry witnesses while relying on its enclosing cut for access.
        // Direct replay uses only a horizon the archive already recognizes on its own.
        let admitted: bool = self
            .db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM heads WHERE id=?1
                UNION ALL SELECT 1 FROM custody_heads WHERE id=?1)",
            )?
            .query_row([id.to_string()], |row| row.get(0))?;
        ensure!(admitted, super::ArchiveError::ReceiptHorizonNotAdmitted);
        self.load_snapshot_packet(id, &self.resolve_local(id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_deposits_and_seals_follow_the_outer_commit_or_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.sqlite");
        let archive = Archive::open(&path)?;
        let peer = Archive::open_for_read(&path)?;
        let payload = vec![42; crate::store::custody::BLOCK + 1];
        let deposit = || -> Result<_> {
            let id = archive.blob(&payload, Id::blob(PUBLIC))?.id;
            let head = archive.snapshot_id("batch", BTreeSet::new())?;
            assert_eq!(archive.resolve_head(head, id, "read")?, payload);
            assert!(peer.head(head).is_err());
            Ok((head, id))
        };
        let batch = archive.db.unchecked_transaction()?;
        let (head, id) = deposit()?;
        batch.rollback()?;
        assert!(archive.raw(id)?.is_none() && archive.head(head).is_err());
        let retry = archive.db.unchecked_transaction()?;
        assert_eq!(deposit()?, (head, id));
        retry.commit()?;
        assert_eq!(peer.resolve_head(head, id, "read")?, payload);
        Ok(())
    }

    #[test]
    fn continuing_a_cached_full_seal_checks_its_logical_parents() -> Result<()> {
        let archive = Archive::memory()?;
        let mut manifest = archive.snapshot("valid", BTreeSet::new())?.manifest;
        manifest.source = "cached".into();
        manifest.parents = [Id::record(b"question")].into();
        let id = manifest.id()?.to_string();
        archive.register_snapshot(&manifest, false)?;
        archive
            .db
            .execute("INSERT INTO custody_tips VALUES('cached',?)", [&id])?;
        let (water, epoch) = archive.archive_revision()?;
        archive.db.execute(
            "INSERT INTO archive_seals(id,source,parents,high_water,epoch,withdrawal_serial)
             VALUES(?,'cached',?,?,?,0)",
            params![id, serde_json::to_string(&manifest.parents)?, water, epoch],
        )?;
        let error = archive.continue_snapshot("cached").unwrap_err();
        assert_eq!(
            error.downcast_ref(),
            Some(&ArchiveError::InvalidSnapshotParent)
        );
        Ok(())
    }

    #[test]
    fn an_earlier_cut_inherits_withheld_evidence_from_the_review_view() -> Result<()> {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let sample = archive.blob(b"protected sample", public)?.id;
        let method = archive.blob(b"shared method", public)?.id;
        let mut sealed = archive.snapshot("precommitment", Default::default())?;
        let review = archive.seal_members_withheld(
            "review",
            [sealed.id()?].into(),
            sealed.objects.clone(),
            &[sample].into(),
        )?;
        InventoryReader::materialized(&archive, &review).inherit_access_into(&mut sealed)?;
        assert!(archive.resolve(&sealed, sample, "read").is_err());
        assert_eq!(archive.resolve(&sealed, method, "read")?, b"shared method");
        Ok(())
    }
}
