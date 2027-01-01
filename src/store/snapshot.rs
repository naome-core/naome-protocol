//! Snapshot identity, local catalog storage, and scoped manifest reads.
use super::{
    AccessUse, Archive, ArchiveError, ArchiveLimits, Manifest, NotVisible, ObjectAvailability,
    RecordCursor, UnscannedRecords,
    custody::{BATCH_BYTES, Item, MEMBERS, tree::Tree},
    inventory, scalar,
};
use crate::prelude::*;
use crate::{
    profile::{PROFILE_ID, PUBLIC_ID},
    wire::Record,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    cell::{Cell, RefCell},
    ops::Bound::{Excluded, Unbounded},
    rc::Rc,
};

// A withdrawal can require a new physical tree. A declared local successor
// still supersedes its seal parent for navigation and continuation.
pub(super) const LIVE_TIPS: &str = "
    SELECT head, source FROM custody_tips t
    WHERE (?1 IS NULL OR source=?1) AND NOT EXISTS (
        SELECT 1 FROM archive_seal_parents p WHERE p.source=t.source AND p.parent=t.head
    )";

/// The manifest and its verified members are exposed together, read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SnapshotView {
    pub(crate) manifest: Manifest,
    #[serde(skip)]
    pub objects: IdSet,
}

impl std::ops::Deref for SnapshotView {
    type Target = Manifest;
    fn deref(&self) -> &Manifest {
        &self.manifest
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    #[serde(rename = "manifest")]
    view: SnapshotView,
    // Snapshot owns an immutable manifest. A free-standing Manifest is mutable
    // and must still derive its commitment from its current bytes on every call.
    #[serde(skip)]
    commitment: Id,
    #[serde(skip)]
    inherited_access: Vec<Id>,
}
impl std::ops::Deref for Snapshot {
    type Target = SnapshotView;
    fn deref(&self) -> &SnapshotView {
        &self.view
    }
}

impl Manifest {
    pub(super) fn decode(id: Id, bytes: &[u8]) -> Result<Self> {
        id.verify(bytes)?;
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.verify(id)?;
        Ok(manifest)
    }
    pub(super) fn load(self, db: &Connection) -> Result<Snapshot> {
        let mut objects = BTreeSet::new();
        self.members(db, |id| {
            objects.insert(id);
            Ok(())
        })?;
        Ok(Snapshot {
            commitment: self.id()?,
            view: SnapshotView {
                manifest: self,
                objects,
            },
            inherited_access: Vec::new(),
        })
    }
}

impl Snapshot {
    /// Compact header committed by the head identifier.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn id(&self) -> Result<Id> {
        Ok(self.commitment)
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

/// Select a paged head or use a verified snapshot with its enclosing access constraints.
#[derive(Clone, Copy)]
pub enum Inventory<'a> {
    Head(Id),
    Snapshot(&'a Snapshot),
}

impl From<Id> for Inventory<'_> {
    fn from(head: Id) -> Self {
        Self::Head(head)
    }
}

impl<'a> From<&'a Snapshot> for Inventory<'a> {
    fn from(view: &'a Snapshot) -> Self {
        Self::Snapshot(view)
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
    // Optional operation-wide allowance for implicit reads, including nested proof walks.
    read_budget: Option<RefCell<ReadBudget>>,
    head: Id,
    pub(super) tree: RefCell<Tree<'a>>,
    // The pinned roots are immutable. Never cache a permission or a withdrawal decision.
    pub(super) proofs: RefCell<BTreeMap<Id, Option<super::custody::Head>>>,
}

#[derive(thiserror::Error, Debug)]
#[error("inventory payload read budget exhausted")]
pub struct InventoryBudgetExceeded;

/// Logical byte allowance and the policies and profiles already charged in this view.
/// Only the remaining byte count may cross a horizon boundary.
#[derive(Default)]
pub(crate) struct ReadBudget {
    allowance: Rc<Allowance>,
    read_policies: BTreeMap<Id, bool>,
    profile_read: bool,
}

#[derive(Default)]
struct Allowance {
    remaining: Cell<usize>,
    refused: Cell<bool>,
}

impl ReadBudget {
    pub(crate) fn standard() -> Self {
        Self::new(crate::evaluation::default_byte_limit())
    }

    pub(crate) fn new(remaining: usize) -> Self {
        let quota = Self::default();
        quota.allowance.remaining.set(remaining);
        quota
    }

    /// Independent verifications share the allowance, never cached authority.
    pub(crate) fn shared_allowance(&self) -> Self {
        Self {
            allowance: self.allowance.clone(),
            read_policies: BTreeMap::new(),
            profile_read: false,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.allowance.remaining.get()
    }

    pub(crate) fn refused(&self) -> bool {
        self.allowance.refused.get()
    }

    pub(crate) fn charge(&self, size: usize) -> Result<()> {
        let Some(left) = self.remaining().checked_sub(size) else {
            // Callers may turn read failures into gaps. Remember the cause even then.
            self.allowance.refused.set(true);
            return Err(InventoryBudgetExceeded.into());
        };
        self.allowance.remaining.set(left);
        Ok(())
    }
}

impl<'a> InventoryReader<'a> {
    pub(crate) fn materialized(archive: &'a Archive, snapshot: &'a Snapshot) -> Self {
        Self::new(
            archive,
            snapshot.commitment,
            InventoryView::Materialized(snapshot),
        )
    }

    pub(super) fn paged(archive: &'a Archive, manifest: Manifest) -> Result<Self> {
        Ok(Self::new(
            archive,
            manifest.id()?,
            InventoryView::Paged(manifest),
        ))
    }

    fn new(archive: &'a Archive, head: Id, view: InventoryView<'a>) -> Self {
        Self {
            archive,
            view,
            read_budget: None,
            head,
            tree: RefCell::new(Tree::new(&archive.db)),
            proofs: RefCell::default(),
        }
    }

    pub(crate) fn with_read_budget(mut self, bytes: &ReadBudget) -> Self {
        self.read_budget = Some(RefCell::new(bytes.shared_allowance()));
        self
    }

    pub(super) fn manifest(&self) -> &Manifest {
        match &self.view {
            InventoryView::Materialized(snapshot) => snapshot.manifest(),
            InventoryView::Paged(manifest) => manifest,
        }
    }

    pub(crate) fn id(&self) -> Id {
        self.head
    }

    pub(crate) fn member_count(&self) -> usize {
        usize::try_from(self.manifest().count).unwrap_or(usize::MAX)
    }

    pub(crate) fn deposit_manifest(&self) -> Result<Id> {
        self.archive.deposit_manifest_blob(self.manifest())
    }

    pub(crate) fn may_be_notice(&self, id: Id) -> bool {
        id.is_record() && {
            self.resolve(id)
                .ok()
                .and_then(|(bytes, _)| Record::decode(&bytes).ok())
                .is_none_or(|record| {
                    record.profile != *PROFILE_ID
                        || record.kind == crate::profile::Kind::Notice as u64
                })
        }
    }

    pub(crate) fn evidence_walk(&self, roots: &[Id], budget: usize) -> super::Closure {
        self.explain(roots, "read", budget, super::EVIDENCE_DEPTH)
    }

    pub(crate) fn source(&self) -> &str {
        &self.manifest().source
    }

    pub(crate) fn contains(&self, id: Id) -> Result<bool> {
        match &self.view {
            InventoryView::Materialized(snapshot) => Ok(snapshot.objects.contains(&id)),
            InventoryView::Paged(manifest) => self
                .tree
                .borrow_mut()
                .contains_member(manifest.inventory, id),
        }
    }

    pub(super) fn enclosing_heads(&self) -> &[Id] {
        match self.view {
            InventoryView::Materialized(snapshot) => &snapshot.inherited_access,
            InventoryView::Paged(_) => &[],
        }
    }

    /// Carry this enclosing view's read constraints into a separately committed inner cut.
    fn nested(&self, mut inner: Snapshot) -> Snapshot {
        inner.inherited_access = self.enclosing_heads().to_vec();
        if !inner.inherited_access.contains(&self.head) {
            inner.inherited_access.push(self.head);
        }
        inner
    }

    pub(crate) fn linked_snapshot(&self, id: Id) -> Result<Snapshot> {
        let manifest = Manifest::decode(id, &self.resolve(id)?.0)?;
        Ok(self.nested(manifest.load(&self.archive.db)?))
    }

    /// A study may refer to a separately admitted cutoff or to a manifest
    /// inside this view. Both routes require complete membership and inherit
    /// the current permissions before returning the cutoff to any caller.
    pub(crate) fn committed_cut(&self, id: Id) -> Result<Snapshot> {
        let snapshot = match self.archive.head(id) {
            Ok(snapshot) => self.nested(snapshot),
            Err(error) if error.downcast_ref() == Some(&ArchiveError::UnknownSnapshot) => {
                self.linked_snapshot(id)?
            }
            Err(error) => return Err(error),
        };
        ensure!(
            self.covers(&snapshot)?,
            "study cutoff outside outcome history"
        );
        Ok(snapshot)
    }

    /// Resolve a linked receipt inventory using only evidence in the caller's view.
    pub(crate) fn receipt_horizon(&self, id: Id) -> Result<Snapshot> {
        self.covered_snapshot(self.linked_snapshot(id)?)
    }

    /// Reserve the whole linked inventory before traversing its pages.
    pub(crate) fn bounded_horizon(
        &self,
        id: Id,
        remaining: &mut usize,
        bytes: &mut ReadBudget,
    ) -> Result<Snapshot> {
        let manifest = Manifest::decode(id, &self.resolve_bounded(id, bytes)?)?;
        *remaining = remaining
            .checked_sub(usize::try_from(manifest.count)?)
            .context(crate::science::Problem::Budget)?;
        self.covered_snapshot(self.nested(manifest.load(&self.archive.db)?))
    }

    fn covered_snapshot(&self, snapshot: Snapshot) -> Result<Snapshot> {
        ensure!(
            self.covers(&snapshot)?,
            ArchiveError::ReceiptInventoryOutsideView
        );
        Ok(snapshot)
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
                if !self.contains(id)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let mut wanted = required.objects.iter().copied().peekable();
        manifest.scan_with(
            None,
            |id| self.tree.borrow_mut().read(id),
            |id| {
                wanted.next_if_eq(&id);
                Ok(wanted.peek().is_some_and(|target| *target > id))
            },
        )?;
        Ok(wanted.peek().is_none())
    }

    pub(crate) fn resolve(&self, id: Id) -> Result<(Vec<u8>, Id)> {
        self.resolve_for(id, "read")
    }

    /// Check the grant and stored length before fetching any bytes of an ordered chunk.
    pub(crate) fn chunk_reader(&self, usage: AccessUse<'_>) -> impl Fn(Id, u64) -> Result<Vec<u8>> {
        use crate::payload::PayloadCheckOutcome::{InputUnavailable, InvalidDescriptor};
        move |id, remaining| {
            ensure!(!id.is_record(), InvalidDescriptor);
            self.archive.with_read_view(|| {
                self.authorize(id, usage, None).context(InputUnavailable)?;
                let bytes = ReadBudget::new(remaining.try_into().unwrap_or(usize::MAX));
                self.read_payload(id, &bytes)
                    .map_err(crate::payload::input_error)
            })
        }
    }

    pub(super) fn resolve_for(&self, id: Id, purpose: &str) -> Result<(Vec<u8>, Id)> {
        let mut bytes = self.read_budget.as_ref().map(RefCell::borrow_mut);
        self.resolve_with(id, AccessUse::Purpose(purpose), bytes.as_deref_mut())
    }

    /// Check the exact usage and all enclosing scopes. Budgeted readers
    /// authorize before loading; whole-inventory scans can use a single lookup.
    pub(crate) fn resolve_with(
        &self,
        id: Id,
        usage: AccessUse<'_>,
        budget: Option<&mut ReadBudget>,
    ) -> Result<(Vec<u8>, Id)> {
        if let Some(bytes) = budget {
            let access = self.authorize(id, usage, Some(bytes))?;
            let payload = self.read_payload(id, bytes)?;
            usage.check_derivative(id, &payload)?;
            return Ok((payload, access));
        }
        ensure!(self.contains(id)?, NotVisible("outside snapshot"));
        self.resolve_visited(id, usage)
    }

    fn resolve_visited(&self, id: Id, usage: AccessUse<'_>) -> Result<(Vec<u8>, Id)> {
        self.archive.scoped_member(id, usage, |access| {
            self.check_scope(id, access, usage.accepts_point())
        })
    }

    fn check_scope(&self, id: Id, access: Id, point_read: bool) -> Result<()> {
        for grant in super::grant_chain(access) {
            ensure!(
                self.contains(grant)?,
                NotVisible("missing access descriptor")
            );
        }
        self.require_scope(self.head, id, access, point_read, false)?;
        for &scope in self.enclosing_heads() {
            // A point grant at an enclosing horizon cannot authorize a different one.
            self.require_scope(scope, id, access, false, true)?;
        }
        Ok(())
    }

    pub(crate) fn read(&self, id: Id) -> Result<Document> {
        if let Some(bytes) = &self.read_budget {
            let mut bytes = bytes.borrow_mut();
            ensure!(!bytes.refused(), InventoryBudgetExceeded);
            return self.read_bounded(id, &mut bytes);
        }
        Archive::read_with(id, |key| Ok(self.resolve(key)?.0))
    }

    pub(crate) fn read_bounded(&self, id: Id, budget: &mut ReadBudget) -> Result<Document> {
        let mut checked = budget.profile_read;
        let result = Archive::read_checked(id, &mut checked, |key| {
            self.resolve_with(key, AccessUse::Purpose("read"), Some(budget))
        });
        budget.profile_read = checked;
        result.map(|(doc, _)| doc)
    }

    /// Check membership and permission, then charge before reading and verifying the bytes.
    pub(crate) fn resolve_bounded(&self, id: Id, budget: &mut ReadBudget) -> Result<Vec<u8>> {
        Ok(self
            .resolve_with(id, AccessUse::Purpose("read"), Some(budget))?
            .0)
    }

    /// The caller has just verified the grant in this read view.
    pub(super) fn read_payload(&self, id: Id, budget: &ReadBudget) -> Result<Vec<u8>> {
        Ok(self
            .archive
            .catalog_read(id, Some(budget))?
            .context(NotVisible("unavailable"))?
            .0)
    }

    /// Return the grant verified in this view so a proof can cite it without a second lookup.
    pub(crate) fn readable_bounded(&self, id: Id, budget: &mut ReadBudget) -> Result<Id> {
        self.authorize(id, AccessUse::Purpose("read"), Some(budget))
    }

    pub(crate) fn explain(
        &self,
        roots: &[Id],
        purpose: &str,
        budget: usize,
        depth: usize,
    ) -> super::Closure {
        self.archive.dependency_walk(roots, budget, depth, |key| {
            Ok(self.resolve_for(key, purpose)?.0)
        })
    }

    pub(crate) fn readable(&self, id: Id) -> Result<Id> {
        let mut bytes = self.read_budget.as_ref().map(RefCell::borrow_mut);
        self.authorize(id, AccessUse::Purpose("read"), bytes.as_deref_mut())
    }

    /// Only the read purpose can reuse a policy decision. Custom purposes
    /// must pay for their own check and can never inherit a point grant.
    pub(crate) fn authorize(
        &self,
        id: Id,
        usage: AccessUse<'_>,
        budget: Option<&mut ReadBudget>,
    ) -> Result<Id> {
        let access = self.read_access(id, usage.accepts_point())?;
        let purpose = usage.purpose();
        let check = |bytes| self.archive.check_scoped_access(access, purpose, bytes);
        if purpose == "read"
            && let Some(bytes) = budget
        {
            let quota = bytes.shared_allowance();
            let allowed = check_once(bytes.read_policies.entry(access), || {
                match check(Some(&quota)) {
                    Ok(()) => Ok(true),
                    Err(e) if usage.accepts_point() && e.is::<NotVisible>() => Ok(false),
                    Err(e) => Err(e),
                }
            })?;
            ensure!(*allowed, NotVisible("use withheld"));
        } else {
            check(budget.as_deref())?;
        }
        Ok(access)
    }

    /// Verify the member and its access descriptor together, including point
    /// restrictions in this and every enclosing view, before checking the policy.
    pub(crate) fn read_access(&self, id: Id, point_read: bool) -> Result<Id> {
        ensure!(self.contains(id)?, NotVisible("outside snapshot"));
        let access = self
            .archive
            .lookup(
                "SELECT access FROM objects WHERE id=? AND data IS NOT NULL",
                [id],
            )?
            .context(NotVisible("unavailable"))?;
        self.check_scope(id, access, point_read)?;
        Ok(access)
    }

    /// One ordered traversal for both snapshot representations. Keep the traversal
    /// tree separate because the visitor can resolve records in this same inventory.
    /// A nonempty position must already be authorized at this horizon.
    pub(super) fn visit_records(
        &self,
        after: Option<Id>,
        mut visit: impl FnMut(Id) -> Result<bool>,
    ) -> Result<()> {
        match &self.view {
            InventoryView::Materialized(snapshot) => {
                for id in snapshot.records_after(after) {
                    if !visit(id)? {
                        break;
                    }
                }
            }
            InventoryView::Paged(manifest) if after.is_none_or(Id::is_record) => {
                let mut tree = Tree::new(&self.archive.db);
                manifest.scan_with(
                    after,
                    |id| tree.read(id),
                    |id| {
                        if id.is_record() { visit(id) } else { Ok(false) }
                    },
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The caller can stop before consuming the current ID (e.g. at a byte limit).
    pub(crate) fn scan_records(
        &self,
        after: Option<RecordCursor>,
        mut budget: usize,
        mut visit: impl FnMut(Id) -> Result<bool>,
    ) -> Result<Option<UnscannedRecords>> {
        let head = self.head;
        let mut last = after
            .map(|cursor| cursor.resume(head, |id| self.contains(id)))
            .transpose()?;
        let mut unscanned = None;
        self.visit_records(last, |next| {
            if budget == 0 || !visit(next)? {
                unscanned = Some(UnscannedRecords {
                    after: last.map(|record| RecordCursor { head, record }),
                    next,
                });
                return Ok(false);
            }
            budget -= 1;
            last = Some(next);
            Ok(true)
        })?;
        Ok(unscanned)
    }

    /// Visit each authenticated position once, including unreadable records.
    /// The profile is a separate member and must prove its own access.
    pub(crate) fn scan_documents(
        &self,
        after: Option<RecordCursor>,
        budget: usize,
        purpose: &str,
        mut visit: impl FnMut(Id, Result<Document>) -> Result<()>,
    ) -> Result<Option<UnscannedRecords>> {
        let mut checked = false;
        self.scan_records(after, budget, |id| {
            let read = Archive::read_document_for(id, purpose, &mut checked, |key, usage| {
                if key == id {
                    self.resolve_visited(key, AccessUse::Purpose(usage))
                } else {
                    self.resolve_for(key, usage)
                }
            });
            visit(id, read)?;
            Ok(true)
        })
    }
}

impl Archive {
    pub(crate) fn inventory<'a>(
        &'a self,
        pin: impl Into<Inventory<'a>>,
    ) -> Result<InventoryReader<'a>> {
        match pin.into() {
            Inventory::Head(head) => InventoryReader::paged(self, self.active_manifest(head)?),
            Inventory::Snapshot(snapshot) => Ok(InventoryReader::materialized(self, snapshot)),
        }
    }

    /// Keep pin resolution, candidate selection and evidence reads in one transaction.
    pub(crate) fn with_inventory<'a, T>(
        &'a self,
        pin: impl Into<Inventory<'a>>,
        inspect: impl FnOnce(&InventoryReader<'a>) -> Result<T>,
    ) -> Result<T> {
        self.with_read_view(|| inspect(&self.inventory(pin)?))
    }

    /// Store the manifest for later replay. A prior withdrawal returns
    /// `ArchiveError::SnapshotManifestWithdrawn` and keeps the bytes unavailable.
    pub fn deposit_manifest(&self, snapshot: &Snapshot) -> Result<Id> {
        self.deposit_manifest_blob(snapshot.manifest())
    }

    fn deposit_manifest_blob(&self, manifest: &Manifest) -> Result<Id> {
        let deposit = self.blob(&manifest.bytes()?, *PUBLIC_ID)?;
        ensure!(
            deposit.availability == ObjectAvailability::Available,
            ArchiveError::SnapshotManifestWithdrawn
        );
        Ok(deposit.id)
    }

    pub fn snapshot(&self, source: &str, parents: IdSet) -> Result<Snapshot> {
        self.head(self.snapshot_id(source, parents)?)
    }

    /// Seal all locally available members without materializing the inventory. A compatible
    /// full parent reuses its trees and reads only catalog rows deposited since that parent.
    pub fn snapshot_id(&self, source: &str, parents: IdSet) -> Result<Id> {
        inventory::validate_parents(&parents)?;
        self.with_writer(|| {
            let (water, withdrawal_serial) = self.archive_revision()?;
            let encoded: Vec<_> = parents.iter().flat_map(Id::packed).copied().collect();
            if let Some(id) = self.lookup(
                "SELECT id FROM archive_seals
                 WHERE source=? AND parents=? AND high_water=? AND withdrawal_serial=?
                 ORDER BY rowid DESC LIMIT 1",
                params![source, encoded, water, withdrawal_serial],
            )? {
                return Ok(id);
            }
            let mut base = None;
            let mut after = 0_i64;
            for parent in &parents {
                if let Some((previous, parent_withdrawal_serial)) = self
                    .db
                    .query_row(
                        "SELECT high_water,withdrawal_serial
                     FROM archive_seals WHERE id=? AND source=?",
                        params![parent, source],
                        |r| <(i64, i64)>::try_from(r),
                    )
                    .optional()?
                    && (base.is_none() || previous > after)
                    && (parent_withdrawal_serial == withdrawal_serial
                        || self.full_parent_available(*parent, parent_withdrawal_serial)?)
                {
                    base = Some(*parent);
                    after = previous;
                }
            }
            let mut q = self.db.prepare(
                "SELECT id FROM objects WHERE serial>? AND serial<=?
                 AND NOT point_only AND data IS NOT NULL ORDER BY serial",
            )?;
            let ids = q.query_and_then(params![after, water], |row| Ok(row.get(0)?))?;
            let head = self.seal_ids(source, &parents, base, ids, &BTreeSet::new())?;
            self.db.execute(
                "INSERT INTO archive_seals(id,source,parents,high_water,withdrawal_serial)
             VALUES(?,?,?,?,?)
             ON CONFLICT(id) DO UPDATE SET high_water=excluded.high_water,withdrawal_serial=excluded.withdrawal_serial",
                params![head, source, encoded, water, withdrawal_serial],
            )?;
            for parent in &parents {
                self.db.prepare_cached("INSERT OR IGNORE INTO archive_seal_parents VALUES(?,?)")?
                    .execute(params![source, parent])?;
            }
            Ok(head)
        })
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
            if tree.contains_member(inventory, withdrawn.get(0)?)? {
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
        self.write_batch(|| self.continue_local_tip_in(source))
    }

    pub(crate) fn continue_local_tip_in(&self, source: Option<&str>) -> Result<Id> {
        debug_assert!(!self.db.is_autocommit());
        let mut query = self.db.prepare_cached(&format!(
            "WITH tips AS (
                    SELECT t.head, s.high_water, s.withdrawal_serial, t.source
                    FROM ({LIVE_TIPS}) t LEFT JOIN archive_seals s ON s.id=t.head
                 )
                 SELECT * FROM tips WHERE ?1 IS NOT NULL OR source IN
                    (SELECT source FROM tips WHERE high_water IS NOT NULL)"
        ))?;
        let mut rows = query.query([source])?;
        let mut full = None;
        let mut competing_append = false;
        while let Some(row) = rows.next()? {
            let id: Id = row.get(0)?;
            if let Some(water) = row.get::<_, Option<i64>>(1)? {
                ensure!(full.is_none(), ArchiveError::AmbiguousTip);
                full = Some((id, water, row.get::<_, i64>(2)?, row.get::<_, String>(3)?));
            } else {
                let tip = self.custody_head(id)?;
                // Selected cuts build a new tree. Explicit custody appends bootstrap a
                // lineage or name their physical parent as their sole origin.
                competing_append |= tip.bootstrap
                    || tip
                        .parent
                        .is_some_and(|parent| tip.origins.iter().copied().eq([parent]));
            }
        }
        drop(rows);
        let (parent, water, withdrawal_serial, source) = full.ok_or(ArchiveError::NoFullTip)?;
        ensure!(!competing_append, ArchiveError::AmbiguousTip);
        self.active_manifest(parent)?;
        if (water, withdrawal_serial) == self.archive_revision()? {
            Ok(parent)
        } else {
            self.snapshot_id(&source, [parent].into())
        }
    }

    pub(crate) fn archive_revision(&self) -> Result<(i64, i64)> {
        Ok(self.db.query_row(
            "SELECT (SELECT coalesce(max(serial),0) FROM objects WHERE NOT point_only),
                    (SELECT coalesce(max(serial),0) FROM custody_withdrawal_log)",
            [],
            |row| row.try_into(),
        )?)
    }

    pub(super) fn latest_full_seal(&self) -> Result<Option<(Id, String, i64, i64)>> {
        Ok(self
            .db
            .query_row(
                "SELECT id,source,high_water,withdrawal_serial FROM archive_seals ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.try_into(),
            )
            .optional()?)
    }

    /// Describe the current local work without sealing a new snapshot.
    pub fn status(&self) -> Result<super::ArchiveStatus> {
        self.with_read_view(|| {
            let full = self.latest_full_seal()?;

            let pending_objects: i64 = scalar(
                &self.db,
                "SELECT count(*) FROM objects WHERE serial>? AND NOT point_only AND data IS NOT NULL",
                [full.as_ref().map_or(0, |seal| seal.2)],
            )?;
            let (_, current_withdrawal_serial) = self.archive_revision()?;
            Ok(super::ArchiveStatus {
                pending_objects: u64::try_from(pending_objects)?,
                full_snapshot: full.map(|(id, source, _, withdrawal_serial)| super::WorkingSnapshot {
                    id,
                    source,
                    withdrawals_since: current_withdrawal_serial - withdrawal_serial,
                }),
            })
        })
    }

    /// Redelivery cannot change local ownership. An explicit local seal can
    /// adopt a previously merged commitment without rebuilding a second tip.
    pub(super) fn register_snapshot(&self, m: &Manifest, imported: bool) -> Result<bool> {
        Ok(self.db.execute(
            "INSERT INTO heads VALUES(?,?,?)
             ON CONFLICT(id) DO UPDATE SET local=1 WHERE excluded.local AND NOT local",
            params![m.id()?, super::packing::json(m.bytes()?), !imported],
        )? != 0)
    }

    pub(super) fn register_local(&self, head: Id, base: Option<Id>, supplied: bool) -> Result<()> {
        // Verify the stored commitment, including when a prior delivery already installed it.
        let m = self.custody_head(head)?.manifest()?;
        if self.register_snapshot(&m, false)? {
            // Only independent supply of this exact cut can close a previous
            // partial admission. Rebuilding an ancestor index grants no access.
            if supplied {
                self.db
                    .execute("DELETE FROM archive_omissions WHERE head=?", [head])?;
            }
            self.db.execute(
                "INSERT INTO custody_tips VALUES(?,?)",
                params![m.source, head],
            )?;
            if let Some(parent) = base {
                self.db.execute(
                    "DELETE FROM custody_tips WHERE source=? AND head=?",
                    params![m.source, parent],
                )?;
            }
        }
        Ok(())
    }

    pub fn seal_members(&self, source: &str, parents: IdSet, objects: IdSet) -> Result<Snapshot> {
        self.with_writer(|| {
            let head = self.seal_ids(
                source,
                &parents,
                None,
                objects.iter().copied().map(Ok),
                &BTreeSet::new(),
            )?;
            let snapshot = self.head(head)?;
            ensure!(snapshot.objects == objects, "sealed inventory differs");
            Ok(snapshot)
        })
    }
    pub(super) fn seal_ids(
        &self,
        source: &str,
        parents: &IdSet,
        base: Option<Id>,
        ids: impl Iterator<Item = Result<Id>>,
        withheld: &IdSet,
    ) -> Result<Id> {
        let mut cursor = base;
        let mut items = Vec::new();
        let mut total = 0;
        // A continuation here uses only a verified full local seal as its base.
        let mut supplied = true;
        for id in ids {
            let id = id?;
            let item = if withheld.contains(&id) {
                Item::new(id, super::custody::absent_policy(), None)
            } else if let Some((bytes, access)) = self.raw(id)? {
                Item::new(id, access, Some(bytes))
            } else {
                let access = self.catalog_access(id)?.unwrap_or(*PUBLIC_ID);
                Item::new(id, access, None)
            };
            supplied &= !item.member.absent;
            if !items.is_empty()
                && (items.len() == MEMBERS || total + item.bytes.len() > BATCH_BYTES)
            {
                let batch = self.admit_batch(source, cursor, &items, parents, false, None)?;
                cursor = Some(batch.head);
                items.clear();
                total = 0;
            }
            total += item.bytes.len();
            items.push(item);
        }
        let batch = self.admit_batch(source, cursor, &items, parents, false, None)?;
        self.register_local(batch.head, base, supplied)?;
        Ok(batch.head)
    }
    /// Seal the readable forward dependency closure of explicitly selected objects.
    pub fn selected_snapshot(
        &self,
        source: &str,
        parents: IdSet,
        roots: IdSet,
    ) -> Result<Snapshot> {
        self.selected_snapshot_with_limits(source, parents, roots, ArchiveLimits::default())
    }

    /// Charge the complete selection before registering a new commitment.
    pub fn selected_snapshot_with_limits(
        &self,
        source: &str,
        parents: IdSet,
        roots: IdSet,
        limits: ArchiveLimits,
    ) -> Result<Snapshot> {
        self.write_batch(|| self.selected_snapshot_with_limits_in(source, parents, roots, limits))
    }

    pub(crate) fn selected_snapshot_with_limits_in(
        &self,
        source: &str,
        parents: IdSet,
        roots: IdSet,
        mut limits: ArchiveLimits,
    ) -> Result<Snapshot> {
        debug_assert!(!self.db.is_autocommit());
        ensure!(!roots.is_empty(), super::ArchiveFailure::InvalidSelection);
        let mut pending: Vec<_> = roots.iter().copied().collect();
        let mut objects = roots;
        while let Some(id) = pending.pop() {
            limits.charge(self.size(id)?)?;
            let (bytes, access) = self.raw(id)?.context(ArchiveError::UnavailableInput)?;
            limits.charge(self.size(access)?)?;
            self.check_access(access, "read")?;
            let record = id.is_record().then(|| Record::decode(&bytes)).transpose()?;
            // Records carry their own grant. A blob's grant is custody metadata.
            let blob_grant = record.is_none().then_some(access);
            for dependency in blob_grant
                .into_iter()
                .chain(record.iter().flat_map(Record::inputs))
            {
                limits.charge(0)?;
                if objects.insert(dependency) {
                    pending.push(dependency);
                }
            }
        }
        self.seal_members(source, parents, objects)
    }

    /// Check a payload and its access descriptor through their authenticated inventory paths.
    pub fn active_manifest_id(&self, head: Id) -> Result<Id> {
        self.active_manifest(head)?.id()
    }

    pub fn head(&self, id: Id) -> Result<Snapshot> {
        self.active_manifest(id)?.load(&self.db)
    }

    /// Both ordinary and grouping headers must match their canonical commitment.
    pub(super) fn stored_manifest(&self, id: Id, sql: &str) -> Result<Option<Manifest>> {
        self.lookup::<Vec<u8>>(sql, params![id, Manifest::MAX_BYTES as i64])?
            .map(|b| Manifest::decode(id, &super::packing::read_json(b, Manifest::MAX_BYTES)?))
            .transpose()
    }

    pub(super) fn active_manifest(&self, id: Id) -> Result<Manifest> {
        if let Some(header) = self.stored_manifest(
            id,
            "SELECT CASE WHEN length(manifest)<=?2 THEN manifest END FROM heads WHERE id=?1",
        )? {
            return Ok(header);
        }
        // Reconstructed predecessors support reads. Replay requires explicit admission.
        self.custody_head_if_present(id)?
            .context(ArchiveError::UnknownSnapshot)?
            .manifest()
    }

    pub(super) fn registered_head(&self, id: Id) -> Result<bool> {
        self.exists("SELECT 1 FROM heads WHERE id=?", [id])
    }

    pub(crate) fn local_receipt_horizon(&self, id: Id) -> Result<Snapshot> {
        // A linked manifest can carry witnesses while relying on its enclosing cut for access.
        // Direct replay uses only a horizon the archive already recognizes on its own.
        ensure!(
            self.registered_head(id)?,
            ArchiveError::ReceiptHorizonNotAdmitted
        );
        Manifest::decode(id, &self.resolve_local(id)?)?.load(&self.db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_reads_share_one_view_across_a_concurrent_withdrawal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.nao");
        let writer = Archive::open(&path)?;
        writer.db.busy_timeout(std::time::Duration::ZERO)?;
        let public = Id::blob(crate::profile::PUBLIC);
        let a = writer.blob(b"first", public)?.id;
        let b = writer.blob(b"second", public)?.id;
        let cut = writer.snapshot("both", Default::default())?;
        let reader = Archive::open_for_read(&path)?;
        let roots = [a, a, b];
        let walk = reader.dependency_walk(&roots, 2, 0, |id| {
            let bytes = reader.resolve(&cut, id, "read")?;
            if id == a {
                let error = writer.withdraw(b).unwrap_err();
                assert_eq!(
                    error
                        .downcast_ref::<rusqlite::Error>()
                        .unwrap()
                        .sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy)
                );
            }
            Ok(bytes)
        });
        assert_eq!(walk.visited, [a, b].into());
        assert!(walk.frontier.is_empty());
        writer.withdraw(b)?;
        let later = reader.explain(&cut, &roots, "read", 2, 0);
        assert_eq!(later.visited, [a].into());
        assert!(later.frontier.contains_key(&b));
        Ok(())
    }

    #[test]
    fn names_and_authorized_reads_share_one_view_and_expire_on_withdrawal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("evidence.nao");
        let writer = Archive::open(&path)?;
        writer.db.busy_timeout(std::time::Duration::ZERO)?;
        let id = writer
            .blob(b"original", Id::blob(crate::profile::PUBLIC))?
            .id;
        let head = writer.snapshot_id("sample", Default::default())?;
        let reader = Archive::open_for_read(&path)?;
        let scope = reader.references(Some(head), "read");
        let name = format!("b:{}", &id.to_string()[4..16]);
        reader.at_head(&"@sample".parse()?, |selected| {
            assert_eq!(selected, head);
            assert_eq!(scope.compact("member", &id)?, name);
            // The second connection cannot invalidate the first connection's
            // view between presenting a name, resolving it and reading the bytes.
            let failed = writer.withdraw(id).unwrap_err();
            assert_eq!(
                failed
                    .downcast_ref::<rusqlite::Error>()
                    .unwrap()
                    .sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            let actual = scope.resolve(&name.parse()?)?;
            assert_eq!(reader.resolve(head, actual, "read")?, b"original");
            Ok(())
        })?;
        writer.withdraw(id)?;
        assert_eq!(
            scope.resolve(&name.parse()?).unwrap_err().downcast_ref(),
            Some(&ArchiveError::UnavailableInput)
        );
        assert_eq!(scope.compact("member", &id)?, serde_json::json!(id));
        assert!(reader.resolve(head, id, "read").is_err());
        Ok(())
    }

    #[test]
    fn nested_deposits_and_seals_follow_the_outer_commit_or_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.nao");
        let archive = Archive::open(&path)?;
        let peer = Archive::open_for_read(&path)?;
        let payload = vec![42; crate::store::custody::BLOCK + 1];
        let deposit = || -> Result<_> {
            let id = archive.blob(&payload, Id::blob(crate::profile::PUBLIC))?.id;
            let head = archive.snapshot_id("batch", BTreeSet::new())?;
            assert_eq!(archive.resolve(head, id, "read")?, payload);
            assert!(peer.head(head).is_err());
            Ok((head, id))
        };
        let batch = archive.db.unchecked_transaction()?;
        let (head, id) = deposit()?;
        // A standalone operation may not join the batch, even when its input is available.
        assert!(archive.withdraw(id).is_err());
        assert!(
            archive
                .capture(
                    &payload[..],
                    "text/plain",
                    32,
                    Id::blob(crate::profile::PUBLIC)
                )
                .is_err()
        );
        assert_eq!(archive.resolve(head, id, "read")?, payload);
        batch.rollback()?;
        assert!(archive.raw(id)?.is_none() && archive.head(head).is_err());
        let retry = archive.db.unchecked_transaction()?;
        assert_eq!(deposit()?, (head, id));
        retry.commit()?;
        assert_eq!(peer.resolve(head, id, "read")?, payload);
        Ok(())
    }

    #[test]
    fn continuing_a_cached_full_seal_checks_its_logical_parents() -> Result<()> {
        let archive = Archive::memory()?;
        let mut manifest = archive.snapshot("valid", BTreeSet::new())?.view.manifest;
        manifest.source = "cached".into();
        manifest.parents = [Id::record(b"question")].into();
        let id = manifest.id()?;
        archive.register_snapshot(&manifest, false)?;
        archive
            .db
            .execute("INSERT INTO custody_tips VALUES('cached',?)", [&id])?;
        let (water, withdrawal_serial) = archive.archive_revision()?;
        archive.db.execute(
            "INSERT INTO archive_seals(id,source,parents,high_water,withdrawal_serial)
             VALUES(?,'cached',?,?,?)",
            params![
                id,
                manifest.parents.first().unwrap().packed(),
                water,
                withdrawal_serial
            ],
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
        let public = Id::blob(crate::profile::PUBLIC);
        let sample = archive.blob(b"protected sample", public)?.id;
        let method = archive.blob(b"shared method", public)?.id;
        let sealed = archive.snapshot("precommitment", Default::default())?;
        let pin = archive.with_writer(|| {
            archive.seal_ids(
                "review",
                &[sealed.id()?].into(),
                None,
                sealed.objects.iter().copied().map(Ok),
                &[sample].into(),
            )
        })?;
        let review = archive.head(pin)?;
        assert_eq!(review.objects, sealed.objects);
        let sealed = InventoryReader::materialized(&archive, &review).nested(sealed);
        assert!(archive.resolve(&sealed, sample, "read").is_err());
        assert_eq!(archive.resolve(&sealed, method, "read")?, b"shared method");
        Ok(())
    }
}
