mod backlinks;
mod derived_access;
mod portable;
#[cfg(feature = "cli")]
pub(crate) use portable::archive_capabilities;
pub use portable::{ArchiveFailure, ArchiveInput, ArchiveLimits, ArchiveReport, Selection};
mod inventory;
#[cfg(feature = "cli")]
pub(crate) use inventory::validate_source;
mod packing;
mod point;
mod references;
pub mod search;
pub use references::{
    CatalogRef, HeadRef, HistoryEntry, HistoryPage, MAX_PREFIX_CANDIDATES, MIN_PREFIX,
    NAVIGATION_DIGITS, REFERENCE_BYTES, RecordRef, References,
};

pub use inventory::{
    MAX_INVENTORY_PAGE, MAX_MANIFEST_PARENTS, MAX_SOURCE_BYTES, Manifest, MemberCursor, MemberPage,
};
pub mod custody;
mod schema;
mod union;
pub use union::JointReview;
mod snapshot;
pub(crate) use backlinks::{BacklinkIndex, CandidatePage};
pub use snapshot::{Inventory, InventoryBudgetExceeded, Snapshot};
pub(crate) use snapshot::{InventoryReader, ReadBudget};

use crate::prelude::*;
pub(crate) use crate::profile::AccessUse;
use crate::{
    profile::{PROFILE, PROFILE_ID, PUBLIC, PUBLIC_ID, allows},
    wire::{MAX_BYTES, Record},
};
use anyhow::Error;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::{collections::VecDeque, path::Path, time::Duration};

/// A bounded dependency walk can stop on both limits at the same input.
/// Missing, restricted and unreadable inputs share one reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyGap {
    StepBudget,
    DepthLimit,
    UnavailableInput,
}

impl DependencyGap {
    pub(crate) fn reasons(steps: bool, depth: bool) -> Vec<Self> {
        match (steps, depth) {
            (true, true) => vec![Self::StepBudget, Self::DepthLimit],
            (true, false) => vec![Self::StepBudget],
            (false, true) => vec![Self::DepthLimit],
            (false, false) => vec![Self::UnavailableInput],
        }
    }
}

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Closure {
    pub visited: IdSet,
    pub frontier: BTreeMap<Id, Vec<DependencyGap>>,
}

pub(crate) const EVIDENCE_DEPTH: usize = 48;

/// A custom grant is itself a member under the public, self-bound grant.
fn grant_chain(access: Id) -> impl Iterator<Item = Id> {
    let public = *PUBLIC_ID;
    std::iter::once(access).chain((access != public).then_some(public))
}

/// A malformed storage encoding is a failure of the promised bytes just
/// like a mismatch detected after decoding.
pub(crate) fn damaged_object(error: &anyhow::Error) -> bool {
    error.is::<crate::wire::IdentityMismatch>()
        || matches!(error.downcast_ref(), Some(ArchiveError::InvalidObject))
}

/// Follow each reachable ID once, in depth-first order. The caller checks
/// access and determines which links and resource charges apply to this use.
pub(crate) fn reachable(
    roots: impl IntoIterator<Item = Id>,
    mut visit: impl FnMut(Id, &mut Vec<Id>) -> Result<()>,
) -> Result<IdSet> {
    let mut pending: Vec<_> = roots.into_iter().collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if seen.insert(id) {
            visit(id, &mut pending)?;
        }
    }
    Ok(seen)
}

/// Schedule each premise once per distinct use, at its minimum depth.
/// Callers decide which edges to follow and how to account for them.
pub(crate) struct BreadthFirst<T> {
    pub seen: BTreeSet<T>,
    queue: VecDeque<(T, usize)>,
    depth: usize,
}

impl<T: Copy + Ord> BreadthFirst<T> {
    pub fn new(roots: impl IntoIterator<Item = T>) -> Self {
        let mut walk = Self {
            seen: BTreeSet::new(),
            queue: VecDeque::new(),
            depth: 0,
        };
        walk.extend(roots);
        walk
    }

    pub fn pop(&mut self) -> Option<(T, usize)> {
        let (id, depth) = self.queue.pop_front()?;
        self.depth = depth + 1;
        Some((id, depth))
    }
}

impl<T: Copy + Ord> Extend<T> for BreadthFirst<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, children: I) {
        for child in children {
            if self.seen.insert(child) {
                self.queue.push_back((child, self.depth));
            }
        }
    }
}

/// A suffix of the record order in the report's immutable snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnscannedRecords {
    pub after: Option<RecordCursor>,
    pub next: Id,
}

// Keep both complete identities. The search view already commits to its
// pins and predicate, so it only needs one binding alongside the last record.
macro_rules! inventory_cursor {
    ($(#[$doc:meta])* $name:ident($pin:ident), $tag:literal, $kind:pat, $invalid:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(into = "String", try_from = "String")]
        pub struct $name {
            pub $pin: Id,
            pub record: Id,
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                use data_encoding::BASE64URL_NOPAD;
                write!(out, "{}{}{}", $tag, BASE64URL_NOPAD.encode(self.$pin.packed()),
                    BASE64URL_NOPAD.encode(self.record.packed()))
            }
        }

        impl std::str::FromStr for $name {
            type Err = anyhow::Error;
            fn from_str(text: &str) -> Result<Self> {
                let mut raw = [0; 2 * Id::PACKED_LEN];
                ensure!(text.len() == 89 && text.starts_with($tag)
                    && data_encoding::BASE64URL_NOPAD.decode_mut(&text.as_bytes()[1..], &mut raw).is_ok()
                    && raw[0] == 1 && matches!(raw[Id::PACKED_LEN], $kind), $invalid);
                let (pin, record) = raw.split_at(Id::PACKED_LEN);
                Ok(Self { $pin: Id::unpack(pin)?, record: Id::unpack(record)? })
            }
        }

        impl TryFrom<String> for $name {
            type Error = anyhow::Error;
            fn try_from(text: String) -> Result<Self> {
                text.parse()
            }
        }

        impl From<$name> for String {
            fn from(cursor: $name) -> Self {
                cursor.to_string()
            }
        }
    };
}
use inventory_cursor;

inventory_cursor!(
    /// An exclusive resume position in a particular snapshot's ordered record inventory.
    RecordCursor(head),
    'r',
    0,
    "expected an inventory scan cursor"
);

impl RecordCursor {
    pub(crate) fn resume(self, head: Id, contains: impl FnOnce(Id) -> Result<bool>) -> Result<Id> {
        ensure!(
            self.head == head && self.record.is_record() && contains(self.record)?,
            ArchiveError::InvalidRecordCursor
        );
        Ok(self.record)
    }
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub head: Id,
    pub ids: Vec<Id>,
    pub after: Option<RecordCursor>,
    /// Readable records inspected on this page, including filtered entries.
    pub examined: usize,
    /// An access or interpretation gap prevents a complete answer.
    pub limited: bool,
    pub ranking: &'static str,
    pub source: String,
}
/// A bounded scan rejected before walking entries. Use the same range for
/// validation, interface discovery and diagnosis.
#[derive(thiserror::Error, Debug, Serialize)]
#[error("scan budget {requested} must be between {minimum} and {maximum}")]
pub struct InvalidScanBudget {
    pub requested: usize,
    pub minimum: usize,
    pub maximum: usize,
}

impl InvalidScanBudget {
    pub(crate) fn check(requested: usize, range: std::ops::RangeInclusive<usize>) -> Result<()> {
        ensure!(
            range.contains(&requested),
            Self {
                requested,
                minimum: *range.start(),
                maximum: *range.end(),
            }
        );
        Ok(())
    }
}

failures! {
    /// Archive conditions with a stable identity for automated callers.
    #[derive(thiserror::Error, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum ArchiveError {
        #[failure(VerifySourceArchive, "unsupported archive schema")]
        UnsupportedArchiveSchema,
        #[failure(SelectArchiveExplicitly, "archive file not found")]
        ArchiveNotFound,
        #[failure(VerifySourceArchive, "archive data could not be read or verified")]
        ArchiveReadFailed,
        #[failure(VerifySourcePin, "unknown snapshot")]
        UnknownSnapshot,
        #[failure(SelectSnapshotExplicitly, "multiple registered snapshots match the reference")]
        AmbiguousHeadReference,
        #[failure(ExtendReference, "multiple readable records match the reference")]
        AmbiguousRecordReference,
        #[failure(ExtendReference, "multiple local custody receipts match the reference")]
        AmbiguousCustodyReference,
        #[failure(CheckInput, "invalid local reference or reference context")]
        InvalidReference,
        #[failure(CheckLimits, "reference verification exceeds the work allowance")]
        ReferenceLimit,
        #[failure(SpecifyEnclosingSnapshot, "receipt horizon was not independently admitted; specify its enclosing snapshot")]
        ReceiptHorizonNotAdmitted,
        #[failure(ObtainMissingEvidence, "receipt inventory outside the selected horizon")]
        ReceiptInventoryOutsideView,
        #[failure(ObtainMissingEvidence, "snapshot manifest was withdrawn")]
        SnapshotManifestWithdrawn,
        #[failure(ObtainIndependentAccess, "the private projection mapping access descriptor was withdrawn")]
        ProjectionMappingAccessWithdrawn,
        #[failure(CheckInput, "invalid disclosure selection or missing field at the recorded horizon")]
        InvalidDisclosureSelection,
        #[failure(CheckLimits, "disclosure exceeds the selection or record size limit")]
        DisclosureLimit,
        #[failure(VerifySourcePin, "snapshot parents must be manifest blob identifiers")]
        InvalidSnapshotParent,
        #[failure(CreateSnapshot, "no full local tip to continue")]
        NoFullTip,
        #[failure(SelectSnapshotExplicitly, "multiple local tips compete for continuation; select a source or an explicit parent")]
        AmbiguousTip,
        #[failure(ReconcileImportCheckpoint, "the submitted parent is no longer the sole local tip for this import source")]
        StaleImportParent,
        #[failure(RestartRecordScan, "scan cursor is outside the snapshot record inventory")]
        InvalidRecordCursor,
        #[failure(SelectArchiveExplicitly, "choose the archive explicitly with --db or an absolute NAO_ARCHIVE path")]
        AmbiguousArchivePath,
        #[failure(CreateSnapshot, "no archive snapshot")]
        NoSnapshot,
        #[failure(CheckLimits, "positive page budget required")]
        InvalidPageBudget,
        #[failure(CheckLimits, "invalid tip page size")]
        InvalidTipLimit,
        #[failure(CheckInput, "invalid representation or chunk size")]
        InvalidCapture,
        #[failure(CheckInput, "expected record")]
        ExpectedRecord,
        #[failure(CheckInput, "unsupported profile")]
        UnsupportedProfile,
        #[failure(CheckInput, "expected a question record")]
        ExpectedQuestion,
        #[failure(CheckInput, "expected notice")]
        ExpectedNotice,
        #[failure(CheckInput, "missing notice target")]
        MissingNoticeTarget,
        #[failure(CheckPolicy, "unsupported review policy")]
        UnsupportedReviewPolicy,
        #[failure(CheckPolicy, "unsupported impact policy")]
        UnsupportedImpactPolicy,
        #[failure(CheckInput, "expected an assessment receipt")]
        ExpectedReceipt,
        #[failure(CheckInput, "unsupported receipt evaluator")]
        UnsupportedReceiptEvaluator,
        #[failure(CheckInput, "capture context must be a question, plan, occurrence or derivation")]
        InvalidCaptureContext,
        #[failure(ResolveAccessConflict, "incompatible research context and payload access policies")]
        CaptureAccessConflict,
        #[failure(CheckArchiveSelection, "private custody receipt not found")]
        UnknownCustodyReceipt,
        #[failure(CheckLimits, "too many snapshot parents")]
        TooManyParents,
        #[failure(CheckInput, "withdraw a non-bootstrap payload")]
        InvalidWithdrawal,
        #[failure(ObtainReadableInput, "selected object or dependency is unavailable")]
        UnavailableInput,
        #[failure(CheckInput, "invalid size or access reference")]
        InvalidObject,
        #[failure(CheckInput, "retired record profile")]
        RetiredProfile,
        #[failure(ResolveAccessConflict, "conflicting access or bytes for immutable object")]
        ObjectConflict,
        #[failure(CheckInput, "invalid source name")]
        InvalidSourceName,
        #[failure(CheckInput, "invalid custody batch")]
        InvalidCustodyBatch,
        #[failure(SplitRequest, "multi-member custody batch exceeds its byte limit")]
        CustodyBatchByteLimit,
        #[failure(CheckInput, "source changed within lineage")]
        CustodySourceMismatch,
        #[failure(CheckStreamOffset, "stream block cannot be appended at this position with these bytes and access")]
        StreamConflict,
        #[failure(CheckInput, "invalid raw block")]
        InvalidStreamBlock,
        #[failure(CheckInput, "range outside stored block or offset domain")]
        InvalidStreamRange,
        #[failure(SplitRequest, "range exceeds read budget")]
        StreamRangeLimit,
    }
}

/// An object is unavailable under the requested access policy.
#[derive(thiserror::Error, Debug)]
#[error("{0}")]
pub(crate) struct NotVisible(&'static str);

impl rusqlite::types::FromSql for Id {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        Self::unpack(value.as_blob()?).map_err(|e| rusqlite::types::FromSqlError::Other(e.into()))
    }
}

impl rusqlite::ToSql for Id {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(self.packed().as_slice().into())
    }
}

pub(crate) fn scalar<T: rusqlite::types::FromSql>(
    db: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<T> {
    db.prepare_cached(sql)?.query_row(params, |row| row.get(0))
}

pub struct Archive {
    pub(crate) db: Connection,
    // At most one verified decoding of immutable custody metadata. Every read
    // compares the exact stored bytes and checks the current admission level.
    descriptor: std::cell::RefCell<Option<(Id, Vec<u8>, custody::Head)>>,
}

/// Dropping the owner on any error rolls the entire batch back.
fn commit_batch<T>(owner: Transaction<'_>, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let result = run()?;
    owner.commit()?;
    Ok(result)
}

#[derive(Serialize)]
pub struct ArchiveStatus {
    pub full_snapshot: Option<WorkingSnapshot>,
    pub pending_objects: u64,
}

#[derive(Serialize)]
pub struct WorkingSnapshot {
    pub id: Id,
    pub source: String,
    pub withdrawals_since: i64,
}
impl Archive {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.try_exists()? {
            Self::check_destination(path)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(_) => Self::init(Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE,
            )?),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Self::open_existing(path),
            Err(e) => Err(e.into()),
        }
    }
    pub(crate) fn open_existing(path: &Path) -> Result<Self> {
        Self::checked_file(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    fn checked_file(path: &Path, flags: OpenFlags) -> Result<Self> {
        let db = schema::existing(path, flags)?;
        let archive = Self {
            db,
            descriptor: Default::default(),
        };
        archive
            .with_read_view(|| archive.check_schema())
            .map_err(schema::opening_error)?;
        Ok(archive)
    }

    /// Read a local working archive. For untrusted evidence use
    /// [Self::open_verified] or pass this handle as a source to [Self::merge].
    pub fn open_for_read(path: impl AsRef<Path>) -> Result<Self> {
        Self::checked_file(path.as_ref(), OpenFlags::SQLITE_OPEN_READ_ONLY)
    }
    pub fn memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }
    fn configure(db: &Connection) -> Result<()> {
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "trusted_schema", false)?;
        db.set_limit(
            rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
            (MAX_BYTES + 65536) as i32,
        )?;
        let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        ensure!(
            matches!(mode.as_str(), "delete" | "memory" | "persist"),
            ArchiveError::UnsupportedArchiveSchema
        );
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;")?;
        Ok(())
    }
    fn init(db: Connection) -> Result<Self> {
        Self::configure(&db)?;
        // BEGIN IMMEDIATE allocates the first page even on a new database.
        let empty = db.pragma_query_value(None, "page_count", |row| row.get::<_, u32>(0))? == 0;
        let archive = Self {
            db,
            descriptor: Default::default(),
        };
        archive.write_batch(|| {
            let db = &archive.db;
            // Another opener may have initialized the empty file before we took the lock.
            if !empty
                || !scalar::<bool>(
                    db,
                    "SELECT application_id=0 AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema)
                 FROM pragma_application_id",
                    [],
                )?
            {
                return schema::check(db);
            }
            db.pragma_update(None, "application_id", schema::APPLICATION_ID)?;
            db.execute_batch(schema::ARCHIVE)?;
            for bytes in [PUBLIC, PROFILE] {
                archive.blob(bytes, *PUBLIC_ID)?;
            }
            Ok(())
        })?;
        Ok(archive)
    }
    pub(crate) fn check_schema(&self) -> Result<()> {
        schema::check(&self.db)
    }

    /// Standalone batches must own their transaction. A nested call fails before the first write.
    pub(crate) fn write_batch<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        commit_batch(
            Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?,
            run,
        )
    }

    pub(crate) fn deferred_batch<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        commit_batch(self.db.unchecked_transaction()?, run)
    }

    /// Composable operations join the caller's view. Only its owner commits or rolls back.
    pub(crate) fn with_writer<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.db.is_autocommit() {
            self.write_batch(run)
        } else {
            run()
        }
    }

    pub(crate) fn with_read_view<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.db.is_autocommit() {
            self.deferred_batch(run)
        } else {
            run()
        }
    }

    /// Hold one view per distinct connection, including when a source supplies
    /// several pins. Keep the caller's input position for any opening failure.
    fn read_sources<'a>(sources: &[(&'a Archive, Id)]) -> Result<Vec<Transaction<'a>>> {
        let mut guards = Vec::new();
        for (source_index, &(source, expected_head)) in sources.iter().enumerate() {
            if source.db.is_autocommit() {
                let guard = source
                    .db
                    .unchecked_transaction()
                    .context(ArchiveError::ArchiveReadFailed)
                    .context(ArchiveInput {
                        source_index,
                        expected_head,
                    })?;
                guards.push(guard);
            }
        }
        Ok(guards)
    }

    /// Deposit bytes and report whether the archive can supply them under their original access policy.
    pub fn blob(&self, bytes: &[u8], access: Id) -> Result<BlobDeposit> {
        check_object_bounds(bytes, access)?;
        let id = Id::blob(bytes);
        Ok(BlobDeposit {
            id,
            availability: self.with_writer(|| insert_bytes(&self.db, id, bytes, access, false))?,
        })
    }
    pub fn document(&self, d: &Document, access: Id) -> Result<Id> {
        self.record(&d.encode(access)?)
    }
    pub fn record(&self, r: &Record) -> Result<Id> {
        let b = r.encode();
        let id = Id::record(&b);
        self.deposit(id, &b, r.access)?;
        Ok(id)
    }
    pub fn deposit(&self, id: Id, bytes: &[u8], access: Id) -> Result<()> {
        validate(id, bytes, access)?;
        self.with_writer(|| insert_bytes(&self.db, id, bytes, access, false))
            .map(|_| ())
    }
    pub fn withdraw(&self, id: Id) -> Result<()> {
        ensure!(
            !id.is_record() && ![*PUBLIC_ID, *PROFILE_ID].contains(&id),
            ArchiveError::InvalidWithdrawal
        );
        self.write_batch(|| {
            ensure!(
                self.db.execute(
                    "UPDATE objects SET data=NULL,unpacked=NULL WHERE id=?",
                    [id]
                )? == 1,
                ArchiveError::UnavailableInput
            );
            self.prune_retired_search()?;
            Ok(())
        })
    }
    /// Stop at the first qualifying row. A failed read cannot establish absence.
    fn exists(&self, sql: &str, params: impl rusqlite::Params) -> Result<bool> {
        Ok(self.db.prepare_cached(sql)?.exists(params)?)
    }

    /// Distinguish an absent catalog row from a row with an invalid value.
    fn lookup<T: rusqlite::types::FromSql>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Option<T>> {
        Ok(scalar(&self.db, sql, params).optional()?)
    }

    /// The catalog retains the original access binding after withdrawal.
    fn catalog_access(&self, id: Id) -> Result<Option<Id>> {
        self.lookup("SELECT access FROM objects WHERE id=?", [id])
    }

    pub(crate) fn size(&self, id: Id) -> Result<usize> {
        let length: Option<i64> = self.lookup(
            "SELECT coalesce(unpacked,length(data)) FROM objects WHERE id=? AND data IS NOT NULL",
            [id],
        )?;
        Ok(length.unwrap_or(0).try_into()?)
    }
    pub(crate) fn raw(&self, id: Id) -> Result<Option<(Vec<u8>, Id)>> {
        if self.point_only(id)? {
            return Ok(None);
        }
        self.catalog_read(id, None)
    }

    fn catalog_read(&self, id: Id, budget: Option<&ReadBudget>) -> Result<Option<(Vec<u8>, Id)>> {
        // SQLite evaluates CASE lazily. Test the original length before returning
        // the blob, including when a large logical object occupies a small row.
        let mut query = self.db.prepare_cached(
            "SELECT CASE WHEN ?2 IS NULL OR bytes<=?2 THEN data END,unpacked,access,bytes
             FROM (SELECT data,unpacked,access,coalesce(unpacked,length(data)) AS bytes
                   FROM objects WHERE id=?1 AND data IS NOT NULL)",
        )?;
        let limit = budget.map(|b| b.remaining().min(i64::MAX as usize) as i64);
        let mut rows = query.query(params![id, limit])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        if let Some(budget) = budget {
            budget.charge(row.get::<_, i64>(3)?.try_into()?)?;
        }
        let bytes = packing::object(row)?.context(ArchiveError::InvalidObject)?;
        id.verify(&bytes)?;
        Ok(Some((bytes.into_owned(), row.get(2)?)))
    }
    /// Return the verified member bytes. A point grant requires its exact head and read purpose.
    pub fn resolve<'a>(
        &self,
        pin: impl Into<Inventory<'a>>,
        id: Id,
        purpose: &str,
    ) -> Result<Vec<u8>> {
        self.with_read_view(|| Ok(self.members(pin.into())(id, purpose)?.0))
    }

    pub(crate) fn resolve_local(&self, id: Id) -> Result<Vec<u8>> {
        let (bytes, access) = self.raw(id)?.context(NotVisible("unavailable"))?;
        self.check_access(access, "read")?;
        Ok(bytes)
    }
    pub(crate) fn check_access(&self, acl: Id, purpose: &str) -> Result<()> {
        ensure!(
            !self.point_only(acl)?,
            NotVisible("policy requires a scoped read")
        );
        self.check_scoped_access(acl, purpose, None)
    }

    // Only the pinned inventory path can authorize a point-disclosed policy.
    fn check_scoped_access(
        &self,
        acl: Id,
        purpose: &str,
        budget: Option<&ReadBudget>,
    ) -> Result<()> {
        let policy = self
            .policy_bytes(acl, budget)?
            .context(NotVisible("unavailable access policy"))?;
        ensure!(allows(&policy, purpose), NotVisible("use withheld"));
        Ok(())
    }

    // Exchange distinguishes a missing descriptor from a withheld purpose.
    // The logical size is checked in the same query as the original bytes.
    fn policy_bytes(&self, acl: Id, budget: Option<&ReadBudget>) -> Result<Option<Vec<u8>>> {
        let Some((policy, parent)) = self.catalog_read(acl, budget)? else {
            return Ok(None);
        };
        ensure!(
            !acl.is_record() && parent == *PUBLIC_ID,
            NotVisible("use withheld")
        );
        Ok(Some(policy))
    }

    /// Decode both the record and its profile within the same access scope.
    pub fn read<'a>(
        &self,
        pin: impl Into<Inventory<'a>>,
        id: Id,
        purpose: &str,
    ) -> Result<Document> {
        let pin = pin.into();
        self.with_read_view(|| Self::read_document_for(id, purpose, &mut false, self.members(pin)))
    }

    fn read_document_for(
        id: Id,
        purpose: &str,
        profile_read: &mut bool,
        mut resolve: impl FnMut(Id, &str) -> Result<(Vec<u8>, Id)>,
    ) -> Result<Document> {
        Self::read_checked(id, profile_read, |input| {
            // Public syntax is readable when interpreting a record for a custom purpose.
            if input == *PROFILE_ID
                && purpose != "read"
                && let Ok(pair @ (_, grant)) = resolve(input, "read")
                && grant == *PUBLIC_ID
            {
                return Ok(pair);
            }
            resolve(input, purpose)
        })
        .map(|(doc, _)| doc)
    }
    pub(crate) fn read_with(
        id: Id,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<Document> {
        Self::read_checked(id, &mut false, |key| Ok((resolve(key)?, ()))).map(|(doc, _)| doc)
    }

    /// Only a single transaction, horizon and purpose can share a profile check.
    pub(crate) fn read_checked<T>(
        id: Id,
        profile_read: &mut bool,
        mut resolve: impl FnMut(Id) -> Result<(Vec<u8>, T)>,
    ) -> Result<(Document, T)> {
        ensure!(id.is_record(), ArchiveError::ExpectedRecord);
        let (bytes, binding) = resolve(id)?;
        let r = Record::decode(&bytes)?;
        ensure!(r.profile == *PROFILE_ID, ArchiveError::UnsupportedProfile);
        if !*profile_read {
            ensure!(
                resolve(r.profile)?.0 == PROFILE,
                "inconsistent profile bytes"
            );
            *profile_read = true;
        }
        Ok((Document::decode(&r)?, binding))
    }
    /// Resolve the graph under one read transaction, including all access checks.
    pub fn explain(
        &self,
        s: &Snapshot,
        roots: &[Id],
        purpose: &str,
        budget: usize,
        depth: usize,
    ) -> Closure {
        InventoryReader::materialized(self, s).explain(roots, purpose, budget, depth)
    }
    fn dependency_walk(
        &self,
        roots: &[Id],
        budget: usize,
        depth: usize,
        resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Closure {
        self.with_read_view(|| Self::walk_dependencies(roots, budget, depth, |_, _| false, resolve))
            .unwrap_or_else(|_| Closure {
                visited: BTreeSet::new(),
                frontier: roots
                    .iter()
                    .map(|&id| (id, vec![DependencyGap::UnavailableInput]))
                    .collect(),
            })
    }

    fn walk_dependencies(
        roots: &[Id],
        budget: usize,
        depth: usize,
        mut value_only: impl FnMut(Id, &Record) -> bool,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<Closure> {
        Self::walk_inputs(roots, budget, depth, |id| {
            let bytes = resolve(id)?;
            if !id.is_record() {
                return Ok(vec![]);
            }
            let r = Record::decode(&bytes)?;
            Ok(if value_only(id, &r) {
                vec![r.profile, r.access]
            } else {
                r.inputs().collect()
            })
        })
    }

    /// Visit each input once, including blobs. The reader decides which
    /// dependencies to follow and whether to retain a decoded record.
    pub(crate) fn walk_inputs(
        roots: &[Id],
        budget: usize,
        depth: usize,
        mut inputs: impl FnMut(Id) -> Result<Vec<Id>>,
    ) -> Result<Closure> {
        let mut frontier = BTreeMap::new();
        let mut examined = 0;
        let mut walk = BreadthFirst::new(roots.iter().copied());
        while let Some((id, d)) = walk.pop() {
            if examined >= budget || d > depth {
                frontier.insert(id, DependencyGap::reasons(examined >= budget, d > depth));
                continue;
            }
            examined += 1;
            match inputs(id) {
                Ok(inputs) => walk.extend(inputs),
                Err(e) if e.is::<InventoryBudgetExceeded>() || e.is::<ArchiveFailure>() => {
                    return Err(e);
                }
                Err(_) => {
                    frontier.insert(id, vec![DependencyGap::UnavailableInput]);
                }
            }
        }
        let mut visited = walk.seen;
        for id in frontier.keys() {
            visited.remove(id);
        }
        Ok(Closure { visited, frontier })
    }
}

fn check_object_bounds(bytes: &[u8], access: Id) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_BYTES && !access.is_record(),
        ArchiveError::InvalidObject
    );
    Ok(())
}
// Unknown profiles may travel opaquely. Superseded native formats may not.
static RETIRED_PROFILES: std::sync::LazyLock<[Id; 2]> = std::sync::LazyLock::new(|| {
    [
        "1:1:4cc4186304700f17de71970c103911736ddee7161fa78ceb0f492cff6aef18df",
        "1:1:c91fd687d45f55db9c11a22a020a0831921402bc455016fcb876eda782f5e851",
    ]
    .map(|id| id.parse().unwrap())
});

fn validate(id: Id, b: &[u8], access: Id) -> Result<Option<Record>> {
    check_object_bounds(b, access)?;
    id.verify(b)?;
    if id.is_record() {
        let record = Record::decode(b)?;
        ensure!(record.access == access, "access mismatch");
        ensure!(
            !RETIRED_PROFILES.contains(&record.profile),
            ArchiveError::RetiredProfile
        );
        return Ok(Some(record));
    }
    Ok(None)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BlobDeposit {
    pub id: Id,
    pub availability: ObjectAvailability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectAvailability {
    Available,
    Withdrawn,
}

/// Both full admission and point disclosure own a transaction around this write.
fn insert_bytes(
    db: &Connection,
    id: Id,
    b: &[u8],
    access: Id,
    point_only: bool,
) -> Result<ObjectAvailability> {
    debug_assert!(!db.is_autocommit());
    let packed = packing::pack_object(b);
    if db
        .prepare_cached(
            "INSERT OR IGNORE INTO objects(id,data,access,point_only,unpacked) VALUES(?,?,?,?,?)",
        )?
        .execute(params![
            id,
            packed.as_deref().unwrap_or(b),
            access,
            point_only,
            packed.as_ref().map(|_| b.len() as i64)
        ])?
        != 0
    {
        return Ok(ObjectAvailability::Available);
    }
    let (withdrawn, scoped) = {
        let mut query =
            db.prepare_cached("SELECT data,unpacked,access,point_only FROM objects WHERE id=?")?;
        let mut rows = query.query([id])?;
        let row = rows.next()?.context(ArchiveError::InvalidObject)?;
        let existing = packing::object(row)?;
        if row.get::<_, Id>(2)? != access || existing.as_deref().is_some_and(|prior| prior != b) {
            return Err(Error::new(ArchiveError::ObjectConflict).context(id));
        }
        (existing.is_none(), row.get::<_, bool>(3)?)
    };
    if scoped && !point_only && !withdrawn {
        // Promotion is a new ordinary deposit, even if a full snapshot was
        // sealed between the original point read and independent admission.
        db.prepare_cached(
            "UPDATE objects SET serial=(SELECT max(serial)+1 FROM objects),point_only=0 WHERE id=?",
        )?
        .execute([id])?;
    }
    Ok(if withdrawn {
        ObjectAvailability::Withdrawn
    } else {
        ObjectAvailability::Available
    })
}
