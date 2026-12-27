mod backlinks;
mod derived_access;
mod exchange;
#[cfg(feature = "cli")]
pub(crate) use exchange::exchange_capabilities;
mod extents;
mod inventory;
mod point;

pub use inventory::Manifest;
pub mod custody;
mod schema;
pub mod sharing;
mod snapshot;
pub(crate) use backlinks::BacklinkIndex;
pub use exchange::{
    Bundle, ExchangeCursorMismatch, ExchangeImportStatus, ExchangePage, ExchangeProgress,
    MemberProof, Packet,
};
pub use snapshot::{InventoryBudgetExceeded, Snapshot};
pub(crate) use snapshot::{InventoryReader, ReadBudget};

use crate::profile::ReviewAccess;
use crate::{
    profile::{Document, Kind, PROFILE, PUBLIC, READ_ONLY, allows, supported_profile},
    wire::{Id, MAX_BYTES, Record},
};
use anyhow::{Context, Result, bail, ensure};
pub(crate) use derived_access::AccessUse;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    time::Duration,
};

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Closure {
    pub visited: BTreeSet<Id>,
    pub frontier: BTreeMap<Id, String>,
}

pub(crate) const EVIDENCE_DEPTH: usize = 48;

/// Keep traversal limits distinct from read failures without interpreting display messages.
#[derive(Default)]
pub(crate) struct DependencyWalk {
    pub closure: Closure,
    pub step_budget: BTreeSet<Id>,
    pub depth_limit: BTreeSet<Id>,
}

/// A suffix of the record order in the report's immutable snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnscannedRecords {
    pub after: Option<RecordCursor>,
    pub next: Id,
}

/// An exclusive resume position in a particular snapshot's ordered record inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct RecordCursor {
    pub head: Id,
    pub record: Id,
}

impl std::fmt::Display for RecordCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.head, self.record)
    }
}

impl std::str::FromStr for RecordCursor {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let (head, record) = text
            .split_once('/')
            .context("expected a HEAD/RECORD scan cursor")?;
        let cursor = Self {
            head: head.parse()?,
            record: record.parse()?,
        };
        ensure!(
            !cursor.head.is_record() && cursor.record.is_record(),
            "expected a snapshot and record in scan cursor"
        );
        Ok(cursor)
    }
}

impl TryFrom<String> for RecordCursor {
    type Error = anyhow::Error;
    fn try_from(text: String) -> Result<Self> {
        text.parse()
    }
}

impl From<RecordCursor> for String {
    fn from(cursor: RecordCursor) -> Self {
        cursor.to_string()
    }
}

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
    /// Record identifiers inspected on this page, including filtered and unreadable records.
    pub examined: usize,
    pub excluded: usize,
    pub ranking: &'static str,
    pub source: String,
}
/// Archive conditions with a stable identity for automated callers.
#[derive(thiserror::Error, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ArchiveError {
    #[error("unsupported archive schema")]
    UnsupportedArchiveSchema,
    #[error("archive data could not be read or verified")]
    ArchiveReadFailed,
    #[error("unknown snapshot")]
    UnknownSnapshot,
    #[error("receipt horizon was not independently admitted; specify its enclosing snapshot")]
    ReceiptHorizonNotAdmitted,
    #[error("receipt inventory outside the selected horizon")]
    ReceiptInventoryOutsideView,
    #[error("snapshot manifest was withdrawn")]
    SnapshotManifestWithdrawn,
    #[error("the private projection mapping access descriptor was withdrawn")]
    ProjectionMappingAccessWithdrawn,
    #[error("snapshot parents must be manifest blob identifiers")]
    InvalidSnapshotParent,
    #[error("no full local tip to continue")]
    NoFullTip,
    #[error("multiple local tips compete for continuation; select a source or an explicit parent")]
    AmbiguousTip,
    #[error("scan cursor is outside the snapshot record inventory")]
    InvalidRecordCursor,
    #[error("archive staging limit exceeded")]
    StagingLimitExceeded,
}

/// An object is unavailable under the requested access policy.
#[derive(thiserror::Error, Debug)]
#[error("{0}")]
struct NotVisible(&'static str);

// Catalog identifiers use the same canonical text as other external interfaces.
// Decode borrowed SQLite text directly and reject malformed rows at the boundary.
impl rusqlite::types::FromSql for Id {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        value
            .as_str()?
            .parse()
            .map_err(|e: anyhow::Error| rusqlite::types::FromSqlError::Other(e.into()))
    }
}

impl rusqlite::ToSql for Id {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(self.to_string().into())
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
}

/// A nested operation joins its caller's custody view. Only the owner commits or
/// rolls back, so a failed batch cannot leave a successfully nested write behind.
fn in_transaction<T>(
    db: &Connection,
    behavior: TransactionBehavior,
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !db.is_autocommit() {
        return run();
    }
    let transaction = Transaction::new_unchecked(db, behavior)?;
    let result = run()?;
    transaction.commit()?;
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
        if !path.exists() {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Err(e) = opts.open(path)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(e.into());
            }
        }
        Self::init(Connection::open(path)?, true)
    }
    #[cfg(feature = "cli")]
    pub(crate) fn open_existing(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Self::init(db, false)
    }

    /// Open an existing archive with the current schema.
    pub fn open_for_read(path: impl AsRef<Path>) -> Result<Self> {
        Self::custody_reader(path)
    }
    pub fn memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, true)
    }
    fn init(db: Connection, allow_create: bool) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;")?;
        // BEGIN IMMEDIATE allocates the first page even on a new database.
        let empty = allow_create
            && db.pragma_query_value(None, "page_count", |row| row.get::<_, u32>(0))? == 0;
        let archive = Self { db };
        let tx = Transaction::new_unchecked(&archive.db, TransactionBehavior::Immediate)?;
        // A concurrent opener may have initialized the empty file before we took the lock.
        let initialize = empty
            && scalar::<bool>(
                &tx,
                "SELECT application_id=0 AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema)
                 FROM pragma_application_id",
                [],
            )?;
        if !initialize {
            schema::check(&tx)?;
            tx.commit()?;
            return Ok(archive);
        }
        tx.pragma_update(None, "application_id", schema::APPLICATION_ID)?;
        tx.execute_batch(schema::ARCHIVE)?;
        for bytes in [PUBLIC, READ_ONLY, PROFILE] {
            archive.blob(bytes, Id::blob(PUBLIC))?;
        }
        tx.commit()?;
        Ok(archive)
    }
    pub(crate) fn check_schema(&self) -> Result<()> {
        schema::check(&self.db)
    }

    /// Reserve the writer before reading the inputs used by the deposit.
    pub(crate) fn with_writer<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        in_transaction(&self.db, TransactionBehavior::Immediate, run)
    }

    /// Keep a stable read view and defer any writer lock until the first deposit.
    pub(crate) fn with_read_view<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        in_transaction(&self.db, TransactionBehavior::Deferred, run)
    }

    /// Deposit bytes and report whether the archive can supply them under their original access policy.
    pub fn blob(&self, bytes: &[u8], access: Id) -> Result<BlobDeposit> {
        check_object_bounds(bytes, access)?;
        let id = Id::blob(bytes);
        Ok(BlobDeposit {
            id,
            availability: insert(&self.db, id, bytes, access)?,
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
        insert(&self.db, id, bytes, access).map(|_| ())
    }
    pub fn withdraw(&self, id: Id) -> Result<()> {
        ensure!(
            !id.is_record()
                && ![Id::blob(PUBLIC), Id::blob(READ_ONLY)].contains(&id)
                && supported_profile(id).is_none(),
            "withdraw a non-bootstrap payload"
        );
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute("UPDATE objects SET data=NULL WHERE id=?", [id])? == 1,
            "unknown payload"
        );
        extents::remove(&tx, &id.to_string())?;
        tx.execute("INSERT OR IGNORE INTO suspended_releases SELECT head FROM archive_release_members WHERE member=?",[id])?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn size(&self, id: Id) -> Result<usize> {
        Ok(usize::try_from(
            scalar::<i64>(&self.db, "SELECT CASE WHEN o.data IS NULL THEN 0 ELSE coalesce(r.length,e.length,length(o.data),0) END FROM objects o LEFT JOIN custody_records r ON o.id=r.id
                   LEFT JOIN archive_extents e ON e.id=o.id WHERE o.id=?", [id])
                .optional()?
                .unwrap_or(0),
        )?)
    }
    pub(crate) fn raw(&self, id: Id) -> Result<Option<(Vec<u8>, Id)>> {
        if self.point_only(id)? {
            return Ok(None);
        }
        self.raw_catalog_bytes(id)
    }

    fn raw_catalog_bytes(&self, id: Id) -> Result<Option<(Vec<u8>, Id)>> {
        let item: Option<(Vec<u8>, Id, Option<i64>)> = self
            .db
            .prepare_cached(
                "SELECT coalesce(e.inline_data, CASE WHEN r.id IS NULL THEN o.data ELSE substr(p.data,r.start+1,r.length) END),
                        o.access, CASE WHEN e.inline_data IS NULL THEN e.length END
                 FROM objects o LEFT JOIN custody_records r ON o.id=r.id
                 LEFT JOIN custody_packs p ON p.id=r.pack LEFT JOIN archive_extents e ON e.id=o.id
                 WHERE o.id=? AND o.data IS NOT NULL",
            )?
            .query_row([id], |row| row.try_into())
            .optional()?;
        item.map(|(b, a, length)| {
            let b = if let Some(n) = length {
                extents::get(&self.db, id, usize::try_from(n)?)?
            } else {
                id.verify(&b)?;
                b
            };
            Ok((b, a))
        })
        .transpose()
    }
    pub fn resolve(&self, s: &Snapshot, id: Id, purpose: &str) -> Result<Vec<u8>> {
        self.with_read_view(|| {
            InventoryReader::materialized(self, s)
                .resolve_for(id, purpose)
                .map(|(bytes, _)| bytes)
        })
    }

    pub(crate) fn resolve_local(&self, id: Id) -> Result<Vec<u8>> {
        let (bytes, access) = self.raw(id)?.context("unavailable")?;
        self.check_access(access, |policy| allows(policy, "read"))?;
        Ok(bytes)
    }
    pub(crate) fn resolve_for_review(
        &self,
        s: &Snapshot,
        id: Id,
        access: &ReviewAccess<'_>,
    ) -> Result<Vec<u8>> {
        InventoryReader::materialized(self, s)
            .resolve_with(id, false, AccessUse::Review(access))
            .map(|(bytes, _)| bytes)
    }
    pub(crate) fn readable(&self, s: &Snapshot, id: Id) -> Result<Id> {
        InventoryReader::materialized(self, s).readable(id)
    }

    fn read_access_with(
        &self,
        id: Id,
        mut contains: impl FnMut(Id) -> Result<bool>,
        require_access: impl FnOnce(Id) -> Result<()>,
    ) -> Result<Id> {
        ensure!(contains(id)?, NotVisible("outside snapshot"));
        let acl: Id = scalar(
            &self.db,
            "SELECT access FROM objects WHERE id=? AND data IS NOT NULL",
            [id],
        )
        .optional()?
        .context(NotVisible("unavailable"))?;
        ensure!(contains(acl)?, NotVisible("missing access descriptor"));
        require_access(acl)?;
        Ok(acl)
    }
    pub(crate) fn check_access(&self, acl: Id, allows: impl FnOnce(&[u8]) -> bool) -> Result<()> {
        let (policy, parent) = self
            .raw(acl)?
            .context(NotVisible("unavailable access policy"))?;
        ensure!(
            !acl.is_record() && parent == Id::blob(PUBLIC) && allows(&policy),
            NotVisible("use withheld")
        );
        Ok(())
    }
    pub fn read(&self, s: &Snapshot, id: Id, purpose: &str) -> Result<Document> {
        self.with_read_view(|| InventoryReader::materialized(self, s).read_for(id, purpose))
    }

    fn read_document_for(
        &self,
        id: Id,
        purpose: &str,
        mut resolve: impl FnMut(Id, &str) -> Result<(Vec<u8>, Id)>,
    ) -> Result<Document> {
        self.read_with(id, |input| {
            // decode_document only requests a supported profile after resolving the record.
            // Public syntax is readable when interpreting a record for a custom purpose.
            if input != id
                && !matches!(purpose, "read" | "train")
                && let Ok((bytes, grant)) = resolve(input, "read")
                && grant == Id::blob(PUBLIC)
            {
                return Ok(bytes);
            }
            Ok(resolve(input, purpose)?.0)
        })
    }
    pub(crate) fn read_for_review(
        &self,
        s: &Snapshot,
        id: Id,
        access: &ReviewAccess<'_>,
    ) -> Result<Document> {
        self.read_with(id, |id| self.resolve_for_review(s, id, access))
    }
    pub(crate) fn read_with(
        &self,
        id: Id,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<Document> {
        ensure!(id.is_record(), "expected record");
        let bytes = resolve(id)?;
        Self::decode_document(&bytes, resolve)
    }

    fn decode_document(
        bytes: &[u8],
        resolve_profile: impl FnOnce(Id) -> Result<Vec<u8>>,
    ) -> Result<Document> {
        Self::decode_document_with_profile(bytes, resolve_profile).map(|(document, _)| document)
    }

    fn decode_document_with_profile(
        bytes: &[u8],
        resolve_profile: impl FnOnce(Id) -> Result<Vec<u8>>,
    ) -> Result<(Document, Id)> {
        let r = Record::decode(bytes)?;
        let profile = supported_profile(r.profile).context("unsupported profile")?;
        ensure!(
            resolve_profile(r.profile)? == profile,
            "inconsistent profile bytes"
        );
        Ok((Document::decode(&r)?, r.profile))
    }
    fn id_set(&self, sql: &str) -> Result<BTreeSet<Id>> {
        self.db
            .prepare(sql)?
            .query_and_then([], |row| Ok(row.get(0)?))?
            .collect()
    }

    pub fn explain(
        &self,
        s: &Snapshot,
        roots: &[Id],
        purpose: &str,
        budget: usize,
        depth: usize,
    ) -> Closure {
        self.dependency_walk(
            roots,
            budget,
            depth,
            |_, _| false,
            |id| self.resolve(s, id, purpose),
        )
        .closure
    }
    pub(crate) fn explain_for_review(
        &self,
        s: &Snapshot,
        roots: &[Id],
        access: &ReviewAccess<'_>,
    ) -> Closure {
        self.dependency_walk(
            roots,
            s.objects.len(),
            EVIDENCE_DEPTH,
            |_, _| false,
            |id| self.resolve_for_review(s, id, access),
        )
        .closure
    }
    fn dependency_walk(
        &self,
        roots: &[Id],
        budget: usize,
        depth: usize,
        value_only: impl FnMut(Id, &Record) -> bool,
        resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> DependencyWalk {
        self.walk_dependencies(roots, budget, depth, value_only, resolve)
            .unwrap_or_else(|error| DependencyWalk {
                closure: Closure {
                    visited: BTreeSet::new(),
                    frontier: roots.iter().map(|&id| (id, error.to_string())).collect(),
                },
                ..Default::default()
            })
    }

    fn walk_dependencies(
        &self,
        roots: &[Id],
        budget: usize,
        depth: usize,
        mut value_only: impl FnMut(Id, &Record) -> bool,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<DependencyWalk> {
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
    ) -> Result<DependencyWalk> {
        let mut walk = DependencyWalk::default();
        let result = &mut walk.closure;
        let mut queue: VecDeque<_> = roots.iter().map(|id| (*id, 0)).collect();
        let mut examined = 0;
        while let Some((id, d)) = queue.pop_front() {
            if result.visited.contains(&id) || result.frontier.contains_key(&id) {
                continue;
            }
            if examined >= budget || d > depth {
                if examined >= budget {
                    walk.step_budget.insert(id);
                }
                if d > depth {
                    walk.depth_limit.insert(id);
                }
                result.frontier.insert(id, "search limit".into());
                continue;
            }
            examined += 1;
            match inputs(id) {
                Ok(inputs) => {
                    result.visited.insert(id);
                    queue.extend(inputs.into_iter().map(|i| (i, d + 1)));
                }
                Err(e) if e.is::<InventoryBudgetExceeded>() => return Err(e),
                Err(e) => {
                    result.frontier.insert(id, e.to_string());
                }
            }
        }
        Ok(walk)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn discover(
        &self,
        s: &Snapshot,
        kind: Option<Kind>,
        subject: Option<&str>,
        scope: Option<&str>,
        purpose: &str,
        budget: usize,
        after: Option<RecordCursor>,
    ) -> Result<Page> {
        self.with_read_view(|| {
            InventoryReader::materialized(self, s)
                .discover(kind, subject, scope, purpose, budget, after)
        })
    }

    /// Enumerate the requested part of the authenticated inventory without hydrating the cut.
    #[allow(clippy::too_many_arguments)]
    pub fn discover_head(
        &self,
        head: Id,
        kind: Option<Kind>,
        subject: Option<&str>,
        scope: Option<&str>,
        purpose: &str,
        budget: usize,
        after: Option<RecordCursor>,
    ) -> Result<Page> {
        self.with_read_view(|| {
            self.inventory_reader(head)?
                .discover(kind, subject, scope, purpose, budget, after)
        })
    }
}

fn check_object_bounds(bytes: &[u8], access: Id) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_BYTES && !access.is_record(),
        "invalid size or access reference"
    );
    Ok(())
}
fn validate(id: Id, b: &[u8], access: Id) -> Result<Option<Record>> {
    check_object_bounds(b, access)?;
    id.verify(b)?;
    if id.is_record() {
        let record = Record::decode(b)?;
        ensure!(record.access == access, "access mismatch");
        // Other unknown profiles can still be carried opaquely. This published
        // encoding has been explicitly retired from archive admission.
        static RETIRED: std::sync::LazyLock<Id> = std::sync::LazyLock::new(|| {
            "1:1:4cc4186304700f17de71970c103911736ddee7161fa78ceb0f492cff6aef18df"
                .parse()
                .unwrap()
        });
        ensure!(record.profile != *RETIRED, "retired record profile");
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

fn insert(db: &Connection, id: Id, b: &[u8], access: Id) -> Result<ObjectAvailability> {
    in_transaction(db, TransactionBehavior::Immediate, || {
        let available = insert_bytes(db, id, b, access)?;
        if available == ObjectAvailability::Available {
            point::promote(db, &id.to_string())?;
        }
        Ok(available)
    })
}

/// Both full admission and point disclosure own a transaction around this write.
fn insert_bytes(db: &Connection, id: Id, b: &[u8], access: Id) -> Result<ObjectAvailability> {
    debug_assert!(!db.is_autocommit());
    if id.is_record()
        && scalar::<bool>(
            db,
            "SELECT EXISTS(SELECT 1 FROM custody_records WHERE id=? AND access=?)",
            params![id, access],
        )?
    {
        return Ok(ObjectAvailability::Available);
    }
    if !id.is_record() && b.len() > custody::BLOCK {
        return extents::put(db, id, b, access);
    }
    let key = id.to_string();

    let added = db
        .prepare_cached(
            "INSERT OR IGNORE INTO objects
             SELECT ?1,CASE WHEN EXISTS(SELECT 1 FROM archive_extents WHERE id=?1)
                            THEN x'' ELSE ?2 END,?3",
        )?
        .execute(params![key, b, access])?;
    if added != 0 {
        return Ok(ObjectAvailability::Available);
    }

    let (same, withdrawn): (bool, bool) = db
        .prepare_cached(
            "SELECT access=?2 AND (data IS NULL OR data=?3 OR
                     EXISTS(SELECT 1 FROM archive_extents WHERE id=?1)),data IS NULL
             FROM objects WHERE id=?1",
        )?
        .query_row(params![key, access, b], |row| row.try_into())?;
    if !same {
        bail!("conflicting access or bytes for immutable object {id}");
    }
    Ok(if withdrawn {
        ObjectAvailability::Withdrawn
    } else {
        ObjectAvailability::Available
    })
}
