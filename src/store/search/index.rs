//! Disposable read projections. Each block commits a private checkpoint.
//! Searches only see published roots, and neither tree belongs to custody.
use super::{
    FieldPart,
    SearchError::{InvalidSearchIndex, SearchLimit},
    query::{numeric_key, tokens},
};
use crate::prelude::*;
use crate::store::{Archive, InventoryReader, ReadBudget, custody::tree::Tree};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

pub const MAX_INDEX_KEYS: usize = 500_000;
pub const MAX_INDEX_KEY_BYTES: usize = 32 << 20;
pub const MAX_DELTA_HEADS: usize = 256;
pub const INDEX_BLOCK_RECORDS: usize = 64;
pub const INDEX_BLOCK_READ_BYTES: usize = 128 << 20;
pub const KEY_PREFIX_BYTES: usize = 48;

/// A global withdrawal and a head-local disclosure marker. No permission
/// counts or withheld IDs enter the cursor, even indirectly. These markers
/// detect stale projections, never confer authority or enter evidence.
pub(in crate::store) fn visibility(db: &Connection, head: Id) -> Result<Id> {
    type Token = Option<[u8; 16]>;
    let state: (Token, Token) = db
        .prepare_cached(
            "SELECT (SELECT token FROM archive_read_views WHERE scope=zeroblob(0)),
                (SELECT token FROM archive_read_views WHERE scope=?)",
        )?
        .query_row([head], |row| row.try_into())?;
    if state == (None, None) {
        return Ok(head);
    }
    Ok(Id::blob(&serde_json::to_vec(&(head, state))?))
}

#[derive(Debug, Serialize)]
pub struct SearchIndexReport {
    pub head: Id,
    pub base: Option<Id>,
    pub indexed: usize,
    pub records: usize,
    pub limited: bool,
    pub complete: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Root {
    pub id: Id,
    pub records: usize,
    pub limited: bool,
    pub reverse: bool,
}

impl Root {
    // Bind the tokenization tables as well as the projection format and exact pin.
    fn checksum(&self, db: &Connection, head: Id) -> Result<Id> {
        Ok(Id::blob(&serde_json::to_vec(&(
            "read-search-7",
            char::UNICODE_VERSION,
            db.prepare_cached("SELECT token FROM archive_read_views WHERE scope=?")?
                .query_row([head], |row| row.get::<_, [u8; 16]>(0))
                .optional()?,
            head,
            self.id,
            self.records,
            self.limited,
            self.reverse,
        ))?))
    }

    pub(super) fn load(tree: &mut Tree<'_>, head: Id, reverse: bool) -> Result<Option<Self>> {
        let row: Option<(Id, i64, i64, Id)> = tree
            .db
            .prepare_cached(
                "SELECT root,records,limited,checksum FROM search_indexes WHERE head=?",
            )?
            .query_row([head], |r| r.try_into())
            .optional()?;
        let Some((id, records, limited, digest)) = row else {
            return Ok(None);
        };
        ensure!(matches!(limited, 0 | 1), InvalidSearchIndex);
        let root = Self {
            id,
            records: usize::try_from(records)?,
            limited: limited != 0,
            reverse,
        };
        ensure!(root.checksum(tree.db, head)? == digest, InvalidSearchIndex);
        tree.cached(id)?;
        Ok(Some(root))
    }

    fn publish(self, db: &Connection, head: Id) -> Result<()> {
        db.execute(
            "INSERT INTO search_indexes VALUES(?,?,?,?,?) ON CONFLICT(head) DO UPDATE
             SET root=excluded.root, records=excluded.records, limited=excluded.limited,
                 checksum=excluded.checksum
             WHERE (root,records,limited,checksum) IS NOT
                   (excluded.root,excluded.records,excluded.limited,excluded.checksum)",
            params![
                head,
                self.id,
                i64::try_from(self.records)?,
                self.limited,
                self.checksum(db, head)?
            ],
        )?;
        Ok(())
    }
}

pub(super) fn kind_key(k: Kind) -> String {
    format!("k/{}/", k as u64)
}

// Truncation can add candidates, never remove them. Check all predicates on
// the original authorized document. Values have no search-specific identity.
fn bucket(bytes: &[u8]) -> String {
    hex::encode(&Id::blob(bytes).reference_parts().2[..12])
}
pub(super) const DOCUMENTS: &str = "d/";

pub(super) fn subject_key(value: &str) -> String {
    format!("s/{}/", bucket(value.as_bytes()))
}

pub(super) fn scope_key(value: &str) -> String {
    format!("p/{}/", bucket(value.as_bytes()))
}

pub(super) fn word_key(word: &str) -> String {
    format!(
        "w/{}",
        hex::encode(&word.as_bytes()[..word.len().min(KEY_PREFIX_BYTES)])
    )
}

pub(super) fn word_posting(word: &str) -> String {
    word_key(word) + "/"
}

pub(super) fn word_buckets(
    tree: &mut Tree<'_>,
    root: Id,
    key: &str,
) -> Result<Option<Vec<String>>> {
    // A frequent prefix can have many owners but few word buckets.
    // Find every bucket before merging its ordered posting. Never use
    // an incomplete list, even if a continuation skips earlier IDs.
    const MAX_BUCKETS: usize = 16;
    let mut buckets = Vec::new();
    let mut cursor = key.to_owned();
    while let Some((entry, _)) = tree.ordered_page(root, Some(&cursor), 1)?.pop() {
        if !entry.starts_with(key) {
            break;
        }
        if buckets.len() == MAX_BUCKETS {
            return Ok(None);
        }
        let (word, _) = entry.rsplit_once('/').context(InvalidSearchIndex)?;
        // Hex word keys sort extensions after the slash and IDs below '~'.
        cursor = format!("{word}/~");
        buckets.push(format!("{word}/"));
    }
    Ok(Some(buckets))
}

pub(super) fn equal_key(path: &[FieldPart], value: &Value) -> Result<String> {
    let Value::Number(n) = value else {
        return Ok(format!(
            "e/{}/",
            bucket(&serde_json::to_vec(&(path, value))?)
        ));
    };
    // Ranges stop at the magnitude. Equality also distinguishes the
    // canonical token, including signed zero and truncated coefficients.
    let order = numeric_key(n)?;
    let mut prefix = number_prefix(path)? + number_bucket(&order);
    match n.as_str() {
        token if order.len() > KEY_PREFIX_BYTES => prefix.push_str(&bucket(token.as_bytes())),
        "-0.0" => prefix.push('-'),
        token if token.contains(['.', 'e']) => prefix.push('.'),
        _ => {}
    }
    Ok(prefix + "/")
}
pub(super) fn number_prefix(path: &[FieldPart]) -> Result<String> {
    Ok(format!("n/{}/", bucket(&serde_json::to_vec(path)?)))
}
pub(super) fn number_bucket(key: &str) -> &str {
    &key[..key.len().min(KEY_PREFIX_BYTES)]
}

#[derive(Debug, thiserror::Error)]
#[error("posting run is full")]
struct RunFull;

#[derive(Default)]
struct Postings {
    entries: BTreeSet<(Box<str>, Id)>,
    bytes: usize,
    // A resumed document is decoded again. Its immutable prefix already
    // belongs to earlier runs, including duplicates and non-posting links.
    skip: usize,
    position: usize,
}

impl Postings {
    fn skipped(&mut self) -> bool {
        if self.position >= self.skip {
            return false;
        }
        self.position += 1;
        true
    }

    fn insert(&mut self, prefix: String, id: Id) -> Result<()> {
        if self.skipped() {
            return Ok(());
        }
        // Hold the owner once in binary until this leaf is written. Repeated
        // terms in one document are one posting.
        let suffix = "1:0:".len() + 2 * id.reference_parts().2.len();
        let next = self.bytes + prefix.len() + suffix;
        let row = (prefix.into_boxed_str(), id);
        ensure!(
            (next <= MAX_INDEX_KEY_BYTES && self.entries.len() < MAX_INDEX_KEYS)
                || self.entries.contains(&row),
            RunFull
        );
        if self.entries.insert(row) {
            self.bytes = next;
        }
        self.position += 1;
        Ok(())
    }

    fn publish(self, tree: &mut Tree<'_>, parent: Option<Id>) -> Result<Id> {
        // Each family has a fixed number of slash-terminated components.
        // No prefix extends another. Tuple order is the full ASCII key order.
        let rows = self
            .entries
            .into_iter()
            .map(|(prefix, id)| (format!("{prefix}{id}"), id));
        match parent {
            None => tree.build_sorted(rows),
            Some(root) => tree.apply(Some(root), rows.collect()),
        }
    }

    fn text(&mut self, text: &str, id: Id) -> Result<()> {
        for word in tokens(text) {
            self.insert(word_posting(&word), id)?;
        }
        Ok(())
    }

    fn field(&mut self, path: &mut Vec<FieldPart>, value: &Value, id: Id) -> Result<()> {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    path.push(FieldPart::Key(key.clone()));
                    self.field(path, value, id)?;
                    path.pop();
                }
            }
            Value::Array(values) => {
                for (i, value) in values.iter().enumerate() {
                    path.push(FieldPart::Index(i));
                    self.field(path, value, id)?;
                    path.pop();
                }
            }
            _ => {
                self.insert(equal_key(path, value)?, id)?;
                if let Value::String(s) = value {
                    self.text(s, id)?;
                }
            }
        }
        Ok(())
    }

    fn document(&mut self, doc: &Document, id: Id) -> Result<()> {
        self.insert(DOCUMENTS.into(), id)?;
        self.insert(kind_key(doc.kind), id)?;
        self.insert(subject_key(&doc.subject), id)?;
        self.insert(scope_key(&doc.scope), id)?;
        self.text(&doc.subject, id)?;
        self.text(&doc.scope, id)?;
        for (name, value) in &doc.fields {
            self.field(&mut vec![FieldPart::Key(name.clone())], value, id)?;
        }
        Ok(())
    }
}

mod build;
use build::Build;
pub use build::MERGE_KEYS;

fn indexed_document(
    view: &InventoryReader<'_>,
    id: Id,
    budget: &mut ReadBudget,
    reverse: bool,
    postings: &mut Postings,
    limited: &mut bool,
) -> Result<bool> {
    watch(view, id)?;
    let doc = super::available(
        view.read_bounded(id, budget),
        limited,
        crate::store::InventoryBudgetExceeded,
    )?;
    let Some(doc) = doc else {
        return Ok(false);
    };
    postings.document(&doc, id)?;
    // Complete public inventories already have authenticated record backlinks.
    for link in &doc.inputs {
        let target = link.target;
        if (!reverse && target.is_record()) || postings.skipped() {
            continue;
        }
        watch(view, target)?;
        let read = view.readable_bounded(target, budget);
        if super::available(read, limited, crate::store::InventoryBudgetExceeded)?.is_some()
            && target.is_record()
        {
            postings.insert(format!("r/{target}/"), id)?;
        } else {
            postings.position += 1;
        }
    }
    Ok(true)
}

// Include tried objects even if an access or content check currently fails.
fn watch(view: &InventoryReader<'_>, id: Id) -> Result<()> {
    view.archive
        .db
        .prepare_cached(
            "INSERT OR IGNORE INTO search_dependencies
         SELECT ?1,?2 UNION SELECT ?1,access FROM objects WHERE id=?2",
        )?
        .execute(params![view.id(), id])?;
    Ok(())
}

fn retire(db: &Connection, root: Id) -> Result<()> {
    db.prepare_cached("INSERT OR IGNORE INTO search_retired VALUES(?)")?
        .execute([root])?;
    Ok(())
}

// The queue survives interruptions. A page may be shared by active roots or
// checkpoints, so dropping one owner does not remove pages still in use.
fn prune(db: &Connection, mut remaining: usize) -> Result<()> {
    while remaining > 0 {
        let candidates: Vec<Id> = db
            .prepare_cached("SELECT id FROM search_retired ORDER BY id LIMIT ?")?
            .query_map([i64::try_from(remaining.min(256))?], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if candidates.is_empty() {
            break;
        }
        remaining -= candidates.len();
        for id in candidates {
            let removed = db
                .prepare_cached(
                    "DELETE FROM search_pages WHERE id=?
                 AND NOT EXISTS(SELECT 1 FROM search_page_edges WHERE child=?1)
                 AND NOT EXISTS(SELECT 1 FROM search_indexes WHERE root=?1)
                 AND NOT EXISTS(SELECT 1 FROM search_build_roots WHERE root=?1)",
                )?
                .execute([id])?;
            db.prepare_cached("DELETE FROM search_retired WHERE id=?")?
                .execute([id])?;
            if removed != 0 {
                db.prepare_cached(
                    "INSERT OR IGNORE INTO search_retired SELECT child FROM search_page_edges WHERE parent=?",
                )?.execute([id])?;
                db.prepare_cached("DELETE FROM search_page_edges WHERE parent=?")?
                    .execute([id])?;
            }
        }
    }
    Ok(())
}

struct Delta {
    base: Id,
    root: Root,
    records: IdSet,
}

impl Archive {
    pub(crate) fn prune_retired_search(&self) -> Result<()> {
        prune(&self.db, usize::MAX)
    }

    /// Drop only derived state for this pin. Other projections can retain
    /// shared pages. Bytes released in SQLite can be reused by later writes.
    pub fn drop_search_index(&self, head: Id) -> Result<()> {
        self.with_writer(|| {
            self.inventory(head)?;
            let db = &self.db;
            db.execute(
                "INSERT OR IGNORE INTO search_retired
                 SELECT root FROM search_indexes WHERE head=?1
                 UNION SELECT root FROM search_build_roots WHERE head=?1",
                [head],
            )?;
            db.execute("DELETE FROM search_indexes WHERE head=?", [head])?;
            Build::clear(db, head)?;
            db.execute("DELETE FROM search_owners WHERE head=?", [head])?;
            self.prune_retired_search()
        })
    }

    /// Follow physical append batches only. Logical parents can name a different
    /// selection or another archive and confer no incremental coverage.
    pub(super) fn appended_records<T>(
        &self,
        head: Id,
        limit: usize,
        mut select: impl FnMut(Id) -> Result<Option<T>>,
    ) -> Result<Option<(T, IdSet)>> {
        let mut current = head;
        let mut records = BTreeSet::new();
        for _ in 0..MAX_DELTA_HEADS {
            let Some(descriptor) = self.custody_head_if_present(current)? else {
                break;
            };
            let Some(parent) = descriptor.parent else {
                break;
            };
            records.extend(
                descriptor
                    .delta
                    .iter()
                    .map(|m| m.id)
                    .filter(|id| id.is_record()),
            );
            if records.len() > limit {
                break;
            }
            if let Some(base) = select(parent)? {
                return Ok(Some((base, records)));
            }
            current = parent;
        }
        Ok(None)
    }

    fn search_delta(&self, tree: &mut Tree<'_>, head: Id, reverse: bool) -> Result<Option<Delta>> {
        if self.has_omissions(head)? || !self.exists("SELECT 1 FROM search_indexes", [])? {
            return Ok(None);
        }
        let history = self.appended_records(head, INDEX_BLOCK_RECORDS, |base| {
            Ok(Root::load(tree, base, reverse)?
                .filter(|root| !root.limited)
                .map(|root| (base, root)))
        })?;
        let Some(((base, root), records)) = history else {
            return Ok(None);
        };
        // A delta shares permission dependencies by reference. Bound even
        // the number of references, then consolidate in a fresh block build.
        let count: usize = tree
            .db
            .prepare_cached(
                "SELECT count(*) FROM (SELECT 1 FROM search_owners WHERE head=? LIMIT ?)",
            )?
            .query_row(params![base, MAX_DELTA_HEADS as i64], |r| {
                r.get::<_, i64>(0)
            })?
            .try_into()?;
        Ok((1..MAX_DELTA_HEADS).contains(&count).then_some(Delta {
            base,
            root,
            records,
        }))
    }

    /// Build or extend the projection. Work committed by a previous call is
    /// reused when the exact head and disclosure state still match.
    pub fn index_search(&self, head: Id, rebuild: bool) -> Result<SearchIndexReport> {
        let report = self.index_search_blocks(head, rebuild, usize::MAX)?;
        // The last merge can retire more than one transaction's allowance.
        // A restart after publication can finish this without rebuilding.
        while self.exists("SELECT 1 FROM search_retired", [])? {
            self.with_writer(|| prune(&self.db, PRUNE_PAGES))?;
        }
        Ok(report)
    }

    /// Advance the private build by at most `blocks` bounded transactions.
    /// Search continues to use the previous published projection until completion.
    pub fn index_search_blocks(
        &self,
        head: Id,
        rebuild: bool,
        blocks: usize,
    ) -> Result<SearchIndexReport> {
        ensure!(blocks > 0, SearchLimit);
        let mut report = self.with_writer(|| self.index_search_block(head, rebuild))?;
        for _ in 1..blocks {
            if report.complete {
                break;
            }
            report = self.with_writer(|| self.index_search_block(head, rebuild))?;
        }
        Ok(report)
    }

    fn index_search_block(&self, head: Id, rebuild: bool) -> Result<SearchIndexReport> {
        let view = self.inventory(head)?;
        let (backlinks, limited) = view.search_coverage()?;
        let reverse = backlinks.is_none();
        let db = &self.db;
        let mut tree = Tree::search(db);
        let previous: Option<Id> = db
            .prepare_cached("SELECT root FROM search_indexes WHERE head=?")?
            .query_row([head], |row| row.get(0))
            .optional()?;
        let mut report = SearchIndexReport {
            head,
            base: None,
            indexed: 0,
            records: 0,
            limited,
            complete: false,
        };
        let checkpoint = Build::load(db, head)?;
        let mut budget = ReadBudget::new(INDEX_BLOCK_READ_BYTES);
        let mut postings = Postings::default();
        db.prepare_cached("INSERT OR IGNORE INTO search_owners VALUES(?1,?1)")?
            .execute([head])?;
        watch(&view, *crate::profile::PROFILE_ID)?;
        watch(&view, *crate::profile::PUBLIC_ID)?;
        if checkpoint.is_none() && !rebuild {
            if let Ok(Some(root)) = Root::load(&mut tree, head, reverse) {
                report.records = root.records;
                report.limited = root.limited;
                report.complete = true;
                return Ok(report);
            }
            if let Some(delta) = self.search_delta(&mut tree, head, reverse).unwrap_or(None) {
                let prior = self.inventory(delta.base)?;
                let mut complete = true;
                let mut offset = 0;
                for id in delta.records {
                    if !prior.contains(id)?
                        && !try_index(
                            &view,
                            id,
                            &mut budget,
                            reverse,
                            &mut postings,
                            &mut report,
                            &mut offset,
                        )?
                    {
                        complete = false;
                        break;
                    }
                }
                if complete {
                    db.prepare_cached(
                        "INSERT OR IGNORE INTO search_owners
                         SELECT ?1,owner FROM search_owners WHERE head=?2",
                    )?
                    .execute(params![head, delta.base])?;
                    report.base = Some(delta.base);
                    report.records = delta.root.records + report.indexed;
                    let root = Root {
                        id: postings
                            .publish(&mut tree, Some(delta.root.id))
                            .context(InvalidSearchIndex)?,
                        records: report.records,
                        limited: report.limited,
                        reverse,
                    };
                    root.publish(db, head)?;
                    if let Some(old) = previous.filter(|&old| old != root.id) {
                        retire(db, old)?;
                    }
                    report.complete = true;
                    prune(db, PRUNE_PAGES)?;
                    return Ok(report);
                }
                report.indexed = 0;
                report.limited = limited;
                // Delta work used this block's allowance. Commit the choice
                // to scan from scratch, then begin under a fresh allowance.
                Build::default().save(db, head)?;
                return Ok(report);
            }
        }
        let mut build = checkpoint.unwrap_or_default();
        report.records = build.records;
        report.limited |= build.limited;
        if build.can_scan() {
            let after = build.cursor(head);
            let mut offset = build.offset();
            let suffix = view.scan_records(after, INDEX_BLOCK_RECORDS, |id| {
                try_index(
                    &view,
                    id,
                    &mut budget,
                    reverse,
                    &mut postings,
                    &mut report,
                    &mut offset,
                )
            })?;
            let root = postings
                .publish(&mut tree, None)
                .context(InvalidSearchIndex)?;
            build.scanned(root, suffix, after, offset)?;
            report.records += report.indexed;
            build.records = report.records;
            build.limited = report.limited;
        } else {
            build.compact(&mut tree).context(InvalidSearchIndex)?;
        }
        report.indexed = report.records;
        if let Some(id) = build.finished() {
            Root {
                id,
                records: report.records,
                limited: report.limited,
                reverse,
            }
            .publish(db, head)?;
            // Until publication the old root still needs its inherited grants.
            db.execute(
                "DELETE FROM search_owners WHERE head=?1 AND owner<>?1",
                [head],
            )?;
            Build::clear(db, head)?;
            if let Some(old) = previous.filter(|&old| old != id) {
                retire(db, old)?;
            }
            report.complete = true;
        } else {
            build.save(db, head)?;
        }
        prune(db, PRUNE_PAGES)?;
        Ok(report)
    }
}

const PRUNE_PAGES: usize = 16_384;

fn try_index(
    view: &InventoryReader<'_>,
    id: Id,
    budget: &mut ReadBudget,
    reverse: bool,
    postings: &mut Postings,
    report: &mut SearchIndexReport,
    offset: &mut usize,
) -> Result<bool> {
    postings.position = 0;
    postings.skip = *offset;
    let indexed = match indexed_document(view, id, budget, reverse, postings, &mut report.limited) {
        Ok(next) => next,
        Err(e) if e.is::<RunFull>() || e.is::<crate::store::InventoryBudgetExceeded>() => {
            *offset = postings.position;
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    ensure!(postings.position >= *offset, InvalidSearchIndex);
    *offset = 0;
    report.indexed += usize::from(indexed);
    Ok(true)
}
