//! Immutable B+ tree pages keyed by ASCII protocol keys. Admission batches are sorted once.
use crate::store::scalar;
use crate::wire::Id;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    rc::Rc,
};
mod packing;

pub(in crate::store) const FANOUT: usize = 32;
pub(in crate::store) const MAX_DEPTH: usize = 32;
pub(in crate::store) const MAX_PAGE: usize = 16 * 1024;
type Entry = (String, Id);

#[derive(thiserror::Error, Debug)]
#[error("missing inventory page {0}")]
pub(in crate::store) struct MissingPage(pub Id);

#[derive(thiserror::Error, Debug)]
#[error("{0}")]
pub(in crate::store) struct InvalidInventory(pub(in crate::store) &'static str);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Page {
    Leaf(Vec<Entry>),
    Branch(Vec<Entry>),
}

impl Page {
    /// Store a new or imported page under its canonical identity. Admission
    /// checks the expected ID and charges logical bytes even on a duplicate.
    pub(in crate::store) fn store(
        &self,
        db: &Connection,
        check: impl FnOnce(Id, usize) -> Result<()>,
    ) -> Result<(Id, usize, usize)> {
        self.store_in(db, Storage::Custody, check)
    }

    fn store_in(
        &self,
        db: &Connection,
        storage: Storage,
        check: impl FnOnce(Id, usize) -> Result<()>,
    ) -> Result<(Id, usize, usize)> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_PAGE, "oversized inventory page");
        let id = Id::blob(&bytes);
        let size = bytes.len();
        check(id, size)?;
        let stored = encode_page(self, bytes);
        let sql = match storage {
            Storage::Custody => "INSERT OR IGNORE INTO custody_pages VALUES(?,?)",
            // Retry without rewriting identical pages. A rebuild still heals
            // a damaged physical encoding stored under the right identity.
            Storage::Search => {
                "INSERT INTO search_pages VALUES(?,?) ON CONFLICT(id) DO UPDATE
                 SET data=excluded.data WHERE data IS NOT excluded.data"
            }
        };
        let added = db.prepare_cached(sql)?.execute(params![id, stored])?;
        Ok((id, size, added * stored.len()))
    }

    /// The lower key names this subtree. The next sibling's key is exclusive.
    fn entries(&self, lower: Option<&str>, upper: Option<&str>) -> Result<&[Entry]> {
        let rows = match self {
            Self::Leaf(rows) | Self::Branch(rows) => rows,
        };
        ensure!(
            rows.len() <= FANOUT
                && (!rows.is_empty() || lower.is_none() && matches!(self, Self::Leaf(_))),
            InvalidInventory("invalid inventory page size")
        );
        ensure!(
            rows.windows(2).all(|w| w[0].0 < w[1].0)
                && lower.is_none_or(|low| rows[0].0 == low)
                && upper.is_none_or(|high| rows.last().is_none_or(|(k, _)| k.as_str() < high)),
            InvalidInventory("invalid inventory key bounds")
        );
        Ok(rows)
    }
}

#[derive(Default, Debug, Serialize)]
pub struct PageIo {
    pub reads: u64,
    pub read_bytes: u64,
    pub writes: u64,
    pub written_bytes: u64,
    pub backing_reads: u64,
    pub backing_read_bytes: u64,
    pub backing_written_bytes: u64,
}

const COMPRESSED: u8 = 3;

/// Physical encoding only. Inventory identity always commits the canonical JSON.
fn encode_page(page: &Page, bytes: Vec<u8>) -> Vec<u8> {
    let bytes = packing::encode(page).unwrap_or(bytes);
    if bytes.len() >= 64 {
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&bytes, 1);
        if compressed.len() + 1 < bytes.len() {
            let mut stored = Vec::with_capacity(compressed.len() + 1);
            stored.push(COMPRESSED);
            stored.extend_from_slice(&compressed);
            return stored;
        }
    }
    bytes
}

// Derived pages must never be accepted as custody witnesses or travel with a cut.
#[derive(Clone, Copy)]
enum Storage {
    Custody,
    Search,
}

pub(in crate::store) struct Tree<'a> {
    storage: Storage,
    pub db: &'a Connection,
    pub io: PageIo,
    // Per-operation immutable pages. Each encoded page is at most MAX_PAGE bytes.
    cache: BTreeMap<Id, Rc<Page>>,
    order: VecDeque<Id>,
}

impl<'a> Tree<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self {
            storage: Storage::Custody,
            db,
            io: PageIo::default(),
            cache: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
    pub(in crate::store) fn search(db: &'a Connection) -> Self {
        Self {
            storage: Storage::Search,
            ..Self::new(db)
        }
    }
    fn backing(&mut self, id: Id) -> Result<Vec<u8>> {
        let sql = match self.storage {
            Storage::Custody => "SELECT data FROM custody_pages WHERE id=? AND length(data)<=?",
            Storage::Search => "SELECT data FROM search_pages WHERE id=? AND length(data)<=?",
        };
        let stored: Option<Vec<u8>> =
            scalar(self.db, sql, params![id, MAX_PAGE as i64]).optional()?;
        let stored = stored.with_context(|| MissingPage(id))?;
        ensure!(stored.len() <= MAX_PAGE, "oversized backing page");
        self.io.backing_reads += 1;
        self.io.backing_read_bytes += stored.len() as u64;
        if stored.first() == Some(&COMPRESSED) {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&stored[1..], MAX_PAGE)
                .map_err(|_| anyhow::anyhow!("invalid compressed inventory page"))
        } else {
            Ok(stored)
        }
    }
    pub(in crate::store) fn read(&mut self, id: Id) -> Result<Page> {
        ensure!(id.blob_digest().is_some(), "invalid tree page identity");
        let stored = self.backing(id)?;
        let packed = packing::decode(&stored)?;
        let bytes = if let Some(page) = &packed {
            serde_json::to_vec(page)?
        } else {
            stored
        };
        ensure!(bytes.len() <= MAX_PAGE, "oversized inventory page");
        id.verify(&bytes)?;
        self.io.reads += 1;
        self.io.read_bytes += bytes.len() as u64;
        match packed {
            Some(page) => Ok(page),
            None => {
                let page: Page = serde_json::from_slice(&bytes)?;
                ensure!(
                    serde_json::to_vec(&page)? == bytes,
                    "noncanonical tree page"
                );
                Ok(page)
            }
        }
    }
    fn save(
        &mut self,
        mut rows: impl ExactSizeIterator<Item = Entry>,
        branch: bool,
    ) -> Result<Vec<Entry>> {
        let groups = rows.len().div_ceil(FANOUT);
        let mut result = Vec::with_capacity(groups);
        for remaining in (1..=groups).rev() {
            let take = rows.len().div_ceil(remaining);
            let chunk: Vec<_> = rows.by_ref().take(take).collect();
            let first = chunk[0].0.clone();
            let page = if branch {
                Page::Branch(chunk)
            } else {
                Page::Leaf(chunk)
            };
            let (id, logical, written) = page.store_in(self.db, self.storage, |_, _| Ok(()))?;
            if written != 0 {
                self.io.writes += 1;
                self.io.backing_written_bytes += written as u64;
                self.io.written_bytes += logical as u64;
            }
            result.push((first, id));
        }
        Ok(result)
    }
    pub fn apply(&mut self, root: Option<Id>, changes: BTreeMap<String, Id>) -> Result<Id> {
        self.apply_replacing(root, changes, &BTreeMap::new())
    }

    /// Replace only bindings whose previous value was verified by the caller.
    pub(super) fn apply_replacing(
        &mut self,
        root: Option<Id>,
        changes: BTreeMap<String, Id>,
        previous_values: &BTreeMap<String, Id>,
    ) -> Result<Id> {
        let Some(id) = root else {
            return self.build_sorted(changes.into_iter());
        };
        if changes.is_empty() {
            return Ok(id);
        }
        let keys: Vec<_> = changes.into_iter().collect();
        let row = self.update(id, &keys, previous_values)?;
        self.finish(row)
    }

    /// Bulk load strictly increasing unique keys, retaining only the current
    /// leaf and the next level. Preserve the same balanced page boundaries.
    pub(in crate::store) fn build_sorted(
        &mut self,
        entries: impl ExactSizeIterator<Item = Entry>,
    ) -> Result<Id> {
        if entries.len() == 0 {
            let (id, _, _) =
                Page::Leaf(Vec::new()).store_in(self.db, self.storage, |_, _| Ok(()))?;
            return Ok(id);
        }
        let row = self.save(entries, false)?;
        self.finish(row)
    }

    fn finish(&mut self, mut row: Vec<Entry>) -> Result<Id> {
        while row.len() > 1 {
            row = self.save(row.into_iter(), true)?;
        }
        Ok(row[0].1)
    }
    fn update(
        &mut self,
        id: Id,
        changes: &[Entry],
        previous_values: &BTreeMap<String, Id>,
    ) -> Result<Vec<Entry>> {
        let page = self.read(id)?;
        match page {
            Page::Leaf(rows) => {
                let mut entries: BTreeMap<_, _> = rows.into_iter().collect();
                let mut changed = false;
                for (key, value) in changes {
                    let previous = entries.insert(key.clone(), *value);
                    if previous != Some(*value) {
                        ensure!(
                            previous.is_none() || previous_values.get(key) == previous.as_ref(),
                            "conflicting immutable inventory entry"
                        );
                        changed = true;
                    }
                }
                if !changed {
                    return Ok(vec![(entries.first_key_value().unwrap().0.clone(), id)]);
                }
                self.save(entries.into_iter(), false)
            }
            Page::Branch(children) => {
                let mut cursor = 0;
                let mut next = Vec::new();
                for (i, (first, child)) in children.iter().enumerate() {
                    let end = children.get(i + 1).map_or(changes.len(), |(bound, _)| {
                        cursor + changes[cursor..].partition_point(|(k, _)| k < bound)
                    });
                    if cursor == end {
                        next.push((first.clone(), *child));
                    } else {
                        next.extend(self.update(*child, &changes[cursor..end], previous_values)?);
                    }
                    cursor = end;
                }
                if children == next {
                    return Ok(vec![(children[0].0.clone(), id)]);
                }
                self.save(next.into_iter(), true)
            }
        }
    }
    pub(in crate::store) fn cached(&mut self, id: Id) -> Result<Rc<Page>> {
        if let Some(page) = self.cache.get(&id) {
            return Ok(Rc::clone(page));
        }
        let page = Rc::new(self.read(id)?);
        if self.cache.len() == 64 {
            let first = self.order.pop_front().expect("page cache order");
            self.cache.remove(&first);
        }
        self.order.push_back(id);
        self.cache.insert(id, Rc::clone(&page));
        Ok(page)
    }

    /// Sorted requests reuse the same immutable path cache as point reads.
    pub(super) fn lookup_many(
        &mut self,
        root: Option<Id>,
        keys: BTreeSet<String>,
    ) -> Result<BTreeMap<String, Id>> {
        let mut found = BTreeMap::new();
        if let Some(root) = root {
            for key in keys {
                if let Some(value) = self.get(root, &key)? {
                    found.insert(key, value);
                }
            }
        }
        Ok(found)
    }
    pub fn get(&mut self, root: Id, key: &str) -> Result<Option<Id>> {
        lookup(root, key, |id| self.cached(id))
    }

    pub(super) fn last_at_or_before(&mut self, root: Id, upper: &str) -> Result<Option<Entry>> {
        let mut found = None;
        Scan::Floor(upper).visit(
            root,
            |id| self.cached(id),
            |row| {
                found = Some(row.clone());
                Ok(false)
            },
        )?;
        Ok(found)
    }

    pub(in crate::store) fn range(
        &mut self,
        root: Id,
        lower: &str,
        before_end: impl Fn(&str) -> bool,
        limit: usize,
    ) -> Result<Vec<Id>> {
        let mut found = Vec::new();
        if limit != 0 {
            Scan::Range(lower, &before_end).visit(
                root,
                |id| self.cached(id),
                |(_, value)| {
                    found.push(*value);
                    Ok(found.len() < limit)
                },
            )?;
        }
        Ok(found)
    }

    /// The zero byte is the least extension of a key, so a cursor is exclusive.
    pub(in crate::store) fn prefix_after(
        &mut self,
        root: Id,
        prefix: &str,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Id>> {
        let cursor = after.map(|id| format!("{prefix}{id}\0"));
        self.range(
            root,
            cursor.as_deref().unwrap_or(prefix),
            |key| key < prefix || key.starts_with(prefix),
            limit,
        )
    }

    /// Forward, reverse and correction indexes all store IDs in ascending order.
    pub(in crate::store) fn links(
        &mut self,
        root: Id,
        direction: &str,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Id>> {
        self.prefix_after(root, &format!("{direction}/{target}/"), after, limit)
    }

    /// Charge every hit before deduplication. Never use a partial list as a proof.
    pub(in crate::store) fn complete_links(
        &mut self,
        root: Id,
        direction: &str,
        target: Id,
        remaining: &mut usize,
    ) -> Result<Option<Vec<Id>>> {
        let hits = self.links(root, direction, target, None, remaining.saturating_add(1))?;
        let Some(left) = remaining.checked_sub(hits.len()) else {
            return Ok(None);
        };
        *remaining = left;
        Ok(Some(hits))
    }
}

/// Floor selects the greatest key at or below the probe. Range starts at
/// the probe and stops at the first key outside its monotone upper bound.
#[derive(Clone, Copy)]
pub(in crate::store) enum Scan<'a> {
    Floor(&'a str),
    Range(&'a str, &'a dyn Fn(&str) -> bool),
}

impl Scan<'_> {
    /// Borrow the enclosing keys from the path. A child just before the
    /// lower bound may still contain the first qualifying leaf.
    pub(in crate::store) fn visit<P: std::borrow::Borrow<Page>>(
        self,
        root: Id,
        mut load: impl FnMut(Id) -> Result<P>,
        mut accept: impl FnMut(&Entry) -> Result<bool>,
    ) -> Result<bool> {
        self.descend(root, 0, None, None, &mut load, &mut accept)
    }

    fn descend<P: std::borrow::Borrow<Page>>(
        self,
        id: Id,
        depth: usize,
        lower: Option<&str>,
        upper: Option<&str>,
        load: &mut impl FnMut(Id) -> Result<P>,
        accept: &mut impl FnMut(&Entry) -> Result<bool>,
    ) -> Result<bool> {
        ensure!(
            depth <= MAX_DEPTH,
            InvalidInventory("inventory depth limit")
        );
        let page = load(id)?;
        let page = page.borrow();
        let rows = page.entries(lower, upper)?;
        let leaf = matches!(page, Page::Leaf(_));
        let selected = match self {
            Self::Floor(key) => {
                let end = rows.partition_point(|(k, _)| k.as_str() <= key);
                end.saturating_sub(1)..end
            }
            Self::Range(start, before_end) => {
                let end = rows.partition_point(|(k, _)| before_end(k));
                let rows = &rows[..end];
                let first = if leaf {
                    rows.partition_point(|(k, _)| k.as_str() < start)
                } else {
                    rows.partition_point(|(k, _)| k.as_str() <= start)
                        .saturating_sub(1)
                };
                first..end
            }
        };
        for i in selected {
            let item = &rows[i];
            let more = if leaf {
                accept(item)?
            } else {
                let high = rows.get(i + 1).map(|row| row.0.as_str()).or(upper);
                self.descend(item.1, depth + 1, Some(&item.0), high, load, accept)?
            };
            if !more {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(in crate::store) fn lookup(
    root: Id,
    key: &str,
    load: impl FnMut(Id) -> Result<Rc<Page>>,
) -> Result<Option<Id>> {
    let mut found = None;
    Scan::Floor(key).visit(root, load, |(k, id)| {
        found = (k == key).then_some(*id);
        Ok(false)
    })?;
    Ok(found)
}

impl std::ops::AddAssign for PageIo {
    fn add_assign(&mut self, other: Self) {
        self.reads += other.reads;
        self.read_bytes += other.read_bytes;
        self.writes += other.writes;
        self.written_bytes += other.written_bytes;
        self.backing_reads += other.backing_reads;
        self.backing_read_bytes += other.backing_read_bytes;
        self.backing_written_bytes += other.backing_written_bytes;
    }
}
