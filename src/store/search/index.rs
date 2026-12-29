//! A disposable, read-purpose projection. Publish the checked root and all of
//! its immutable pages in one transaction. Neither belongs to the custody tree.
use super::{
    FieldPart, SearchError,
    query::{numeric_key, tokens},
};
use crate::{
    profile::{Document, Kind},
    store::{
        Archive, ArchiveLimits, InventoryBudgetExceeded, InventoryReader, ReadBudget,
        custody::tree::Tree,
    },
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_INDEX_KEYS: usize = 2_500_000;
pub const MAX_INDEX_KEY_BYTES: usize = 256 << 20;
pub const MAX_DELTA_HEADS: usize = 256;
const KEY_PREFIX_BYTES: usize = 48;

/// A global withdrawal and a head-local disclosure marker. No permission
/// counts or withheld IDs enter the cursor, even indirectly. These markers
/// detect stale projections, never confer authority or enter evidence.
pub(super) fn visibility(db: &Connection, head: Id) -> Result<Id> {
    type Token = Option<[u8; 16]>;
    let state: (Token, Token) = db
        .prepare_cached(
            "SELECT (SELECT token FROM archive_read_views WHERE scope=''),
                (SELECT token FROM archive_read_views WHERE scope=?)",
        )?
        .query_row([head], |row| row.try_into())?;
    Ok(Id::blob(&serde_json::to_vec(&(head, state))?))
}

#[derive(Debug, Serialize)]
pub struct SearchIndexReport {
    pub head: Id,
    pub base: Option<Id>,
    pub indexed: usize,
    pub records: usize,
    pub limited: bool,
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
            "read-search-4",
            char::UNICODE_VERSION,
            visibility(db, head)?,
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
        ensure!(matches!(limited, 0 | 1), SearchError::InvalidSearchIndex);
        let root = Self {
            id,
            records: usize::try_from(records)?,
            limited: limited != 0,
            reverse,
        };
        ensure!(
            root.checksum(tree.db, head)? == digest,
            SearchError::InvalidSearchIndex
        );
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
pub(super) fn label_key(tag: &str, value: &str) -> String {
    format!("{tag}/{}/", bucket(value.as_bytes()))
}
pub(super) fn word_key(word: &str) -> String {
    format!(
        "w/{}",
        hex::encode(&word.as_bytes()[..word.len().min(KEY_PREFIX_BYTES)])
    )
}
pub(super) fn pair_key(first: &str, second: &str) -> String {
    // The separator cannot occur inside a token. An adjacent pair never
    // crosses a field boundary. Always verify the entire phrase on the record.
    label_key("b", &format!("{first}\0{second}"))
}
pub(super) fn equal_key(path: &[FieldPart], value: &Value) -> Result<String> {
    Ok(format!(
        "e/{}/",
        bucket(&serde_json::to_vec(&(path, value))?)
    ))
}
pub(super) fn number_prefix(path: &[FieldPart]) -> Result<String> {
    Ok(format!("n/{}/", bucket(&serde_json::to_vec(path)?)))
}
pub(super) fn number_bucket(key: &str) -> &str {
    &key[..key.len().min(KEY_PREFIX_BYTES)]
}

#[derive(Default)]
struct Postings {
    entries: BTreeSet<(Box<str>, Id)>,
    bytes: usize,
}

impl Postings {
    fn insert(&mut self, prefix: String, id: Id) -> Result<()> {
        // Charge the full key even on a duplicate, but hold the owner once
        // in binary until this leaf is actually being written.
        let suffix = "1:0:".len() + 2 * id.reference_parts().2.len();
        self.bytes = self
            .bytes
            .checked_add(prefix.len() + suffix)
            .context(SearchError::SearchLimit)?;
        ensure!(
            self.bytes <= MAX_INDEX_KEY_BYTES && self.entries.len() < MAX_INDEX_KEYS,
            SearchError::SearchLimit
        );
        self.entries.insert((prefix.into_boxed_str(), id));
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
        let mut previous: Option<String> = None;
        for word in tokens(text) {
            if let Some(first) = &previous {
                self.insert(pair_key(first, &word), id)?;
            }
            self.insert(word_key(&word) + "/", id)?;
            previous = Some(word);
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
                match value {
                    Value::Number(n) => {
                        let prefix = number_prefix(path)?;
                        let key = numeric_key(n)?;
                        self.insert(format!("{prefix}{}/", number_bucket(&key)), id)?;
                    }
                    Value::String(s) => self.text(s, id)?,
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn document(&mut self, doc: &Document, id: Id) -> Result<()> {
        self.insert("d/".into(), id)?;
        self.insert(kind_key(doc.kind), id)?;
        self.insert(label_key("s", &doc.subject), id)?;
        self.insert(label_key("p", &doc.scope), id)?;
        self.text(&doc.subject, id)?;
        self.text(&doc.scope, id)?;
        for (name, value) in &doc.fields {
            self.field(&mut vec![FieldPart::Key(name.clone())], value, id)?;
        }
        Ok(())
    }
}

struct Delta {
    base: Id,
    root: Root,
    records: BTreeSet<Id>,
}

impl Archive {
    /// Follow physical append batches only. Logical parents can name a different
    /// selection or another archive and confer no incremental coverage.
    pub(super) fn appended_records<T>(
        &self,
        head: Id,
        limit: usize,
        mut select: impl FnMut(Id) -> Result<Option<T>>,
    ) -> Result<Option<(T, BTreeSet<Id>)>> {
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
        if self.has_omissions(head)?
            || !super::super::scalar::<bool>(
                &self.db,
                "SELECT EXISTS(SELECT 1 FROM search_indexes)",
                [],
            )?
        {
            return Ok(None);
        }
        let history = self.appended_records(head, MAX_INDEX_KEYS, |base| {
            Ok(Root::load(tree, base, reverse)?
                .filter(|root| !root.limited)
                .map(|root| (base, root)))
        })?;
        Ok(history.map(|((base, root), records)| Delta {
            base,
            root,
            records,
        }))
    }

    /// Build or extend the local read projection. Rebuild ignores every old
    /// root and replaces even a damaged physical copy of a regenerated page.
    pub fn index_search(&self, head: Id, rebuild: bool) -> Result<SearchIndexReport> {
        self.with_writer(|| {
            let view = self.inventory_reader(head)?;
            let (backlinks, limited) = self.search_coverage(head)?;
            let reverse = backlinks.is_none();
            let mut tree = Tree::search(&self.db);
            let delta = if rebuild {
                None
            } else {
                // A stale or damaged parent is never a reason to omit records.
                self.search_delta(&mut tree, head, reverse).unwrap_or(None)
            };
            let mut report = SearchIndexReport {
                head,
                base: delta.as_ref().map(|d| d.base),
                indexed: 0,
                records: delta.as_ref().map_or(0, |d| d.root.records),
                limited,
            };
            let mut postings = Postings::default();
            let limits = ArchiveLimits::default();
            let mut budget = ReadBudget::new(usize::try_from(limits.bytes)?);
            let mut add = |id| {
                if let Some(doc) = index_document(&view, &mut budget, id)? {
                    postings.document(&doc, id)?;
                    // Complete public inventories already have authenticated
                    // backlinks. Index only readable endpoints on other cuts.
                    for link in &doc.inputs {
                        if !reverse && link.target.is_record() {
                            continue;
                        }
                        match view.readable_bounded(link.target, &mut budget) {
                            Ok(()) if link.target.is_record() => {
                                postings.insert(format!("r/{}/", link.target), id)?;
                            }
                            Ok(()) => {}
                            Err(e) if e.is::<InventoryBudgetExceeded>() => {
                                return Err(SearchError::SearchLimit.into());
                            }
                            Err(e) if e.is::<rusqlite::Error>() => return Err(e),
                            Err(_) => report.limited = true,
                        }
                    }
                    report.indexed += 1;
                    report.records += 1;
                } else {
                    report.limited = true;
                }
                Ok(true)
            };
            let parent = match delta {
                Some(Delta {
                    base,
                    root,
                    records,
                }) => {
                    let prior = self.inventory_reader(base)?;
                    for id in records {
                        if !prior.contains(id)? {
                            add(id)?;
                        }
                    }
                    Some(root.id)
                }
                None => {
                    let suffix =
                        view.scan_records(None, usize::try_from(limits.steps)?, &mut add)?;
                    ensure!(suffix.is_none(), SearchError::SearchLimit);
                    None
                }
            };
            let id = postings
                .publish(&mut tree, parent)
                .context(SearchError::InvalidSearchIndex)?;
            Root {
                id,
                records: report.records,
                limited: report.limited,
                reverse,
            }
            .publish(&self.db, head)?;
            Ok(report)
        })
    }
}

fn index_document(
    view: &InventoryReader<'_>,
    budget: &mut ReadBudget,
    id: Id,
) -> Result<Option<Document>> {
    match view.read_bounded(id, budget) {
        Ok(doc) => Ok(Some(doc)),
        Err(error) if error.is::<InventoryBudgetExceeded>() => Err(SearchError::SearchLimit.into()),
        Err(error) if error.is::<rusqlite::Error>() => Err(error),
        // A missing, unsupported or withheld input cannot support a negative claim.
        Err(_) => Ok(None),
    }
}
