//! Structural search at a pinned inventory. The index can select candidates,
//! never grant access, establish scientific standing or change replay.
mod index;
mod planner;
mod query;

pub use index::{MAX_DELTA_HEADS, MAX_INDEX_KEY_BYTES, MAX_INDEX_KEYS, SearchIndexReport};
pub use planner::MAX_PROBE;
pub use query::*;

use super::{
    Archive, BacklinkIndex, InventoryBudgetExceeded, InventoryReader, ReadBudget,
    custody::tree::Tree,
};
use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use planner::{Batch, Planner};
use serde::Serialize;
use std::{collections::BTreeMap, rc::Rc};

failures! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum SearchError {
        #[failure(CheckInput, "invalid structural search predicate or bounds")]
        InvalidSearch,
        #[failure(CheckLimits, "search request or index build exceeds its limits")]
        SearchLimit,
        #[failure(RestartRecordScan, "cursor does not identify a readable position for this search")]
        InvalidSearchCursor,
        #[failure(RebuildSearchIndex, "local search projection failed verification")]
        InvalidSearchIndex,
    }
}

super::inventory_cursor!(
    /// A scan position scoped to one head, structural query and readable view.
    SearchCursor(head, query, view),
    SearchError::InvalidSearchCursor,
    SearchError::InvalidSearchCursor
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchIndex {
    Ready,
    Missing,
    Invalid,
    Bypassed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStop {
    #[error("more candidates remain")]
    Page,
    #[error("search work exhausted")]
    Steps,
    #[error("search bytes exhausted")]
    Bytes,
}

#[derive(Debug, Serialize)]
pub struct SearchPage {
    pub head: Id,
    pub head_reference: String,
    pub source: String,
    pub since: Option<Id>,
    pub query: Id,
    pub index: SearchIndex,
    /// Readable research candidates on this page. No rejected row counts.
    pub examined: usize,
    pub hits: Vec<SearchHit>,
    /// Readability or interpretation gaps, independent of pagination.
    pub limited: bool,
    pub stop: Option<SearchStop>,
    pub after: Option<SearchCursor>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SearchHit {
    pub id: Id,
    pub reference: String,
    pub kind: Kind,
    /// Omit oversized labels instead of returning unbounded snippets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub matched: Vec<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkWitness>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct LinkWitness {
    pub clause: usize,
    pub source: Id,
    pub input: usize,
    pub target: Id,
}

#[derive(Default)]
struct Proof {
    matched: Vec<usize>,
    links: Vec<LinkWitness>,
}

impl Proof {
    fn append(&mut self, other: Self) {
        self.matched.extend(other.matched);
        self.links.extend(other.links);
    }

    fn single(clause: usize) -> Self {
        Self {
            matched: vec![clause],
            links: vec![],
        }
    }
}

impl Filter {
    fn evaluate(
        &self,
        clause: usize,
        id: Id,
        doc: &Document,
        mut graph: Option<&mut Search<'_, '_>>,
    ) -> Result<Option<Proof>> {
        let hit = match self {
            Filter::All(children) | Filter::Any(children) => {
                let all = matches!(self, Filter::All(_));
                let mut proof = Proof::default();
                let mut index = clause + 1;
                for child in children {
                    match child.evaluate(index, id, doc, graph.as_deref_mut())? {
                        Some(found) if !all => return Ok(Some(found)),
                        Some(found) => proof.append(found),
                        None if all => return Ok(None),
                        None => {}
                    }
                    index += child.width();
                }
                if children.is_empty() {
                    proof.matched.push(clause);
                }
                return Ok(all.then_some(proof));
            }
            Filter::Not(child) => child.evaluate(clause + 1, id, doc, graph)?.is_none(),
            Filter::Id(wanted) => id == *wanted,
            Filter::Kind(k) => doc.kind == *k,
            Filter::Subject(s) => doc.subject == *s,
            Filter::Scope(s) => doc.scope == *s,
            Filter::Text(t) => t.document(doc),
            Filter::Field(f) => f.matches(doc)?,
            Filter::Link(link) => {
                let graph = graph.context(SearchError::InvalidSearch)?;
                return match link.direction {
                    Direction::Out => graph.edges(link, clause, id, doc, None),
                    Direction::In => graph.incoming(link, clause, id),
                };
            }
        };
        Ok(hit.then(|| Proof::single(clause)))
    }

    fn width(&self) -> usize {
        1 + match self {
            Self::All(children) | Self::Any(children) => children.iter().map(Self::width).sum(),
            Self::Not(child) => child.width(),
            Self::Link(link) => link.filter.as_deref().map_or(0, Self::width),
            _ => 0,
        }
    }
}

struct Search<'view, 'db> {
    plan: Planner<'view, 'db>,
    query: &'view SearchQuery,
    prior: Option<(InventoryReader<'db>, ReadBudget)>,
    steps: usize,
    bytes: ReadBudget,
    // Permission screening has a fixed ceiling independent of the requested
    // page. Rejected roots must not advance, fill or split a caller's page.
    rejected: usize,
    permissions: ReadBudget,
    // At most one read transaction, one horizon and one purpose per cache.
    cache: BTreeMap<Id, Rc<Document>>,
    page: SearchPage,
    last: Option<Id>,
}

impl Archive {
    /// Search up to the requested number of inventory positions, even when some records
    /// are unreadable. A local predicate cannot traverse into another grant.
    pub fn search_records<'a>(
        &'a self,
        pin: impl Into<super::Inventory<'a>>,
        filter: &Filter,
        purpose: &str,
        budget: usize,
        after: Option<super::RecordCursor>,
    ) -> Result<super::Page> {
        ensure!(budget > 0, super::ArchiveError::InvalidPageBudget);
        let filter = filter.local()?;
        self.with_read_view(|| {
            let view = self.inventory(pin)?;
            let mut page = super::Page {
                head: view.id()?,
                ids: vec![],
                after: None,
                examined: 0,
                excluded: 0,
                ranking: "ascending content identifier",
                source: view.source().into(),
            };
            let rest = view.scan_documents(after, budget, purpose, |id, doc| {
                page.examined += 1;
                match doc {
                    Err(_) => page.excluded += 1,
                    Ok(doc) if filter.evaluate(0, id, &doc, None)?.is_some() => page.ids.push(id),
                    _ => {}
                }
                Ok(())
            })?;
            page.after = rest.and_then(|suffix| suffix.after);
            Ok(page)
        })
    }

    // A fully admitted descendant can reconstruct a predecessor's custody
    // tree without disclosing the missing records at that earlier pin.
    // Never use those raw owners, even as a source of candidate positions.
    fn search_coverage(&self, head: Id) -> Result<(Option<BacklinkIndex>, bool)> {
        if self.has_omissions(head)? {
            return Ok((None, true));
        }
        let links = self.backlink_index(head)?;
        let limited = links.as_ref().is_none_or(|b| b.missing);
        Ok((links.filter(|b| b.complete), limited))
    }

    /// Find structural candidates in one immutable inventory under current
    /// read permissions. Follow every cursor and retain gaps across pages.
    pub fn search(
        &self,
        head: Id,
        query: &SearchQuery,
        after: Option<SearchCursor>,
    ) -> Result<SearchPage> {
        let (identity, filter) = query.canonical_filter()?;
        let query = &SearchQuery {
            filter: serde_json::from_value(filter)?,
            ..*query
        };
        self.with_read_view(|| {
            let view = self.inventory_reader(head)?;
            let bytes = ReadBudget::new(query.byte_limit);
            let (backlinks, mut limited) = self.search_coverage(head)?;
            let prior = if let Some(since) = query.since {
                // Treat a restricted baseline as a visibility comparison. Never
                // report whether a particular missing match was withheld there.
                limited |= self.has_omissions(since)?
                    || self
                        .custody_head_if_present(since)?
                        .is_none_or(|h| h.restricted || h.opaque != 0 || h.missing != 0);
                Some((self.inventory_reader(since)?, bytes.shared_allowance()))
            } else {
                None
            };
            let visibility = || -> Result<Id> {
                let here = index::visibility(&self.db, head)?;
                let prior = query
                    .since
                    .map(|id| index::visibility(&self.db, id))
                    .transpose()?;
                Ok(Id::blob(&serde_json::to_vec(&(identity, here, prior))?))
            };
            let cursor = if let Some(position) = after {
                ensure!(
                    position.head == head
                        && position.query == identity
                        && position.view == visibility()?
                        && position.record.is_record()
                        && view.readable(position.record).is_ok(),
                    SearchError::InvalidSearchCursor
                );
                Some(position.record)
            } else {
                None
            };
            let mut tree = Tree::search(&self.db);
            let (root, mut index) = if !query.scan {
                match index::Root::load(&mut tree, head, backlinks.is_none()) {
                    Ok(Some(root)) => (Some(root), SearchIndex::Ready),
                    Ok(None) => (None, SearchIndex::Missing),
                    Err(_) => (None, SearchIndex::Invalid),
                }
            } else {
                (None, SearchIndex::Bypassed)
            };
            let mut plan = Planner {
                view: &view,
                root,
                tree,
                backlinks,
            };
            let batch = match plan.plan(
                &query.filter,
                cursor,
                query.budget,
                query.since.filter(|_| !limited),
            ) {
                Ok(batch) => batch,
                Err(_) => {
                    plan.root = None;
                    index = SearchIndex::Invalid;
                    None
                }
            };
            limited |= plan.root.is_some_and(|r| r.limited);
            let mut search = Search {
                plan,
                query,
                prior,
                steps: query.budget,
                bytes,
                rejected: MAX_STEPS,
                permissions: ReadBudget::new(MAX_READ_BYTES),
                cache: BTreeMap::new(),
                last: None,
                page: SearchPage {
                    head,
                    head_reference: self.head_reference(head)?,
                    query: identity,
                    source: view.source().into(),
                    since: query.since,
                    index,
                    examined: 0,
                    hits: vec![],
                    limited,
                    stop: None,
                    after: None,
                },
            };
            if let Err(error) = search.scan(batch, cursor) {
                let Some(&stop) = error.downcast_ref::<SearchStop>() else {
                    return Err(error);
                };
                search.page.stop = Some(stop);
                if let Some(record) = search.last {
                    search.page.after = Some(SearchCursor {
                        head,
                        query: identity,
                        view: visibility()?,
                        record,
                    });
                }
            }
            Ok(search.page)
        })
    }
}

impl SearchPage {
    // The evaluator reports unreadable content as a coverage gap, but a
    // budget stop must retry the same candidate, including its inputs.
    fn available<T>(&mut self, result: Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is::<InventoryBudgetExceeded>() => Err(SearchStop::Bytes.into()),
            Err(_) => {
                self.limited = true;
                Ok(None)
            }
        }
    }
}

impl Search<'_, '_> {
    fn scan(&mut self, batch: Option<Batch>, cursor: Option<Id>) -> Result<()> {
        if let Some(batch) = batch {
            for id in batch.ids {
                self.candidate(id)?;
            }
            ensure!(!batch.more, SearchStop::Page);
            Ok(())
        } else {
            self.plan.view.visit_records(cursor, |id| {
                self.candidate(id)?;
                Ok(true)
            })
        }
    }

    fn visible(&mut self, id: Id) -> Result<bool> {
        match self.plan.view.readable_bounded(id, &mut self.permissions) {
            Ok(()) => Ok(true),
            Err(error) if error.is::<InventoryBudgetExceeded>() => {
                Err(SearchError::SearchLimit.into())
            }
            Err(error) if error.is::<super::NotVisible>() => {
                self.rejected = self
                    .rejected
                    .checked_sub(1)
                    .context(SearchError::SearchLimit)?;
                self.page.limited = true;
                Ok(false)
            }
            Err(_) => Err(super::ArchiveError::ArchiveReadFailed.into()),
        }
    }

    fn step(&mut self) -> Result<()> {
        self.steps = self.steps.checked_sub(1).context(SearchStop::Steps)?;
        Ok(())
    }

    fn document(&mut self, id: Id) -> Result<Option<Rc<Document>>> {
        self.step()?;
        if let Some(doc) = self.cache.get(&id) {
            return Ok(Some(doc.clone()));
        }
        let read = self.plan.view.read_bounded(id, &mut self.bytes);
        let Some(doc) = self.page.available(read)?.map(Rc::new) else {
            return Ok(None);
        };
        if self.cache.len() == 64 {
            self.cache.clear();
        }
        self.cache.insert(id, doc.clone());
        Ok(Some(doc))
    }

    fn candidate(&mut self, id: Id) -> Result<()> {
        if !id.is_record() {
            return Ok(());
        }
        // A complete custody backlink index covers only public record owners.
        // Other raw inventories can include withheld and omitted entries.
        if self.plan.root.is_none()
            && (self.plan.backlinks.is_none() || self.page.limited)
            && !self.visible(id)?
        {
            return Ok(());
        }
        if self.page.hits.len() == self.query.limit {
            return Err(SearchStop::Page.into());
        }
        let Some(doc) = self.document(id)? else {
            return Ok(());
        };
        self.page.examined += 1;
        let mut skip = false;
        if let Some((prior, bytes)) = &mut self.prior {
            self.steps = self.steps.checked_sub(1).context(SearchStop::Steps)?;
            match prior.read_bounded(id, bytes) {
                Ok(_) => skip = true,
                Err(error) if error.is::<InventoryBudgetExceeded>() => {
                    return Err(SearchStop::Bytes.into());
                }
                Err(error) if error.is::<super::NotVisible>() => {}
                Err(_) => return Err(super::ArchiveError::ArchiveReadFailed.into()),
            }
        }
        if !skip && let Some(proof) = self.query.filter.evaluate(0, id, &doc, Some(self))? {
            let label = |s: &str| (s.len() <= LABEL_BYTES).then(|| s.to_owned());
            self.page.hits.push(SearchHit {
                id,
                reference: self.plan.view.short_reference(id)?,
                kind: doc.kind,
                subject: label(&doc.subject),
                scope: label(&doc.scope),
                matched: proof.matched,
                links: proof.links,
            });
        }
        self.last = Some(id);
        Ok(())
    }

    fn edges(
        &mut self,
        link: &LinkFilter,
        clause: usize,
        owner: Id,
        doc: &Document,
        inbound: Option<Id>,
    ) -> Result<Option<Proof>> {
        for (input, edge) in doc.inputs.iter().enumerate() {
            self.step()?;
            if inbound.is_some_and(|target| edge.target != target) {
                continue;
            }
            // An unavailable endpoint is outside the visible graph for every
            // role and qualifier. Do not leak it through a filter-specific gap.
            if inbound.is_none() && !self.visible(edge.target)? {
                continue;
            }
            if link.role.as_ref().is_some_and(|s| *s != edge.role)
                || link
                    .qualifier
                    .as_ref()
                    .is_some_and(|s| *s != edge.qualifier)
            {
                continue;
            }
            let target = edge.target;
            let peer;
            let (id, endpoint) = if inbound.is_some() {
                (owner, Some(doc))
            } else if target.is_record() {
                let Some(record) = self.document(target)? else {
                    continue;
                };
                peer = record;
                (target, Some(peer.as_ref()))
            } else {
                let read = self.plan.view.resolve_bounded(target, &mut self.bytes);
                if self.page.available(read)?.is_none() {
                    continue;
                }
                (target, None)
            };
            let witness = match (link.filter.as_deref(), endpoint) {
                (None, _) => Some(Proof::default()),
                (Some(filter), Some(doc)) => filter.evaluate(clause + 1, id, doc, Some(self))?,
                (Some(Filter::Id(wanted)), None) if *wanted == id => {
                    Some(Proof::single(clause + 1))
                }
                _ => None,
            };
            if let Some(mut found) = witness {
                found.links.insert(
                    0,
                    LinkWitness {
                        clause,
                        source: owner,
                        input,
                        target,
                    },
                );
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn incoming(&mut self, link: &LinkFilter, clause: usize, target: Id) -> Result<Option<Proof>> {
        let visit = |search: &mut Self, id: Id| -> Result<_> {
            if !id.is_record() {
                return Ok(None);
            }
            let Some(doc) = search.document(id)? else {
                return Ok(None);
            };
            search.edges(link, clause, id, &doc, Some(target))
        };
        let mut after = None;
        loop {
            let count = self.steps.clamp(1, 64);
            let Some(ids) = self.plan.incoming(target, after, count)? else {
                let mut witness = None;
                self.plan.view.visit_records(None, |id| {
                    if self.visible(id)? {
                        witness = visit(self, id)?;
                    }
                    Ok(witness.is_none())
                })?;
                return Ok(witness);
            };
            for &id in &ids {
                if let Some(found) = visit(self, id)? {
                    return Ok(Some(found));
                }
            }
            if ids.len() < count {
                return Ok(None);
            }
            after = ids.last().copied();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{profile::PUBLIC, store::ArchiveError};
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn index_publication_is_atomic_and_does_not_change_the_evidence_horizon() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("evidence.nao");
        let writer = Archive::open(&path)?;
        let reader = Archive::open_for_read(&path)?;
        let doc = Document::new(Kind::Occurrence, "measurement", "trial", json!({}), vec![])?;
        let id = writer.document(&doc, Id::blob(PUBLIC))?;
        let head = writer.snapshot_id("data", Default::default())?;
        let revision = writer.archive_revision()?;
        let query = SearchQuery::new(Filter::Subject(doc.subject));
        let aborted: Result<()> = writer.with_writer(|| {
            writer.index_search(head, false)?;
            assert_eq!(writer.search(head, &query, None)?.index, SearchIndex::Ready);
            assert_eq!(
                reader.search(head, &query, None)?.index,
                SearchIndex::Missing
            );
            anyhow::bail!("interrupted before commit")
        });
        assert!(aborted.is_err());
        assert_eq!(
            super::super::scalar::<i64>(&writer.db, "SELECT count(*) FROM search_pages", [])?,
            0
        );
        assert_eq!(writer.archive_revision()?, revision);
        writer.index_search(head, false)?;
        writer.index_search(head, false)?;
        assert_eq!(writer.archive_revision()?, revision);
        assert_eq!(writer.continue_snapshot("data")?, head);
        let hit = reader.search(head, &query, None)?;
        assert_eq!(hit.index, SearchIndex::Ready);
        assert_eq!(hit.hits[0].id, id);
        Ok(())
    }

    #[test]
    fn pinned_readers_never_mix_cached_permissions_with_a_committed_withdrawal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("concurrent.nao");
        let writer = Archive::open(&path)?;
        let reader = Archive::open_for_read(&path)?;
        writer.db.busy_timeout(Duration::ZERO)?;
        let grant = writer
            .blob(
                br#"{"purposes":["read","lab"],"version":1}"#,
                Id::blob(PUBLIC),
            )?
            .id;
        let doc = Document::new(Kind::Plan, "s", "lab", json!({}), vec![])?;
        let id = writer.document(&doc, grant)?;
        let head = writer.snapshot_id("source", Default::default())?;
        writer.index_search(head, false)?;
        let query = SearchQuery::new(Filter::Kind(Kind::Plan));
        let prefix = id.to_string()[4..12].parse()?;
        reader.at_head(&head.into(), |pin| {
            assert_eq!(reader.resolve_record_ref(pin, &prefix, "read")?, id);
            let error = writer.withdraw(grant).unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<rusqlite::Error>()
                    .unwrap()
                    .sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            assert_eq!(reader.search(pin, &query, None)?.hits[0].id, id);
            Ok(())
        })?;
        writer.withdraw(grant)?;
        assert!(reader.search(head, &query, None)?.hits.is_empty());
        assert_eq!(
            reader
                .resolve_record_ref(head, &prefix, "read")
                .unwrap_err()
                .downcast_ref(),
            Some(&ArchiveError::UnavailableInput)
        );
        Ok(())
    }
}
