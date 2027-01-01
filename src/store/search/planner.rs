//! Produce a bounded superset in record order. Every candidate still goes
//! through the same inventory reader and predicate evaluator as a full scan.
use super::{
    Batch, Direction, FieldTest, Filter, Search, SearchCandidates, SearchError, TextTest, index,
};
use crate::wire::Id;
use anyhow::{Context, Result};

pub const MAX_PROBE: usize = 512;

impl Batch {
    // A missing seed is unconstrained, an empty seed exhausts the intersection.
    fn all(seeds: impl Iterator<Item = Result<Option<Self>>>) -> Result<Option<Self>> {
        let mut batch = None;
        for seed in seeds {
            batch = Self::intersect(batch, seed?);
            if batch.as_ref().is_some_and(|b| b.ids.is_empty()) {
                break;
            }
        }
        Ok(batch)
    }

    fn intersect(best: Option<Self>, next: Option<Self>) -> Option<Self> {
        match (best, next) {
            (None, other) | (other, None) => other,
            (Some(a), Some(b)) => {
                let (mut set, other) = if a.more { (b, a) } else { (a, b) };
                let through = other.frontier();
                if let Some(end) = set.frontier() {
                    // Both ordered streams have a suffix. Include the last
                    // common scan position as a candidate, even on disjoint
                    // pages, so the evaluator can emit a readable cursor.
                    let end = end.min(through.unwrap());
                    set.ids
                        .retain(|id| *id < end && other.ids.binary_search(id).is_ok());
                    set.ids.push(end);
                } else {
                    // Keep the entire unprobed suffix of the complete set.
                    set.ids.retain(|id| {
                        through.is_some_and(|end| *id > end) || other.ids.binary_search(id).is_ok()
                    });
                }
                Some(set)
            }
        }
    }

    fn frontier(&self) -> Option<Id> {
        self.ids.last().copied().filter(|_| self.more)
    }

    // A union is usable only when every branch supplies a bounded superset.
    // The earliest frontier is the last position covered by all branches.
    fn any(
        seeds: impl Iterator<Item = Result<Option<Self>>>,
        limit: usize,
    ) -> Result<Option<Self>> {
        let mut batch = Self::default();
        for seed in seeds {
            let Some(other) = seed? else { return Ok(None) };
            let through = batch.frontier().into_iter().chain(other.frontier()).min();
            let mut ids = batch.ids;
            ids.extend(other.ids);
            ids.sort_unstable();
            ids.dedup();
            if let Some(end) = through {
                ids.truncate(ids.partition_point(|id| *id <= end));
            }
            batch = Self::sorted(ids, limit);
            batch.more |= through.is_some();
        }
        Ok(Some(batch))
    }
}

// All probes of a predicate use the same ordered window. An endpoint
// starts at the beginning of that index and cannot expand a second link.
#[derive(Clone, Copy)]
struct Probe {
    root: Id,
    after: Option<Id>,
    limit: usize,
    expand: bool,
}

impl Search<'_, '_> {
    /// None requires an inventory scan. Invalid pages are never empty postings.
    pub(super) fn plan(
        &mut self,
        after: Option<Id>,
    ) -> Result<Option<(index::Root, SearchCandidates, Batch)>> {
        let query = self.query;
        let head = self.page.head;
        let Some(root) = index::Root::load(&mut self.tree, head, self.backlinks.is_none())? else {
            return Ok(None);
        };
        let limit = MAX_PROBE.min(query.budget);
        let probe = Probe {
            root: root.id,
            after,
            limit,
            expand: true,
        };
        let mut batch = self.seed(probe, &query.filter)?;
        if let Some(since) = query.since
            && !self.page.limited
            && !root.limited
            && batch.as_ref().is_none_or(|b| b.more || b.ids.len() > 64)
        {
            if head == since {
                return Ok(Some((root, SearchCandidates::Filtered, Batch::default())));
            }
            // Only a complete, unrestricted physical ancestor justifies
            // skipping existing members. Still compare each proposed change
            // against the old inventory because a batch can repeat records.
            if let Some(((), records)) =
                self.view
                    .archive
                    .appended_records(head, MAX_PROBE, |id| Ok((id == since).then_some(())))?
            {
                let ids = records.into_iter().filter(|&id| Some(id) > after).collect();
                batch = Batch::intersect(batch, Some(Batch::sorted(ids, limit)));
            }
        }
        Ok(Some(match batch {
            Some(batch) => (root, SearchCandidates::Filtered, batch),
            None => (
                root,
                SearchCandidates::AllDocuments,
                self.posting(probe, "d/")?,
            ),
        }))
    }

    pub(super) fn owners(
        &mut self,
        root: Option<Id>,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Option<Vec<Id>>> {
        if let Some(backlinks) = &self.backlinks {
            return Ok(Some(backlinks.candidates(target, after, limit)?));
        }
        let Some(root) = root else {
            return Ok(None);
        };
        Ok(Some(
            self.tree
                .links(root, "r", target, after, limit)
                .context(SearchError::InvalidSearchIndex)?,
        ))
    }

    fn posting(&mut self, probe: Probe, prefix: &str) -> Result<Batch> {
        let ids = self
            .tree
            .prefix_after(probe.root, prefix, probe.after, probe.limit + 1)?;
        Ok(Batch::sorted(ids, probe.limit))
    }

    /// Range values are not in record order. A truncated range must fall
    /// back to another seed, never page through the sorted prefix of that set.
    fn range(&mut self, probe: Probe, lo: &str, hi: &str) -> Result<Option<Batch>> {
        let mut ids = self
            .tree
            .range(probe.root, lo, |key| key < hi, probe.limit + 1)?;
        if ids.len() > probe.limit {
            return Ok(None);
        }
        ids.retain(|&id| Some(id) > probe.after);
        ids.sort_unstable();
        ids.dedup();
        Ok(Some(Batch { ids, more: false }))
    }

    fn text(&mut self, probe: Probe, test: &TextTest) -> Result<Option<Batch>> {
        let words = test.words();
        if matches!(test, TextTest::Prefix(_)) {
            let key = index::word_key(&words[0]);
            if let Some(batch) = self.range(probe, &key, &format!("{key}~"))? {
                return Ok(Some(batch));
            }
            // A frequent prefix can have many owners but few word buckets.
            // Find every bucket before merging its ordered posting. Never use
            // an incomplete list, even if a continuation skips earlier IDs.
            const MAX_BUCKETS: usize = 16;
            let mut buckets = Vec::new();
            let mut cursor = key.clone();
            while let Some((entry, _)) = self.tree.ordered_page(probe.root, Some(&cursor), 1)?.pop()
            {
                if !entry.starts_with(&key) {
                    break;
                }
                if buckets.len() == MAX_BUCKETS {
                    return Ok(None);
                }
                let (word, _) = entry
                    .rsplit_once('/')
                    .context(SearchError::InvalidSearchIndex)?;
                // Hex word keys sort extensions after the slash and IDs below '~'.
                cursor = format!("{word}/~");
                buckets.push(format!("{word}/"));
            }
            return Batch::any(
                buckets
                    .iter()
                    .map(|prefix| self.posting(probe, prefix).map(Some)),
                probe.limit,
            );
        }
        // Original strings still establish adjacency and field boundaries.
        Batch::all(words.iter().map(|word| {
            self.posting(probe, &(index::word_key(word) + "/"))
                .map(Some)
        }))
    }

    fn listed(&mut self, probe: Probe, id: Id) -> Result<bool> {
        Ok(id.is_record() && self.tree.get(probe.root, &format!("d/{id}"))? == Some(id))
    }

    fn seed(&mut self, probe: Probe, filter: &Filter) -> Result<Option<Batch>> {
        let Probe { after, limit, .. } = probe;
        let prefix = match filter {
            Filter::All(nodes) => {
                return Batch::all(nodes.iter().map(|child| self.seed(probe, child)));
            }
            Filter::Any(nodes) => {
                return Batch::any(nodes.iter().map(|child| self.seed(probe, child)), limit);
            }
            Filter::Id(id) => {
                let ids = (self.listed(probe, *id)? && Some(*id) > after)
                    .then_some(*id)
                    .into_iter()
                    .collect();
                return Ok(Some(Batch { ids, more: false }));
            }
            Filter::Kind(k) => index::kind_key(*k),
            Filter::Subject(s) => index::label_key("s", s),
            Filter::Scope(s) => index::label_key("p", s),
            Filter::Text(t) => return self.text(probe, t),
            Filter::Field(f) => match &f.test {
                FieldTest::Eq(v) if !v.is_object() && !v.is_array() => {
                    index::equal_key(&f.path, v)?
                }
                FieldTest::Text(t) => return self.text(probe, t),
                FieldTest::Range(r) => {
                    let prefix = index::number_prefix(&f.path)?;
                    let (lo, hi) = r.bounds()?;
                    let bucket = |n: Option<String>| {
                        prefix.clone() + index::number_bucket(&n.unwrap_or_default())
                    };
                    return self.range(probe, &bucket(lo), &(bucket(hi) + "~"));
                }
                _ => return Ok(None),
            },
            Filter::Link(link) if probe.expand => {
                let Some(endpoint) = link.filter.as_deref() else {
                    return Ok(None);
                };
                // Only the evaluator can check payload grants and bytes.
                if link.direction == Direction::Out
                    && matches!(endpoint, Filter::Id(id) if !id.is_record())
                {
                    return Ok(None);
                }
                let start = Probe {
                    after: None,
                    expand: false,
                    ..probe
                };
                let Some(targets) = self.seed(start, endpoint)? else {
                    return Ok(None);
                };
                if targets.more || targets.ids.len() > 16 {
                    return Ok(None);
                }
                let neighbors = targets.ids.into_iter().map(|target| {
                    let rows = match link.direction {
                        Direction::Out => {
                            self.owners(Some(probe.root), target, after, limit + 1)?
                        }
                        Direction::In => match &self.backlinks {
                            Some(index) => index.inputs(target, limit)?,
                            None => None,
                        },
                    };
                    let Some(rows) = rows else { return Ok(None) };
                    // A reverse hit is an indexed owner. A forward hit may
                    // name any object, including an unlisted or withheld one.
                    let mut owners = Vec::new();
                    for id in rows {
                        if id.is_record()
                            && Some(id) > after
                            && (link.direction == Direction::Out || self.listed(probe, id)?)
                        {
                            owners.push(id);
                        }
                    }
                    Ok(Some(Batch::sorted(owners, limit)))
                });
                return Batch::any(neighbors, limit);
            }
            Filter::Link(_) | Filter::Not(_) => return Ok(None),
        };
        Ok(Some(self.posting(probe, &prefix)?))
    }
}
