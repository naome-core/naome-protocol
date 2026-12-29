//! Produce a bounded superset in record order. Every candidate still goes
//! through the same inventory reader and predicate evaluator as a full scan.
use super::{Direction, FieldTest, Filter, SearchError, TextTest, index};
use crate::{
    store::{BacklinkIndex, InventoryReader, custody::tree::Tree},
    wire::Id,
};
use anyhow::{Context, Result};

pub const MAX_PROBE: usize = 512;

#[derive(Default)]
pub(super) struct Batch {
    pub ids: Vec<Id>,
    pub more: bool,
}

impl Batch {
    fn sorted(mut ids: Vec<Id>, limit: usize) -> Self {
        let more = ids.len() > limit;
        ids.truncate(limit);
        Self { ids, more }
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

    fn union(mut self, other: Self, limit: usize) -> Self {
        let through = self.frontier().into_iter().chain(other.frontier()).min();
        self.ids.extend(other.ids);
        self.ids.sort_unstable();
        self.ids.dedup();
        if let Some(end) = through {
            self.ids.retain(|id| *id <= end);
        }
        let mut batch = Self::sorted(self.ids, limit);
        batch.more |= through.is_some();
        batch
    }
}

pub(super) struct Planner<'a, 'db> {
    pub view: &'a InventoryReader<'db>,
    pub tree: Tree<'db>,
    pub root: Option<index::Root>,
    pub backlinks: Option<BacklinkIndex>,
}

impl Planner<'_, '_> {
    /// None requires an inventory scan. Invalid pages are never empty postings.
    pub fn plan(
        &mut self,
        filter: &Filter,
        after: Option<Id>,
        budget: usize,
        complete_since: Option<Id>,
    ) -> Result<Option<Batch>> {
        let Some(root) = self.root else {
            return Ok(None);
        };
        let limit = MAX_PROBE.min(budget);
        let mut batch = self.seed(root, filter, after, limit, true)?;
        if let Some(since) = complete_since
            && !root.limited
            && batch.as_ref().is_none_or(|b| b.more || b.ids.len() > 64)
        {
            let head = self.view.id()?;
            if head == since {
                return Ok(Some(Batch::default()));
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
        let batch = batch.map_or_else(|| self.posting(root, "d/", after, limit), Ok)?;
        Ok(Some(batch))
    }

    pub fn incoming(
        &mut self,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Option<Vec<Id>>> {
        if let Some(backlinks) = &self.backlinks {
            return Ok(Some(backlinks.candidates(self.view, target, after, limit)?));
        }
        let Some(root) = self.root else {
            return Ok(None);
        };
        Ok(Some(
            self.tree
                .links(root.id, "r", target, after, limit)
                .context(SearchError::InvalidSearchIndex)?,
        ))
    }

    fn posting(
        &mut self,
        root: index::Root,
        prefix: &str,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Batch> {
        let mut ids = Vec::new();
        let cursor = after.map(|id| format!("{prefix}{id}"));
        self.tree
            .prefix_after(root.id, prefix, cursor.as_deref(), limit + 1, &mut ids)?;
        Ok(Batch::sorted(ids, limit))
    }

    /// Range values are not in record order. A truncated range must fall
    /// back to another seed, never page through the sorted prefix of that set.
    fn range(
        &mut self,
        root: index::Root,
        lo: &str,
        hi: &str,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Option<Batch>> {
        let mut ids = Vec::new();
        self.tree.range(root.id, lo, hi, limit + 1, &mut ids)?;
        if ids.len() > limit {
            return Ok(None);
        }
        ids.retain(|&id| Some(id) > after);
        ids.sort_unstable();
        ids.dedup();
        Ok(Some(Batch { ids, more: false }))
    }

    fn text(
        &mut self,
        root: index::Root,
        test: &TextTest,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Option<Batch>> {
        let mut best = None;
        let words = test.words();
        if matches!(test, TextTest::Phrase(_)) && words.len() > 1 {
            for pair in words.windows(2) {
                let key = index::pair_key(&pair[0], &pair[1]);
                best = Batch::intersect(best, Some(self.posting(root, &key, after, limit)?));
                if best.as_ref().is_some_and(|b| b.ids.is_empty()) {
                    break;
                }
            }
            return Ok(best);
        }
        for word in words {
            let key = index::word_key(&word);
            if matches!(test, TextTest::Prefix(_)) {
                return self.range(root, &key, &format!("{key}~"), after, limit);
            }
            best = Batch::intersect(best, Some(self.posting(root, &(key + "/"), after, limit)?));
            if best.as_ref().is_some_and(|b| b.ids.is_empty()) {
                break;
            }
        }
        Ok(best)
    }

    fn seed(
        &mut self,
        root: index::Root,
        filter: &Filter,
        after: Option<Id>,
        limit: usize,
        expand: bool,
    ) -> Result<Option<Batch>> {
        let prefix = match filter {
            Filter::All(nodes) => {
                let mut best = None;
                for child in nodes {
                    best = Batch::intersect(best, self.seed(root, child, after, limit, expand)?);
                    if best.as_ref().is_some_and(|b| b.ids.is_empty()) {
                        break;
                    }
                }
                return Ok(best);
            }
            Filter::Any(nodes) => {
                let mut batch = Batch::default();
                for child in nodes {
                    let Some(set) = self.seed(root, child, after, limit, expand)? else {
                        return Ok(None);
                    };
                    batch = batch.union(set, limit);
                }
                return Ok(Some(batch));
            }
            Filter::Id(id) => {
                let listed =
                    id.is_record() && self.tree.get(root.id, &format!("d/{id}"))? == Some(*id);
                let ids = (listed && Some(*id) > after)
                    .then_some(*id)
                    .into_iter()
                    .collect();
                return Ok(Some(Batch { ids, more: false }));
            }
            Filter::Kind(k) => index::kind_key(*k),
            Filter::Subject(s) => index::label_key("s", s),
            Filter::Scope(s) => index::label_key("p", s),
            Filter::Text(t) => return self.text(root, t, after, limit),
            Filter::Field(f) => match &f.test {
                FieldTest::Eq(v) if !v.is_object() && !v.is_array() => {
                    index::equal_key(&f.path, v)?
                }
                FieldTest::Text(t) => return self.text(root, t, after, limit),
                FieldTest::Range(r) => {
                    let prefix = index::number_prefix(&f.path)?;
                    let (lo, hi) = r.bounds()?;
                    let lo = format!(
                        "{prefix}{}",
                        index::number_bucket(lo.as_deref().unwrap_or(""))
                    );
                    let hi = format!(
                        "{prefix}{}~",
                        index::number_bucket(hi.as_deref().unwrap_or(""))
                    );
                    return self.range(root, &lo, &hi, after, limit);
                }
                _ => return Ok(None),
            },
            Filter::Link(link) if expand => {
                // A fixed endpoint can also be a readable blob. For a structural
                // predicate only a readable research document can be its witness.
                let Some(endpoint) = &link.filter else {
                    return Ok(None);
                };
                let targets = match endpoint.as_ref() {
                    Filter::Id(id) if !id.is_record() && link.direction == Direction::Out => {
                        // Only the evaluator can check a payload's current grant
                        // and bytes within the shared read budget.
                        return Ok(None);
                    }
                    _ => match self.seed(root, endpoint, None, limit, false)? {
                        Some(batch) => batch,
                        None => return Ok(None),
                    },
                };
                if targets.more || targets.ids.len() > 16 {
                    return Ok(None);
                }
                let mut batch = Batch::default();
                for target in targets.ids {
                    let rows = match link.direction {
                        Direction::Out => {
                            let Some(rows) = self.incoming(target, after, limit + 1)? else {
                                return Ok(None);
                            };
                            // Record IDs precede blobs. The latter cannot be
                            // research owners and must never become cursors.
                            rows.into_iter().take_while(|id| id.is_record()).collect()
                        }
                        Direction::In => {
                            let Some(backlinks) = &self.backlinks else {
                                return Ok(None);
                            };
                            let rows = backlinks.inputs(self.view, target, limit + 1)?;
                            if rows.len() > limit {
                                return Ok(None);
                            }
                            let mut visible = Vec::new();
                            for id in rows {
                                if id.is_record()
                                    && Some(id) > after
                                    && self.tree.get(root.id, &format!("d/{id}"))? == Some(id)
                                {
                                    visible.push(id);
                                }
                            }
                            visible
                        }
                    };
                    batch = batch.union(Batch::sorted(rows, limit), limit);
                }
                return Ok(Some(batch));
            }
            Filter::Link(_) | Filter::Not(_) => return Ok(None),
        };
        Ok(Some(self.posting(root, &prefix, after, limit)?))
    }
}
