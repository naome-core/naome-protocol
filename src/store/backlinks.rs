//! Candidate reverse links for native custody and verified read exchange.
use super::{Archive, InventoryReader};
use crate::store::scalar;
use crate::wire::Id;
use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

enum Source {
    Custody(Id),
    Exchange(Id),
}

pub(crate) struct BacklinkIndex {
    source: Source,
    pub(crate) complete: bool,
}

impl BacklinkIndex {
    /// The caller checks each candidate against the snapshot and its declared roles.
    pub(crate) fn candidates(
        &self,
        inventory: &InventoryReader<'_>,
        target: Id,
        limit: usize,
    ) -> Result<Vec<Id>> {
        self.candidates_after(inventory, target, None, limit)
    }

    fn candidates_after(
        &self,
        inventory: &InventoryReader<'_>,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Id>> {
        match self.source {
            Source::Custody(root) => {
                let mut found = Vec::new();
                let prefix = format!("r/{target}/");
                let after = after.map(|id| format!("{prefix}{id}"));
                inventory.tree.borrow_mut().prefix_after(
                    root,
                    &prefix,
                    after.as_deref(),
                    limit,
                    &mut found,
                )?;
                Ok(found)
            }
            Source::Exchange(head) => inventory
                .tree
                .borrow()
                .db
                .prepare_cached(
                    "SELECT record FROM archive_exchange_backlinks
                     WHERE head=? AND target=? AND record>? ORDER BY record LIMIT ?",
                )?
                .query_and_then(
                    params![
                        head,
                        target,
                        after.map(|id| id.to_string()).unwrap_or_default(),
                        i64::try_from(limit)?
                    ],
                    |row| Ok(row.get(0)?),
                )?
                .collect(),
        }
    }

    /// Merge sorted backlink lists, keeping one next record per target.
    pub(crate) fn ordered_candidates<'a>(
        &'a self,
        inventory: &'a InventoryReader<'_>,
        targets: &BTreeSet<Id>,
    ) -> impl Iterator<Item = Result<Id>> + 'a {
        let mut targets = targets.iter().copied().collect::<Vec<_>>();
        let mut next = BTreeMap::<Id, Vec<Id>>::new();
        let mut after = None;
        let mut advance = move || -> Result<Option<Id>> {
            for target in targets.drain(..) {
                if let Some(id) = self.candidates_after(inventory, target, after, 1)?.pop() {
                    next.entry(id).or_default().push(target);
                }
            }
            let Some((id, matched)) = next.pop_first() else {
                return Ok(None);
            };
            targets = matched;
            after = Some(id);
            Ok(Some(id))
        };
        std::iter::from_fn(move || advance().transpose())
    }
}

impl Archive {
    pub(crate) fn backlink_index(&self, head: Id) -> Result<Option<BacklinkIndex>> {
        if let Some(proof) = self.custody_head_if_present(head)? {
            return Ok(Some(BacklinkIndex {
                source: Source::Custody(proof.tree),
                complete: proof.opaque == 0,
            }));
        }
        // Pending sessions and membership-only exchanges cannot supply this index.
        let coverage: Option<bool> = scalar(
            &self.db,
            "SELECT coalesce(b.seen=s.seen AND b.covered,0) FROM archive_exchange_sessions s
             LEFT JOIN archive_exchange_backlink_state b ON b.head=s.head
             WHERE s.head=? AND s.complete AND (
                 b.head IS NOT NULL OR EXISTS(
                     SELECT 1 FROM archive_exchange_backlinks l WHERE l.head=s.head
                 )
             )",
            [head],
        )
        .optional()?;
        Ok(coverage.map(|complete| BacklinkIndex {
            source: Source::Exchange(head),
            complete,
        }))
    }
}

impl InventoryReader<'_> {
    /// After a complete custody review, look up all notices citing the
    /// supplied premises, followed by candidate signing records.
    pub(crate) fn notice_witnesses(
        &self,
        root: Id,
        inputs: &BTreeSet<Id>,
        mut remaining: usize,
    ) -> Result<Option<BTreeSet<Id>>> {
        let mut witnesses = BTreeSet::new();
        let mut queue = inputs.clone();
        let mut tree = self.tree.borrow_mut();
        for direction in ["c", "r"] {
            let mut candidates = Vec::new();
            for id in queue {
                tree.prefix(
                    root,
                    &format!("{direction}/{id}/"),
                    remaining + 1,
                    &mut candidates,
                )?;
                if candidates.len() > remaining {
                    return Ok(None);
                }
            }
            remaining -= candidates.len();
            queue = candidates.into_iter().collect();
            witnesses.extend(&queue);
        }
        Ok(Some(witnesses))
    }
}
