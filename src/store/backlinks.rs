//! Candidate reverse links for locally verified custody trees.
use super::{Archive, InventoryReader};
use crate::wire::Id;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct BacklinkIndex {
    root: Id,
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
        let mut found = Vec::new();
        let prefix = format!("r/{target}/");
        let after = after.map(|id| format!("{prefix}{id}"));
        inventory.tree.borrow_mut().prefix_after(
            self.root,
            &prefix,
            after.as_deref(),
            limit,
            &mut found,
        )?;
        Ok(found)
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
        Ok(self
            .custody_head_if_present(head)?
            .map(|proof| BacklinkIndex {
                root: proof.tree,
                complete: proof.opaque == 0,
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
