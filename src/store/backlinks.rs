//! Candidate reverse links for locally verified custody trees.
use super::{Archive, InventoryReader};
use crate::wire::Id;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct BacklinkIndex {
    root: Id,
    pub(crate) complete: bool,
    pub(crate) missing: bool,
}

impl BacklinkIndex {
    /// The forward side of the same authenticated index. As with reverse
    /// candidates, verify the input tuple on its readable owner before use.
    pub(crate) fn inputs(
        &self,
        inventory: &InventoryReader<'_>,
        owner: Id,
        limit: usize,
    ) -> Result<Vec<Id>> {
        inventory
            .tree
            .borrow_mut()
            .links(self.root, "f", owner, None, limit)
    }

    /// The caller checks each candidate against the snapshot and its declared roles.
    pub(crate) fn candidates(
        &self,
        inventory: &InventoryReader<'_>,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Id>> {
        inventory
            .tree
            .borrow_mut()
            .links(self.root, "r", target, after, limit)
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
                if let Some(id) = self.candidates(inventory, target, after, 1)?.pop() {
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
                missing: proof.missing != 0,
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
            let mut candidates = BTreeSet::new();
            for id in queue {
                let Some(ids) = tree.complete_links(root, direction, id, &mut remaining)? else {
                    return Ok(None);
                };
                candidates.extend(ids);
            }
            queue = candidates;
            witnesses.extend(&queue);
        }
        Ok(Some(witnesses))
    }
}
