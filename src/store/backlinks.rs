//! Candidate reverse links for locally verified custody trees.
use super::InventoryReader;
use crate::prelude::*;

/// A prefix of an ordered stream. A nonempty suffix is explicit, never
/// inferred from the number of readable documents returned to a caller.
#[derive(Default)]
pub(crate) struct CandidatePage {
    pub ids: Vec<Id>,
    pub more: bool,
}

impl CandidatePage {
    pub(super) fn complete(self) -> Option<Vec<Id>> {
        (!self.more).then_some(self.ids)
    }

    pub(super) fn sorted(mut ids: Vec<Id>, limit: usize) -> Self {
        let more = ids.len() > limit;
        ids.truncate(limit);
        Self { ids, more }
    }
}

/// Keep each lookup tied to the view that established its coverage. A
/// metered scan can supply the same order locally, including on partial cuts.
pub(crate) enum BacklinkIndex<'v, 'db> {
    Custody {
        view: &'v InventoryReader<'db>,
        root: Id,
        complete: bool,
        missing: bool,
    },
    Scanned(BTreeMap<Id, Vec<Id>>),
}

impl BacklinkIndex<'_, '_> {
    pub(crate) fn complete(&self) -> bool {
        matches!(self, Self::Custody { complete: true, .. })
    }

    /// Rebuild the relevant postings for an authorized, already metered scan.
    /// Owners arrive in ID order, even when one cites a target several times.
    pub(crate) fn from_documents(
        documents: &Documents,
        include: impl Fn(&Document, &Link) -> bool,
    ) -> Self {
        let mut postings = BTreeMap::<Id, Vec<_>>::new();
        for (&id, doc) in documents {
            for edge in doc.inputs.iter().filter(|edge| include(doc, edge)) {
                let owners = postings.entry(edge.target).or_default();
                if owners.last() != Some(&id) {
                    owners.push(id);
                }
            }
        }
        Self::Scanned(postings)
    }

    /// The caller checks each candidate's declared roles on a readable owner.
    pub(crate) fn candidates(
        &self,
        target: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<Id>> {
        match self {
            Self::Custody { view, root, .. } => view
                .tree
                .borrow_mut()
                .links(*root, "r", target, after, limit),
            Self::Scanned(postings) => {
                let Some(ids) = postings.get(&target) else {
                    return Ok(vec![]);
                };
                let start = ids.partition_point(|&id| Some(id) <= after);
                Ok(ids[start..].iter().take(limit).copied().collect())
            }
        }
    }

    /// An owner in a rebuilt list was already charged by the record scan.
    pub(crate) fn take(&mut self, target: Id, left: &mut usize) -> Result<CandidatePage> {
        match self {
            Self::Custody { view, root, .. } => {
                view.tree.borrow_mut().link_page(*root, "r", target, left)
            }
            Self::Scanned(postings) => Ok(CandidatePage {
                ids: postings.remove(&target).unwrap_or_default(),
                more: false,
            }),
        }
    }

    pub(super) fn inputs(&self, owner: Id, mut limit: usize) -> Result<Option<Vec<Id>>> {
        let Self::Custody { view, root, .. } = self else {
            return Ok(None);
        };
        let page = view
            .tree
            .borrow_mut()
            .link_page(*root, "f", owner, &mut limit)?;
        Ok(page.complete())
    }

    /// Merge sorted backlink lists, keeping one next record per target.
    pub(crate) fn ordered_candidates<'a>(
        &'a self,
        targets: &IdSet,
    ) -> impl Iterator<Item = Result<Id>> + 'a {
        let mut targets = targets.iter().copied().collect::<Vec<_>>();
        let mut next = BTreeMap::<Id, Vec<Id>>::new();
        let mut after = None;
        let mut advance = move || -> Result<Option<Id>> {
            for target in targets.drain(..) {
                if let Some(id) = self.candidates(target, after, 1)?.pop() {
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

impl<'db> InventoryReader<'db> {
    /// A descendant can reconstruct an earlier index without supplying its
    /// owners at this pin. Even a candidate position would disclose a link.
    pub(crate) fn backlink_index(&self) -> Result<Option<BacklinkIndex<'_, 'db>>> {
        let head = self.id()?;
        for pin in std::iter::once(head).chain(self.enclosing_heads().iter().copied()) {
            if self.archive.has_omissions(pin)? {
                return Ok(None);
            }
        }
        Ok(self
            .archive
            .custody_head_if_present(head)?
            .map(|proof| BacklinkIndex::Custody {
                view: self,
                root: proof.tree,
                complete: proof.opaque == 0,
                missing: proof.missing != 0,
            }))
    }

    /// After a complete custody review, look up all notices citing the
    /// supplied premises, followed by candidate signing records.
    pub(crate) fn notice_witnesses(
        &self,
        root: Id,
        inputs: &IdSet,
        mut remaining: usize,
    ) -> Result<Option<IdSet>> {
        let mut witnesses = BTreeSet::new();
        let mut queue = inputs.clone();
        let mut tree = self.tree.borrow_mut();
        for direction in ["c", "r"] {
            let mut candidates = BTreeSet::new();
            for id in queue {
                let Some(ids) = tree
                    .link_page(root, direction, id, &mut remaining)?
                    .complete()
                else {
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
