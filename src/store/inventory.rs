//! Snapshot commitment and authenticated inventory traversal.
use crate::wire::Id;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_MANIFEST_PARENTS: usize = 64;

pub(super) fn validate_parents(parents: &BTreeSet<Id>) -> Result<()> {
    ensure!(
        parents.len() <= MAX_MANIFEST_PARENTS,
        "too many snapshot parents"
    );
    ensure!(
        parents.iter().all(|id| id.blob_digest().is_some()),
        super::ArchiveError::InvalidSnapshotParent
    );
    Ok(())
}

/// Seal groups of declared parents until they fit in one manifest.
pub(super) fn bound_parents(
    mut parents: BTreeSet<Id>,
    mut seal_group: impl FnMut(BTreeSet<Id>) -> Result<Id>,
) -> Result<BTreeSet<Id>> {
    while parents.len() > MAX_MANIFEST_PARENTS {
        let layer: Vec<_> = parents.into_iter().collect();
        parents = BTreeSet::new();
        for group in layer.chunks(MAX_MANIFEST_PARENTS) {
            let head = match group {
                [head] => *head,
                _ => seal_group(group.iter().copied().collect())?,
            };
            parents.insert(head);
        }
    }
    Ok(parents)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub source: String,
    pub parents: BTreeSet<Id>,
    pub inventory: Id,
    pub count: u64,
    pub custody: Id,
}
impl Manifest {
    pub(super) const MAX_BYTES: usize = 32 * 1024;

    /// A disclosed blob can name a historical inventory only under its canonical head ID.
    pub(super) fn from_blob(id: Id, bytes: &[u8]) -> Option<Self> {
        if id.blob_digest().is_none() || bytes.len() > Self::MAX_BYTES {
            return None;
        }
        let manifest: Self = serde_json::from_slice(bytes).ok()?;
        manifest.verify(id).ok()?;
        Some(manifest)
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    pub fn id(&self) -> Result<Id> {
        Ok(Id::blob(&self.bytes()?))
    }
    pub fn verify(&self, id: Id) -> Result<()> {
        validate_parents(&self.parents)?;
        ensure!(
            !self.source.is_empty()
                && self.source.len() <= 256
                && self.inventory.blob_digest().is_some()
                && self.custody.blob_digest().is_some()
                && self.id()? == id,
            "invalid snapshot commitment"
        );
        Ok(())
    }
}

pub use super::custody::tree::Page;
use super::custody::tree::{self, Tree};

use rusqlite::{Connection, params};

#[derive(thiserror::Error, Debug)]
#[error("{0}")]
pub(super) struct InvalidInventory(&'static str);

fn check_leaf(page: &Page) -> Result<()> {
    if let Page::Leaf(rows) = page {
        ensure!(
            rows.iter().all(|(key, value)| key == &value.to_string()),
            InvalidInventory("invalid or repeated inventory member")
        );
    }
    Ok(())
}

pub(super) fn prove(
    root: Id,
    member: Id,
    mut load: impl FnMut(Id) -> Result<std::rc::Rc<Page>>,
) -> Result<Id> {
    super::point::path(root, &member.to_string(), |id| {
        let page = load(id)?;
        check_leaf(&page)?;
        Ok(page)
    })
}

fn visit(
    id: Id,
    depth: usize,
    upper: Option<&str>,
    lower: Option<&str>,
    after: Option<&str>,
    page: &mut impl FnMut(Id) -> Result<Page>,
    member: &mut impl FnMut(Id) -> Result<bool>,
) -> Result<bool> {
    ensure!(
        depth <= tree::MAX_DEPTH,
        InvalidInventory("inventory depth limit")
    );
    let node = page(id)?;
    let leaf = matches!(node, Page::Leaf(_));
    let entries = node.entries();
    ensure!(
        entries.len() <= tree::FANOUT && (!entries.is_empty() || leaf && depth == 0),
        InvalidInventory("invalid inventory page size")
    );
    ensure!(
        node.keys_in_interval(lower, upper),
        InvalidInventory("invalid inventory key bounds")
    );
    check_leaf(&node)?;
    for (i, (key, value)) in entries.iter().enumerate() {
        if leaf {
            if after.is_none_or(|cursor| key.as_str() > cursor) && !member(*value)? {
                return Ok(false);
            }
        } else {
            let end = entries.get(i + 1).map(|e| e.0.as_str()).or(upper);
            if after
                .zip(end)
                .is_some_and(|(cursor, limit)| cursor >= limit)
            {
                continue;
            }
            if !visit(*value, depth + 1, end, Some(key), after, page, member)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
impl Manifest {
    pub(in crate::store) fn scan_with(
        &self,
        after: Option<Id>,
        mut page: impl FnMut(Id) -> Result<Page>,
        mut member: impl FnMut(Id) -> Result<bool>,
    ) -> Result<bool> {
        let cursor = after.map(|id| id.to_string());
        visit(
            self.inventory,
            0,
            None,
            None,
            cursor.as_deref(),
            &mut page,
            &mut member,
        )
    }

    pub(super) fn walk(
        &self,
        mut page: impl FnMut(Id) -> Result<Page>,
        mut member: impl FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let mut count = 0u64;
        self.scan_with(
            None,
            |id| {
                let p = page(id)?;
                id.verify(&serde_json::to_vec(&p)?)?;
                Ok(p)
            },
            |id| {
                ensure!(
                    count < self.count,
                    InvalidInventory("inventory exceeds declared size")
                );
                count += 1;
                member(id)?;
                Ok(true)
            },
        )?;
        ensure!(
            count == self.count,
            InvalidInventory("inventory count mismatch")
        );
        Ok(())
    }
    /// Emit the authenticated pages and members in the same order as a verified import.
    pub(super) fn pages(
        &self,
        db: &Connection,
        mut emit: impl FnMut(Id, &Page) -> Result<()>,
        member: impl FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let mut tree = Tree::new(db);
        self.walk(
            |id| {
                let page = tree.read(id)?;
                emit(id, &page)?;
                Ok(page)
            },
            member,
        )
    }
}
pub(super) fn install_page(db: &Connection, id: Id, page: &Page) -> Result<()> {
    db.prepare_cached("INSERT OR IGNORE INTO custody_pages VALUES(?,?)")?
        .execute(params![id, stored_page(id, page)?])?;
    Ok(())
}

pub(super) fn stored_page(id: Id, page: &Page) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(page)?;
    ensure!(
        bytes.len() <= tree::MAX_PAGE && id.blob_digest().is_some(),
        "invalid witness page"
    );
    id.verify(&bytes)?;
    Ok(tree::encode_page(page, bytes))
}

#[test]
fn a_point_checks_the_entire_visited_inventory_leaf() {
    let mut ids = [Id::blob(b"first"), Id::blob(b"second")];
    ids.sort();
    let [a, b] = ids;
    let read = |last| {
        let page = Page::Leaf(vec![(a.to_string(), a), (b.to_string(), last)]);
        prove(Id::blob(b"root"), a, |_| Ok(std::rc::Rc::new(page.clone())))
    };
    assert_eq!(read(b).unwrap(), a);
    assert!(read(a).unwrap_err().is::<InvalidInventory>());
}
