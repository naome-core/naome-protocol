//! Snapshot commitment and authenticated inventory traversal.
use super::ArchiveError::{InvalidSnapshotParent, InvalidSourceName, TooManyParents};
use crate::prelude::*;

pub const MAX_MANIFEST_PARENTS: usize = 64;
/// UTF-8 bytes in the source label of a custody lineage or snapshot.
pub const MAX_SOURCE_BYTES: usize = 256;
pub const MAX_INVENTORY_PAGE: usize = 1024;

super::inventory_cursor!(
    /// An exclusive position at a readable record or blob in a single disclosure view.
    MemberCursor(view),
    'm',
    0 | 1,
    super::ArchiveError::InvalidRecordCursor
);

/// Readable member identities only. No payload verification is implied.
#[derive(Debug, Serialize)]
pub struct MemberPage {
    pub head: Id,
    pub ids: Vec<Id>,
    pub after: Option<MemberCursor>,
    pub limited: bool,
}

impl super::Archive {
    /// List visible member identities at a pin without materializing its inventory.
    pub fn inventory_page(
        &self,
        head: Id,
        after: Option<MemberCursor>,
        limit: usize,
    ) -> Result<MemberPage> {
        use super::{ArchiveError, ArchiveFailure, ReadBudget, references::visible, search};
        use search::SearchError::SearchLimit;
        super::InvalidScanBudget::check(limit, 1..=MAX_INVENTORY_PAGE)?;
        self.with_inventory(head, |view| {
            let binding = search::read_visibility(&self.db, head)?;
            let mut permissions = ReadBudget::new(search::MAX_READ_BYTES);
            let mut allowed =
                |id| visible(view.readable_bounded(id, &mut permissions), SearchLimit);
            if let Some(cursor) = after {
                ensure!(
                    cursor.view == binding && allowed(cursor.record)?,
                    ArchiveError::InvalidRecordCursor
                );
            }
            let mut result = MemberPage {
                head,
                ids: Vec::new(),
                after: None,
                limited: false,
            };
            let mut skipped = search::MAX_STEPS;
            let mut tree = Tree::new(&self.db);
            view.manifest().scan_with(
                after.map(|cursor| cursor.record),
                |id| {
                    tree.read(id)
                        .map_err(|_| ArchiveFailure::InvalidEvidence.into())
                },
                |id| {
                    if !allowed(id)? {
                        skipped = skipped.checked_sub(1).context(SearchLimit)?;
                        result.limited = true;
                    } else if result.ids.len() < limit {
                        result.ids.push(id);
                    } else {
                        result.after = result.ids.last().map(|&record| MemberCursor {
                            view: binding,
                            record,
                        });
                        return Ok(false);
                    }
                    Ok(true)
                },
            )?;
            Ok(result)
        })
        .map_err(|error| {
            if error.is::<InvalidInventory>() {
                ArchiveFailure::InvalidEvidence.into()
            } else {
                error
            }
        })
    }
}

pub(crate) fn validate_source(source: &str) -> Result<()> {
    ensure!(
        (1..=MAX_SOURCE_BYTES).contains(&source.len()),
        InvalidSourceName
    );
    Ok(())
}

pub(super) fn validate_parents(parents: &IdSet) -> Result<()> {
    ensure!(parents.len() <= MAX_MANIFEST_PARENTS, TooManyParents);
    ensure!(
        parents.iter().all(|id| id.blob_digest().is_some()),
        InvalidSnapshotParent
    );
    Ok(())
}

/// Seal groups of declared parents until they fit in one manifest.
pub(super) fn bound_parents(
    mut parents: IdSet,
    mut seal_group: impl FnMut(IdSet) -> Result<Id>,
) -> Result<IdSet> {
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
    pub parents: IdSet,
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
        validate_source(&self.source)?;
        ensure!(
            self.inventory.blob_digest().is_some()
                && self.custody.blob_digest().is_some()
                && self.id()? == id,
            "invalid snapshot commitment"
        );
        Ok(())
    }
}

pub use super::custody::tree::Page;
use super::custody::tree::{self, Tree};

use rusqlite::Connection;

use tree::InvalidInventory;

impl Tree<'_> {
    /// Inventory keys are complete IDs and must name the same member as the value.
    pub(super) fn contains_member(&mut self, root: Id, member: Id) -> Result<bool> {
        Ok(self.get(root, &member.to_string())? == Some(member))
    }
}

fn check_leaf<P: std::borrow::Borrow<Page>>(page: P) -> Result<P> {
    if let Page::Leaf(rows) = page.borrow() {
        ensure!(
            rows.iter().all(|(key, value)| key == &value.to_string()),
            InvalidInventory("invalid or repeated inventory member")
        );
    }
    Ok(page)
}

pub(super) fn prove(
    root: Id,
    member: Id,
    mut load: impl FnMut(Id) -> Result<std::rc::Rc<Page>>,
) -> Result<Id> {
    super::point::path(root, &member.to_string(), |id| check_leaf(load(id)?))
}

impl Manifest {
    pub(in crate::store) fn scan_with(
        &self,
        after: Option<Id>,
        mut page: impl FnMut(Id) -> Result<Page>,
        mut member: impl FnMut(Id) -> Result<bool>,
    ) -> Result<bool> {
        let lower = after.map_or_else(String::new, |id| format!("{id}\0"));
        tree::Scan::Range(&lower, &|_| true).visit(
            self.inventory,
            |id| check_leaf(page(id)?),
            |(_, id)| member(*id),
        )
    }

    /// Visit every authenticated member and verify the declared count.
    pub(super) fn members(
        &self,
        db: &Connection,
        member: impl FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        self.pages(db, |_, _| Ok(()), member)
    }

    /// Tree::read authenticates the canonical bytes before either visitor sees a page.
    /// A complete traversal additionally enforces the committed member count.
    pub(super) fn pages(
        &self,
        db: &Connection,
        mut emit: impl FnMut(Id, &Page) -> Result<()>,
        mut member: impl FnMut(Id) -> Result<()>,
    ) -> Result<()> {
        let mut tree = Tree::new(db);
        let mut count = 0u64;
        self.scan_with(
            None,
            |id| {
                let page = tree.read(id)?;
                emit(id, &page)?;
                Ok(page)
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
