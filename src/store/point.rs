//! Admission provenance for payloads received only through a point disclosure.
use super::{
    Archive, InventoryReader, NotVisible,
    custody::{
        Descriptor, Head,
        tree::{self, Tree},
    },
    inventory::Page,
};
use crate::profile::{PUBLIC, allows};
use crate::store::scalar;
use crate::wire::Id;
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use std::collections::btree_map::Entry;

impl Archive {
    pub(super) fn point_only(&self, id: Id) -> Result<bool> {
        Ok(scalar(
            &self.db,
            "SELECT EXISTS(SELECT 1 FROM objects WHERE point_only AND id=?)",
            [id],
        )?)
    }

    pub(super) fn point_member(&self, head: Id, id: Id, purpose: &str) -> Result<(Vec<u8>, Id)> {
        if let Some(proved) = self.point_access(head, id)?
            && !self.registered_head(head)?
        {
            ensure!(purpose == "read", super::ArchiveFailure::PointScope);
            let (bytes, access) = self
                .raw_catalog_bytes(id)?
                .context(NotVisible("unavailable point member"))?;
            ensure!(access == proved, "point access changed");
            let descriptor = self
                .descriptor(head, Descriptor::Header)?
                .context("missing point descriptor")?;
            Tree::new(&self.db).prove_member(&descriptor, id, access, |_, _| Ok(()))?;
            self.check_scoped_access(access, |p| allows(p, purpose))?;
            return Ok((bytes, access));
        }
        self.inventory_reader(head)?.resolve_for(id, purpose)
    }

    pub(super) fn point_access(&self, head: Id, member: Id) -> Result<Option<Id>> {
        Ok(scalar(
            &self.db,
            "SELECT access FROM archive_point_access WHERE head=? AND member=?",
            params![head, member],
        )
        .optional()?)
    }

    pub(super) fn omitted(&self, head: Id, member: Id) -> Result<bool> {
        Ok(scalar(
            &self.db,
            "SELECT EXISTS(SELECT 1 FROM archive_omissions WHERE head=? AND member=?)",
            params![head, member],
        )?)
    }

    pub(super) fn has_omissions(&self, head: Id) -> Result<bool> {
        Ok(scalar(
            &self.db,
            "SELECT EXISTS(SELECT 1 FROM archive_omissions WHERE head=?)",
            [head],
        )?)
    }

    pub(super) fn mark_supplied(&self, head: Id, member: Id) -> Result<()> {
        self.db
            .prepare_cached("DELETE FROM archive_omissions WHERE head=? AND member=?")?
            .execute(params![head, member])?;
        Ok(())
    }
}

impl InventoryReader<'_> {
    /// A reconstructed batch already checked its available members. Sparse
    /// views and enclosing horizons require an explicit membership proof.
    pub(super) fn require_scope(
        &self,
        head: Id,
        id: Id,
        access: Id,
        point_read: bool,
        enclosing: bool,
    ) -> Result<()> {
        let db = &self.archive.db;
        let scoped = scalar::<bool>(
            db,
            "SELECT EXISTS(SELECT 1 FROM archive_omissions WHERE head=?1 AND member IN (?2,?3,?4))
             OR EXISTS(SELECT 1 FROM objects WHERE point_only AND id IN (?2,?3))",
            params![head, id, access, Id::blob(PUBLIC)],
        )?;
        if scoped {
            ensure!(
                point_read && self.archive.point_access(head, id)? == Some(access),
                NotVisible("use outside disclosure scope")
            );
        }
        let mut proofs = self.proofs.borrow_mut();
        let proof = match proofs.entry(head) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(self.scope_proof(head, enclosing)?),
        };
        if let Some(descriptor) = proof {
            self.tree
                .borrow_mut()
                .prove_member(descriptor, id, access, |_, _| Ok(()))?;
        }
        Ok(())
    }

    fn scope_proof(&self, head: Id, enclosing: bool) -> Result<Option<Head>> {
        // An explicitly absent member is both restricted and opaque. Check
        // its committed binding even in a locally constructed inventory.
        let direct = scalar::<bool>(
            &self.archive.db,
            "SELECT rebuilt AND NOT (json_extract(CAST(data AS TEXT),'$.restricted')
                                   AND json_extract(CAST(data AS TEXT),'$.opaque')>0)
             FROM custody_heads WHERE id=? AND rebuilt IN (0,1)",
            [head],
        )
        .optional()?
        .context(NotVisible("missing custody commitment"))?;
        if direct && !enclosing {
            return Ok(None);
        }
        let descriptor = self
            .archive
            .descriptor(head, Descriptor::Inventory)?
            .context(NotVisible("missing custody descriptor"))?;
        Ok(Some(descriptor))
    }
}

impl Tree<'_> {
    pub(super) fn prove_member(
        &mut self,
        h: &Head,
        id: Id,
        access: Id,
        mut emit: impl FnMut(Id, &Page) -> Result<()>,
    ) -> Result<()> {
        let mut load = |page| {
            let node = self.cached(page)?;
            emit(page, &node)?;
            Ok(node)
        };
        ensure!(
            super::inventory::prove(h.inventory, id, &mut load)? == id
                && path(h.tree, &format!("o/{id}"), &mut load)? == access,
            NotVisible("object or policy differs from the custody commitment")
        );
        for grant in super::grant_chain(access) {
            ensure!(
                super::inventory::prove(h.inventory, grant, &mut load)? == grant
                    && path(h.tree, &format!("o/{grant}"), &mut load)? == Id::blob(PUBLIC),
                NotVisible("policy differs from the custody commitment")
            );
        }
        Ok(())
    }
}
/// Verify just the selected search path, including each inherited key interval.
pub(super) fn path(
    mut root: Id,
    key: &str,
    mut load: impl FnMut(Id) -> Result<std::rc::Rc<Page>>,
) -> Result<Id> {
    let (mut low, mut high) = (None::<String>, None::<String>);
    for _ in 0..=tree::MAX_DEPTH {
        let page = load(root)?;
        // Tree::cached verifies the page ID and canonical encoding before caching.
        let rows = page.entries();
        ensure!(
            (1..=tree::FANOUT).contains(&rows.len())
                && page.keys_in_interval(low.as_deref(), high.as_deref()),
            "invalid path interval"
        );
        let n = rows.partition_point(|(k, _)| k.as_str() <= key);
        ensure!(n > 0, crate::store::NotVisible("key outside proven path"));
        let (first, value) = &rows[n - 1];
        if matches!(page.as_ref(), Page::Leaf(_)) {
            ensure!(first == key, crate::store::NotVisible("missing proven key"));
            return Ok(*value);
        }
        low = Some(first.clone());
        if let Some((next, _)) = rows.get(n) {
            high = Some(next.clone());
        }
        root = *value;
    }
    anyhow::bail!("membership proof depth limit")
}
