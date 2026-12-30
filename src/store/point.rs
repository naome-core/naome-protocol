//! Admission provenance for payloads received only through a point disclosure.
use super::{
    Archive, Inventory, InventoryReader, NotVisible,
    custody::{
        Descriptor, Head, object,
        tree::{self, Tree},
    },
    inventory::Page,
};
use crate::profile::PUBLIC_ID;
use crate::store::scalar;
use crate::wire::Id;
use anyhow::{Context, Result, ensure};
use rusqlite::params;
use std::collections::btree_map::Entry;

impl Archive {
    pub(super) fn point_only(&self, id: Id) -> Result<bool> {
        self.exists("SELECT 1 FROM objects WHERE point_only AND id=?", [id])
    }

    /// The binding proof differs for an isolated point and a complete
    /// inventory. Both use the same verified bytes and purpose checks.
    pub(super) fn scoped_member(
        &self,
        id: Id,
        usage: super::AccessUse<'_>,
        scope: impl FnOnce(Id) -> Result<()>,
    ) -> Result<(Vec<u8>, Id)> {
        let (bytes, access) = self
            .catalog_read(id, None)?
            .context(NotVisible("unavailable"))?;
        scope(access)?;
        self.check_scoped_access(access, usage.purpose(), None)?;
        usage.check_derivative(id, &bytes)?;
        Ok((bytes, access))
    }

    pub(super) fn member(
        &self,
        pin: Inventory<'_>,
        id: Id,
        purpose: &str,
    ) -> Result<(Vec<u8>, Id)> {
        if let Inventory::Head(head) = pin
            && let Some(proved) = self.point_access(head, id)?
            && !self.registered_head(head)?
        {
            ensure!(purpose == "read", super::ArchiveFailure::PointScope);
            return self.scoped_member(id, super::AccessUse::Purpose(purpose), |access| {
                ensure!(access == proved, "point access changed");
                let descriptor = self
                    .descriptor(head, Descriptor::Header)?
                    .context("missing point descriptor")?;
                Tree::new(&self.db).prove_member(&descriptor, id, access, |_, _| Ok(()))
            });
        }
        self.inventory(pin)?.resolve_for(id, purpose)
    }

    pub(super) fn point_access(&self, head: Id, member: Id) -> Result<Option<Id>> {
        self.lookup(
            "SELECT access FROM archive_point_access WHERE head=? AND member=?",
            params![head, member],
        )
    }

    pub(super) fn omitted(&self, head: Id, member: Id) -> Result<bool> {
        self.exists(
            "SELECT 1 FROM archive_omissions WHERE head=? AND member=?",
            params![head, member],
        )
    }

    pub(super) fn has_omissions(&self, head: Id) -> Result<bool> {
        self.exists("SELECT 1 FROM archive_omissions WHERE head=?", [head])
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
            params![head, id, access, *PUBLIC_ID],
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
        let (descriptor, rebuilt) = self
            .archive
            .descriptor_evidence(head, Descriptor::Inventory)?
            .context(NotVisible("missing custody commitment"))?;
        let proof = enclosing || !rebuilt || (descriptor.restricted && descriptor.opaque > 0);
        Ok(proof.then_some(descriptor))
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
                && path(h.tree, &object(id), &mut load)? == access,
            NotVisible("object or policy differs from the custody commitment")
        );
        for grant in super::grant_chain(access) {
            ensure!(
                super::inventory::prove(h.inventory, grant, &mut load)? == grant
                    && path(h.tree, &object(grant), &mut load)? == *PUBLIC_ID,
                NotVisible("policy differs from the custody commitment")
            );
        }
        Ok(())
    }
}
/// A proof requires an exact match, even if a predecessor exists.
pub(super) fn path(
    root: Id,
    key: &str,
    load: impl FnMut(Id) -> Result<std::rc::Rc<Page>>,
) -> Result<Id> {
    tree::lookup(root, key, load)?.context(NotVisible("missing proven key"))
}
