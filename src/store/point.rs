//! Admission provenance for payloads received only through a point disclosure.
use super::{
    Archive, Inventory, InventoryReader, NotVisible,
    custody::{
        Descriptor, Head, object,
        tree::{self, Tree},
    },
    inventory::Page,
};
use crate::prelude::check_once;
use crate::profile::PUBLIC_ID;
use crate::wire::Id;
use anyhow::{Context, Result, ensure};
use rusqlite::params;

impl Archive {
    pub(super) fn point_only(&self, id: Id) -> Result<bool> {
        self.exists("SELECT 1 FROM objects WHERE point_only AND id=?", [id])
    }

    /// Exchange checks each member and policy separately against its proof.
    /// Ordinary reads check the member together with the whole grant chain.
    pub(super) fn requires_point(&self, head: Id, member: Id, grant: Option<Id>) -> Result<bool> {
        self.exists(
            "WITH binding(member,check_point) AS (VALUES (?2,1),(?3,1),(?4,0))
             SELECT 1 FROM binding b WHERE b.member IS NOT NULL AND (
                EXISTS(SELECT 1 FROM archive_omissions WHERE head=?1 AND member=b.member) OR
                (b.check_point AND EXISTS(SELECT 1 FROM objects WHERE id=b.member AND point_only)))",
            params![head, member, grant, grant.map(|_| *PUBLIC_ID)],
        )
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

    /// Reuse one inventory and its authenticated pages within the read transaction.
    /// Each point grant still belongs to exactly one member and one purpose.
    pub(super) fn members<'a>(
        &'a self,
        pin: Inventory<'a>,
    ) -> impl FnMut(Id, &str) -> Result<(Vec<u8>, Id)> + 'a {
        let mut inventory = None;
        move |id, purpose| {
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
            let view = match &inventory {
                Some(view) => view,
                None => inventory.insert(self.inventory(pin)?),
            };
            view.resolve_for(id, purpose)
        }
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
        if self.archive.requires_point(head, id, Some(access))? {
            ensure!(
                point_read && self.archive.point_access(head, id)? == Some(access),
                NotVisible("use outside disclosure scope")
            );
        }
        let mut proofs = self.proofs.borrow_mut();
        let proof = check_once(proofs.entry(head), || self.scope_proof(head, enclosing))?;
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
        let member = (
            id,
            access,
            "object or policy differs from the custody commitment",
        );
        let grants = super::grant_chain(access)
            .map(|id| (id, *PUBLIC_ID, "policy differs from the custody commitment"));
        for (key, expected, reason) in std::iter::once(member).chain(grants) {
            ensure!(
                super::inventory::prove(h.inventory, key, &mut load)? == key
                    && path(h.tree, &object(key), &mut load)? == expected,
                NotVisible(reason)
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
