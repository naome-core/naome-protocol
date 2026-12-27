//! Current scientific review over explicitly chosen immutable horizons.
use super::{
    Archive, ArchiveError, ArchiveLimits, Manifest, NotVisible, inventory::bound_parents, scalar,
};
use crate::wire::Id;
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::BTreeSet;

#[derive(Debug, serde::Serialize)]
pub struct JointReview {
    pub review_horizon: Id,
    pub review: crate::review::Review,
}

impl Archive {
    fn seal_review_union(&self, parents: BTreeSet<Id>, limits: &mut ArchiveLimits) -> Result<Id> {
        let mut objects = BTreeSet::new();
        let mut withheld = BTreeSet::new();
        for &head in &parents {
            let reader = self.inventory_reader(head)?;
            let manifest = reader.manifest();
            limits.charge(manifest.bytes()?.len())?;
            manifest.pages(
                &self.db,
                |_, _| Ok(()),
                |id| {
                    limits.charge(0)?;
                    if !objects.insert(id) && !withheld.contains(&id) {
                        return Ok(());
                    }
                    let access = reader.read_access(id, false).and_then(|acl| {
                        limits.charge(self.size(acl)?)?;
                        self.check_access(acl, |_| true)
                    });
                    match access {
                        Ok(()) => {
                            limits.charge(self.size(id)?)?;
                            withheld.remove(&id);
                        }
                        Err(e) if e.is::<NotVisible>() => {
                            withheld.insert(id);
                        }
                        Err(e) => return Err(e),
                    }
                    Ok(())
                },
            )?;
        }
        self.seal_ids(
            "joint review",
            &parents,
            None,
            objects.into_iter().map(Ok),
            &withheld,
        )
    }

    /// Verify a snapshot or intermediate parent header without admitting any
    /// evidence. A grouping header by itself never authorizes a read or replay.
    pub fn snapshot_manifest(&self, id: Id) -> Result<Manifest> {
        match self.active_manifest(id) {
            Err(e) if e.downcast_ref() == Some(&ArchiveError::UnknownSnapshot) => {
                self.group_manifest(id)?.ok_or(e)
            }
            result => result,
        }
    }

    pub(super) fn group_manifest(&self, id: Id) -> Result<Option<Manifest>> {
        let bytes: Option<Vec<u8>> = scalar(
            &self.db,
            "SELECT CASE WHEN length(manifest)<=?2 THEN manifest END FROM archive_groups WHERE id=?1",
            params![id, Manifest::MAX_BYTES as i64],
        )
        .optional()?;
        bytes.map(|b| Manifest::decode(id, &b)).transpose()
    }

    pub(super) fn keep_group(&self, manifest: &Manifest) -> Result<Id> {
        let id = manifest.id()?;
        self.db
            .prepare_cached("INSERT OR IGNORE INTO archive_groups VALUES(?,?)")?
            .execute(params![id, manifest.bytes()?])?;
        Ok(id)
    }

    /// Seal the exact union, retaining intermediate manifests when a parent list would overflow.
    pub fn joint_snapshot(&self, heads: BTreeSet<Id>) -> Result<Id> {
        self.joint_snapshot_with_limits(heads, ArchiveLimits::default())
    }

    /// The budget covers all parent scans and any intermediate groups together.
    pub fn joint_snapshot_with_limits(
        &self,
        heads: BTreeSet<Id>,
        mut limits: ArchiveLimits,
    ) -> Result<Id> {
        ensure!(!heads.is_empty(), super::ArchiveFailure::InvalidSelection);
        self.with_writer(|| {
            let parents = bound_parents(heads, |group| {
                let head = self.seal_review_union(group, &mut limits)?;
                self.keep_group(&self.active_manifest(head)?)
            })?;
            self.seal_review_union(parents, &mut limits)
        })
    }
    /// Review receipts against the request horizon and the additional independent sources.
    pub fn review_joint(
        &self,
        request: &crate::review::ReviewRequest,
        mut parents: BTreeSet<Id>,
    ) -> Result<JointReview> {
        ensure!(
            request.standing == crate::review::ReviewStanding::Current,
            "joint review requires current standing"
        );
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        parents.insert(request.horizon);
        let horizon = self.joint_snapshot(parents)?;
        let mut check = request.clone();
        check.horizon = horizon;
        let review = self.review_evidence(&check)?;
        tx.commit()?;
        Ok(JointReview {
            review_horizon: horizon,
            review,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Document, Kind, PUBLIC};
    use anyhow::Context;

    #[test]
    fn review_preserves_the_native_grant_of_a_later_deposited_member() -> Result<()> {
        use crate::{
            profile::READ_ONLY,
            store::custody::{Item, Member},
        };
        let archive = Archive::memory()?;
        let bytes = b"later deposit under a separate grant";
        let member = Id::blob(bytes);
        let public = Id::blob(PUBLIC);
        let question = archive.document(
            &Document::new(
                Kind::Question,
                "native source question",
                "test",
                serde_json::json!({}),
                vec![crate::profile::link("evidence", member)],
            )?,
            public,
        )?;
        let question_item = Item {
            member: Member {
                id: question,
                access: public,
                position: None,
                absent: false,
            },
            bytes: archive.raw(question)?.context("missing question")?.0,
        };
        let absent = Item {
            member: Member {
                id: member,
                access: Id::blob(READ_ONLY),
                position: None,
                absent: true,
            },
            bytes: Vec::new(),
        };
        let source = archive
            .custody_append("native source", None, &[absent, question_item])?
            .head;
        archive.blob(bytes, public)?;
        assert!(archive.custody_resolve(source, member, "train").is_err());
        assert!(archive.resolve_head(source, member, "train").is_err());
        assert!(archive.inventory_reader(source)?.readable(member).is_err());
        assert_eq!(
            archive
                .question_at(Some(source), question, 16)?
                .unavailable_inputs,
            [member].into()
        );
        let review = archive.joint_snapshot([source].into())?;
        assert!(archive.head(review)?.objects.contains(&member));
        assert!(archive.resolve_head(review, member, "train").is_err());
        assert!(archive.custody_resolve(review, member, "read").is_err());
        let local = archive.snapshot_id("separate local cut", Default::default())?;
        let combined = archive.joint_snapshot([source, local].into())?;
        assert_eq!(archive.resolve_head(combined, member, "train")?, bytes);
        Ok(())
    }
}
