//! Authenticated archive admission, immutable laboratory lineages and indexed reads.
use crate::store::scalar;
mod review;
pub(super) mod tree;
pub use review::{Federation, Review, ReviewOpenReason, ReviewOutcome};
pub use tree::PageIo;

use super::{Archive, ObjectAvailability, insert, validate};
use crate::{
    profile::{Document, PROFILE, PUBLIC, READ_ONLY, allows},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tree::Tree;

pub const BLOCK: usize = 256 * 1024;
pub(super) const MAX_INDEXED_EDGES: usize = 4096;
pub const MEMBERS: usize = 64;
// Includes the largest set of logical parents, jump pointers, unresolved
// references, positioned rows and an escaped source name.
pub(super) const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;

/// Absence never authenticates an eventual deposit under the old horizon.
pub(super) fn absent_policy() -> Id {
    Id::blob(b"naome-review-withheld")
}
pub const BATCH_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub stream: Id,
    pub block: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub id: Id,
    pub access: Id,
    pub position: Option<Position>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub absent: bool,
}
pub struct Item {
    pub member: Member,
    pub bytes: Vec<u8>,
}
impl Item {
    pub fn blob(bytes: Vec<u8>, access: Id) -> Self {
        Self {
            member: Member {
                id: Id::blob(&bytes),
                access,
                position: None,
                absent: false,
            },
            bytes,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub origins: BTreeSet<Id>,
    pub inventory: Id,
    pub count: u64,
    pub bootstrap: bool,
    pub source: String,
    pub parent: Option<Id>,
    pub ancestors: Vec<Id>,
    pub sequence: u64,
    pub tree: Id,
    pub delta: Vec<Member>,
    pub missing: u64,
    pub unresolved: BTreeSet<Id>,
    pub opaque: u64,
    pub restricted: bool,
}
impl Head {
    pub fn manifest(&self) -> Result<super::Manifest> {
        super::inventory::validate_parents(&self.origins)?;
        Ok(super::Manifest {
            source: self.source.clone(),
            parents: self.origins.clone(),
            inventory: self.inventory,
            count: self.count,
            custody: Id::blob(&serde_json::to_vec(self)?),
        })
    }
}

#[derive(Serialize)]
pub struct Admission {
    pub head: Id,
    pub sequence: u64,
    pub io: PageIo,
}

fn object(id: Id) -> String {
    format!("o/{id}")
}
fn required(id: Id) -> String {
    format!("d/{id}")
}
fn position(slot: &Position) -> String {
    format!("b/{}/{:016x}", slot.stream, slot.block)
}

fn last_block(tree: &mut Tree<'_>, head: &Head, stream: Id) -> Result<Option<(u64, Id)>> {
    let prefix = format!("b/{stream}/");
    let Some((key, id)) =
        tree.last_at_or_before(head.tree, &format!("{prefix}ffffffffffffffff"))?
    else {
        return Ok(None);
    };
    key.strip_prefix(&prefix)
        .map(|suffix| Ok((u64::from_str_radix(suffix, 16)?, id)))
        .transpose()
}

impl Archive {
    pub fn custody_head(&self, id: Id) -> Result<Head> {
        self.custody_head_if_present(id)?
            .context("unadmitted paged head")
    }

    pub(super) fn custody_head_if_present(&self, id: Id) -> Result<Option<Head>> {
        self.descriptor(id, true)
    }
    pub(super) fn descriptor(&self, id: Id, rebuilt: bool) -> Result<Option<Head>> {
        scalar::<Vec<u8>>(
            &self.db,
            "SELECT CASE WHEN length(data)<=?3 THEN data END
             FROM custody_heads WHERE id=?1 AND (NOT ?2 OR rebuilt)",
            params![id, rebuilt, MAX_DESCRIPTOR_BYTES as i64],
        )
        .optional()?
        .map(|data| {
            let h: Head = serde_json::from_slice(&data)?;
            h.manifest()?.verify(id)?;
            ensure!(
                h.sequence > 0
                    && (!h.bootstrap || !h.delta.is_empty())
                    && h.delta.len() <= MEMBERS
                    && h.delta.iter().all(|member| {
                        !member.access.is_record()
                            && (member.position.is_none()
                                || (!member.absent && !member.id.is_record()))
                    })
                    && h.unresolved.len() <= MEMBERS
                    && h.ancestors.len() == (u64::BITS - (h.sequence - 1).leading_zeros()) as usize
                    && h.parent == h.ancestors.first().copied()
                    && h.tree.blob_digest().is_some()
                    && h.ancestors.iter().all(|i| i.blob_digest().is_some())
                    && serde_json::to_vec(&h)? == data,
                "invalid custody descriptor"
            );
            Ok(h)
        })
        .transpose()
    }
    /// Private local branch tips for crash recovery. Historical parents stay addressable.
    pub fn custody_tips(&self, source: &str, after: Option<Id>, limit: usize) -> Result<Vec<Id>> {
        ensure!((1..=1024).contains(&limit), "invalid tip page size");
        let mut q = self.db.prepare(
            "SELECT head FROM custody_tips WHERE source=? AND head>? ORDER BY head LIMIT ?",
        )?;
        q.query_and_then(
            params![
                source,
                after.map(|v| v.to_string()).unwrap_or_default(),
                limit as i64
            ],
            |r| Ok(r.get(0)?),
        )?
        .collect()
    }
    fn jump(&self, id: Id, level: u32) -> Result<Option<Id>> {
        Ok(scalar(
            &self.db,
            "SELECT ancestor FROM custody_jumps WHERE head=? AND level=?",
            params![id, level],
        )
        .optional()?)
    }
    pub(super) fn custody_jumps(&self, mut ancestor: Option<Id>) -> Result<Vec<Id>> {
        let mut jumps = Vec::new();
        let mut level = 0;
        while let Some(a) = ancestor {
            jumps.push(a);
            ancestor = self.jump(a, level)?;
            level += 1;
        }
        Ok(jumps)
    }
    /// Independently authored children of the same parent each retain an addressable head.
    pub fn custody_append(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
    ) -> Result<Admission> {
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let admission = self.admit_batch(
            source,
            parent,
            items,
            &parent.into_iter().collect(),
            parent.is_none(),
        )?;
        self.register_local(&self.custody_head(admission.head)?.manifest()?, parent)?;
        tx.commit()?;
        Ok(admission)
    }

    pub(super) fn admit_batch(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
        origins: &BTreeSet<Id>,
        bootstrap_members: bool,
    ) -> Result<Admission> {
        ensure!(
            !source.is_empty()
                && source.len() <= 256
                && items.len() <= MEMBERS
                && (!items.is_empty() || !bootstrap_members),
            "invalid source or batch size"
        );
        let previous = parent.map(|id| self.custody_head(id)).transpose()?;
        ensure!(
            previous.as_ref().is_none_or(|h| h.source == source),
            "source changed within lineage"
        );
        let sequence = previous.as_ref().map_or(Ok(1), |h| {
            h.sequence.checked_add(1).context("sequence overflow")
        })?;
        let root = previous.as_ref().map(|h| h.tree);
        let mut missing = previous.as_ref().map_or(0, |h| h.missing);
        let mut unresolved = previous
            .as_ref()
            .map(|h| h.unresolved.clone())
            .unwrap_or_default();
        let mut opaque = previous.as_ref().map_or(0, |h| h.opaque);
        let mut restricted = previous.as_ref().is_some_and(|h| h.restricted);
        let mut tree = Tree::new(&self.db);
        let mut changes = BTreeMap::new();
        let mut previous_tails = BTreeMap::new();
        let mut added = BTreeSet::new();
        let mut references = BTreeSet::new();
        // The batch budget covers submitted bytes. Genesis derives its bootstrap locally.
        let total: usize = items.iter().map(|item| item.bytes.len()).sum();
        ensure!(items.len() == 1 || total <= BATCH_BYTES, "paged byte limit");
        let mut edges = 0_usize;
        let public = Id::blob(PUBLIC);
        let read_only = Id::blob(READ_ONLY);
        let bootstrap = if bootstrap_members {
            [PUBLIC, READ_ONLY, PROFILE]
                .into_iter()
                .map(|b| Item::blob(b.to_vec(), public))
                .collect()
        } else {
            Vec::new()
        };
        let keys = bootstrap
            .iter()
            .chain(items)
            .flat_map(|item| {
                let id = item.member.id;
                [object(id), required(id)]
                    .into_iter()
                    .chain(item.member.position.as_ref().map(position))
            })
            .collect();
        let known = tree.lookup_many(root, keys)?;
        for item in bootstrap.iter().chain(items) {
            let Member {
                id,
                access,
                position: slot,
                absent,
            } = item.member;
            if absent {
                ensure!(
                    item.bytes.is_empty() && slot.is_none(),
                    "absent member carries data"
                );
                let key = object(id);
                let access = absent_policy();
                if let Some(&old) = known.get(&key) {
                    ensure!(old == access, "conflicting access");
                    continue;
                }
                if let Some(old) = changes.insert(key, access) {
                    ensure!(old == access, "conflicting access");
                } else {
                    added.insert(id);
                    opaque += 1;
                    restricted = true;
                }
                continue;
            }
            let record = validate(id, &item.bytes, access)?;
            if let Some(ref slot) = slot {
                ensure!(
                    !id.is_record() && !item.bytes.is_empty() && item.bytes.len() <= BLOCK,
                    "invalid raw block"
                );
                references.insert(slot.stream);
                changes.insert(format!("r/{id}/{}", slot.stream), slot.stream);
                changes.insert(format!("f/{}/{id}", slot.stream), id);
                let key = position(slot);
                if let Some(&old) = known.get(&key)
                    && old != id
                {
                    let parent = previous.as_ref().context("missing stream parent")?;
                    ensure!(
                        last_block(&mut tree, parent, slot.stream)? == Some((slot.block, old)),
                        "only the final stream block can grow"
                    );
                    let (prefix, original_access) =
                        self.read_member(&mut tree, parent, old, "read")?;
                    ensure!(
                        access == original_access
                            && item.bytes.len() > prefix.len()
                            && item.bytes.starts_with(&prefix),
                        "stream extension must preserve the previous bytes and access"
                    );
                    previous_tails.insert(key.clone(), old);
                }
                if let Some(old) = changes.insert(key, id) {
                    ensure!(old == id, "conflicting raw block");
                }
            }
            let key = object(id);
            if let Some(old) = changes.insert(key.clone(), access) {
                ensure!(old == access, "conflicting access");
                continue;
            }
            if let Some(&old) = known.get(&key) {
                ensure!(old == access, "conflicting access");
                continue;
            }
            added.insert(id);
            restricted |= access != public && access != read_only;
            references.insert(access);
            if access != id {
                changes.insert(format!("r/{access}/{id}"), id);
                changes.insert(format!("f/{id}/{access}"), access);
            }
            if let Some(record) = record {
                // A proof page or an unresolved dependency can expose a relationship
                // even without the record bytes. Only the two built-in grants guarantee
                // universal reading before the policy itself has been admitted.
                let index_edges = (access == public || access == read_only)
                    && edges.saturating_add(record.edges.len()) <= MAX_INDEXED_EDGES;
                if index_edges {
                    edges += record.edges.len();
                    match Document::decode(&record) {
                        Ok(doc) if doc.kind == crate::profile::Kind::Notice => {
                            // Only exact endpoints have a complete index. Other notice forms keep
                            // negative statements open until a versioned evaluator handles them.
                            let endpoints: Vec<_> = doc
                                .inputs
                                .iter()
                                .filter(|l| {
                                    matches!(
                                        l.role.as_str(),
                                        "source-version" | "target" | "calibration"
                                    )
                                })
                                .collect();
                            if endpoints.is_empty() {
                                opaque += 1;
                            }
                            for link in &doc.inputs {
                                changes.insert(format!("c/{}/{id}", link.target), id);
                            }
                        }
                        Ok(doc) if doc.kind != crate::profile::Kind::Mapping => {}
                        _ => opaque += 1,
                    }
                    for dep in record.inputs() {
                        changes.insert(format!("r/{dep}/{id}"), id);
                        changes.insert(format!("f/{id}/{dep}"), dep);
                        references.insert(dep);
                    }
                } else {
                    opaque += 1;
                }
            }
            ensure!(
                insert(&self.db, id, &item.bytes, access)? == ObjectAvailability::Available,
                "payload withdrawn"
            );
        }
        for &id in &added {
            if known.contains_key(&required(id)) {
                unresolved.remove(&id);
                missing = missing.checked_sub(1).context("invalid coverage count")?;
            }
        }
        let keys = references
            .iter()
            .filter(|id| !added.contains(id))
            .flat_map(|&id| [object(id), required(id)])
            .collect();
        let known = tree.lookup_many(root, keys)?;
        for id in references {
            let key = required(id);
            if !added.contains(&id) && !known.contains_key(&object(id)) && !known.contains_key(&key)
            {
                missing += 1;
                if unresolved.len() < 64 {
                    unresolved.insert(id);
                }
            }
            changes.insert(key, id);
        }
        let members = added.iter().map(|id| (id.to_string(), *id)).collect();
        let inventory = tree.apply(previous.as_ref().map(|h| h.inventory), members)?;
        let count = previous.as_ref().map_or(0, |h| h.count) + added.len() as u64;
        let tree_root = tree.apply_replacing(root, changes, &previous_tails)?;
        let head = Head {
            inventory,
            count,
            origins: origins.clone(),
            bootstrap: bootstrap_members,
            source: source.into(),
            parent,
            ancestors: self.custody_jumps(parent)?,
            sequence,
            tree: tree_root,
            delta: items.iter().map(|i| i.member.clone()).collect(),
            missing,
            unresolved,
            opaque,
            restricted,
        };
        let bytes = serde_json::to_vec(&head)?;
        ensure!(
            bytes.len() <= MAX_DESCRIPTOR_BYTES,
            "oversized custody descriptor"
        );
        let manifest = head.manifest()?;
        let id = manifest.id()?;
        if self.db.execute(
            "INSERT INTO custody_heads VALUES(?,?,1)
             ON CONFLICT(id) DO UPDATE SET rebuilt=1 WHERE rebuilt=0",
            params![id, bytes],
        )? != 0
        {
            for (level, ancestor) in head.ancestors.iter().enumerate() {
                self.db
                    .prepare_cached("INSERT INTO custody_jumps VALUES(?,?,?)")?
                    .execute(params![id, level as i64, ancestor])?;
            }
        }
        Ok(Admission {
            head: id,
            sequence,
            io: tree.io,
        })
    }

    fn custody_raw(&self, id: Id) -> Result<(Vec<u8>, Id)> {
        self.raw(id)?.context("unavailable archive member")
    }
    fn read_member(
        &self,
        tree: &mut Tree<'_>,
        h: &Head,
        id: Id,
        purpose: &str,
    ) -> Result<(Vec<u8>, Id)> {
        let (bytes, access) = self.read_member_under(tree, h, h.tree, id, purpose)?;
        super::AccessUse::Purpose(purpose).check_sources(id, &bytes, |sources, budget| {
            super::InventoryReader::paged(self, h.manifest()?).derived_access(sources, budget, None)
        })?;
        Ok((bytes, access))
    }

    fn read_member_under(
        &self,
        tree: &mut Tree<'_>,
        inventory: &Head,
        policy_root: Id,
        id: Id,
        purpose: &str,
    ) -> Result<(Vec<u8>, Id)> {
        let access = tree
            .get(inventory.tree, &object(id))?
            .context("outside inventory")?;
        ensure!(
            tree.get(policy_root, &object(access))? == Some(Id::blob(PUBLIC)),
            "missing access descriptor"
        );
        let pin = inventory.manifest()?.id()?;
        ensure!(
            !self.omitted(pin, id)? && !self.omitted(pin, access)?,
            "withheld member"
        );
        self.check_access(access, |p| allows(p, purpose))?;
        let (data, actual) = self.custody_raw(id)?;
        ensure!(actual == access, "inconsistent custody descriptor");
        Ok((data, access))
    }
    /// Read permission and policy of the stream descriptor used for new measurement blocks.
    pub fn custody_stream_access(&self, head: Id, stream: Id) -> Result<Id> {
        self.with_read_view(|| {
            let h = self.custody_head(head)?;
            let mut tree = Tree::new(&self.db);
            let (_, access) = self.read_member(&mut tree, &h, stream, "read")?;
            Ok(access)
        })
    }
    /// Exclusive end offset of the last positioned block at this immutable head.
    pub fn custody_stream_end(&self, head: Id, stream: Id) -> Result<u64> {
        self.with_read_view(|| {
            let h = self.custody_head(head)?;
            let mut tree = Tree::new(&self.db);
            self.read_member(&mut tree, &h, stream, "read")?;
            let Some((block, id)) = last_block(&mut tree, &h, stream)? else {
                return Ok(0);
            };
            let (bytes, _) = self.read_member(&mut tree, &h, id, "read")?;
            block
                .checked_mul(BLOCK as u64)
                .and_then(|offset| offset.checked_add(bytes.len() as u64))
                .context("stream offset overflow")
        })
    }

    pub fn custody_resolve(&self, head: Id, id: Id, purpose: &str) -> Result<Vec<u8>> {
        Ok(self.custody_resolve_counted(head, id, purpose)?.0)
    }
    pub fn custody_resolve_counted(
        &self,
        head: Id,
        id: Id,
        purpose: &str,
    ) -> Result<(Vec<u8>, PageIo)> {
        self.with_read_view(|| {
            let mut tree = Tree::new(&self.db);
            let (bytes, _) = self.read_member(&mut tree, &self.custody_head(head)?, id, purpose)?;
            Ok((bytes, tree.io))
        })
    }
    pub fn custody_range(&self, head: Id, stream: Id, offset: u64, len: usize) -> Result<Vec<u8>> {
        ensure!(len <= BATCH_BYTES, "range exceeds read budget");
        let end = offset.checked_add(len as u64).context("range overflow")?;
        self.with_read_view(|| {
            let h = self.custody_head(head)?;
            let mut tree = Tree::new(&self.db);
            self.read_member(&mut tree, &h, stream, "read")?;
            let mut out = Vec::with_capacity(len);
            let mut cursor = offset;
            while cursor < end {
                let slot = Position {
                    stream,
                    block: cursor / BLOCK as u64,
                };
                let id = tree
                    .get(h.tree, &position(&slot))?
                    .context("unavailable raw block")?;
                let (data, _) = self.read_member(&mut tree, &h, id, "read")?;
                let start = (cursor % BLOCK as u64) as usize;
                let n = (BLOCK - start).min((end - cursor) as usize);
                out.extend_from_slice(
                    data.get(start..start + n)
                        .context("range outside stored block")?,
                );
                cursor += n as u64;
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests;
