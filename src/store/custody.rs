//! Authenticated archive admission, immutable laboratory lineages and indexed reads.
mod review;
pub(super) mod tree;
mod verify;
pub use review::{Federation, Review, ReviewOpenReason, ReviewOutcome};
pub use tree::PageIo;
pub use verify::{
    MAX_VERIFY_PAGE, MAX_VERIFY_REQUEST, VerificationPage, VerificationPosition, VerifiedMember,
};

use super::{
    Archive, ArchiveError::*, ArchiveLimits, NotVisible, ObjectAvailability, insert_bytes, validate,
};
use crate::prelude::*;
use crate::profile::{PROFILE, PUBLIC, PUBLIC_ID};
use rusqlite::{OptionalExtension, params};
use tree::Tree;

pub const BLOCK: usize = 256 * 1024;
pub(super) const MAX_INDEXED_EDGES: usize = 4096;
pub const MEMBERS: usize = 64;
pub const MAX_TIPS: usize = 1024;
// Includes the largest set of logical parents, jump pointers, unresolved
// references, positioned rows and an escaped source name.
pub(super) const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;

/// Absence never authenticates an eventual deposit under the old horizon.
pub(super) fn absent_policy() -> Id {
    Id::blob(b"naome-review-withheld")
}
pub const BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Local evidence for a descriptor, independent of the committed Head.
/// A point path or a physical predecessor alone carries no full inventory.
#[derive(Clone, Copy)]
pub(super) enum Descriptor {
    Header = -1,
    Inventory = 0,
    Rebuilt = 1,
}

json_object! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Position {
        pub stream: Id,
        pub block: u64,
    }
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
    /// Encode a record once for a bounded manifest or a direct batch.
    pub fn record(record: &crate::wire::Record) -> Self {
        let bytes = record.encode();
        Self::new(Id::record(&bytes), record.access, Some(bytes))
    }

    /// Validate a prepared delivery without changing the archive. Admission
    /// independently verifies every member inside its write transaction.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.member.absent, InvalidCustodyBatch);
        validate(self.member.id, &self.bytes, self.member.access)?;
        if self.member.position.is_some() {
            ensure!(
                !self.member.id.is_record() && !self.bytes.is_empty() && self.bytes.len() <= BLOCK,
                InvalidStreamBlock
            );
        }
        Ok(())
    }

    pub fn blob(bytes: Vec<u8>, access: Id) -> Self {
        Self::new(Id::blob(&bytes), access, Some(bytes))
    }

    /// Missing bytes and a present empty value have different commitments.
    pub(crate) fn new(id: Id, access: Id, bytes: Option<Vec<u8>>) -> Self {
        Self {
            member: Member {
                id,
                access,
                position: None,
                absent: bytes.is_none(),
            },
            bytes: bytes.unwrap_or_default(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub origins: IdSet,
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
    pub unresolved: IdSet,
    pub opaque: u64,
    pub restricted: bool,
}
impl Head {
    /// Even complete ancestry cannot establish disclosure of restricted members.
    pub(crate) fn limited(&self) -> bool {
        self.restricted || self.opaque != 0 || self.missing != 0 || !self.unresolved.is_empty()
    }

    pub fn manifest(&self) -> Result<super::Manifest> {
        Ok(self.commitment()?.0)
    }

    fn commitment(&self) -> Result<(super::Manifest, Vec<u8>)> {
        super::inventory::validate_parents(&self.origins)?;
        let bytes = serde_json::to_vec(self)?;
        let manifest = super::Manifest {
            source: self.source.clone(),
            parents: self.origins.clone(),
            inventory: self.inventory,
            count: self.count,
            custody: Id::blob(&bytes),
        };
        Ok((manifest, bytes))
    }
}

#[derive(Serialize)]
pub struct Admission {
    pub head: Id,
    pub sequence: u64,
    pub io: PageIo,
}

#[derive(Debug, Serialize)]
pub struct ImportBatchReport {
    pub batch: Id,
    pub head: Id,
    pub sequence: u64,
    pub submitted: usize,
    /// Unique members added by this attempt, excluding automatic bootstrap objects.
    pub added: u64,
    pub replayed: bool,
}

pub(super) fn object(id: Id) -> String {
    format!("o/{id}")
}
fn required(id: Id) -> String {
    format!("d/{id}")
}
fn position(slot: &Position) -> String {
    format!("b/{}/{:016x}", slot.stream, slot.block)
}
fn dependency(changes: &mut BTreeMap<String, Id>, references: &mut IdSet, from: Id, to: Id) {
    changes.insert(format!("r/{to}/{from}"), from);
    changes.insert(format!("f/{from}/{to}"), to);
    references.insert(to);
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

/// A reconstruction checks a predecessor's binding under the selected
/// head's permissions and budget. It grants no reads at that predecessor.
enum MemberRead<'a> {
    At(Id, &'a str),
    Rebuild(Id, &'a mut ArchiveLimits),
}

impl Archive {
    pub fn custody_head(&self, id: Id) -> Result<Head> {
        self.custody_head_if_present(id)?.context(UnknownSnapshot)
    }

    pub(super) fn custody_head_if_present(&self, id: Id) -> Result<Option<Head>> {
        self.descriptor(id, Descriptor::Rebuilt)
    }
    pub(super) fn descriptor(&self, id: Id, minimum: Descriptor) -> Result<Option<Head>> {
        Ok(self.descriptor_evidence(id, minimum)?.map(|(h, _)| h))
    }

    pub(super) fn descriptor_evidence(
        &self,
        id: Id,
        minimum: Descriptor,
    ) -> Result<Option<(Head, bool)>> {
        let row: Option<(Vec<u8>, bool)> = self
            .db
            .prepare_cached(
                "SELECT CASE WHEN length(data)<=?3 THEN data END,rebuilt=1
             FROM custody_heads WHERE id=?1 AND rebuilt BETWEEN ?2 AND 1",
            )?
            .query_row(
                params![id, minimum as i64, MAX_DESCRIPTOR_BYTES as i64],
                |r| r.try_into(),
            )
            .optional()?;
        row.map(|(stored, rebuilt)| {
            if let Some((pin, bytes, head)) = &*self.descriptor.borrow()
                && *pin == id
                && bytes == &stored
            {
                return Ok((head.clone(), rebuilt));
            }
            let data = super::packing::read_json(stored.clone(), MAX_DESCRIPTOR_BYTES)?;
            let h: Head = serde_json::from_slice(&data)?;
            let (manifest, canonical) = h.commitment()?;
            manifest.verify(id)?;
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
                    && canonical == data,
                "invalid custody descriptor"
            );
            self.descriptor.replace(Some((id, stored, h.clone())));
            Ok((h, rebuilt))
        })
        .transpose()
    }
    /// Private local branch tips for crash recovery. Historical parents stay addressable.
    pub fn custody_tips(&self, source: &str, after: Option<Id>, limit: usize) -> Result<Vec<Id>> {
        super::inventory::validate_source(source)?;
        ensure!((1..=MAX_TIPS).contains(&limit), InvalidTipLimit);
        self.candidates(
            "SELECT head FROM custody_tips WHERE source=? AND head>coalesce(?,zeroblob(0)) ORDER BY head LIMIT ?",
            params![
                source,
                after,
                limit as i64
            ],
        )
    }
    fn custody_jumps(&self, mut ancestor: Option<Id>) -> Result<Vec<Id>> {
        let mut query = self
            .db
            .prepare_cached("SELECT ancestor FROM custody_jumps WHERE head=? AND level=?")?;
        let mut jumps = Vec::new();
        while let Some(a) = ancestor {
            ancestor = query
                .query_row(params![a, jumps.len() as i64], |r| r.get(0))
                .optional()?;
            jumps.push(a);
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
        self.write_batch(|| self.custody_append_in(source, parent, items))
    }

    /// Admit a batch to a single local import lineage. Identical retries return
    /// the original result, even if later batches already advanced that lineage.
    pub fn custody_import_batch(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
    ) -> Result<ImportBatchReport> {
        self.write_batch(|| self.custody_import_batch_in(source, parent, items))
    }

    pub(crate) fn custody_import_batch_in(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
    ) -> Result<ImportBatchReport> {
        super::inventory::validate_source(source)?;
        ensure!(
            (1..=MEMBERS).contains(&items.len()) && items.iter().all(|i| !i.member.absent),
            InvalidCustodyBatch
        );
        if items.len() > 1 {
            let size = items
                .iter()
                .try_fold(0usize, |total, item| total.checked_add(item.bytes.len()));
            ensure!(
                size.is_some_and(|size| size <= BATCH_BYTES),
                CustodyBatchByteLimit
            );
        }
        let members: Vec<_> = items.iter().map(|item| &item.member).collect();
        let batch = Id::blob(&serde_json::to_vec(&(
            "custody-import-1",
            source,
            parent,
            &members,
        ))?);
        let saved: Option<Id> =
            self.lookup("SELECT head FROM custody_imports WHERE batch=?", [batch])?;
        let replayed = saved.is_some();
        let head = if let Some(head) = saved {
            // A retry still has to supply the bytes it claims to represent.
            for item in items {
                item.validate()?;
            }
            head
        } else {
            let tips = self.custody_tips(source, None, 2)?;
            ensure!(tips.as_slice() == parent.as_slice(), StaleImportParent);
            let head = self.custody_append_in(source, parent, items)?.head;
            self.db.execute(
                "INSERT INTO custody_imports VALUES(?,?)",
                params![batch, head],
            )?;
            head
        };
        let descriptor = self.custody_head(head)?;
        ensure!(
            descriptor.source == source
                && descriptor.parent == parent
                && descriptor.delta.iter().eq(members),
            ArchiveReadFailed
        );
        let before = parent
            .map(|id| self.custody_head(id).map(|h| h.count))
            .transpose()?
            .unwrap_or(0);
        // Genesis supplies the two built-in descriptors separately from
        // the caller's objects.
        let added = descriptor
            .count
            .checked_sub(if parent.is_some() { before } else { 2 })
            .context(ArchiveReadFailed)?;
        Ok(ImportBatchReport {
            batch,
            head,
            sequence: descriptor.sequence,
            submitted: items.len(),
            added: if replayed { 0 } else { added },
            replayed,
        })
    }

    pub(crate) fn custody_append_in(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
    ) -> Result<Admission> {
        debug_assert!(!self.db.is_autocommit());
        let admission = self.admit_batch(
            source,
            parent,
            items,
            &parent.into_iter().collect(),
            parent.is_none(),
            None,
        )?;
        self.register_local(
            admission.head,
            parent,
            parent.is_none() && items.iter().all(|item| !item.member.absent),
        )?;
        // A local append supplies its own batch at the exact child pin.
        // Neither the parent's omissions nor other inherited gaps are filled.
        if self.has_omissions(admission.head)? {
            for item in items.iter().filter(|item| !item.member.absent) {
                self.mark_supplied(admission.head, item.member.id)?;
            }
        }
        Ok(admission)
    }

    pub(super) fn admit_batch(
        &self,
        source: &str,
        parent: Option<Id>,
        items: &[Item],
        origins: &IdSet,
        bootstrap_members: bool,
        mut replay: Option<(Id, &mut ArchiveLimits)>,
    ) -> Result<Admission> {
        super::inventory::validate_source(source)?;
        ensure!(
            items.len() <= MEMBERS && (!items.is_empty() || !bootstrap_members),
            InvalidCustodyBatch
        );
        let previous = parent.map(|id| self.custody_head(id)).transpose()?;
        ensure!(
            previous.as_ref().is_none_or(|h| h.source == source),
            CustodySourceMismatch
        );
        let sequence = previous.as_ref().map_or(Ok(1), |h| {
            h.sequence.checked_add(1).context("sequence overflow")
        })?;
        let root = previous.as_ref().map(|h| h.tree);
        let (mut missing, mut unresolved, mut opaque, mut restricted) = previous
            .as_ref()
            .map(|h| (h.missing, h.unresolved.clone(), h.opaque, h.restricted))
            .unwrap_or_default();
        let mut tree = Tree::new(&self.db);
        let mut changes = BTreeMap::new();
        let mut previous_tails = BTreeMap::new();
        let mut added = BTreeSet::new();
        let mut references = BTreeSet::new();
        // The batch budget covers submitted bytes. Genesis derives its bootstrap locally.
        let total: usize = items.iter().map(|item| item.bytes.len()).sum();
        ensure!(
            items.len() == 1 || total <= BATCH_BYTES,
            CustodyBatchByteLimit
        );
        let mut edges = 0_usize;
        let public = *PUBLIC_ID;
        let bootstrap =
            bootstrap_members.then(|| [PUBLIC, PROFILE].map(|b| Item::blob(b.to_vec(), public)));
        let batch = bootstrap.iter().flatten().chain(items);
        let keys = batch
            .clone()
            .flat_map(|item| {
                let id = item.member.id;
                [object(id), required(id)]
                    .into_iter()
                    .chain(item.member.position.as_ref().map(position))
            })
            .collect();
        let known = tree.lookup_many(root, keys)?;
        for item in batch {
            let Member {
                id,
                access,
                position: slot,
                absent,
            } = item.member;
            let (access, record) = if absent {
                ensure!(item.bytes.is_empty() && slot.is_none(), InvalidCustodyBatch);
                (absent_policy(), None)
            } else {
                (access, validate(id, &item.bytes, access)?)
            };
            if let Some(ref slot) = slot {
                ensure!(
                    !id.is_record() && !item.bytes.is_empty() && item.bytes.len() <= BLOCK,
                    InvalidStreamBlock
                );
                references.insert(slot.stream);
                dependency(&mut changes, &mut references, slot.stream, id);
                let key = position(slot);
                if let Some(&old) = known.get(&key)
                    && old != id
                {
                    let (prior, pin) = previous
                        .as_ref()
                        .zip(parent)
                        .context("missing stream parent")?;
                    ensure!(
                        last_block(&mut tree, prior, slot.stream)? == Some((slot.block, old)),
                        StreamConflict
                    );
                    let scope = match &mut replay {
                        Some((selected, limits)) => MemberRead::Rebuild(*selected, limits),
                        None => MemberRead::At(pin, "read"),
                    };
                    let (prefix, original_access) =
                        self.read_member(&mut tree, prior, old, scope)?;
                    ensure!(
                        access == original_access
                            && item.bytes.len() > prefix.len()
                            && item.bytes.starts_with(&prefix),
                        StreamConflict
                    );
                    previous_tails.insert(key.clone(), old);
                }
                if let Some(old) = changes.insert(key, id) {
                    ensure!(old == id, StreamConflict);
                }
            }
            let key = object(id);
            let mut prior = known.get(&key).copied();
            // Repeated absences leave even the existing page path untouched.
            if !absent || prior.is_none() {
                prior = changes.insert(key, access).or(prior);
            }
            if let Some(old) = prior {
                ensure!(old == access, ObjectConflict);
                continue;
            }
            added.insert(id);
            if absent {
                opaque += 1;
                restricted = true;
                continue;
            }
            restricted |= access != public;
            if access == id {
                references.insert(access);
            } else {
                dependency(&mut changes, &mut references, id, access);
            }
            if let Some(record) = record {
                // A proof page or an unresolved dependency can expose a relationship
                // even without the record bytes. Only the public grant guarantees
                // universal reading before the policy itself has been admitted.
                let index_edges = access == public
                    && edges.saturating_add(record.edges.len()) <= MAX_INDEXED_EDGES;
                if index_edges {
                    edges += record.edges.len();
                    match Document::decode(&record) {
                        Ok(doc) if doc.kind == crate::profile::Kind::Notice => {
                            // Only exact endpoints have a complete index. Other notice forms keep
                            // negative statements open until a versioned evaluator handles them.
                            if !doc
                                .inputs
                                .iter()
                                .any(|e| crate::profile::notice_endpoint(&e.role))
                            {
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
                        dependency(&mut changes, &mut references, id, dep);
                    }
                } else {
                    opaque += 1;
                }
            }
            ensure!(
                insert_bytes(&self.db, id, &item.bytes, access, false)?
                    == ObjectAvailability::Available,
                NotVisible("payload withdrawn")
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
                if unresolved.len() < MEMBERS {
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
        Ok(Admission {
            head: self.keep_descriptor(&head, Descriptor::Rebuilt)?,
            sequence,
            io: tree.io,
        })
    }

    /// Redelivery may strengthen a header to a checked inventory or a full
    /// reconstruction. Only the reconstruction installs the ancestor index.
    pub(super) fn keep_descriptor(&self, head: &Head, evidence: Descriptor) -> Result<Id> {
        let (manifest, bytes) = head.commitment()?;
        ensure!(
            bytes.len() <= MAX_DESCRIPTOR_BYTES,
            "oversized custody descriptor"
        );
        let id = manifest.id()?;
        let changed = self
            .db
            .prepare_cached(
                "INSERT INTO custody_heads VALUES(?,?,?)
                 ON CONFLICT(id) DO UPDATE SET rebuilt=excluded.rebuilt
                 WHERE rebuilt < excluded.rebuilt",
            )?
            .execute(params![id, super::packing::json(bytes), evidence as i64])?;
        if changed != 0 && matches!(evidence, Descriptor::Rebuilt) {
            for (level, ancestor) in head.ancestors.iter().enumerate() {
                self.db
                    .prepare_cached("INSERT INTO custody_jumps VALUES(?,?,?)")?
                    .execute(params![id, level as i64, ancestor])?;
            }
        }
        Ok(id)
    }

    fn read_member(
        &self,
        tree: &mut Tree<'_>,
        h: &Head,
        id: Id,
        scope: MemberRead<'_>,
    ) -> Result<(Vec<u8>, Id)> {
        let access = tree
            .get(h.tree, &object(id))?
            .context(NotVisible("outside inventory"))?;
        let (pin, purpose) = match scope {
            MemberRead::At(pin, purpose) => (pin, purpose),
            MemberRead::Rebuild(selected, limits) => {
                limits.charge(self.size(access)?)?;
                limits.charge(self.size(id)?)?;
                (selected, "read")
            }
        };
        ensure!(!self.omitted(pin, id)?, NotVisible("withheld member"));
        for grant in super::grant_chain(access) {
            ensure!(
                tree.get(h.tree, &object(grant))? == Some(*PUBLIC_ID)
                    && !self.omitted(pin, grant)?,
                NotVisible("missing access descriptor")
            );
        }
        self.check_access(access, purpose)?;
        let (bytes, actual) = self
            .raw(id)?
            .context(NotVisible("unavailable archive member"))?;
        ensure!(actual == access, "inconsistent custody descriptor");
        super::AccessUse::Purpose(purpose).check_derivative(id, &bytes)?;
        Ok((bytes, access))
    }
    fn with_stream<T>(
        &self,
        head: Id,
        stream: Id,
        read: impl FnOnce(&Head, &mut Tree<'_>, Id) -> Result<T>,
    ) -> Result<T> {
        self.with_read_view(|| {
            let h = self.custody_head(head)?;
            let mut tree = Tree::new(&self.db);
            let (_, access) =
                self.read_member(&mut tree, &h, stream, MemberRead::At(head, "read"))?;
            read(&h, &mut tree, access)
        })
    }
    /// Read permission and policy of the stream descriptor used for new measurement blocks.
    pub fn custody_stream_access(&self, head: Id, stream: Id) -> Result<Id> {
        self.with_stream(head, stream, |_, _, access| Ok(access))
    }
    /// Exclusive end offset of the last positioned block at this immutable head.
    pub fn custody_stream_end(&self, head: Id, stream: Id) -> Result<u64> {
        Ok(self.stream_tail(head, stream)?.1)
    }

    /// The access policy, end and any partial block must come from the same view.
    pub(crate) fn stream_tail(&self, head: Id, stream: Id) -> Result<(Id, u64, Vec<u8>)> {
        self.with_stream(head, stream, |h, tree, access| {
            let Some((block, id)) = last_block(tree, h, stream)? else {
                return Ok((access, 0, vec![]));
            };
            let (mut bytes, _) = self.read_member(tree, h, id, MemberRead::At(head, "read"))?;
            ensure!((1..=BLOCK).contains(&bytes.len()), InvalidStreamBlock);
            let end = block
                .checked_mul(BLOCK as u64)
                .and_then(|offset| offset.checked_add(bytes.len() as u64))
                .context("stream offset overflow")?;
            if bytes.len() == BLOCK {
                bytes.clear();
            }
            Ok((access, end, bytes))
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
            let header = self.custody_head(head)?;
            let (bytes, _) =
                self.read_member(&mut tree, &header, id, MemberRead::At(head, purpose))?;
            Ok((bytes, tree.io))
        })
    }
    pub fn custody_range(&self, head: Id, stream: Id, offset: u64, len: usize) -> Result<Vec<u8>> {
        ensure!(len <= BATCH_BYTES, StreamRangeLimit);
        let end = offset.checked_add(len as u64).context(InvalidStreamRange)?;
        self.with_stream(head, stream, |h, tree, _| {
            let mut out = Vec::with_capacity(len);
            let mut cursor = offset;
            while cursor < end {
                let slot = Position {
                    stream,
                    block: cursor / BLOCK as u64,
                };
                let id = tree
                    .get(h.tree, &position(&slot))?
                    .context(NotVisible("unavailable raw block"))?;
                let (data, _) = self.read_member(tree, h, id, MemberRead::At(head, "read"))?;
                let start = (cursor % BLOCK as u64) as usize;
                let n = (BLOCK - start).min((end - cursor) as usize);
                out.extend_from_slice(data.get(start..start + n).context(InvalidStreamRange)?);
                cursor += n as u64;
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests;
