//! Offline inventory packets and atomic import into a custody archive.
use super::{
    AccessUse, Archive, InventoryReader, Manifest, Snapshot, insert,
    inventory::{self, Pages, witness::Witnesses},
    validate,
};
use crate::wire::{Id, MAX_BYTES, Record};
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{BufReader, Read},
};

mod member;
mod page;
mod staging;
pub use page::{ExchangeCursorMismatch, ExchangeImportStatus, ExchangePage, ExchangeProgress};
mod stream;
pub use member::MemberProof;

#[cfg(feature = "cli")]
pub(crate) fn exchange_capabilities() -> serde_json::Value {
    use super::custody::{self, tree};
    serde_json::json!({
        "parents":inventory::MAX_MANIFEST_PARENTS,
        "manifest_bytes":Manifest::MAX_PACKET_BYTES,
        "tree":{"depth":tree::MAX_DEPTH,"fanout":tree::FANOUT,"node_bytes":tree::MAX_PAGE},
        "page":{"format":page::FORMAT,"members":page::PAGE_LIMIT,"bytes":page::WIRE_BYTES},
        "staging":{"entry_bytes":staging::ENTRY_BYTES,"checkpoint_bytes":staging::CHECKPOINT_BYTES,
            "indexed_edges":custody::MAX_INDEXED_EDGES},
        "member":{"version":member::PROOF_VERSION,"bytes":member::MAX_PROOF_BYTES,
            "packets_per_member":member::PACKETS_PER_MEMBER,"pages_per_member":member::PAGES_PER_MEMBER},
        "bundle_bytes":Bundle::MAX_FILE_BYTES,
        "stream":{"format":stream::FORMAT,"header_bytes":stream::MAX_HEADER,"row_bytes":stream::MAX_PACKET},
        "custody":{"block_bytes":custody::BLOCK,"members":custody::MEMBERS,"batch_bytes":custody::BATCH_BYTES,
            "frame_header_bytes":custody::FRAME_HEADER_BYTES},
    })
}

#[cfg(test)]
mod tests;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub id: Id,
    pub access: Id,
    pub hex: String,
}

impl Packet {
    fn new(id: Id, access: Id, bytes: &[u8]) -> Self {
        Self {
            id,
            access,
            hex: hex::encode(bytes),
        }
    }

    fn decode(&self, bytes: &mut Vec<u8>) -> Result<Option<Record>> {
        ensure!(self.hex.len() <= 2 * MAX_BYTES, "oversized packet");
        decode_packet_hex(&self.hex, bytes)?;
        validate(self.id, bytes, self.access)
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "WireBundle")]
pub struct Bundle {
    #[serde(default, skip_serializing_if = "Pages::is_empty")]
    pub(crate) pages: Pages,
    #[serde(serialize_with = "serialize_header")]
    pub snapshot: Snapshot,
    pub head: Id,
    pub packets: Vec<Packet>,
    #[serde(skip_serializing)]
    pub omitted: BTreeSet<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<Id>,
}
fn serialize_header<S: serde::Serializer>(
    s: &Snapshot,
    out: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.manifest.serialize(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBundle {
    snapshot: Manifest,
    head: Id,
    packets: Vec<Packet>,
    continuation: Option<Id>,
    #[serde(default)]
    pages: Pages,
}
impl TryFrom<WireBundle> for Bundle {
    type Error = anyhow::Error;
    fn try_from(input: WireBundle) -> Result<Self> {
        input.snapshot.verify(input.head)?;
        let snapshot = input.snapshot.witnessed(&input.pages)?;
        let packet_ids: BTreeSet<_> = input.packets.iter().map(|p| p.id).collect();
        let omitted = snapshot.objects.difference(&packet_ids).copied().collect();
        Ok(Self {
            pages: input.pages,
            snapshot,
            head: input.head,
            packets: input.packets,
            omitted,
            continuation: input.continuation,
        })
    }
}
impl Bundle {
    pub(crate) const MAX_FILE_BYTES: u64 = 256 << 20;

    fn verify_inventory(&self) -> Result<()> {
        self.snapshot
            .verify_head(self.head)
            .context("invalid bundle head")?;
        let objects = &self.snapshot.objects;
        ensure!(
            objects.len().checked_sub(self.omitted.len()) == Some(self.packets.len()),
            "inventory mismatch"
        );
        let expected = objects.difference(&self.omitted).copied();
        let packet_ids = self.packets.iter().map(|packet| packet.id);
        ensure!(expected.eq(packet_ids), "inventory mismatch");
        Ok(())
    }

    /// Decode one offline exchange packet within the import byte budget.
    pub fn read(reader: impl Read) -> Result<Self> {
        Self::read_bounded(reader, Self::MAX_FILE_BYTES)
    }

    fn read_bounded(reader: impl Read, limit: u64) -> Result<Self> {
        read_json(reader, limit, "exchange byte limit")
    }
}

// Read one sentinel byte past the budget so a prefix with trailing whitespace
// cannot be mistaken for an entire packet at the limit.
fn read_json<T: serde::de::DeserializeOwned>(
    reader: impl Read,
    limit: u64,
    reason: &'static str,
) -> Result<T> {
    let mut limited = reader.take(limit + 1);
    let parsed = serde_json::from_reader(BufReader::new(&mut limited));
    ensure!(limited.limit() > 0, reason);
    Ok(parsed?)
}

fn decode_packet_hex(encoded: &str, decoded: &mut Vec<u8>) -> Result<(), hex::FromHexError> {
    decoded.resize(encoded.len() / 2, 0);
    hex::decode_to_slice(encoded, decoded)
}

impl InventoryReader<'_> {
    /// Transfer never relies on a read-only point grant. Training also needs
    /// the complete evidence closure for the member being transferred.
    fn transfer_visited(&self, id: Id, purpose: &str) -> Option<(Vec<u8>, Id)> {
        if purpose == "train"
            && !self
                .explain(&[id], purpose, self.member_count(), super::EVIDENCE_DEPTH)
                .frontier
                .is_empty()
        {
            return None;
        }
        self.resolve_visited(id, false, AccessUse::Purpose(purpose))
            .ok()
    }
}

impl Archive {
    pub fn export(&self, s: &Snapshot, purpose: &str) -> Result<Bundle> {
        let packet = self.export_page(s, purpose, None, usize::MAX)?;
        ensure!(
            packet.continuation.is_none(),
            "exchange exceeds single-packet size; use paged export"
        );
        Ok(packet)
    }
    pub fn export_page(
        &self,
        s: &Snapshot,
        purpose: &str,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Bundle> {
        self.with_read_view(|| self.collect_page(s, purpose, after, limit))
    }

    fn collect_page(
        &self,
        s: &Snapshot,
        purpose: &str,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Bundle> {
        ensure!(limit > 0, "positive export page limit required");
        let (head, mut used) = {
            let manifest = s.bytes()?;
            let mut used = manifest.len() * 3 + 512;
            for page in s.pages.values() {
                used += serde_json::to_vec(page)?.len() + 96;
            }
            ensure!(
                used < 200 * 1024 * 1024,
                "inventory exceeds exchange size limit"
            );
            (Id::blob(&manifest), used)
        };
        let mut pages = s.pages.clone();
        let mut linked_bytes = 0;
        const MAX_BUNDLE: usize = 255 * 1024 * 1024;
        let mut last = None;
        let mut continuation = None;
        let mut examined = 0;
        let mut packets = Vec::new();
        let mut omitted = BTreeSet::new();
        let inventory = InventoryReader::materialized(self, s);
        for &id in &s.objects {
            if after.is_some_and(|a| id <= a) || continuation.is_some() {
                omitted.insert(id);
                continue;
            }
            let reserved = self.size(id)?.saturating_mul(2).saturating_add(512);
            if examined == limit || used.saturating_add(reserved) > 250 * 1024 * 1024 {
                continuation = Some(last.context("object exceeds available packet capacity")?);
                omitted.insert(id);
                continue;
            }
            last = Some(id);
            examined += 1;
            used += reserved;
            if let Some((bytes, access)) = inventory.transfer_visited(id, purpose) {
                self.collect_linked_pages(
                    id,
                    &bytes,
                    &mut pages,
                    &mut linked_bytes,
                    MAX_BUNDLE - used,
                )?;
                packets.push(Packet::new(id, access, &bytes));
            } else {
                omitted.insert(id);
            }
        }
        ensure!(
            used + linked_bytes <= MAX_BUNDLE,
            "exchange witnesses exceed JSON budget; use stream export"
        );
        Ok(Bundle {
            pages,
            head,
            snapshot: s.clone(),
            packets,
            omitted,
            continuation,
        })
    }
    fn collect_linked_pages(
        &self,
        id: Id,
        bytes: &[u8],
        pages: &mut Pages,
        used: &mut usize,
        limit: usize,
    ) -> Result<()> {
        self.linked_pages(id, bytes, |key, page| {
            if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(key) {
                *used += serde_json::to_vec(page)?.len() + 96;
                ensure!(
                    *used <= limit,
                    "exchange witnesses exceed JSON budget; use stream export"
                );
                slot.insert(page.clone());
            }
            Ok(())
        })
    }

    /// A missing linked horizon means replay is incomplete. Only start sending it
    /// after a complete bounded-memory walk of its inventory in this same view.
    fn linked_pages(
        &self,
        id: Id,
        bytes: &[u8],
        emit: impl FnMut(Id, &inventory::Page) -> Result<()>,
    ) -> Result<()> {
        if let Some(manifest) = Manifest::from_packet(id, bytes)
            && manifest.pages(&self.db, |_, _| Ok(()), |_| Ok(())).is_ok()
        {
            manifest.pages(&self.db, emit, |_| Ok(()))?;
        }
        Ok(())
    }

    pub fn import_trusted_bundle(&mut self, b: &Bundle) -> Result<Id> {
        b.verify_inventory()?;
        let tx = self.db.unchecked_transaction()?;
        let witnesses = Witnesses::begin(&tx)?;
        for (&id, page) in &b.pages {
            witnesses.install(id, page)?;
        }
        witnesses.walk(&b.snapshot.manifest)?;
        let mut bytes = Vec::new();
        for p in &b.packets {
            add_packet(&tx, p, &mut bytes)?;
            witnesses.link(p.id, &bytes)?;
        }
        witnesses.finish()?;
        self.register_snapshot(b.snapshot.manifest(), true)?;
        tx.commit()?;
        Ok(b.head)
    }
}

fn add_packet(db: &Connection, packet: &Packet, bytes: &mut Vec<u8>) -> Result<()> {
    packet.decode(bytes)?;
    insert(db, packet.id, bytes, packet.access)?;
    Ok(())
}
