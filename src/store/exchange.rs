//! Offline inventory packets and atomic import into a custody archive.
use super::{
    Archive, Manifest, Snapshot, insert,
    inventory::{self, Pages, witness::Witnesses},
    snapshot::save_imported_head,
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
        let mut snapshot = Snapshot::header(input.snapshot);
        snapshot.hydrate(&input.pages)?;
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
        let mut limited = reader.take(limit + 1);
        let bundle = serde_json::from_reader(BufReader::new(&mut limited));
        // The parser checks through EOF, including trailing whitespace. Reading
        // the sentinel byte distinguishes a valid file at the limit from a prefix.
        ensure!(limited.limit() > 0, "exchange byte limit");
        Ok(bundle?)
    }
}

fn decode_packet_hex(encoded: &str, decoded: &mut Vec<u8>) -> Result<(), hex::FromHexError> {
    const NIBBLES: [u8; 256] = {
        let mut values = [u8::MAX; 256];
        let lower = b"0123456789abcdef";
        let upper = b"0123456789ABCDEF";
        let mut n = 0;
        while n < lower.len() {
            values[lower[n] as usize] = n as u8;
            values[upper[n] as usize] = n as u8;
            n += 1;
        }
        values
    };

    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(hex::FromHexError::OddLength);
    }

    // Accumulate invalid-nibble sentinels while decoding. Only malformed input
    // needs a second pass to recover the precise error and byte offset.
    let mut nibbles = 0;
    decoded.clear();
    decoded.extend(pairs.iter().map(|&[high, low]| {
        let high = NIBBLES[high as usize];
        let low = NIBBLES[low as usize];
        nibbles |= high | low;
        (high << 4) | low
    }));
    if nibbles > 0x0f {
        hex::decode_to_slice(encoded, decoded)?;
    }
    Ok(())
}

impl Archive {
    fn packet(&self, s: &Snapshot, id: Id, purpose: &str) -> Result<Packet> {
        let (bytes, access) =
            self.resolve_with(s, id, false, crate::store::AccessUse::Purpose(purpose))?;
        Ok(Packet {
            id,
            access,
            hex: hex::encode(bytes),
        })
    }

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
        let mut last = None;
        let mut continuation = None;
        let mut examined = 0;
        let mut packets = Vec::new();
        let mut omitted = BTreeSet::new();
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
            if let Some(packet) = self.exchange_packet(s, id, purpose) {
                packets.push(packet);
            } else {
                omitted.insert(id);
            }
        }
        let mut pages = s.pages.clone();
        for p in &packets {
            self.collect_linked_pages(p, &mut pages, &mut used, 255 * 1024 * 1024)?;
        }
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
        packet: &Packet,
        pages: &mut Pages,
        used: &mut usize,
        limit: usize,
    ) -> Result<()> {
        if packet.id.is_record() {
            return Ok(());
        }
        // Snapshot commitments are small. Larger scientific payloads have no witness sidecar.
        if packet.hex.len() > 65536 {
            return Ok(());
        }
        let Some(manifest) = Manifest::from_packet(packet.id, &hex::decode(&packet.hex)?) else {
            return Ok(());
        };
        let mut tree = super::custody::tree::Tree::new(&self.db);
        if manifest.walk(|id| tree.read(id), |_| Ok(())).is_ok() {
            manifest.walk(
                |id| {
                    let p = tree.read(id)?;
                    if let std::collections::btree_map::Entry::Vacant(slot) = pages.entry(id) {
                        *used += serde_json::to_vec(&p)?.len() + 96;
                        ensure!(
                            *used <= limit,
                            "exchange witnesses exceed JSON budget; use stream export"
                        );
                        slot.insert(p.clone());
                    }
                    Ok(p)
                },
                |_| Ok(()),
            )?;
        }
        Ok(())
    }
    fn exchange_packet(&self, s: &Snapshot, id: Id, purpose: &str) -> Option<Packet> {
        if purpose == "train"
            && !self
                .explain(s, &[id], purpose, s.objects.len(), 48)
                .frontier
                .is_empty()
        {
            return None;
        }
        self.packet(s, id, purpose).ok()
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
        save_imported_head(&tx, b.head, &b.snapshot)?;
        tx.commit()?;
        Ok(b.head)
    }
}

fn add_packet(db: &Connection, packet: &Packet, bytes: &mut Vec<u8>) -> Result<()> {
    packet.decode(bytes)?;
    insert(db, packet.id, bytes, packet.access)?;
    Ok(())
}
