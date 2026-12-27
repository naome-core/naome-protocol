//! The streaming exchange carries the exact inventory once, followed by
//! ordered packets and a mandatory null terminator. Missing packets are
//! withheld objects, as in the original exchange format.
use super::{Archive, Packet, Snapshot, add_packet, inventory};
use crate::{
    store::InventoryReader,
    wire::{Id, MAX_BYTES},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};

pub(super) const FORMAT: &str = "naome-archive-stream";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness<P> {
    page: Id,
    data: P,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum StreamRow {
    Witness(Witness<inventory::Page>),
    Packet(Packet),
    End(()),
}
pub(super) const MAX_HEADER: usize = 32 * 1024;
pub(super) const MAX_PACKET: usize = 2 * MAX_BYTES + 512;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<S> {
    format: String,
    head: Id,
    snapshot: S,
}

impl Archive {
    /// Write a snapshot once and emit its permitted packets incrementally.
    pub fn export_stream(
        &self,
        snapshot: &Snapshot,
        purpose: &str,
        mut output: impl Write,
    ) -> Result<usize> {
        self.write_stream(
            InventoryReader::materialized(self, snapshot),
            purpose,
            &mut output,
        )
    }
    /// Ordinary read disclosure visits bounded inventory paths. Training additionally checks
    /// the selected scientific evidence closure for each candidate.
    pub fn export_stream_head(
        &self,
        head: Id,
        purpose: &str,
        output: &mut dyn Write,
    ) -> Result<usize> {
        if purpose == "train" {
            return self.export_stream(&self.head(head)?, purpose, output);
        }
        self.write_stream(self.inventory_reader(head)?, purpose, output)
    }
    fn write_stream(
        &self,
        inventory: InventoryReader<'_>,
        purpose: &str,
        output: &mut dyn Write,
    ) -> Result<usize> {
        let manifest = inventory.manifest();
        self.with_read_view(|| {
            serde_json::to_writer(
                &mut *output,
                &Header {
                    format: FORMAT.to_owned(),
                    head: manifest.id()?,
                    snapshot: manifest,
                },
            )?;
            output.write_all(b"\n")?;
            let output = std::cell::RefCell::new(output);
            let mut count = 0;
            let emit = |page, data: &inventory::Page| -> Result<()> {
                let mut writer = output.borrow_mut();
                serde_json::to_writer(&mut **writer, &Witness { page, data })?;
                Ok(writer.write_all(b"\n")?)
            };
            manifest.pages(&self.db, emit, |id| {
                let Some((bytes, access)) = inventory.transfer_visited(id, purpose) else {
                    return Ok(());
                };
                self.linked_pages(id, &bytes, emit)?;
                let mut writer = output.borrow_mut();
                serde_json::to_writer(&mut **writer, &Packet::new(id, access, &bytes))?;
                writer.write_all(b"\n")?;
                count += 1;
                Ok(())
            })?;
            output.into_inner().write_all(b"null\n")?;
            Ok(count)
        })
    }
    /// Verify a stream incrementally and commit the entire inventory atomically.
    pub fn import_trusted_stream(&mut self, input: impl BufRead) -> Result<Id> {
        self.import_trusted_stream_with_limit(input, 256 * 1024 * 1024)
    }

    /// Limit all incoming wire bytes, including witnesses, before committing any part.
    pub fn import_trusted_stream_with_limit(
        &mut self,
        input: impl BufRead,
        max_bytes: u64,
    ) -> Result<Id> {
        let mut input = input.take(max_bytes);
        let mut line = Vec::new();
        read_line(&mut input, &mut line, MAX_HEADER)?;
        let header: Header<super::Manifest> = serde_json::from_slice(&line)?;
        ensure!(
            header.format == FORMAT,
            "unsupported exchange stream format"
        );
        ensure!(header.snapshot.id()? == header.head, "invalid bundle head");
        // Retain the allocation for the most recent packet, never the stream.
        let mut bytes = Vec::new();
        let mut previous = None;
        let tx = self.db.unchecked_transaction()?;
        let witnesses = super::Witnesses::begin(&tx)?;
        let mut inventory = super::super::custody::tree::Tree::new(&tx);
        loop {
            read_line(&mut input, &mut line, MAX_PACKET)?;
            let packet = match serde_json::from_slice::<StreamRow>(&line)? {
                StreamRow::End(()) => break,
                StreamRow::Packet(p) => p,
                StreamRow::Witness(w) => {
                    witnesses.install(w.page, &w.data)?;
                    continue;
                }
            };
            ensure!(
                previous.is_none_or(|id| id < packet.id)
                    && inventory.get(header.snapshot.inventory, &packet.id.to_string())?
                        == Some(packet.id),
                "unordered, duplicate or unexpected exchange packet"
            );
            add_packet(&tx, &packet, &mut bytes)?;
            witnesses.link(packet.id, &bytes)?;
            previous = Some(packet.id);
        }
        ensure!(
            input.fill_buf()?.is_empty(),
            "trailing data in exchange stream"
        );
        ensure!(
            input.into_inner().fill_buf()?.is_empty(),
            "stream exceeds receiver byte limit"
        );
        header.snapshot.verify(header.head)?;
        witnesses.walk(&header.snapshot)?;
        witnesses.finish()?;
        self.register_snapshot(&header.snapshot, true)?;
        tx.commit()?;
        Ok(header.head)
    }
}

fn read_line(input: &mut impl BufRead, line: &mut Vec<u8>, limit: usize) -> Result<()> {
    line.clear();
    input.take((limit + 1) as u64).read_until(b'\n', line)?;
    ensure!(
        line.len() <= limit && line.last() == Some(&b'\n'),
        "missing, truncated or oversized exchange stream line"
    );
    Ok(())
}
