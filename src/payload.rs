use crate::{
    profile::{Document, Kind, PUBLIC, allows, link, qualified_link},
    store::{AccessUse, Archive, ArchiveError, InventoryReader, ObjectAvailability, Snapshot},
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    io::{Read, Write},
};

/// Maximum number of ordered chunks in a newly captured descriptor.
pub const MAX_CAPTURE_CHUNKS: usize = 16_384;

failures! {
    #[derive(thiserror::Error, Debug, Serialize)]
    #[serde(tag = "code", rename_all = "snake_case")]
    pub enum CaptureFailure {
        #[failure(IncreaseChunkSize, "chunk manifest limit, use larger chunks")]
        ChunkLimit { maximum_chunks: usize },
        #[failure(ObtainIndependentAccess, "payload contains a locally withdrawn chunk {input}")]
        WithdrawnChunk { input: Id },
    }
}

pub(crate) const ORDERED_CHUNKS_SCOPE: &str = "ordered-chunks";
pub(crate) const CAPTURED_EVIDENCE_SCOPE: &str = "captured-evidence";

/// Compare the media type independently of spelling and parameters. The exact
/// declared representation remains part of the descriptor's identity.
pub(crate) fn media_type(value: &str) -> Cow<'_, str> {
    let value = value.split(';').next().unwrap_or_default().trim();
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

pub(crate) fn json_media_type(media: &str) -> bool {
    media == "application/json" || media.ends_with("+json")
}

/// Distinguish incomplete materialization from a malformed or inconsistent payload.
#[derive(thiserror::Error, Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadCheckOutcome {
    #[error("payload budget exhausted")]
    BudgetExhausted,
    #[error("payload digest or length disagrees")]
    IntegrityMismatch,
    #[error("invalid ordered-chunk descriptor")]
    InvalidDescriptor,
    #[error("payload input unavailable")]
    InputUnavailable,
}

pub(crate) fn input_error(error: anyhow::Error) -> anyhow::Error {
    let outcome = if error.is::<crate::wire::IdentityMismatch>() {
        PayloadCheckOutcome::IntegrityMismatch
    } else {
        PayloadCheckOutcome::InputUnavailable
    };
    error.context(outcome)
}

/// Retry information for file recovery, kept out of signed execution reports.
#[cfg(feature = "cli")]
#[derive(thiserror::Error, Debug)]
pub(crate) enum RecoveryDetail {
    #[error("reading payload input {0}")]
    Input(Id),
    #[error("payload requires {0} bytes")]
    RequiredBytes(u64),
}

pub struct CaptureContext<'a> {
    pub target: Id,
    pub note: Option<&'a str>,
    pub access: Option<Id>,
}

#[derive(Serialize)]
pub struct LinkedCapture {
    pub descriptor: Id,
    pub occurrence: Id,
}

/// Fill a fixed-size logical block across interrupted or short underlying reads.
pub(crate) fn read_block(source: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut count = 0;
    while count < buffer.len() {
        match source.read(&mut buffer[count..]) {
            Ok(0) => break,
            Ok(n) => count += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(count)
}

impl Archive {
    /// Stream an exact payload into an ordered chunk descriptor. A failed import rolls back every new object.
    pub fn capture(
        &self,
        source: impl Read,
        media: &str,
        chunk_size: usize,
        access: Id,
    ) -> Result<Id> {
        self.deferred_batch(|| self.capture_payload(source, media, chunk_size, access))
    }

    /// Capture bytes and record their use in local research in the same transaction.
    pub fn capture_for(
        &self,
        source: impl Read,
        media: &str,
        chunk_size: usize,
        context: CaptureContext<'_>,
    ) -> Result<LinkedCapture> {
        self.write_batch(|| {
            let mut target_access = Id::blob(PUBLIC);
            let document = Archive::read_with(context.target, |id| {
                let (bytes, acl) = self.raw(id)?.context(ArchiveError::UnavailableInput)?;
                self.check_access(acl, |policy| allows(policy, "read"))?;
                if id == context.target {
                    target_access = acl;
                }
                Ok(bytes)
            })?;
            ensure!(
                matches!(
                    document.kind,
                    Kind::Question | Kind::Plan | Kind::Occurrence | Kind::Derivation
                ),
                ArchiveError::InvalidCaptureContext
            );
            let access = context.access.unwrap_or(target_access);
            let public = Id::blob(PUBLIC);
            let occurrence_access = if target_access == public {
                access
            } else {
                ensure!(
                    access == public || access == target_access,
                    ArchiveError::CaptureAccessConflict
                );
                target_access
            };
            self.check_access(access, |policy| allows(policy, "read"))?;
            let descriptor = self.capture_payload(source, media, chunk_size, access)?;
            let fields = match context.note {
                Some(note) => json!({"note":note}),
                None => json!({}),
            };
            let occurrence = self.document(
                &Document::new(
                    Kind::Occurrence,
                    &document.subject,
                    CAPTURED_EVIDENCE_SCOPE,
                    fields,
                    vec![link("context", context.target), link("payload", descriptor)],
                )?,
                occurrence_access,
            )?;
            Ok(LinkedCapture {
                descriptor,
                occurrence,
            })
        })
    }

    fn capture_payload(
        &self,
        mut source: impl Read,
        media: &str,
        chunk_size: usize,
        access: Id,
    ) -> Result<Id> {
        ensure!(
            !media.is_empty() && (1..=MAX_BYTES).contains(&chunk_size),
            ArchiveError::InvalidCapture
        );
        let mut buf = vec![0; chunk_size];
        let mut digest = Sha256::new();
        let mut offset = 0u64;
        let mut chunks = Vec::new();
        loop {
            let count = read_block(&mut source, &mut buf)?;
            if count == 0 {
                break;
            }
            ensure!(
                chunks.len() < MAX_CAPTURE_CHUNKS,
                CaptureFailure::ChunkLimit {
                    maximum_chunks: MAX_CAPTURE_CHUNKS
                }
            );
            let chunk = &buf[..count];
            let crate::store::BlobDeposit { id, availability } = self.blob(chunk, access)?;
            ensure!(
                availability == ObjectAvailability::Available,
                CaptureFailure::WithdrawnChunk { input: id }
            );
            digest.update(chunk);
            chunks.push(qualified_link("chunk", offset.to_string(), id));
            offset = offset
                .checked_add(count as u64)
                .context("payload length overflow")?;
            if count < chunk_size {
                break;
            }
        }
        let d = Document::new(
            Kind::Descriptor,
            media,
            ORDERED_CHUNKS_SCOPE,
            json!({"algorithm":"SHA-256","sha256":hex::encode(digest.finalize()),"length":offset,"media":media}),
            chunks,
        )?;
        self.document(&d, access)
    }
    fn payload_descriptor(
        id: Id,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<Document> {
        Archive::read_with(id, |input| resolve(input).map_err(input_error)).map_err(|error| {
            if error.is::<PayloadCheckOutcome>() {
                error
            } else {
                error.context(PayloadCheckOutcome::InvalidDescriptor)
            }
        })
    }

    /// Write into an unpublished staging destination. Success certifies the complete sequence.
    pub fn materialize(
        &self,
        s: &Snapshot,
        id: Id,
        purpose: &str,
        budget: u64,
        output: impl Write,
    ) -> Result<u64> {
        let inventory = InventoryReader::materialized(self, s);
        let usage = AccessUse::Purpose(purpose);
        let descriptor = self.with_read_view(|| {
            Self::payload_descriptor(id, |input| {
                inventory.resolve_with(input, usage).map(|p| p.0)
            })
        })?;
        descriptor.materialize(budget, output, inventory.chunk_reader(usage))
    }

    #[cfg(feature = "cli")]
    pub(crate) fn materialize_at(
        &self,
        head: Id,
        id: Id,
        budget: u64,
        output: impl Write,
    ) -> Result<u64> {
        let (inventory, descriptor) = self.with_read_view(|| {
            let inventory = self.inventory_reader(head)?;
            let descriptor = Self::payload_descriptor(id, |input| {
                inventory
                    .resolve(input)
                    .map(|p| p.0)
                    .context(RecoveryDetail::Input(input))
            })?;
            Ok((inventory, descriptor))
        })?;
        // Output I/O can take arbitrarily long. Release each read view before writing.
        let read = inventory.chunk_reader(AccessUse::Purpose("read"));
        descriptor
            .materialize(budget, output, |chunk, remaining| {
                read(chunk, remaining).context(RecoveryDetail::Input(chunk))
            })
            .map_err(|error| {
                if error.downcast_ref() == Some(&PayloadCheckOutcome::BudgetExhausted)
                    && let Ok(length) = descriptor.field("length")
                {
                    return error.context(RecoveryDetail::RequiredBytes(length));
                }
                error
            })
    }
}

impl Document {
    pub(crate) fn declares_json(&self) -> bool {
        json_media_type(&media_type(&self.subject))
    }

    pub(crate) fn is_chunk_descriptor(&self) -> bool {
        self.kind == Kind::Descriptor && self.scope == ORDERED_CHUNKS_SCOPE
    }

    pub(crate) fn payload_header(&self) -> Result<(u64, &str)> {
        use PayloadCheckOutcome::InvalidDescriptor;
        ensure!(
            self.is_chunk_descriptor()
                && self.text_field("algorithm") == Some("SHA-256")
                && self.text_field("media") == Some(self.subject.as_str()),
            InvalidDescriptor
        );
        let length: u64 = self.field("length").context(InvalidDescriptor)?;
        let expected = self.text_field("sha256").context(InvalidDescriptor)?;
        ensure!(
            expected.len() == 64
                && expected
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
            InvalidDescriptor
        );
        Ok((length, expected))
    }

    /// The same canonical offsets govern full reconstruction and source windows.
    pub(crate) fn chunk_at(edge: &crate::profile::Link, offset: u64) -> Result<Id> {
        ensure!(
            edge.role == "chunk"
                && edge.qualifier == offset.to_string()
                && !edge.target.is_record(),
            PayloadCheckOutcome::InvalidDescriptor
        );
        Ok(edge.target)
    }

    pub(crate) fn materialize(
        &self,
        budget: u64,
        mut output: impl Write,
        mut resolve: impl FnMut(Id, u64) -> Result<Vec<u8>>,
    ) -> Result<u64> {
        use PayloadCheckOutcome::{BudgetExhausted, IntegrityMismatch, InvalidDescriptor};
        let (length, expected) = self.payload_header()?;
        ensure!(length <= budget, BudgetExhausted);
        let mut digest = Sha256::new();
        let mut offset = 0u64;
        for e in &self.inputs {
            let b = resolve(Self::chunk_at(e, offset)?, length - offset)?;
            ensure!(!b.is_empty(), InvalidDescriptor);
            offset = offset
                .checked_add(b.len() as u64)
                .context(IntegrityMismatch)?;
            ensure!(offset <= length, IntegrityMismatch);
            digest.update(&b);
            output.write_all(&b)?;
        }
        ensure!(
            offset == length && hex::encode(digest.finalize()) == expected,
            IntegrityMismatch
        );
        Ok(offset)
    }
}

#[cfg(all(test, feature = "cli"))]
mod tests {
    use super::*;
    use std::{io, time::Duration};

    #[test]
    fn recovery_releases_the_read_view_before_writing_a_chunk() -> Result<()> {
        struct WithdrawDuringWrite<'a> {
            archive: &'a Archive,
            chunk: Id,
            wrote: bool,
        }

        impl Write for WithdrawDuringWrite<'_> {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                if !self.wrote {
                    self.archive
                        .withdraw(self.chunk)
                        .map_err(io::Error::other)?;
                    self.wrote = true;
                }
                Ok(buffer.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        for paged in [true, false] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("archive.nao");
            let writer = Archive::open(&path)?;
            let descriptor = writer.capture(
                &b"firstlast"[..],
                "application/octet-stream",
                5,
                Id::blob(PUBLIC),
            )?;
            let head = writer.snapshot_id("slow destination", Default::default())?;
            writer.db.busy_timeout(Duration::from_millis(5))?;
            let reader = Archive::open_for_read(&path)?;
            let mut sink = WithdrawDuringWrite {
                archive: &writer,
                chunk: Id::blob(b"last"),
                wrote: false,
            };

            let error = if paged {
                reader.materialize_at(head, descriptor, 9, &mut sink)
            } else {
                reader.materialize(&reader.head(head)?, descriptor, "read", 9, &mut sink)
            }
            .unwrap_err();
            assert!(sink.wrote, "{error:#}");
            assert_eq!(
                error.downcast_ref(),
                Some(&PayloadCheckOutcome::InputUnavailable)
            );
            if paged {
                assert!(
                    matches!(error.downcast_ref(), Some(RecoveryDetail::Input(id)) if *id == sink.chunk)
                );
            }
        }
        Ok(())
    }
}
