use crate::prelude::*;
use crate::{
    profile::{PUBLIC_ID, link, qualified_link},
    store::{AccessUse, Archive, ArchiveError, Inventory, ObjectAvailability},
    wire::MAX_BYTES,
};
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
    // At this point the caller's budget covers the whole declared length.
    // Both a malformed storage representation and a block exceeding the
    // remaining extent contradict the promised bytes.
    let outcome = if crate::store::damaged_object(&error)
        || error.is::<crate::store::InventoryBudgetExceeded>()
    {
        PayloadCheckOutcome::IntegrityMismatch
    } else {
        PayloadCheckOutcome::InputUnavailable
    };
    error.context(outcome)
}

/// Retry information for file recovery, kept out of signed execution reports.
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

/// Deliver each complete block and the final short one. The range and digest
/// cover only new bytes. A prefix completes a previous stream's last block.
/// The sink may take the buffer for a pending batch or allow it to be reused.
pub(crate) fn capture_blocks(
    mut source: impl Read,
    width: usize,
    mut block: Vec<u8>,
    mut store: impl FnMut(&mut Vec<u8>, std::ops::Range<u64>) -> Result<()>,
) -> Result<(u64, String)> {
    let mut digest = Sha256::new();
    let mut length = 0u64;
    loop {
        let prior = block.len();
        let count = source
            .by_ref()
            .take((width - prior) as u64)
            .read_to_end(&mut block)?;
        if count == 0 {
            break;
        }
        digest.update(&block[prior..]);
        let short = block.len() < width;
        let end = length
            .checked_add(count as u64)
            .context("payload length overflow")?;
        store(&mut block, length..end)?;
        length = end;
        if short {
            break;
        }
        block.clear();
    }
    Ok((length, hex::encode(digest.finalize())))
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
        self.write_batch(|| self.capture_for_in(source, media, chunk_size, context))
    }

    pub(crate) fn capture_for_in(
        &self,
        source: impl Read,
        media: &str,
        chunk_size: usize,
        context: CaptureContext<'_>,
    ) -> Result<LinkedCapture> {
        debug_assert!(!self.db.is_autocommit());
        let (document, target_access) = Archive::read_checked(context.target, &mut false, |id| {
            let member = self.raw(id)?.context(ArchiveError::UnavailableInput)?;
            self.check_access(member.1, "read")?;
            Ok(member)
        })?;
        ensure!(
            matches!(
                document.kind,
                Kind::Question | Kind::Plan | Kind::Occurrence | Kind::Derivation
            ),
            ArchiveError::InvalidCaptureContext
        );
        let access = context.access.unwrap_or(target_access);
        let public = *PUBLIC_ID;
        let occurrence_access = if target_access == public {
            access
        } else {
            ensure!(
                access == public || access == target_access,
                ArchiveError::CaptureAccessConflict
            );
            target_access
        };
        self.check_access(access, "read")?;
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
    }

    pub(crate) fn capture_payload(
        &self,
        source: impl Read,
        media: &str,
        chunk_size: usize,
        access: Id,
    ) -> Result<Id> {
        ensure!(
            !media.is_empty() && (1..=MAX_BYTES).contains(&chunk_size),
            ArchiveError::InvalidCapture
        );
        let mut chunks = Vec::new();
        let (length, sha256) = capture_blocks(
            source,
            chunk_size,
            Vec::with_capacity(chunk_size),
            |chunk, range| {
                ensure!(
                    chunks.len() < MAX_CAPTURE_CHUNKS,
                    CaptureFailure::ChunkLimit {
                        maximum_chunks: MAX_CAPTURE_CHUNKS
                    }
                );
                let crate::store::BlobDeposit { id, availability } = self.blob(chunk, access)?;
                ensure!(
                    availability == ObjectAvailability::Available,
                    CaptureFailure::WithdrawnChunk { input: id }
                );
                chunks.push(qualified_link("chunk", range.start.to_string(), id));
                Ok(())
            },
        )?;
        let d = Document::new(
            Kind::Descriptor,
            media,
            ORDERED_CHUNKS_SCOPE,
            json!({"algorithm":"SHA-256","sha256":sha256,"length":length,"media":media}),
            chunks,
        )?;
        self.document(&d, access)
    }
    /// Write verified chunks into an unpublished staging destination. Success
    /// certifies the complete sequence. Recheck access after every output write.
    pub fn materialize<'a>(
        &'a self,
        pin: impl Into<Inventory<'a>>,
        id: Id,
        purpose: &str,
        budget: u64,
        output: impl Write,
    ) -> Result<u64> {
        let usage = AccessUse::Purpose(purpose);
        let (inventory, descriptor) = self.with_read_view(|| {
            let inventory = self.inventory(pin)?;
            let descriptor = Self::read_with(id, |input| {
                inventory
                    .resolve_with(input, usage, None)
                    .map(|p| p.0)
                    .map_err(input_error)
                    .context(RecoveryDetail::Input(input))
            })
            .map_err(|error| {
                if error.is::<PayloadCheckOutcome>() {
                    error
                } else {
                    error.context(PayloadCheckOutcome::InvalidDescriptor)
                }
            })?;
            Ok((inventory, descriptor))
        })?;
        // Output I/O can take arbitrarily long. Release each read view before writing.
        let read = inventory.chunk_reader(usage);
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
                Id::blob(crate::profile::PUBLIC),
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
                reader.materialize(head, descriptor, "read", 9, &mut sink)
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
