use crate::{
    profile::{Document, Kind, PUBLIC, allows, link},
    store::{AccessUse, Archive, InventoryReader, ObjectAvailability, Snapshot},
    wire::{Id, MAX_BYTES},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    io::{Read, Write},
};

const ORDERED_CHUNKS_SCOPE: &str = "ordered-chunks";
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

/// Result recorded by the native exact-byte check. Only `Verified` establishes a match.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadCheckOutcome {
    Verified,
    BudgetExhausted,
    IntegrityMismatch,
    InvalidDescriptor,
    InputUnavailable,
}

impl std::fmt::Display for PayloadCheckOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Verified => "payload verified",
            Self::BudgetExhausted => "payload budget exhausted",
            Self::IntegrityMismatch => "payload digest or length disagrees",
            Self::InvalidDescriptor => "invalid ordered-chunk descriptor",
            Self::InputUnavailable => "payload input unavailable",
        })
    }
}

impl std::error::Error for PayloadCheckOutcome {}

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
#[derive(Debug)]
pub(crate) enum RecoveryDetail {
    Input(Id),
    RequiredBytes(u64),
}

#[cfg(feature = "cli")]
impl std::fmt::Display for RecoveryDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Input(id) => write!(f, "reading payload input {id}"),
            Self::RequiredBytes(bytes) => write!(f, "payload requires {bytes} bytes"),
        }
    }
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
        let tx = self.db.unchecked_transaction()?;
        let id = self.capture_payload(source, media, chunk_size, access)?;
        tx.commit()?;
        Ok(id)
    }

    /// Capture bytes and record their use in local research in the same transaction.
    pub fn capture_for(
        &self,
        source: impl Read,
        media: &str,
        chunk_size: usize,
        context: CaptureContext<'_>,
    ) -> Result<LinkedCapture> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let mut target_access = Id::blob(PUBLIC);
        let document = self.read_with(context.target, |id| {
            let (bytes, acl) = self.raw(id)?.context("research context unavailable")?;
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
            "capture context must be a question, plan, occurrence or derivation"
        );
        let access = context.access.unwrap_or(target_access);
        let public = Id::blob(PUBLIC);
        let occurrence_access = if target_access == public {
            access
        } else {
            ensure!(
                access == public || access == target_access,
                "incompatible research context and payload access policies"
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
        tx.commit()?;
        Ok(LinkedCapture {
            descriptor,
            occurrence,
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
            "invalid representation or chunk size"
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
                chunks.len() < 16_384,
                "chunk manifest limit; use larger chunks"
            );
            let chunk = &buf[..count];
            let crate::store::BlobDeposit { id, availability } = self.blob(chunk, access)?;
            ensure!(
                availability == ObjectAvailability::Available,
                "payload contains a locally withdrawn chunk {id}"
            );
            digest.update(chunk);
            let mut e = link("chunk", id);
            e.qualifier = offset.to_string();
            chunks.push(e);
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
        &self,
        id: Id,
        mut resolve: impl FnMut(Id) -> Result<Vec<u8>>,
    ) -> Result<Document> {
        self.read_with(id, |input| resolve(input).map_err(input_error))
            .map_err(|error| {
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
        self.payload_descriptor(id, |input| self.resolve(s, input, purpose))?
            .materialize(budget, output, |chunk, remaining| {
                Ok(inventory
                    .resolve_chunk(chunk, remaining, AccessUse::Purpose(purpose))?
                    .0)
            })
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
            let descriptor = self.payload_descriptor(id, |input| {
                inventory
                    .resolve(input)
                    .map(|p| p.0)
                    .context(RecoveryDetail::Input(input))
            })?;
            Ok((inventory, descriptor))
        })?;
        // Output I/O can take arbitrarily long. Release each read view before writing.
        descriptor
            .materialize(budget, output, |chunk, remaining| {
                inventory
                    .resolve_chunk(chunk, remaining, AccessUse::Purpose("read"))
                    .map(|p| p.0)
                    .context(RecoveryDetail::Input(chunk))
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

    /// A reported observation has a result. Confirmed non-execution has none.
    pub(crate) fn payload_check_result(&self, execution: &str) -> Result<Option<bool>> {
        if execution == "not-executed" {
            ensure!(
                !self.fields.contains_key("payload_outcome")
                    && self
                        .fields
                        .get("passed")
                        .is_none_or(|value| value.as_bool() == Some(false)),
                "non-execution cannot report a payload outcome or a successful check"
            );
            return Ok(None);
        }
        ensure!(execution == "observed", "invalid payload execution state");
        let passed = self
            .field::<bool>("passed")
            .context("observed payload check requires a boolean passed result")?;
        if self.fields.contains_key("payload_outcome") {
            let outcome: PayloadCheckOutcome = self.field("payload_outcome")?;
            ensure!(
                passed == (outcome == PayloadCheckOutcome::Verified),
                "payload outcome disagrees with passed"
            );
        }
        Ok(Some(passed))
    }

    pub(crate) fn is_chunk_descriptor(&self) -> bool {
        self.kind == Kind::Descriptor && self.scope == ORDERED_CHUNKS_SCOPE
    }

    pub(crate) fn materialize(
        &self,
        budget: u64,
        mut output: impl Write,
        mut resolve: impl FnMut(Id, u64) -> Result<Vec<u8>>,
    ) -> Result<u64> {
        use PayloadCheckOutcome::{BudgetExhausted, IntegrityMismatch, InvalidDescriptor};
        ensure!(
            self.is_chunk_descriptor()
                && self.fields.get("algorithm").and_then(|v| v.as_str()) == Some("SHA-256")
                && self.fields.get("media").and_then(|v| v.as_str()) == Some(self.subject.as_str()),
            InvalidDescriptor
        );
        let length: u64 = self.field("length").context(InvalidDescriptor)?;
        let expected = self
            .fields
            .get("sha256")
            .and_then(|v| v.as_str())
            .context(InvalidDescriptor)?;
        ensure!(
            expected.len() == 64
                && expected
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
            InvalidDescriptor
        );
        ensure!(length <= budget, BudgetExhausted);
        let mut digest = Sha256::new();
        let mut offset = 0u64;
        for e in &self.inputs {
            ensure!(
                e.role == "chunk" && e.qualifier == offset.to_string() && !e.target.is_record(),
                InvalidDescriptor
            );
            let b = resolve(e.target, length - offset)?;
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

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.sqlite");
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

        let error = reader
            .materialize_at(head, descriptor, 9, &mut sink)
            .unwrap_err();
        assert!(sink.wrote, "{error:#}");
        assert_eq!(
            error.downcast_ref(),
            Some(&PayloadCheckOutcome::InputUnavailable)
        );
        assert!(
            matches!(error.downcast_ref(), Some(RecoveryDetail::Input(id)) if *id == sink.chunk)
        );
        Ok(())
    }
}
