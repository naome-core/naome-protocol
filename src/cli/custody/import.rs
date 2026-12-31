//! Acknowledged, bounded import of one immutable manifest per line.
use super::{Archive, Decision, Effect, JSON_LIMIT, NextAction, Output, load_batch};
use crate::prelude::*;
use crate::store::{ArchiveError, custody::ImportBatchReport};
use std::io::{BufRead, Read};
use std::path::Path;

#[derive(Debug, thiserror::Error, Serialize)]
#[error("custody import stopped after {acknowledged} acknowledgements")]
pub(in crate::cli) struct ImportProgress {
    pub acknowledged: u64,
    pub committed: u64,
    pub quarantined: u64,
    pub head: Option<Id>,
    pub offset: u64,
}

#[derive(Serialize)]
struct ImportFrame<'a> {
    line: u64,
    start: u64,
    end: u64,
    manifest: Id,
    parent: Option<Id>,
    head: Option<Id>,
    #[serde(flatten)]
    outcome: ImportOutcome<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ImportOutcome<'a> {
    Admitted(&'a ImportBatchReport),
    Quarantined(QuarantineReason),
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum QuarantineReason {
    Manifest,
    File,
    ByteLimit,
    InvalidMember,
    Conflict,
}

fn quarantine(error: &anyhow::Error) -> Option<QuarantineReason> {
    use ArchiveError::*;
    match error.downcast_ref::<ArchiveError>() {
        Some(InvalidCustodyBatch) => Some(QuarantineReason::Manifest),
        Some(CustodyBatchByteLimit) => Some(QuarantineReason::ByteLimit),
        Some(InvalidStreamBlock | InvalidObject | RetiredProfile) => {
            Some(QuarantineReason::InvalidMember)
        }
        Some(ObjectConflict | StreamConflict) => Some(QuarantineReason::Conflict),
        _ => None,
    }
}

fn deliver(
    path: &Path,
    db: &mut Option<Archive>,
    source: &str,
    parent: Option<Id>,
    line: &[u8],
) -> Result<std::result::Result<ImportBatchReport, QuarantineReason>> {
    let items = match load_batch(line, Path::new(".")) {
        Ok(items) => items,
        Err(e) if e.is::<std::io::Error>() => return Ok(Err(QuarantineReason::File)),
        Err(e) if e.is::<serde_json::Error>() => return Ok(Err(QuarantineReason::Manifest)),
        Err(e) if e.is::<super::CommandFailure>() => return Ok(Err(QuarantineReason::ByteLimit)),
        Err(e) => return quarantine(&e).map(Err).ok_or(e),
    };
    // Report bad source bytes as a quarantined delivery. A database or
    // checkpoint error during publication must instead halt the stream.
    for item in &items {
        if item.validate().is_err() {
            return Ok(Err(QuarantineReason::InvalidMember));
        }
    }
    // Install a first database only after an entire batch commits. Keep
    // the connection to an existing file across later frames.
    if db.is_none() && path.try_exists()? {
        *db = Some(Archive::open_existing(path)?);
    }
    let admit = |archive: &Archive| archive.custody_import_batch(source, parent, &items);
    let result = match db {
        Some(archive) => admit(archive),
        None => Archive::update(path, admit),
    };
    match result {
        Ok(receipt) => Ok(Ok(receipt)),
        Err(e) => quarantine(&e).map(Err).ok_or(e),
    }
}

pub(super) fn run(out: Output, source: &str, parent: Option<Id>) -> Result<()> {
    crate::store::validate_source(source)?;
    let mut db = None;
    let mut progress = ImportProgress {
        acknowledged: 0,
        committed: 0,
        quarantined: 0,
        head: parent,
        offset: 0,
    };
    let mut input = std::io::stdin().lock();
    let mut line = Vec::new();
    let result = (|| loop {
        line.clear();
        // A truncated or overlong frame has no safe continuation boundary.
        let n = (&mut input)
            .take(JSON_LIMIT as u64 + 2)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        ensure!(
            n <= JSON_LIMIT + 1,
            super::CommandFailure::FileLimit {
                maximum_bytes: JSON_LIMIT
            }
        );
        ensure!(
            line.pop() == Some(b'\n'),
            super::CommandFailure::IncompleteManifest
        );
        let start = progress.offset;
        let end = start
            .checked_add(n as u64)
            .context("import offset overflow")?;
        let parent = progress.head;
        let receipt = deliver(out.path, &mut db, source, parent, &line)?;
        let head = receipt.as_ref().map_or(parent, |report| Some(report.head));
        let (effect, decision, outcome) = match &receipt {
            Ok(report) => {
                progress.committed += u64::from(!report.replayed);
                let effect = if report.replayed {
                    Effect::None
                } else {
                    out.effect
                };
                (effect, Decision::Complete, ImportOutcome::Admitted(report))
            }
            Err(reason) => {
                progress.quarantined += 1;
                (
                    Effect::None,
                    Decision::Partial(NextAction::CheckInput),
                    ImportOutcome::Quarantined(*reason),
                )
            }
        };
        let frame = ImportFrame {
            line: progress.acknowledged + 1,
            start,
            end,
            manifest: Id::blob(&line),
            parent,
            head,
            outcome,
        };
        effect.send(&frame, decision)?;
        progress.head = head;
        progress.acknowledged += 1;
        progress.offset = end;
    })();
    result.context(progress)
}
