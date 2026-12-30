//! Handle one assessment per JSON line on a single open archive.
use super::{Decision, Effect, report::write_line};
use crate::prelude::*;
use crate::{
    evaluation::{AssessmentSession, Query, QueryInput},
    store::Archive,
};
use std::io::{BufRead, Read, Write};

pub(super) const LINE_LIMIT: u64 = 64 * 1024;

#[derive(thiserror::Error, Debug)]
#[error("session request exceeds {LINE_LIMIT} bytes")]
pub(super) struct RequestTooLarge;

json_object! {
    struct SessionRequest {
        head: Id,
        query: QueryInput,
    }
}

#[derive(thiserror::Error, Debug, Default, Serialize)]
#[error("assessment session ended")]
pub(super) struct Progress {
    pub frames_written: u64,
    pub receipts_saved: u64,
}

pub(super) fn serve(
    archive: &Archive,
    mut input: impl BufRead,
    mut output: impl Write,
    out: super::Output,
) -> Result<()> {
    let mut progress = Progress::default();
    let mut session = AssessmentSession::new(archive);
    let mut line = Vec::new();
    (|| loop {
        line.clear();
        // Keep invalid UTF-8 inside its frame. Do not drain an arbitrarily long
        // request or interpret any further bytes after a truncated frame.
        let n = (&mut input)
            .take(LINE_LIMIT + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        ensure!(n as u64 <= LINE_LIMIT, RequestTooLarge);
        let assessment = archive.write_batch(|| {
            let head = super::request_head(archive, &line, "head")?;
            let scope = archive.references(Some(head), "read");
            let request: SessionRequest = scope.decode("SessionRequest", &line)?;
            ensure!(
                head == request.head,
                crate::store::ArchiveError::InvalidReference
            );
            let query = out.detail(scope, Query::try_from(request.query).map_err(Into::into))?;
            let value = out.detail(scope, session.assess_in(head, &query))?;
            out.prepare(scope, &value, Decision::assessment(&value))
        });
        match assessment {
            Ok(frame) => {
                progress.receipts_saved += 1;
                frame.write(&mut output)?;
            }
            Err(error) => {
                write_line(&mut output, Effect::None, |w| {
                    Ok(serde_json::to_writer(w, &super::error_report(&error))?)
                })?;
            }
        }
        progress.frames_written += 1;
    })()
    .context(progress)
}
