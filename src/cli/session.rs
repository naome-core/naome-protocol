//! Handle one assessment per JSON line on a single open archive.
use super::{Decision, Effect, report::write_line};
use crate::{
    evaluation::{AssessmentSession, Query, QueryInput},
    store::Archive,
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::io::{BufRead, Read, Write};

pub(super) const LINE_LIMIT: u64 = 64 * 1024;

#[derive(thiserror::Error, Debug)]
#[error("session request exceeds {LINE_LIMIT} bytes")]
pub(super) struct RequestTooLarge;

crate::profile::unique_json::json_object! {
    #[derive(serde::Serialize)]
    #[serde(deny_unknown_fields)]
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
    effect: Effect,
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
        let assessment = serde_json::from_slice::<SessionRequest>(&line)
            .map_err(Into::into)
            .and_then(|request| {
                session.assess_and_deposit_report(request.head, &Query::try_from(request.query)?)
            });
        match assessment {
            Ok(value) => {
                progress.receipts_saved += 1;
                effect.frame(&mut output, Decision::assessment(&value), |w| {
                    Ok(serde_json::to_writer(w, &value)?)
                })?;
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
