//! Handle one assessment per JSON line on a single open archive.
use crate::{
    evaluation::{AssessmentSession, Query, QueryInput},
    store::Archive,
    wire::Id,
};
use anyhow::{Result, ensure};
use std::io::{BufRead, Read, Write};

pub(super) const LINE_LIMIT: u64 = 64 * 1024;

#[derive(thiserror::Error, Debug)]
#[error("session request exceeds {LINE_LIMIT} bytes")]
pub(super) struct RequestTooLarge;

crate::profile::unique_json::json_object! {
    #[derive(serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        head: Id,
        query: QueryInput,
    }
}

pub(super) fn serve(
    archive: &Archive,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    let mut session = AssessmentSession::new(archive);
    let mut line = Vec::new();
    loop {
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
        let assessment = serde_json::from_slice::<Request>(&line)
            .map_err(Into::into)
            .and_then(|request| {
                session.assess_and_deposit_report(request.head, &Query::try_from(request.query)?)
            });
        let response = match assessment {
            Ok(value) => serde_json::json!({"ok": value}),
            Err(error) => super::error_report(&error),
        };
        serde_json::to_writer(&mut output, &response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}
