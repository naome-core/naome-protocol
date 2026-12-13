//! Shared framing for the JSON-line commands.
use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{BufRead, Read, Write};

pub(super) const LINE_LIMIT: u64 = 64 * 1024;

#[derive(Debug)]
pub(super) struct RequestTooLarge;

impl std::fmt::Display for RequestTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "session request exceeds {LINE_LIMIT} bytes")
    }
}

impl std::error::Error for RequestTooLarge {}

pub(super) fn serve<Request: DeserializeOwned, Response: Serialize>(
    mut input: impl BufRead,
    mut output: impl Write,
    mut execute: impl FnMut(Request) -> Result<Response>,
) -> Result<()> {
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
        let response = match serde_json::from_slice(&line)
            .map_err(Into::into)
            .and_then(&mut execute)
        {
            Ok(value) => serde_json::json!({"ok": value}),
            Err(error) => super::error_report(&error),
        };
        serde_json::to_writer(&mut output, &response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}
