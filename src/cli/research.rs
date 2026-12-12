use crate::{
    evaluation::{AssessmentSession, Query, QueryInput},
    profile::PublicKey,
    store::Archive,
    wire::Id,
};
use anyhow::{Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentRequest {
    head: Id,
    query: QueryInput,
}

pub(super) fn assessment_session(
    archive: &Archive,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    const LINE_LIMIT: u64 = 64 * 1024;
    let mut session = AssessmentSession::new(archive);
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut input)
            .take(LINE_LIMIT + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        ensure!(
            line.len() as u64 <= LINE_LIMIT,
            "assessment session request exceeds line budget"
        );
        let response = (|| -> Result<_> {
            let request: AssessmentRequest = serde_json::from_slice(&line)?;
            let query = Query::try_from(request.query)?;
            session.assess_and_deposit_report(request.head, &query)
        })();
        let response = match response {
            Ok(result) => json!({"ok": result}),
            Err(error) => super::error_report(&error),
        };
        serde_json::to_writer(&mut output, &response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}

#[derive(Args)]
pub struct CaptureArguments {
    pub(super) file: PathBuf,
    pub(super) media: String,
    #[arg(long, default_value_t = 1048576)]
    pub(super) chunk_size: usize,
    #[arg(long)]
    pub(super) access: Option<Id>,
    /// Link the captured evidence to a local question, plan, occurrence or derivation.
    #[arg(long = "for", value_name = "RECORD")]
    pub(super) context: Option<Id>,
    /// Record an explicit note about this use of the evidence.
    #[arg(long, requires = "context")]
    pub(super) note: Option<String>,
}

#[derive(Args)]
pub struct QuestionArguments {
    pub(super) id: Id,
    /// Public key accepted for readback in this question. Repeat for each trusted signer.
    #[arg(long)]
    pub(super) trusted_readback_key: Vec<PublicKey>,
    /// Use this snapshot instead of the active search snapshot.
    #[arg(long)]
    pub(super) head: Option<Id>,
    /// Candidate limit per scan of records, incoming links, or dependencies. Payload reads share a 64 MiB limit.
    #[arg(long, default_value_t = 1000)]
    pub(super) budget: usize,
}

#[derive(Args)]
pub struct ReplayArguments {
    pub(super) receipt: Id,
    /// Select the enclosing snapshot. On receipt_horizon_not_admitted, supply this option.
    /// On receipt_inventory_outside_view, select or import a snapshot enclosing the original inventory.
    #[arg(long)]
    pub(super) head: Option<Id>,
    /// Print the replay report and exit unsuccessfully if the receipt differs.
    #[arg(long)]
    pub(super) require_match: bool,
}

#[derive(Args)]
pub struct ReassessArguments {
    pub(super) receipt: Id,
    #[arg(long)]
    pub(super) head: Id,
    /// Add an argument to the saved query. Repeat for additional arguments.
    #[arg(long)]
    pub(super) argument: Vec<Id>,
    /// Override the saved query time for freshness checks.
    #[arg(long)]
    pub(super) at: Option<u64>,
    /// Override the saved step budget for the successor only (maximum 100000).
    #[arg(long)]
    pub(super) budget: Option<usize>,
    /// Override the saved byte limit for the successor only (maximum 134217728 bytes, 128 MiB).
    #[arg(long)]
    pub(super) byte_limit: Option<usize>,
}
