use crate::wire::Id;
use clap::Args;
use std::path::PathBuf;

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
    #[arg(long, value_parser = readback_key)]
    pub(super) trusted_readback_key: Vec<String>,
    /// Use this snapshot instead of the active search snapshot.
    #[arg(long)]
    pub(super) head: Option<Id>,
    /// Candidate limit per scan of records, incoming links, or dependencies. Payload reads share a 64 MiB limit.
    #[arg(long, default_value_t = 1000)]
    pub(super) budget: usize,
}

fn readback_key(value: &str) -> Result<String, String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| "expected a 32-byte hexadecimal readback key")?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Ed25519 readback key")?;
    Ok(hex::encode(bytes))
}

#[derive(Args)]
pub struct ReplayArguments {
    pub(super) receipt: Id,
    /// Select the enclosing snapshot. Direct replay requires the original horizon to be independently admitted.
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
}
