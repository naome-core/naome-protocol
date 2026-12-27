use crate::{profile::PublicKey, wire::Id};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct CaptureArguments {
    pub(super) file: PathBuf,
    pub(super) media: String,
    /// Storage block size in bytes. An interpreter partitions its input independently.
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
    /// Also follow the incoming relations selected by this recipient policy.
    #[arg(long)]
    pub(super) policy: Option<Id>,
    /// Public key accepted for readback in this question. Repeat for each trusted signer.
    #[arg(long)]
    pub(super) trusted_readback_key: Vec<PublicKey>,
    /// Use this snapshot. Defaults to the latest full local seal, then a local cut or first import.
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
