use super::{ArgumentRules, ByteRange, Charges, FileRole, HeadRef, Quantity, RecordRef};
use crate::{profile::PublicKey, wire::Id};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct CaptureArguments {
    #[arg(add = FileRole::Bytes)]
    pub(super) file: PathBuf,
    #[arg(add = ByteRange::NONEMPTY)]
    pub(super) media: String,
    /// Storage block size in bytes. An interpreter partitions its input independently.
    #[arg(long, default_value_t = 1048576, add = Quantity("bytes", Some(1), Some(crate::wire::MAX_BYTES)))]
    pub(super) chunk_size: usize,
    #[arg(long, implicit = "target_policy_or_public")]
    pub(super) access: Option<Id>,
    /// Link the captured evidence to a local question, plan, occurrence or derivation.
    #[arg(long = "for", value_name = "RECORD")]
    pub(super) context: Option<RecordRef>,
    /// Record an explicit note about this use of the evidence.
    #[arg(long, needs = "context")]
    pub(super) note: Option<String>,
}

#[derive(Args)]
pub struct QuestionArguments {
    pub(super) id: RecordRef,
    /// Also follow the incoming relations selected by this recipient policy.
    #[arg(long)]
    pub(super) policy: Option<Id>,
    /// Public key accepted for readback in this question. Repeat for each trusted signer.
    #[arg(long)]
    pub(super) trusted_readback_key: Vec<PublicKey>,
    /// Use this snapshot. Defaults to the sole working tip (@). Choose @SOURCE or an explicit head on ambiguity.
    #[arg(long, implicit = "sole_working_tip")]
    pub(super) head: Option<HeadRef>,
    /// Separate limits on records, indexed candidates, dependencies and each premise walk.
    /// The relation interpreter shares one limit across the view. Reads share 64 MiB.
    #[arg(long, default_value_t = 1000, add = Quantity::steps(crate::evaluation::QuestionView::BUDGET))]
    #[arg(add = Charges(&[
        "records", "indexed_candidates", "distinct_dependencies",
        "premises_per_walk", "relation_operations",
    ]))]
    pub(super) budget: usize,
}

#[derive(Args)]
pub struct ReplayArguments {
    pub(super) receipt: RecordRef,
    /// Select the enclosing snapshot. On receipt_horizon_not_admitted, supply this option.
    /// On receipt_inventory_outside_view, select or import a snapshot enclosing the original inventory.
    #[arg(long, implicit = "local_receipt")]
    pub(super) head: Option<HeadRef>,
    /// On replay_mismatch, exit 1 and include the replay in data on stderr.
    #[arg(long)]
    pub(super) require_match: bool,
}

#[derive(Args)]
pub struct ReassessArguments {
    pub(super) receipt: RecordRef,
    #[arg(long)]
    pub(super) head: HeadRef,
    /// Add an argument to the saved query. Repeat for additional arguments.
    #[arg(long)]
    pub(super) argument: Vec<RecordRef>,
    /// Override the saved query time for freshness checks.
    #[arg(long, add = Quantity("policy_time", None, None), implicit = "saved_query")]
    pub(super) at: Option<u64>,
    #[command(flatten)]
    pub(super) limits: crate::evaluation::ReassessmentLimits,
}
