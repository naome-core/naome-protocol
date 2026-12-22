use crate::{
    evaluation::{AssessmentSession, Query, QueryInput},
    profile::PublicKey,
    store::Archive,
    wire::Id,
};
use anyhow::Result;
use clap::Args;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentRequest {
    head: Id,
    query: QueryInput,
}

pub(super) fn assessment_session(
    archive: &Archive,
    input: impl BufRead,
    output: impl Write,
) -> Result<()> {
    let mut session = AssessmentSession::new(archive);
    super::session::serve(input, output, |request: AssessmentRequest| {
        let query = Query::try_from(request.query)?;
        session.assess_and_deposit_report(request.head, &query)
    })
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

#[derive(Debug)]
pub(super) struct RecoveryRequest {
    pub head: Id,
    pub descriptor: Id,
    pub budget_bytes: u64,
}

impl std::fmt::Display for RecoveryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "recovering {} at {}", self.descriptor, self.head)
    }
}

impl RecoveryRequest {
    pub(super) fn failure(&self, error: &anyhow::Error) -> Option<Value> {
        use crate::payload::{PayloadCheckOutcome, RecoveryDetail};
        let (code, action) = match error.downcast_ref::<PayloadCheckOutcome>() {
            Some(PayloadCheckOutcome::BudgetExhausted) => {
                ("payload_budget_exhausted", "increase_byte_budget")
            }
            Some(PayloadCheckOutcome::InputUnavailable) => {
                ("payload_input_unavailable", "obtain_readable_input")
            }
            Some(PayloadCheckOutcome::IntegrityMismatch) => {
                ("payload_integrity_mismatch", "verify_payload")
            }
            Some(PayloadCheckOutcome::InvalidDescriptor) => {
                ("invalid_payload_descriptor", "check_descriptor")
            }
            None if error
                .downcast_ref::<tempfile::PersistError>()
                .is_some_and(|e| e.error.kind() == std::io::ErrorKind::AlreadyExists) =>
            {
                ("output_exists", "choose_new_output")
            }
            _ => return None,
        };
        let mut report = json!({
            "code": code, "next_action": action, "head": self.head,
            "descriptor": self.descriptor, "error": format!("{error:#}"),
        });
        match error.downcast_ref::<RecoveryDetail>() {
            Some(RecoveryDetail::Input(id)) => report["input"] = json!(id),
            Some(RecoveryDetail::RequiredBytes(bytes)) => {
                report["budget_bytes"] = json!(self.budget_bytes);
                report["required_bytes"] = json!(bytes);
            }
            None => {}
        }
        Some(report)
    }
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
