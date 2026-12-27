//! Machine-readable failures shared by command stderr and JSON-line sessions.
use super::{projection, session};
use crate::{evaluation, store, wire::Id};
use serde_json::{Value, json};

/// Describe a command failure, retaining context independently of its typed fields.
pub fn error_report(error: &anyhow::Error) -> Value {
    let mut report = fields(error);
    if let Some(input) = error.downcast_ref::<store::ArchiveInput>() {
        report["source_index"] = json!(input.source_index);
        report["expected_head"] = json!(input.expected_head);
    }
    report["error"] = json!(format!("{error:#}"));
    report
}

fn fields(error: &anyhow::Error) -> Value {
    if let Some(problem) = error.downcast_ref::<crate::science::Problem>() {
        return json!({"code":problem.code(),"input":problem.input()});
    }
    if let Some(request) = error.downcast_ref::<RecoveryRequest>()
        && let Some(report) = request.fields(error)
    {
        return report;
    }
    if error.is::<session::RequestTooLarge>() {
        return json!({
            "code": "session_request_too_large", "maximum_bytes": session::LINE_LIMIT,
            "terminal": true,
        });
    }
    if let Some(failure) = error.downcast_ref::<crate::execution::Failure>() {
        return json!(failure);
    }
    if let Some(field) = error.downcast_ref::<crate::comparison::EmptyComparisonField>() {
        return json!({"code": "invalid_comparison_plan", "field": field.0});
    }
    if let Some(rejection) = error.downcast_ref::<crate::comparison::TrialRejection>() {
        return json!(rejection);
    }
    if let Some(duplicate) = error.downcast_ref::<evaluation::DuplicateQueryReference>() {
        return json!({"code": "duplicate_query_reference", "field": duplicate.field, "id": duplicate.id});
    }
    if let Some(duplicate) = error.downcast_ref::<evaluation::DuplicateArgument>() {
        return json!({"code": "duplicate_argument", "argument": duplicate.0});
    }
    if let Some(limit) = error.downcast_ref::<evaluation::AssessmentLimitExceeded>() {
        return json!({
            "code": "assessment_limit_exceeded", "field": limit.field,
            "requested": limit.requested, "maximum": limit.maximum,
        });
    }
    if let Some(reason) = error.downcast_ref::<store::ArchiveFailure>() {
        use store::ArchiveFailure::*;
        let action = match reason {
            StepLimit | ByteLimit => "increase_budget",
            PinMismatch => "verify_source_pin",
            AccessConflict => "resolve_access_conflict",
            OutputExists | InvalidOutput => "choose_new_output",
            InvalidEvidence => "verify_source_archive",
            InvalidSelection => "check_archive_selection",
            PointScope => "obtain_independent_access",
        };
        return json!({"code":reason,"next_action":action});
    }
    let code = if let Some(condition) = error.downcast_ref::<store::ArchiveError>() {
        use store::ArchiveError::*;
        let action = match condition {
            AmbiguousArchivePath | ArchiveNotFound => "select_archive_explicitly",
            ArchiveReadFailed | UnsupportedArchiveSchema => "verify_source_archive",
            UnknownSnapshot | InvalidSnapshotParent => "verify_source_pin",
            ReceiptHorizonNotAdmitted | ReceiptInventoryOutsideView | SnapshotManifestWithdrawn => {
                "obtain_missing_evidence"
            }
            ProjectionMappingAccessWithdrawn => "obtain_independent_access",
            AmbiguousTip | NoFullTip => "select_snapshot_explicitly",
            InvalidRecordCursor => "restart_record_scan",
        };
        return json!({"code":condition,"next_action":action});
    } else if error.is::<store::InventoryBudgetExceeded>() {
        json!("byte_budget_exhausted")
    } else if let Some(condition) = error.downcast_ref::<projection::ProjectionError>() {
        json!(condition)
    } else if error.is::<clap::Error>() {
        json!("invalid_arguments")
    } else if error
        .downcast_ref::<serde_json::Error>()
        .is_some_and(|e| !e.is_io())
    {
        json!("invalid_json")
    } else {
        json!("command_failed")
    };
    json!({"code": code})
}

#[derive(thiserror::Error, Debug)]
#[error("recovering {descriptor} at {head}")]
pub(super) struct RecoveryRequest {
    pub(super) head: Id,
    pub(super) descriptor: Id,
    pub(super) budget_bytes: u64,
}

impl RecoveryRequest {
    fn fields(&self, error: &anyhow::Error) -> Option<Value> {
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
            "descriptor": self.descriptor,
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
