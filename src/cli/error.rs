//! Machine-readable failures shared by command stderr and JSON-line sessions.
use super::{Effect, Retry, custody, projection, report, session};
use crate::{evaluation, store, wire::Id};
use anyhow::Error;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NextAction {
    #[serde(rename = "none")]
    Done,
    InitializeArchive,
    ContinueScan,
    ContinueIndex,
    ContinueVerification,
    InspectFrontier,
    InspectOpenTasks,
    ReviewMatches,
    Reassess,
    IncreaseDepth,
    IncreaseChunkSize,
    InspectResponses,
    CheckArguments,
    CheckInput,
    ExtendReference,
    CheckJson,
    CheckDescriptor,
    CheckPolicy,
    CheckArchiveSelection,
    CheckFile,
    CheckStreamOffset,
    CheckSignature,
    CheckStudy,
    CheckSuite,
    CheckResults,
    CheckLimits,
    ChooseNewOutput,
    CreateSnapshot,
    SpecifyEnclosingSnapshot,
    IncreaseBudget,
    IncreaseByteBudget,
    ObtainIndependentAccess,
    ObtainMissingEvidence,
    ObtainReadableInput,
    ResolveAccessConflict,
    ReconcileImportCheckpoint,
    RestartRecordScan,
    RebuildSearchIndex,
    RetryPublication,
    RetryRequest,
    SelectArchiveExplicitly,
    SelectSnapshotExplicitly,
    SelectSpecificationItem,
    SplitRequest,
    VerifySourceArchive,
    VerifySourcePin,
    VerifyPayload,
    InspectFailure,
}

impl NextAction {
    /// A retry can increase a budget only below its operation's hard ceiling.
    pub(super) fn below(self, used: usize, ceiling: usize) -> Self {
        if used < ceiling {
            self
        } else {
            Self::CheckLimits
        }
    }

    pub(super) fn science(kind: crate::science::ProblemCode) -> Self {
        use crate::science::ProblemCode::*;
        use NextAction::*;
        match kind {
            kind if kind.is_limit() => CheckLimits,
            Unavailable | MissingContext | UncheckedSource | UnboundEvidence | AuditRequired
            | UnverifiedExecution => ObtainMissingEvidence,
            Unadmitted | UnadmittedArgument | UnadmittedChecker | UnadmittedMapping
            | UnadmittedAuditor | UnapprovedMachine | UnapprovedModule => CheckPolicy,
            _ => CheckInput,
        }
    }
}

/// Keep the request details together with their discriminant so discovery,
/// serialization and conformance use the same fields.
#[derive(Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
enum RequestFailure<'a> {
    ResponseWriteFailed,
    InvalidScanBudget(&'a store::InvalidScanBudget),
    DecoderLimit {
        limit: crate::wire::DecodeLimit,
    },
    InvalidReceipt {
        field: &'static str,
    },
    IdentityMismatch {
        expected: Id,
    },
    InvalidArguments {
        reason: ArgumentIssue,
    },
    InvalidJson {
        reason: JsonIssue,
        line: usize,
        column: usize,
    },
    SessionRequestTooLarge {
        maximum_bytes: u64,
        terminal: bool,
    },
    InvalidComparisonPlan {
        field: &'static str,
    },
    DuplicateQueryReference(&'a evaluation::DuplicateQueryReference),
    DuplicateArgument {
        argument: Id,
    },
    AssessmentLimitExceeded(&'a evaluation::AssessmentLimitExceeded),
    SuiteLimit {
        limit: &'a crate::conformance::SuiteLimit,
    },
    KitPinMismatch,
    ByteBudgetExhausted,
    FileNotFound,
    PermissionDenied,
    IoError,
    CommandFailed,
    PayloadBudgetExhausted(&'a RecoveryRequest),
    PayloadInputUnavailable(&'a RecoveryRequest),
    PayloadIntegrityMismatch(&'a RecoveryRequest),
    InvalidPayloadDescriptor(&'a RecoveryRequest),
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum JsonIssue {
    Incomplete,
    InvalidData,
    Syntax,
}

failures! {
    #[derive(thiserror::Error, Debug, Serialize)]
    #[serde(tag = "code", rename_all = "snake_case")]
    pub(super) enum CommandFailure {
        #[failure(CheckInput, "a streamed custody manifest must end with LF")]
        IncompleteManifest,
        #[failure(CheckArguments, "unknown command path component {command}")]
        UnknownCommandPath {
            path: Vec<String>,
            command: String,
            available: Vec<String>,
        },
        #[failure(SelectSpecificationItem, "unknown specification module {module}")]
        UnknownModule { module: String },
        #[failure(SelectSpecificationItem, "unknown specification resource {resource}")]
        UnknownResource { resource: String },
        #[failure(SelectArchiveExplicitly, "status requires a UTF-8 archive path")]
        InvalidArchivePathEncoding,
        #[failure(CheckLimits, "file budget exhausted")]
        FileLimit { maximum_bytes: usize },
        #[failure(CheckInput, "invalid research document")]
        InvalidDocument,
        #[failure(CheckInput, "invalid bootstrap kit")]
        InvalidKit,
        #[failure(CheckInput, "invalid canonical wire record")]
        InvalidWireRecord,
        #[failure(CheckInput, "conflicting document profile")]
        ProfileConflict,
        #[failure(CheckFile, "expected ML-DSA-44-v1 key file")]
        InvalidSigningSeed,
        #[failure(CheckSignature, "signature verification failed")]
        VerificationFailed,
        #[failure(CheckSignature, "invalid attestation scope")]
        InvalidAttestationScope,
        #[failure(CheckStreamOffset, "expected stream end {requested_offset}, found {end_offset}")]
        StreamOffsetMismatch {
            requested_offset: u64,
            end_offset: u64,
        },
        #[failure(CheckInput, "empty raw stream")]
        EmptyStream,
        #[failure(CheckInput, "invalid federation size or duplicate federation head")]
        InvalidFederation,
        #[failure(ResolveAccessConflict, "record access mismatch")]
        RecordAccessMismatch,
        #[failure(VerifySourcePin, "unexpected member identifier")]
        MemberMismatch { expected: Id, actual: Id },
        #[failure(CheckResults, "vector mismatch")]
        VectorMismatch,
        #[failure(VerifySourcePin, "conformance suite ID differs from --expected-suite")]
        SuitePinMismatch {
            expected_suite: Id,
            actual_suite: Id,
        },
        #[failure(CheckResults, "conformance disagreement")]
        ConformanceDisagreement,
        #[failure(CheckResults, "saved receipt differs from replay")]
        ReplayMismatch,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("local command diagnostic")]
struct LocalFailure(Value);

impl super::Output<'_> {
    /// Preserve the underlying error and its exit code. Only already reported,
    /// typed fields can receive names in the same scope as the failed read.
    pub fn detail<T>(
        self,
        scope: store::References<'_>,
        result: anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        result.map_err(|error| {
            if self.full {
                return error;
            }
            let report = error_report(&error);
            let Ok(mut local) = scope.compact("LocalFailure", &report) else {
                return error;
            };
            if local == report {
                return error;
            }
            // Avoid repeating a canonical ID in display text.
            if local["error"]
                .as_str()
                .is_some_and(|s| s.contains("1:0:") || s.contains("1:1:"))
            {
                local["error"] = json!(
                    local["code"]
                        .as_str()
                        .unwrap_or("command_failed")
                        .replace('_', " ")
                );
            }
            error.context(LocalFailure(local))
        })
    }
}

/// Describe a command failure. Only the display string is free text.
pub fn error_report(error: &Error) -> Value {
    if let Some(local) = error.downcast_ref::<LocalFailure>() {
        return local.0.clone();
    }
    let (mut report, action) = fields(error);
    if let Some(input) = error.downcast_ref::<store::ArchiveInput>() {
        report["source_index"] = json!(input.source_index);
        report["expected_head"] = json!(input.expected_head);
    }
    let effect = if let Some(write) = error.downcast_ref::<report::ResponseWrite>() {
        write.0
    } else if let Some(prefix) = error.downcast_ref::<custody::StreamProgress>() {
        report["stream_progress"] = json!(prefix);
        report["retry"] = json!(Retry::UseOriginalParent);
        Effect::StreamPrefixSaved
    } else if matches!(
        error.downcast_ref(),
        Some(projection::ProjectionError::PublicationPending)
    ) {
        Effect::MappingCommitted
    } else {
        Effect::None
    };
    report["effect"] = json!(effect);
    if let Some(check) = error.downcast_ref::<report::FailedCheck>() {
        report["data"] = check.0.clone();
    }
    if let Some(progress) = error.downcast_ref::<session::Progress>() {
        report["terminal"] = json!(true);
        report["session"] = json!(progress);
    }
    if let Some(progress) = error.downcast_ref::<custody::ImportProgress>() {
        report["terminal"] = json!(true);
        report["import_progress"] = json!(progress);
        if !matches!(action, NextAction::ReconcileImportCheckpoint) {
            report["retry"] = json!(Retry::UseOriginalParent);
        }
        if progress.committed > 0 {
            report["effect"] = json!(Effect::BatchAdmitted);
        }
    }
    report["status"] = json!("failed");
    report["next_action"] = json!(action);
    report["error"] = json!(format!("{error:#}"));
    report
}

/// Keep per-source diagnostics consistent with top-level failures.
pub(super) fn archive_issue(error: &Error) -> Option<(Value, NextAction)> {
    if let Some(reason) = error.downcast_ref::<store::ArchiveFailure>() {
        return Some((json!(reason), reason.next_action()));
    }
    let reason = error.downcast_ref::<store::ArchiveError>()?;
    Some((json!(reason), reason.next_action()))
}

fn fields(error: &Error) -> (Value, NextAction) {
    use NextAction::*;
    use RequestFailure::*;
    // First match wins, including errors wrapped in a more specific context.
    // Keep each typed cause next to its public payload and recovery action.
    macro_rules! diagnose {
        ($($ty:ty, $cause:pat => $detail:expr, $action:expr;)+) => {
            $(if let Some($cause) = error.downcast_ref::<$ty>() {
                return (json!($detail), $action);
            })+
        };
    }
    diagnose! {
        report::ResponseWrite, _ => ResponseWriteFailed, InspectResponses;
        crate::science::Problem, p => json!({
            "code": p.code(), "input": p.input(), "domain": "science"
        }), NextAction::science(p.kind());
    }
    if let Some(request) = error.downcast_ref::<RecoveryRequest>()
        && let Some(report) = request.fields(error)
    {
        return report;
    }
    diagnose! {
        session::RequestTooLarge, _ => SessionRequestTooLarge {
            maximum_bytes: session::LINE_LIMIT, terminal: true,
        }, SplitRequest;
    }
    if let Some(failure) = error.downcast_ref::<crate::execution::Failure>() {
        let mut detail = json!(failure);
        detail["domain"] = json!("execution");
        return (detail, failure.next_action());
    }
    diagnose! {
        crate::comparison::EmptyComparisonField, e => InvalidComparisonPlan { field: e.0 }, CheckStudy;
        crate::comparison::TrialRejection, e => e, CheckStudy;
        evaluation::DuplicateQueryReference, e => DuplicateQueryReference(e), CheckInput;
        evaluation::DuplicateArgument, e => DuplicateArgument { argument: e.0 }, CheckInput;
        evaluation::AssessmentLimitExceeded, e => AssessmentLimitExceeded(e), CheckLimits;
        crate::payload::CaptureFailure, e => e, e.next_action();
        store::InvalidScanBudget, e => InvalidScanBudget(e), CheckLimits;
        store::search::SearchError, e => json!({"code": e}), e.next_action();
    }
    if let Some((code, action)) = archive_issue(error) {
        return (json!({"code":code}), action);
    }
    diagnose! {
        evaluation::InvalidReceipt, e => InvalidReceipt { field: e.field }, CheckInput;
        projection::ProjectionError, e => json!({"code": e}), e.next_action();
        clap::Error, e => arguments(e), CheckArguments;
    }
    if let Some(failure) = error.downcast_ref::<serde_json::Error>()
        && !failure.is_io()
    {
        use serde_json::error::Category;
        let reason = match failure.classify() {
            Category::Eof => JsonIssue::Incomplete,
            Category::Data => JsonIssue::InvalidData,
            Category::Syntax => JsonIssue::Syntax,
            Category::Io => unreachable!(),
        };
        return (
            json!(InvalidJson {
                reason,
                line: failure.line(),
                column: failure.column()
            }),
            CheckJson,
        );
    }
    if let Some(failure) = error.downcast_ref::<crate::conformance::SuiteFailure>() {
        use crate::conformance::{SuiteDocument, SuiteFailure};
        let action = match failure {
            SuiteFailure::SuiteInventoryMismatch {
                document: SuiteDocument::Submissions,
                ..
            } => CheckInput,
            SuiteFailure::ConflictingSuitePins { .. } => VerifySourcePin,
            _ => CheckSuite,
        };
        return (json!(failure), action);
    }
    diagnose! {
        crate::conformance::SuiteLimit, e => SuiteLimit { limit: e }, CheckLimits;
        crate::kit::DigestMismatch, _ => KitPinMismatch, VerifySourcePin;
        store::InventoryBudgetExceeded, _ => ByteBudgetExhausted, IncreaseByteBudget;
        crate::wire::IdentityMismatch, e => IdentityMismatch { expected: e.0 }, VerifySourcePin;
        store::NotVisible, _ => json!({"code": store::ArchiveError::UnavailableInput}),
            store::ArchiveError::UnavailableInput.next_action();
        crate::wire::DecodeLimit, &limit => DecoderLimit { limit }, CheckLimits;
        CommandFailure, e => e, e.next_action();
    }
    if let Some(kind) = io_kind(error) {
        use std::io::ErrorKind;
        return match kind {
            ErrorKind::AlreadyExists => {
                let code = store::ArchiveFailure::OutputExists;
                (json!({"code":code}), code.next_action())
            }
            ErrorKind::NotFound => (json!(FileNotFound), CheckFile),
            ErrorKind::PermissionDenied => (json!(PermissionDenied), CheckFile),
            _ => (json!(IoError), CheckFile),
        };
    }
    (json!(CommandFailed), InspectFailure)
}

fn io_kind(error: &Error) -> Option<std::io::ErrorKind> {
    error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
        .or_else(|| {
            error
                .downcast_ref::<tempfile::PersistError>()
                .map(|e| e.error.kind())
        })
        .or_else(|| {
            error
                .downcast_ref::<serde_json::Error>()
                .and_then(|e| e.io_error_kind())
        })
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ArgumentIssue {
    UnknownArgument,
    UnknownCommand,
    MissingCommand,
    MissingArgument,
    Conflict,
    ValueCount,
    InvalidUtf8,
    MissingValue,
    InvalidValue,
    Other,
}

// A pair contains two distinct types, while clap applies one parser to every value.
pub(super) fn invalid_source_head() -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let mut error = clap::Error::raw(ErrorKind::ValueValidation, "invalid source head");
    error.insert(
        ContextKind::InvalidArg,
        ContextValue::String("--source".into()),
    );
    error
}

fn arguments(error: &clap::Error) -> Value {
    use ArgumentIssue as Issue;
    use clap::error::{ContextKind, ContextValue, ErrorKind::*};
    let reason = match error.kind() {
        UnknownArgument => Issue::UnknownArgument,
        InvalidSubcommand => Issue::UnknownCommand,
        MissingSubcommand | DisplayHelpOnMissingArgumentOrSubcommand => Issue::MissingCommand,
        MissingRequiredArgument => Issue::MissingArgument,
        ArgumentConflict => Issue::Conflict,
        TooManyValues | TooFewValues | WrongNumberOfValues => Issue::ValueCount,
        InvalidUtf8 => Issue::InvalidUtf8,
        InvalidValue
            if matches!(error.get(ContextKind::InvalidValue),
            Some(ContextValue::String(value)) if value.is_empty()) =>
        {
            Issue::MissingValue
        }
        InvalidValue | ValueValidation => Issue::InvalidValue,
        _ => Issue::Other,
    };
    let mut report = json!(RequestFailure::InvalidArguments { reason });
    for (key, value) in error.context() {
        let field = match key {
            ContextKind::InvalidArg => "arguments",
            ContextKind::PriorArg => "prior_arguments",
            ContextKind::InvalidSubcommand => "command",
            ContextKind::ValidValue => "allowed_values",
            ContextKind::SuggestedArg
            | ContextKind::SuggestedSubcommand
            | ContextKind::SuggestedValue => "suggestions",
            _ => continue,
        };
        let values = match value {
            ContextValue::String(text) => std::slice::from_ref(text),
            ContextValue::Strings(list) => list.as_slice(),
            _ => continue,
        };
        if values.is_empty() {
            continue;
        }
        if field == "command" {
            report[field] = json!(values.first());
        } else if matches!(key, ContextKind::InvalidArg | ContextKind::PriorArg) {
            // Clap supplies argument labels, e.g. "--budget <BUDGET>" or "<HEAD>".
            // Keep unknown tokens intact. Never inspect an error or usage sentence.
            let labels: Vec<_> = values
                .iter()
                .map(|label| {
                    if error.kind() == UnknownArgument {
                        label.clone()
                    } else if label.starts_with('<') || label.starts_with('[') {
                        label
                            .trim_end_matches("...")
                            .trim_matches(['<', '>', '[', ']'])
                            .to_ascii_lowercase()
                    } else {
                        label
                            .split_once(" <")
                            .map_or(label.as_str(), |(name, _)| name)
                            .to_owned()
                    }
                })
                .collect();
            report[field] = json!(labels);
        } else {
            report[field] = json!(values);
        }
    }
    report
}

#[derive(thiserror::Error, Debug, Serialize)]
#[error("recovering {descriptor} at {head}")]
pub(super) struct RecoveryRequest {
    pub(super) head: Id,
    pub(super) descriptor: Id,
    #[serde(skip)]
    pub(super) budget_bytes: u64,
}

impl RecoveryRequest {
    fn fields(&self, error: &Error) -> Option<(Value, NextAction)> {
        use crate::payload::{PayloadCheckOutcome::*, RecoveryDetail};
        use NextAction::*;
        use RequestFailure::*;
        let (failure, action) = match error.downcast_ref() {
            Some(BudgetExhausted) => (PayloadBudgetExhausted(self), IncreaseByteBudget),
            Some(InputUnavailable) => (PayloadInputUnavailable(self), ObtainReadableInput),
            Some(IntegrityMismatch) => (PayloadIntegrityMismatch(self), VerifyPayload),
            Some(InvalidDescriptor) => (InvalidPayloadDescriptor(self), CheckDescriptor),
            None if error
                .downcast_ref::<tempfile::PersistError>()
                .is_some_and(|e| e.error.kind() == std::io::ErrorKind::AlreadyExists) =>
            {
                let mut report = json!(self);
                let code = store::ArchiveFailure::OutputExists;
                report["code"] = json!(code);
                return Some((report, code.next_action()));
            }
            None => return None,
        };
        let mut report = json!(failure);
        match error.downcast_ref::<RecoveryDetail>() {
            Some(RecoveryDetail::Input(id)) => report["input"] = json!(id),
            Some(RecoveryDetail::RequiredBytes(bytes)) => {
                report["budget_bytes"] = json!(self.budget_bytes);
                report["required_bytes"] = json!(bytes);
            }
            None => {}
        }
        Some((report, action))
    }
}
