//! Machine-readable failures shared by command stderr and JSON-line sessions.
use super::{Effect, Retry, custody, projection, report, session};
use crate::{evaluation, store, wire::Id};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum NextAction {
    #[serde(rename = "none")]
    Done,
    InitializeArchive,
    ContinueScan,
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
    pub(super) fn science(kind: crate::science::ProblemCode) -> Self {
        use crate::science::ProblemCode::*;
        use NextAction::*;
        match kind {
            Budget | Depth | Limit | ByteBudget | ModuleLimit | ModuleMemory | MachineLimit => {
                CheckLimits
            }
            Unavailable | UncheckedSource | UnboundEvidence | AuditRequired
            | UnverifiedExecution => ObtainMissingEvidence,
            Unadmitted | UnadmittedArgument | UnadmittedMapping | UnadmittedAuditor
            | UnapprovedMachine | UnapprovedModule => CheckPolicy,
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

#[derive(thiserror::Error, Debug, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub(super) enum CommandFailure {
    #[error("unknown command path component {command}")]
    UnknownCommandPath {
        path: Vec<String>,
        command: String,
        available: Vec<String>,
    },
    #[error("unknown specification module {module}")]
    UnknownModule { module: String },
    #[error("unknown specification resource {resource}")]
    UnknownResource { resource: String },
    #[error("status requires a UTF-8 archive path")]
    InvalidArchivePathEncoding,
    #[error("file budget exhausted")]
    FileLimit { maximum_bytes: usize },
    #[error("invalid research document")]
    InvalidDocument,
    #[error("invalid bootstrap kit")]
    InvalidKit,
    #[error("invalid canonical wire record")]
    InvalidWireRecord,
    #[error("conflicting document profile")]
    ProfileConflict,
    #[error("expected raw 32-byte signing seed")]
    InvalidSigningSeed,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("invalid attestation scope")]
    InvalidAttestationScope,
    #[error("expected stream end {requested_offset}, found {end_offset}")]
    StreamOffsetMismatch {
        requested_offset: u64,
        end_offset: u64,
    },
    #[error("empty raw stream")]
    EmptyStream,
    #[error("invalid federation size or duplicate federation head")]
    InvalidFederation,
    #[error("record access mismatch")]
    RecordAccessMismatch,
    #[error("unexpected member identifier")]
    MemberMismatch { expected: Id, actual: Id },
    #[error("vector mismatch")]
    VectorMismatch,
    #[error("conformance suite ID differs from --expected-suite")]
    SuitePinMismatch {
        expected_suite: Id,
        actual_suite: Id,
    },
    #[error("conformance disagreement")]
    ConformanceDisagreement,
    #[error("saved receipt differs from replay")]
    ReplayMismatch,
}

impl CommandFailure {
    fn action(&self) -> NextAction {
        use CommandFailure::*;
        use NextAction::*;
        match self {
            UnknownCommandPath { .. } => CheckArguments,
            UnknownModule { .. } | UnknownResource { .. } => SelectSpecificationItem,
            InvalidArchivePathEncoding => SelectArchiveExplicitly,
            FileLimit { .. } => CheckLimits,
            InvalidSigningSeed => CheckFile,
            VerificationFailed | InvalidAttestationScope => CheckSignature,
            StreamOffsetMismatch { .. } => CheckStreamOffset,
            MemberMismatch { .. } | SuitePinMismatch { .. } => VerifySourcePin,
            RecordAccessMismatch => ResolveAccessConflict,
            VectorMismatch | ConformanceDisagreement | ReplayMismatch => CheckResults,
            InvalidDocument | InvalidKit | InvalidWireRecord | ProfileConflict | EmptyStream
            | InvalidFederation => CheckInput,
        }
    }
}

/// Describe a command failure. Only the display string is free text.
pub fn error_report(error: &anyhow::Error) -> Value {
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
    report["status"] = json!("failed");
    report["next_action"] = json!(action);
    report["error"] = json!(format!("{error:#}"));
    report
}

fn fields(error: &anyhow::Error) -> (Value, NextAction) {
    use NextAction::*;
    use RequestFailure::*;
    if error.is::<report::ResponseWrite>() {
        return (json!(ResponseWriteFailed), InspectResponses);
    }
    if let Some(problem) = error.downcast_ref::<crate::science::Problem>() {
        let action = NextAction::science(problem.kind());
        return (
            json!({"code":problem.code(),"input":problem.input(),"domain":"science"}),
            action,
        );
    }
    if let Some(request) = error.downcast_ref::<RecoveryRequest>()
        && let Some(report) = request.fields(error)
    {
        return report;
    }
    if error.is::<session::RequestTooLarge>() {
        return (
            json!(SessionRequestTooLarge {
                maximum_bytes: session::LINE_LIMIT,
                terminal: true,
            }),
            SplitRequest,
        );
    }
    if let Some(failure) = error.downcast_ref::<crate::execution::Failure>() {
        use crate::execution::Failure::*;
        let action = match failure {
            UnverifiedProcedure | UntrustedWorker => CheckPolicy,
            InvalidExecutionProof | ExecutionCostMismatch | ExecutionPlanMismatch => CheckInput,
        };
        let mut detail = json!(failure);
        detail["domain"] = json!("execution");
        return (detail, action);
    }
    if let Some(&crate::comparison::EmptyComparisonField(field)) = error.downcast_ref() {
        return (json!(InvalidComparisonPlan { field }), CheckStudy);
    }
    if let Some(rejection) = error.downcast_ref::<crate::comparison::TrialRejection>() {
        return (json!(rejection), CheckStudy);
    }
    if let Some(duplicate) = error.downcast_ref::<evaluation::DuplicateQueryReference>() {
        return (json!(DuplicateQueryReference(duplicate)), CheckInput);
    }
    if let Some(&evaluation::DuplicateArgument(argument)) = error.downcast_ref() {
        return (json!(DuplicateArgument { argument }), CheckInput);
    }
    if let Some(limit) = error.downcast_ref::<evaluation::AssessmentLimitExceeded>() {
        return (json!(AssessmentLimitExceeded(limit)), CheckLimits);
    }
    if let Some(failure) = error.downcast_ref::<crate::payload::CaptureFailure>() {
        use crate::payload::CaptureFailure::*;
        let action = match failure {
            ChunkLimit { .. } => IncreaseChunkSize,
            WithdrawnChunk { .. } => ObtainIndependentAccess,
        };
        return (json!(failure), action);
    }
    if let Some(limit) = error.downcast_ref::<store::InvalidScanBudget>() {
        return (json!(InvalidScanBudget(limit)), CheckLimits);
    }
    if let Some(reason) = error.downcast_ref::<store::search::SearchError>() {
        use store::search::SearchError::*;
        let action = match reason {
            InvalidSearch => CheckInput,
            SearchLimit => CheckLimits,
            InvalidSearchCursor => RestartRecordScan,
            InvalidSearchIndex => RebuildSearchIndex,
        };
        return (json!({"code":reason}), action);
    }
    if let Some(reason) = error.downcast_ref::<store::ArchiveFailure>() {
        use store::ArchiveFailure::*;
        let action = match reason {
            StepLimit => IncreaseBudget,
            ByteLimit => IncreaseByteBudget,
            PinMismatch => VerifySourcePin,
            AccessConflict => ResolveAccessConflict,
            OutputExists | InvalidOutput => ChooseNewOutput,
            InvalidEvidence => VerifySourceArchive,
            InvalidSelection => CheckArchiveSelection,
            PointScope => ObtainIndependentAccess,
        };
        return (json!({"code":reason}), action);
    }
    if let Some(&evaluation::InvalidReceipt { field, .. }) = error.downcast_ref() {
        return (json!(InvalidReceipt { field }), CheckInput);
    }
    if let Some(condition) = error.downcast_ref::<store::ArchiveError>() {
        use store::ArchiveError::*;
        let action = match condition {
            AmbiguousArchivePath | ArchiveNotFound => SelectArchiveExplicitly,
            ArchiveReadFailed | UnsupportedArchiveSchema => VerifySourceArchive,
            UnknownSnapshot | InvalidSnapshotParent => VerifySourcePin,
            AmbiguousHeadReference => SelectSnapshotExplicitly,
            AmbiguousRecordReference => ExtendReference,
            ReferenceLimit | DisclosureLimit => CheckLimits,
            UnknownCustodyReceipt => CheckArchiveSelection,
            UnsupportedReviewPolicy | UnsupportedImpactPolicy => CheckPolicy,
            TooManyParents => CheckLimits,
            CaptureAccessConflict => ResolveAccessConflict,
            UnsupportedReceiptEvaluator
            | UnsupportedProfile
            | ExpectedReceipt
            | ExpectedQuestion
            | ExpectedNotice
            | MissingNoticeTarget
            | InvalidCaptureContext
            | InvalidDisclosureSelection => CheckInput,
            ReceiptHorizonNotAdmitted => SpecifyEnclosingSnapshot,
            ReceiptInventoryOutsideView | SnapshotManifestWithdrawn => ObtainMissingEvidence,
            ProjectionMappingAccessWithdrawn => ObtainIndependentAccess,
            AmbiguousTip => SelectSnapshotExplicitly,
            NoFullTip | NoSnapshot => CreateSnapshot,
            InvalidRecordCursor => RestartRecordScan,
            InvalidPageBudget | InvalidTipLimit => CheckLimits,
            InvalidWithdrawal
            | ExpectedRecord
            | InvalidCapture
            | InvalidObject
            | RetiredProfile
            | InvalidSourceName
            | InvalidCustodyBatch
            | CustodySourceMismatch
            | InvalidStreamBlock
            | InvalidStreamRange => CheckInput,
            StreamConflict => CheckStreamOffset,
            StreamRangeLimit | CustodyBatchByteLimit => SplitRequest,
            ObjectConflict => ResolveAccessConflict,
            UnavailableInput => ObtainReadableInput,
        };
        return (json!({"code":condition}), action);
    }
    if let Some(condition) = error.downcast_ref::<projection::ProjectionError>() {
        use projection::ProjectionError::*;
        return (
            json!({"code":condition}),
            match condition {
                OutputBusy => RetryRequest,
                OutputExists => ChooseNewOutput,
                PublicationPending => RetryPublication,
            },
        );
    }
    if let Some(syntax) = error.downcast_ref::<clap::Error>() {
        return (arguments(syntax), CheckArguments);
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
    if let Some(limit) = error.downcast_ref::<crate::conformance::SuiteLimit>() {
        return (json!(SuiteLimit { limit }), CheckLimits);
    }
    if error.is::<crate::kit::DigestMismatch>() {
        return (json!(KitPinMismatch), VerifySourcePin);
    }
    if error.is::<store::InventoryBudgetExceeded>() {
        return (json!(ByteBudgetExhausted), IncreaseByteBudget);
    }
    if let Some(&crate::wire::IdentityMismatch(expected)) = error.downcast_ref() {
        return (json!(IdentityMismatch { expected }), VerifySourcePin);
    }
    if error.is::<store::NotVisible>() {
        return (
            json!({"code":store::ArchiveError::UnavailableInput}),
            ObtainReadableInput,
        );
    }
    if let Some(&limit) = error.downcast_ref::<crate::wire::DecodeLimit>() {
        return (json!(DecoderLimit { limit }), CheckLimits);
    }
    if let Some(condition) = error.downcast_ref::<CommandFailure>() {
        return (json!(condition), condition.action());
    }
    if let Some(kind) = io_kind(error) {
        use std::io::ErrorKind;
        return match kind {
            ErrorKind::AlreadyExists => (
                json!({"code":store::ArchiveFailure::OutputExists}),
                ChooseNewOutput,
            ),
            ErrorKind::NotFound => (json!(FileNotFound), CheckFile),
            ErrorKind::PermissionDenied => (json!(PermissionDenied), CheckFile),
            _ => (json!(IoError), CheckFile),
        };
    }
    (json!(CommandFailed), InspectFailure)
}

fn io_kind(error: &anyhow::Error) -> Option<std::io::ErrorKind> {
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
    fn fields(&self, error: &anyhow::Error) -> Option<(Value, NextAction)> {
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
                report["code"] = json!(store::ArchiveFailure::OutputExists);
                return Some((report, ChooseNewOutput));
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
