mod contract;
mod custody;
mod error;
mod projection;
mod report;
mod research;
mod science;
mod search;
mod session;
#[cfg(windows)]
mod windows_key;
use contract::{ArchiveAccess, ByteRange, Charges, Contract, Effect, FileRole, Retry, Single};
pub(crate) use contract::{ArgumentRules, Quantity};
use error::CommandFailure;
pub(crate) use error::NextAction;
pub use error::error_report;
use report::{Decision, Output};

use crate::prelude::*;
use crate::profile::SigningKey;
use crate::{
    conformance::SuiteDirectory,
    evaluation, kit,
    profile::{self, PUBLIC_ID, PublicKey},
    store::{Archive, ArchiveLimits, CatalogRef, HeadRef, RecordRef, Selection},
    wire::{MAX_BYTES, Record},
};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use serde::de::DeserializeOwned;
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
};

const ARCHIVE_ENV: &str = "NAO_ARCHIVE";
const DEFAULT_ARCHIVE: &str = "evidence.nao";
const AMBIGUOUS_ARCHIVE: &str = "evidence.sqlite";

#[derive(Serialize)]
struct Bootstrap {
    profile: Id,
    public: Id,
}

#[derive(Serialize)]
struct WorkingArchive<'a> {
    archive: Option<crate::store::ArchiveStatus>,
    path: &'a str,
}

#[derive(Parser)]
#[command(
    name = "nao",
    bin_name = "nao",
    disable_help_subcommand = true,
    version,
    about = "Store, exchange and evaluate immutable research evidence",
    after_help = "Local results use unique names. Reuse them at the same head and purpose, or expand a batch with nao refs. Use --full-ids for canonical data, saved evidence and exchange. Head arguments accept a lowercase digest prefix, @ for the sole working tip or @SOURCE. Record arguments accept readable prefixes at that head. Use b: for a blob and at least four digest digits. Use nao describe for the JSON command tree, nao describe COMMAND for a branch and nao describe --capabilities for limits and identities. Results carry status, next_action, effect, optional resume and data. Follow resume on continue_scan. Failures report one JSON object on stderr. Branch on status, code, next_action and typed details. The error text is for display only. The assess-session command reports individual request failures on stdout."
)]
struct Cli {
    /// Working archive, ignored by commands without a local archive. Defaults to the absolute NAO_ARCHIVE path, or evidence.nao here. Select --db explicitly if evidence.sqlite exists.
    #[arg(long, global = true)]
    #[arg(add = FileRole::Archive, implicit = "working_archive")]
    db: Option<PathBuf>,
    /// Return full canonical IDs. Local views otherwise use unique prefixes. Use refs to expand them.
    #[arg(long, global = true)]
    full_ids: bool,
    #[command(subcommand)]
    command: ArchiveCommand,
}

/// The complete CLI grammar, including the deferred command groups.
pub fn command() -> clap::Command {
    Cli::command()
}

/// Parse an argument vector including the program name. Help and version are
/// returned as clap control flow so the process can choose its own exit code.
pub fn execute(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<()> {
    let mut parser = command();
    let mut matches = parser.try_get_matches_from_mut(args)?;
    let operation = contract::selected(&parser, &matches)?;
    let args = Cli::from_arg_matches_mut(&mut matches)?;
    let db = match args.db {
        Some(path) => path,
        None if operation.archive == ArchiveAccess::None => PathBuf::new(),
        None => match std::env::var_os(ARCHIVE_ENV) {
            Some(path) => {
                let path = PathBuf::from(path);
                ensure!(
                    path.is_absolute(),
                    crate::store::ArchiveError::AmbiguousArchivePath
                );
                path
            }
            None => {
                ensure!(
                    !std::path::Path::new(AMBIGUOUS_ARCHIVE).try_exists()?,
                    crate::store::ArchiveError::AmbiguousArchivePath
                );
                PathBuf::from(DEFAULT_ARCHIVE)
            }
        },
    };
    dispatch(
        args.command,
        Output {
            path: &db,
            access: operation.archive,
            schema: operation.output,
            effect: operation.effect,
            full: args.full_ids,
        },
        &mut parser,
    )
}

#[derive(clap::Args)]
struct ConformanceLimits {
    /// Maximum bytes per cases file, evidence key, or serialized submission, including whitespace.
    #[arg(long, default_value_t = 256 * 1024 * 1024, add = Quantity::BYTES)]
    max_bytes: usize,
    /// Maximum total bytes of distinct referenced archive files. Each file is limited to 256 MiB.
    #[arg(long, default_value_t = crate::conformance::DEFAULT_ARCHIVE_BYTES, add = Quantity::BYTES)]
    max_archive_bytes: u64,
}

impl ConformanceLimits {
    fn suite_file(&self, directory: &SuiteDirectory, name: &str) -> Result<Vec<u8>> {
        read_limited(directory.file(name)?, self.max_bytes)
            .with_context(|| format!("reading {name} with --max-bytes {}", self.max_bytes))
    }

    fn identified<T: DeserializeOwned>(
        &self,
        directory: &SuiteDirectory,
        name: &str,
    ) -> Result<(T, Id)> {
        let bytes = self.suite_file(directory, name)?;
        Ok((serde_json::from_slice(&bytes)?, Id::blob(&bytes)))
    }
}

#[derive(Subcommand)]
#[command(defer = true)]
enum CaptureMode {
    /// Capture a complete file atomically for recover file or a scientific source-input.
    #[command(add = Contract::deposit("Id")
        .when("context", Contract::write(Effect::Deposited, "LinkedCapture")))]
    File(research::CaptureArguments),
    /// Append file batches to a stream. Retry with the same file, parent and offset.
    #[command(add = Contract::new(
        ArchiveAccess::Write, Effect::StreamAppended, Retry::UseOriginalParent, "StreamCapture"
    ))]
    Stream(custody::StreamArguments),
}

#[derive(Subcommand)]
#[command(defer = true)]
enum RecoverMode {
    /// Verify a complete chunked payload and recover it into a new file.
    ///
    /// On failure follow next_action. Compare required_bytes with budget_bytes before retrying.
    #[command(add = Contract::publish("u64"))]
    File {
        head: HeadRef,
        descriptor: RecordRef,
        #[arg(add = FileRole::NewFile)]
        output: PathBuf,
        #[arg(long, add = Quantity::BYTES)]
        bytes: u64,
    },
    /// Read exactly the selected byte range into a new file.
    #[command(add = Contract::publish("Empty"))]
    Stream {
        head: HeadRef,
        stream: RecordRef,
        #[arg(add = Quantity::BYTES)]
        offset: u64,
        #[arg(add = Quantity("bytes", Some(0), Some(crate::store::custody::BATCH_BYTES)))]
        length: usize,
        #[arg(add = FileRole::NewFile)]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
#[command(defer = true)]
enum ArchiveCommand {
    /// Append measurements and trace dependencies in pinned laboratory lineages.
    #[command(subcommand)]
    Custody(custody::Command),
    /// Admit scientific definitions, compute typed values or verify a disclosure.
    ///
    /// Create profiles with put. Use describe --capabilities for supported instructions,
    /// measurement_profile and limits. Read the science specification for typed fields,
    /// goal-type, recorded and unmeasured operands, distinct identities and projections.
    #[command(subcommand)]
    Science(science::Command),
    /// Verify a signed observation against its plan, procedure and artifacts.
    ///
    /// The policy must admit the plan and both signers. Only observed supplies output.
    #[command(add = Contract::read("ExecutionEvidence"))]
    VerifyExecution {
        head: HeadRef,
        policy: Id,
        plan: Id,
        signature: RecordRef,
    },
    /// Describe all commands or one path, such as custody append.
    ///
    /// Match specification_id to the pinned index. Resolve string arguments in shared,
    /// apply metadata_defaults and use positions for operands. See specification --resolve for schemas.
    #[command(add = Contract::independent("CommandTree").when("capabilities", Contract::independent("Capabilities")))]
    Describe {
        /// Command names in order after nao. Omit to inspect the complete parser.
        path: Vec<String>,
        /// Return the compiled protocol capabilities, limits and specification identity only.
        #[arg(long, conflicts_with = "path")]
        capabilities: bool,
    },
    /// Write the versioned specification index or select offline content.
    #[command(add = Contract::independent("Specification").raw("original_bytes")
        .when("resource", Contract::independent("Resource").raw("original_bytes")))]
    Specification {
        /// Return a named module from the index.
        #[arg(long)]
        module: Option<String>,
        /// Merge the module and its prerequisites, or all modules if none was selected.
        #[arg(long)]
        resolve: bool,
        /// Write the original index, module or resource bytes without a result wrapper.
        #[arg(long, conflicts_with = "resolve")]
        raw: bool,
        /// Return a resource by its index-relative path.
        #[arg(long, conflicts_with_all = ["module", "resolve"])]
        resource: Option<String>,
    },
    /// Run all cases in an externally pinned bootstrap package.
    ///
    /// On vector_mismatch, read the checked cases from data in the diagnostic on stderr.
    #[command(add = Contract::independent("VectorResults"))]
    Kit {
        /// JSON kit file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "Kit" })]
        file: PathBuf,
        sha256: String,
    },
    /// Run public conformance queries in a clean archive per pinned .nao file.
    #[command(add = Contract::independent("Submissions").raw("submission"))]
    Suite {
        /// Write only the bounded submission JSON for direct input to grade.
        #[arg(long)]
        raw: bool,
        #[arg(add = FileRole::Suite)]
        directory: PathBuf,
        #[command(flatten)]
        work: crate::conformance::SuiteWork,
        #[command(flatten)]
        limits: ConformanceLimits,
    },
    /// Grade verdicts and evidence independently against a pinned suite.
    ///
    /// Keep explicit null results. Inspect differences and evidence_failures, including
    /// the grade in stderr data on conformance_disagreement.
    #[command(add = Contract::independent("GradeReport"))]
    Grade {
        /// Directory containing the cases and their expected evidence.
        #[arg(add = FileRole::Suite)]
        directory: PathBuf,
        /// JSON submission file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "Submissions" })]
        submission: PathBuf,
        /// Require this independently obtained conformance suite ID before grading.
        #[arg(long)]
        expected_suite: Option<Id>,
        #[command(flatten)]
        limits: ConformanceLimits,
    },
    /// Create a working archive or validate the existing one.
    #[command(add = Contract::update(Effect::ArchiveReady, "Bootstrap"))]
    Init,
    /// Expand local names to full canonical IDs, in order. Never use a prefix as an independent pin.
    ///
    /// Pass records or b: payloads at --head (default @), --local for unsealed objects,
    /// --snapshots for registered heads, or --receipts for private custody receipts.
    #[command(add = Contract::read("IdList"))]
    Refs {
        #[arg(unless = &["snapshots","receipts"])]
        objects: Vec<RecordRef>,
        #[arg(long, num_args=1.., conflicts_with_all=["objects","receipts","head","local","purpose"])]
        snapshots: Vec<HeadRef>,
        #[arg(long, num_args=1.., conflicts_with_all=["objects","snapshots","head","local","purpose"])]
        receipts: Vec<CatalogRef>,
        #[arg(long, implicit = "sole_working_tip")]
        head: Option<HeadRef>,
        #[arg(long, conflicts_with_all=["head","purpose"])]
        local: bool,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Show the active archive, full snapshot and count of deposited objects awaiting a snapshot.
    #[command(add = Contract::new(
        ArchiveAccess::Inspect, Effect::None, Retry::ReadAgain, "WorkingArchive"
    ))]
    Status,
    /// Store a file atomically or append it to a stream in recoverable batches.
    #[command(subcommand)]
    Capture(CaptureMode),
    /// Recover a complete file or an exact stream range into a new file.
    #[command(subcommand)]
    Recover(RecoverMode),
    /// Generate plans from a question, a generator and optional inputs without executing them.
    ///
    /// Supply an operation budget and proposal limit. Use integer-estimates for whole costs and labels.
    #[command(add = Contract::write(Effect::Deposited, "GeneratedPlans"))]
    Propose {
        head: HeadRef,
        policy: Id,
        /// JSON request file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "ProposalRequest" })]
        request: PathBuf,
    },
    /// Deposit exact payload bytes and return their ID and local availability.
    #[command(add = Contract::deposit("BlobDeposit"))]
    Blob {
        #[arg(add = FileRole::Bytes,add = ByteRange(None, Some(MAX_BYTES)))]
        file: PathBuf,
        #[arg(long, implicit = "public")]
        access: Option<Id>,
    },
    /// Deposit an opaque canonical wire record.
    #[command(add = Contract::deposit("Id"))]
    Wire {
        #[arg(add = FileRole::WireRecord)]
        file: PathBuf,
    },
    /// Deposit a research document from JSON with unique object keys.
    #[command(add = Contract::deposit("Id"))]
    Put {
        /// JSON document file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "Document" })]
        file: PathBuf,
        /// Resolve input links at this snapshot. Otherwise use ordinary local objects.
        #[arg(long, implicit = "local_records")]
        head: Option<HeadRef>,
        /// Require the research profile ID reported by describe --capabilities. All record kinds use it.
        #[arg(long, implicit = "research_profile")]
        profile: Option<Id>,
        /// Access descriptor ID. Defaults to public read access.
        #[arg(long, implicit = "public")]
        access: Option<Id>,
    },
    /// Seal the local inventory, or the readable dependencies of selected roots.
    #[command(add = Contract::snapshot())]
    Snapshot {
        #[arg(unless = &["continue_tip"], implicit = "sole_full_tip_source", add = ByteRange::SOURCE)]
        source: Option<String>,
        #[arg(long)]
        parent: Vec<HeadRef>,
        /// Continue the sole full local tip, inferring the source if omitted. On no_full_tip,
        /// create a full snapshot. On ambiguous_tip, choose a source or an explicit parent.
        #[arg(long = "continue", conflicts_with_all = ["parent", "root"])]
        continue_tip: bool,
        /// Select an object and its transitive inputs. Repeat for multiple roots.
        #[arg(long)]
        root: Vec<RecordRef>,
        /// Aggregate logical byte allowance for the selected contents and policies.
        #[arg(long, needs = "root", add = Quantity::BYTES, implicit = ArchiveLimits::default().bytes)]
        max_bytes: Option<u64>,
        /// Work allowance for selecting roots, policies and dependencies.
        #[arg(long, needs = "root", add = Quantity::STEPS, implicit = ArchiveLimits::default().steps)]
        max_steps: Option<u64>,
    },
    /// Find structural candidates at a snapshot or page through its inventory.
    ///
    /// Pass SearchQuery as JSON, e.g. {"filter":{"text":{"phrase":"mass balance"}},"limit":10}.
    /// Combine all, any, not, kind, subject, scope, id, text, field and link. For example
    /// {"field":{"path":["samples",0,"mass"],"test":{"range":{"min":1}}}} or
    /// {"link":{"direction":"out","role":"method","filter":{"subject":"control"}}}.
    /// Use index for repeated searches. Check limited and follow resume even on empty pages.
    /// Pass data.head and a hit's id to show. Use --full-ids for durable references.
    /// For --inventory COUNT omit QUERY, optionally supply --filter FILE and retain limited from every page.
    #[command(add = Contract::read("SearchPage").when("inventory", Contract::read("RecordPage")))]
    Search(search::SearchArguments),
    /// Build or extend a local index of readable records for repeated searches.
    #[command(add = Contract::write(Effect::Indexed, "SearchIndexReport")
        .when("drop", Contract::write(Effect::IndexDropped, "Id")))]
    Index {
        /// Full snapshot ID, unique digest prefix, @ or @SOURCE.
        #[arg(long, default_value = "@")]
        head: HeadRef,
        /// Regenerate postings from the selected snapshot without using predecessor indexes.
        #[arg(long)]
        rebuild: bool,
        /// Stop after this many index blocks. Repeat with the returned full head to resume.
        #[arg(long, add = Quantity("blocks", Some(1), None))]
        blocks: Option<usize>,
        /// Remove the published index and any build checkpoint at this exact snapshot.
        #[arg(long, conflicts_with_all = ["rebuild", "blocks"])]
        drop: bool,
    },
    /// List snapshots, branch parents and current record visibility in ID order.
    ///
    /// Resolve --record prefixes at --head. Use --tips SOURCE for the current tips of one source.
    #[command(add = Contract::read("HistoryPage").when("tips", Contract::read("IdList")))]
    History {
        /// List only the private, mutable branch tips of this source for local recovery.
        #[arg(long, value_name = "SOURCE", add = ByteRange::SOURCE, conflicts_with_all = ["record","head"])]
        tips: Option<String>,
        #[arg(long)]
        record: Option<RecordRef>,
        /// Resolve the record prefix here. Defaults to the unique working tip.
        #[arg(long, needs = "record", implicit = "sole_working_tip")]
        head: Option<HeadRef>,
        #[arg(long)]
        after: Option<CatalogRef>,
        #[arg(long, default_value_t = 100, add = Quantity::HEADS)]
        limit: usize,
    },
    /// Inspect fields by ID or lowercase prefix. Use @ for the sole working tip.
    #[command(add = Contract::read("Document").when("output", Contract::publish("Empty")))]
    Show {
        head: HeadRef,
        id: RecordRef,
        /// Write the exact permitted bytes of a record or blob to a new file without decoding.
        #[arg(long, add = FileRole::NewFile)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Follow a question to plans, observations, arguments, signed reports and assessments.
    ///
    /// Separate authored_text from the structured proposition. Check coverage_reasons
    /// and relation_problems. Verify native reports with replay and judge notices with assess.
    /// Signer trust is local. Use recover file to verify the contents of readable chunks.
    #[command(add = Contract::read("QuestionView"))]
    Question(research::QuestionArguments),
    /// Trace required inputs and the unresolved frontier at a snapshot.
    ///
    /// Combine notice_targets across pages, inspect dependencies.frontier and run assess for applicability.
    #[command(add = Contract::read("ArgumentGraph"))]
    Explain {
        head: HeadRef,
        id: RecordRef,
        /// Resume the record scan at the same snapshot.
        #[arg(long, value_name = "CURSOR")]
        after: Option<crate::store::RecordCursor>,
        #[arg(long, default_value_t = 1000, add = Quantity("steps", Some(1), None))]
        budget: usize,
        #[arg(long, default_value_t = 32, add = Quantity("levels", None, None))]
        depth: usize,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Check arguments under a recipient policy and save a replayable receipt.
    ///
    /// List each argument once, in evaluation order. The step budget allows up to 100,000.
    /// The shared byte_limit defaults to 64 MiB and accepts up to 128 MiB.
    /// Inspect coverage_reasons and unscanned_records_from. byte_budget_exhausted leaves no receipt.
    ///
    /// For evidence, pin the same rule as evidence-rule on the claim and science-rule on the argument.
    /// Use score_only for a forecast. Read each score under its condition. A checker contributes
    /// a typed value without voting. Bind a consumed condition to compare like readings.
    /// See the assessment specification for corrections, grants and resource accounting.
    #[command(add = Contract::write(Effect::ReceiptSaved, "AssessmentReport")
        .when("explain_warrants", Contract::write(Effect::ReceiptSaved, "WarrantReport")))]
    Assess {
        head: HeadRef,
        /// JSON query file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "AssessmentQuery" })]
        query: PathBuf,
        /// Include readable arguments, citing records and review details, keyed by ID.
        /// Source payloads can be retrieved separately with show --output.
        #[arg(long)]
        explain_warrants: bool,
    },
    /// Assess JSON lines of head and query in one archive with the limits of assess.
    ///
    /// Read one result or diagnostic per line. A line over 64 KiB including newline ends the session.
    #[command(add = Contract::new(
        ArchiveAccess::Write, Effect::ReceiptSaved, Retry::InspectFrames, "AssessmentReport"
    ).lines("SessionRequest"))]
    AssessSession,
    /// Check a receipt at its historical horizon with the saved limits. Use reassess for later evidence.
    #[command(add = Contract::read("ReceiptReplay"))]
    Replay(research::ReplayArguments),
    /// Re-evaluate a query at a new pin, inheriting unspecified limits, and save a linked successor.
    #[command(add = Contract::write(Effect::ReceiptSaved, "Reassessment"))]
    Reassess(research::ReassessArguments),
    /// Verify a .nao at an independent pin in isolation. Signer admission remains separate.
    #[command(add = Contract::read("ArchiveReport"))]
    Open {
        head: Id,
        /// Check only these read-only members and their required profiles and policies.
        #[arg(long)]
        member: Vec<Id>,
        #[command(flatten)]
        limits: ArchiveLimits,
    },
    /// Publish a fresh .nao at an exact pin. Inventory and source metadata remain visible.
    #[command(add = Contract::publish("ArchiveReport"))]
    Extract {
        head: Id,
        #[arg(add = FileRole::NewArchive)]
        output: PathBuf,
        /// Include roots, direct references to them, their inputs, signatures and notices.
        #[arg(long, conflicts_with = "member")]
        root: Vec<Id>,
        /// Omit specific records or payloads. Their identities remain in the pinned inventory.
        #[arg(long, conflicts_with_all=["member", "root"])]
        omit: Vec<Id>,
        /// Grant point reads only. The receiver must name the same pin and members.
        #[arg(long)]
        member: Vec<Id>,
        #[command(flatten)]
        limits: ArchiveLimits,
    },
    /// Merge pinned archives atomically. Retry the same request after interruption.
    ///
    /// Repeat --source FILE EXPECTED_HEAD in order. source_index is zero-based.
    #[command(add = Contract::update(Effect::Merged, "ArchiveReports"))]
    Merge {
        /// The snapshot ID must come from an independent source.
        #[arg(long, required = true, num_args = 2, value_names = ["FILE", "EXPECTED_HEAD"], add = FileRole::Archive)]
        source: Vec<std::ffi::OsString>,
        /// Admit only these point reads from one source. No redistribution.
        #[arg(long, add = Single("source"))]
        member: Vec<Id>,
        #[command(flatten)]
        limits: ArchiveLimits,
    },
    /// Seal a shared horizon over exactly these local and merged snapshots.
    #[command(add = Contract::write(Effect::SnapshotSealed, "Id"))]
    Join {
        #[arg(required = true)]
        heads: Vec<HeadRef>,
        #[command(flatten)]
        limits: ArchiveLimits,
    },
    /// Sign a registered scoring hull or selected values from a replayed receipt in a new .nao.
    ///
    /// Verify the attestation under an independently admitted key. Retry the same request and path.
    #[command(add = Contract::write(Effect::ProjectionPublished, "DisclosureReport"))]
    Project {
        head: Id,
        receipt: Id,
        #[arg(add = FileRole::Seed)]
        key: PathBuf,
        #[arg(add = FileRole::NewArchive)]
        output: PathBuf,
        /// DisclosureSelection JSON file or - for stdin. Publish only the supplied
        /// subject, scope and named values from receipt, claim or a replay dependency.
        /// Each path selects a whole value, including any nested data. The signature
        /// role is selected-fields. No score or scientific judgment is inferred.
        /// Optional preserves binds an issued interpretation and a method.
        /// Publish the method ID and its matching result, keeping the interpretation ID private.
        #[arg(long, add = FileRole::Json { schema: "DisclosureSelection" })]
        select: Option<PathBuf>,
        /// Access descriptor signed into the disclosure. Defaults to read only.
        #[arg(long, implicit = "public")]
        access: Option<Id>,
    },
    /// Trace a correction. The report separates unresolved IDs from the unscanned snapshot suffix.
    #[command(add = Contract::read("Impact"))]
    Impact {
        head: HeadRef,
        notice: RecordRef,
        /// Check cross-archive identity or input correction authority under a recipient policy.
        #[arg(long)]
        policy: Option<Id>,
        /// Shared logical byte allowance for evidence, profiles and grants.
        #[arg(long, default_value_t = evaluation::default_byte_limit(), add = Quantity("bytes", Some(0), Some(evaluation::MAX_EVALUATION_BYTE_LIMIT)))]
        byte_limit: usize,
        /// Bound the record scan and each proof dependency walk.
        #[arg(long, default_value_t = 10000, add = Quantity::STEPS)]
        budget: usize,
    },
    /// Run a registered comparison on signed evidence under a recipient policy.
    ///
    /// Use defined-study for protected tasks signed by a trial-controller. Use evidence-comparison
    /// for named inputs without exposure or resource guarantees. Both accept study-check
    /// and criterion. Inspect calculation and criterion_met on the returned Derivation.
    #[command(add = Contract::write(Effect::Deposited, "Id"))]
    Compare {
        head: HeadRef,
        /// JSON request file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "ComparisonRequest" })]
        request: PathBuf,
        /// Independently trusted trial-controller or comparison-witness public key.
        controller_key: PublicKey,
        /// Require this rule on the sealed plan. No fallback to a weaker rule.
        #[arg(long, value_enum, default_value = crate::comparison::DEFINED_STUDY)]
        rule: crate::comparison::ComparisonRule,
        /// Recipient policy admitting the sealed programs and required inputs.
        #[arg(long)]
        policy: Id,
    },
    /// Review receipt provenance, independence, timing and corrections. Use custody trace for links.
    ///
    /// Supply horizon, policy and cases. Each argument needs a signed origin. Pin origin by label
    /// or argument map, or inspect argument_origins. Use group and independent_roles for independence.
    /// Pin inputs at commitment.cutoff and exact links in bindings. Add plan for controlled release
    /// and concealed_roles for extra outcomes. Pin claim and checker for shared-context metadata.
    /// Current standing is the default. Historical checks require present access. Inspect each rejection.
    #[command(add = Contract::read("Review"))]
    Review {
        /// JSON request file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "ReviewRequest" })]
        request: PathBuf,
    },
    /// Create a private ML-DSA-44-v1 file (ASCII scheme, NUL, 32 fresh seed bytes).
    #[command(add = Contract::new(
        ArchiveAccess::None, Effect::FilePublished, Retry::InspectOutput, "PublicKey"
    ))]
    Keygen {
        #[arg(add = FileRole::NewSeed)]
        output: PathBuf,
    },
    /// Attest to the exact original record under a role and scope.
    #[command(
        long_about = "Attest to the exact original record under a role and scope. Use role notice-search-exclusion and scope notice-coverage to certify that a readable record is outside direct notice discovery."
    )]
    #[command(add = Contract::write(Effect::Deposited, "Id"))]
    Sign {
        head: Id,
        id: Id,
        #[arg(add = FileRole::Seed)]
        key: PathBuf,
        role: String,
        #[arg(add = ByteRange::NONEMPTY)]
        scope: String,
    },
    /// Verify a current ML-DSA-44-v1 attestation under an explicitly trusted public key.
    #[command(
        long_about = "Verify a current ML-DSA-44-v1 attestation under an explicitly trusted public key. For a notice-search-exclusion attestation, the target must be in the selected inventory and its bytes may be unavailable."
    )]
    #[command(add = Contract::read("Empty"))]
    Verify {
        head: Id,
        attestation: Id,
        target: Id,
        role: String,
        scope: String,
        public_key: PublicKey,
    },
    /// Erase a payload and persist its local withdrawal marker.
    #[command(add = Contract::write(Effect::Withdrawn, "Empty"))]
    Withdraw { id: Id },
}
fn load_json(path: &Path, limit: usize) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        read_limited(std::io::stdin().lock(), limit)
    } else {
        load(path, limit)
    }
}

fn load(path: &Path, limit: usize) -> Result<Vec<u8>> {
    read_limited(File::open(path)?, limit)
}

fn read_limited(source: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut b = vec![];
    source
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut b)?;
    ensure!(
        b.len() <= limit,
        CommandFailure::FileLimit {
            maximum_bytes: limit
        }
    );
    Ok(b)
}
fn input<T: DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&load_json(p, MAX_BYTES)?)?)
}

fn request_head(db: &Archive, bytes: &[u8], field: &str) -> Result<Id> {
    let request = profile::unique_json::from_slice(bytes)?;
    let text = serde_json::from_value::<String>(request[field].clone())?;
    db.resolve_head_ref(
        &text
            .parse()
            .map_err(|_| crate::store::ArchiveError::InvalidReference)?,
    )
}

fn notice_exclusion(role: &str, scope: &str) -> Result<bool> {
    use evaluation::notice_coverage::{ROLE, SCOPE};
    match (role, scope) {
        (ROLE, SCOPE) => Ok(true),
        (ROLE, _) => Err(CommandFailure::InvalidAttestationScope.into()),
        _ => Ok(false),
    }
}

const KEY_PREFIX: &[u8] = b"ML-DSA-44-v1\0";
const KEY_BYTES: usize = KEY_PREFIX.len() + 32;

fn signing_key(path: &Path) -> Result<SigningKey> {
    let seed: [u8; 32] = load(path, KEY_BYTES)?
        .strip_prefix(KEY_PREFIX)
        .ok_or(CommandFailure::InvalidSigningSeed)?
        .try_into()
        .map_err(|_| CommandFailure::InvalidSigningSeed)?;
    Ok(SigningKey::from_seed(seed))
}

fn output_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn publish<T>(path: &Path, write: impl FnOnce(&mut File) -> Result<T>) -> Result<T> {
    let mut staged = tempfile::NamedTempFile::new_in(output_directory(path))?;
    let result = write(staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    staged.persist_noclobber(path)?;
    Ok(result)
}
fn output(path: &Path, data: &[u8]) -> Result<()> {
    publish(path, |f| Ok(f.write_all(data)?))
}

fn capabilities(public: Id) -> serde_json::Value {
    json!({
        "cli": contract::capabilities(),
        "search": search::capabilities(),
        "version": env!("CARGO_PKG_VERSION"),
        "specification": {"path":crate::SPECIFICATION_PATH, "id":Id::blob(crate::SPECIFICATION)},
        "wire_limits": {"bytes":MAX_BYTES,"depth":crate::wire::MAX_DEPTH,"terms":crate::wire::MAX_TERMS,
            "research_json_depth":crate::profile::MAX_JSON_DEPTH},
        "archive": crate::store::archive_capabilities(),
        "capabilities": ["carrier","archive-custody","profile-reader","evaluator","assessment-session","custody-stream-tail-extension",crate::comparison::DEFINED_STUDY,crate::comparison::EVIDENCE_COMPARISON],
        "kits": {"A":kit::pin()},
        "profile": *profile::PROFILE_ID,
        "public": public,
        "receipt_evaluator": evaluation::EVALUATOR_ID,
        "science": science::capabilities(),
        "science_problems": crate::science::Problem::catalogue(),
        "assessment_limits": {
            "dependency_depth": crate::store::EVIDENCE_DEPTH,
            "max_steps": evaluation::MAX_EVALUATION_STEPS,
            "default_bytes": evaluation::default_byte_limit(),
            "max_bytes": evaluation::MAX_EVALUATION_BYTE_LIMIT,
        },
        "notice_coverage": {
            "role": evaluation::notice_coverage::ROLE,
            "scope": evaluation::notice_coverage::SCOPE,
        },
        "argument_bindings": evaluation::Method::bindings(),
    })
}

impl Archive {
    fn resolve_heads(&self, heads: &[HeadRef]) -> Result<IdSet> {
        self.with_read_view(|| heads.iter().map(|h| self.resolve_head_ref(h)).collect())
    }

    /// Resolve both selectors and run the caller's operation within one read view.
    fn at_record<T>(
        &self,
        head: HeadRef,
        record: RecordRef,
        purpose: &str,
        read: impl FnOnce(Id, Id) -> Result<T>,
    ) -> Result<T> {
        self.at_head(&head, |id| {
            read(id, self.resolve_record_ref(id, &record, purpose)?)
        })
    }
}

fn dispatch(command: ArchiveCommand, out: Output, parser: &mut clap::Command) -> Result<()> {
    use ArchiveCommand::*;
    let db_path = out.path;
    let effect = out.effect;
    let public = *PUBLIC_ID;
    let writer = || Archive::open_existing(db_path);
    let reader = || Archive::open_for_read(db_path);
    match command {
        Custody(group) => custody::run(group, out),
        Science(group) => science::run(group, out),
        Refs {
            objects,
            snapshots,
            receipts,
            head,
            local,
            purpose,
        } => {
            let db = reader()?;
            ensure!(
                objects.len() + snapshots.len() + receipts.len()
                    <= crate::store::MAX_PREFIX_CANDIDATES,
                crate::store::ArchiveError::ReferenceLimit
            );
            effect.print(db.with_read_view(|| {
                if !snapshots.is_empty() {
                    return snapshots
                        .iter()
                        .map(|pin| db.resolve_head_ref(pin))
                        .collect::<Result<Vec<_>>>();
                }
                if !receipts.is_empty() {
                    return receipts.iter().map(|r| db.resolve_custody_ref(r)).collect();
                }
                let head = (!local)
                    .then(|| db.resolve_head_ref(&head.unwrap_or_default()))
                    .transpose()?;
                db.references(head, &purpose).resolve_all(&objects)
            })?)
        }
        VerifyExecution {
            head,
            policy,
            plan,
            signature,
        } => out.at(head, "read", |db, pin, scope| {
            let proof = db.verify_execution(pin, policy, plan, scope.resolve(&signature)?)?;
            out.prepare(
                scope,
                &proof,
                Decision::check_results(proof.output.is_none()),
            )
        }),
        Specification {
            module,
            raw,
            resolve,
            resource,
        } => {
            let selected = module
                .as_deref()
                .map(|name| {
                    crate::specification::module(name).with_context(|| {
                        CommandFailure::UnknownModule {
                            module: name.to_owned(),
                        }
                    })
                })
                .transpose()?;
            if resolve {
                return effect.print(crate::specification::resolve(module.as_deref())?);
            }
            if let Some(path) = resource {
                let bytes = crate::specification::resource(&path)
                    .context(CommandFailure::UnknownResource { resource: path })?;
                if !raw {
                    return effect.print(std::str::from_utf8(bytes)?);
                }
                return effect.encoded(bytes, true);
            }
            effect.encoded(selected.unwrap_or(crate::SPECIFICATION), raw)
        }
        Describe {
            path,
            capabilities: facts,
        } => {
            if facts {
                effect.print(capabilities(public))
            } else {
                effect.print(contract::describe(parser, &path)?)
            }
        }
        Kit { file, sha256 } => {
            let cases = kit::test(&load_json(&file, MAX_BYTES)?, &sha256)
                .context(CommandFailure::InvalidKit)?;
            effect.checked(
                &cases,
                Decision::Complete,
                cases
                    .iter()
                    .any(|c| !c.matches)
                    .then_some(CommandFailure::VectorMismatch),
            )
        }
        Suite {
            raw,
            directory,
            limits,
            work,
        } => {
            let directory = SuiteDirectory::open(&directory)?;
            let cases = serde_json::from_slice(&limits.suite_file(&directory, "cases.json")?)?;
            let report = crate::conformance::report(
                &directory,
                &cases,
                limits.max_bytes,
                &work,
                limits.max_archive_bytes,
            )?;
            effect.encoded(&report, raw)
        }
        Grade {
            directory,
            submission,
            expected_suite,
            limits,
        } => {
            let directory = SuiteDirectory::open(&directory)
                .context("expected a conformance suite directory")?;
            let (cases, cases_id) = limits.identified(&directory, "cases.json")?;
            let (expected, evidence_id) = limits.identified(&directory, "evidence.json")?;
            let suite_id = crate::conformance::suite_id(
                &directory,
                &cases,
                cases_id,
                evidence_id,
                limits.max_archive_bytes,
            )?;
            if let Some(expected_suite) = expected_suite {
                ensure!(
                    expected_suite == suite_id,
                    CommandFailure::SuitePinMismatch {
                        expected_suite,
                        actual_suite: suite_id
                    }
                );
            }
            let receipts = {
                let limit = limits.max_bytes;
                let bytes = load_json(&submission, limit).with_context(|| {
                    format!("reading {} with --max-bytes {limit}", submission.display())
                })?;
                serde_json::from_slice(&bytes)?
            };
            let grade = crate::conformance::grade(&cases, &expected, &receipts)?;
            #[derive(Serialize)]
            struct GradeReport<'a> {
                suite_id: Id,
                #[serde(flatten)]
                grade: &'a crate::conformance::Grade,
            }
            effect.checked(
                &GradeReport {
                    suite_id,
                    grade: &grade,
                },
                Decision::Complete,
                (grade.correct != grade.total).then_some(CommandFailure::ConformanceDisagreement),
            )
        }
        Keygen { output: path } => {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed)
                .map_err(|e| anyhow::anyhow!("operating system randomness: {e}"))?;
            let key = SigningKey::from_seed(seed);
            let seed = [KEY_PREFIX, &seed].concat();
            #[cfg(windows)]
            windows_key::publish_seed(&path, &seed)?;
            #[cfg(not(windows))]
            output(&path, &seed)?;
            effect.print(key.verifying_key())
        }
        Capture(CaptureMode::File(args)) => {
            let source = File::open(args.file)?;
            if let Some(target) = args.context {
                out.deposit(|db| {
                    db.capture_for_in(
                        source,
                        &args.media,
                        args.chunk_size,
                        crate::payload::CaptureContext {
                            target: db.local_record_ref(&target)?,
                            note: args.note.as_deref(),
                            access: args.access,
                        },
                    )
                })
            } else {
                Archive::update(db_path, |db| {
                    db.deferred_batch(|| {
                        let id = db.capture_payload(
                            source,
                            &args.media,
                            args.chunk_size,
                            args.access.unwrap_or(public),
                        )?;
                        out.complete(db.references(None, "read"), id)
                    })
                })?
                .send()
            }
        }
        Capture(CaptureMode::Stream(args)) => {
            let db = writer()?;
            let report = out.detail(
                db.references(None, "read"),
                custody::capture_stream(&db, args),
            )?;
            out.complete(db.references(Some(report.head), "read"), report)?
                .send()
        }
        Recover(RecoverMode::Stream {
            head,
            stream,
            offset,
            length,
            output: path,
        }) => {
            let db = reader()?;
            output(
                &path,
                &db.at_record(head, stream, "read", |head, stream| {
                    db.custody_range(head, stream, offset, length)
                })?,
            )?;
            effect.print(())
        }
        Recover(RecoverMode::File {
            head,
            descriptor,
            output: path,
            bytes,
        }) => {
            let db = reader()?;
            let (head, descriptor) = db.at_record(head, descriptor, "read", |h, d| Ok((h, d)))?;
            effect.print(
                out.detail(
                    db.references(Some(head), "read"),
                    publish(&path, |file| {
                        db.materialize(head, descriptor, "read", bytes, file)
                    })
                    .context(error::RecoveryRequest {
                        head,
                        descriptor,
                        budget_bytes: bytes,
                    }),
                )?,
            )
        }
        Propose {
            head,
            policy,
            request,
        } => {
            let bytes = load_json(&request, MAX_BYTES)?;
            out.at(head, "read", |db, pin, scope| {
                let request = scope.decode("ProposalRequest", &bytes)?;
                out.complete(
                    db.references(None, "read"),
                    db.propose(pin, policy, &request)?,
                )
            })
        }
        Init => {
            Archive::update(db_path, |_| Ok(()))?;
            effect.print(Bootstrap {
                profile: *profile::PROFILE_ID,
                public,
            })
        }
        Status => {
            let absolute = std::path::absolute(db_path)?;
            // Reject a path that JSON cannot represent before opening the archive
            // or writing any part of a successful response.
            let path = absolute
                .to_str()
                .context(CommandFailure::InvalidArchivePathEncoding)?;
            if !absolute.try_exists()? {
                return effect.send(
                    &WorkingArchive {
                        path,
                        archive: None,
                    },
                    Decision::Open(NextAction::InitializeArchive),
                );
            }
            out.run(|db| {
                out.complete(
                    db.references(None, "read"),
                    WorkingArchive {
                        path,
                        archive: Some(db.status()?),
                    },
                )
            })
        }
        Blob { file, access } => {
            let bytes = load(&file, MAX_BYTES)?;
            out.run(|db| {
                let deposit = db.blob(&bytes, access.unwrap_or(public))?;
                let scope = db.references(None, "read");
                match deposit.availability {
                    crate::store::ObjectAvailability::Withdrawn => Output {
                        effect: Effect::None,
                        ..out
                    }
                    .prepare(
                        scope,
                        &deposit,
                        Decision::Open(NextAction::ObtainIndependentAccess),
                    ),
                    crate::store::ObjectAvailability::Available => out.complete(scope, deposit),
                }
            })
        }
        Wire { file } => {
            let bytes = load(&file, MAX_BYTES)?;
            let r = Record::decode(&bytes).context(CommandFailure::InvalidWireRecord)?;
            out.deposit(|db| db.record(&r))
        }
        Put {
            file,
            head,
            access,
            profile,
        } => {
            let bytes = load_json(&file, MAX_BYTES)?;
            out.deposit(|db| {
                let pin = head
                    .as_ref()
                    .map(|h| db.active_manifest_id(db.resolve_head_ref(h)?))
                    .transpose()?;
                let mut document: Document =
                    db.references(pin, "read").decode("Document", &bytes)?;
                if let Some(id) = profile {
                    ensure!(
                        document.profile.is_none_or(|pin| pin == id),
                        CommandFailure::ProfileConflict
                    );
                    document.profile = Some(id);
                }
                let record = document
                    .encode(access.unwrap_or(public))
                    .context(CommandFailure::InvalidDocument)?;
                db.record(&record)
            })
        }
        Snapshot {
            source,
            parent,
            root,
            continue_tip,
            max_bytes,
            max_steps,
        } => out.deposit(|db| {
            if continue_tip {
                return db.continue_local_tip_in(source.as_deref());
            }
            let source = source.as_deref().context("snapshot source is required")?;
            let parents = db.resolve_heads(&parent)?;
            if root.is_empty() {
                return db.snapshot_id(source, parents);
            }
            let roots = db
                .references(None, "read")
                .resolve_all(&root)?
                .into_iter()
                .collect();
            let defaults = ArchiveLimits::default();
            let limits = ArchiveLimits {
                bytes: max_bytes.unwrap_or(defaults.bytes),
                steps: max_steps.unwrap_or(defaults.steps),
            };
            db.selected_snapshot_with_limits_in(source, parents, roots, limits)?
                .id()
        }),
        Search(args) => search::run(args, out),
        Index {
            head,
            rebuild,
            blocks,
            drop,
        } => {
            if drop {
                out.at(head, "read", |db, pin, scope| {
                    db.drop_search_index(pin)?;
                    out.complete(scope, pin)
                })
            } else {
                search::build_index(head, rebuild, blocks, out)
            }
        }
        History {
            tips,
            record,
            head,
            after,
            limit,
        } => out.run(|db| {
            let after = after
                .as_ref()
                .map(|pos| db.resolve_history_ref(pos))
                .transpose()?;
            if let Some(source) = tips {
                let tips = db.custody_tips(&source, after, limit)?;
                let resume = tips.last().filter(|_| tips.len() == limit);
                return out.prepare(db.references(None, "read"), &tips, Decision::page(resume));
            }
            let (scope, record) = match record {
                Some(r) => {
                    let (pin, id) = db.history_record(head, r)?;
                    (pin, Some(id))
                }
                None => (None, None),
            };
            let page = db.history(record, after, limit)?;
            let out = if scope.is_none() && record.is_some() {
                Output {
                    schema: "UnscopedHistory",
                    ..out
                }
            } else {
                out
            };
            out.prepare(
                db.references(scope, "read"),
                &page,
                Decision::page(page.after),
            )
        }),
        Show {
            head,
            id,
            purpose,
            output: path,
        } => {
            if let Some(path) = path {
                let db = reader()?;
                let bytes = db.at_record(head, id, &purpose, |head, id| {
                    db.resolve(head, id, &purpose)
                })?;
                output(&path, &bytes)?;
                effect.print(())
            } else {
                out.at(head, &purpose, |db, pin, scope| {
                    out.complete(scope, db.read(pin, scope.resolve(&id)?, &purpose)?)
                })
            }
        }
        Question(args) => out.at(args.head.unwrap_or_default(), "read", |db, pin, scope| {
            let mut view = db.question(pin, scope.resolve(&args.id)?, args.budget, args.policy)?;
            if !args.trusted_readback_key.is_empty() {
                view.assess_readback_signers(&args.trusted_readback_key.into_iter().collect());
            }
            out.prepare(scope, &view, Decision::question(&view, args.budget))
        }),
        Explain {
            head,
            id,
            budget,
            depth,
            purpose,
            after,
        } => out.at(head, &purpose, |db, pin, scope| {
            let graph =
                db.argument_graph(pin, scope.resolve(&id)?, &purpose, budget, depth, after)?;
            out.prepare(scope, &graph, Decision::graph(&graph))
        }),
        Assess {
            head,
            query,
            explain_warrants,
        } => {
            let bytes = load_json(&query, MAX_BYTES)?;
            out.at(head, "read", |db, head, scope| {
                let input = scope.decode::<evaluation::QueryInput>("AssessmentQuery", &bytes)?;
                let q = evaluation::Query::try_from(input)?;
                let report = db.assess_and_deposit_in(head, &q, None)?;
                let decision = Decision::assessment(&report);
                if !explain_warrants {
                    return out.prepare(scope, &report, decision);
                }
                #[derive(Serialize)]
                struct WarrantReport<'a> {
                    #[serde(flatten)]
                    report: &'a evaluation::AssessmentReport,
                    warrant_records: BTreeMap<Id, Option<Document>>,
                }
                let horizon = db.inventory(head)?;
                let mut warrant_records = BTreeMap::new();
                for view in report.receipt.arguments() {
                    for id in view?.warrant_records() {
                        warrant_records
                            .entry(id)
                            .or_insert_with(|| horizon.read(id).ok());
                    }
                }
                out.prepare(
                    scope,
                    &WarrantReport {
                        report: &report,
                        warrant_records,
                    },
                    decision,
                )
            })
        }
        AssessSession => session::serve(
            &writer()?,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            out,
        ),
        Replay(args) => out.run(|db| {
            let (scope, report, out) = match args.head {
                Some(pin) => {
                    let head = db.resolve_head_ref(&pin)?;
                    let scope = db.references(Some(head), "read");
                    let report = db.inventory(head)?.replay(scope.resolve(&args.receipt)?)?;
                    (scope, report, out)
                }
                None => {
                    let report = db.replay_local_assessment(db.local_record_ref(&args.receipt)?)?;
                    (
                        db.references(Some(report.head), "read"),
                        report,
                        Output {
                            schema: "LocalReplay",
                            ..out
                        },
                    )
                }
            };
            let frame = out.prepare(scope, &report, Decision::replay(&report))?;
            frame.checked(
                (args.require_match && !report.matches).then_some(CommandFailure::ReplayMismatch),
            )
        }),
        Reassess(args) => {
            let limits = args.limits;
            evaluation::validate_limits(
                limits.budget.unwrap_or_default(),
                limits.byte_limit.unwrap_or_default(),
            )?;
            out.at(args.head, "read", |db, pin, scope| {
                let receipt = scope.resolve(&args.receipt)?;
                let arguments = scope.resolve_all(&args.argument)?;
                let assessment =
                    db.reassess_with_limits_in(pin, receipt, &arguments, args.at, limits)?;
                out.prepare(scope, &assessment, Decision::reassessment(&assessment))
            })
        }
        Open {
            head,
            member,
            limits,
        } => {
            let report = if member.is_empty() {
                Archive::open_verified(db_path, head, limits)?.1
            } else {
                Archive::memory()?.merge_points(
                    &reader()?,
                    head,
                    member.into_iter().collect(),
                    limits,
                )?
            };
            effect.send(&report, Decision::exchange(std::slice::from_ref(&report)))
        }
        Extract {
            head,
            output,
            root,
            omit,
            member,
            limits,
        } => {
            let selection = if !root.is_empty() {
                Selection::Roots(root.into_iter().collect())
            } else if !omit.is_empty() {
                Selection::Except(omit.into_iter().collect())
            } else if !member.is_empty() {
                Selection::Points(member.into_iter().collect())
            } else {
                Selection::All
            };
            let report = reader()?.extract(head, output, &selection, limits)?;
            effect.send(&report, Decision::exchange(std::slice::from_ref(&report)))
        }
        Merge {
            source,
            member,
            limits,
        } => {
            let (pairs, rest) = source.as_chunks::<2>();
            ensure!(
                rest.is_empty() && (member.is_empty() || pairs.len() == 1),
                crate::store::ArchiveFailure::InvalidSelection
            );
            // Validate every pin before opening the first file. Paths are native OS strings.
            let sources = pairs
                .iter()
                .map(|[path, pin]| Some((path, pin.to_str()?.parse::<Id>().ok()?)))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(error::invalid_source_head)?;
            let mut opened = Vec::with_capacity(sources.len());
            for (source_index, (path, expected_head)) in sources.into_iter().enumerate() {
                let db = Archive::open_for_read(path).context(crate::store::ArchiveInput {
                    source_index,
                    expected_head,
                })?;
                opened.push((db, expected_head));
            }
            let inputs: Vec<_> = opened.iter().map(|(db, pin)| (db, *pin)).collect();
            let members = (!member.is_empty()).then(|| member.into_iter().collect());
            let merge = |db: &Archive| db.merge_selected(&inputs, members, limits);
            let results = if db_path.try_exists()? {
                merge(&writer()?)?
            } else {
                Archive::fresh(db_path, merge)?
            };
            effect.send(&results, Decision::exchange(&results))
        }
        Join { heads, limits } => {
            out.deposit(|db| db.joint_snapshot_with_limits(db.resolve_heads(&heads)?, limits))
        }
        Project {
            head,
            receipt,
            key,
            output: path,
            select,
            access,
        } => {
            let selection = select.as_deref().map(input).transpose()?;
            effect.print(projection::project(
                &writer()?,
                head,
                receipt,
                &signing_key(&key)?,
                &path,
                access.unwrap_or(public),
                selection.as_ref(),
            )?)
        }
        Impact {
            head,
            notice,
            policy,
            budget,
            byte_limit,
        } => out.at(head, "read", |db, pin, scope| {
            let trace =
                db.impact_with_limits(pin, scope.resolve(&notice)?, budget, byte_limit, policy)?;
            out.prepare(scope, &trace, Decision::impact(&trace))
        }),
        Compare {
            head,
            request,
            controller_key,
            rule,
            policy,
        } => {
            let bytes = load_json(&request, MAX_BYTES)?;
            out.at(head, "read", |db, pin, scope| {
                let request = scope.decode("ComparisonRequest", &bytes)?;
                let result = db.compare_registered(
                    &db.head(pin)?,
                    &request,
                    &[controller_key].into(),
                    policy,
                    rule,
                )?;
                out.complete(db.references(None, "read"), result)
            })
        }
        Review { request } => {
            let bytes = load_json(&request, MAX_BYTES)?;
            out.run(|db| {
                let head = request_head(db, &bytes, "horizon")?;
                let scope = db.references(Some(head), "read");
                let request = scope.decode("ReviewRequest", &bytes)?;
                let review = db.review_evidence(&request)?;
                let rejected = review.rows.iter().any(|row| row.rejection.is_some());
                out.prepare(scope, &review, Decision::check_results(rejected))
            })
        }
        Sign {
            head,
            id,
            key,
            role,
            scope,
        } => {
            let db = writer()?;
            let snapshot = db.head(head)?;
            if notice_exclusion(&role, &scope)? {
                return effect.print(db.certify_notice_search_exclusion(
                    &snapshot,
                    id,
                    &signing_key(&key)?,
                )?);
            }
            db.resolve(&snapshot, id, "read")?;
            ensure!(!scope.is_empty(), CommandFailure::InvalidAttestationScope);
            let attestation = profile::attest(
                id,
                &scope,
                &role,
                profile::RESEARCH_POLICY,
                &signing_key(&key)?,
            )?;
            let signed = if matches!(role.as_str(), "procedure" | "readback") {
                crate::store::InventoryReader::materialized(&db, &snapshot).deposit_derived(
                    &attestation,
                    &mut crate::store::ReadBudget::standard(),
                    None,
                )?
            } else {
                db.document(&attestation, public)?
            };
            effect.print(signed)
        }
        Verify {
            head,
            attestation,
            target,
            role,
            scope,
            public_key,
        } => {
            let db = reader()?;
            if notice_exclusion(&role, &scope)? {
                db.verify_notice_search_exclusion(
                    &db.head(head)?,
                    target,
                    attestation,
                    &[public_key].into(),
                )
                .context(CommandFailure::VerificationFailed)?;
                return effect.print(());
            }
            db.resolve(head, target, "read")?;
            db.read(head, attestation, "read")?
                .attested_by(target, &scope, &role, Some(&[public_key].into()))
                .context(CommandFailure::VerificationFailed)?;
            effect.print(())
        }
        Withdraw { id } => {
            writer()?.withdraw(id)?;
            effect.print(())
        }
    }
}
