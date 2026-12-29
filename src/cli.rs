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
use report::Decision;

use crate::{
    evaluation, kit,
    profile::{self, Document, PUBLIC, PublicKey},
    store::{Archive, ArchiveLimits, HeadRef, RecordRef, Selection},
    wire::{Id, MAX_BYTES, Record},
};
use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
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
    after_help = "Local head arguments accept a lowercase digest prefix, @ for the sole working tip or @SOURCE. Local record arguments accept readable digest prefixes at that head. Use at least four digits. Use nao describe for the JSON command tree with argument types and nao describe COMMAND for one branch. Use nao describe --capabilities for protocol limits and identities. Results carry status, next_action, effect, optional resume and data. Failures report one JSON object on stderr. Branch on status, code, next_action and typed details. The error text is for display only. The assess-session command reports individual request failures on stdout."
)]
struct Cli {
    /// Working archive, ignored by commands without a local archive. Defaults to the absolute NAO_ARCHIVE path, or evidence.nao here. Select --db explicitly if evidence.sqlite exists.
    #[arg(long, global = true)]
    #[arg(add = FileRole::Archive, implicit = "working_archive")]
    db: Option<PathBuf>,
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
    dispatch(args.command, db, operation.effect, &mut parser)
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
    fn suite_file(
        &self,
        directory: &crate::conformance::SuiteDirectory,
        name: &str,
    ) -> Result<Vec<u8>> {
        read_limited(directory.file(name)?, self.max_bytes)
            .with_context(|| format!("reading {name} with --max-bytes {}", self.max_bytes))
    }

    fn identified<T: DeserializeOwned>(
        &self,
        directory: &crate::conformance::SuiteDirectory,
        name: &str,
    ) -> Result<(T, Id)> {
        let bytes = self.suite_file(directory, name)?;
        Ok((serde_json::from_slice(&bytes)?, Id::blob(&bytes)))
    }
}

#[derive(Subcommand)]
#[command(defer = true)]
enum CaptureMode {
    /// Capture a complete file atomically. Use its descriptor for recover file or as
    /// source-input with an optional byte_range on a scientific occurrence.
    #[command(add = Contract::deposit("Id")
        .when("context", Contract::write(Effect::Deposited, "LinkedCapture")))]
    File(research::CaptureArguments),
    /// Capture a file in committed batches. Retry with the same file, parent and offset.
    /// length and sha256 describe the input file. start_offset and end_offset locate its bytes.
    #[command(add = Contract::new(
        ArchiveAccess::Write, Effect::StreamAppended, Retry::UseOriginalParent, "StreamCapture"
    ))]
    Stream {
        #[arg(add = ByteRange::SOURCE)]
        source: String,
        stream: Id,
        #[arg(add = FileRole::Bytes)]
        file: PathBuf,
        #[arg(long)]
        parent: HeadRef,
        /// Continue at this exact byte offset. Without it, the stream must be empty at the parent.
        #[arg(long, add = Quantity::BYTES, implicit = 0)]
        append_at: Option<u64>,
        /// Block access policy. Defaults to the stream descriptor’s policy at the parent head.
        #[arg(long, implicit = "stream_policy")]
        access: Option<Id>,
    },
}

#[derive(Subcommand)]
#[command(defer = true)]
enum RecoverMode {
    /// Verify and recover a complete chunked payload into a new file.
    ///
    /// Payload and output_exists errors identify the head, descriptor and next_action. payload_budget_exhausted
    /// reports budget_bytes and required_bytes. payload_input_unavailable identifies
    /// the unreadable input. Check invalid_payload_descriptor or payload_integrity_mismatch
    /// before retrying. On output_exists, select a new path.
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
        stream: Id,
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
    /// Apply versioned definitions. Author data types, assumptions and evaluators with put.
    /// For proofs bind the Claim's goal-type link to the result type. Its qualifier
    /// selects a field (default goal). With a fixed checker the predicate derivable
    /// can use its result type directly. Other goals can be descriptive text.
    /// Rules can compare recorded fields, count distinct identities, trace shared
    /// parents and compare projected sequences on decimal or exact rational grids.
    /// Name each difference operand with role. In a predicate rule, list operands
    /// in recorded only when the claim concerns the fields as documented.
    /// A calibrated rule may list auxiliary observation roles in unmeasured.
    /// This keeps their metadata independent of the measurement while retaining
    /// concealment and any explicit measurement or calibration on the record.
    /// To declare measurement coordinates on ordinary observations and reports,
    /// add the exact capabilities.science.measurement_profile link. Free-form
    /// report explanations remain separate from the checked values.
    /// Use distinct with roles to check named difference inputs by record ID or key.
    /// Link a question, plan or context directly to typed data and rule applications.
    /// Admit the rule and any units by ID.
    #[command(subcommand)]
    Science(science::Command),
    /// Verify a signed observation against a recipient-admitted plan and its artifacts.
    /// Choose a policy that admits this plan, its procedure signer and its readback signer.
    /// The signature identifies the readback attestation. Only observed supplies output.
    /// Failed, aborted, interrupted and partial attempts require a trace. A not-executed
    /// report has zero spending and no trace.
    #[command(add = Contract::read("ExecutionEvidence"))]
    VerifyExecution {
        head: HeadRef,
        policy: Id,
        plan: Id,
        signature: RecordRef,
    },
    /// Return the executable command tree, or the branch at a path such as custody append.
    /// Use the argument names as argv tokens, the positions for operands and the
    /// resolved specification's schema definitions for typed requests and results.
    ///
    /// Match specification_id to the pinned index. Resolve string arguments
    /// in shared, then fill missing fields from metadata_defaults.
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
    /// Compare receipts with adjudicated evidence, including the full typed judgment when present.
    /// Use the published schema. Keep explicit null results and supply each set member once.
    /// Inspect differences and evidence_failures separately. Each failed case has a typed
    /// evidence_failures entry when the evidence comparison fails, even on a matching verdict.
    ///
    /// On conformance_disagreement, read the grade from data in the diagnostic on stderr.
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
    #[command(add = Contract::new(
        ArchiveAccess::CreateOrWrite, Effect::ArchiveReady, Retry::RepeatIdentical, "Bootstrap"
    ))]
    Init,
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
    /// Generate new plans without executing them. Supply question, generator, optional
    /// named inputs, proposal limit and operation budget as JSON. A question pins its
    /// objective as research JSON. Select integer-estimates on the question only
    /// when actions and objectives are labels and costs count whole units.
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
    /// Search readable research records at one snapshot using a SearchQuery JSON object.
    /// For example {"filter":{"text":{"phrase":"mass balance"}},"limit":10}.
    /// Combine all, any, not, kind, subject, scope, id, text, field and link.
    /// For a field use {"field":{"path":["samples",0,"mass"],"test":{"range":{"min":1}}}}.
    /// For navigation use {"link":{"direction":"out","role":"method","filter":{"subject":"control"}}}.
    /// Hits are structural candidates. Check limited and finish all pages before
    /// drawing conclusions about coverage. Use index for repeated searches.
    ///
    /// For an inventory page use --inventory COUNT instead of QUERY, optionally
    /// with --filter FILE. Count every record position and report unreadable ones
    /// separately. Accumulate excluded across all pages, including empty ones.
    #[command(add = Contract::read("SearchPage").when("inventory", Contract::read("RecordPage")))]
    Search(search::SearchArguments),
    /// Build a local search index for one snapshot, reusing verified append batches.
    /// An incomplete disclosure stays limited. No search data travels with exchange.
    #[command(add = Contract::new(ArchiveAccess::Write, Effect::Indexed, Retry::RepeatIdentical, "SearchIndexReport"))]
    Index {
        /// Full snapshot ID, unique digest prefix, @ or @SOURCE.
        #[arg(long, default_value = "@")]
        head: HeadRef,
        /// Discard incremental work and regenerate every posting for the selected snapshot.
        #[arg(long)]
        rebuild: bool,
    },
    /// Browse registered snapshots in ID order, including branches and declared parents.
    /// Use a full record ID or resolve its prefix against --head. Readable reports
    /// present access separately at each listed snapshot. It implies no scientific standing.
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
        after: Option<Id>,
        #[arg(long, default_value_t = 100, add = Quantity::HEADS)]
        limit: usize,
    },
    /// Inspect typed research fields at a fixed snapshot.
    /// Use a full ID or a lowercase digest prefix. @ selects the sole working tip.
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
    /// Inspect a question and its linked plans, evidence, execution reports, claims and assessments.
    /// Keep authored_text separate from each structured proposition in text.
    ///
    /// Readback attestations identify signatures valid under the named key. The recipient decides
    /// which signers to trust. The view follows verified signatures on reported observations and calibration corrections
    /// and notices targeting those signatures. Use assess to check their effect under a policy.
    /// Links preserve roles and qualifiers for visible records and verified evidence blobs
    /// checked within the budget. Chunk availability reports read access at this snapshot within the
    /// scan budget. Materialize the file to verify its complete contents.
    /// assessment_status distinguishes external, native and invalid_native assessment reports.
    /// Native status describes a readable report. Use replay to verify it.
    /// coverage_reasons reports candidate_budget, record_budget or dependency_budget when
    /// --budget limits the result, byte_budget at the fixed byte limit, and
    /// unavailable_record or unavailable_input when data cannot be read.
    /// For relation_unknown inspect relation_problems and the charged relation_operations.
    #[command(add = Contract::read("QuestionView"))]
    Question(research::QuestionArguments),
    /// Trace required input edges and the unresolved frontier.
    /// Combine notice_targets across pages before matching against visited dependencies.
    /// dependencies.frontier maps IDs to step_budget, depth_limit or unavailable_input
    /// reason arrays. Increase the indicated limits or obtain readable inputs.
    /// Candidate notices identify possible uses. Use assess to establish applicability.
    #[command(add = Contract::read("ArgumentGraph"))]
    Explain {
        head: HeadRef,
        id: RecordRef,
        /// Resume the record scan at the same snapshot.
        #[arg(long, value_name = "HEAD/RECORD")]
        after: Option<crate::store::RecordCursor>,
        #[arg(long, default_value_t = 1000, add = Quantity("steps", Some(1), None))]
        budget: usize,
        #[arg(long, default_value_t = 32, add = Quantity("levels", None, None))]
        depth: usize,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Save an assessment receipt with checked query limits.
    ///
    /// The query accepts a step budget up to 100,000. The combined byte_limit for scans,
    /// origin lookups and source-permission checks defaults to 64 MiB and accepts up to 128 MiB.
    /// List each argument once, in evaluation order. Repeated IDs return duplicate_argument.
    /// The evaluator applies that step budget separately to notice discovery, each argument
    /// and any primary judgment, synthesis and named interpretations.
    ///
    /// To compute with original evidence, link the same admitted rule from the claim
    /// (evidence-rule) and the defined-rule argument (science-rule). A calibration
    /// operand selects all applicable replacements under the receiving policy.
    /// Their evaluations share the argument budget. Use score_only on the claim
    /// for a forecast without a scientific verdict. Inspect each branch's score
    /// and condition separately from the claim result. The score instruction
    /// provides no operand for a later step or prerequisite. Bind original
    /// observations as inputs. A context link alone supplies no checked value.
    ///
    /// coverage_reasons groups record IDs by step_budget, byte_budget, unavailable_record,
    /// unavailable_input, depth_limit or unresolved_notice. A budget stop at unscanned_records_from
    /// covers the remaining suffix. Unavailable records may be absent, restricted or opaque.
    ///
    /// A limit above the maximum returns assessment_limit_exceeded. If the remaining bytes
    /// cannot cover required permission checks, byte_budget_exhausted leaves no receipt.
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
    /// Assess JSON lines containing head and query using one open archive.
    /// Each request returns one result with the assessment in data or a failure diagnostic.
    /// Reuses verified record decoding while applying the same limits and checks as assess.
    /// Invalid JSON or UTF-8 returns invalid_json for that line. A request over
    /// 64 KiB including the newline ends the session with session_request_too_large on stderr.
    #[command(add = Contract::new(
        ArchiveAccess::Write, Effect::ReceiptSaved, Retry::InspectFrames, "AssessmentReport"
    ).lines("SessionRequest"))]
    AssessSession,
    /// Compare the receipt with a replay on its historical horizon. Use reassess to evaluate a later snapshot.
    /// coverage_reasons describes this replay using the saved query limits.
    #[command(add = Contract::read("ReceiptReplay"))]
    Replay(research::ReplayArguments),
    /// Re-evaluate a saved query at the given snapshot and save a linked successor receipt.
    /// Inherit each limit unless overridden. Returns coverage_reasons as in assess.
    #[command(add = Contract::write(Effect::ReceiptSaved, "Reassessment"))]
    Reassess(research::ReassessArguments),
    /// Verify a .nao against an independently known snapshot, rebuilding evidence in isolation.
    /// A complete inventory does not imply full scientific disclosure or signer admission.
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
    /// Merge pinned .nao archives in one transaction. Retry the same request after interruption.
    /// Use one --source FILE EXPECTED_HEAD pair per archive, in input order.
    /// On source failure, source_index is zero-based and expected_head identifies the requested pin.
    #[command(add = Contract::new(
        ArchiveAccess::CreateOrWrite, Effect::Merged, Retry::RepeatIdentical, "ArchiveReports"
    ))]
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
    /// Sign a disclosure from a replayed receipt and write a fresh .nao.
    /// Use --select for named values. Otherwise disclose a registered scoring hull.
    /// Verify the returned attestation under an independently admitted public key.
    /// Retry the same request and path after interruption. Writers coordinate through
    /// the empty .nao-project.lock file in the output directory.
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
        /// Bound the record scan and each proof dependency walk.
        #[arg(long, default_value_t = 10000, add = Quantity::STEPS)]
        budget: usize,
    },
    /// Run a registered method over signed evidence under a recipient policy.
    /// A defined-study requires a trial-controller signature and protected tasks.
    /// Bind the whole study with a study-check or use scheduled sequences by arm.
    /// An evidence-comparison takes named input links from a signed Occurrence
    /// and returns the calculation without a claim about exposure or equal costs.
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
    /// Review receipt provenance, independence, timing and corrections without writing records.
    /// Use custody trace to route structural matches across a federation.
    /// Supply horizon, policy and cases with receipt. Each argument, including delegated
    /// evidence, needs a signed origin label. Read argument_origins or pin origin as
    /// one label for all arguments or an exact argument ID to label map.
    /// Cases may name a condition and distinct origin_attestations. Request independent_roles
    /// to check specific dependencies. For partition checks label every case.
    /// Extra features require feature_cutoff. Add forecast_plan with cutoff and features
    /// to check controlled release and prior exposure. Defaults are current
    /// standing and ordinary read access. Use historical to replay under present permissions.
    /// Inspect rejection on each row.
    #[command(add = Contract::read("Review"))]
    Review {
        /// JSON request file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "ReviewRequest" })]
        request: PathBuf,
    },
    /// Create an Ed25519 signing seed in a new private file.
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
    /// Verify detached attestation bytes under an explicit trusted public key.
    #[command(
        long_about = "Verify detached attestation bytes under an explicit trusted public key. For a notice-search-exclusion attestation, the target must be in the selected inventory and its bytes may be unavailable."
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

fn notice_exclusion(role: &str, scope: &str) -> Result<bool> {
    use evaluation::notice_coverage::{ROLE, SCOPE};
    match (role, scope) {
        (ROLE, SCOPE) => Ok(true),
        (ROLE, _) => Err(CommandFailure::InvalidAttestationScope.into()),
        _ => Ok(false),
    }
}

fn signing_key(path: &Path) -> Result<SigningKey> {
    let seed: [u8; 32] = load(path, 32)?
        .try_into()
        .map_err(|_| CommandFailure::InvalidSigningSeed)?;
    Ok(SigningKey::from_bytes(&seed))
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

fn dispatch(
    command: ArchiveCommand,
    db_path: PathBuf,
    effect: Effect,
    parser: &mut clap::Command,
) -> Result<()> {
    use ArchiveCommand::*;
    let public = Id::blob(PUBLIC);
    let writer = || Archive::open_existing(&db_path);
    let reader = || Archive::open_for_read(&db_path);
    match command {
        Custody(group) => custody::run(&db_path, group, effect),
        Science(group) => science::run(&db_path, group, effect),
        VerifyExecution {
            head,
            policy,
            plan,
            signature,
        } => {
            let db = reader()?;
            let evidence = db.at_record(head, signature, "read", |head, signature| {
                db.verify_execution(head, policy, plan, signature)
            })?;
            effect.send(
                &evidence,
                Decision::check_results(evidence.output.is_none()),
            )
        }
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
                Decision::complete(),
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
            let directory = crate::conformance::SuiteDirectory::open(&directory)?;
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
            let directory = crate::conformance::SuiteDirectory::open(&directory)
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
                Decision::complete(),
                (grade.correct != grade.total).then_some(CommandFailure::ConformanceDisagreement),
            )
        }
        Keygen { output: path } => {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed)
                .map_err(|e| anyhow::anyhow!("operating system randomness: {e}"))?;
            let key = SigningKey::from_bytes(&seed);
            #[cfg(windows)]
            windows_key::publish_seed(&path, &seed)?;
            #[cfg(not(windows))]
            output(&path, &seed)?;
            effect.print(PublicKey::from(key.verifying_key()))
        }
        Capture(CaptureMode::File(args)) => {
            let source = File::open(args.file)?;
            if let Some(target) = args.context {
                let db = writer()?;
                let target = db.local_record_ref(&target)?;
                effect.print(db.capture_for(
                    source,
                    &args.media,
                    args.chunk_size,
                    crate::payload::CaptureContext {
                        target,
                        note: args.note.as_deref(),
                        access: args.access,
                    },
                )?)
            } else {
                effect.print(Archive::update(&db_path, |db| {
                    db.capture(
                        source,
                        &args.media,
                        args.chunk_size,
                        args.access.unwrap_or(public),
                    )
                })?)
            }
        }
        Capture(CaptureMode::Stream {
            source,
            parent,
            stream,
            file,
            access,
            append_at,
        }) => {
            let db = writer()?;
            let parent = db.resolve_head_ref(&parent)?;
            effect.print(custody::capture_stream(
                &db, &source, parent, stream, &file, access, append_at,
            )?)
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
                &db.at_head(&head, |head| db.custody_range(head, stream, offset, length))?,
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
                publish(&path, |file| {
                    db.materialize(head, descriptor, "read", bytes, file)
                })
                .context(error::RecoveryRequest {
                    head,
                    descriptor,
                    budget_bytes: bytes,
                })?,
            )
        }
        Propose {
            head,
            policy,
            request,
        } => {
            let request = input(&request)?;
            let db = writer()?;
            effect.print(db.propose(db.resolve_head_ref(&head)?, policy, &request)?)
        }
        Init => {
            Archive::update(&db_path, |_| Ok(()))?;
            effect.print(Bootstrap {
                profile: *profile::PROFILE_ID,
                public,
            })
        }
        Status => {
            let absolute = std::path::absolute(&db_path)?;
            // Reject a path that JSON cannot represent before opening the archive
            // or writing any part of a successful response.
            let path = absolute
                .to_str()
                .context(CommandFailure::InvalidArchivePathEncoding)?;
            let (archive, decision) = if absolute.try_exists()? {
                (Some(reader()?.status()?), Decision::complete())
            } else {
                (None, Decision::open(NextAction::InitializeArchive))
            };
            effect.send(&WorkingArchive { path, archive }, decision)
        }
        Blob { file, access } => {
            let bytes = load(&file, MAX_BYTES)?;
            let deposit =
                Archive::update(&db_path, |db| db.blob(&bytes, access.unwrap_or(public)))?;
            match deposit.availability {
                crate::store::ObjectAvailability::Withdrawn => Effect::None.send(
                    &deposit,
                    Decision::open(NextAction::ObtainIndependentAccess),
                ),
                crate::store::ObjectAvailability::Available => effect.print(deposit),
            }
        }
        Wire { file } => {
            let bytes = load(&file, MAX_BYTES)?;
            let r = Record::decode(&bytes).context(CommandFailure::InvalidWireRecord)?;
            effect.print(Archive::update(&db_path, |db| db.record(&r))?)
        }
        Put {
            file,
            access,
            profile,
        } => {
            let mut document = input::<Document>(&file)?;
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
            effect.print(Archive::update(&db_path, |db| db.record(&record))?)
        }
        Snapshot {
            source,
            parent,
            root,
            continue_tip,
            max_bytes,
            max_steps,
        } => {
            let head = if continue_tip {
                writer()?.continue_local_tip(source.as_deref())?
            } else {
                let source = source.as_deref().context("snapshot source is required")?;
                Archive::update(&db_path, |db| {
                    let parents = db.with_read_view(|| {
                        parent
                            .iter()
                            .map(|r| db.resolve_head_ref(r))
                            .collect::<Result<_>>()
                    })?;
                    if root.is_empty() {
                        return db.snapshot_id(source, parents);
                    }
                    let defaults = ArchiveLimits::default();
                    db.selected_snapshot_with_limits(
                        source,
                        parents,
                        db.with_read_view(|| {
                            root.iter()
                                .map(|r| db.local_record_ref(r))
                                .collect::<Result<_>>()
                        })?,
                        ArchiveLimits {
                            bytes: max_bytes.unwrap_or(defaults.bytes),
                            steps: max_steps.unwrap_or(defaults.steps),
                        },
                    )?
                    .id()
                })?
            };
            effect.print(head)
        }
        Search(args) => search::run(&reader()?, args, effect),
        Index { head, rebuild } => {
            let db = writer()?;
            let report =
                db.with_writer(|| db.index_search(db.resolve_head_ref(&head)?, rebuild))?;
            let decision = if report.limited {
                Decision::partial(NextAction::ObtainReadableInput)
            } else {
                Decision::complete()
            };
            effect.send(&report, decision)
        }
        History {
            tips,
            record,
            head,
            after,
            limit,
        } => {
            let db = reader()?;
            if let Some(source) = tips {
                let tips = db.custody_tips(&source, after, limit)?;
                let resume = tips.last().filter(|_| tips.len() == limit);
                return effect.send(&tips, Decision::page(resume));
            }
            let page = db.with_read_view(|| {
                let record = record.map(|r| db.history_record(head, r)).transpose()?;
                db.history(record, after, limit)
            })?;
            effect.send(&page, Decision::page(page.after))
        }
        Show {
            head,
            id,
            purpose,
            output: path,
        } => {
            let db = reader()?;
            if let Some(path) = path {
                let bytes = db.at_record(head, id, &purpose, |head, id| {
                    db.resolve(head, id, &purpose)
                })?;
                output(&path, &bytes)?;
                effect.print(())
            } else {
                effect.print(
                    db.at_record(head, id, &purpose, |head, id| db.read(head, id, &purpose))?,
                )
            }
        }
        Question(args) => {
            let db = reader()?;
            let mut view = db.at_record(
                args.head.unwrap_or_default(),
                args.id,
                "read",
                |head, id| db.question(head, id, args.budget, args.policy),
            )?;
            if !args.trusted_readback_key.is_empty() {
                view.assess_readback_signers(&args.trusted_readback_key.into_iter().collect());
            }
            effect.send(&view, Decision::question(&view, args.budget))
        }
        Explain {
            head,
            id,
            budget,
            depth,
            purpose,
            after,
        } => {
            let db = reader()?;
            let graph = db.at_record(head, id, &purpose, |head, id| {
                db.argument_graph(head, id, &purpose, budget, depth, after)
            })?;
            effect.send(&graph, Decision::graph(&graph))
        }
        Assess {
            head,
            query,
            explain_warrants,
        } => {
            let q = evaluation::Query::try_from(input::<evaluation::QueryInput>(&query)?)?;
            evaluation::validate_query(&q)?;
            let db = writer()?;
            let head = db.resolve_head_ref(&head)?;
            let report = db.assess_and_deposit_report(head, &q)?;
            let decision = Decision::assessment(&report);
            if !explain_warrants {
                return effect.send(&report, decision);
            }
            #[derive(Serialize)]
            struct WarrantReport<'a> {
                #[serde(flatten)]
                report: &'a evaluation::AssessmentReport,
                warrant_records: std::collections::BTreeMap<Id, Option<Document>>,
            }
            let mut warrant_records = std::collections::BTreeMap::new();
            let mut include = |id: Id| {
                if id.is_record() {
                    warrant_records
                        .entry(id)
                        .or_insert_with(|| db.read(head, id, "read").ok());
                }
            };
            let r = &report.receipt;
            for proof in &r.argument_evidence {
                include(proof.argument);
                for source in &proof.sources {
                    include(source.record);
                    include(source.source);
                }
                for check in &r.checks[proof.checks.clone()] {
                    check.inputs.iter().copied().for_each(&mut include);
                }
                for review in &proof.reviews {
                    include(review.profile);
                    include(review.review);
                }
            }
            effect.send(
                &WarrantReport {
                    report: &report,
                    warrant_records,
                },
                decision,
            )
        }
        AssessSession => session::serve(
            &writer()?,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            effect,
        ),
        Replay(args) => {
            let db = reader()?;
            let report = match args.head {
                Some(pin) => db.at_record(pin, args.receipt, "read", |head, id| {
                    db.inventory_reader(head)?.replay(id)
                }),
                None => db.with_read_view(|| {
                    db.replay_local_assessment(db.local_record_ref(&args.receipt)?)
                }),
            }?;
            effect.checked(
                &report,
                Decision::replay(&report),
                (args.require_match && !report.matches).then_some(CommandFailure::ReplayMismatch),
            )
        }
        Reassess(args) => {
            let limits = args.limits;
            evaluation::validate_limits(
                limits.budget.unwrap_or_default(),
                limits.byte_limit.unwrap_or_default(),
            )?;
            let db = writer()?;
            let (head, receipt, arguments) =
                db.at_record(args.head, args.receipt, "read", |head, receipt| {
                    let arguments = args
                        .argument
                        .iter()
                        .map(|r| db.resolve_record_ref(head, r, "read"))
                        .collect::<Result<Vec<_>>>()?;
                    Ok((head, receipt, arguments))
                })?;
            let assessment = db.reassess_with_limits(head, receipt, &arguments, args.at, limits)?;
            effect.send(&assessment, Decision::reassessment(&assessment))
        }
        Open {
            head,
            member,
            limits,
        } => {
            let report = if member.is_empty() {
                Archive::open_verified(&db_path, head, limits)?.1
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
            let merge = |db: &Archive| {
                if member.is_empty() {
                    return db.merge(&inputs, limits);
                }
                let (source, head) = inputs[0];
                Ok(vec![db.merge_points(
                    source,
                    head,
                    member.into_iter().collect(),
                    limits,
                )?])
            };
            let results = if db_path.try_exists()? {
                merge(&writer()?)?
            } else {
                Archive::fresh(&db_path, merge)?
            };
            effect.send(&results, Decision::exchange(&results))
        }
        Join { heads, limits } => {
            let db = writer()?;
            let heads = db.with_read_view(|| {
                heads
                    .iter()
                    .map(|r| db.resolve_head_ref(r))
                    .collect::<Result<_>>()
            })?;
            effect.print(db.joint_snapshot_with_limits(heads, limits)?)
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
        } => {
            let db = reader()?;
            let trace = db.at_record(head, notice, "read", |head, id| {
                db.impact(head, id, budget, policy)
            })?;
            effect.send(&trace, Decision::impact(&trace))
        }
        Compare {
            head,
            request,
            controller_key,
            rule,
            policy,
        } => {
            let request = input(&request)?;
            let db = writer()?;
            let snapshot = db.head(db.resolve_head_ref(&head)?)?;
            let trusted = [controller_key].into();
            effect.print(db.compare_registered(&snapshot, &request, &trusted, policy, rule)?)
        }
        Review { request } => {
            let review = reader()?.review_evidence(&input(&request)?)?;
            let rejected = review.rows.iter().any(|row| row.rejection.is_some());
            effect.send(&review, Decision::check_results(rejected))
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
                    &mut crate::store::ReadBudget::new(evaluation::default_byte_limit()),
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
