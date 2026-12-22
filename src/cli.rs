mod custody;
mod projection;
mod research;
mod search;
mod session;
#[cfg(windows)]
mod windows_key;
pub use search::{FindArguments, LocalSearch, PrepareSearchArguments, SearchRequest};

use crate::{
    evaluation, executor, fixture, kit, learning,
    profile::{self, Document, Kind, PUBLIC, PublicKey},
    store::{Archive, Bundle},
    wire::{Id, MAX_BYTES, Record},
};
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use ed25519_dalek::SigningKey;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

/// Construct argument-heavy subcommands after the top-level parser releases its stack frame.
pub struct DeferredArgs<T>(pub T);
impl<T: clap::Args + 'static> clap::Args for DeferredArgs<T> {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd.defer(T::augment_args)
    }
    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        cmd.defer(T::augment_args_for_update)
    }
}
impl<T: clap::FromArgMatches> clap::FromArgMatches for DeferredArgs<T> {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        T::from_arg_matches(matches).map(Self)
    }
    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.0.update_from_arg_matches(matches)
    }
}
#[derive(clap::Args)]
pub struct ConformanceLimits {
    /// Maximum bytes per cases file, evidence key, or serialized submission, including whitespace.
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    max_bytes: usize,
    /// Maximum total bytes of distinct referenced exchange packet files.
    #[arg(long, default_value_t = crate::conformance::DEFAULT_PACKET_BYTES)]
    max_packet_bytes: u64,
}

impl ConformanceLimits {
    fn file(&self, path: &Path) -> Result<Vec<u8>> {
        load_json(path, self.max_bytes).with_context(|| {
            format!(
                "reading {} with --max-bytes {}",
                path.display(),
                self.max_bytes
            )
        })
    }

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
pub enum ArchiveCommand {
    /// Append, replicate and review bounded archive changes.
    Custody(custody::Arguments),
    /// Show protocol capabilities and the ranked search modes compiled into this binary. Semantic and hybrid search require a separately configured local model.
    Capabilities,
    /// Run all cases in an externally pinned bootstrap package.
    Kit {
        /// JSON kit file, or - for standard input.
        file: PathBuf,
        sha256: String,
    },
    /// Run the full synthetic two-archive trial in a fresh directory.
    Trial { directory: PathBuf },
    /// Run public conformance queries in a clean archive per exchange file.
    Suite {
        directory: PathBuf,
        #[command(flatten)]
        work: crate::conformance::SuiteWork,
        #[command(flatten)]
        limits: ConformanceLimits,
    },
    /// Compare submitted receipts with a suite's adjudicated evidence.
    Grade {
        /// Directory containing the cases and their expected evidence.
        directory: PathBuf,
        /// JSON submission file, or - for standard input.
        submission: PathBuf,
        /// Require this independently obtained conformance suite ID before grading.
        #[arg(long)]
        expected_suite: Option<Id>,
        #[command(flatten)]
        limits: ConformanceLimits,
    },
    /// Create or open a custody database.
    Init,
    /// Show the active archive, full snapshot and count of deposited objects awaiting a snapshot.
    Status,
    /// Register a complete, readable inventory in the local replica release catalog.
    Publish { head: Id },
    /// List the complete inventories available for replication.
    Heads,
    /// Capture a complete file atomically as a digest-checked descriptor for recover.
    Capture(DeferredArgs<research::CaptureArguments>),
    /// Verify and recover a complete chunked payload into a new file.
    ///
    /// Payload and output_exists errors identify the head, descriptor and next_action. payload_budget_exhausted
    /// reports budget_bytes and required_bytes. payload_input_unavailable identifies
    /// the unreadable input. Check invalid_payload_descriptor or payload_integrity_mismatch
    /// before retrying. On output_exists, select a new path.
    Recover {
        head: Id,
        descriptor: Id,
        output: PathBuf,
        #[arg(long)]
        bytes: u64,
    },
    /// Evaluate the finite-world expected reduction in decision loss for an observation.
    Value {
        /// JSON observation model file, or - for standard input. Result integers are decimal strings.
        model: PathBuf,
    },
    /// Select an observational plan under an explicit objective and unit-specific ceilings.
    /// The request must match the registered objective and loss unit. A selection_request_mismatch
    /// identifies the field and prevents deposit. Each proposal in a valid request receives a score or reason.
    Select {
        head: Id,
        /// JSON request file, or - for standard input.
        request: PathBuf,
    },
    /// Execute a registered local payload-verification attempt and deposit its signed readback.
    Execute {
        head: Id,
        /// JSON request file, or - for standard input.
        request: PathBuf,
        public_key: PublicKey,
        witness_key: PathBuf,
    },
    /// Deposit exact payload bytes and return their ID and local availability.
    Blob {
        file: PathBuf,
        #[arg(long)]
        access: Option<Id>,
    },
    /// Deposit an opaque canonical wire record.
    Wire { file: PathBuf },
    /// Deposit a research document from JSON with unique object keys.
    Put {
        /// JSON document file, or - for standard input.
        file: PathBuf,
        /// Set the envelope profile ID (see capabilities). An unpinned matching occurrence uses
        /// the paired measurement profile. Other unpinned documents use the research profile.
        #[arg(long)]
        profile: Option<Id>,
        #[arg(long)]
        access: Option<Id>,
    },
    /// Seal the local inventory, or the readable dependencies of selected roots.
    Snapshot {
        #[arg(required_unless_present = "continue_tip")]
        source: Option<String>,
        #[arg(long)]
        parent: Vec<Id>,
        /// Continue the sole full local tip, inferring the source if omitted. On no_full_tip,
        /// create a full snapshot. On ambiguous_tip, choose a source or an explicit parent.
        #[arg(long = "continue", conflicts_with_all = ["parent", "root"])]
        continue_tip: bool,
        /// Select an object and its transitive inputs. Repeat for multiple roots.
        #[arg(long)]
        root: Vec<Id>,
    },
    /// Inspect typed research fields at a fixed snapshot.
    Show {
        head: Id,
        id: Id,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Inspect a question and its linked plans, selections, evidence, execution and closure records, claims and assessments.
    ///
    /// Readback attestations identify signatures valid under the named key. The recipient decides
    /// which signers to trust. The view follows verified signatures on typed outcomes and calibration corrections
    /// and notices targeting those signatures. Use assess to check their effect under a policy.
    /// Links preserve roles and qualifiers for visible records and verified evidence blobs
    /// checked within the budget. Chunk availability reports read access at this snapshot within the
    /// scan budget. Materialize the file to verify its complete contents.
    /// assessment_status distinguishes external, native and invalid_native assessment reports.
    /// Native status describes a readable report. Use replay to verify it.
    /// coverage_reasons reports candidate_budget, record_budget or dependency_budget when
    /// --budget limits the result, byte_budget at the fixed byte limit, and
    /// unavailable_record or unavailable_input when data cannot be read.
    Question(DeferredArgs<research::QuestionArguments>),
    /// Write verified, permitted bytes. The output path must be new.
    Resolve {
        head: Id,
        id: Id,
        output: PathBuf,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Scan a page of record identifiers. Examined counts include filtered and unreadable records. Resume at after until it is null.
    Discover {
        head: Id,
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        /// Resume after the last examined record using the returned cursor.
        #[arg(long, value_name = "HEAD/RECORD")]
        after: Option<crate::store::RecordCursor>,
        #[arg(long, default_value_t = 100)]
        budget: usize,
    },
    /// Find authorized content by exact ID, words or meaning.
    Find(DeferredArgs<FindArguments>),
    /// Show or pin the active search snapshot.
    SearchHead {
        head: Option<Id>,
        /// Follow the default snapshot. Returns null when no snapshot exists.
        #[arg(long, conflicts_with = "head")]
        clear: bool,
    },
    /// Prepare archive text, media and embeddings independently of a search.
    PrepareSearch(DeferredArgs<PrepareSearchArguments>),
    /// Reuse a local model for JSON-line find and prepare-search requests on stdin.
    /// Invalid JSON or UTF-8 returns invalid_json for that line. A request over
    /// 64 KiB including the newline ends the session with session_request_too_large on stderr.
    SearchSession,
    /// Trace required input edges and the unresolved frontier.
    Explain {
        head: Id,
        id: Id,
        /// Resume the record scan at the same snapshot.
        #[arg(long, value_name = "HEAD/RECORD")]
        after: Option<crate::store::RecordCursor>,
        #[arg(long, default_value_t = 1000)]
        budget: usize,
        #[arg(long, default_value_t = 32)]
        depth: usize,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Save an assessment receipt with checked query limits.
    ///
    /// The query accepts a step budget up to 100,000. The combined byte_limit for scans,
    /// origin lookups and source-permission checks defaults to 64 MiB and accepts up to 128 MiB.
    /// List each argument once, in evaluation order. Repeated IDs return duplicate_argument.
    /// The evaluator applies that step budget to notice discovery and to each argument separately.
    ///
    /// coverage_reasons groups record IDs by step_budget, byte_budget, unavailable_record,
    /// unavailable_input, depth_limit or unresolved_notice. A budget stop at unscanned_records_from
    /// covers the remaining suffix. Unavailable records may be absent, restricted or opaque.
    ///
    /// A limit above the maximum returns assessment_limit_exceeded. If the remaining bytes
    /// cannot cover required permission checks, byte_budget_exhausted leaves no receipt.
    Assess {
        head: Id,
        /// JSON query file, or - for standard input.
        query: PathBuf,
        /// Include readable arguments, citing records and review details, keyed by ID.
        /// Source payloads can be retrieved separately with resolve.
        #[arg(long)]
        explain_warrants: bool,
    },
    /// Assess JSON lines containing head and query using one open archive.
    /// Returns one JSON line per request with ok including coverage_reasons and notice_scan_work, or code and error.
    /// Reuses verified record decoding while applying the same limits and checks as assess.
    /// Invalid JSON or UTF-8 returns invalid_json for that line. A request over
    /// 64 KiB including the newline ends the session with session_request_too_large on stderr.
    AssessSession,
    /// Compare the receipt with a replay on its historical horizon. Use reassess to evaluate a later snapshot.
    /// coverage_reasons describes this replay using the saved query limits.
    Replay(DeferredArgs<research::ReplayArguments>),
    /// Re-evaluate a saved query at the given snapshot and save a linked successor receipt.
    /// Inherit each limit unless overridden. Returns coverage_reasons as in assess.
    Reassess(DeferredArgs<research::ReassessArguments>),
    /// Export a verified exchange page by default. Continue with the returned cursor until complete.
    Export {
        head: Id,
        /// Disclose selected readable objects with shared membership and access proofs. Repeat for multiple IDs.
        #[arg(long, conflicts_with_all = ["after", "limit", "stream"])]
        member: Vec<Id>,
        #[arg(long)]
        after: Option<Id>,
        #[arg(long)]
        limit: Option<usize>,
        /// Write a JSON bundle for recipients who trust the sender's blob access policies.
        #[arg(long, conflicts_with_all = ["member", "stream"])]
        trusted_bundle: bool,
        /// Write the inventory once, followed by an ordered stream of packets.
        #[arg(long, conflicts_with_all = ["after", "limit"])]
        stream: bool,
        output: PathBuf,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Import an exchange file into the archive.
    #[command(
        long_about = "Import an exchange file into the archive.\n\nThe default verifies an exchange page against an independently obtained --expected-head. For JSON bundles and streams, --trust-sender explicitly accepts the sender's blob access policies."
    )]
    Import {
        /// Exchange file, or - for standard input. Verified page imports return the cumulative receiver checkpoint.
        file: PathBuf,
        /// Independently obtained snapshot ID. Required for verified paged imports.
        /// On exchange_cursor_mismatch request an export at the same head using
        /// expected_after as --after. Omit --after when expected_after is null.
        #[arg(long, conflicts_with_all = ["member_head", "trust_sender", "stream"])]
        expected_head: Option<Id>,
        /// Interpret a point disclosure against this independently obtained head.
        #[arg(long, conflicts_with = "stream")]
        member_head: Option<Id>,
        /// Maximum stream input in bytes, including metadata (default 256 MiB).
        #[arg(long, requires = "stream")]
        max_bytes: Option<u64>,
        /// Set the archive-wide limit for unfinished page imports on success (initially 256 MiB).
        /// Charges include packets per transfer, witness pages, checkpoints and backlink entries.
        #[arg(long, conflicts_with_all = ["trust_sender", "member_head", "stream"])]
        max_staged_bytes: Option<u64>,
        /// Explicitly trust sender-supplied blob access policies for a JSON bundle or stream.
        #[arg(long, conflicts_with = "member_head")]
        trust_sender: bool,
        /// Read a stream from a trusted sender that supplies the blob access policies.
        #[arg(long, requires = "trust_sender")]
        stream: bool,
    },
    /// Show the verified import checkpoint for a snapshot.
    #[command(
        long_about = "Show the verified import checkpoint for this snapshot, or null if none exists. Counts cover all acknowledged ranges. A completed import may still omit objects."
    )]
    ImportStatus { head: Id },
    /// Cancel an unfinished paged import and reclaim its unshared staging data.
    ImportCancel { head: Id },
    /// Sign a minimal scoring-hull disclosure and write its packet to a new file.
    /// Retry the same request and path after interruption. Writers coordinate through
    /// the empty .nao-project.lock file in the output directory.
    Project {
        head: Id,
        receipt: Id,
        key: PathBuf,
        output: PathBuf,
        /// Access descriptor signed into the disclosure. Defaults to read only.
        #[arg(long)]
        access: Option<Id>,
    },
    /// Trace a correction. The report separates unresolved IDs from the unscanned snapshot suffix.
    Impact {
        head: Id,
        notice: Id,
        /// Check cross-archive identity or input correction authority under a recipient policy.
        #[arg(long)]
        policy: Option<Id>,
        /// Bound the record scan and each proof dependency walk.
        #[arg(long, default_value_t = 10000)]
        budget: usize,
    },
    /// Record a scoped adoption or rejection from a registered, independently witnessed paired trial.
    Adopt {
        head: Id,
        /// JSON request file, or - for standard input.
        request: PathBuf,
        controller_key: PublicKey,
    },
    /// Derive a claim, check or conditional label from an immutable receipt.
    /// A blank check name or a check combined with --condition returns invalid_label_selector.
    Label {
        head: Id,
        receipt: Id,
        origin: String,
        #[arg(long)]
        check: Option<String>,
        /// Evaluate the claim or select its score under this assumption or calibration notice.
        #[arg(long)]
        condition: Option<Id>,
    },
    /// Extract a dated, permission-checked training manifest.
    /// Returns one row per requested example in input order. Rejected rows include a reason code.
    Train {
        /// JSON request file, or - for standard input.
        request: PathBuf,
    },
    /// Create an Ed25519 signing seed in a new private file.
    Keygen { output: PathBuf },
    /// Attest to the exact original record under a role and scope.
    #[command(
        long_about = "Attest to the exact original record under a role and scope. Use role notice-search-exclusion and scope notice-coverage to certify that a readable record is outside direct notice discovery."
    )]
    Sign {
        head: Id,
        id: Id,
        key: PathBuf,
        role: String,
        scope: String,
    },
    /// Verify detached attestation bytes under an explicit trusted public key.
    #[command(
        long_about = "Verify detached attestation bytes under an explicit trusted public key. For a notice-search-exclusion attestation, the target must be in the selected inventory and its bytes may be unavailable."
    )]
    Verify {
        head: Id,
        attestation: Id,
        target: Id,
        role: String,
        scope: String,
        public_key: PublicKey,
    },
    /// Allocate this unit's capacity once in this archive. Sign the returned reservation_ledger
    /// into each execution authority. Independent writable archives require disjoint allocations.
    Resource { unit: String, capacity: u64 },
    /// Reserve an attempt in the single writable ledger named by the signed authority.
    Reserve {
        head: Id,
        /// JSON request file, or - for standard input.
        request: PathBuf,
        public_key: PublicKey,
    },
    /// Reconcile an ambiguous attempt against a signed occurrence witness.
    Readback {
        head: Id,
        attempt: String,
        occurrence: Id,
        signature: Id,
        public_key: PublicKey,
    },
    /// Revoke a local executor authority.
    Revoke { authority: Id },
    /// Erase a payload and persist its local withdrawal marker.
    Withdraw { id: Id },
}
fn json_source(path: &Path) -> Result<Box<dyn Read>> {
    if path == Path::new("-") {
        Ok(Box::new(std::io::stdin().lock()))
    } else {
        Ok(Box::new(File::open(path)?))
    }
}

fn load_json(path: &Path, limit: usize) -> Result<Vec<u8>> {
    read_limited(json_source(path)?, limit)
}

fn load(path: &Path, limit: usize) -> Result<Vec<u8>> {
    read_limited(File::open(path)?, limit)
}

fn read_limited(source: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut b = vec![];
    source
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "file budget exhausted");
    Ok(b)
}
fn input<T: DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&load_json(p, MAX_BYTES)?)?)
}
fn signing_key(path: &Path) -> Result<SigningKey> {
    let seed: [u8; 32] = load(path, 32)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected raw 32-byte signing seed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn unix_time() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

/// CLI stderr and per-request session errors share a failure envelope.
pub fn error_report(error: &anyhow::Error) -> serde_json::Value {
    if let Some(request) = error.downcast_ref::<research::RecoveryRequest>()
        && let Some(report) = request.failure(error)
    {
        return report;
    }
    if error.is::<session::RequestTooLarge>() {
        return json!({
            "code": "session_request_too_large", "maximum_bytes": session::LINE_LIMIT,
            "terminal": true, "error": error.to_string(),
        });
    }
    if let Some(rejection) = error.downcast_ref::<crate::executor::ReservationRejection>() {
        let mut report = json!(rejection);
        report["error"] = json!(format!("{error:#}"));
        return report;
    }
    if let Some(condition) =
        error.downcast_ref::<crate::investigation::SelectionInputsUnavailable>()
    {
        return json!({
            "code": "selection_inputs_unavailable",
            "inputs": condition.inputs,
            "error": format!("{error:#}"),
        });
    }
    if let Some(field) = error.downcast_ref::<crate::investigation::SelectionRequestMismatch>() {
        return json!({"code": "selection_request_mismatch", "field": field, "error": format!("{error:#}")});
    }
    if let Some(field) = error.downcast_ref::<crate::adoption::EmptyAdoptionField>() {
        return json!({"code": "invalid_adoption_plan", "field": field.0, "error": format!("{error:#}")});
    }
    if let Some(duplicate) = error.downcast_ref::<evaluation::DuplicateQueryReference>() {
        return json!({"code": "duplicate_query_reference", "field": duplicate.field, "id": duplicate.id, "error": format!("{error:#}")});
    }
    if let Some(duplicate) = error.downcast_ref::<evaluation::DuplicateArgument>() {
        return json!({"code": "duplicate_argument", "argument": duplicate.0, "error": format!("{error:#}")});
    }
    if let Some(limit) = error.downcast_ref::<evaluation::AssessmentLimitExceeded>() {
        return json!({
            "code": "assessment_limit_exceeded", "field": limit.field,
            "requested": limit.requested, "maximum": limit.maximum, "error": format!("{error:#}"),
        });
    }
    if let Some(limit) = error.downcast_ref::<crate::search::SearchLimitExceeded>() {
        let mut report = json!(limit);
        report["code"] = json!("search_limit_exceeded");
        report["error"] = json!(format!("{error:#}"));
        return report;
    }
    if let Some(mismatch) = error.downcast_ref::<crate::store::ExchangeCursorMismatch>() {
        let mut report = json!(mismatch);
        report["code"] = json!("exchange_cursor_mismatch");
        report["next_action"] = json!(if mismatch.expected_after.is_some() {
            "request_page_after_cursor"
        } else {
            "request_first_page"
        });
        report["error"] = json!(format!("{error:#}"));
        return report;
    }
    let code = if let Some(condition) = error.downcast_ref::<crate::store::ArchiveError>() {
        json!(condition)
    } else if error.is::<crate::store::InventoryBudgetExceeded>() {
        json!("byte_budget_exhausted")
    } else if let Some(condition) = error.downcast_ref::<projection::ProjectionError>() {
        json!(condition)
    } else if error.is::<learning::InvalidLabelSelector>() {
        json!(learning::RejectionCode::InvalidLabelSelector)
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
    json!({"code": code, "error": format!("{error:#}")})
}

fn print<T: Serialize>(v: T) -> Result<()> {
    serde_json::to_writer_pretty(std::io::stdout().lock(), &v)?;
    println!();
    Ok(())
}
fn publish<T>(path: &Path, write: impl FnOnce(&mut File) -> Result<T>) -> Result<T> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    let result = write(staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    staged.persist_noclobber(path)?;
    Ok(result)
}
fn output(path: &Path, data: &[u8]) -> Result<()> {
    publish(path, |f| Ok(f.write_all(data)?))
}
fn output_json(path: &Path, data: &impl Serialize) -> Result<()> {
    publish(path, |file| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, data)?;
        Ok(writer.flush()?)
    })
}
pub fn run(command: ArchiveCommand, db_path: PathBuf) -> Result<()> {
    let public = Id::blob(PUBLIC);
    let open = || Archive::open(&db_path);
    let reader = || Archive::open_for_read(&db_path);
    match command {
        ArchiveCommand::Custody(args) => custody::run(&db_path, args.0),
        ArchiveCommand::Capabilities => print(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "capabilities": ["carrier","archive-custody","profile-reader","evaluator","assessment-session","local-executor-reservations","custody-stream-tail-extension",crate::adoption::PAIRED_COUNT],
            "compiled_search_modes": search::COMPILED_MODES,
            "search_limits": search::limits(),
            "kits": {"A":kit::pin()},
            "profile": Id::blob(profile::PROFILE),
            "measurement_profile": Id::blob(profile::MEASUREMENT_PROFILE),
            "selector_profiles": {
                "table-rows": Id::blob(profile::TABLE_ROWS),
                "instrument-time": Id::blob(profile::INSTRUMENT_TIME),
            },
            "public": public,
            "receipt_evaluator": evaluation::EVALUATOR_ID,
            "assessment_limits": {
                "max_steps": evaluation::MAX_EVALUATION_STEPS,
                "default_bytes": evaluation::default_byte_limit(),
                "max_bytes": evaluation::MAX_EVALUATION_BYTE_LIMIT,
            },
            "notice_coverage": {
                "role": evaluation::notice_coverage::ROLE,
                "scope": evaluation::notice_coverage::SCOPE,
            },
            "argument_methods": evaluation::argument_methods().collect::<Vec<_>>(),
        })),
        ArchiveCommand::Kit { file, sha256 } => {
            let cases = kit::test(&load_json(&file, MAX_BYTES)?, &sha256)?;
            print(&cases)?;
            ensure!(cases.iter().all(|c| c.matches), "vector mismatch");
            Ok(())
        }
        ArchiveCommand::Suite {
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
                limits.max_packet_bytes,
            )?;
            Ok(std::io::stdout().lock().write_all(&report)?)
        }
        ArchiveCommand::Grade {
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
                limits.max_packet_bytes,
            )?;
            ensure!(
                expected_suite.is_none_or(|id| id == suite_id),
                "conformance suite ID differs from --expected-suite"
            );
            let receipts = serde_json::from_slice(&limits.file(&submission)?)?;
            let grade = crate::conformance::grade(&cases, &expected, &receipts)?;
            let mut report = serde_json::to_value(&grade)?;
            report["suite_id"] = json!(suite_id);
            report["mode"] = json!("receipts");
            print(report)?;
            ensure!(grade.correct == grade.total, "conformance disagreement");
            Ok(())
        }
        ArchiveCommand::Trial { directory } => print(fixture::trial(&directory)?),
        ArchiveCommand::Keygen { output: path } => {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed)
                .map_err(|e| anyhow::anyhow!("operating system randomness: {e}"))?;
            let key = SigningKey::from_bytes(&seed);
            #[cfg(windows)]
            windows_key::publish_seed(&path, &seed)?;
            #[cfg(not(windows))]
            output(&path, &seed)?;
            print(PublicKey::from(key.verifying_key()))
        }
        ArchiveCommand::Value { model } => {
            print(input::<crate::investigation::ObservationModel>(&model)?.evaluate()?)
        }
        ArchiveCommand::Capture(DeferredArgs(research::CaptureArguments {
            file,
            media,
            chunk_size,
            access,
            context,
            note,
        })) => {
            let source = File::open(file)?;
            let db = open()?;
            if let Some(target) = context {
                print(db.capture_for(
                    source,
                    &media,
                    chunk_size,
                    crate::payload::CaptureContext {
                        target,
                        note: note.as_deref(),
                        access,
                    },
                )?)
            } else {
                print(db.capture(source, &media, chunk_size, access.unwrap_or(public))?)
            }
        }
        ArchiveCommand::Recover {
            head,
            descriptor,
            output: path,
            bytes,
        } => {
            let db = reader()?;
            print(
                publish(&path, |file| {
                    db.materialize_at(head, descriptor, bytes, file)
                })
                .context(research::RecoveryRequest {
                    head,
                    descriptor,
                    budget_bytes: bytes,
                })?,
            )
        }
        ArchiveCommand::Select { head, request } => {
            let db = open()?;
            print(db.select_at(head, &input(&request)?)?)
        }
        ArchiveCommand::Execute {
            head,
            request,
            public_key,
            witness_key,
        } => {
            let mut db = open()?;
            print(db.execute_payload_check(
                &db.head(head)?,
                &input(&request)?,
                &[public_key].into(),
                &signing_key(&witness_key)?,
                unix_time()?,
            )?)
        }
        ArchiveCommand::Init => {
            let db = open()?;
            print(
                json!({"profile":Id::blob(profile::PROFILE),"public":public,"reservation_ledger":db.reservation_ledger()?}),
            )
        }
        ArchiveCommand::Status => {
            let path = std::path::absolute(&db_path)?;
            let state = if path.try_exists()? {
                Some(reader()?.status()?)
            } else {
                None
            };
            print(json!({"path":path,"archive":state}))
        }
        ArchiveCommand::Publish { head } => {
            open()?.release(head)?;
            print(head)
        }
        ArchiveCommand::Heads => print(reader()?.releases()?),
        ArchiveCommand::Blob { file, access } => {
            let bytes = load(&file, MAX_BYTES)?;
            print(open()?.blob(&bytes, access.unwrap_or(public))?)
        }
        ArchiveCommand::Wire { file } => {
            let bytes = load(&file, MAX_BYTES)?;
            let r = Record::decode(&bytes)?;
            print(open()?.record(&r)?)
        }
        ArchiveCommand::Put {
            file,
            access,
            profile,
        } => {
            let mut document = input::<Document>(&file)?;
            if let Some(id) = profile {
                ensure!(
                    document.profile.is_none_or(|pin| pin == id),
                    "conflicting document profile"
                );
                document.profile = Some(id);
            }
            print(open()?.document(&document, access.unwrap_or(public))?)
        }
        ArchiveCommand::Snapshot {
            source,
            parent,
            root,
            continue_tip,
        } => {
            let db = open()?;
            let parents = parent.into_iter().collect();
            let head = if continue_tip {
                db.continue_local_tip(source.as_deref())?
            } else {
                let source = source.as_deref().context("snapshot source is required")?;
                if root.is_empty() {
                    db.snapshot_id(source, parents)?
                } else {
                    db.selected_snapshot(source, parents, root.into_iter().collect())?
                        .id()?
                }
            };
            print(head)
        }
        ArchiveCommand::Show { head, id, purpose } => {
            print(reader()?.read_head(head, id, &purpose)?)
        }
        ArchiveCommand::Question(DeferredArgs(research::QuestionArguments {
            trusted_readback_key,
            id,
            head,
            budget,
        })) => {
            let db = reader()?;
            let mut view = db.question_at(head, id, budget)?;
            if !trusted_readback_key.is_empty() {
                view.assess_readback_signers(&trusted_readback_key.into_iter().collect());
            }
            print(view)
        }
        ArchiveCommand::Resolve {
            head,
            id,
            output: path,
            purpose,
        } => {
            let db = reader()?;
            output(&path, &db.resolve_head(head, id, &purpose)?)
        }
        ArchiveCommand::Discover {
            head,
            kind,
            subject,
            scope,
            after,
            budget,
        } => {
            let db = reader()?;
            print(db.discover_head(
                head,
                kind,
                subject.as_deref(),
                scope.as_deref(),
                "read",
                budget,
                after,
            )?)
        }
        ArchiveCommand::Find(DeferredArgs(arguments)) => {
            print(LocalSearch::default().find_path(&db_path, arguments)?)
        }
        ArchiveCommand::SearchHead { head, clear } => {
            if clear {
                if !db_path.try_exists()? {
                    return print(None::<Id>);
                }
                let db = Archive::open_existing(&db_path)?;
                db.set_search_head(None)?;
                return print(
                    db.default_search_id()?
                        .map(|id| db.active_manifest_id(id))
                        .transpose()?,
                );
            }
            if let Some(head) = head {
                Archive::open_existing(&db_path)?.set_search_head(Some(head))?;
                return print(head);
            }
            print(reader()?.search_head_id(None)?)
        }
        ArchiveCommand::PrepareSearch(DeferredArgs(arguments)) => {
            print(LocalSearch::default().prepare(&Archive::open_existing(&db_path)?, arguments)?)
        }
        ArchiveCommand::SearchSession => LocalSearch::default().serve_path(
            &db_path,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        ),
        ArchiveCommand::Explain {
            head,
            id,
            budget,
            depth,
            purpose,
            after,
        } => print(reader()?.argument_graph_at(head, id, &purpose, budget, depth, after)?),
        ArchiveCommand::Assess {
            head,
            query,
            explain_warrants,
        } => {
            let q = evaluation::Query::try_from(input::<evaluation::QueryInput>(&query)?)?;
            evaluation::validate_query(&q)?;
            let db = open()?;
            let report = db.assess_and_deposit_report(head, &q)?;
            let mut output = serde_json::to_value(&report)?;
            if explain_warrants {
                let r = &report.receipt;
                let mut details = std::collections::BTreeMap::new();
                for proof in &r.argument_evidence {
                    let ids = std::iter::once(proof.argument)
                        .chain(
                            proof
                                .sources
                                .iter()
                                .flat_map(|source| [source.record, source.source]),
                        )
                        .chain(
                            r.checks[proof.checks.clone()]
                                .iter()
                                .flat_map(|check| check.inputs.iter().copied()),
                        )
                        .chain(
                            proof
                                .reviews
                                .iter()
                                .flat_map(|review| [review.profile, review.review]),
                        );
                    for record in ids.filter(|id| id.is_record()) {
                        details
                            .entry(record)
                            .or_insert_with(|| db.read_head(head, record, "read").ok());
                    }
                }
                output["warrant_records"] = json!(details);
            }
            print(output)
        }
        ArchiveCommand::AssessSession => research::assessment_session(
            &Archive::open_existing(&db_path)?,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        ),
        ArchiveCommand::Replay(DeferredArgs(research::ReplayArguments {
            receipt,
            head,
            require_match,
        })) => {
            let db = reader()?;
            let report = match head {
                Some(head) => db.replay_assessment_at(head, receipt)?,
                None => db.replay_local_assessment(receipt)?,
            };
            let matches = report.matches;
            print(report)?;
            ensure!(
                !require_match || matches,
                "saved receipt differs from replay"
            );
            Ok(())
        }
        ArchiveCommand::Reassess(DeferredArgs(research::ReassessArguments {
            receipt,
            head,
            argument,
            at,
            budget,
            byte_limit,
        })) => {
            evaluation::validate_limits(
                budget.unwrap_or_default(),
                byte_limit.unwrap_or_default(),
            )?;
            print(Archive::open_existing(&db_path)?.reassess_with_limits(
                head,
                receipt,
                &argument,
                at,
                evaluation::ReassessmentLimits { budget, byte_limit },
            )?)
        }
        ArchiveCommand::Export {
            head,
            member,
            output: path,
            purpose,
            after,
            limit,
            stream,
            trusted_bundle,
        } => {
            let db = reader()?;
            if member.is_empty() && !stream && !trusted_bundle {
                ensure!(purpose == "read", "incremental pages require read purpose");
                let limit = limit.unwrap_or(64);
                let page = db.export_exchange_page(head, after, limit)?;
                output_json(&path, &page)?;
                return print(page.progress());
            }
            if !member.is_empty() {
                ensure!(
                    purpose == "read",
                    "member proofs are read-purpose disclosures"
                );
                let proof = db.export_members(head, &member)?;
                output_json(&path, &proof)?;
                return print(json!({"head": head, "members": proof.requested()?}));
            }
            if stream {
                let count = publish(&path, |file| {
                    let mut output = BufWriter::new(file);
                    let count = db.export_stream_head(head, &purpose, &mut output)?;
                    output.flush()?;
                    Ok(count)
                })?;
                return print(json!({"head":head,"continuation":null,"packets":count}));
            }
            let s = db.head(head)?;
            let packet = if limit.is_some() || after.is_some() {
                db.export_page(&s, &purpose, after, limit.unwrap_or(usize::MAX))?
            } else {
                db.export(&s, &purpose)?
            };
            output_json(&path, &packet)?;
            print(
                json!({"head":packet.head,"continuation":packet.continuation,"packets":packet.packets.len()}),
            )
        }
        ArchiveCommand::ImportStatus { head } => {
            let db = reader()?;
            db.with_read_view(|| {
                let (charged_bytes, limit_bytes) = db.exchange_staging_budget()?;
                print(json!({"head": head, "checkpoint": db.exchange_import_status(head)?,
                             "staging": {"charged_bytes": charged_bytes, "limit_bytes": limit_bytes}}))
            })
        }
        ArchiveCommand::ImportCancel { head } => {
            let cancelled = db_path.try_exists()?
                && Archive::open_existing(&db_path)?.cancel_exchange_import(head)?;
            print(json!({"head": head, "cancelled": cancelled}))
        }
        ArchiveCommand::Import {
            file,
            stream,
            max_bytes,
            max_staged_bytes,
            trust_sender,
            member_head,
            expected_head,
        } => {
            let limit = max_bytes.unwrap_or(256 * 1024 * 1024);
            if stream && file != Path::new("-") {
                ensure!(
                    std::fs::metadata(&file)?.len() <= limit,
                    "stream exceeds receiver byte limit"
                );
            }
            let file = json_source(&file)?;
            if !trust_sender && member_head.is_none() {
                let head = expected_head.context(
                    "verified import requires an independently obtained --expected-head",
                )?;
                let page = crate::store::ExchangePage::read(file)?;
                ensure!(
                    page.progress().head == head,
                    "exchange page does not match expected head"
                );
                let mut db = open()?;
                let progress =
                    db.import_pinned_exchange_page_with_limit(head, &page, max_staged_bytes)?;
                let mut report = serde_json::to_value(progress)?;
                report["trust_basis"] = json!("pinned-custody");
                return print(report);
            }
            let mut db = open()?;
            if let Some(head) = member_head {
                let ids = db.import_members(head, &crate::store::MemberProof::read(file)?)?;
                print(json!({"head": head, "members": ids, "trust_basis": "pinned-member-proof"}))
            } else if stream {
                let head = db.import_trusted_stream_with_limit(BufReader::new(file), limit)?;
                print(json!({"head":head,"trust_basis":"sender-supplied-blob-access"}))
            } else {
                let head = db.import_trusted_bundle(&Bundle::read(file)?)?;
                print(json!({"head":head,"trust_basis":"sender-supplied-blob-access"}))
            }
        }
        ArchiveCommand::Project {
            head,
            receipt,
            key,
            output: path,
            access,
        } => {
            let db = Archive::open_existing(&db_path)?;
            let disclosure = projection::project(
                &db,
                head,
                receipt,
                &signing_key(&key)?,
                &path,
                access.unwrap_or_else(|| Id::blob(profile::READ_ONLY)),
            )?;
            print(
                json!({"head":disclosure.packet.head,"queries":disclosure.queries,"private_mapping":disclosure.private_mapping}),
            )
        }
        ArchiveCommand::Impact {
            head,
            notice,
            policy,
            budget,
        } => print(reader()?.impact_head(head, notice, budget, policy)?),
        ArchiveCommand::Adopt {
            head,
            request,
            controller_key,
        } => {
            let db = open()?;
            print(db.adoption(&db.head(head)?, &input(&request)?, &[controller_key].into())?)
        }
        ArchiveCommand::Label {
            head,
            receipt,
            origin,
            check,
            condition,
        } => {
            let selector = learning::LabelSelector::from_parts(check.as_deref(), condition)?;
            let db = open()?;
            print(db.label(&db.head(head)?, receipt, &origin, selector)?)
        }
        ArchiveCommand::Train { request } => {
            print(open()?.training_manifest(&input::<learning::TrainingRequest>(&request)?)?)
        }
        ArchiveCommand::Sign {
            head,
            id,
            key,
            role,
            scope,
        } => {
            let db = open()?;
            let snapshot = db.head(head)?;
            if role == evaluation::notice_coverage::ROLE {
                ensure!(
                    scope == evaluation::notice_coverage::SCOPE,
                    "invalid notice coverage scope"
                );
                return print(db.certify_notice_search_exclusion(
                    &snapshot,
                    id,
                    &signing_key(&key)?,
                )?);
            }
            db.resolve(&snapshot, id, "read")?;
            let attestation = profile::attest(
                id,
                &scope,
                &role,
                profile::RESEARCH_POLICY,
                &signing_key(&key)?,
            )?;
            let signed = if role == "readback" {
                crate::store::InventoryReader::materialized(&db, &snapshot).deposit_derived(
                    &attestation,
                    &mut crate::store::ByteBudget::new(evaluation::default_byte_limit()),
                    None,
                )?
            } else {
                db.document(&attestation, public)?
            };
            print(signed)
        }
        ArchiveCommand::Verify {
            head,
            attestation,
            target,
            role,
            scope,
            public_key,
        } => {
            let db = reader()?;
            if role == evaluation::notice_coverage::ROLE {
                ensure!(
                    scope == evaluation::notice_coverage::SCOPE,
                    "invalid notice coverage scope"
                );
                db.verify_notice_search_exclusion(
                    &db.head(head)?,
                    target,
                    attestation,
                    &[public_key].into(),
                )?;
                return print("pass");
            }
            db.resolve_head(head, target, "read")?;
            profile::verify_attestation(
                &db.read_head(head, attestation, "read")?,
                target,
                &scope,
                &role,
                profile::RESEARCH_POLICY,
                &[public_key].into(),
            )?;
            print("pass")
        }
        ArchiveCommand::Resource { unit, capacity } => {
            let db = open()?;
            db.resource(&unit, capacity)?;
            print(
                json!({"unit":unit,"capacity":capacity,"reservation_ledger":db.reservation_ledger()?}),
            )
        }
        ArchiveCommand::Reserve {
            head,
            request,
            public_key,
        } => {
            let mut db = open()?;
            print(db.reserve(
                &db.head(head)?,
                &input::<executor::Request>(&request)?,
                &[public_key].into(),
                unix_time()?,
            )?)
        }
        ArchiveCommand::Readback {
            head,
            attempt,
            occurrence,
            signature,
            public_key,
        } => {
            let db = open()?;
            print(db.reconcile_attempt(
                &db.head(head)?,
                &attempt,
                occurrence,
                signature,
                &[public_key].into(),
            )?)
        }
        ArchiveCommand::Revoke { authority } => open()?.revoke(authority),
        ArchiveCommand::Withdraw { id } => open()?.withdraw(id),
    }
}
