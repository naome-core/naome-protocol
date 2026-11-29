mod custody;
mod research;
mod search;
#[cfg(windows)]
mod windows_key;
pub use search::{FindArguments, LocalSearch, PrepareSearchArguments, SearchRequest};

use crate::{
    evaluation, executor, fixture, kit, learning,
    profile::{self, Document, Kind, PUBLIC},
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
#[derive(Subcommand)]
pub enum ArchiveCommand {
    /// Append, replicate and review bounded archive changes.
    Custody(custody::Arguments),
    /// Show the canonical record format, evaluator and bootstrap kit digest.
    Capabilities,
    /// Run all cases in an externally pinned bootstrap package.
    Kit { file: PathBuf, sha256: String },
    /// Run the full synthetic two-archive trial in a fresh directory.
    Trial { directory: PathBuf },
    /// Run public conformance queries in a clean archive per exchange file.
    Suite {
        directory: PathBuf,
        /// Emit the legacy map of verdicts for grading against an answers.json file.
        #[arg(long)]
        verdicts_only: bool,
    },
    /// Compare an external submission with the adjudicated answer key.
    Grade {
        /// Suite directory for checks, scientific branch values and open obligations, or answers.json for verdicts only.
        answer_key: PathBuf,
        submission: PathBuf,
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
    Recover {
        head: Id,
        descriptor: Id,
        output: PathBuf,
        #[arg(long)]
        bytes: u64,
    },
    /// Evaluate the finite-world expected reduction in decision loss for an observation.
    Value { model: PathBuf },
    /// Select an observational plan under an explicit objective and unit-specific ceilings.
    Select { head: Id, request: PathBuf },
    /// Execute a registered local payload-verification attempt and deposit its signed readback.
    Execute {
        head: Id,
        request: PathBuf,
        public_key: String,
        witness_key: PathBuf,
    },
    /// Deposit exact payload bytes. Print their ID on success or report a prior withdrawal.
    Blob {
        file: PathBuf,
        /// Return the ID and local availability as JSON, including for a withdrawn blob.
        #[arg(long)]
        status: bool,
        #[arg(long)]
        access: Option<Id>,
    },
    /// Deposit an opaque canonical wire record.
    Wire { file: PathBuf },
    /// Deposit a research document from JSON with unique object keys.
    Put {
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
        /// Continue the sole full local tip, inferring the source if omitted.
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
    /// which signers to trust. Chunk availability reports read access at this snapshot within the
    /// scan budget. Materialize the file to verify its complete contents.
    Question(DeferredArgs<research::QuestionArguments>),
    /// Write verified, permitted bytes. The output path must be new.
    Resolve {
        head: Id,
        id: Id,
        output: PathBuf,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// List typed records by kind, subject or scope within a bounded inventory page.
    #[command(visible_alias = "search")]
    Discover {
        head: Id,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        after: Option<Id>,
        #[arg(long, default_value_t = 100)]
        budget: usize,
    },
    /// Find authorized content by exact ID, words or meaning.
    Find(DeferredArgs<FindArguments>),
    /// Show or pin the active search snapshot.
    SearchHead {
        head: Option<Id>,
        /// Follow the newest full local snapshot when one exists.
        #[arg(long, conflicts_with = "head")]
        clear: bool,
    },
    /// Prepare archive text, media and embeddings independently of a search.
    PrepareSearch(DeferredArgs<PrepareSearchArguments>),
    /// Reuse a local model for JSON-line find and prepare-search requests on stdin.
    SearchSession,
    /// Trace required input edges and the unresolved frontier.
    Explain {
        head: Id,
        id: Id,
        /// Resume the record scan at the same snapshot.
        #[arg(long)]
        after: Option<Id>,
        #[arg(long, default_value_t = 1000)]
        budget: usize,
        #[arg(long, default_value_t = 32)]
        depth: usize,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Save an assessment receipt with checked query limits.
    ///
    /// The query accepts a step budget up to 100,000 and a combined scan, origin lookup and source-permission byte limit up to 64 MiB.
    /// The evaluator applies that step budget to notice discovery and to each argument separately.
    Assess {
        head: Id,
        query: PathBuf,
        /// Include readable arguments, citing records and review details, keyed by ID.
        /// Source payloads can be retrieved separately with resolve.
        #[arg(long)]
        explain_warrants: bool,
    },
    /// Re-run the recorded evaluator and compare the result with the saved receipt.
    Replay(DeferredArgs<research::ReplayArguments>),
    /// Re-evaluate a saved query at the given snapshot and save a linked successor receipt.
    Reassess(DeferredArgs<research::ReassessArguments>),
    /// Serialize a bounded inventory with its permitted objects for offline exchange.
    Export {
        head: Id,
        /// Disclose selected readable objects with shared membership and access proofs. Repeat for multiple IDs.
        #[arg(long,conflicts_with_all=["after","limit","stream","paged"])]
        member: Vec<Id>,
        #[arg(long)]
        after: Option<Id>,
        #[arg(long)]
        limit: Option<usize>,
        /// Send the next read-only range with witnesses shared across acknowledged pages.
        #[arg(long, conflicts_with = "stream")]
        paged: bool,
        /// Write the inventory once, followed by an ordered stream of packets.
        #[arg(long, conflicts_with_all = ["after", "limit"])]
        stream: bool,
        output: PathBuf,
        #[arg(long, default_value = "read")]
        purpose: String,
    },
    /// Import an exchange file into the archive.
    #[command(
        long_about = "Import an exchange file into the archive.\n\nVerified paged imports require an independently obtained --expected-head. JSON bundles and --stream rely on the sender for blob access policies."
    )]
    Import {
        file: PathBuf,
        /// Verify and stage the next range, then publish the inventory after the final range.
        #[arg(long, conflicts_with_all = ["stream", "member_head"])]
        paged: bool,
        /// Independently obtained snapshot ID. Required for verified paged imports.
        #[arg(long, requires = "paged")]
        expected_head: Option<Id>,
        /// Interpret a point disclosure against this independently obtained head.
        #[arg(long, conflicts_with = "stream")]
        member_head: Option<Id>,
        /// Maximum stream input in bytes, including metadata (default 256 MiB).
        #[arg(long, requires = "stream")]
        max_bytes: Option<u64>,
        /// Set the archive-wide limit for unfinished page imports on success (initially 256 MiB).
        /// Charges include packets per transfer, witness pages, checkpoints and backlink entries.
        #[arg(long, requires = "paged")]
        max_staged_bytes: Option<u64>,
        /// Read a stream from a trusted sender that supplies the blob access policies.
        #[arg(long)]
        stream: bool,
    },
    /// Inspect verified and trusted paged import checkpoints for a snapshot.
    #[command(
        long_about = "Inspect paged import checkpoints for this snapshot without changing the archive. Supplies and omissions describe the last checkpoint through completion. Older imports may have unknown counts. Completion means the inventory was examined; omitted objects may be unavailable."
    )]
    ImportStatus { head: Id },
    /// Cancel an unfinished paged import and reclaim its unshared staging data.
    ImportCancel { head: Id },
    /// Sign a minimal scoring-hull disclosure and write its packet to a new file.
    Project {
        head: Id,
        receipt: Id,
        key: PathBuf,
        output: PathBuf,
        /// Access descriptor signed into the disclosure. Defaults to read only.
        #[arg(long)]
        access: Option<Id>,
    },
    /// Trace a correction through labels, manifests and descendants.
    Impact {
        head: Id,
        notice: Id,
        /// Report the unscanned range separately from unresolved dependency IDs.
        #[arg(long)]
        compact: bool,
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
        request: PathBuf,
        controller_key: String,
    },
    /// Derive a scoped learning label from an immutable receipt.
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
    Train { request: PathBuf },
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
        public_key: String,
    },
    /// Define a unit-specific shared resource pool.
    Resource { unit: String, capacity: u64 },
    /// Reserve one authorised attempt before a facility executes it.
    Reserve {
        head: Id,
        request: PathBuf,
        public_key: String,
    },
    /// Reconcile an ambiguous attempt against a signed occurrence witness.
    Readback {
        head: Id,
        attempt: String,
        occurrence: Id,
        signature: Id,
        public_key: String,
    },
    /// Revoke a local executor authority.
    Revoke { authority: Id },
    /// Erase a payload and persist its local withdrawal marker.
    Withdraw { id: Id },
}
fn load(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut b = vec![];
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "file budget exhausted");
    Ok(b)
}
fn input<T: DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&load(p, MAX_BYTES)?)?)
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
            "capabilities": ["carrier","archive-custody","profile-reader","evaluator","local-executor-reservations","custody-stream-tail-extension",crate::adoption::PAIRED_COUNT],
            "kits": {"A":kit::pin()},
            "profile": Id::blob(profile::PROFILE),
            "measurement_profile": Id::blob(profile::MEASUREMENT_PROFILE),
            "selector_profiles": {
                "table-rows": Id::blob(profile::TABLE_ROWS),
                "instrument-time": Id::blob(profile::INSTRUMENT_TIME),
            },
            "public": public,
            "receipt_evaluator": evaluation::EVALUATOR_ID,
            "notice_coverage": {
                "role": evaluation::notice_coverage::ROLE,
                "scope": evaluation::notice_coverage::SCOPE,
            },
            "argument_methods": evaluation::argument_methods().collect::<Vec<_>>(),
        })),
        ArchiveCommand::Kit { file, sha256 } => {
            let cases = kit::test(&load(&file, MAX_BYTES)?, &sha256)?;
            print(&cases)?;
            ensure!(cases.iter().all(|c| c.matches), "vector mismatch");
            Ok(())
        }
        ArchiveCommand::Suite {
            directory,
            verdicts_only,
        } => {
            let cases = input(&directory.join("cases.json"))?;
            if verdicts_only {
                print(crate::conformance::run(&directory, &cases)?)
            } else {
                print(crate::conformance::run_receipts(&directory, &cases)?)
            }
        }
        ArchiveCommand::Grade {
            answer_key,
            submission,
        } => {
            use crate::conformance::{Submission, family_scores, grade, grade_evidence};
            let submitted: Submission = input(&submission)?;
            let verdicts = submitted.verdicts()?;
            let report = if answer_key.is_dir() {
                let Submission::Receipts(receipts) = submitted else {
                    anyhow::bail!(
                        "suite grading requires receipts; use answers.json for verdicts only"
                    );
                };
                let key = input(&answer_key.join("answers.json"))?;
                let mut grade = grade(&key, &verdicts)?;
                let cases = input(&answer_key.join("cases.json"))?;
                grade_evidence(
                    &cases,
                    &input(&answer_key.join("evidence.json")).context(
                        "receipt grading requires expected branch values and open obligations in the evidence key; regenerate the suite or use answers.json for verdicts only"
                    )?,
                    &receipts,
                    &mut grade,
                )?;
                let families = family_scores(cases, &key, &grade)?;
                (grade, Some(families))
            } else {
                (grade(&input(&answer_key)?, &verdicts)?, None)
            };
            let (grade, families) = report;
            let mut report = serde_json::to_value(&grade)?;
            if let Some(families) = families {
                report["mode"] = json!("receipts");
                report["by_family"] = serde_json::to_value(families)?;
            } else {
                report["mode"] = json!("verdicts_only");
            }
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
            print(hex::encode(key.verifying_key().to_bytes()))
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
            print(publish(&path, |file| {
                db.materialize_at(head, descriptor, bytes, file)
            })?)
        }
        ArchiveCommand::Select { head, request } => {
            let db = open()?;
            print(db.select(&db.head(head)?, &input(&request)?)?)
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
            open()?;
            print(json!({"profile":Id::blob(profile::PROFILE),"public":public}))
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
        ArchiveCommand::Blob {
            file,
            access,
            status,
        } => {
            let (id, availability) =
                open()?.store_blob(&load(&file, MAX_BYTES)?, access.unwrap_or(public))?;
            if status {
                print(json!({"id": id, "availability": availability}))
            } else {
                ensure!(
                    availability == crate::store::ObjectAvailability::Available,
                    "blob {id} was withdrawn locally"
                );
                print(id)
            }
        }
        ArchiveCommand::Wire { file } => {
            let db = open()?;
            let bytes = load(&file, MAX_BYTES)?;
            let r = Record::decode(&bytes)?;
            print(db.record(&r)?)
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
            id,
            head,
            budget,
        })) => {
            let db = reader()?;
            print(db.question_at(head, id, budget)?)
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
            let kind = kind
                .map(|s| serde_json::from_value::<Kind>(s.into()))
                .transpose()?;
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
            let db = if head.is_some() || clear {
                open()?
            } else {
                reader()?
            };
            if head.is_some() || clear {
                db.set_search_head(head)?;
            }
            print(db.search_head_id(None)?)
        }
        ArchiveCommand::PrepareSearch(DeferredArgs(arguments)) => {
            print(LocalSearch::default().prepare(&open()?, arguments)?)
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
            let q = input(&query)?;
            evaluation::check_receipt_budget(&q)?;
            let db = open()?;
            let (id, r) = db.assess_and_deposit(head, &q)?;
            let mut output = json!({"id":id,"receipt":r});
            if explain_warrants {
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
        })) => print(open()?.reassess(head, receipt, &argument, at)?),
        ArchiveCommand::Export {
            head,
            member,
            output: path,
            purpose,
            after,
            limit,
            stream,
            paged,
        } => {
            let db = reader()?;
            if paged {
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
                return print(match proof.requested()? {
                    [id] => json!({"head":head,"member":id}),
                    ids => json!({"head":head,"members":ids}),
                });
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
                print(json!({"head": head, "sessions": db.exchange_import_status(head)?,
                             "staging": {"charged_bytes": charged_bytes, "limit_bytes": limit_bytes}}))
            })
        }
        ArchiveCommand::ImportCancel { head } => {
            let cancelled = db_path.try_exists()? && open()?.cancel_exchange_import(head)?;
            print(json!({"head": head, "cancelled": cancelled}))
        }
        ArchiveCommand::Import {
            file,
            stream,
            max_bytes,
            max_staged_bytes,
            paged,
            member_head,
            expected_head,
        } => {
            let file = File::open(file)?;
            if paged {
                let page = crate::store::ExchangePage::read(file)?;
                let head = expected_head.context(
                    "verified paged import requires an independently obtained --expected-head",
                )?;
                ensure!(
                    page.progress().head == head,
                    "exchange page does not match expected head"
                );
                let mut db = open()?;
                let progress =
                    db.import_pinned_exchange_page_with_limit(head, &page, max_staged_bytes)?;
                return print(progress);
            }
            let mut db = open()?;
            if let Some(head) = member_head {
                let ids = db.import_members(head, &crate::store::MemberProof::read(file)?)?;
                match ids.as_slice() {
                    [id] => print(id),
                    _ => print(ids),
                }
            } else if stream {
                let limit = max_bytes.unwrap_or(256 * 1024 * 1024);
                ensure!(
                    file.metadata()?.len() <= limit,
                    "stream exceeds receiver byte limit"
                );
                print(db.import_stream_with_limit(BufReader::new(file), limit)?)
            } else {
                print(db.import(&Bundle::read(file)?)?)
            }
        }
        ArchiveCommand::Project {
            head,
            receipt,
            key,
            output: path,
            access,
        } => {
            let db = open()?;
            let disclosure = db.project_hull_with_access(
                &db.head(head)?,
                receipt,
                &signing_key(&key)?,
                access.unwrap_or_else(|| Id::blob(profile::READ_ONLY)),
            )?;
            output_json(&path, &disclosure.packet)?;
            print(
                json!({"head":disclosure.packet.head,"queries":disclosure.queries,"private_mapping":disclosure.private_mapping}),
            )
        }
        ArchiveCommand::Impact {
            head,
            notice,
            policy,
            budget,
            compact,
        } => print(reader()?.impact_head(head, notice, budget, policy, compact)?),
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
            let db = open()?;
            print(db.label(
                &db.head(head)?,
                receipt,
                &origin,
                check.as_deref(),
                condition,
            )?)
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
        ArchiveCommand::Resource { unit, capacity } => open()?.resource(&unit, capacity),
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
            db.reconcile_attempt(
                &db.head(head)?,
                &attempt,
                occurrence,
                signature,
                &[public_key].into(),
            )
        }
        ArchiveCommand::Revoke { authority } => open()?.revoke(authority),
        ArchiveCommand::Withdraw { id } => open()?.withdraw(id),
    }
}
