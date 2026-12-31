//! Bounded custody commands for independently pinned lab lineages.
use super::*;
use crate::prelude::*;
use crate::store::custody::{
    BATCH_BYTES, BLOCK, Federation, Item, MAX_VERIFY_PAGE, MEMBERS, Position, VerificationPosition,
};
use crate::store::{MAX_INVENTORY_PAGE, MemberCursor};

mod import;
pub(super) use import::ImportProgress;

pub(super) const JSON_LIMIT: usize = 64 * 1024;

#[derive(Subcommand)]
#[command(defer = true)]
pub(super) enum Command {
    /// Admit up to 64 members from a JSON array of {id,access,position,file}.
    #[command(add = Contract::new(
        ArchiveAccess::CreateOrWrite, Effect::BatchAdmitted, Retry::UseOriginalParent, "Admission"
    ).when("linear", Contract::new(
        ArchiveAccess::CreateOrWrite, Effect::BatchAdmitted, Retry::UseOriginalParent, "ImportBatchReport"
    )))]
    Append {
        #[arg(add = ByteRange::SOURCE)]
        source: String,
        /// JSON manifest file, or - for standard input. Member paths are relative to the manifest directory or the working directory for stdin.
        #[arg(unless = &["file", "record", "access", "expected"], conflicts_with = "file")]
        #[arg(add = FileRole::Json { schema: "CustodyManifest" })]
        manifest: Option<PathBuf>,
        /// Admit one file. Use --record for an encoded scientific record.
        #[arg(long)]
        #[arg(add = FileRole::Member)]
        file: Option<PathBuf>,
        #[arg(long, needs = "file")]
        record: bool,
        #[arg(long, needs = "file")]
        expected: Option<Id>,
        #[arg(long, needs = "file", implicit = "embedded_record_or_public")]
        access: Option<Id>,
        #[arg(long)]
        parent: Option<HeadRef>,
        /// Publish only if the parent is the source's sole current local tip. Identical retries reuse the original receipt.
        #[arg(long)]
        linear: bool,
    },
    /// Import one custody manifest per line from stdin. Paths use the working directory.
    ///
    /// Each reply identifies the input line, its checkpoint and any quarantined batch.
    /// Resume with the last acknowledged head and the remaining input, or replay
    /// the identical feed from its original parent. Keep the source files for retries.
    #[command(add = Contract::new(ArchiveAccess::CreateOrWrite, Effect::BatchAdmitted,
        Retry::UseOriginalParent, "ImportFrame").lines("CustodyManifest"))]
    Import {
        #[arg(add = ByteRange::SOURCE)]
        source: String,
        /// Full prior checkpoint. Omit only for an empty source or a retry from the beginning.
        #[arg(long)]
        parent: Option<Id>,
    },
    /// Inspect a locally retained structural review receipt.
    #[command(add = Contract::read("CustodyReceipt"))]
    Receipt { id: CatalogRef },
    /// List readable record and blob identities without fetching their payloads.
    #[command(add = Contract::read("MemberPage"))]
    Inventory {
        head: Id,
        #[arg(long)]
        after: Option<MemberCursor>,
        #[arg(long, default_value_t = 256, add = Quantity("members", Some(1), Some(MAX_INVENTORY_PAGE)))]
        limit: usize,
    },
    /// Independently verify one page of selected object bytes, grants and profile bindings.
    #[command(add = Contract::read("VerificationPage"))]
    Verify {
        /// Full snapshot ID obtained independently of the archive file.
        head: Id,
        /// JSON with members and, when resuming, the previous data.after.
        #[arg(add = FileRole::Json { schema: "VerificationRequest" })]
        request: PathBuf,
        #[arg(long, default_value_t = 64, add = Quantity("members", Some(1), Some(MAX_VERIFY_PAGE)))]
        limit: usize,
        #[command(flatten)]
        limits: crate::store::ArchiveLimits,
    },
    /// Inspect a locally reconstructed custody descriptor.
    #[command(add = Contract::read("Head").when("manifest", Contract::read("Manifest")))]
    Head {
        head: HeadRef,
        /// Verify only the snapshot manifest, including intermediate parents of a joint view.
        #[arg(long)]
        manifest: bool,
    },
    /// Trace links or corrections across pinned archives. Use review to assess a receipt.
    ///
    /// Supply [{head,db}]. The byte and step allowances apply to verification of
    /// each source. Inspect source_errors and the reason for open results.
    #[command(add = Contract::independent("CustodyReview")
        .when("receipt", Contract::update(Effect::ReceiptSaved, "SavedCustodyReview")))]
    Trace {
        /// JSON federation file, or - for standard input.
        #[arg(add = FileRole::Json { schema: "CustodySources" })]
        sources: PathBuf,
        /// Look for notices on the target and its premises.
        #[arg(long)]
        corrections: bool,
        /// Deposit a compact routing receipt in the selected local database.
        #[arg(long)]
        receipt: bool,
        target: Id,
        /// Total withdrawal checks, membership probes, graph steps and index matches across the federation.
        #[arg(long, default_value_t = 1000, add = Quantity::steps(Federation::BUDGET))]
        budget: usize,
        #[command(flatten)]
        limits: crate::store::ArchiveLimits,
    },
}

json_object! {
    struct Input {
        id: Id,
        access: Id,
        position: Option<Position>,
        file: PathBuf,
    }
}
json_object! {
    struct Locator {
        head: Id,
        db: PathBuf,
    }
}
json_object! {
    struct VerificationRequest {
        #[serde(deserialize_with = "unique_json::set")]
        members: IdSet,
        after: Option<VerificationPosition>,
    }
}

#[derive(Serialize)]
struct ReviewResponse<'a> {
    #[serde(flatten)]
    report: &'a crate::store::custody::Review,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    source_errors: BTreeMap<Id, serde_json::Value>,
}

#[derive(Serialize)]
pub(super) struct StreamCapture {
    blocks: u64,
    end_offset: u64,
    pub(super) head: Id,
    length: u64,
    sha256: String,
    start_offset: u64,
    stream: Id,
}

#[derive(thiserror::Error, Debug, Serialize)]
#[error("stream prefix committed through byte offset {end_offset}")]
pub(super) struct StreamProgress {
    stream: Id,
    parent: Id,
    start_offset: u64,
    head: Id,
    end_offset: u64,
}

#[derive(clap::Args)]
pub(super) struct StreamArguments {
    #[arg(add = ByteRange::SOURCE)]
    source: String,
    stream: RecordRef,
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
}

pub(super) fn capture_stream(db: &Archive, args: StreamArguments) -> Result<StreamCapture> {
    let (initial, stream) =
        db.at_record(args.parent, args.stream, "read", |head, id| Ok((head, id)))?;
    let mut parent = initial;
    let (stream_access, start, prefix) = db.stream_tail(initial, stream)?;
    let access = args.access.unwrap_or(stream_access);
    let expected = args.append_at.unwrap_or(0);
    ensure!(
        expected == start,
        CommandFailure::StreamOffsetMismatch {
            requested_offset: expected,
            end_offset: start
        }
    );
    let reader = BufReader::new(File::open(args.file)?);
    let mut committed = start;
    let result = (|| {
        let mut items = Vec::new();
        let mut block = start / BLOCK as u64;
        let (length, sha256) =
            crate::payload::capture_blocks(reader, BLOCK, prefix, |data, range| {
                let end = start
                    .checked_add(range.end)
                    .context("stream offset overflow")?;
                let mut item = Item::blob(std::mem::take(data), access);
                item.member.position = Some(Position { stream, block });
                items.push(item);
                block += 1;
                if items.len() == BATCH_BYTES / BLOCK {
                    parent = db.custody_append(&args.source, Some(parent), &items)?.head;
                    committed = end;
                    items.clear();
                }
                Ok(())
            })?;
        ensure!(length > 0, CommandFailure::EmptyStream);
        if !items.is_empty() {
            parent = db.custody_append(&args.source, Some(parent), &items)?.head;
        }
        Ok(StreamCapture {
            head: parent,
            stream,
            length,
            sha256,
            blocks: block - start / BLOCK as u64,
            start_offset: start,
            end_offset: start + length,
        })
    })();
    if committed > start {
        result.context(StreamProgress {
            stream,
            parent: initial,
            start_offset: start,
            head: parent,
            end_offset: committed,
        })
    } else {
        result
    }
}
fn load_batch(line: &[u8], base: &Path) -> Result<Vec<Item>> {
    use crate::store::ArchiveError::{CustodyBatchByteLimit, InvalidCustodyBatch};
    let entries: Vec<Input> = serde_json::from_slice(line)?;
    ensure!((1..=MEMBERS).contains(&entries.len()), InvalidCustodyBatch);
    let single = entries.len() == 1;
    let mut remaining = if single { MAX_BYTES } else { BATCH_BYTES };
    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        let bytes = match load(&base.join(entry.file), remaining) {
            Err(e)
                if !single
                    && matches!(e.downcast_ref(), Some(CommandFailure::FileLimit { .. })) =>
            {
                return Err(CustodyBatchByteLimit.into());
            }
            result => result?,
        };
        remaining -= bytes.len();
        let mut item = Item::new(entry.id, entry.access, Some(bytes));
        item.member.position = entry.position;
        items.push(item);
    }
    Ok(items)
}

pub(super) fn run(command: Command, out: Output) -> Result<()> {
    let effect = out.effect;

    match command {
        Command::Import { source, parent } => import::run(out, &source, parent),
        Command::Trace {
            sources,
            corrections,
            receipt,
            target,
            budget,
            limits,
        } => {
            let locators: Vec<Locator> = serde_json::from_slice(&load_json(&sources, JSON_LIMIT)?)?;
            let federation = Federation::new(locators.iter().map(|l| l.head).collect())
                .context(CommandFailure::InvalidFederation)?;
            ensure!(
                federation.heads.len() == locators.len(),
                CommandFailure::InvalidFederation
            );
            let mut stores = Vec::new();
            let mut source_errors = BTreeMap::new();
            for loc in locators {
                match Archive::open_verified(&loc.db, loc.head, limits) {
                    Ok((db, _)) => stores.push((db, loc.head)),
                    Err(error) => {
                        let code = error::archive_issue(&error)
                            .map_or_else(|| json!("archive_open_failed"), |(code, _)| code);
                        source_errors.insert(loc.head, code);
                    }
                }
            }
            let pins: Vec<_> = stores.iter().map(|(a, id)| (a, *id)).collect();
            let report = federation.trace(&pins, target, budget, corrections)?;
            let decision = Decision::routing(report.outcome, report.budget);
            let response = ReviewResponse {
                report: &report,
                source_errors,
            };
            if receipt {
                return out.run(|db| {
                    let receipt = db.custody_save_receipt(&report)?;
                    out.prepare(
                        db.references(None, "read"),
                        &json!({"receipt":receipt,"report":response}),
                        decision,
                    )
                });
            }
            effect.send(&response, decision)
        }
        Command::Append {
            source,
            parent,
            manifest,
            file,
            record,
            expected,
            access,
            linear,
        } => {
            let items = if let Some(path) = file {
                let bytes = load(&path, MAX_BYTES)?;
                let (id, grant) = if record || expected.is_some_and(Id::is_record) {
                    let decoded =
                        Record::decode(&bytes).context(CommandFailure::InvalidWireRecord)?;
                    ensure!(
                        access.is_none_or(|a| a == decoded.access),
                        CommandFailure::RecordAccessMismatch
                    );
                    (Id::record(&bytes), decoded.access)
                } else {
                    (Id::blob(&bytes), access.unwrap_or(*PUBLIC_ID))
                };
                if let Some(expected) = expected {
                    ensure!(
                        id == expected,
                        CommandFailure::MemberMismatch {
                            expected,
                            actual: id
                        }
                    );
                }
                vec![Item::new(id, grant, Some(bytes))]
            } else {
                let path = manifest.context("missing batch manifest")?;
                let directory = path.parent().context("manifest path")?;
                load_batch(&load_json(&path, JSON_LIMIT)?, directory)?
            };
            out.run(|db| {
                let parent = parent
                    .as_ref()
                    .map(|pin| db.resolve_head_ref(pin))
                    .transpose()?;
                let scope = db.references(None, "read");
                if linear {
                    let receipt = db.custody_import_batch_in(&source, parent, &items)?;
                    let effect = if receipt.replayed {
                        Effect::None
                    } else {
                        out.effect
                    };
                    Output { effect, ..out }.complete(scope, receipt)
                } else {
                    out.complete(scope, db.custody_append_in(&source, parent, &items)?)
                }
            })
        }
        Command::Receipt { id } => {
            use serde::Deserialize;
            let db = Archive::open_for_read(out.path)?;
            let bytes = db.with_read_view(|| db.custody_receipt(db.resolve_custody_ref(&id)?))?;
            let data = unique_json::from_slice(&bytes)?;
            let outcome = crate::store::custody::ReviewOutcome::deserialize(&data)?;
            let budget = usize::deserialize(&data["budget"])?;
            effect.send(&data, Decision::routing(outcome, budget))
        }
        Command::Inventory { head, after, limit } => {
            let db = Archive::open_for_read(out.path)?;
            let page = db.inventory_page(head, after, limit)?;
            let decision = if page.after.is_some() {
                Decision::page(page.after)
            } else {
                Decision::coverage(page.limited)
            };
            effect.send(&page, decision)
        }
        Command::Verify {
            head,
            request,
            limit,
            limits,
        } => {
            let request: VerificationRequest =
                serde_json::from_slice(&load_json(&request, MAX_BYTES)?)?;
            let db = Archive::open_for_read(out.path)?;
            let report = db.verify_members(head, &request.members, request.after, limit, limits)?;
            let decision = if report.after.is_some() {
                Decision::Partial(NextAction::ContinueVerification)
            } else {
                Decision::coverage(!report.unavailable.is_empty())
            };
            effect.send(&report, decision)
        }
        Command::Head { head, manifest } => out.at(head, "read", |db, head, scope| {
            if manifest {
                out.complete(scope, db.snapshot_manifest(head)?)
            } else {
                let descriptor = db.custody_head(head)?;
                out.prepare(scope, &descriptor, Decision::coverage(descriptor.limited()))
            }
        }),
    }
}
