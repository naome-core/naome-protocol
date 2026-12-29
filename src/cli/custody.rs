//! Bounded custody commands for independently pinned lab lineages.
use super::*;
use crate::store::custody::{BATCH_BYTES, BLOCK, Federation, Item, MEMBERS, Position};
use anyhow::Context;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const JSON_LIMIT: usize = 64 * 1024;

#[derive(Subcommand)]
#[command(defer = true)]
pub(super) enum Command {
    /// Admit up to 64 members from a JSON array of {id,access,position,file}.
    #[command(add = Contract::new(
        ArchiveAccess::CreateOrWrite, Effect::BatchAdmitted, Retry::UseOriginalParent, "Admission"
    ))]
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
    },
    /// Capture a file in committed batches. Retry with the same file, parent and offset.
    /// length and sha256 describe the input file. start_offset and end_offset locate its bytes.
    #[command(add = Contract::new(
        ArchiveAccess::Write, Effect::StreamAppended, Retry::UseOriginalParent, "StreamCapture"
    ))]
    Capture {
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
    /// List private branch tips for one local source.
    #[command(add = Contract::read("IdList"))]
    Tips {
        source: String,
        #[arg(long)]
        after: Option<Id>,
        #[arg(long, default_value_t = 100, add = Quantity::HEADS)]
        limit: usize,
    },
    /// Inspect a locally retained structural review receipt.
    #[command(add = Contract::read("CustodyReceipt"))]
    Receipt { id: Id },
    /// Inspect a locally reconstructed custody descriptor.
    #[command(add = Contract::read("Head").when("manifest", Contract::read("Manifest")))]
    Head {
        head: HeadRef,
        /// Verify only the snapshot manifest, including intermediate parents of a joint view.
        #[arg(long)]
        manifest: bool,
    },
    /// Read exactly the selected byte range into a new file.
    #[command(add = Contract::publish("Empty"))]
    Range {
        head: HeadRef,
        stream: Id,
        #[arg(add = Quantity::BYTES)]
        offset: u64,
        #[arg(add = Quantity("bytes", Some(0), Some(BATCH_BYTES)))]
        length: usize,
        #[arg(add = FileRole::NewFile)]
        output: PathBuf,
    },
    /// Trace declared dependents within a pinned federation specified as [{head,db}].
    /// An open result gives a reason code. source_errors identifies heads whose archive could not be opened.
    #[command(add = Contract::independent("CustodyReview")
        .when("receipt", Contract::new(ArchiveAccess::CreateOrWrite, Effect::ReceiptSaved, Retry::RepeatIdentical, "SavedCustodyReview")))]
    Review {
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
    },
}

crate::profile::unique_json::json_object! {
    struct Input {
        id: Id,
        access: Id,
        position: Option<Position>,
        file: PathBuf,
    }
}
crate::profile::unique_json::json_object! {
    struct Locator {
        head: Id,
        db: PathBuf,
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
struct StreamCapture {
    blocks: u64,
    end_offset: u64,
    head: Id,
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

fn capture(
    db: &Archive,
    source: &str,
    initial: Id,
    stream: Id,
    file: &Path,
    access: Option<Id>,
    append_at: Option<u64>,
) -> Result<StreamCapture> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    let mut parent = initial;
    let stream_access = db.custody_stream_access(initial, stream)?;
    let access = access.unwrap_or(stream_access);
    let start = db.custody_stream_end(initial, stream)?;
    let expected = append_at.unwrap_or(0);
    ensure!(
        expected == start,
        CommandFailure::StreamOffsetMismatch {
            requested_offset: expected,
            end_offset: start
        }
    );
    let mut reader = BufReader::new(File::open(file)?);
    let mut end = start;
    let first_block = start / BLOCK as u64;
    let partial = (start % BLOCK as u64) as usize;
    let mut prefix = if partial == 0 {
        Vec::new()
    } else {
        db.custody_range(initial, stream, start - partial as u64, partial)?
    };
    let mut block = first_block;
    let mut items = Vec::new();
    let mut committed = start;
    let result = (|| loop {
        let mut data = std::mem::take(&mut prefix);
        let prior = data.len();
        data.resize(BLOCK, 0);
        let used = crate::payload::read_block(&mut reader, &mut data[prior..])?;
        data.truncate(prior + used);
        let eof = data.len() < BLOCK;
        if used > 0 {
            digest.update(&data[prior..]);
            end = end
                .checked_add(used as u64)
                .context("stream offset overflow")?;
            let mut item = Item::blob(data, access);
            item.member.position = Some(Position { stream, block });
            items.push(item);
            block += 1;
        }
        if !items.is_empty() && (eof || items.len() == BATCH_BYTES / BLOCK) {
            let admitted = db.custody_append(source, Some(parent), &items)?;
            parent = admitted.head;
            committed = end;
            items.clear();
        }
        if eof {
            ensure!(end > start, CommandFailure::EmptyStream);
            return Ok(StreamCapture {
                head: parent,
                stream,
                length: end - start,
                sha256: hex::encode(digest.finalize()),
                blocks: block - first_block,
                start_offset: start,
                end_offset: end,
            });
        }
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
pub(super) fn run(db_path: &Path, command: Command, effect: Effect) -> Result<()> {
    let reader = || Archive::open_for_read(db_path);
    match command {
        Command::Review {
            sources,
            corrections,
            receipt,
            target,
            budget,
        } => {
            let locators: Vec<Locator> = serde_json::from_slice(&load_json(&sources, JSON_LIMIT)?)?;
            ensure!(
                (1..=Federation::MAX_HEADS).contains(&locators.len()),
                CommandFailure::InvalidFederation
            );
            let heads: BTreeSet<_> = locators.iter().map(|l| l.head).collect();
            ensure!(
                heads.len() == locators.len(),
                CommandFailure::InvalidFederation
            );
            let federation = Federation::new(heads)?;
            let mut stores = Vec::new();
            let mut source_errors = BTreeMap::new();
            for loc in locators {
                match Archive::open_verified(&loc.db, loc.head, Default::default()) {
                    Ok((db, _)) => stores.push((db, loc.head)),
                    Err(error) => {
                        let code = if let Some(condition) =
                            error.downcast_ref::<crate::store::ArchiveError>()
                        {
                            json!(condition)
                        } else if let Some(reason) =
                            error.downcast_ref::<crate::store::ArchiveFailure>()
                        {
                            json!(reason)
                        } else {
                            json!("archive_open_failed")
                        };
                        source_errors.insert(loc.head, code);
                    }
                }
            }
            let pins: Vec<_> = stores.iter().map(|(a, id)| (a, *id)).collect();
            let report = if corrections {
                federation.corrections(&pins, target, budget)?
            } else {
                federation.review(&pins, target, budget)?
            };
            let decision = Decision::routing(report.outcome, report.budget);
            let response = ReviewResponse {
                report: &report,
                source_errors,
            };
            if receipt {
                let receipt = Archive::update(db_path, |db| db.custody_save_receipt(&report))?;
                return effect.send(&json!({"receipt":receipt,"report":response}), decision);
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
        } => {
            // A manifest supplies pins for every file. Only a single file
            // can ask us to derive its identity or access from the bytes.
            let files = if let Some(path) = file {
                vec![(path, None)]
            } else {
                let path = manifest.context("missing batch manifest")?;
                let entries: Vec<Input> = serde_json::from_slice(&load_json(&path, JSON_LIMIT)?)?;
                ensure!(
                    (1..=MEMBERS).contains(&entries.len()),
                    crate::store::ArchiveError::InvalidCustodyBatch
                );
                let directory = path.parent().context("manifest path")?;
                entries
                    .into_iter()
                    .map(|e| (directory.join(e.file), Some((e.id, e.access, e.position))))
                    .collect()
            };
            let single = files.len() == 1;
            let mut remaining = if single { MAX_BYTES } else { BATCH_BYTES };
            let mut items = Vec::with_capacity(files.len());
            for (path, pins) in files {
                use CommandFailure::FileLimit;
                let bytes = match load(&path, remaining) {
                    Err(e) if !single && matches!(e.downcast_ref(), Some(FileLimit { .. })) => {
                        return Err(crate::store::ArchiveError::CustodyBatchByteLimit.into());
                    }
                    result => result?,
                };
                remaining -= bytes.len();
                let (id, grant, position) = match pins {
                    Some(pins) => pins,
                    None if record || expected.is_some_and(Id::is_record) => {
                        let decoded =
                            Record::decode(&bytes).context(CommandFailure::InvalidWireRecord)?;
                        ensure!(
                            access.is_none_or(|a| a == decoded.access),
                            CommandFailure::RecordAccessMismatch
                        );
                        (Id::record(&bytes), decoded.access, None)
                    }
                    None => (Id::blob(&bytes), access.unwrap_or(Id::blob(PUBLIC)), None),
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
                let mut item = Item::new(id, grant, Some(bytes));
                item.member.position = position;
                items.push(item);
            }
            effect.print(Archive::update(db_path, |db| {
                let parent = parent
                    .as_ref()
                    .map(|pin| db.resolve_head_ref(pin))
                    .transpose()?;
                db.custody_append(&source, parent, &items)
            })?)
        }
        Command::Capture {
            source,
            parent,
            stream,
            file,
            access,
            append_at,
        } => {
            let db = Archive::open_existing(db_path)?;
            let parent = db.resolve_head_ref(&parent)?;
            effect.print(capture(
                &db, &source, parent, stream, &file, access, append_at,
            )?)
        }
        Command::Tips {
            source,
            after,
            limit,
        } => {
            let tips = reader()?.custody_tips(&source, after, limit)?;
            let resume = tips.last().filter(|_| tips.len() == limit);
            effect.send(&tips, Decision::page(resume))
        }
        Command::Receipt { id } => {
            use serde::Deserialize;
            let bytes = reader()?.custody_receipt(id)?;
            let mut input = serde_json::Deserializer::from_slice(&bytes);
            let data = crate::profile::unique_json::value(&mut input)?;
            input.end()?;
            let outcome = crate::store::custody::ReviewOutcome::deserialize(&data)?;
            let budget = usize::deserialize(&data["budget"])?;
            effect.send(&data, Decision::routing(outcome, budget))
        }
        Command::Head { head, manifest } => {
            let db = reader()?;
            if manifest {
                effect.print(db.at_head(&head, |head| db.snapshot_manifest(head))?)
            } else {
                let descriptor = db.at_head(&head, |head| db.custody_head(head))?;
                let decision = if descriptor.missing > 0
                    || !descriptor.unresolved.is_empty()
                    || descriptor.opaque > 0
                    || descriptor.restricted
                {
                    Decision::partial(NextAction::ObtainReadableInput)
                } else {
                    Decision::complete()
                };
                effect.send(&descriptor, decision)
            }
        }
        Command::Range {
            head,
            stream,
            offset,
            length,
            output: path,
        } => {
            let db = reader()?;
            output(
                &path,
                &db.at_head(&head, |head| db.custody_range(head, stream, offset, length))?,
            )?;
            effect.print(())
        }
    }
}
