//! Bounded custody commands for independently pinned lab lineages.
use super::*;
use crate::store::custody::{BATCH_BYTES, BLOCK, Federation, Item, MEMBERS, Member, Position};
use anyhow::Context;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

// Build this command group after the top-level builder returns, including in debug builds
// on hosts with a 1 MiB main-thread stack.
pub struct Arguments(pub Command);
impl clap::Args for Arguments {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd.subcommand_required(true)
            .defer(Command::augment_subcommands)
    }
    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        cmd.defer(Command::augment_subcommands_for_update)
    }
}
impl clap::FromArgMatches for Arguments {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self(Command::from_arg_matches(matches)?))
    }
    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        self.0.update_from_arg_matches(matches)
    }
}
#[derive(Subcommand)]
pub enum Command {
    /// Admit up to 64 members from a JSON array of {id,access,position,file}.
    Append {
        source: String,
        /// JSON manifest file, or - for standard input. Member paths are relative to the manifest directory or the working directory for stdin.
        #[arg(required_unless_present = "file", conflicts_with = "file")]
        manifest: Option<PathBuf>,
        /// Admit one file. Use --record for an encoded scientific record.
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, requires = "file")]
        record: bool,
        #[arg(long, requires = "file")]
        expected: Option<Id>,
        #[arg(long, requires = "file")]
        access: Option<Id>,
        #[arg(long)]
        parent: Option<Id>,
    },
    /// Capture a file in committed batches. Retry with the same file, parent and offset.
    /// length and sha256 describe the input file. start_offset and end_offset locate its bytes.
    Capture {
        source: String,
        stream: Id,
        file: PathBuf,
        #[arg(long)]
        parent: Id,
        /// Continue at this exact byte offset. Without it, the stream must be empty at the parent.
        #[arg(long)]
        append_at: Option<u64>,
        /// Block access policy. Defaults to the stream descriptor’s policy at the parent head.
        #[arg(long)]
        access: Option<Id>,
    },
    /// Export the next portable delta and its verified path to the selected tip.
    ExportStep {
        head: Id,
        output: PathBuf,
        #[arg(long)]
        after: Option<Id>,
    },
    /// Atomically admit one portable delta for an independently pinned target.
    ImportStep { head: Id, file: PathBuf },
    /// List private branch tips for one local source.
    Tips {
        source: String,
        #[arg(long)]
        after: Option<Id>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Inspect a locally retained structural review receipt.
    Receipt { id: Id },
    /// Inspect the immutable tip descriptor and its bounded delta.
    Head { head: Id },
    /// Permit replication of this exact tip, including its verified ancestry.
    Share { head: Id },
    /// Retract local permission for further pulls of this tip.
    Retract { head: Id },
    /// Advance by a bounded number of verified deltas from a local custody file.
    Pull {
        origin: PathBuf,
        head: Id,
        #[arg(long, default_value_t = 1)]
        batches: usize,
        /// Pull to this exact target, committing each batch and retaining a resumable cursor.
        #[arg(long, conflicts_with = "batches")]
        until_complete: bool,
    },
    /// Read exactly the selected byte range into a new file.
    Range {
        head: Id,
        stream: Id,
        offset: u64,
        length: usize,
        output: PathBuf,
    },
    /// Trace declared dependents within a pinned federation specified as [{head,db}].
    /// An open result gives a reason code. source_errors identifies heads whose archive could not be opened.
    Review {
        /// JSON federation file, or - for standard input.
        sources: PathBuf,
        /// Look for notices on the target and its premises.
        #[arg(long)]
        corrections: bool,
        /// Deposit a compact routing receipt in the selected local database.
        #[arg(long)]
        receipt: bool,
        target: Id,
        /// Total withdrawal checks, membership probes, graph steps and index matches across the federation.
        #[arg(long, default_value_t = 1000)]
        budget: usize,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Id,
    access: Id,
    position: Option<Position>,
    file: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    head: Id,
    db: PathBuf,
}

#[derive(Serialize)]
struct ReviewResponse<'a> {
    #[serde(flatten)]
    report: &'a crate::store::custody::Review,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    source_errors: BTreeMap<Id, serde_json::Value>,
}

fn capture(
    db: &Archive,
    source: &str,
    initial: Id,
    stream: Id,
    file: &Path,
    access: Option<Id>,
    append_at: Option<u64>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    let mut parent = Some(initial);
    let stream_access = db.custody_stream_access(initial, stream)?;
    let access = access.unwrap_or(stream_access);
    let start = db.custody_stream_end(initial, stream)?;
    let expected = append_at.unwrap_or(0);
    ensure!(
        expected == start,
        "expected stream end {expected}, found {start}; use --append-at with the end offset of the selected parent"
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
    loop {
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
            let admitted = db.custody_append(source, parent, &items)?;
            parent = Some(admitted.head);
            items.clear();
        }
        if eof {
            ensure!(end > start, "empty raw stream");
            return print(json!({
                "head": parent,
                "stream": stream,
                "length": end - start,
                "sha256": hex::encode(digest.finalize()),
                "blocks": block - first_block,
                "start_offset": start,
                "end_offset": end
            }));
        }
    }
}
pub(super) fn run(db_path: &Path, command: Command) -> Result<()> {
    if let Command::Review {
        sources,
        corrections,
        receipt,
        target,
        budget,
    } = command
    {
        let locators: Vec<Locator> = serde_json::from_slice(&load_json(&sources, 64 * 1024)?)?;
        ensure!(
            (1..=64).contains(&locators.len()),
            "invalid federation size"
        );
        let heads: BTreeSet<_> = locators.iter().map(|l| l.head).collect();
        ensure!(heads.len() == locators.len(), "duplicate federation head");
        let federation = Federation::new(heads)?;
        let mut stores = Vec::new();
        let mut source_errors = BTreeMap::new();
        for loc in locators {
            match Archive::custody_reader(&loc.db) {
                Ok(db) => stores.push((db, loc.head)),
                Err(error) => {
                    let code = if let Some(condition) =
                        error.downcast_ref::<crate::store::ArchiveError>()
                    {
                        json!(condition)
                    } else if matches!(loc.db.try_exists(), Ok(false)) {
                        json!("archive_not_found")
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
        let response = ReviewResponse {
            report: &report,
            source_errors,
        };
        if receipt {
            let db = Archive::open(db_path)?;
            let receipt = db.custody_save_receipt(&report)?;
            return print(json!({"receipt":receipt,"report":response}));
        }
        return print(response);
    }
    if let Command::Pull {
        origin,
        head,
        batches,
        until_complete,
    } = command
    {
        ensure!(origin.is_file(), "missing origin archive");
        let origin = Archive::custody_reader(origin)?;
        let db = Archive::open(db_path)?;
        return print(if until_complete {
            db.custody_pull_until_complete(&origin, head)?
        } else {
            db.custody_pull(&origin, head, batches)?
        });
    }
    let db = match &command {
        Command::Head { .. }
        | Command::Receipt { .. }
        | Command::Tips { .. }
        | Command::Range { .. }
        | Command::ExportStep { .. } => Archive::custody_reader(db_path)?,
        _ => Archive::open(db_path)?,
    };
    match command {
        Command::Review { .. } => unreachable!(),
        Command::Append {
            source,
            parent,
            manifest,
            file,
            record,
            expected,
            access,
        } => {
            if let Some(path) = file {
                let bytes = load(&path, MAX_BYTES)?;
                let item = if record || expected.is_some_and(Id::is_record) {
                    let record = Record::decode(&bytes)?;
                    ensure!(
                        access.is_none_or(|a| a == record.access),
                        "record access mismatch"
                    );
                    Item {
                        member: Member {
                            id: Id::record(&bytes),
                            access: record.access,
                            position: None,
                            absent: false,
                        },
                        bytes,
                    }
                } else {
                    Item::blob(bytes, access.unwrap_or_else(|| Id::blob(PUBLIC)))
                };
                ensure!(
                    expected.is_none_or(|id| id == item.member.id),
                    "unexpected member identifier"
                );
                return print(db.custody_append(&source, parent, &[item])?);
            }
            let manifest = manifest.context("missing batch manifest")?;
            let specs: Vec<Input> = serde_json::from_slice(&load_json(&manifest, 64 * 1024)?)?;
            ensure!((1..=MEMBERS).contains(&specs.len()), "invalid batch size");
            let mut remaining = if specs.len() == 1 {
                crate::wire::MAX_BYTES
            } else {
                BATCH_BYTES
            };
            let mut items = Vec::new();
            let directory = manifest.parent().context("manifest path")?;
            for spec in specs {
                let bytes = load(&directory.join(spec.file), remaining)?;
                remaining -= bytes.len();
                items.push(Item {
                    member: Member {
                        id: spec.id,
                        access: spec.access,
                        position: spec.position,
                        absent: false,
                    },
                    bytes,
                });
            }
            print(db.custody_append(&source, parent, &items)?)
        }
        Command::Capture {
            source,
            parent,
            stream,
            file,
            access,
            append_at,
        } => capture(&db, &source, parent, stream, &file, access, append_at),
        Command::ExportStep {
            head,
            after,
            output,
        } => print(publish(&output, |f| {
            db.custody_export_step(head, after, f)
        })?),
        Command::ImportStep { head, file } => {
            print(db.custody_import_step(head, BufReader::new(File::open(file)?))?)
        }
        Command::Tips {
            source,
            after,
            limit,
        } => print(db.custody_tips(&source, after, limit)?),
        Command::Receipt { id } => print(serde_json::from_slice::<serde_json::Value>(
            &db.custody_receipt(id)?,
        )?),
        Command::Head { head } => print(db.custody_head(head)?),
        Command::Share { head } => db.custody_share(head, true),
        Command::Retract { head } => db.custody_share(head, false),
        Command::Pull { .. } => unreachable!(),
        Command::Range {
            head,
            stream,
            offset,
            length,
            output: path,
        } => output(&path, &db.custody_range(head, stream, offset, length)?),
    }
}
