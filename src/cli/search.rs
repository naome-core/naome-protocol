use super::{
    ArgumentRules, Decision, FileRole, HeadRef, NextAction, Output, PathBuf, Quantity, load_json,
};
use crate::store::search::*;
use crate::store::{Archive, RecordCursor};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

#[derive(clap::Args)]
pub(super) struct SearchArguments {
    /// JSON file or - for stdin. Use specification --module search --resolve for the schema.
    #[arg(add = FileRole::Json { schema: "SearchQuery" }, unless = &["inventory"], conflicts_with_all = ["inventory", "filter"])]
    query: Option<PathBuf>,
    /// Scan up to this many readable inventory records in ID order.
    #[arg(long, add = Quantity("records", Some(1), None), conflicts_with_all = ["scan", "since"])]
    inventory: Option<usize>,
    /// Filter JSON file or - for stdin. Inventory pages allow all document-local tests, no links.
    #[arg(long, needs = "inventory", add = FileRole::Json { schema: "Filter" })]
    filter: Option<PathBuf>,
    /// Full head ID, unique registered prefix, @ or @SOURCE.
    #[arg(long, default_value = "@")]
    head: HeadRef,
    /// Exclude records already readable at this head. Swap the heads to find removals.
    /// Omit when the query already specifies since.
    #[arg(long)]
    since: Option<HeadRef>,
    /// Continue with the same search and pins, even after an empty filtered page.
    #[arg(long, value_name = "CURSOR")]
    after: Option<Position>,
    /// Scan the pinned inventory directly, ignoring all local search pages.
    #[arg(long)]
    scan: bool,
    /// Require a published candidate index. Fail before any inventory fallback.
    #[arg(long, conflicts_with_all = ["scan", "inventory"])]
    require_index: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Position {
    Record(RecordCursor),
    Hit(SearchCursor),
}

impl std::str::FromStr for Position {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.starts_with('r') {
            s.parse().map(Self::Record)
        } else {
            s.parse().map(Self::Hit)
        }
    }
}

pub(super) fn run(args: SearchArguments, out: Output) -> Result<()> {
    let (record, hit) = match (args.inventory, args.after) {
        (_, None) => (None, None),
        (Some(_), Some(Position::Record(cursor))) => (Some(cursor), None),
        (None, Some(Position::Hit(cursor))) => (None, Some(cursor)),
        _ => return Err(SearchError::InvalidSearchCursor.into()),
    };
    if let Some(budget) = args.inventory {
        let bytes = args
            .filter
            .map(|path| load_json(&path, super::MAX_BYTES))
            .transpose()?;
        return out.at(args.head, "read", |db, head, scope| {
            let filter = match bytes {
                Some(bytes) => scope.decode("Filter", &bytes)?,
                None => Filter::All(vec![]),
            };
            let page = db.search_records(head, &filter, "read", budget, record)?;
            let decision = match page.after {
                Some(_) => Decision::page(page.after),
                None => Decision::coverage(page.limited),
            };
            out.prepare(scope, &page, decision)
        });
    }
    let path = args.query.ok_or(SearchError::InvalidSearch)?;
    let bytes = load_json(&path, MAX_QUERY_BYTES)?;
    out.at(args.head, "read", |db, head, scope| {
        let mut query: SearchQuery = scope.decode("SearchQuery", &bytes)?;
        if let Some(since) = args.since {
            ensure!(query.since.is_none(), SearchError::InvalidSearch);
            query.since = Some(db.resolve_head_ref(&since)?);
        }
        query.scan |= args.scan;
        let page = if args.require_index {
            db.search_indexed(head, &query, hit)?
        } else {
            db.search(head, &query, hit)?
        };
        let decision = if page.after.is_some() {
            Decision::page(page.after)
        } else if let Some(stop) = page.stop {
            Decision::Partial(match stop {
                SearchStop::Steps => NextAction::IncreaseBudget.below(query.budget, MAX_STEPS),
                SearchStop::Bytes => {
                    NextAction::IncreaseByteBudget.below(query.byte_limit, MAX_READ_BYTES)
                }
                SearchStop::Page => NextAction::CheckLimits,
            })
        } else if !page.limited && page.index == SearchIndex::Invalid {
            Decision::Open(NextAction::RebuildSearchIndex)
        } else {
            Decision::coverage(page.limited)
        };
        out.prepare(scope, &page, decision)
    })
}

pub(super) fn capabilities() -> Value {
    json!({
        "module":"search","command":"search","index_command":"index",
        "query":"SearchQuery","result":"SearchPage",
        "max_query_bytes":MAX_QUERY_BYTES,"max_clauses":MAX_CLAUSES,"max_depth":MAX_DEPTH,
        "max_terms":MAX_TERMS,"max_label_bytes":LABEL_BYTES,
        "max_steps":MAX_STEPS,"max_read_bytes":MAX_READ_BYTES,"max_hits":MAX_HITS,
        "default_budget":default_budget(),"default_byte_limit":default_byte_limit(),
        "default_limit":default_limit(),"max_probe":MAX_PROBE,
        "max_index_keys":MAX_INDEX_KEYS,"max_index_key_bytes":MAX_INDEX_KEY_BYTES,
        "index_block_records":INDEX_BLOCK_RECORDS,"index_block_read_bytes":INDEX_BLOCK_READ_BYTES,
        "index_merge_keys":MERGE_KEYS,"index_prefix_bytes":KEY_PREFIX_BYTES,
        "max_delta_heads":MAX_DELTA_HEADS,"unicode_version":char::UNICODE_VERSION
    })
}

pub(super) fn build_index(
    head: HeadRef,
    rebuild: bool,
    blocks: Option<usize>,
    out: Output,
) -> Result<()> {
    let db = Archive::open_existing(out.path)?;
    let pin = db.with_read_view(|| db.resolve_head_ref(&head))?;
    let report = match blocks {
        Some(blocks) => db.index_search_blocks(pin, rebuild, blocks)?,
        None => db.index_search(pin, rebuild)?,
    };
    db.with_read_view(|| {
        let scope = db.references(Some(pin), "read");
        let decision = if report.complete {
            Decision::coverage(report.limited)
        } else {
            Decision::Partial(NextAction::ContinueIndex)
        };
        out.prepare(scope, &report, decision)
    })?
    .send()
}
