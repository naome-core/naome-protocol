use super::{Archive, Decision, Effect, FileRole, HeadRef, NextAction, PathBuf, load_json};
use crate::store::search::*;
use anyhow::{Result, ensure};
use serde_json::{Value, json};

#[derive(clap::Args)]
pub(super) struct SearchArguments {
    /// JSON file or - for stdin. Use specification --module search --resolve for the schema.
    #[arg(add = FileRole::Json { schema: "SearchQuery" })]
    query: PathBuf,
    /// Full head ID, unique registered prefix, @ or @SOURCE.
    #[arg(long, default_value = "@")]
    head: HeadRef,
    /// Exclude records already readable at this head. Swap the heads to find removals.
    /// Omit when the query already specifies a full since ID.
    #[arg(long)]
    since: Option<HeadRef>,
    /// Continue with the same search and pins, even after an empty filtered page.
    #[arg(long, value_name = "HEAD/QUERY/VIEW/RECORD")]
    after: Option<SearchCursor>,
    /// Scan the pinned inventory directly, ignoring all local search pages.
    #[arg(long)]
    scan: bool,
}

pub(super) fn run(db: &Archive, args: SearchArguments, effect: Effect) -> Result<()> {
    let mut query: SearchQuery = serde_json::from_slice(&load_json(&args.query, MAX_QUERY_BYTES)?)?;
    let page = db.at_head(&args.head, |head| {
        if let Some(since) = args.since {
            ensure!(query.since.is_none(), SearchError::InvalidSearch);
            query.since = Some(db.resolve_head_ref(&since)?);
        }
        if args.scan {
            db.search_inventory(head, &query, args.after)
        } else {
            db.search(head, &query, args.after)
        }
    })?;
    let decision = if page.after.is_some() {
        Decision::page(page.after)
    } else if let Some(stop) = page.stop {
        Decision::partial(match stop {
            SearchStop::Steps if query.budget < MAX_STEPS => NextAction::IncreaseBudget,
            SearchStop::Bytes if query.byte_limit < MAX_READ_BYTES => {
                NextAction::IncreaseByteBudget
            }
            _ => NextAction::CheckLimits,
        })
    } else if page.limited {
        Decision::partial(NextAction::ObtainReadableInput)
    } else if page.index == SearchIndex::Invalid {
        Decision::open(NextAction::RebuildSearchIndex)
    } else {
        Decision::complete()
    };
    effect.send(&page, decision)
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
        "max_delta_heads":MAX_DELTA_HEADS,"unicode_version":char::UNICODE_VERSION
    })
}
