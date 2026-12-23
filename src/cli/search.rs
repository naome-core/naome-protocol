use super::load;
use crate::{
    search::{
        Embedder, MAX_MEDIA_BYTES, MediaInput, SearchInput, SearchLimit, SearchMode, SearchOptions,
        SearchPreparation, SearchReport, checked_text_query, text_media,
    },
    store::{Archive, IndexPreparation},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
};

/// Ranked query modes implemented by this CLI build. Semantic modes additionally require a local model.
pub(super) const COMPILED_MODES: &[SearchMode] = if cfg!(feature = "semantic-search") {
    &[
        SearchMode::Lexical,
        SearchMode::Semantic,
        SearchMode::Hybrid,
    ]
} else {
    &[SearchMode::Lexical]
};

pub(super) fn limits() -> serde_json::Value {
    use crate::search::{MAX_LINK_CANDIDATES, MAX_QUERY_PASSAGES};
    let defaults = SearchOptions::default();
    let mut limits = serde_json::json!({
        "default_limit": defaults.limit,
        "default_links": defaults.link_limit,
        "max_link_candidates": MAX_LINK_CANDIDATES,
        "default_index_budget": defaults.index_budget,
        "default_vector_budget": defaults.vector_budget,
        "max_media_bytes": MAX_MEDIA_BYTES,
        "max_query_passages": MAX_QUERY_PASSAGES,
    });
    for bound in [
        SearchLimit::TEXT_QUERY_BYTES,
        SearchLimit::HITS,
        SearchLimit::LINKS,
        SearchLimit::INDEX,
        SearchLimit::VECTORS,
    ] {
        limits[format!("min_{}", bound.field)] = serde_json::json!(bound.minimum);
        limits[format!("max_{}", bound.field)] = serde_json::json!(bound.maximum);
    }
    limits
}

#[derive(Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindArguments {
    /// A content identifier, words, or a natural-language query.
    /// Use 1 to 4096 UTF-8 bytes after trimming surrounding whitespace.
    /// search_limit_exceeded reports text_query_bytes outside this range.
    #[arg(required_unless_present = "input", conflicts_with = "input")]
    query: Option<String>,
    /// Use a local image, audio, video, PDF, code or data file as the query.
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,
    /// MIME type of --input. Defaults to the filename extension or UTF-8 content.
    #[arg(long, requires = "input")]
    media_type: Option<String>,
    /// Search this snapshot. Defaults to the active search snapshot.
    #[arg(long)]
    head: Option<Id>,
    /// Ranking mode for non-ID queries. Defaults to hybrid with a configured model, otherwise lexical.
    /// Exact ID lookups report mode exact_id and omit ranking metrics.
    #[arg(long, value_enum)]
    mode: Option<SearchMode>,
    #[arg(long, value_enum)]
    kind: Option<crate::profile::Kind>,
    #[arg(long)]
    subject: Option<String>,
    #[arg(long)]
    scope: Option<String>,
    /// Maximum hits to return (1 to 100).
    /// Ranked result_coverage is complete if all matches fit, truncated if another
    /// readable match exists, or unknown if indexing, access, query or scoring
    /// limits prevent the check. Exact ID results omit this field.
    /// If lexical_shortlist_limited is true, hybrid ranking used only the
    /// first max(40, 4 × limit) lexical candidates. Narrow the filters or
    /// increase --limit to at least 11 to expand the shortlist.
    #[arg(long, default_value_t = SearchOptions::default().limit)]
    #[serde(default = "default_limit")]
    limit: usize,
    /// Maximum readable links per hit (0 to 64). Zero skips link reads. The preview
    /// checks at most 64 non-chunk inputs. See link_preview for coverage and show for all declared inputs.
    #[arg(long, default_value_t = SearchOptions::default().link_limit)]
    #[serde(default = "default_link_limit")]
    link_limit: usize,
    /// Maximum records to prepare while the index is incomplete (at least 1).
    #[arg(long, default_value_t = SearchOptions::default().index_budget)]
    #[serde(default = "default_index_budget")]
    index_budget: usize,
    /// Maximum full-vector equivalents to spend on semantic comparisons (at least 1).
    #[arg(long, default_value_t = SearchOptions::default().vector_budget)]
    #[serde(default = "default_vector_budget")]
    vector_budget: usize,
    /// Prepare missing vectors synchronously before responding.
    #[arg(long)]
    #[serde(default)]
    prepare: bool,
    #[command(flatten)]
    #[serde(flatten)]
    model: ModelArguments,
}

#[derive(Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareSearchArguments {
    /// Prepare this snapshot. Defaults to the active search snapshot.
    #[arg(long)]
    head: Option<Id>,
    /// Maximum records and passages to prepare in this invocation (at least 1).
    #[arg(long, default_value_t = SearchOptions::default().index_budget)]
    #[serde(default = "default_index_budget")]
    index_budget: usize,
    /// Rebuild the selected snapshot's view of the derived cache.
    #[arg(long)]
    #[serde(default)]
    rebuild_index: bool,
    /// Prepare only text and source metadata.
    #[arg(long)]
    #[serde(default)]
    lexical: bool,
    #[command(flatten)]
    #[serde(flatten)]
    model: ModelArguments,
}

#[derive(Args, Serialize, Deserialize)]
struct ModelArguments {
    /// Local EmbeddingGemma 2 checkpoint directory (also NAOME_SEARCH_MODEL).
    #[arg(long)]
    model: Option<PathBuf>,
    /// Python with local media and inference dependencies (also NAOME_SEARCH_PYTHON).
    #[arg(long)]
    python: Option<PathBuf>,
}

impl ModelArguments {
    fn directory(&self) -> Option<PathBuf> {
        self.model
            .clone()
            .or_else(|| std::env::var_os("NAOME_SEARCH_MODEL").map(PathBuf::from))
    }
}

#[cfg(feature = "semantic-search")]
struct LoadedModel {
    directory: PathBuf,
    python: PathBuf,
    worker: crate::search::EmbeddingGemma,
}

// A persistent Windows SQLite handle prevents replacing the archive between lines.
#[derive(Default)]
struct ExactSessionReader {
    #[cfg(unix)]
    cached: std::cell::RefCell<Option<CachedReader>>,
}

#[cfg(unix)]
struct CachedReader {
    archive: Archive,
    identity: (u64, u64, i64, i64),
    version: Option<i64>,
}

impl ExactSessionReader {
    #[cfg(unix)]
    fn read<T>(&self, path: &Path, run: impl FnOnce(&Archive) -> Result<T>) -> Result<T> {
        use std::os::unix::fs::MetadataExt;
        let identity = || -> Result<_> {
            let metadata = std::fs::metadata(path)?;
            Ok((
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ))
        };
        let current = identity()?;
        let mut slot = self.cached.borrow_mut();
        if slot
            .as_ref()
            .is_none_or(|reader| reader.identity != current)
        {
            *slot = None;
            let archive = Archive::open_for_read(path)?;
            if current != identity()? {
                return run(&archive);
            }
            *slot = Some(CachedReader {
                archive,
                identity: current,
                version: None,
            });
        }
        let reader = slot.as_mut().expect("opened session reader");
        let mut reusable = true;
        let result = reader.archive.with_read_view(|| {
            // Validate changes and perform the request in the same SQLite snapshot, including in WAL mode.
            let version = reader
                .archive
                .db
                .pragma_query_value(None, "data_version", |row| row.get(0))?;
            if reader.version != Some(version) {
                reader.archive.check_schema()?;
                reader.version = Some(version);
                // Closing the last WAL reader can checkpoint and release the sidecar files.
                // Keep that lifecycle between requests when the archive uses WAL.
                reusable = reader
                    .archive
                    .db
                    .pragma_query_value(None, "journal_mode", |row| {
                        Ok(row.get_ref(0)?.as_str()? != "wal")
                    })?;
            }
            run(&reader.archive)
        });
        if !reusable || result.is_err() {
            *slot = None;
        }
        result
    }

    #[cfg(not(unix))]
    fn read<T>(&self, path: &Path, run: impl FnOnce(&Archive) -> Result<T>) -> Result<T> {
        run(&Archive::open_for_read(path)?)
    }
}

#[derive(Clone, Copy)]
enum SearchArchive<'a> {
    Connected(&'a Archive),
    Path(&'a Path, Option<&'a ExactSessionReader>),
}

impl SearchArchive<'_> {
    fn read<T>(self, run: impl FnOnce(&Archive) -> Result<T>) -> Result<T> {
        match self {
            Self::Connected(archive) => run(archive),
            Self::Path(path, _) => run(&Archive::open_for_read(path)?),
        }
    }

    fn find_id(self, head: Option<Id>, id: Id, options: SearchOptions<'_>) -> Result<SearchReport> {
        let find = |archive: &Archive| archive.find_id(head, id, options);
        if let Self::Path(path, Some(reader)) = self {
            return reader.read(path, find);
        }
        self.read(find)
    }

    fn write<T>(self, run: impl FnOnce(&Archive) -> Result<T>) -> Result<T> {
        match self {
            Self::Connected(archive) => run(archive),
            Self::Path(path, _) => run(&Archive::open_existing(path)?),
        }
    }

    fn find(
        self,
        head: Option<Id>,
        input: SearchInput<'_>,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
        preparation: IndexPreparation,
    ) -> Result<SearchReport> {
        if let Self::Path(path, _) = self
            && matches!(preparation, IndexPreparation::Lexical)
            && let archive = Archive::open_for_read(path)?
            && let Some(head) = archive.prepared_search_head(head)?
        {
            return archive.find_selected(
                Some(head),
                input,
                options,
                model,
                IndexPreparation::Existing,
            );
        }
        let run =
            |archive: &Archive| archive.find_selected(head, input, options, model, preparation);
        if matches!(preparation, IndexPreparation::Existing) {
            self.read(run)
        } else {
            self.write(run)
        }
    }
}

/// A local search session keeps one model process across requests.
#[derive(Default)]
pub struct LocalSearch {
    #[cfg(feature = "semantic-search")]
    model: Option<LoadedModel>,
}

impl LocalSearch {
    fn model(&mut self, directory: PathBuf, python: Option<PathBuf>) -> Result<&mut dyn Embedder> {
        #[cfg(feature = "semantic-search")]
        {
            let directory = directory
                .canonicalize()
                .context("locate local EmbeddingGemma 2 weights")?;
            let python = python
                .or_else(|| std::env::var_os("NAOME_SEARCH_PYTHON").map(PathBuf::from))
                .unwrap_or_else(|| {
                    PathBuf::from(if cfg!(windows) {
                        "python.exe"
                    } else {
                        "python3"
                    })
                });
            if self.model.as_ref().is_none_or(|loaded| {
                loaded.directory != directory
                    || loaded.python != python
                    || !loaded.worker.is_available()
            }) {
                self.model = None;
                let worker = crate::search::EmbeddingGemma::open(&directory, &python)?;
                self.model = Some(LoadedModel {
                    directory,
                    python,
                    worker,
                });
            }
            Ok(&mut self
                .model
                .as_mut()
                .context("missing embedding worker")?
                .worker)
        }
        #[cfg(not(feature = "semantic-search"))]
        {
            let _ = (directory, python);
            anyhow::bail!("this build lacks the semantic-search Cargo feature")
        }
    }

    pub fn prepare(
        &mut self,
        archive: &Archive,
        args: PrepareSearchArguments,
    ) -> Result<SearchPreparation> {
        SearchLimit::INDEX.check(args.index_budget)?;
        let model = if args.lexical {
            None
        } else {
            args.model
                .directory()
                .map(|path| self.model(path, args.model.python))
                .transpose()?
        };
        archive.prepare_selected_search(args.head, args.index_budget, model, args.rebuild_index)
    }

    pub fn find(&mut self, archive: &Archive, args: FindArguments) -> Result<SearchReport> {
        self.find_using(SearchArchive::Connected(archive), args)
    }

    pub(super) fn find_path(&mut self, path: &Path, args: FindArguments) -> Result<SearchReport> {
        self.find_using(SearchArchive::Path(path, None), args)
    }

    fn find_using(
        &mut self,
        archive: SearchArchive<'_>,
        args: FindArguments,
    ) -> Result<SearchReport> {
        let directory = args.model.directory();
        let mode = args.mode.unwrap_or(if directory.is_some() {
            SearchMode::Hybrid
        } else {
            SearchMode::Lexical
        });
        let options = SearchOptions {
            mode,
            kind: args.kind,
            subject: args.subject.as_deref(),
            scope: args.scope.as_deref(),
            limit: args.limit,
            link_limit: args.link_limit,
            index_budget: args.index_budget,
            vector_budget: args.vector_budget,
        };
        options.validate()?;
        let bytes;
        let input = match (args.query.as_deref(), args.input.as_deref()) {
            (Some(query), None) => {
                ensure!(
                    args.media_type.is_none(),
                    "a media type requires --input FILE"
                );
                SearchInput::Text(checked_text_query(query)?)
            }
            (None, Some(path)) => {
                bytes = load(path, MAX_MEDIA_BYTES as usize)?;
                match args
                    .media_type
                    .as_deref()
                    .or_else(|| infer_media_type(path))
                {
                    Some(media_type) if !text_media(media_type) => SearchInput::Media(MediaInput {
                        media_type,
                        bytes: &bytes,
                    }),
                    _ => {
                        let text = std::str::from_utf8(&bytes)
                            .context("query file requires supported media or UTF-8 text")?;
                        ensure!(
                            !text.contains('\0'),
                            "query file requires supported media or UTF-8 text"
                        );
                        SearchInput::TextFile(text)
                    }
                }
            }
            _ => anyhow::bail!("expected a search query or --input FILE"),
        };
        if let Some(id) = input.exact_id() {
            ensure!(
                !args.prepare,
                "exact ID lookups cannot prepare the index; use prepare-search"
            );
            return archive.find_id(args.head, id, options);
        }
        let model = if mode == SearchMode::Lexical {
            None
        } else {
            let directory =
                directory.context("configure --model or NAOME_SEARCH_MODEL for semantic search")?;
            Some(self.model(directory, args.model.python)?)
        };
        let preparation = if args.prepare {
            IndexPreparation::Full
        } else if matches!(input, SearchInput::Media(_)) {
            IndexPreparation::Existing
        } else {
            IndexPreparation::Lexical
        };
        archive.find(args.head, input, options, model, preparation)
    }

    /// Serve one typed search request and response per JSON line.
    pub fn serve(
        &mut self,
        archive: &Archive,
        input: impl BufRead,
        output: impl Write,
    ) -> Result<()> {
        self.serve_using(SearchArchive::Connected(archive), input, output)
    }

    pub(super) fn serve_path(
        &mut self,
        path: &Path,
        input: impl BufRead,
        output: impl Write,
    ) -> Result<()> {
        self.serve_using(
            SearchArchive::Path(path, Some(&ExactSessionReader::default())),
            input,
            output,
        )
    }

    fn serve_using(
        &mut self,
        archive: SearchArchive<'_>,
        input: impl BufRead,
        output: impl Write,
    ) -> Result<()> {
        super::session::serve(input, output, |request| match request {
            SearchRequest::Find(args) => Ok(serde_json::to_value(self.find_using(archive, args)?)?),
            SearchRequest::PrepareSearch(args) => {
                archive.write(|db| Ok(serde_json::to_value(self.prepare(db, args)?)?))
            }
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchRequest {
    Find(FindArguments),
    PrepareSearch(PrepareSearchArguments),
}

impl SearchRequest {
    /// Resolve paths before sending a request to an existing local process.
    pub fn with_client_paths(mut self) -> Result<Self> {
        let model = match &mut self {
            Self::Find(args) => {
                args.input = args.input.take().map(std::path::absolute).transpose()?;
                &mut args.model
            }
            Self::PrepareSearch(args) => &mut args.model,
        };
        model.model = model.directory().map(std::path::absolute).transpose()?;
        let python = model
            .python
            .take()
            .or_else(|| std::env::var_os("NAOME_SEARCH_PYTHON").map(PathBuf::from));
        model.python = match python {
            Some(python) if python.components().count() > 1 => Some(std::path::absolute(python)?),
            other => other,
        };
        Ok(self)
    }
}

fn default_limit() -> usize {
    SearchOptions::default().limit
}
fn default_link_limit() -> usize {
    SearchOptions::default().link_limit
}
fn default_index_budget() -> usize {
    SearchOptions::default().index_budget
}
fn default_vector_budget() -> usize {
    SearchOptions::default().vector_budget
}

fn infer_media_type(path: &Path) -> Option<&'static str> {
    Some(
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "png" => "image/png",
            "jpeg" | "jpg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            "tiff" | "tif" => "image/tiff",
            "wav" => "audio/wav",
            "flac" => "audio/flac",
            "ogg" => "audio/ogg",
            "mp3" => "audio/mpeg",
            "m4a" => "audio/mp4",
            "aac" => "audio/aac",
            "mp4" => "video/mp4",
            "mov" => "video/quicktime",
            "webm" => "video/webm",
            "mkv" => "video/x-matroska",
            "pdf" => "application/pdf",
            "json" | "jsonl" | "ndjson" => "application/json",
            "csv" => "text/csv",
            "tsv" => "text/tab-separated-values",
            _ => return None,
        },
    )
}
