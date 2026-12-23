//! Ranked local retrieval over a fixed archive snapshot.

use crate::payload::{json_media_type, media_type};
use crate::{profile::Kind, wire::Id};
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[cfg(feature = "semantic-search")]
mod gemma;
#[cfg(feature = "semantic-search")]
pub use gemma::EmbeddingGemma;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum SearchMode {
    Lexical,
    Semantic,
    Hybrid,
}

/// The model identifier must change whenever the model, tokenizer or inference
/// configuration changes. Embeddings from different identifiers never mix.
pub trait Embedder {
    fn id(&self) -> Id;
    fn dimensions(&self) -> usize;
    /// Minimum cosine similarity for a retrieved passage.
    fn minimum_similarity(&self) -> f32 {
        0.65
    }
    fn embed(&mut self, input: EmbeddingInput, text: &[&str]) -> Result<Vec<Vec<f32>>>;

    /// Returns a vector per decoded media segment, with selectors into the original.
    fn embed_media(
        &mut self,
        _input: EmbeddingInput,
        _media: MediaInput<'_>,
    ) -> Result<EmbeddedMedia> {
        Ok(EmbeddedMedia {
            parts: Vec::new(),
            limited: true,
        })
    }
}

#[derive(Clone, Copy)]
pub enum EmbeddingInput {
    Query,
    Passage,
}

/// Maximum encoded media size per archive descriptor or query file.
pub const MAX_MEDIA_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum non-chunk inputs examined for a single search hit.
pub const MAX_LINK_CANDIDATES: usize = 64;
pub(crate) const MAX_TEXT_QUERY_BYTES: usize = 4096;
pub(crate) const MAX_QUERY_PASSAGES: usize = 24;

#[derive(Clone, Copy)]
pub enum SearchInput<'a> {
    /// Inline text, limited to 1 through 4096 UTF-8 bytes after trimming whitespace.
    Text(&'a str),
    TextFile(&'a str),
    Media(MediaInput<'a>),
}

impl SearchInput<'_> {
    pub(crate) fn exact_id(self) -> Option<Id> {
        match self {
            Self::Text(query) => query.trim().parse().ok(),
            Self::TextFile(_) | Self::Media(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct MediaInput<'a> {
    pub media_type: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MediaSpan {
    Whole,
    Time { start_ms: u64, end_ms: u64 },
    Page { number: u32 },
}

#[derive(Deserialize)]
pub struct EmbeddedMedia {
    pub parts: Vec<MediaPart>,
    pub limited: bool,
}

#[derive(Deserialize)]
pub struct MediaPart {
    pub span: MediaSpan,
    pub vector: Vec<f32>,
}

pub fn text_media(value: &str) -> bool {
    let value = media_type(value);
    value.starts_with("text/")
        || json_media_type(&value)
        || value.ends_with("+xml")
        || matches!(
            value.as_ref(),
            "application/x-ndjson"
                | "application/xml"
                | "application/javascript"
                | "application/yaml"
                | "application/x-yaml"
                | "application/toml"
                | "application/sql"
                | "application/x-sh"
                | "application/x-httpd-php"
        )
}

pub fn native_media(value: &str) -> bool {
    matches!(
        media_type(value).as_ref(),
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "image/tiff"
            | "audio/wav"
            | "audio/x-wav"
            | "audio/wave"
            | "audio/mpeg"
            | "audio/flac"
            | "audio/ogg"
            | "audio/mp4"
            | "audio/aac"
            | "audio/webm"
            | "video/mp4"
            | "video/quicktime"
            | "video/webm"
            | "video/x-matroska"
            | "application/pdf"
    )
}

/// Bounds apply per invocation. An unfinished index resumes on the next search.
#[derive(Clone, Copy)]
pub struct SearchOptions<'a> {
    pub mode: SearchMode,
    pub kind: Option<Kind>,
    pub subject: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub limit: usize,
    /// Return up to this many verified, readable links per hit. Zero skips the preview.
    pub link_limit: usize,
    pub index_budget: usize,
    pub vector_budget: usize,
}

impl Default for SearchOptions<'_> {
    fn default() -> Self {
        Self {
            mode: SearchMode::Lexical,
            kind: None,
            subject: None,
            scope: None,
            limit: 10,
            link_limit: 8,
            index_budget: 512,
            vector_budget: 50_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SearchLocation {
    Object,
    Field {
        pointer: String,
        start: usize,
        end: usize,
    },
    Payload {
        start: usize,
        end: usize,
    },
    Media {
        media_type: String,
        span: MediaSpan,
    },
}

/// An invalid search limit or input length. A missing maximum means that the
/// search imposes no upper bound beyond the integer type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SearchLimitExceeded {
    pub field: &'static str,
    pub requested: usize,
    pub minimum: usize,
    pub maximum: Option<usize>,
}

/// The CLI advertises these same bounds before a caller selects a search budget.
#[derive(Clone, Copy)]
pub(crate) struct SearchLimit {
    pub field: &'static str,
    pub minimum: usize,
    pub maximum: Option<usize>,
}

impl SearchLimit {
    pub const TEXT_QUERY_BYTES: Self = Self {
        field: "text_query_bytes",
        minimum: 1,
        maximum: Some(MAX_TEXT_QUERY_BYTES),
    };
    pub const HITS: Self = Self {
        field: "limit",
        minimum: 1,
        maximum: Some(100),
    };
    pub const LINKS: Self = Self {
        field: "link_limit",
        minimum: 0,
        maximum: Some(MAX_LINK_CANDIDATES),
    };
    pub const INDEX: Self = Self {
        field: "index_budget",
        minimum: 1,
        maximum: None,
    };
    pub const VECTORS: Self = Self {
        field: "vector_budget",
        minimum: 1,
        maximum: None,
    };

    pub fn check(self, requested: usize) -> Result<(), SearchLimitExceeded> {
        if requested < self.minimum || self.maximum.is_some_and(|max| requested > max) {
            return Err(SearchLimitExceeded {
                field: self.field,
                requested,
                minimum: self.minimum,
                maximum: self.maximum,
            });
        }
        Ok(())
    }
}

pub(crate) fn checked_text_query(query: &str) -> Result<&str, SearchLimitExceeded> {
    let query = query.trim();
    SearchLimit::TEXT_QUERY_BYTES.check(query.len())?;
    Ok(query)
}

impl SearchOptions<'_> {
    /// Validate the same limits used for exact, ranked and prepared searches.
    pub fn validate(&self) -> Result<(), SearchLimitExceeded> {
        SearchLimit::LINKS.check(self.link_limit)?;
        SearchLimit::HITS.check(self.limit)?;
        SearchLimit::INDEX.check(self.index_budget)?;
        SearchLimit::VECTORS.check(self.vector_budget)
    }
}

impl std::fmt::Display for SearchLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "search {} must be ", self.field)?;
        match self.maximum {
            Some(max) => write!(f, "between {} and {max}", self.minimum),
            None => write!(f, "at least {}", self.minimum),
        }
    }
}

impl std::error::Error for SearchLimitExceeded {}

/// Per-hit coverage of non-chunk inputs, independent of ranking and index coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkPreview {
    /// All non-chunk inputs were readable and are present.
    Complete,
    /// The caller disabled link resolution.
    Omitted,
    /// The document or an input was unavailable. No unexamined suffix remains.
    Unavailable,
    /// The output limit or candidate bound left inputs unexamined.
    Truncated,
}

#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub id: Id,
    pub kind: Option<Kind>,
    pub subject: Option<String>,
    pub scope: Option<String>,
    pub media_type: Option<String>,
    pub location: SearchLocation,
    pub snippet: Option<String>,
    pub exact_id: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lexical_rank: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_rank: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_similarity: Option<f32>,
    pub links: Vec<crate::profile::Link>,
    pub link_preview: LinkPreview,
}

#[derive(Debug, Serialize)]
pub struct SearchPreparation {
    pub head: Id,
    /// Whether unfiltered sparse vector comparisons can seek directly to sample positions.
    pub sample_positions_ready: Option<bool>,
    pub index_complete: bool,
    pub semantic_index_complete: Option<bool>,
    pub limited_coverage: bool,
}

#[derive(Debug, Serialize)]
pub struct SearchReport {
    pub head: Id,
    #[serde(flatten)]
    pub execution: SearchExecution,
    pub hits: Vec<SearchHit>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SearchExecution {
    ExactId,
    Lexical(SearchRanking),
    Semantic(SearchRanking),
    Hybrid(SearchRanking),
}

impl SearchReport {
    pub fn ranking(&self) -> Option<&SearchRanking> {
        match &self.execution {
            SearchExecution::ExactId => None,
            SearchExecution::Lexical(r)
            | SearchExecution::Semantic(r)
            | SearchExecution::Hybrid(r) => Some(r),
        }
    }
}

/// Coverage of distinct matches for this query, mode, snapshot and filters.
/// This says nothing about the scientific relevance of the matches.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultCoverage {
    /// All matches fit, including a list exactly as long as the requested limit.
    Complete,
    /// At least one more readable match was verified beyond the requested limit.
    Truncated,
    /// Incomplete indexing, access, query processing or scoring prevents a conclusion.
    #[default]
    Unknown,
}

#[derive(Debug, Default, Serialize)]
pub struct SearchRanking {
    pub result_coverage: ResultCoverage,
    pub model: Option<Id>,
    pub minimum_similarity: Option<f32>,
    pub index_complete: bool,
    pub semantic_index_complete: Option<bool>,
    pub vector_budget_exhausted: bool,
    pub vector_products: usize,
    /// Candidate keys advanced during scoring. Counting the eligible scope is separate.
    pub vector_rows_examined: usize,
    /// Stored vector payloads materialized for scoring, including reranking.
    pub vector_rows_loaded: usize,
    pub limited_coverage: bool,
    pub query_limited: bool,
    /// Hybrid filtering left too few hits to decide coverage within the lexical
    /// shortlist. Narrow the scope or request more hits (at least 11).
    pub lexical_shortlist_limited: bool,
}
