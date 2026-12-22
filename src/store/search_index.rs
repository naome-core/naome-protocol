mod cache;
mod extract;
mod lexical;
mod positions;
mod rank;
mod text;
mod vectors;
mod visibility;

use self::rank::{SemanticQuery, VectorWork, rank};
use super::schema::search_installed;
use super::{Archive, ArchiveError, InventoryReader, NotVisible, Snapshot};
use crate::{
    profile::Document,
    search::{
        Embedder, LinkPreview, MAX_LINK_CANDIDATES, MAX_MEDIA_BYTES, MAX_QUERY_PASSAGES,
        ResultCoverage, SearchExecution, SearchHit, SearchInput, SearchLimit, SearchLocation,
        SearchMode, SearchOptions, SearchPreparation, SearchRanking, SearchReport, native_media,
    },
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use cache::coverage;
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeSet;
use vectors::{embed_query, missing_vectors};

pub(super) fn invalidate_access_scope(db: &rusqlite::Connection, head: &str) -> Result<()> {
    if search_installed(db)?
        && db.execute("DELETE FROM rep_search_heads WHERE head=?", [head])? != 0
    {
        db.execute("UPDATE rep_search_revision SET value=value+1", [])?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum IndexPreparation {
    Existing,
    Lexical,
    Full,
}

struct Passage {
    text: String,
    location: SearchLocation,
    priority: i64,
    semantic: bool,
}

#[derive(Default)]
struct Dependencies {
    available: BTreeSet<Id>,
    missing: BTreeSet<Id>,
    missing_pages: BTreeSet<Id>,
}

struct IndexedRecord {
    document: Option<Document>,
    sections: Vec<IndexedSection>,
    missing: BTreeSet<Id>,
    missing_pages: BTreeSet<Id>,
    limited: bool,
    cacheable: bool,
}

struct IndexedSection {
    sources: BTreeSet<Id>,
    passages: Vec<Passage>,
    pending_text: Option<u64>,
}

impl Archive {
    /// Resolve an explicit head, the pinned head, or the archive's stable default for search.
    pub fn search_head(&self, head: Option<Id>) -> Result<Snapshot> {
        self.head(self.selected_search_id(head)?)
    }

    pub(crate) fn selected_search_id(&self, head: Option<Id>) -> Result<Id> {
        if let Some(head) = head {
            return Ok(head);
        }
        self.default_search_id()?
            .context("no archive snapshot; create one with snapshot or specify --head")
    }

    pub(crate) fn default_search_id(&self) -> Result<Option<Id>> {
        let pin = self.search_pin()?;
        let full = self.latest_full_seal()?.map(|seal| seal.0);
        self.default_search_head(pin, full)
    }

    pub(super) fn search_pin(&self) -> Result<Option<Id>> {
        let pin: Option<String> = self
            .db
            .query_row(
                "SELECT head FROM rep_search_selection WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        pin.map(|head| head.parse()).transpose()
    }

    pub(super) fn default_search_head(
        &self,
        pin: Option<Id>,
        full: Option<Id>,
    ) -> Result<Option<Id>> {
        if let Some(head) = pin.or(full) {
            return Ok(Some(head));
        }
        // A selected or imported snapshot can be the only cut in a new archive.
        let fallback: Option<String> = self.db.query_row(
            "SELECT coalesce(
                (SELECT id FROM heads WHERE NOT EXISTS (
                     SELECT 1 FROM rep_imported_heads WHERE head=heads.id
                 ) ORDER BY rowid DESC LIMIT 1),
                (SELECT id FROM heads ORDER BY rowid LIMIT 1))",
            [],
            |row| row.get(0),
        )?;
        fallback.map(|head| head.parse()).transpose()
    }

    /// Return the authenticated selected header without loading its inventory.
    pub fn search_head_id(&self, head: Option<Id>) -> Result<Id> {
        self.active_manifest_id(self.selected_search_id(head)?)
    }

    /// Resolve an exact query and its visible links within one read transaction.
    #[cfg(feature = "cli")]
    pub(crate) fn find_id(
        &self,
        head: Option<Id>,
        id: Id,
        options: SearchOptions,
    ) -> Result<SearchReport> {
        self.with_read_view(|| {
            let inventory = self.inventory_reader(self.selected_search_id(head)?)?;
            options.validate()?;
            self.exact_report(&inventory, id, options)
        })
    }

    /// Pin a search snapshot independently of cache preparation. None restores the default.
    pub fn set_search_head(&self, head: Option<Id>) -> Result<()> {
        if let Some(head) = head {
            let head = self.search_head_id(Some(head))?;
            self.db.execute(
                "INSERT OR REPLACE INTO rep_search_selection VALUES(1,?)",
                [head.to_string()],
            )?;
        } else {
            self.db.execute("DELETE FROM rep_search_selection", [])?;
        }
        Ok(())
    }

    /// Clear one snapshot's derived search data. The next search rebuilds it.
    pub fn clear_search_index(&self, head: Id) -> Result<()> {
        self.init_search()?;
        self.clear_index_view(&head.to_string())
    }

    fn clear_index_view(&self, head: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM rep_search_heads WHERE head=?", [head])?;
        Ok(())
    }

    fn prepare_lexical_index(
        &self,
        inventory: &mut InventoryReader<'_>,
        head: &str,
        budget: usize,
        rebuild: bool,
    ) -> Result<()> {
        self.init_search()?;
        if rebuild {
            self.clear_index_view(head)?;
        }
        self.refresh_search(inventory, head, budget)
    }

    pub fn find(
        &self,
        snapshot: &Snapshot,
        query: &str,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
    ) -> Result<SearchReport> {
        self.find_input(snapshot, SearchInput::Text(query), options, model)
    }

    pub fn find_input(
        &self,
        snapshot: &Snapshot,
        input: SearchInput<'_>,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
    ) -> Result<SearchReport> {
        let preparation = if options.mode == SearchMode::Lexical {
            IndexPreparation::Lexical
        } else {
            IndexPreparation::Full
        };
        self.lookup_search(
            InventoryReader::materialized(self, snapshot),
            input,
            options,
            model,
            preparation,
        )
    }

    /// Query the prepared lexical and embedding cache.
    pub fn search_prepared(
        &self,
        snapshot: &Snapshot,
        input: SearchInput<'_>,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
    ) -> Result<SearchReport> {
        self.lookup_search(
            InventoryReader::materialized(self, snapshot),
            input,
            options,
            model,
            IndexPreparation::Existing,
        )
    }

    /// Prepare a bounded slice independently of any query.
    pub fn prepare_search(
        &self,
        snapshot: &Snapshot,
        budget: usize,
        model: Option<&mut dyn Embedder>,
    ) -> Result<SearchPreparation> {
        self.prepare_search_index(
            InventoryReader::materialized(self, snapshot),
            budget,
            model,
            false,
        )
    }

    #[cfg(feature = "cli")]
    pub(crate) fn prepare_selected_search(
        &self,
        head: Option<Id>,
        budget: usize,
        model: Option<&mut dyn Embedder>,
        rebuild: bool,
    ) -> Result<SearchPreparation> {
        let inventory = self.inventory_reader(self.selected_search_id(head)?)?;
        self.prepare_search_index(inventory, budget, model, rebuild)
    }

    fn prepare_search_index(
        &self,
        mut inventory: InventoryReader<'_>,
        budget: usize,
        model: Option<&mut dyn Embedder>,
        rebuild: bool,
    ) -> Result<SearchPreparation> {
        SearchLimit::INDEX.check(budget)?;
        let head = inventory.id()?;
        let key = head.to_string();
        self.prepare_lexical_index(&mut inventory, &key, budget, rebuild)?;
        let model_key = if let Some(model) = model {
            let id = model.id().to_string();
            self.refresh_search_vectors(&mut inventory, &key, model, budget)?;
            Some(id)
        } else {
            None
        };
        let read = self.db.unchecked_transaction()?;
        let (index_complete, limited_coverage) = coverage(&read, &key)?;
        let (semantic_index_complete, limited_coverage) = semantic_coverage(
            &read,
            &key,
            model_key.as_deref(),
            index_complete,
            limited_coverage,
        )?;
        let sample_positions_ready = model_key
            .as_deref()
            .map(|model| positions::ready(&read, &key, model))
            .transpose()?;
        read.commit()?;
        Ok(SearchPreparation {
            head,
            sample_positions_ready,
            index_complete,
            semantic_index_complete,
            limited_coverage,
        })
    }

    #[cfg(feature = "cli")]
    pub(crate) fn prepared_search_head(&self, head: Option<Id>) -> Result<Option<Id>> {
        self.with_read_view(|| {
            let head = self.search_head_id(head)?;
            if search_installed(&self.db)? && coverage(&self.db, &head.to_string())?.0 {
                Ok(Some(head))
            } else {
                Ok(None)
            }
        })
    }

    #[cfg(feature = "cli")]
    pub(crate) fn find_selected(
        &self,
        head: Option<Id>,
        input: SearchInput<'_>,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
        preparation: IndexPreparation,
    ) -> Result<SearchReport> {
        let inventory = self.inventory_reader(self.selected_search_id(head)?)?;
        self.lookup_search(inventory, input, options, model, preparation)
    }

    fn lookup_search(
        &self,
        mut inventory: InventoryReader<'_>,
        input: SearchInput<'_>,
        options: SearchOptions<'_>,
        model: Option<&mut dyn Embedder>,
        preparation: IndexPreparation,
    ) -> Result<SearchReport> {
        options.validate()?;
        let (text, media, limited) = match input {
            SearchInput::Text(query) => {
                let query = query.trim();
                ensure!(
                    !query.is_empty() && query.len() <= crate::search::MAX_TEXT_QUERY_BYTES,
                    "expected a search query of 1 to 4096 bytes"
                );
                (vec![query], None, false)
            }
            SearchInput::TextFile(text) => {
                let mut passages: Vec<_> = lexical::ranges(text)
                    .take(MAX_QUERY_PASSAGES + 1)
                    .map(|range| &text[range])
                    .collect();
                ensure!(!passages.is_empty(), "empty query document");
                let limited = passages.len() > MAX_QUERY_PASSAGES;
                passages.truncate(MAX_QUERY_PASSAGES);
                (passages, None, limited)
            }
            SearchInput::Media(media) => {
                ensure!(
                    native_media(media.media_type),
                    "unsupported search input media type"
                );
                ensure!(
                    !media.bytes.is_empty() && media.bytes.len() as u64 <= MAX_MEDIA_BYTES,
                    "search media input exceeds its byte budget or is empty"
                );
                ensure!(
                    options.mode != SearchMode::Lexical,
                    "media queries require semantic or hybrid search"
                );
                (Vec::new(), Some(media), false)
            }
        };
        let head_id = inventory.id()?;
        if let Some(id) = input.exact_id() {
            return self.with_read_view(|| self.exact_report(&inventory, id, options));
        }

        let mode = options.mode;
        let mut model = if mode == SearchMode::Lexical {
            None
        } else {
            Some(model.context("semantic search requires a configured local embedding model")?)
        };
        let head = head_id.to_string();
        let mut ranking = SearchRanking {
            query_limited: limited,
            ..Default::default()
        };
        let mut hits = Vec::new();
        let finish = |ranking, hits| SearchReport {
            head: head_id,
            hits,
            execution: match mode {
                SearchMode::Lexical => SearchExecution::Lexical(ranking),
                SearchMode::Semantic => SearchExecution::Semantic(ranking),
                SearchMode::Hybrid => SearchExecution::Hybrid(ranking),
            },
        };
        if matches!(preparation, IndexPreparation::Existing) && !search_installed(&self.db)? {
            ranking.semantic_index_complete = model.as_ref().map(|_| false);
            return Ok(finish(ranking, hits));
        }
        let query_vectors = if let Some(model) = model.as_deref_mut() {
            ranking.model = Some(model.id());
            let minimum = model.minimum_similarity();
            ensure!(
                minimum.is_finite() && (-1.0..=1.0).contains(&minimum),
                "invalid minimum cosine similarity"
            );
            ranking.minimum_similarity = Some(minimum);
            let (query_vectors, limited) = embed_query(model, &text, media)?;
            ranking.query_limited |= limited;
            Some(query_vectors)
        } else {
            None
        };
        match preparation {
            IndexPreparation::Existing => {}
            IndexPreparation::Lexical => {
                self.init_search()?;
                if !coverage(&self.db, &head)?.0 {
                    self.refresh_search(&mut inventory, &head, options.index_budget)?;
                }
            }
            IndexPreparation::Full => {
                self.prepare_lexical_index(&mut inventory, &head, options.index_budget, false)?;
                if let Some(model) = model {
                    self.refresh_search_vectors(
                        &mut inventory,
                        &head,
                        model,
                        options.index_budget,
                    )?;
                }
            }
        }
        let read = self.db.unchecked_transaction()?;
        (ranking.index_complete, ranking.limited_coverage) = coverage(&read, &head)?;
        let model_key = ranking.model.map(|id| id.to_string());
        (ranking.semantic_index_complete, ranking.limited_coverage) = semantic_coverage(
            &read,
            &head,
            model_key.as_deref(),
            ranking.index_complete,
            ranking.limited_coverage,
        )?;
        if mode == SearchMode::Lexical {
            let media_exists: bool = read.query_row(
                "SELECT EXISTS(SELECT 1 FROM rep_search_passages p JOIN rep_search_visible v ON v.entry=p.entry
                    WHERE v.head=? AND p.semantic AND p.text='')",
                [&head],
                |row| row.get(0),
            )?;
            ranking.limited_coverage |= media_exists;
        }
        let mut work = VectorWork::default();
        let mut access = cache::EntryAccess::new(&read, &inventory)?;
        let mut previous_entry = None;
        let mut rejected_entry = false;
        let mut entry_allowed = |entry| {
            if let Some((previous, allowed)) = previous_entry
                && previous == entry
            {
                return allowed;
            }
            let allowed = access.allows(&mut inventory, entry);
            previous_entry = Some((entry, allowed));
            rejected_entry |= !allowed;
            allowed
        };
        let candidates = rank(
            &read,
            &head,
            &text,
            options,
            model_key
                .as_deref()
                .zip(query_vectors.as_deref())
                .zip(ranking.minimum_similarity)
                .map(|((model, vector), minimum)| SemanticQuery {
                    model,
                    vectors: vector,
                    minimum,
                }),
            &mut work,
            &mut entry_allowed,
        )?;
        drop(access);
        ranking.limited_coverage |= rejected_entry;
        ranking.vector_budget_exhausted = work.bounded;
        ranking.vector_products = work.products;
        ranking.vector_rows_examined = work.rows_examined;
        ranking.vector_rows_loaded = work.vectors_loaded;
        let exhaustive = ranking.index_complete
            && ranking.semantic_index_complete != Some(false)
            && !ranking.query_limited
            && !ranking.vector_budget_exhausted
            && !candidates.shortlist_limited;
        let mut coverage = ResultCoverage::Complete;
        for candidate in candidates.items {
            if hits.len() == options.limit && (!exhaustive || ranking.limited_coverage) {
                break;
            }
            let Ok(document) = inventory.read(candidate.id) else {
                ranking.limited_coverage = true;
                continue;
            };
            let location: String = read.query_row(
                "SELECT location FROM rep_search_passages WHERE id=?",
                [candidate.passage()],
                |row| row.get(0),
            )?;
            let mut location = serde_json::from_str(&location)?;
            let snippet = if let SearchLocation::Media { span, .. } = &mut location {
                let part = candidate
                    .semantic
                    .and_then(|item| item.part)
                    .context("missing ranked media part")?;
                let encoded: String = read.query_row(
                    "SELECT span FROM rep_search_vectors WHERE model=? AND passage=? AND part=?",
                    params![model_key, candidate.passage(), part],
                    |row| row.get(0),
                )?;
                *span = serde_json::from_str(&encoded)?;
                None
            } else {
                let Some(snippet) =
                    Self::search_snippet(&document, &location, |id| Ok(inventory.resolve(id)?.0))
                        .ok()
                        .flatten()
                else {
                    ranking.limited_coverage = true;
                    continue;
                };
                Some(snippet)
            };
            // Confirm an additional readable match in this same view. No link
            // preview or identifier for the extra match leaves the ranking pass.
            if hits.len() == options.limit {
                coverage = ResultCoverage::Truncated;
                break;
            }
            let mut hit = self.search_hit(
                &inventory,
                candidate.id,
                Some(&document),
                location,
                snippet,
                options.link_limit,
            )?;
            hit.lexical_rank = candidate.lexical.map(|item| item.rank);
            hit.semantic_rank = candidate.semantic.map(|item| item.rank);
            hit.semantic_similarity = candidate.semantic.and_then(|item| item.similarity);
            hits.push(hit);
        }
        if exhaustive && !ranking.limited_coverage {
            ranking.result_coverage = coverage;
        }
        read.commit()?;
        Ok(finish(ranking, hits))
    }

    // Both ranked and exact hits check permission before reading and verifying
    // linked content. An unreadable target discloses neither its ID nor its role.
    fn search_bytes(&self, inventory: &InventoryReader<'_>, key: Id) -> Result<Vec<u8>> {
        inventory.readable(key).map_err(|error| {
            if error.is::<NotVisible>() {
                error
            } else {
                ArchiveError::ArchiveReadFailed.into()
            }
        })?;
        self.raw_catalog_bytes(key)
            .map_err(|_| ArchiveError::ArchiveReadFailed)?
            .map(|(bytes, _)| bytes)
            .context(ArchiveError::ArchiveReadFailed)
    }

    fn exact_report(
        &self,
        inventory: &InventoryReader<'_>,
        id: Id,
        options: SearchOptions,
    ) -> Result<SearchReport> {
        let resolve = |key| self.search_bytes(inventory, key);
        let mut hits = Vec::new();
        let visible = |key| match resolve(key) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.is::<NotVisible>() => Ok(None),
            Err(e) => Err(e),
        };
        if let Some(bytes) = visible(id)? {
            let document = if id.is_record() {
                match Self::decode_document(&bytes, resolve) {
                    Ok(doc) => Some(doc),
                    Err(error) if error.is::<ArchiveError>() => return Err(error),
                    Err(_) => None, // Opaque or unsupported research record.
                }
            } else {
                None
            };
            if options
                .kind
                .is_none_or(|kind| document.as_ref().is_some_and(|d| d.kind == kind))
                && options
                    .subject
                    .is_none_or(|subject| document.as_ref().is_some_and(|d| d.subject == subject))
                && options
                    .scope
                    .is_none_or(|scope| document.as_ref().is_some_and(|d| d.scope == scope))
            {
                hits.push(self.search_hit(
                    inventory,
                    id,
                    document.as_ref(),
                    SearchLocation::Object,
                    None,
                    options.link_limit,
                )?);
            }
        }
        Ok(SearchReport {
            head: inventory.id()?,
            hits,
            execution: SearchExecution::ExactId,
        })
    }

    fn search_hit(
        &self,
        inventory: &InventoryReader<'_>,
        id: Id,
        document: Option<&Document>,
        location: SearchLocation,
        snippet: Option<String>,
        link_limit: usize,
    ) -> Result<SearchHit> {
        let mut links = Vec::new();
        let link_preview = if link_limit == 0 {
            LinkPreview::Omitted
        } else if let Some(document) = document {
            let mut status = LinkPreview::Complete;
            let inputs = document.inputs.iter().filter(|link| link.role != "chunk");
            for (examined, link) in inputs.enumerate() {
                if links.len() == link_limit || examined == MAX_LINK_CANDIDATES {
                    status = LinkPreview::Truncated;
                    break;
                }
                match self.search_bytes(inventory, link.target) {
                    Ok(_) => links.push(link.clone()),
                    Err(error) if error.is::<NotVisible>() => status = LinkPreview::Unavailable,
                    Err(error) => return Err(error),
                }
            }
            status
        } else if id.is_record() {
            LinkPreview::Unavailable
        } else {
            LinkPreview::Complete
        };
        let exact_id = location == SearchLocation::Object;
        Ok(SearchHit {
            id,
            kind: document.map(|d| d.kind),
            subject: document.map(|d| d.subject.clone()),
            scope: document.map(|d| d.scope.clone()),
            media_type: document
                .filter(|d| d.is_chunk_descriptor())
                .map(|d| d.subject.clone()),
            location,
            snippet,
            exact_id,
            lexical_rank: None,
            semantic_rank: None,
            semantic_similarity: None,
            links,
            link_preview,
        })
    }
}

fn semantic_coverage(
    db: &rusqlite::Connection,
    head: &str,
    model: Option<&str>,
    complete: bool,
    limited: bool,
) -> Result<(Option<bool>, bool)> {
    let Some(model) = model else {
        return Ok((None, limited));
    };
    let limited_vectors: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM rep_search_vector_state st
            JOIN rep_search_passages p ON p.id=st.passage
            JOIN rep_search_visible v ON v.entry=p.entry
            WHERE v.head=? AND st.model=? AND st.limited)",
        params![head, model],
        |row| row.get(0),
    )?;
    Ok((
        Some(complete && !missing_vectors(db, head, model)?),
        limited || limited_vectors,
    ))
}
