use super::*;
use naome_protocol::search::{EmbeddedMedia, MediaInput, MediaPart, MediaSpan, SearchInput};

#[test]
fn ranked_coverage_counts_distinct_readable_hits_after_filtering() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for i in 0..3 {
        claim(
            &archive,
            &format!("Vibration {i}"),
            "Vibration Vibration",
            public,
        )?;
    }
    let snapshot = archive.snapshot("readings", Default::default())?;
    let mut model = TestEmbedder {
        id: Id::blob(b"coverage model"),
        embedded_passages: 0,
    };
    for mode in [
        SearchMode::Lexical,
        SearchMode::Hybrid,
        SearchMode::Semantic,
    ] {
        for (limit, subject, expected, coverage) in [
            (2, None, 2, ResultCoverage::Truncated),
            (3, None, 3, ResultCoverage::Complete),
            (1, Some("Vibration 0"), 1, ResultCoverage::Complete),
            (1, Some("outside"), 0, ResultCoverage::Complete),
        ] {
            let options = SearchOptions {
                mode,
                limit,
                subject,
                ..Default::default()
            };
            let result = archive.find(&snapshot, "Vibration", options, Some(&mut model))?;
            assert_eq!(result.hits.len(), expected, "{mode:?}");
            assert!(!result.ranking().unwrap().lexical_shortlist_limited);
            assert_eq!(
                result.ranking().unwrap().result_coverage,
                coverage,
                "{mode:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn filtered_hybrid_shortlist_cannot_certify_the_absence_of_more_matches() -> Result<()> {
    let archive = Archive::memory()?;
    let mut model = TestEmbedder {
        id: Id::blob(b"weak lexical matches"),
        embedded_passages: 0,
    };
    // One of three query terms matches. These candidates fall below both
    // thresholds. A 41st distinct object exceeds the ten-hit lexical pool.
    for i in 1..=41 {
        claim(&archive, &format!("lake {i}"), "survey", Id::blob(PUBLIC))?;
        if i >= 40 {
            let snapshot = archive.snapshot("survey", Default::default())?;
            let options = SearchOptions {
                mode: SearchMode::Hybrid,
                ..Default::default()
            };
            let report =
                archive.find(&snapshot, "Vibration blue lake", options, Some(&mut model))?;
            assert!(report.hits.is_empty());
            let ranking = report.ranking().unwrap();
            assert!(ranking.index_complete && ranking.semantic_index_complete == Some(true));
            let expected = if i == 40 {
                ResultCoverage::Complete
            } else {
                ResultCoverage::Unknown
            };
            assert_eq!(ranking.result_coverage, expected);
            assert_eq!(ranking.lexical_shortlist_limited, i > 40);

            let abundant = archive.find(&snapshot, "lake", options, Some(&mut model))?;
            let ranking = abundant.ranking().unwrap();
            assert_eq!(ranking.result_coverage, ResultCoverage::Truncated);
            assert!(!ranking.lexical_shortlist_limited);
        }
    }
    Ok(())
}

#[test]
fn hybrid_search_identifies_when_a_larger_lexical_pool_can_reveal_a_hit() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for i in 0..40 {
        claim(&archive, &format!("record {i}"), "alpha beta", public)?;
    }
    let target = claim(&archive, "special", "needle", public)?;
    let snapshot = archive.snapshot("two passages", Default::default())?;
    let mut model = TestEmbedder {
        id: Id::blob(b"no semantic matches"),
        embedded_passages: 0,
    };
    // Two terms from the first passage rank above one from the second,
    // but only the latter meets the hybrid match fraction (1/2 vs 2/5).
    let query = format!(
        "{:<768}Vibration needle",
        "Vibration alpha beta gamma delta"
    );
    for (limit, expected) in [(10, vec![]), (11, vec![target])] {
        let report = archive.find_input(
            &snapshot,
            SearchInput::TextFile(&query),
            SearchOptions {
                mode: SearchMode::Hybrid,
                limit,
                ..Default::default()
            },
            Some(&mut model),
        )?;
        assert_eq!(
            report.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
            expected
        );
        let ranking = report.ranking().unwrap();
        assert!(ranking.index_complete && ranking.semantic_index_complete == Some(true));
        assert!(
            !ranking.limited_coverage && !ranking.query_limited && !ranking.vector_budget_exhausted
        );
        let result = serde_json::to_value(&report)?;
        assert_eq!(
            result["result_coverage"],
            if limit == 10 { "unknown" } else { "complete" }
        );
        assert_eq!(result["lexical_shortlist_limited"], limit == 10);
    }
    Ok(())
}

#[test]
fn hybrid_search_resumes_vector_index_and_reuses_only_matching_models() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let reading = claim(
        &archive,
        "振動",
        "振動の補正は温度変化の後に行われた。",
        public,
    )?;
    let other = claim(
        &archive,
        "Unrelated",
        "Batch identifiers for shipping containers",
        public,
    )?;
    let note = Document::new(
        Kind::Notice,
        "Vibration review",
        "test",
        json!({"reason": "Check the original reading"}),
        vec![link("corrects", reading)],
    )?;
    let note = archive.document(&note, public)?;
    let snapshot = archive.snapshot("semantic", BTreeSet::new())?;
    let mut model = TestEmbedder {
        id: Id::blob(b"model one"),
        embedded_passages: 0,
    };
    let options = SearchOptions {
        mode: SearchMode::Hybrid,
        index_budget: 1,
        vector_budget: 2,
        ..Default::default()
    };
    assert!(archive.find(&snapshot, "Vibration", options, None).is_err());
    let first = archive.find(&snapshot, "Vibration", options, Some(&mut model))?;
    let ranking = first.ranking().unwrap();
    assert!(!ranking.index_complete && ranking.semantic_index_complete == Some(false));
    assert_eq!(ranking.result_coverage, ResultCoverage::Unknown);
    let options = SearchOptions {
        index_budget: 100,
        ..options
    };
    let complete = archive.find(&snapshot, "Vibration", options, Some(&mut model))?;
    let ranking = complete.ranking().unwrap();
    assert!(ranking.index_complete && ranking.semantic_index_complete == Some(true));
    assert!(ranking.vector_budget_exhausted);
    assert_eq!(ranking.result_coverage, ResultCoverage::Unknown);
    let options = SearchOptions {
        vector_budget: 100,
        ..options
    };
    let warm = archive.find(&snapshot, "Vibration", options, Some(&mut model))?;
    assert_eq!(
        warm.ranking().unwrap().result_coverage,
        ResultCoverage::Complete
    );
    assert_eq!(warm.hits[0].id, note);
    assert_eq!(warm.hits[0].links[0].target, reading);
    let omitted = archive.find(
        &snapshot,
        "Vibration",
        SearchOptions {
            link_limit: 0,
            ..options
        },
        Some(&mut model),
    )?;
    assert_eq!(omitted.hits[0].id, note);
    assert_eq!(omitted.hits[0].semantic_rank, warm.hits[0].semantic_rank);
    assert!(omitted.hits[0].links.is_empty());
    assert_eq!(
        omitted.hits[0].link_preview,
        naome_protocol::search::LinkPreview::Omitted
    );
    assert!(
        warm.hits
            .iter()
            .any(|hit| hit.id == reading && hit.semantic_rank.is_some())
    );
    assert!(warm.hits.iter().all(|hit| hit.id != other));
    let embedded = model.embedded_passages;
    archive.find(&snapshot, "Vibration", options, Some(&mut model))?;
    assert_eq!(model.embedded_passages, embedded);
    let mut other_model = TestEmbedder {
        id: Id::blob(b"model two"),
        embedded_passages: 0,
    };
    let result = archive.find(&snapshot, "Vibration", options, Some(&mut other_model))?;
    assert_ne!(
        result.ranking().unwrap().model,
        warm.ranking().unwrap().model
    );
    assert_eq!(other_model.embedded_passages, embedded);
    Ok(())
}

struct SyntheticMedia(&'static [u8]);
impl Embedder for SyntheticMedia {
    fn id(&self) -> Id {
        Id::blob(self.0)
    }
    fn dimensions(&self) -> usize {
        2
    }
    fn embed(&mut self, _: EmbeddingInput, input: &[&str]) -> Result<Vec<Vec<f32>>> {
        Ok(input
            .iter()
            .map(|text| {
                if text.contains("bridge") || *text == "video/mp4" {
                    vec![1.0, 0.0]
                } else {
                    vec![0.0, 1.0]
                }
            })
            .collect())
    }
    fn embed_media(&mut self, _: EmbeddingInput, input: MediaInput<'_>) -> Result<EmbeddedMedia> {
        assert!(input.media_type == "video/mp4" || input.media_type == "image/png");
        let span = if input.media_type == "video/mp4" {
            MediaSpan::Time {
                start_ms: 18_000,
                end_ms: 25_000,
            }
        } else {
            MediaSpan::Whole
        };
        let vector = if input.bytes == b"bridge footage" {
            vec![1.0, 0.0]
        } else {
            vec![0.0, 1.0]
        };
        Ok(EmbeddedMedia {
            parts: vec![MediaPart { span, vector }],
            limited: false,
        })
    }
}

#[test]
fn unified_search_accepts_media_queries_and_returns_resolvable_media_parts() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let original = b"bridge footage";
    let video = archive.capture(original.as_slice(), "Video/MP4", 5, public)?;
    let dataset = archive.capture(
        br#"{"monitoring_site":"bridge","channel":"strain"}"#.as_slice(),
        "application/json",
        11,
        public,
    )?;
    let snapshot = archive.snapshot("multimodal evidence", BTreeSet::new())?;
    let options = SearchOptions {
        mode: SearchMode::Hybrid,
        ..Default::default()
    };
    let mut model = SyntheticMedia(b"synthetic multimodal test");
    let report = archive.find(&snapshot, "bridge", options, Some(&mut model))?;
    assert_eq!(
        report.ranking().unwrap().semantic_index_complete,
        Some(true)
    );
    let hit = report.hits.iter().find(|hit| hit.id == video).unwrap();
    assert_eq!(hit.media_type.as_deref(), Some("Video/MP4"));
    assert_eq!(
        hit.location,
        SearchLocation::Media {
            media_type: "video/mp4".to_owned(),
            span: MediaSpan::Time {
                start_ms: 18_000,
                end_ms: 25_000
            },
        }
    );
    assert!(
        report
            .hits
            .iter()
            .any(|hit| hit.id == dataset && matches!(hit.location, SearchLocation::Payload { .. }))
    );

    let input = SearchInput::Media(MediaInput {
        media_type: "image/png",
        bytes: original,
    });
    let report = archive.find_input(&snapshot, input, options, Some(&mut model))?;
    assert!(report.hits.iter().any(|hit| hit.id == video));
    let mut recovered = Vec::new();
    archive.materialize(&snapshot, video, "read", 1000, &mut recovered)?;
    assert_eq!(recovered, original);
    let chunk = archive.read(&snapshot, video, "read")?.inputs[0].target;
    archive.withdraw(chunk)?;
    let report = archive.find_input(&snapshot, input, options, Some(&mut model))?;
    assert!(
        report.ranking().unwrap().limited_coverage && report.hits.iter().all(|hit| hit.id != video)
    );
    Ok(())
}

#[test]
fn media_search_respects_imported_chunk_access_even_with_a_prepared_cache() -> Result<()> {
    use naome_protocol::profile::READ_ONLY;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("media.sqlite");
    let mut receiver = Archive::open(&path)?;
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = b"bridge footage";
    let video = receiver.capture(bytes.as_slice(), "video/mp4", bytes.len(), public)?;
    let local = receiver.snapshot("local media", BTreeSet::new())?;
    let descriptor = receiver.read(&local, video, "read")?;
    let chunk = descriptor.inputs[0].target;
    assert_eq!(source.blob(bytes, Id::blob(READ_ONLY))?.id, chunk);
    assert_eq!(source.document(&descriptor, public)?, video);
    let remote = source.snapshot_id("remote media", BTreeSet::new())?;
    source.withdraw(chunk)?;
    let page = source.export_exchange_page(remote, None, 64)?;
    assert!(
        receiver
            .import_pinned_exchange_page(remote, &page)?
            .complete
    );
    let scoped = receiver.head(remote)?;
    assert!(receiver.resolve_head(remote, chunk, "read").is_err());
    assert_eq!(receiver.read(&scoped, video, "read")?, descriptor);

    let options = SearchOptions {
        mode: SearchMode::Semantic,
        kind: Some(Kind::Descriptor),
        ..Default::default()
    };
    let mut model = SyntheticMedia(b"scoped multimodal test");
    let warm = receiver.find(&local, "bridge", options, Some(&mut model))?;
    assert_eq!(warm.hits.first().map(|hit| hit.id), Some(video));
    let scoped_report = receiver.find(&scoped, "bridge", options, Some(&mut model))?;
    assert!(scoped_report.ranking().unwrap().limited_coverage && scoped_report.hits.is_empty());

    // Recreate visibility left by an older prepared search, without preparing it again.
    receiver.clear_search_index(remote)?;
    let db = rusqlite::Connection::open(path)?;
    let remote = remote.to_string();
    db.execute(
        "INSERT INTO rep_search_heads(head,finished) VALUES(?,1)",
        [&remote],
    )?;
    let shared = db.execute(
        "INSERT INTO rep_search_head_sets SELECT ?,set_id FROM rep_search_head_sets WHERE head=?",
        rusqlite::params![remote, local.id()?.to_string()],
    )?;
    assert!(shared > 0);
    let stale = receiver.search_prepared(
        &scoped,
        SearchInput::Text("bridge"),
        options,
        Some(&mut model),
    )?;
    let ranking = stale.ranking().unwrap();
    assert!(ranking.limited_coverage && stale.hits.is_empty());
    assert_eq!(ranking.vector_products, 0);
    let hybrid = SearchOptions {
        mode: SearchMode::Hybrid,
        ..options
    };
    let metadata = receiver.search_prepared(
        &scoped,
        SearchInput::Text("video/mp4"),
        hybrid,
        Some(&mut model),
    )?;
    assert_eq!(metadata.hits.first().map(|hit| hit.id), Some(video));
    assert!(metadata.hits[0].semantic_rank.is_none());
    assert!(metadata.hits[0].semantic_similarity.is_none());
    let mut new_model = SyntheticMedia(b"scoped multimodal test second model");
    let denied = receiver.find(&scoped, "bridge", options, Some(&mut new_model))?;
    assert!(denied.hits.is_empty());
    let allowed = receiver.find(&local, "bridge", options, Some(&mut new_model))?;
    assert_eq!(allowed.hits.first().map(|hit| hit.id), Some(video));
    let warm = receiver.search_prepared(
        &local,
        SearchInput::Text("bridge"),
        options,
        Some(&mut model),
    )?;
    assert_eq!(warm.hits.first().map(|hit| hit.id), Some(video));
    Ok(())
}

#[test]
fn verified_import_rechecks_prepared_text_sources_before_ranking_and_embedding() -> Result<()> {
    use naome_protocol::profile::READ_ONLY;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("text cache.sqlite");
    let mut receiver = Archive::open(&path)?;
    let source = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = b"confidential field notes";
    let text = receiver.capture(bytes.as_slice(), "text/plain", bytes.len(), public)?;
    let local = receiver.snapshot("local notes", BTreeSet::new())?;
    let descriptor = receiver.read(&local, text, "read")?;
    let chunk = descriptor.inputs[0].target;
    assert_eq!(source.blob(bytes, Id::blob(READ_ONLY))?.id, chunk);
    assert_eq!(source.document(&descriptor, public)?, text);
    let head = source.snapshot_id("peer notes", BTreeSet::new())?;
    source.withdraw(chunk)?;
    assert!(
        receiver
            .import_pinned_exchange_page(head, &source.export_exchange_page(head, None, 64)?)?
            .complete
    );
    let scoped = receiver.head(head)?;
    let mut model = TestEmbedder {
        id: Id::blob(b"prepared text access"),
        embedded_passages: 0,
    };
    let options = SearchOptions {
        mode: SearchMode::Hybrid,
        kind: Some(Kind::Descriptor),
        ..Default::default()
    };
    receiver.prepare_search(&local, 100, Some(&mut model))?;
    let before = receiver.find(&local, "confidential", options, Some(&mut model))?;
    assert_eq!(before.hits.first().map(|hit| hit.id), Some(text));
    assert!(before.hits[0].semantic_rank.is_some());

    assert!(
        receiver
            .import_pinned_exchange_page(head, &source.export_exchange_page(head, None, 64)?)?
            .complete
    );
    assert!(receiver.resolve_head(head, chunk, "read").is_err());
    let stale_query = |model: &mut TestEmbedder| {
        receiver.search_prepared(
            &scoped,
            SearchInput::Text("confidential"),
            options,
            Some(model),
        )
    };
    let invalidated = stale_query(&mut model)?;
    assert!(!invalidated.ranking().unwrap().index_complete && invalidated.hits.is_empty());

    // A prepared set shared across heads must still respect the receiving head’s ACLs.
    let db = rusqlite::Connection::open(path)?;
    let head = head.to_string();
    db.execute(
        "INSERT INTO rep_search_heads(head,finished) VALUES(?,1)",
        [&head],
    )?;
    let shared = db.execute(
        "INSERT INTO rep_search_head_sets SELECT ?,set_id FROM rep_search_head_sets WHERE head=?",
        rusqlite::params![head, local.id()?.to_string()],
    )?;
    assert!(shared > 0);
    let stale = stale_query(&mut model)?;
    let ranking = stale.ranking().unwrap();
    assert!(ranking.limited_coverage && stale.hits.is_empty());
    assert_eq!(ranking.vector_products, 0);
    let metadata = receiver.search_prepared(
        &scoped,
        SearchInput::Text("text/plain"),
        options,
        Some(&mut model),
    )?;
    assert_eq!(metadata.hits.first().map(|hit| hit.id), Some(text));
    assert!(metadata.hits[0].semantic_rank.is_none());
    assert!(metadata.hits[0].semantic_similarity.is_none());

    let mut new_model = TestEmbedder {
        id: Id::blob(b"missing text embeddings"),
        embedded_passages: 0,
    };
    receiver.prepare_search(&scoped, 100, Some(&mut new_model))?;
    assert_eq!(new_model.embedded_passages, 0);
    receiver.prepare_search(&local, 100, Some(&mut new_model))?;
    assert!(new_model.embedded_passages > 0);
    Ok(())
}

#[test]
fn sparse_semantic_search_fills_denied_slots_with_readable_vectors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("old media vectors.sqlite");
    let archive = Archive::open(&path)?;
    let mut videos = Vec::new();
    for bytes in [b"bridge first".as_slice(), b"bridge second".as_slice()] {
        videos.push((
            archive.capture(bytes, "video/mp4", bytes.len(), Id::blob(PUBLIC))?,
            Id::blob(bytes),
        ));
    }
    videos.sort_unstable();
    let allowed = videos[0].0;
    let denied_chunk = videos[1].1;
    let snapshot = archive.snapshot("two media observations", Default::default())?;
    let mut model = SyntheticMedia(b"sparse scoped media vectors");
    assert_eq!(
        archive
            .prepare_search(&snapshot, 100, Some(&mut model))?
            .sample_positions_ready,
        Some(true)
    );
    // Model an older prepared index whose second payload was later restricted.
    let db = rusqlite::Connection::open(&path)?;
    db.execute(
        "INSERT INTO archive_point_only(id) VALUES(?)",
        [denied_chunk.to_string()],
    )?;
    let budget = SearchOptions {
        mode: SearchMode::Semantic,
        vector_budget: 1,
        ..Default::default()
    };
    for kind in [None, Some(Kind::Descriptor)] {
        let report = archive.search_prepared(
            &snapshot,
            SearchInput::Text("scene"),
            SearchOptions { kind, ..budget },
            Some(&mut model),
        )?;
        let ranking = report.ranking().unwrap();
        assert_eq!(
            report.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
            [allowed]
        );
        assert!(ranking.limited_coverage);
        assert_eq!(ranking.vector_products, model.dimensions());
        assert_eq!(ranking.vector_rows_loaded, 1);
    }
    Ok(())
}

#[test]
fn prepared_sparse_refill_does_not_walk_the_whole_vector_index() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("sparse refill.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let mut candidates = Vec::new();
    for number in 0..260 {
        let document = Document::new(
            Kind::Claim,
            &format!("observation {number}"),
            "test",
            json!({}),
            vec![],
        )?;
        candidates.push(archive.document(&document, public)?);
    }
    candidates.sort_unstable();
    let snapshot = archive.snapshot("prepared observations", Default::default())?;
    let mut model = TestEmbedder {
        id: Id::blob(b"prepared scoped refill"),
        embedded_passages: 0,
    };
    assert_eq!(
        archive
            .prepare_search(&snapshot, 1024, Some(&mut model))?
            .sample_positions_ready,
        Some(true)
    );
    let db = rusqlite::Connection::open(path)?;

    for id in &candidates[..candidates.len() - 1] {
        db.execute("INSERT INTO archive_point_only VALUES(?)", [id.to_string()])?;
    }
    let report = archive.search_prepared(
        &snapshot,
        SearchInput::Text("observation"),
        SearchOptions {
            mode: SearchMode::Semantic,
            vector_budget: 1,
            ..Default::default()
        },
        Some(&mut model),
    )?;
    let ranking = report.ranking().unwrap();
    assert!(ranking.limited_coverage && ranking.vector_budget_exhausted);
    assert_eq!(ranking.vector_rows_examined, 129);
    assert_eq!(ranking.vector_rows_loaded, 0);
    assert!(report.hits.is_empty());
    Ok(())
}

#[test]
fn vector_preparation_resumes_past_a_denied_prefix_after_reopen() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vector progress.sqlite");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let mut records = Vec::new();
    let mut documents = std::collections::BTreeMap::new();
    for subject in ["north observation", "south observation"] {
        let document = Document::new(Kind::Claim, subject, "test", json!({}), vec![])?;
        let id = archive.document(&document, public)?;
        documents.insert(id, document);
        records.push(id);
    }
    records.sort_unstable();
    let snapshot = archive.snapshot("prepared scope", Default::default())?;
    assert!(archive.prepare_search(&snapshot, 100, None)?.index_complete);
    let db = rusqlite::Connection::open(&path)?;
    db.execute(
        "INSERT INTO archive_point_only VALUES(?)",
        [records[0].to_string()],
    )?;
    drop(db);
    let mut model = TestEmbedder {
        id: Id::blob(b"scoped preparation progress"),
        embedded_passages: 0,
    };
    archive.prepare_search(&snapshot, 1, Some(&mut model))?;
    assert_eq!(model.embedded_passages, 0);
    drop(archive);

    let archive = Archive::open(&path)?;
    archive.prepare_search(&snapshot, 1, Some(&mut model))?;
    assert_eq!(model.embedded_passages, 1);
    let report = archive.search_prepared(
        &snapshot,
        SearchInput::Text("observation"),
        SearchOptions {
            mode: SearchMode::Semantic,
            ..Default::default()
        },
        Some(&mut model),
    )?;
    assert_eq!(
        report.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
        [records[1]]
    );

    assert_eq!(
        archive.document(&documents[&records[0]], public)?,
        records[0]
    );
    let independent = archive.snapshot("independently authorized", Default::default())?;
    archive.prepare_search(&independent, 100, Some(&mut model))?;
    assert_eq!(model.embedded_passages, 2);
    Ok(())
}

#[test]
fn a_failed_media_embedding_preserves_other_hits_and_is_not_retried_per_query() -> Result<()> {
    struct Failing {
        text: TestEmbedder,
        attempts: usize,
    }
    impl Embedder for Failing {
        fn id(&self) -> Id {
            self.text.id()
        }
        fn dimensions(&self) -> usize {
            self.text.dimensions()
        }
        fn embed(&mut self, input: EmbeddingInput, text: &[&str]) -> Result<Vec<Vec<f32>>> {
            self.text.embed(input, text)
        }
        fn embed_media(&mut self, _: EmbeddingInput, _: MediaInput<'_>) -> Result<EmbeddedMedia> {
            self.attempts += 1;
            anyhow::bail!("temporary encoder interruption")
        }
    }
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let id = claim(&archive, "Vibration", "Vibration report", public)?;
    let image = archive.capture(&b"image fixture"[..], "image/png", 10, public)?;
    let snapshot = archive.snapshot("media failure", BTreeSet::new())?;
    let mut model = Failing {
        text: TestEmbedder {
            id: Id::blob(b"interrupted model"),
            embedded_passages: 0,
        },
        attempts: 0,
    };
    let prepared = archive.prepare_search(&snapshot, 100, Some(&mut model))?;
    assert_eq!(prepared.semantic_index_complete, Some(false));
    assert!(prepared.limited_coverage);
    let options = SearchOptions {
        mode: SearchMode::Hybrid,
        ..Default::default()
    };
    for _ in 0..2 {
        let report = archive.search_prepared(
            &snapshot,
            SearchInput::Text("Vibration"),
            options,
            Some(&mut model),
        )?;
        assert_eq!(report.hits[0].id, id);
        assert!(report.hits.iter().all(|hit| hit.id != image));
    }
    archive.prepare_search(&snapshot, 100, Some(&mut model))?;
    assert_eq!(model.attempts, 1);
    Ok(())
}

#[test]
fn projected_search_finds_late_candidates_under_an_actual_comparison_budget() -> Result<()> {
    struct Projected;
    impl Embedder for Projected {
        fn id(&self) -> Id {
            Id::blob(b"comparison-count model")
        }
        fn dimensions(&self) -> usize {
            128
        }
        fn embed(&mut self, _: EmbeddingInput, text: &[&str]) -> Result<Vec<Vec<f32>>> {
            Ok(text
                .iter()
                .map(|text| {
                    let mut v = vec![0.0; 128];
                    v[if text.contains("target") { 0 } else { 1 }] = 1.0;
                    v
                })
                .collect())
        }
    }
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let mut ids = Vec::new();
    // A records precede B records in extraction order. With the old prefix scan,
    // the only three matching vectors were never examined on this budget.
    for i in 0..64 {
        ids.push(claim(
            &archive,
            &format!("Source {i}"),
            "unrelated calibration",
            public,
        )?);
    }
    let wanted = claim(&archive, "target accession", "target measurement", public)?;
    let snapshot = archive.snapshot("projection trial", BTreeSet::new())?;
    let mut model = Projected;
    archive.prepare_search(&snapshot, 1024, Some(&mut model))?;
    let exact = SearchOptions {
        mode: SearchMode::Semantic,
        ..Default::default()
    };
    let reference = archive.find(&snapshot, "target", exact, Some(&mut model))?;
    assert_eq!(reference.hits[0].id, wanted);
    assert!(!reference.ranking().unwrap().vector_budget_exhausted);
    let bounded = SearchOptions {
        vector_budget: 16,
        ..exact
    };
    let report = archive.find(&snapshot, "target", bounded, Some(&mut model))?;
    let report_ranking = report.ranking().unwrap();
    assert_eq!(report.hits[0].id, wanted);
    assert!(
        report_ranking.vector_budget_exhausted
            && report_ranking.vector_products <= bounded.vector_budget * 128
    );
    assert!(report_ranking.vector_products < reference.ranking().unwrap().vector_products);
    assert!(ids.iter().all(|id| *id != wanted));
    Ok(())
}

#[test]
fn limited_semantic_results_survive_different_cache_histories() -> Result<()> {
    struct ExactSubject(String);
    impl Embedder for ExactSubject {
        fn id(&self) -> Id {
            Id::blob(b"cache-history test")
        }
        fn dimensions(&self) -> usize {
            2
        }
        fn embed(&mut self, input: EmbeddingInput, values: &[&str]) -> Result<Vec<Vec<f32>>> {
            Ok(values
                .iter()
                .map(|value| {
                    if matches!(input, EmbeddingInput::Query) || *value == self.0 {
                        vec![1.0, 0.0]
                    } else {
                        vec![0.0, 1.0]
                    }
                })
                .collect())
        }
    }
    let mut expected = None;
    for prewarm in [false, true] {
        let archive = Archive::memory()?;
        let mut records = Vec::new();
        for subject in ["first", "second", "third", "fourth", "fifth"] {
            let document = Document::new(Kind::Claim, subject, "test", json!({}), vec![])?;
            let id = archive.document(&document, Id::blob(PUBLIC))?;
            records.push((id, subject));
        }
        records.sort_unstable();
        let mut model = ExactSubject(records[2].1.into());
        if prewarm {
            let subset =
                archive.selected_snapshot("subset", BTreeSet::new(), [records[4].0].into())?;
            archive.prepare_search(&subset, 100, Some(&mut model))?;
        }
        let snapshot = archive.snapshot("all", BTreeSet::new())?;
        archive.prepare_search(&snapshot, 100, Some(&mut model))?;
        let options = SearchOptions {
            mode: SearchMode::Semantic,
            vector_budget: 1,
            ..Default::default()
        };
        let result = archive.find(&snapshot, "query", options, Some(&mut model))?;
        let ranking = result.ranking().unwrap();
        assert_eq!(
            result.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
            [records[2].0]
        );
        assert_eq!(ranking.vector_rows_loaded, 1);
        assert_eq!(ranking.vector_rows_examined, ranking.vector_rows_loaded);
        // All records are claims. This equivalent filter exercises the ordered scan.
        let filtered = archive.search_prepared(
            &snapshot,
            naome_protocol::search::SearchInput::Text("query"),
            SearchOptions {
                kind: Some(Kind::Claim),
                ..options
            },
            Some(&mut model),
        )?;
        let filtered_ranking = filtered.ranking().unwrap();
        assert_eq!(
            serde_json::to_value(&result.hits)?,
            serde_json::to_value(&filtered.hits)?
        );
        assert_eq!(ranking.vector_products, filtered_ranking.vector_products);
        assert!(filtered_ranking.vector_rows_examined > ranking.vector_rows_examined);
        if let Some(head) = expected {
            assert_eq!(result.head, head);
        }
        expected = Some(result.head);
    }
    Ok(())
}
