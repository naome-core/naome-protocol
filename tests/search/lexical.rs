use super::*;

#[test]
fn text_query_limits_use_trimmed_utf8_bytes_before_indexing_or_embedding() -> Result<()> {
    use naome_protocol::search::{SearchInput, SearchLimitExceeded};
    let archive = Archive::memory()?;
    let maximum = "é".repeat(2048);
    let id = claim(&archive, "x", &maximum, Id::blob(PUBLIC))?;
    let head = archive.snapshot("query bounds", Default::default())?;
    for (query, requested) in [
        (String::new(), 0),
        (" \n\u{2003}".into(), 0),
        (format!("\t{maximum}z "), 4097),
    ] {
        let expected = SearchLimitExceeded {
            field: "text_query_bytes",
            requested,
            minimum: 1,
            maximum: Some(4096),
        };
        let options = SearchOptions {
            mode: SearchMode::Semantic,
            ..Default::default()
        };
        for result in [
            archive.find(&head, &query, SearchOptions::default(), None),
            archive.search_prepared(&head, SearchInput::Text(&query), options, None),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&expected), "{error:#}");
        }
    }
    for query in ["x", &format!("\u{2003}{maximum}\t")] {
        let report = archive.find(&head, query, SearchOptions::default(), None)?;
        assert_eq!(report.hits[0].id, id);
    }
    Ok(())
}

#[test]
fn link_limits_count_readable_results_and_bound_the_candidates_checked() -> Result<()> {
    use naome_protocol::search::{LinkPreview, MAX_LINK_CANDIDATES, SearchLimitExceeded};
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let targets = (0..9_u8)
        .map(|n| Ok(link("ref", archive.blob(&[n], public)?.id)))
        .collect::<Result<Vec<_>>>()?;
    let add = |name, inputs| {
        archive.document(
            &Document::new(Kind::Claim, name, "study", json!({}), inputs)?,
            public,
        )
    };
    let all = add("visiblelinks", targets.clone())?;
    let hidden: Vec<_> = (0..MAX_LINK_CANDIDATES)
        .map(|i| link("ref", Id::blob(format!("missing{i}").as_bytes())))
        .collect();
    let at = add("atbound", [&hidden[1..], &targets[..1]].concat())?;
    let past = add("pastbound", [&hidden, &targets[..1]].concat())?;
    let head = archive.snapshot("links", Default::default())?;
    let find = |query: &str, link_limit| {
        archive.find(
            &head,
            query,
            SearchOptions {
                link_limit,
                ..Default::default()
            },
            None,
        )
    };
    for query in [all.to_string().as_str(), "visiblelinks"] {
        for (limit, length, status) in [
            (0, 0, LinkPreview::Omitted),
            (8, 8, LinkPreview::Truncated),
            (9, 9, LinkPreview::Complete),
            (MAX_LINK_CANDIDATES, 9, LinkPreview::Complete),
        ] {
            let report = find(query, limit)?;
            let hit = &report.hits[0];
            assert_eq!(hit.id, all);
            assert_eq!(hit.links, targets[..length]);
            assert_eq!(hit.link_preview, status);
            if let Some(ranking) = report.ranking() {
                assert!(ranking.index_complete && !ranking.limited_coverage);
            }
        }
        let error = find(query, MAX_LINK_CANDIDATES + 1).unwrap_err();
        let limit = error.downcast_ref::<SearchLimitExceeded>().unwrap();
        assert_eq!(limit.field, "link_limit");
        assert_eq!(limit.maximum, Some(MAX_LINK_CANDIDATES));
    }
    let edge = find(&at.to_string(), 1)?;
    assert_eq!(edge.hits[0].links, targets[..1]);
    assert_eq!(edge.hits[0].link_preview, LinkPreview::Unavailable);
    let beyond = find(&past.to_string(), 1)?;
    assert!(beyond.hits[0].links.is_empty());
    assert_eq!(beyond.hits[0].link_preview, LinkPreview::Truncated);
    archive.withdraw(targets[0].target)?;
    let after = find("visiblelinks", 8)?;
    assert_eq!(after.hits[0].links, targets[1..]);
    assert_eq!(after.hits[0].link_preview, LinkPreview::Unavailable);
    Ok(())
}

#[test]
fn authorized_snapshot_coverage_controls_results_and_stable_ranking() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let denied = archive
        .blob(br#"{"purposes":["train"],"version":1}"#, public)?
        .id;
    let allowed = claim(
        &archive,
        "Calibrated interferometer",
        "The drift correction came from the thermal report.",
        public,
    )?;
    let secret = claim(
        &archive,
        "Thermal report",
        "drift correction drift correction",
        denied,
    )?;
    let snapshot = archive.snapshot("initial", BTreeSet::new())?;
    let query = "drift correction";
    let first = archive.find(&snapshot, query, SearchOptions::default(), None)?;
    let ranking = first.ranking().unwrap();
    assert!(ranking.index_complete && ranking.limited_coverage);
    assert_eq!(ranking.result_coverage, ResultCoverage::Unknown);
    assert_eq!(
        first.hits.iter().map(|item| item.id).collect::<Vec<_>>(),
        [allowed]
    );
    assert!(
        archive
            .find(
                &snapshot,
                &secret.to_string(),
                SearchOptions::default(),
                None
            )?
            .hits
            .is_empty()
    );

    let outside = claim(&archive, "drift correction", "drift correction", public)?;
    let unchanged = archive.find(
        &snapshot,
        query,
        SearchOptions {
            index_budget: 1,
            ..Default::default()
        },
        None,
    )?;
    assert_eq!(
        serde_json::to_value(&first)?,
        serde_json::to_value(unchanged)?
    );
    let latest = archive.snapshot("new", [snapshot.id()?].into())?;
    assert_eq!(archive.search_head(None)?.id()?, latest.id()?);
    assert_eq!(
        archive
            .find(&latest, query, SearchOptions::default(), None)?
            .hits[0]
            .id,
        outside
    );
    Ok(())
}

#[test]
fn fresh_index_finds_whole_words_across_passage_boundaries() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let prefix = "x".repeat(742);
    let text = format!(r#"{{"padding":"{prefix}","label":"spectralmarker"}}"#);
    let marker = text.find("spectralmarker").unwrap();
    assert_eq!(marker, 765);
    let expected = archive.capture(text.as_bytes(), "application/json", 40, public)?;
    let snapshot = archive.snapshot("compact JSON", BTreeSet::new())?;

    let report = archive.find(&snapshot, "spectralmarker", SearchOptions::default(), None)?;
    let ranking = report.ranking().unwrap();
    assert!(ranking.index_complete && !ranking.limited_coverage);
    assert_eq!(
        report.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
        [expected]
    );
    let hit = &report.hits[0];
    let SearchLocation::Payload { start, end } = hit.location else {
        panic!("expected a payload selector");
    };
    assert!(start <= marker && end >= marker + "spectralmarker".len());
    assert_eq!(hit.snippet.as_deref(), Some(&text[start..end]));
    Ok(())
}

#[test]
fn lexical_search_keeps_long_words_across_capture_and_index_windows() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let token = format!("{}123", "longword".repeat(112));
    let limit = "x".repeat(4096);

    for start in [2047, 65_500] {
        let text = format!(
            "{}{token} {limit} {}",
            " ".repeat(start),
            " ".repeat(start * 4)
        );
        let expected = archive.capture(text.as_bytes(), "text/plain", 4096, public)?;
        let snapshot =
            archive.selected_snapshot("long tokens", BTreeSet::new(), [expected].into())?;
        for _ in 0..3 {
            archive.prepare_search(&snapshot, 64, None)?;
        }
        for word in [&token, &limit] {
            let report = archive.find(&snapshot, word, SearchOptions::default(), None)?;
            let ranking = report.ranking().unwrap();
            assert!(ranking.index_complete && !ranking.limited_coverage);
            let hit = &report.hits[0];
            assert_eq!(hit.id, expected);
            let SearchLocation::Payload { start, end } = hit.location else {
                panic!("expected a payload locator");
            };
            assert!(text[start..end].contains(word));
        }
    }

    for start in [0, 65_500] {
        let text = format!(
            "{}{} indexedcontrol {}",
            " ".repeat(start),
            "z".repeat(4097),
            " ".repeat(start * 4)
        );
        let expected = archive.capture(text.as_bytes(), "text/plain", 4096, public)?;
        for name in ["oversized", "cached oversized"] {
            let snapshot = archive.selected_snapshot(name, BTreeSet::new(), [expected].into())?;
            for _ in 0..3 {
                archive.prepare_search(&snapshot, 64, None)?;
            }
            let report =
                archive.find(&snapshot, "indexedcontrol", SearchOptions::default(), None)?;
            let ranking = report.ranking().unwrap();
            assert!(ranking.index_complete && ranking.limited_coverage);
            assert_eq!(report.hits[0].id, expected);
        }
    }
    Ok(())
}

#[test]
fn text_queries_and_large_captures_use_later_passages() -> Result<()> {
    use naome_protocol::search::SearchInput;

    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let street = claim(&archive, "Straße", "ος", public)?;
    let input = format!("{}STRASSE", "noise ".repeat(150));
    let mut bytes = b"earlyfield ".to_vec();
    bytes.resize(4095, b' ');
    bytes.extend_from_slice("測定".as_bytes());
    bytes.resize(270_000, b' ');
    bytes.extend_from_slice(b"laterfield");
    let payload = archive.capture(bytes.as_slice(), "text/plain", 4096, public)?;
    let snapshot = archive.snapshot("long text", BTreeSet::new())?;
    let first = archive.prepare_search(&snapshot, 2, None)?;
    assert!(!first.index_complete);
    let second = archive.prepare_search(&snapshot, 1, None)?;
    assert!(!second.index_complete);
    let early = archive.search_prepared(
        &snapshot,
        SearchInput::Text("earlyfield"),
        SearchOptions::default(),
        None,
    )?;
    assert_eq!(early.hits[0].id, payload);
    assert_eq!(
        early.ranking().unwrap().result_coverage,
        ResultCoverage::Unknown
    );
    assert_eq!(early.hits[0].snippet.as_deref(), Some("earlyfield"));
    let third = archive.prepare_search(&snapshot, 4, None)?;
    assert!(third.index_complete && !third.limited_coverage);
    let late = archive.find(&snapshot, "laterfield", SearchOptions::default(), None)?;
    assert_eq!(late.hits[0].snippet.as_deref(), Some("laterfield"));
    assert_eq!(
        late.hits[0].location,
        SearchLocation::Payload {
            start: 270_000,
            end: 270_010
        }
    );
    let cross_chunk = archive.find(&snapshot, "測定", SearchOptions::default(), None)?;
    assert_eq!(cross_chunk.hits[0].id, payload);
    let file = archive.find_input(
        &snapshot,
        SearchInput::TextFile(&input),
        SearchOptions::default(),
        None,
    )?;
    assert_eq!(file.hits[0].id, street);
    assert!(!file.ranking().unwrap().query_limited);
    let large = archive.find_input(
        &snapshot,
        SearchInput::TextFile(&input.repeat(40)),
        SearchOptions::default(),
        None,
    )?;
    assert!(large.ranking().unwrap().query_limited);
    assert_eq!(
        large.ranking().unwrap().result_coverage,
        ResultCoverage::Unknown
    );
    assert_eq!(
        archive
            .find(&snapshot, "ΟΣ", SearchOptions::default(), None)?
            .hits[0]
            .id,
        street
    );
    Ok(())
}

#[test]
fn field_coverage_tracks_omitted_nodes_at_each_nesting_level() -> Result<()> {
    for (nested, count) in [
        (false, 63),
        (false, 64),
        (false, 65),
        (true, 62),
        (true, 63),
    ] {
        let archive = Archive::memory()?;
        let words = (0..count)
            .map(|i| format!("reading{i:02}"))
            .collect::<Vec<_>>();
        let fields = if nested {
            json!({"table": {"row": words}})
        } else {
            serde_json::Value::Object(
                words
                    .iter()
                    .enumerate()
                    .map(|(i, word)| (format!("f{i:02}"), json!(word)))
                    .collect(),
            )
        };
        let doc = Document::new(Kind::Occurrence, "readings", "study", fields, vec![])?;
        archive.document(&doc, Id::blob(PUBLIC))?;
        let head = archive.snapshot("measurements", Default::default())?;
        let report = archive.find(&head, &words[count - 1], SearchOptions::default(), None)?;
        let omitted = count + if nested { 2 } else { 0 } > 64;
        assert!(report.ranking().unwrap().index_complete);
        assert_eq!(report.ranking().unwrap().limited_coverage, omitted);
        assert_eq!(report.hits.is_empty(), omitted);
    }
    Ok(())
}
