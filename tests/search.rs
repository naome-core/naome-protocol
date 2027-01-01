//! Public-API cross-checks. The reference predicates below operate directly
//! on an authenticated inventory and do not call the search matcher or planner.
use anyhow::Result;
use naome_protocol::{
    profile::{Document, Kind, Link, PUBLIC, link, qualified_link},
    store::{Archive, ArchiveLimits, Selection, search::*},
    wire::Id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn record(db: &Archive, kind: Kind, subject: &str, fields: Value, links: Vec<Link>) -> Result<Id> {
    db.document(
        &Document::new(kind, subject, "lab", fields, links)?,
        Id::blob(PUBLIC),
    )
}

fn request(filter: Value) -> Result<SearchQuery> {
    Ok(serde_json::from_value(json!({"filter":filter}))?)
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "large posting runs are exercised in release CI"
)]
fn a_single_document_can_cross_run_boundaries_before_publication() -> Result<()> {
    use std::fmt::Write as _;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("text.nao");
    let writer = Archive::open(&path)?;
    let mut text = String::new();
    for i in 0..420_000 {
        write!(&mut text, "reading{i:06} ")?;
        if i % 997 == 0 {
            text.push_str("shared shared ");
        }
    }
    let id = record(
        &writer,
        Kind::Occurrence,
        "long",
        json!({"text":text}),
        vec![],
    )?;
    let head = writer.snapshot_id("fieldwork", Default::default())?;
    let first = writer.index_search_blocks(head, true, 1)?;
    assert!(!first.complete && first.records == 0 && first.indexed == 0);
    drop(writer);
    let reader = Archive::open(&path)?;
    let q = request(json!({"text":{"term":"shared"}}))?;
    let missing = reader.search_indexed(head, &q, None).unwrap_err();
    assert!(matches!(
        missing.downcast_ref::<SearchError>(),
        Some(SearchError::MissingSearchIndex)
    ));
    let index = reader.index_search(head, false)?;
    assert!(index.complete && index.records == 1 && index.indexed == 1);
    for term in [
        "reading000000",
        "reading210000",
        "reading419999",
        "shared",
        "reading420000",
    ] {
        let query = request(json!({"text":{"term":term}}))?;
        let page = reader.search_indexed(head, &query, None)?;
        assert_eq!(page.candidates, SearchCandidates::Filtered);
        assert_eq!(
            page.hits,
            collect(&reader, head, &unindexed(&query), SearchIndex::Bypassed)?
        );
        let expected = if term == "reading420000" {
            vec![]
        } else {
            vec![id]
        };
        assert_eq!(
            page.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
            expected
        );
    }
    let db = rusqlite::Connection::open(path)?;
    for table in ["search_retired", "search_builds", "search_build_roots"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))?,
            0
        );
    }
    Ok(())
}

fn unindexed(query: &SearchQuery) -> SearchQuery {
    SearchQuery {
        scan: true,
        ..query.clone()
    }
}

fn full(db: &Archive, head: Id) -> Result<BTreeMap<Id, Document>> {
    let inventory = db.head(head)?;
    Ok(inventory
        .objects
        .iter()
        .filter_map(|&id| db.read(&inventory, id, "read").ok().map(|doc| (id, doc)))
        .collect())
}

fn collect(
    db: &Archive,
    head: Id,
    query: &SearchQuery,
    index: SearchIndex,
) -> Result<Vec<SearchHit>> {
    let mut result = Vec::new();
    let mut cursor = None;
    for _ in 0..2000 {
        let page = db.search(head, query, cursor)?;
        assert_eq!(page.index, index);
        assert!(!page.limited, "{page:?}");
        assert_eq!(page.head, head);
        assert_eq!(page.query, query.identity()?);
        result.extend(page.hits);
        let Some(next) = page.after else {
            assert!(
                page.stop.is_none(),
                "{query:?} at {cursor:?} stopped with {:?}",
                page.stop
            );
            assert!(result.windows(2).all(|pair| pair[0].id < pair[1].id));
            return Ok(result);
        };
        assert!(cursor.is_none_or(|a: SearchCursor| a.record < next.record));
        assert!(page.stop.is_some());
        cursor = Some(next.to_string().parse()?);
    }
    anyhow::bail!("non-terminating search")
}

fn ids(hits: &[SearchHit]) -> BTreeSet<Id> {
    hits.iter().map(|hit| hit.id).collect()
}

#[test]
fn prefix_pages_merge_frequent_words_but_never_drop_an_unseen_bucket() -> Result<()> {
    let db = Archive::memory()?;
    let mut expected = BTreeSet::new();
    // The byte cap cuts both accents after the same first UTF-8 byte.
    let stem = "a".repeat(KEY_PREFIX_BYTES - 1);
    let terms = [format!("{stem}é"), format!("{stem}è")];
    for n in 0..48 {
        let term = &terms[n % 2];
        let signal = ["mix", "mixed", "mix mixed", "other"][n % 4];
        let id = record(
            &db,
            Kind::Occurrence,
            "trial",
            json!({"signal":signal, "channel":format!("band{n}"), "term":term, "n":n}),
            vec![],
        )?;
        if signal != "other" {
            expected.insert(id);
        }
    }
    let head = db.snapshot_id("readings", Default::default())?;
    db.index_search(head, false)?;
    for (prefix, strategy, count) in [
        ("mix", SearchCandidates::Filtered, 36),
        (terms[0].as_str(), SearchCandidates::Filtered, 24),
        ("band", SearchCandidates::AllDocuments, 48),
    ] {
        let mut query = request(json!({"text":{"prefix":prefix}}))?;
        query.budget = 5;
        query.limit = 3;
        let page = db.search_indexed(head, &query, None)?;
        assert_eq!(page.candidates, strategy);
        assert!(page.after.is_some());
        let hits = collect(&db, head, &query, SearchIndex::Ready)?;
        assert_eq!(hits.len(), count);
        if prefix == "mix" {
            assert_eq!(ids(&hits), expected);
        }
        assert_eq!(
            hits,
            collect(&db, head, &unindexed(&query), SearchIndex::Bypassed)?
        );
    }
    Ok(())
}

#[test]
fn independent_full_reference_and_pages_agree_on_typed_filters() -> Result<()> {
    let db = Archive::memory()?;
    for n in 0..620 {
        let text = if n % 17 == 0 {
            "CAFÉ α signal"
        } else {
            "Caffeine α signal"
        };
        let label = if n % 3 == 0 { "Alpha" } else { "Beta" };
        record(
            &db,
            Kind::Occurrence,
            label,
            json!({
                "nested/a.b":[{"0":n-305, "": n%2==0}, {"v":null}],
                "line":text, "id":format!("row{n}"), "note":"separate words ΟΣ low17",
            }),
            vec![],
        )?;
    }
    let head = db.snapshot_id("fields", Default::default())?;
    let docs = full(&db, head)?;
    let fields = |test: Value| json!({"field":{"path":["nested/a.b",0,"0"],"test":test}});
    type Predicate = fn(&Document) -> bool;
    let cases: Vec<(Value, Predicate)> = vec![
        (json!({"text":{"all":"CAfÉ separate"}}), |d| {
            d.fields["line"] == "CAFÉ α signal"
        }),
        (json!({"text":{"term":"café"}}), |d| {
            d.fields["line"] == "CAFÉ α signal"
        }),
        (json!({"text":{"prefix":"caffe"}}), |d| {
            d.fields["line"] == "Caffeine α signal"
        }),
        (json!({"text":{"phrase":"café Α"}}), |d| {
            d.fields["line"] == "CAFÉ α signal"
        }),
        (json!({"text":{"phrase":"café Α SIGNAL"}}), |d| {
            d.fields["line"] == "CAFÉ α signal"
        }),
        (json!({"text":{"phrase":"signal separate"}}), |_| false),
        (json!({"text":{"term":"caf"}}), |_| false),
        (json!({"text":{"phrase":"words οσ low17"}}), |_| true),
        (json!({"text":{"term":"ος"}}), |_| false),
        (
            json!({"field":{"path":["line"],"test":{"text":{"prefix":"row"}}}}),
            |_| false,
        ),
        (
            fields(json!({"range":{"min":-14,"max":5,"max_exclusive":true}})),
            |d| (-14..5).contains(&d.fields["nested/a.b"][0]["0"].as_i64().unwrap()),
        ),
        (fields(json!({"eq":11})), |d| {
            d.fields["nested/a.b"][0]["0"] == 11
        }),
        (fields(json!({"eq":"11"})), |_| false),
        (
            json!({"field":{"path":["nested/a.b",1,"v"],"test":{"eq":null}}}),
            |_| true,
        ),
        (
            json!({"field":{"path":["missing"],"test":{"eq":null}}}),
            |_| false,
        ),
        (
            json!({"field":{"path":["nested/a.b",0,""],"test":{"eq":true}}}),
            |d| d.fields["nested/a.b"][0][""] == true,
        ),
        (
            json!({"field":{"path":["nested/a.b"],"test":{"is":"array"}}}),
            |_| true,
        ),
        (
            json!({"field":{"path":["nested/a.b","0","0"],"test":{"is":"number"}}}),
            |_| false,
        ),
        (
            json!({"all":[{"scope":"lab"},{"kind":"occurrence"},{"subject":"Alpha"},
                     {"not":{"text":{"term":"caffeine"}}}]}),
            |d| d.subject == "Alpha" && d.fields["line"] == "CAFÉ α signal",
        ),
        (
            json!({"any":[{"subject":"Alpha"},{"text":{"term":"café"}}]}),
            |d| d.subject == "Alpha" || d.fields["line"] == "CAFÉ α signal",
        ),
        (
            json!({"any":[{"subject":"Beta"},{"text":{"term":"signal"}}]}),
            |_| true,
        ),
    ];
    let mut baseline = vec![];
    for (filter, predicate) in &cases {
        let mut query = request(filter.clone())?;
        query.limit = 37;
        let expected = docs
            .iter()
            .filter(|(_, d)| predicate(d))
            .map(|(&id, _)| id)
            .collect::<BTreeSet<_>>();
        let hits = collect(&db, head, &query, SearchIndex::Missing)?;
        assert_eq!(ids(&hits), expected, "{filter}");
        let inventory = db.search_records(head, &query.filter, "read", docs.len(), None)?;
        assert!(inventory.after.is_none());
        assert_eq!((inventory.examined, inventory.limited), (docs.len(), false));
        assert!(inventory.ids.iter().eq(&expected), "{filter}");
        baseline.push((query, hits));
    }
    assert_eq!(db.index_search(head, false)?.records, docs.len());
    let all = request(json!({"all":[]}))?;
    assert_eq!(
        db.search_indexed(head, &all, None)?.candidates,
        SearchCandidates::AllDocuments
    );
    assert_eq!(
        db.search(head, &unindexed(&all), None)?.candidates,
        SearchCandidates::Inventory
    );
    let some = request(json!({"subject":"Alpha"}))?;
    assert_eq!(
        db.search_indexed(head, &some, None)?.candidates,
        SearchCandidates::Filtered
    );
    for (query, expected) in &baseline {
        assert_eq!(
            collect(&db, head, query, SearchIndex::Ready)?,
            *expected,
            "{query:?}"
        );
    }
    // Force incomplete ordered intersections and unions, including a
    // disjoint pair that must make progress on otherwise empty pages.
    let alpha = json!({"subject":"Alpha"});
    let beta = json!({"subject":"Beta"});
    let common = json!({"text":{"term":"signal"}});
    for (filter, expected) in [
        (json!({"all":[alpha,beta]}), BTreeSet::new()),
        (
            json!({"any":[{"all":[alpha,common]},{"all":[beta,common]}]}),
            docs.keys().copied().collect(),
        ),
        (
            json!({"all":[common,{"any":[alpha,{"text":{"term":"café"}}]}]}),
            docs.iter()
                .filter(|(_, d)| d.subject == "Alpha" || d.fields["line"] == "CAFÉ α signal")
                .map(|(&id, _)| id)
                .collect(),
        ),
    ] {
        let mut query = request(filter)?;
        query.budget = 29;
        query.limit = 17;
        assert_eq!(
            ids(&collect(&db, head, &query, SearchIndex::Ready)?),
            expected
        );
    }
    let q = request(json!({"text":{"term":"row217"}}))?;
    let page = db.search(head, &q, None)?;
    assert_eq!((page.examined, page.hits.len()), (1, 1));
    let scan = db.search(head, &unindexed(&q), None)?;
    assert_eq!(scan.index, SearchIndex::Bypassed);
    assert_eq!(scan.examined, docs.len());
    assert_eq!(scan.hits, page.hits);
    let view = db.references(Some(head), "read");
    let compact = view.compact("SearchPage", &page)?;
    assert_eq!(
        view.resolve(&compact["hits"][0]["id"].as_str().unwrap().parse()?)?,
        page.hits[0].id
    );
    assert_eq!(view.expand("SearchPage", compact)?, json!(page));
    Ok(())
}

#[test]
fn restored_stale_pages_and_cursors_do_not_cross_permission_changes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("permissions.nao");
    let db = Archive::open(&path)?;
    let grant = db
        .blob(
            br#"{"purposes":["read","lab"],"version":1}"#,
            Id::blob(PUBLIC),
        )?
        .id;
    for i in 0..5 {
        record(&db, Kind::Plan, &format!("public{i}"), json!({}), vec![])?;
    }
    let prior = db.snapshot_id("access", Default::default())?;
    db.document(
        &Document::new(Kind::Occurrence, "withdrawn", "s", json!({}), vec![])?,
        grant,
    )?;
    let head = db.snapshot_id("access", [prior].into())?;
    db.index_search(head, false)?;
    let sql = rusqlite::Connection::open(&path)?;
    sql.execute_batch(
        "CREATE TEMP TABLE saved AS SELECT * FROM search_indexes;
                       CREATE TEMP TABLE pages AS SELECT * FROM search_pages;",
    )?;
    let mut plans = request(json!({"kind":"plan"}))?;
    plans.limit = 1;
    let cursor = db.search(head, &plans, None)?.after.unwrap();
    assert!(
        db.search(head, &unindexed(&plans), Some(cursor))?
            .after
            .is_some()
    );
    db.withdraw(grant)?;
    sql.execute_batch(
        "INSERT INTO search_indexes SELECT * FROM saved;
                       INSERT INTO search_pages SELECT * FROM pages;",
    )?;
    db.read(head, cursor.record, "read")?;
    assert_eq!(
        db.search(head, &plans, Some(cursor))
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::InvalidSearchCursor)
    );
    for term in ["withdrawn", "missing"] {
        let query = request(json!({"text":{"term":term}}))?;
        let page = db.search(head, &query, None)?;
        assert_eq!(page.index, SearchIndex::Invalid);
        assert!(page.hits.is_empty() && page.limited);
        assert_eq!(page.examined, 5);
    }
    db.index_search(head, true)?;
    assert!(db.search(head, &plans, None)?.limited);
    Ok(())
}

#[test]
fn discovering_no_matching_peers_preserves_external_reference_gaps() -> Result<()> {
    let db = Archive::memory()?;
    let peer = Id::record(b"unadmitted");
    record(
        &db,
        Kind::Plan,
        "public",
        json!({}),
        vec![link("uses", peer)],
    )?;
    let head = db.snapshot_id("partial", Default::default())?;
    let q = request(json!({"link":{"direction":"out","filter":{"id":peer}}}))?;
    assert!(db.search(head, &q, None)?.limited);
    assert!(db.index_search(head, false)?.limited);
    let indexed = db.search(head, &q, None)?;
    assert!(indexed.limited && indexed.hits.is_empty());
    Ok(())
}

#[test]
fn exact_decimal_boundaries_do_not_round_or_expand_exponents() -> Result<()> {
    let db = Archive::memory()?;
    let numbers = [
        "-1e2147483647",
        "-2",
        "-1.0000000000000000000001",
        "-1",
        "-1e-2147483647",
        "-0.0",
        "0",
        "0.0",
        "1e-2147483647",
        "1",
        "1.0",
        "1.0000000000000000000001",
        "18446744073709551616",
        "18446744073709551617",
        "123456789012345678901234567890123456789012345678901234567890",
        "123456789012345678901234567890123456789012345678901234567891",
        "1e2147483647",
    ];
    let mut expected = Vec::new();
    for number in numbers {
        let fields = serde_json::from_str(&format!(r#"{{"x":{number}}}"#))?;
        expected.push(record(&db, Kind::Occurrence, number, fields, vec![])?);
    }
    let head = db.snapshot_id("order", Default::default())?;
    let query = |test: &str| {
        serde_json::from_str::<SearchQuery>(&format!(
            r#"{{"filter":{{"field":{{"path":["x"],"test":{test}}}}}}}"#
        ))
    };
    for status in [SearchIndex::Missing, SearchIndex::Ready] {
        if status == SearchIndex::Ready {
            db.index_search(head, true)?;
        }
        let direct = SearchQuery::new(Filter::Field(FieldFilter {
            path: vec![FieldPart::Key("x".into())],
            test: FieldTest::Eq(Value::Number("1.000e+0".parse()?)),
        }));
        let parsed = query(r#"{"eq":1.0}"#)?;
        assert_eq!(direct.identity()?, parsed.identity()?);
        assert_eq!(
            ids(&collect(&db, head, &direct, status)?),
            [expected[10]].into()
        );
        for (i, number) in numbers.iter().enumerate() {
            let from = match i {
                6 | 7 => 5,
                10 => 9,
                _ => i,
            };
            let q = query(&format!(r#"{{"range":{{"min":{number}}}}}"#))?;
            assert_eq!(
                ids(&collect(&db, head, &q, status)?),
                expected[from..].iter().copied().collect(),
                "{number}"
            );
            let mut q = query(&format!(r#"{{"eq":{number}}}"#))?;
            q.budget = 1;
            assert_eq!(ids(&collect(&db, head, &q, status)?), [expected[i]].into());
            if status == SearchIndex::Ready {
                // Equal magnitudes, signed zeros and long shared prefixes must
                // not spend the first page on other canonical tokens here.
                let page = db.search(head, &q, None)?;
                assert_eq!(page.examined, 1, "{number}");
                assert_eq!(ids(&page.hits), [expected[i]].into(), "{number}");
                assert!(page.after.is_none(), "{number}");
            }
        }
    }
    Ok(())
}

#[test]
fn nested_rust_and_json_predicates_share_the_same_values_and_positions() -> Result<()> {
    let db = Archive::memory()?;
    let make = |number: &str| -> Result<_> {
        let mut literal = serde_json::Map::new();
        literal.insert("$serde_json::private::Number".into(), json!("17"));
        literal.insert(
            "data".into(),
            Value::Array(vec![Value::Number(number.parse()?)]),
        );
        Ok(Value::Object(literal))
    };
    let add = |value| {
        let mut fields = serde_json::Map::new();
        fields.insert("state".into(), value);
        record(&db, Kind::Occurrence, "case", Value::Object(fields), vec![])
    };
    let expected = add(make("1.0")?)?;
    add(make("1")?)?;
    add(make("1.0000000000000000000001")?)?;
    let head = db.snapshot_id("fields", Default::default())?;
    let query = SearchQuery::new(Filter::All(vec![
        Filter::Not(Box::new(Filter::Subject("missing".into()))),
        Filter::Any(vec![Filter::Field(FieldFilter {
            path: vec![FieldPart::Key("state".into())],
            test: FieldTest::Eq(make("1.000e+0")?),
        })]),
    ]));
    let wire: SearchQuery = serde_json::from_str(
        r#"{"filter":{"all":[{"not":{"subject":"missing"}},
        {"any":[{"field":{"test":{"eq":{"data":[1.0],"$serde_json::private::Number":"17"}},"path":["state"]}}]}]}}"#,
    )?;
    assert_eq!(query.identity()?, wire.identity()?);
    let from_wire = db.search(head, &unindexed(&wire), None)?;
    assert_eq!(ids(&from_wire.hits), [expected].into());
    assert_eq!(from_wire.hits[0].matched, [1, 4]);
    db.index_search(head, false)?;
    assert_eq!(
        collect(&db, head, &query, SearchIndex::Ready)?,
        from_wire.hits
    );
    Ok(())
}

#[test]
fn repeated_method_links_share_verified_reads_only_within_the_same_page() -> Result<()> {
    for (count, length) in [(160, 128), (12, 8192)] {
        let db = Archive::memory()?;
        let grant = db
            .blob(
                br#"{"purposes":["read","observe"],"version":1}"#,
                Id::blob(PUBLIC),
            )?
            .id;
        let method = db.document(
            &Document::new(
                Kind::Profile,
                "instrument",
                "lab",
                json!({"details":"x".repeat(length)}),
                vec![],
            )?,
            grant,
        )?;
        let mut expected = BTreeSet::new();
        for n in 0..count {
            expected.insert(record(
                &db,
                Kind::Occurrence,
                "sample",
                json!({"n":n}),
                vec![link("uses", method)],
            )?);
        }
        let cut = db.snapshot("lab", Default::default())?;
        let mut bytes = 0;
        for &id in &cut.objects {
            bytes += db.resolve(&cut, id, "read")?.len();
        }
        let mut q = request(json!({"link":{
            "direction":"out","role":"uses","filter":{"kind":"profile"}
        }}))?;
        q.limit = MAX_HITS;
        q.scan = true;
        // Allow one read per object and one extra method read if it was
        // visited as a root before any of the observations linked to it.
        q.byte_limit = bytes + db.resolve(&cut, method, "read")?.len();
        let head = cut.id()?;
        let page = db.search(head, &q, None)?;
        assert_eq!(page.stop, None, "{count} links, {length} field bytes");
        assert_eq!(ids(&page.hits), expected);
        q.byte_limit = bytes - 1;
        assert_eq!(db.search(head, &q, None)?.stop, Some(SearchStop::Bytes));
        db.withdraw(grant)?;
        q.byte_limit = default_byte_limit();
        let changed = db.search(head, &q, None)?;
        assert!(changed.stop.is_none() && changed.limited && changed.hits.is_empty());
    }
    Ok(())
}

#[test]
fn method_pairs_witnesses_corrections_and_independent_changes_follow_the_graph() -> Result<()> {
    let db = Archive::memory()?;
    let a = record(&db, Kind::Profile, "sensor", json!({}), vec![])?;
    let b = record(&db, Kind::Profile, "control", json!({}), vec![])?;
    let input = db.blob(b"original", Id::blob(PUBLIC))?.id;
    let plan = record(
        &db,
        Kind::Plan,
        "paired",
        json!({"method":"resample"}),
        vec![
            qualified_link("uses", "left", a),
            qualified_link("uses", "right", b),
            link("source-input", input),
        ],
    )?;
    let before = db.snapshot_id("study", Default::default())?;
    db.index_search(before, false)?;
    let single = record(
        &db,
        Kind::Plan,
        "single",
        json!({}),
        vec![qualified_link("uses", "left", a)],
    )?;
    let event = record(
        &db,
        Kind::Occurrence,
        "observed",
        json!({}),
        vec![link("plan", plan)],
    )?;
    let notice = record(
        &db,
        Kind::Notice,
        "revision",
        json!({"action":"correct"}),
        vec![link("target", event)],
    )?;
    let after = db.snapshot_id("study", [before].into())?;
    let via = |direction: &str, role: &str, filter: Value| json!({"link":{"direction":direction,"role":role,"filter":filter}});
    let both = json!({"all":[
        {"kind":"plan"},
        {"link":{"direction":"out","role":"uses","qualifier":"left","filter":{"subject":"sensor"}}},
        via("out","uses",json!({"id":b})),
    ]});
    let correction = via("in", "target", json!({"kind":"notice"}));
    let queries = [
        (both.clone(), vec![plan]),
        (via("out", "plan", both), vec![event]),
        (via("in", "plan", correction.clone()), vec![plan]),
        (correction, vec![event]),
        (
            via(
                "out",
                "target",
                via("out", "plan", via("out", "uses", json!({"id":b}))),
            ),
            vec![notice],
        ),
        (via("in", "uses", json!({"id":plan})), vec![a, b]),
        (via("out", "source-input", json!({"id":input})), vec![plan]),
        (
            json!({"link":{"direction":"out","role":"uses","qualifier":"right","filter":{"id":a}}}),
            vec![],
        ),
    ];
    let mut original = Vec::new();
    for (filter, expected) in &queries {
        let q = request(filter.clone())?;
        let hits = collect(&db, after, &q, SearchIndex::Missing)?;
        assert_eq!(ids(&hits), expected.iter().copied().collect(), "{filter}");
        original.push(hits);
    }
    let update = db.index_search(after, false)?;
    assert_eq!(update.base, Some(before));
    assert_eq!((update.records, update.indexed), (6, 3));
    for ((filter, _), expected) in queries.iter().zip(&original) {
        let hits = collect(&db, after, &request(filter.clone())?, SearchIndex::Ready)?;
        assert_eq!(hits, *expected);
        for hit in hits {
            for link in hit.links {
                let owner = db.read(after, link.source, "read")?;
                assert_eq!(owner.inputs[link.input].target, link.target);
                db.resolve(after, link.target, "read")?;
            }
        }
    }
    assert_eq!(original[0][0].links.len(), 2);
    let mut q = request(json!({"all":[]}))?;
    q.since = Some(before);
    let recent = db.search(after, &q, None)?;
    assert_eq!(recent.examined, 3);
    assert_eq!(db.search(after, &unindexed(&q), None)?.hits, recent.hits);
    assert_eq!(
        ids(&collect(&db, after, &q, SearchIndex::Ready)?),
        [event, notice, single].into()
    );
    q.since = Some(after);
    assert!(collect(&db, before, &q, SearchIndex::Ready)?.is_empty());
    let selected = db
        .selected_snapshot("different", [after].into(), [single].into())?
        .id()?;
    assert_eq!(db.index_search(selected, false)?.base, None);
    q.since = Some(selected);
    assert_eq!(
        ids(&collect(&db, after, &q, SearchIndex::Ready)?),
        [b, plan, event, notice].into()
    );
    Ok(())
}

#[test]
fn changes_from_a_restricted_pin_keep_the_gap_even_when_every_record_is_readable() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let grant = db
        .blob(br#"{"purposes":["read","observe"],"version":1}"#, public)?
        .id;
    let old = db.document(
        &Document::new(Kind::Plan, "first", "lab", json!({}), vec![])?,
        grant,
    )?;
    let baseline = db.snapshot_id("study", Default::default())?;
    let new = record(&db, Kind::Plan, "second", json!({}), vec![])?;
    let head = db.continue_snapshot("study")?;
    for index in [SearchIndex::Missing, SearchIndex::Ready] {
        if index == SearchIndex::Ready {
            assert!(!db.index_search(head, false)?.limited);
        }
        let mut query = request(json!({"all":[]}))?;
        let current = db.search(head, &query, None)?;
        assert_eq!(current.index, index);
        assert!(!current.limited);
        assert_eq!(ids(&current.hits), [old, new].into());
        query.since = Some(baseline);
        let changes = db.search(head, &query, None)?;
        assert_eq!(ids(&changes.hits), [new].into());
        assert!(changes.limited && changes.stop.is_none());
        query.filter = Filter::Id(old);
        let absent = db.search(head, &query, None)?;
        assert!(absent.limited && absent.hits.is_empty());
    }
    Ok(())
}

#[test]
fn requests_reject_unknown_fields_duplicate_keys_and_invalid_boundaries() -> Result<()> {
    for input in [
        r#"{"filter":{"all":[]},"filter":{"all":[]}}"#,
        r#"{"filter":{"unknown":true}}"#,
        r#"{"filter":{"link":{"direction":"out","role":"a","role":"b"}}}"#,
        r#"{"filter":{"field":{"test":{"eq":{"x":1,"x":2}},"path":["a"]}}}"#,
        r#"{"filter":{"field":{"test":{"range":{"min":"5"}},"path":["a"]}}}"#,
        r#"{"filter":{"field":{"test":{"range":{"max":{"$serde_json::private::Number":"5"}}},"path":["a"]}}}"#,
        r#"{"filter":{"subject":"X","scope":"Y"}}"#,
        r#"{"filter":{"id":"abcd"}}"#,
        r#"{"filter":{"all":[]},"since":"@"}"#,
        r#"{"filter":{"text":{"prefix":"a"}},"sql":"arbitrary"}"#,
    ] {
        assert!(
            serde_json::from_str::<SearchQuery>(input).is_err(),
            "{input}"
        );
    }
    for filter in [
        json!({"field":{"path":[],"test":{"eq":123}}}),
        json!({"field":{"path":[0],"test":{"is":"number"}}}),
        json!({"field":{"path":["q"],"test":{"range":{}}}}),
        json!({"field":{"path":["q"],"test":{"range":{"min":1,"max":1,"max_exclusive":true}}}}),
        json!({"link":{"direction":"out","role":""}}),
        json!({"text":{"term":"two words"}}),
        json!({"text":{"prefix":""}}),
        json!({"any":[]}),
    ] {
        assert_eq!(
            request(filter)?.validate().unwrap_err().downcast_ref(),
            Some(&SearchError::InvalidSearch)
        );
    }
    let mut deep = Filter::All(vec![]);
    for _ in 0..MAX_DEPTH {
        deep = Filter::Not(Box::new(deep));
    }
    assert_eq!(
        SearchQuery::new(deep)
            .validate()
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::SearchLimit)
    );
    Ok(())
}

#[test]
fn resumption_is_exclusive_bound_to_query_and_head_and_read_only() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("page.nao");
    let writer = Archive::open(&path)?;
    for n in 0..12 {
        record(&writer, Kind::Plan, &format!("plan{n}"), json!({}), vec![])?;
    }
    let head = writer.snapshot_id("pages", Default::default())?;
    let other = writer.snapshot_id("pages2", Default::default())?;
    writer.index_search(head, false)?;
    let before = std::fs::read(&path)?;
    let db = Archive::open_for_read(&path)?;
    let mut q = request(json!({"not":{"kind":"plan"}}))?;
    q.budget = 3;
    let first = db.search(head, &q, None)?;
    assert!(first.hits.is_empty());
    assert_eq!(first.examined, 3);
    let cursor = first.after.unwrap();
    assert!(collect(&db, head, &q, SearchIndex::Ready)?.is_empty());
    for (pin, test) in [
        (other, q.clone()),
        (head, request(json!({"kind":"occurrence"}))?),
    ] {
        assert_eq!(
            db.search(pin, &test, Some(cursor))
                .unwrap_err()
                .downcast_ref(),
            Some(&SearchError::InvalidSearchCursor)
        );
    }
    q.byte_limit = 1;
    let stopped = db.search(head, &q, None)?;
    assert_eq!(
        (stopped.after, stopped.stop),
        (None, Some(SearchStop::Bytes))
    );
    q.byte_limit = default_byte_limit();
    q.limit = 1;
    q.budget = 100;
    assert_eq!(db.search(head, &q, Some(cursor))?.examined, 9);
    assert!(db.index_search(head, true).is_err());
    assert_eq!(before, std::fs::read(&path)?);
    Ok(())
}

#[test]
fn cold_build_checkpoints_are_private_and_can_be_reopened_or_dropped() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold.nao");
    let writer = Archive::open(&path)?;
    let count = naome_protocol::store::search::INDEX_BLOCK_RECORDS * 2 + 1;
    for n in 0..count {
        record(
            &writer,
            Kind::Occurrence,
            &format!("point {n}"),
            json!({}),
            vec![],
        )?;
    }
    let pin = writer.snapshot_id("cold", Default::default())?;
    let first = writer.index_search_blocks(pin, true, 1)?;
    assert!(!first.complete);
    assert!(first.indexed < count);
    drop(writer);

    let reader = Archive::open_for_read(&path)?;
    let q = request(json!({"text":{"term":"point"}}))?;
    assert_eq!(reader.search(pin, &q, None)?.index, SearchIndex::Missing);
    assert_eq!(
        reader
            .search_indexed(pin, &q, None)
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::MissingSearchIndex)
    );
    let expected = collect(&reader, pin, &unindexed(&q), SearchIndex::Bypassed)?;
    let writer = Archive::open(&path)?;
    let next = writer.index_search_blocks(pin, true, 1)?;
    assert!(!next.complete && next.indexed > first.indexed);
    assert_eq!(reader.search(pin, &q, None)?.index, SearchIndex::Missing);
    let merging = writer.index_search_blocks(pin, true, 1)?;
    assert!(!merging.complete);
    assert_eq!(reader.search(pin, &q, None)?.index, SearchIndex::Missing);
    drop(writer);
    let writer = Archive::open(&path)?;
    let done = writer.index_search(pin, true)?;
    assert!(done.complete);
    assert_eq!(done.records, count);
    assert_eq!(
        reader.search_indexed(pin, &q, None)?.index,
        SearchIndex::Ready
    );
    assert!(reader.search_indexed(pin, &unindexed(&q), None).is_err());
    assert_eq!(collect(&reader, pin, &q, SearchIndex::Ready)?, expected);
    let alternate = writer.snapshot_id("alternate", Default::default())?;
    writer.index_search(alternate, true)?;
    writer.drop_search_index(pin)?;
    assert_eq!(reader.search(pin, &q, None)?.index, SearchIndex::Missing);
    assert_eq!(
        collect(&reader, alternate, &q, SearchIndex::Ready)?,
        expected
    );
    assert_eq!(
        collect(&reader, pin, &unindexed(&q), SearchIndex::Bypassed)?,
        expected
    );
    Ok(())
}

#[test]
fn withdrawal_only_invalidates_indexes_that_depended_on_the_object() -> Result<()> {
    let db = Archive::memory()?;
    let ordinary = record(&db, Kind::Plan, "ordinary", json!({}), vec![])?;
    let unaffected = db.snapshot_id("before", Default::default())?;
    db.index_search(unaffected, true)?;
    let grant = db
        .blob(
            br#"{"purposes":["lab","read"],"version":1}"#,
            Id::blob(PUBLIC),
        )?
        .id;
    db.document(
        &Document::new(Kind::Occurrence, "revocable", "s", json!({}), vec![])?,
        grant,
    )?;
    let affected = db.snapshot_id("after", Default::default())?;
    db.index_search(affected, true)?;
    let q = request(json!({"subject":"ordinary"}))?;
    db.withdraw(grant)?;
    let page = db.search(unaffected, &q, None)?;
    assert_eq!(page.index, SearchIndex::Ready);
    assert_eq!(ids(&page.hits), [ordinary].into());
    assert!(!page.limited);
    assert_eq!(db.search(affected, &q, None)?.index, SearchIndex::Missing);
    let unrelated = db.blob(b"outside both pins", Id::blob(PUBLIC))?.id;
    db.withdraw(unrelated)?;
    assert_eq!(db.search(unaffected, &q, None)?.index, SearchIndex::Ready);
    Ok(())
}

#[test]
fn visibility_is_rechecked_after_withdrawals_without_leaking_matches_or_edges() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("policy.nao");
    let writer = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let restricted = writer
        .blob(br#"{"purposes":["analyze"],"version":1}"#, public)?
        .id;
    let valid = writer
        .blob(br#"{"purposes":["read","observe"],"version":1}"#, public)?
        .id;
    let secret = |name, grant| {
        writer.document(
            &Document::new(
                Kind::Occurrence,
                name,
                "private",
                json!({"note":"private phrase"}),
                vec![],
            )?,
            grant,
        )
    };
    let hidden = secret("withheld", restricted)?;
    let once = secret("revocable", valid)?;
    let open = record(
        &writer,
        Kind::Plan,
        "public",
        json!({}),
        vec![
            qualified_link("source", "hidden", hidden),
            qualified_link("source", "limited", once),
        ],
    )?;
    let head = writer.snapshot_id("access", Default::default())?;
    let read = Archive::open_for_read(&path)?;
    let search = |f: Value| read.search(head, &request(f)?, None);
    let text = json!({"text":{"term":"private"}});
    let link = |id| json!({"link":{"direction":"out","filter":{"id":id}}});
    for indexed in [false, true] {
        if indexed {
            let status = writer.index_search(head, false)?;
            assert_eq!(status.records, 2);
            assert!(status.limited);
        }
        let visible = search(text.clone())?;
        assert_eq!(ids(&visible.hits), [once].into());
        assert!(visible.limited);
        assert!(visible.examined <= 2);
        let empty = search(link(hidden))?;
        let absent = search(link(Id::record(b"absent")))?;
        assert!(empty.limited && empty.hits.is_empty());
        assert_eq!(
            (empty.examined, empty.limited, empty.stop),
            (absent.examined, absent.limited, absent.stop)
        );
        assert_eq!(ids(&search(link(once))?.hits), [open].into());
        let serialized = serde_json::to_string(&empty)?;
        assert!(!serialized.contains(&hidden.to_string()));
        assert!(!serialized.contains("private phrase"));
    }
    let sql = rusqlite::Connection::open(&path)?;
    let pages = || {
        sql.query_row("SELECT count(*) FROM search_pages", [], |row| {
            row.get::<_, i64>(0)
        })
    };
    assert!(pages()? > 0);
    writer.withdraw(valid)?;
    assert_eq!(pages()?, 0);
    for indexed in [false, true] {
        if indexed {
            assert_eq!(writer.index_search(head, true)?.records, 1);
        }
        let page = search(text.clone())?;
        assert!(page.hits.is_empty() && page.limited && page.examined <= 1);
        assert!(search(link(once))?.hits.is_empty());
        let mut query = request(json!({"all":[]}))?;
        query.limit = 1;
        query.budget = 1;
        let only = read.search(head, &query, None)?;
        assert_eq!(ids(&only.hits), [open].into());
        assert_eq!(only.after, None);
        assert_eq!(only.stop, None);
        assert_eq!(only.examined, 1);
        assert!(only.limited);
    }
    Ok(())
}

#[test]
fn equal_size_partial_cuts_cannot_exchange_search_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = Archive::memory()?;
    let mut ids = Vec::new();
    for name in ["shared", "visible", "one", "two"] {
        ids.push(record(&source, Kind::Plan, name, json!({}), vec![])?);
    }
    ids.sort_unstable();
    let head = source.snapshot_id("common", Default::default())?;
    let a = dir.path().join("a.nao");
    let b = dir.path().join("b.nao");
    for (path, omitted) in [(&a, ids[2]), (&b, ids[3])] {
        source.extract(
            head,
            path,
            &Selection::Except([omitted].into()),
            Default::default(),
        )?;
    }
    let first = Archive::open(&a)?;
    let second = Archive::open(&b)?;
    first.index_search(head, false)?;
    let mut query = request(json!({"all":[]}))?;
    query.limit = 1;
    let cursor = first.search(head, &query, None)?.after.unwrap();
    assert_eq!(cursor.record, ids[0]);
    second.read(head, cursor.record, "read")?;
    assert_eq!(
        second
            .search(head, &query, Some(cursor))
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::InvalidSearchCursor)
    );
    // Simulate restoring perfectly intact posting pages from the wrong
    // partial copy. The readable counts and the head are identical.
    let sql = rusqlite::Connection::open(&b)?;
    sql.execute("ATTACH DATABASE ? AS other", [a.to_str().unwrap()])?;
    sql.execute_batch(
        "INSERT INTO main.search_indexes SELECT * FROM other.search_indexes;
                       INSERT INTO main.search_pages SELECT * FROM other.search_pages;",
    )?;
    let page = second.search(head, &request(json!({"all":[]}))?, None)?;
    assert_eq!(page.index, SearchIndex::Invalid);
    assert!(page.limited);
    assert_eq!(page.hits.iter().map(|h| h.id).collect::<Vec<_>>(), ids[..3]);
    Ok(())
}

#[test]
fn exchange_omissions_point_reads_and_supplements_do_not_share_indexes_or_grants() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = Archive::memory()?;
    let secret = record(&source, Kind::Occurrence, "trefoil", json!({}), vec![])?;
    let plan = record(
        &source,
        Kind::Plan,
        "plan",
        json!({}),
        vec![link("source", secret)],
    )?;
    record(&source, Kind::Question, "follow-up", json!({}), vec![])?;
    let head = source.snapshot_id("sender", Default::default())?;
    source.index_search(head, false)?;
    let cut = dir.path().join("partial.nao");
    let points = dir.path().join("point.nao");
    source.extract(
        head,
        &cut,
        &Selection::Except([secret].into()),
        ArchiveLimits::default(),
    )?;
    source.extract(
        head,
        &points,
        &Selection::Points([secret].into()),
        Default::default(),
    )?;
    for path in [&cut, &points] {
        let sql = rusqlite::Connection::open(path)?;
        let pages: i64 = sql.query_row("SELECT count(*) FROM search_pages", [], |r| r.get(0))?;
        assert_eq!(pages, 0);
    }
    let point = Archive::open_for_read(&points)?;
    let q = request(json!({"text":{"term":"trefoil"}}))?;
    assert!(point.search(head, &q, None).is_err());
    let partial = Archive::open_for_read(&cut)?;
    let db = Archive::memory()?;
    db.merge_head(&partial, head)?;
    assert_eq!(db.index_search(head, false)?.records, 2);
    let absent = db.search(head, &q, None)?;
    assert!(absent.limited && absent.hits.is_empty() && absent.after.is_none());
    let recipient = db.snapshot_id("other", Default::default())?;
    let mut any = request(json!({"all":[]}))?;
    any.limit = 1;
    let cursor = db.search(head, &any, None)?.after.unwrap();
    let mut comparison = any.clone();
    comparison.since = Some(head);
    db.merge_points(&point, head, [secret].into(), Default::default())?;
    assert_eq!(
        db.search(head, &any, Some(cursor))
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::InvalidSearchCursor)
    );
    let visible = db.search(head, &q, None)?;
    assert_eq!(visible.index, SearchIndex::Missing);
    assert_eq!(ids(&visible.hits), [secret].into());
    assert_eq!(db.index_search(head, false)?.records, 3);
    assert!(db.search(recipient, &q, None)?.hits.is_empty());
    assert!(db.index_search(head, false)?.limited);
    for label in ["local one", "local two"] {
        record(&db, Kind::Plan, label, json!({}), vec![])?;
    }
    let compare = db.continue_snapshot("other")?;
    let comparison_cursor = db.search(compare, &comparison, None)?.after.unwrap();
    let roundtrip = dir.path().join("disclose.nao");
    db.extract(head, &roundtrip, &Selection::All, Default::default())?;
    assert!(
        Archive::open_for_read(&roundtrip)?
            .search(head, &q, None)?
            .hits
            .is_empty()
    );
    db.merge_head(&source, head)?;
    db.merge_head(&source, head)?;
    assert_eq!(
        db.search(compare, &comparison, Some(comparison_cursor))
            .unwrap_err()
            .downcast_ref(),
        Some(&SearchError::InvalidSearchCursor)
    );
    let all = db.search(head, &q, None)?;
    assert!(!all.limited);
    assert_eq!(ids(&all.hits), [secret].into());
    assert_eq!(db.index_search(head, false)?.records, 3);
    let incoming = request(json!({"link":{"direction":"in","filter":{"id":plan}}}))?;
    assert_eq!(
        ids(&db.search(head, &incoming, None)?.hits),
        [secret].into()
    );
    assert!(db.search(recipient, &q, None)?.hits.is_empty());
    Ok(())
}

#[test]
fn disjunction_and_reverse_expansion_resume_across_overlapping_frontiers() -> Result<()> {
    let db = Archive::memory()?;
    let left = record(&db, Kind::Question, "coast", json!({}), vec![])?;
    let right = record(&db, Kind::Question, "inland", json!({}), vec![])?;
    let mut plans = BTreeSet::new();
    for site in 0..15 {
        let links = match site % 3 {
            0 => vec![link("uses", left)],
            1 => vec![link("uses", right)],
            _ => vec![link("uses", left), link("uses", right)],
        };
        plans.insert(record(
            &db,
            Kind::Plan,
            "survey",
            json!({ "site": site }),
            links,
        )?);
    }
    let head = db.snapshot("sites", Default::default())?.id()?;
    db.index_search(head, false)?;
    let via = |filter: Value| json!({"link": {"direction": "out", "filter": filter}});
    let mut retried = false;
    for filter in [
        via(json!({"any": [{"id": left}, {"id": right}]})),
        json!({"any": [via(json!({"id": left})), via(json!({"id": right}))]}),
        // A branch without postings must fall back to the full inventory.
        json!({"any": [via(json!({"id": left})), {"not": {"kind": "question"}}]}),
    ] {
        let mut query = request(filter)?;
        let reference = collect(&db, head, &unindexed(&query), SearchIndex::Bypassed)?;
        assert_eq!(ids(&reference), plans);
        // Reading one owner and checking its edge and peer twice costs
        // five steps. An unfinished owner must remain resumable.
        query.budget = 4;
        let mut after = None;
        let mut hits = vec![];
        loop {
            let page = db.search(head, &query, after)?;
            hits.extend(page.hits);
            match (page.after, page.stop) {
                (Some(next), _) if after.is_none_or(|a| a.record < next.record) => {
                    after = Some(next)
                }
                (None, Some(SearchStop::Steps)) if query.budget == 4 => {
                    query.budget = 5;
                    retried = true;
                }
                (None, None) => break,
                other => panic!("search failed to advance: {other:?}"),
            }
        }
        assert_eq!(json!(hits), json!(reference));
        for budget in [5, 6, 9] {
            query.budget = budget;
            query.limit = 2;
            let indexed = collect(&db, head, &query, SearchIndex::Ready)?;
            assert_eq!(json!(indexed), json!(reference));
        }
    }
    assert!(retried);
    Ok(())
}

#[test]
fn shared_candidates_preserve_order_and_distinguish_anchors_from_other_links() -> Result<()> {
    use naome_protocol::evaluation::QuestionCoverageReason::CandidateBudget;
    let db = Archive::memory()?;
    let question = record(&db, Kind::Question, "stratigraphy", json!({}), vec![])?;
    let mut owners = BTreeMap::new();
    for i in 0..7 {
        let anchor = i % 2 == 0;
        let mut links = vec![
            qualified_link("uses", "A", question),
            qualified_link("uses", "B", question),
        ];
        if anchor {
            links.push(link("question", question));
        }
        let id = record(&db, Kind::Plan, "field survey", json!({"site":i}), links)?;
        owners.insert(id, anchor);
    }
    let snapshot = db.snapshot("survey", Default::default())?;
    let head = snapshot.id()?;
    let mut query = request(json!({"link":{"direction":"out","filter":{"id":question}}}))?;
    query.limit = 2;
    db.index_search(head, false)?;
    let expected = owners.keys().copied().collect();
    for (mode, index) in [
        (&query, SearchIndex::Ready),
        (&unindexed(&query), SearchIndex::Bypassed),
    ] {
        let hits = collect(&db, head, mode, index)?;
        assert_eq!(ids(&hits), expected);
        assert!(hits.iter().all(|hit| hit.links.len() == 1));
    }
    // A repeated edge spends only one incoming position. Even owners
    // without an anchor must be examined before they can be excluded.
    for budget in 1..=owners.len() {
        let view = db.question(head, question, budget, None)?;
        let selected = owners
            .iter()
            .take(budget)
            .filter_map(|(&id, &anchor)| anchor.then_some(id))
            .chain([question])
            .collect::<BTreeSet<_>>();
        assert!(view.records.iter().map(|r| r.id).eq(selected));
        assert_eq!(
            view.coverage_reasons.contains(&CandidateBudget),
            budget < owners.len()
        );
        assert_eq!(
            json!(view),
            json!(db.question(&snapshot, question, budget, None)?)
        );
    }
    Ok(())
}

#[test]
fn reconstructed_backlinks_do_not_widen_a_partially_admitted_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = Archive::memory()?;
    let method = record(&source, Kind::Question, "method", json!({}), vec![])?;
    let mut plans = BTreeSet::new();
    for i in 0..5 {
        plans.insert(record(
            &source,
            Kind::Plan,
            &format!("plan {i}"),
            json!({}),
            vec![link("uses", method), link("question", method)],
        )?);
    }
    let head = source.snapshot_id("data", Default::default())?;
    record(&source, Kind::Question, "later", json!({}), vec![])?;
    let child = source.continue_snapshot("data")?;
    assert_eq!(source.custody_head(child)?.parent, Some(head));
    let file = dir.path().join("partial.nao");
    source.extract(
        head,
        &file,
        &Selection::Except(plans.clone()),
        Default::default(),
    )?;
    let db = Archive::memory()?;
    db.merge_head(&Archive::open_for_read(&file)?, head)?;
    let inquiry = |budget| {
        serde_json::to_value(db.question(head, method, budget, None)?).map_err(anyhow::Error::from)
    };
    let before = [1, 3, 10].map(inquiry);
    db.merge_head(&source, child)?;
    // The full child reconstructed the parent's immutable graph. Its
    // admission still does not supply the parent's missing owners.
    assert_eq!(db.custody_head(head)?.opaque, 0);
    for (budget, prior) in [1, 3, 10].into_iter().zip(before) {
        assert_eq!(
            inquiry(budget)?,
            prior?,
            "changed question at budget {budget}"
        );
    }
    for &plan in &plans {
        assert!(db.read(head, plan, "read").is_err());
        db.read(child, plan, "read")?;
    }
    for indexed in [false, true] {
        if indexed {
            let report = db.index_search(head, false)?;
            assert!(report.limited);
            assert_eq!(report.records, 1);
        }
        let mut query = request(json!({"link":{"direction":"out","filter":{"id":method}}}))?;
        query.budget = 1;
        let page = db.search(head, &query, None)?;
        assert!(page.hits.is_empty() && page.limited);
        assert_eq!((page.stop, page.after), (None, None));
        let mut incoming = request(json!({"link":{"direction":"in","role":"uses"}}))?;
        incoming.budget = 2;
        let page = db.search(head, &incoming, None)?;
        assert!(page.hits.is_empty() && page.limited);
        assert_eq!((page.stop, page.after), (None, None));
    }
    db.merge_head(&source, head)?;
    let report = db.index_search(head, false)?;
    assert!(!report.limited);
    let query = request(json!({"link":{"direction":"out","filter":{"id":method}}}))?;
    assert_eq!(ids(&db.search(head, &query, None)?.hits), plans);
    Ok(())
}

#[test]
fn incomplete_or_damaged_postings_do_not_certify_an_empty_result() -> Result<()> {
    verify_index_fallback(|_, _| request(json!({"text":{"term":"essential"}})))
}

#[test]
fn failed_probes_discard_the_index_for_following_graph_reads() -> Result<()> {
    verify_index_fallback(|writer, id| {
        // A readable owner under its own grant needs the search projection
        // for reverse lookup. A failed text probe must abandon that root too.
        let grant = writer
            .blob(
                br#"{"purposes":["read","observe"],"version":1}"#,
                Id::blob(PUBLIC),
            )?
            .id;
        let owner = writer.document(
            &Document::new(
                Kind::Plan,
                "owner",
                "lab",
                json!({}),
                vec![link("uses", id)],
            )?,
            grant,
        )?;
        request(json!({"all": [
            {"text": {"term": "essential"}},
            {"link": {"direction": "in", "role": "uses", "filter": {"id": owner}}}
        ]}))
    })
}

fn verify_index_fallback(query: impl FnOnce(&Archive, Id) -> Result<SearchQuery>) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("faults.nao");
    let writer = Archive::open(&path)?;
    let id = record(&writer, Kind::Occurrence, "essential", json!({}), vec![])?;
    let mut query = query(&writer, id)?;
    for n in 0..55 {
        record(&writer, Kind::Plan, &format!("row{n}"), json!({}), vec![])?;
    }
    let head = writer.snapshot_id("repair", Default::default())?;
    let other = writer.snapshot_id("alternate", Default::default())?;
    let db = Archive::open_for_read(&path)?;
    writer.index_search(head, false)?;
    query.scan = true;
    let reference = db.search(head, &query, None)?;
    assert_eq!(reference.index, SearchIndex::Bypassed);
    assert_eq!(ids(&reference.hits), [id].into());
    query.scan = false;
    let indexed_page = db.search(head, &query, None)?;
    assert_eq!(indexed_page.index, SearchIndex::Ready);
    assert_eq!(indexed_page.hits, reference.hits);
    let indexed = std::fs::read(&path)?;
    for rebuild in [false, true] {
        writer.index_search(head, rebuild)?;
        assert_eq!(std::fs::read(&path)?, indexed, "unchanged index rewritten");
    }
    let sql = rusqlite::Connection::open(&path)?;
    for (damage, mode) in [
        ("DELETE FROM search_indexes", SearchIndex::Missing),
        (
            "UPDATE search_indexes SET checksum=root",
            SearchIndex::Invalid,
        ),
        ("UPDATE search_indexes SET records=0", SearchIndex::Invalid),
        (
            "DELETE FROM search_pages WHERE id IN (SELECT root FROM search_indexes)",
            SearchIndex::Invalid,
        ),
        (
            "DELETE FROM search_pages WHERE id NOT IN (SELECT root FROM search_indexes)",
            SearchIndex::Invalid,
        ),
        ("UPDATE search_pages SET data=x'00'", SearchIndex::Invalid),
    ] {
        writer.index_search(head, true)?;
        sql.execute_batch(damage)?;
        let before = std::fs::read(&path)?;
        let page = db.search(head, &query, None)?;
        assert_eq!(
            (page.index, ids(&page.hits)),
            (mode, [id].into()),
            "{damage}"
        );
        assert_eq!(page.hits, reference.hits, "{damage}");
        assert_eq!(before, std::fs::read(&path)?);
    }
    writer.index_search(head, true)?;
    sql.execute("UPDATE search_indexes SET head=?", [other])?;
    assert_eq!(db.search(other, &query, None)?.index, SearchIndex::Invalid);
    writer.index_search(other, true)?;
    assert_eq!(
        ids(&collect(&db, other, &query, SearchIndex::Ready)?),
        [id].into()
    );
    Ok(())
}

#[test]
fn corrupt_originals_abort_search_and_publication_until_repaired() -> Result<()> {
    use naome_protocol::store::ArchiveError::ArchiveReadFailed;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let db = Archive::open(&path)?;
    let grant = db
        .blob(
            br#"{"purposes":["read","lab"],"version":1}"#,
            Id::blob(PUBLIC),
        )?
        .id;
    let observation = db.document(
        &Document::new(
            Kind::Occurrence,
            "station",
            "s",
            json!({"note": "sample ".repeat(512)}),
            vec![],
        )?,
        grant,
    )?;
    let head = db.snapshot_id("fieldwork", Default::default())?;
    let query = request(json!({"subject":"station"}))?;
    let sql = rusqlite::Connection::open(&path)?;
    for original in [observation, grant] {
        let bytes = db.resolve(head, original, "read")?;
        sql.execute("UPDATE objects SET data=x'00' WHERE id=?", [original])?;
        let before = std::fs::read(&path)?;
        for error in [
            db.search(head, &query, None).unwrap_err(),
            db.index_search(head, false).unwrap_err(),
        ] {
            assert_eq!(error.downcast_ref(), Some(&ArchiveReadFailed));
        }
        #[cfg(feature = "cli")]
        {
            let cli = cli::Cli(&path, dir.path());
            for output in [
                cli.stdin(&["search", "-"], &serde_json::to_vec(&query)?)?,
                cli.invoke(&["index", "--head", "@"])?,
            ] {
                let issue = cli::failure(&output)?;
                assert_eq!(issue["code"], "archive_read_failed");
                assert_eq!(issue["next_action"], "verify_source_archive");
                assert!(!issue.to_string().contains(&original.to_string()));
            }
        }
        assert_eq!(before, std::fs::read(&path)?);
        sql.execute(
            "UPDATE objects SET data=?,unpacked=NULL WHERE id=?",
            rusqlite::params![bytes, original],
        )?;
        db.index_search(head, false)?;
        assert_eq!(
            ids(&db.search(head, &query, None)?.hits),
            [observation].into()
        );
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[path = "support/cli.rs"]
pub mod cli;

#[cfg(feature = "cli")]
#[test]
fn cli_rejects_the_pre_index_layout_without_adopting_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("previous.nao");
    let old = rusqlite::Connection::open(&path)?;
    old.pragma_update(None, "application_id", u32::from_be_bytes(*b"NAOM"))?;
    let (layout, _) = include_str!("../src/store/schema.sql")
        .split_once("CREATE TABLE search_pages")
        .unwrap();
    old.execute_batch(layout)?;
    for data in [PUBLIC, naome_protocol::profile::PROFILE] {
        old.execute(
            "INSERT INTO objects(id,access,data) VALUES(?,?,?)",
            rusqlite::params![Id::blob(data), Id::blob(PUBLIC), data],
        )?;
    }
    drop(old);
    let before = std::fs::read(&path)?;
    let cli = cli::Cli(&path, dir.path());
    let query = br#"{"filter":{"all":[]}}"#;
    let error = cli::failure(&cli.stdin(&["search", "-"], query)?)?;
    assert_eq!(error["code"], "unsupported_archive_schema");
    assert_eq!(before, std::fs::read(&path)?);
    cli.reject(&["index", "--rebuild"], "unsupported_archive_schema")?;
    assert_eq!(before, std::fs::read(&path)?);
    let destination = dir.path().join("receiver.nao");
    let receiver = cli::Cli(&destination, dir.path());
    let pin = Archive::open(&destination)?
        .snapshot_id("receiver", Default::default())?
        .to_string();
    let unchanged = std::fs::read(&destination)?;
    cli.reject(&["open", &pin], "unsupported_archive_schema")?;
    for _ in 0..2 {
        let error = receiver.reject(
            &["merge", "--source", "previous.nao", &pin],
            "unsupported_archive_schema",
        )?;
        assert_eq!(error["effect"], "none");
        assert_eq!(before, std::fs::read(&path)?);
        assert_eq!(unchanged, std::fs::read(&destination)?);
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_reports_scans_index_and_navigation_with_typed_failures() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent.nao");
    let db = Archive::open(&path)?;
    let first = record(&db, Kind::Question, "sensor", json!({}), vec![])?;
    let before = db.snapshot_id("test", Default::default())?;
    let second = record(
        &db,
        Kind::Plan,
        "sensor",
        json!({}),
        vec![link("question", first)],
    )?;
    let head = db.snapshot_id("test", [before].into())?;
    let cli = cli::Cli(&path, dir.path());
    let pin = head.to_string();
    let prefix = &pin[4..14];
    let search = |args: &[&str], query: Value| {
        cli.stdin(
            &[&["search", "-"][..], args].concat(),
            &serde_json::to_vec(&query)?,
        )
    };
    let indexed = cli.report(&["index", "--head", prefix])?;
    assert_eq!(indexed["effect"], "indexed");
    let query = json!({"filter":{"text":{"term":"sensor"}},"limit":1});
    let saved = std::fs::read(&path)?;
    let page = cli::report(&search(&[], query.clone())?)?;
    assert_eq!(page["status"], "partial");
    assert_eq!(page["next_action"], "continue_scan");
    assert_eq!(page["data"]["head"], pin);
    let local_page = cli::report(&cli::pipe(
        cli.local().args(["search", "-"]),
        &serde_json::to_vec(&query)?,
    )?)?;
    let head_ref = local_page["data"]["head"].as_str().unwrap();
    assert_eq!(head_ref, &pin[4..16]);
    assert!(local_page["data"].get("head_reference").is_none());
    assert_eq!(page["resume"], local_page["resume"]);
    assert!(local_page["data"]["after"].is_null());
    let after = page["resume"]["value"].as_str().unwrap();
    let inventory = |args: &[&str], filter: Value| {
        cli.stdin(
            &[&["search", "--inventory", "1", "--filter", "-"][..], args].concat(),
            &serde_json::to_vec(&filter)?,
        )
    };
    let local = cli::data(&inventory(&[], query["filter"].clone())?)?;
    assert_eq!(local["ids"][0], page["data"]["hits"][0]["id"]);
    let record = local["after"].as_str().unwrap();
    // The cursor family is checked before stdin. A pipe writer can race
    // the early exit and lose the diagnostic this test needs to verify.
    let mismatched = |args: &[&str]| -> Result<()> {
        let error = cli.reject(args, "invalid_search_cursor")?;
        assert_eq!(error["effect"], "none");
        assert_eq!(error["next_action"], "restart_record_scan");
        Ok(())
    };
    mismatched(&["search", "-", "--after", record])?;
    mismatched(&[
        "search",
        "--inventory",
        "1",
        "--filter",
        "-",
        "--after",
        after,
    ])?;
    let hidden_link = json!({"any":[{"all":[]},{"not":{"link":{"direction":"out"}}}]});
    assert_eq!(
        cli::failure(&inventory(&[], hidden_link)?)?["code"],
        "invalid_search"
    );
    for extra in ["--scan", "--since", "--filter"] {
        let args = match extra {
            "--scan" => vec!["search", "--inventory", "2", extra],
            "--since" => vec!["search", "--inventory", "2", extra, "@"],
            _ => vec!["search", "-", "--filter", "unused"],
        };
        cli.reject(&args, "invalid_arguments")?;
    }
    cli.reject(&["discover", &pin], "invalid_arguments")?;
    let scanned = cli::data(&search(&["--scan"], query.clone())?)?;
    assert_eq!(scanned["index"], "bypassed");
    assert_eq!(scanned["hits"], page["data"]["hits"]);
    assert_eq!(scanned["after"], after);
    let last = cli::report(&search(&["--after", after], query)?)?;
    assert_eq!(last["status"], "complete");
    assert_ne!(page["data"]["hits"][0]["id"], last["data"]["hits"][0]["id"]);
    let bad = cli::failure(&search(&["--after", after], json!({"filter":{"all":[]}}))?)?;
    assert_eq!(bad["code"], "invalid_search_cursor");
    assert_eq!(bad["next_action"], "restart_record_scan");
    let delta = cli::data(&search(
        &["--since", &before.to_string()[4..14]],
        json!({"filter":{"all":[]}}),
    )?)?;
    assert_eq!(delta["since"], before.to_string());
    let hit = &delta["hits"][0];
    assert_eq!(hit["id"], second.to_string());
    let compact = db
        .references(Some(head), "read")
        .compact("SearchHit", hit)?;
    let short = compact["id"].as_str().unwrap();
    assert_eq!(short, &second.to_string()[4..16]);
    assert_eq!(cli.run(&["show", head_ref, short])?["subject"], "sensor");
    cli.run(&["explain", prefix, short])?;
    for (q, code) in [
        (json!({"filter":{"kind":"plan"},"budget":0}), "search_limit"),
        (json!({"filter":{"text":{"term":"x y"}}}), "invalid_search"),
        (
            json!({"filter":{"kind":"plan"},"unexpected":1}),
            "invalid_json",
        ),
    ] {
        assert_eq!(cli::failure(&search(&[], q)?)?["code"], code);
    }
    let stopped = cli::report(&search(&[], json!({"filter":{"all":[]},"byte_limit":1}))?)?;
    assert_eq!(stopped["next_action"], "increase_byte_budget");
    assert!(stopped.get("resume").is_none());
    assert_eq!(saved, std::fs::read(&path)?);
    Ok(())
}

#[path = "search/scale.rs"]
mod scale;

#[test]
fn descendants_keep_their_own_withdrawal_checks_after_retiring_the_base() -> Result<()> {
    for consolidate in [false, true] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shared.nao");
        let db = Archive::open(&path)?;
        let payload = db.blob(b"original evidence", Id::blob(PUBLIC))?.id;
        let unrelated = db.blob(b"no edges", Id::blob(PUBLIC))?.id;
        record(
            &db,
            Kind::Occurrence,
            "original",
            json!({}),
            vec![link("sample", payload)],
        )?;
        let base = db.snapshot_id("linear", Default::default())?;
        assert!(!db.index_search(base, true)?.limited);
        let mut previous = base;
        let mut heads = vec![];
        for n in 0..4 {
            record(&db, Kind::Claim, "child", json!({"n":n}), vec![])?;
            let child = db.continue_snapshot("linear")?;
            assert_eq!(db.index_search(child, false)?.base, Some(previous));
            heads.push(child);
            previous = child;
        }
        let query = request(json!({"subject":"original"}))?;
        let sql = rusqlite::Connection::open(&path)?;
        let watches = || {
            sql.query_row(
                "SELECT count(*) FROM search_dependencies WHERE object=?",
                [payload],
                |r| r.get::<_, i64>(0),
            )
        };
        assert_eq!(watches()?, 1);
        db.drop_search_index(base)?;
        db.drop_search_index(heads.remove(1))?;
        if consolidate {
            db.index_search(previous, true)?;
            assert_eq!(watches()?, 2);
        }
        db.withdraw(unrelated)?;
        for &head in &heads {
            let page = db.search(head, &query, None)?;
            assert_eq!(page.index, SearchIndex::Ready);
            assert_eq!(page.hits.len(), 1);
        }
        db.withdraw(payload)?;
        for head in heads {
            let page = db.search(head, &query, None)?;
            assert_eq!(page.index, SearchIndex::Missing);
            assert_eq!(page.hits, db.search(head, &unindexed(&query), None)?.hits);
            assert!(db.resolve(head, payload, "read").is_err());
        }
        assert_eq!(watches()?, 0);
        for table in [
            "search_pages",
            "search_page_edges",
            "search_owners",
            "search_dependencies",
            "search_retired",
        ] {
            let left = sql.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })?;
            assert_eq!(left, 0, "{table}");
        }
    }
    Ok(())
}
