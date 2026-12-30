//! NAOME_SEARCH_SIZE=8192 cargo test --locked --release --test search scale::measure -- --ignored --nocapture
//! Set NAOME_SEARCH_SCAN_ROUNDS to time the same predicates before indexing.
//! Fresh opens and warm calls are application-level measurements. The OS may cache files.
//! Report the total serialized API pages separately, outside the timed interval.
#[path = "series.rs"]
mod series;

use super::*;
use naome_protocol::store::custody::MEMBERS;
use series::{PROFILES, append};
use std::{path::Path, time::Instant};

fn parameter(key: &str, fallback: usize) -> Result<usize> {
    Ok(std::env::var(key)
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(fallback))
}

struct Case {
    name: &'static str,
    query: SearchQuery,
    expected: Vec<Id>,
}

// Decode every research document once through the public API. The reference
// predicates below have no dependency on the search evaluator or its postings.
fn reference(db: &Archive, head: Id, methods: &[Id]) -> Result<Vec<Case>> {
    let snapshot = db.head(head)?;
    let uses = |id: Id| json!({"link":{"direction":"out","role":"uses","filter":{"id":id}}});
    let queries = [
        ("subject", json!({"subject":"trial 19"})),
        ("term", json!({"text":{"term":"specimen000019"}})),
        ("phrase", json!({"text":{"phrase":"red channel"}})),
        ("prefix", json!({"text":{"prefix":"specimen00000"}})),
        (
            "numeric-equality",
            json!({"field":{"path":["measurements",0,"ms"],"test":{"eq":19}}}),
        ),
        (
            "range",
            json!({"field":{"path":["measurements",0,"ms"],"test":{"range":{"min":16,"max":19}}}}),
        ),
        ("pair", json!({"all":[uses(methods[3]),uses(methods[65])]})),
        ("absent", json!({"all":[uses(methods[3]),uses(methods[4])]})),
    ];
    let mut cases = Vec::new();
    for (name, filter) in queries {
        let mut query = request(filter)?;
        query.budget = MAX_STEPS;
        query.limit = MAX_HITS;
        cases.push(Case {
            name,
            query,
            expected: Vec::new(),
        });
    }
    for &id in snapshot.objects.iter().filter(|id| id.is_record()) {
        let doc = db.read(&snapshot, id, "read")?;
        if doc.kind != Kind::Occurrence {
            continue;
        }
        let text = doc.fields["signal"].as_str().unwrap();
        let ms = doc.fields["measurements"][0]["ms"].as_u64().unwrap();
        let has = |target| {
            doc.inputs
                .iter()
                .any(|e| e.role == "uses" && e.target == target)
        };
        let answers = [
            doc.subject == "trial 19",
            text.split_whitespace().any(|s| s == "specimen000019"),
            text.contains("red channel"),
            text.split_whitespace()
                .any(|s| s.starts_with("specimen00000")),
            ms == 19,
            (16..=19).contains(&ms),
            has(methods[3]) && has(methods[65]),
            has(methods[3]) && has(methods[4]),
        ];
        for (case, yes) in cases.iter_mut().zip(answers) {
            if yes {
                case.expected.push(id);
            }
        }
    }
    Ok(cases)
}

fn search_all(
    db: &Archive,
    head: Id,
    case: &Case,
    status: SearchIndex,
    mut bytes: Option<&mut usize>,
) -> Result<(usize, usize)> {
    let mut cursor = None;
    let (mut examined, mut calls) = (0, 0);
    let mut result = Vec::new();
    loop {
        let page = db.search(head, &case.query, cursor)?;
        assert_eq!(page.index, status);
        assert!(!page.limited);
        if let Some(size) = bytes.as_deref_mut() {
            *size += serde_json::to_vec(&page)?.len();
        }
        examined += page.examined;
        calls += 1;
        result.extend(page.hits.into_iter().map(|h| h.id));
        cursor = page.after;
        if cursor.is_none() {
            assert!(page.stop.is_none());
            break;
        }
    }
    assert_eq!(result, case.expected, "{}", case.name);
    Ok((examined, calls))
}

fn verify(
    path: &Path,
    db: &Archive,
    head: Id,
    cases: &[Case],
    index: SearchIndex,
    rounds: usize,
) -> Result<()> {
    for case in cases {
        let mut bytes = 0;
        let (examined, calls) = search_all(db, head, case, index, Some(&mut bytes))?;
        println!(
            "{}",
            json!({"query":case.name,"index":index,"hits":case.expected.len(),"examined":examined,"calls":calls,"api_bytes":bytes})
        );
        if rounds != 0 {
            let name = match index {
                SearchIndex::Missing => format!("scan-{}", case.name),
                _ => case.name.to_owned(),
            };
            sample(path, &name, rounds, |db| {
                search_all(db, head, case, index, None)
            })?;
        }
    }
    Ok(())
}

fn sample(
    path: &Path,
    name: &str,
    rounds: usize,
    run: impl Fn(&Archive) -> Result<(usize, usize)>,
) -> Result<()> {
    for fresh in [true, false] {
        let warm = Archive::open_for_read(path)?;
        let expected = run(&warm)?;
        let mut samples = Vec::new();
        for _ in 0..rounds {
            let start = Instant::now();
            let found = if fresh {
                run(&Archive::open_for_read(path)?)?
            } else {
                run(&warm)?
            };
            samples.push(start.elapsed().as_micros());
            assert_eq!(found, expected);
        }
        samples.sort_unstable();
        let percentile = |p: usize| samples[(rounds * p).div_ceil(100) - 1];
        println!(
            "{}",
            json!({"case":name,"fresh_open":fresh,"n":rounds,"p50_us":percentile(50),
            "p95_us":percentile(95),"examined":expected.0,"calls":expected.1})
        );
    }
    Ok(())
}

#[test]
#[ignore = "explicit public API performance and correctness measurement"]
fn measure() -> Result<()> {
    let size = parameter("NAOME_SEARCH_SIZE", 8192)?;
    let rounds = parameter("NAOME_SEARCH_ROUNDS", 20)?;
    assert!((1024..=131072).contains(&size) && size.is_multiple_of(MEMBERS));
    assert!(rounds > 0);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("series.nao");
    let bytes = || std::fs::metadata(&path).unwrap().len();
    let mut methods = Vec::new();
    let db = Archive::open(&path)?;
    let head = append(&db, None, &mut methods, 0..size)?;
    assert_eq!(methods.len(), PROFILES);
    println!("{}", json!({"records":size,"head":head,"bytes":bytes()}));
    let cases = reference(&db, head, &methods)?;
    verify(
        &path,
        &db,
        head,
        &cases,
        SearchIndex::Missing,
        parameter("NAOME_SEARCH_SCAN_ROUNDS", 0)?,
    )?;
    sample(&path, "inventory", rounds, |db| {
        let page = db.search_records(
            head,
            &Filter::Subject("trial 19".into()),
            "read",
            size,
            None,
        )?;
        assert!(page.after.is_none() && page.excluded == 0);
        assert_eq!(page.ids, cases[0].expected);
        Ok((page.examined, 1))
    })?;
    let initial = bytes();
    let start = Instant::now();
    let built = db.index_search(head, false)?;
    let us = start.elapsed().as_micros();
    assert_eq!(built.records, size);
    assert!(!built.limited);
    println!(
        "{}",
        json!({"build_us":us,"added_bytes":bytes()-initial,"records":built.indexed})
    );
    verify(&path, &db, head, &cases, SearchIndex::Ready, rounds)?;
    let next = append(&db, Some(head), &mut methods, size..size + MEMBERS)?;
    let pre = bytes();
    let start = Instant::now();
    let extended = db.index_search(next, false)?;
    let us = start.elapsed().as_micros();
    assert_eq!(extended.base, Some(head));
    assert_eq!(
        (extended.records, extended.indexed),
        (size + MEMBERS, MEMBERS)
    );
    println!(
        "{}",
        json!({"extend_us":us,"added_bytes":bytes()-pre,"records":extended.indexed})
    );
    let query = request(json!({"subject":format!("trial {}",size-PROFILES)}))?;
    assert_eq!(db.search(next, &query, None)?.hits.len(), 1);
    assert!(db.search(head, &query, None)?.hits.is_empty());
    let mut changes = request(json!({"all":[]}))?;
    changes.since = Some(head);
    changes.limit = MEMBERS;
    sample(&path, "changes", rounds, |db| {
        let changed = db.search(next, &changes, None)?;
        assert_eq!(changed.hits.len(), MEMBERS);
        assert!(changed.stop.is_none() && !changed.limited);
        assert_eq!(changed.examined, MEMBERS);
        Ok((changed.examined, 1))
    })?;
    Ok(())
}
