#![cfg(feature = "semantic-search")]

use anyhow::{Result, ensure};
use naome_protocol::{
    profile::{Document, Kind, PUBLIC},
    search::{EmbeddingGemma, SearchInput, SearchMode, SearchOptions},
    store::Archive,
    wire::Id,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
struct Case {
    language: String,
    topic: String,
    passage: String,
    same: String,
    cross: String,
    cross_topic: String,
}

#[derive(Default)]
struct Score {
    found: usize,
    ndcg: f64,
}

impl Score {
    fn add(&mut self, rank: Option<usize>) {
        if let Some(rank) = rank {
            self.found += 1;
            self.ndcg += 1.0 / (rank as f64 + 1.0).log2();
        }
    }

    fn require_bounded_quality(
        &self,
        full: &Self,
        count: usize,
        minimum_percent: usize,
    ) -> Result<()> {
        ensure!(
            self.found * 100 >= minimum_percent * count,
            "bounded Recall@10 below {minimum_percent}%: {}/{}",
            self.found,
            count
        );
        ensure!(
            (full.found.saturating_sub(self.found)) * 10 <= count,
            "bounded Recall@10 lost over ten percentage points against full search"
        );
        ensure!(
            full.ndcg - self.ndcg <= 0.10 * count as f64,
            "bounded nDCG@10 lost over 0.10 against full search"
        );
        Ok(())
    }
}

fn p95(times: &mut [Duration]) -> Duration {
    times.sort_unstable();
    times[(times.len() * 95).div_ceil(100).saturating_sub(1)]
}

#[test]
#[ignore = "requires local EmbeddingGemma 2 weights and Python inference dependencies"]
fn archive_retrieval_in_both_language_directions() -> Result<()> {
    let cases: Vec<Case> = include_str!("fixtures/search-multilingual.jsonl")
        .lines()
        .map(serde_json::from_str)
        .collect::<serde_json::Result<_>>()?;
    let directory =
        PathBuf::from(std::env::var_os("NAOME_SEARCH_MODEL").expect("NAOME_SEARCH_MODEL"));
    let python =
        PathBuf::from(std::env::var_os("NAOME_SEARCH_PYTHON").unwrap_or_else(|| "python3".into()));
    let start = Instant::now();
    let mut model = EmbeddingGemma::open(&directory, &python)?;
    let model_open = start.elapsed();
    let archive = Archive::memory()?;
    let mut sources = BTreeMap::new();
    for case in &cases {
        let id = archive.capture(case.passage.as_bytes(), "text/plain", 128, Id::blob(PUBLIC))?;
        sources.insert(&case.topic, (&case.language, id));
    }
    for (subject, text) in [
        (
            "Fishing fleet statistics",
            "A fleet of twenty recreational craft sailed on weekends.",
        ),
        (
            "Road traffic estimates",
            "The team recorded the number of cars per hour near the bridge, with no particle measurement.",
        ),
        (
            "Küstenwetter",
            "Am Morgen wurde Regen gemeldet. Die ungeschützte Fläche wurde für Bodenproben gesperrt.",
        ),
        (
            "陶器の模様",
            "考古学者は形や模様だけを分類した。焼成条件は分かっていない。",
        ),
        (
            "Calibración de una cámara",
            "Se ajustó una cámara de laboratorio con una cuadrícula. No se utilizó ningún avión.",
        ),
    ] {
        let document = Document::new(
            Kind::Claim,
            subject,
            "distractor",
            json!({"text": text}),
            vec![],
        )?;
        archive.document(&document, Id::blob(PUBLIC))?;
    }
    let snapshot = archive.snapshot("multilingual search trial", Default::default())?;
    let hybrid = SearchOptions {
        mode: SearchMode::Hybrid,
        ..Default::default()
    };
    let start = Instant::now();
    let warmup = archive.find(&snapshot, &cases[0].same, hybrid, Some(&mut model))?;
    let cold_index = start.elapsed();
    ensure!(
        warmup.ranking().unwrap().index_complete
            && warmup.ranking().unwrap().semantic_index_complete == Some(true)
    );
    let mut results = [
        [Score::default(), Score::default()],
        [Score::default(), Score::default()],
        [Score::default(), Score::default()],
    ];
    let mut times = [Vec::new(), Vec::new(), Vec::new()];
    let mut bounded_scores = [Score::default(), Score::default()];
    let mut bounded_comparisons = 0;
    let mut coverage: BTreeMap<&String, [bool; 3]> = cases
        .iter()
        .map(|case| (&case.language, [false; 3]))
        .collect();
    for case in &cases {
        for (set, query, topic) in [
            (0, &case.same, &case.topic),
            (1, &case.cross, &case.cross_topic),
        ] {
            let &(source_language, expected) = sources.get(topic).expect("known topic");
            let mut ranks = [None; 3];
            for (i, mode) in [
                SearchMode::Lexical,
                SearchMode::Semantic,
                SearchMode::Hybrid,
            ]
            .into_iter()
            .enumerate()
            {
                let start = Instant::now();
                let report = archive.find(
                    &snapshot,
                    query,
                    SearchOptions { mode, ..hybrid },
                    Some(&mut model),
                )?;
                times[i].push(start.elapsed());
                let rank = report
                    .hits
                    .iter()
                    .position(|hit| hit.id == expected)
                    .map(|rank| rank + 1);
                results[i][set].add(rank);
                ranks[i] = rank;
            }
            let limited = archive.search_prepared(
                &snapshot,
                naome_protocol::search::SearchInput::Text(query),
                SearchOptions {
                    vector_budget: 16,
                    ..hybrid
                },
                Some(&mut model),
            )?;
            bounded_comparisons += limited.ranking().unwrap().vector_products;
            ensure!(
                limited.ranking().unwrap().vector_budget_exhausted
                    && limited.ranking().unwrap().vector_products <= 16 * 768
            );
            bounded_scores[set].add(
                limited
                    .hits
                    .iter()
                    .position(|hit| hit.id == expected)
                    .map(|rank| rank + 1),
            );
            if set == 0 {
                coverage.get_mut(&case.language).unwrap()[0] =
                    ranks[2].is_some_and(|rank| rank <= 3);
            } else {
                let passed = ranks[2].is_some_and(|rank| rank <= 3);
                coverage.get_mut(&case.language).unwrap()[1] = passed;
                coverage.get_mut(source_language).unwrap()[2] = passed;
            }
            println!(
                "{} -> {} {} {ranks:?}",
                case.language, source_language, topic
            );
        }
    }
    for (bounded, full) in bounded_scores.iter().zip(&results[2]) {
        bounded.require_bounded_quality(full, cases.len(), 90)?;
    }
    let supported = coverage
        .values()
        .filter(|checks| checks.iter().all(|&passed| passed))
        .count();
    println!(
        "model {:?}; open {model_open:?}; cold index + first query {cold_index:?}",
        warmup.ranking().unwrap().model
    );
    let count = cases.len() as f64;
    for (i, (scores, times)) in results.iter().zip(&mut times).enumerate() {
        println!(
            "mode {i} (lexical/semantic/hybrid), warm p95 {:?}",
            p95(times)
        );
        for (set, score) in scores.iter().enumerate() {
            println!(
                "set {set} (same/cross) Recall@10 {:.3} nDCG@10 {:.3}",
                score.found as f64 / count,
                score.ndcg / count
            );
        }
    }
    println!("Projected comparison budget {bounded_comparisons} multiply-adds");
    for (set, score) in bounded_scores.iter().enumerate() {
        println!(
            "bounded set {set} Recall@10 {:.3} nDCG@10 {:.3}",
            score.found as f64 / count,
            score.ndcg / count
        );
    }
    println!(
        "Top-three in all three roles: {supported}/{} languages",
        cases.len()
    );
    println!(
        "misses: {:?}",
        coverage
            .iter()
            .filter(|(_, checks)| checks.iter().any(|&passed| !passed))
            .collect::<Vec<_>>()
    );
    let negatives = [
        "marzipan ukulele chords",
        "qui a gagné la finale du championnat de football",
        "电影票退订政策是什么",
        "طريقة خبز كعكة الشوكولاتة",
        "क्या किराए पर कार मिलती है",
        "правила игры в шахматы",
        "wie kann ich meinen Reisepass verlängern?",
    ];
    let mut empty = 0;
    for query in negatives {
        let report = archive.find(&snapshot, query, hybrid, Some(&mut model))?;
        empty += usize::from(report.hits.is_empty());
        println!(
            "unmatched query: {query}, {} hits, first {:?}",
            report.hits.len(),
            report.hits.first().map(|hit| (
                &hit.snippet,
                hit.semantic_similarity,
                hit.lexical_rank
            ))
        );
    }
    println!(
        "Empty results for {empty}/{} unmatched queries",
        negatives.len()
    );
    ensure!(
        empty >= 5,
        "unmatched queries should generally return an empty result"
    );
    ensure!(
        results[2][1].ndcg > results[0][1].ndcg,
        "hybrid must improve cross-language relevance"
    );
    ensure!(
        supported * 10 >= cases.len() * 9,
        "hybrid must cover 90% of the trial language set"
    );
    confusable_measurements(&mut model)
}

fn confusable_measurements(model: &mut EmbeddingGemma) -> Result<()> {
    // Both the instrument and the operating condition distinguish the relevant record.
    let instruments = [
        (
            "the vibration frequency of the turbine",
            "how fast the turbine oscillated",
        ),
        (
            "the electrical resistance of the copper coil",
            "opposition to current through the copper winding",
        ),
        (
            "the surface temperature of the steel panel",
            "how hot the metal plate became",
        ),
        (
            "the optical transmission of the glass lens",
            "how much light passed through the lens",
        ),
        (
            "the rotational speed of the flywheel",
            "how quickly the wheel revolved",
        ),
        (
            "the bending displacement of the aluminium beam",
            "how far the metal beam deflected",
        ),
        (
            "the hydraulic pressure in the pump",
            "fluid pressure at the pump",
        ),
        (
            "the acoustic intensity of the fan",
            "the loudness of the ventilation fan",
        ),
    ];
    let conditions = [
        ("during startup", "as the equipment was switched on"),
        (
            "following emergency shutdown",
            "just after an emergency stop",
        ),
        (
            "under maximum rated load",
            "while carrying its heaviest permitted load",
        ),
        ("in the unloaded state", "without an applied load"),
        ("after overnight cooling", "after cooling all night"),
        (
            "after a one-hour warmup",
            "once the system had warmed for sixty minutes",
        ),
        (
            "during scheduled maintenance",
            "while technicians serviced the machine",
        ),
        (
            "at the end of a durability test",
            "after the endurance trial finished",
        ),
    ];
    let archive = Archive::memory()?;
    let mut queries = Vec::new();
    for (measurement, paraphrase) in instruments {
        for (condition, context) in conditions {
            let text = format!("Engineers recorded {measurement} {condition}.");
            let record = Document::new(
                Kind::Claim,
                "Measurement",
                "Bench trial",
                json!({"text":text}),
                vec![],
            )?;
            let id = archive.document(&record, Id::blob(PUBLIC))?;
            queries.push((
                id,
                format!("Which reading describes {paraphrase} {context}?"),
            ));
        }
    }
    let head = archive.snapshot("confusable measurement reports", Default::default())?;
    let prepared = archive.prepare_search(&head, 4096, Some(model))?;
    ensure!(prepared.index_complete && prepared.semantic_index_complete == Some(true));
    let mut reference = Score::default();
    let mut bounded = Score::default();
    for (id, question) in &queries {
        for (budget, score) in [(50_000, &mut reference), (16, &mut bounded)] {
            let report = archive.search_prepared(
                &head,
                SearchInput::Text(question),
                SearchOptions {
                    mode: SearchMode::Hybrid,
                    vector_budget: budget,
                    ..Default::default()
                },
                Some(model),
            )?;
            ensure!(report.ranking().unwrap().vector_budget_exhausted == (budget == 16));
            ensure!(report.ranking().unwrap().vector_products <= budget * 768);
            score.add(
                report
                    .hits
                    .iter()
                    .position(|hit| hit.id == *id)
                    .map(|i| i + 1),
            );
        }
    }
    println!(
        "Confusable measurements: full {}/{}, bounded {}/{}, nDCG@10 {:.3}/{:.3}",
        reference.found,
        queries.len(),
        bounded.found,
        queries.len(),
        reference.ndcg / queries.len() as f64,
        bounded.ndcg / queries.len() as f64
    );
    bounded.require_bounded_quality(&reference, queries.len(), 75)
}
