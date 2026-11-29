use crate::{
    evaluation::{Query, ReadInventory, assess_with_inventory},
    store::{Archive, Bundle, Snapshot},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
pub struct Case {
    pub packet: String,
    pub query: Query,
}
pub type Cases = BTreeMap<String, Case>;
pub type Answers = BTreeMap<String, String>;
pub fn save_json(path: &Path, data: &impl Serialize) -> Result<()> {
    let file = File::create_new(path)?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer(&mut writer, data)?;
    writer.flush()?;
    Ok(())
}
/// Keep the existing flat case IDs so older consumers can read the same packets.
pub(crate) fn save_family_cases(
    path: &Path,
    families: impl IntoIterator<Item = (&'static str, Cases)>,
) -> Result<()> {
    #[derive(Serialize)]
    struct FamilyCase {
        family: &'static str,
        #[serde(flatten)]
        case: Case,
    }
    let mut cases = BTreeMap::new();
    for (family, group) in families {
        for (id, case) in group {
            ensure!(
                cases.insert(id, FamilyCase { family, case }).is_none(),
                "duplicate case ID across families"
            );
        }
    }
    save_json(path, &cases)
}
pub fn add_cases(
    dir: &Path,
    name: &str,
    archive: &Archive,
    view: &Snapshot,
    queries: &[Query],
    expected: [&str; 4],
    output: (&mut Cases, &mut Answers),
) -> Result<()> {
    ensure!(queries.len() == expected.len(), "wrong fixture size");
    let suffixes = ["score-above", "score-within", "above", "within"];
    let entries = suffixes
        .into_iter()
        .zip(queries)
        .zip(expected)
        .map(|((suffix, query), want)| (suffix, query, want));
    add_packet(dir, name, archive, view, entries, output)
}

pub(crate) fn add_packet<'a>(
    dir: &Path,
    name: &str,
    archive: &Archive,
    view: &Snapshot,
    queries: impl IntoIterator<Item = (&'a str, &'a Query, &'a str)>,
    (cases, answers): (&mut Cases, &mut Answers),
) -> Result<()> {
    let packet = format!("{name}.json");
    save_json(&dir.join(&packet), &archive.export(view, "read")?)?;
    for (suffix, query, want) in queries {
        let key = format!("{name}/{suffix}");
        answers.insert(key.clone(), want.into());
        cases.insert(
            key,
            Case {
                packet: packet.clone(),
                query: query.clone(),
            },
        );
    }
    Ok(())
}
pub fn run(dir: &Path, cases: &Cases) -> Result<Answers> {
    let mut answers = Answers::new();
    let mut packets: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for (key, case) in cases {
        packets
            .entry(&case.packet)
            .or_default()
            .push((key, &case.query));
    }
    for (name, queries) in packets {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
                && !name.starts_with('.'),
            "invalid packet name"
        );
        let bundle = Bundle::read(File::open(dir.join(name))?)?;
        let mut archive = Archive::memory()?;
        archive.import(&bundle)?;
        // All queries for this packet read the same isolated archive and snapshot.
        let mut inventory = ReadInventory::default();
        for (key, query) in queries {
            let r =
                assess_with_inventory(&archive, &bundle.snapshot, query, &mut inventory)?.receipt;
            let value = if let Some(standing) = r.result {
                serde_json::to_value(standing)?
                    .as_str()
                    .context("standing")?
                    .to_owned()
            } else if !r.horizon_complete {
                "unknown".into()
            } else {
                let scores: BTreeSet<_> = r
                    .branches
                    .iter()
                    .filter_map(|b| b["score"].as_str())
                    .collect();
                if scores.is_empty() {
                    "unknown".into()
                } else {
                    scores.into_iter().collect::<Vec<_>>().join("+")
                }
            };
            answers.insert(key.clone(), value);
        }
    }
    Ok(answers)
}
#[derive(Default, Serialize)]
pub struct Grade {
    pub total: usize,
    pub correct: usize,
    pub incorrect_acceptance: usize,
    pub incorrect_rejection: usize,
    pub incorrect_abstention: usize,
    pub other_disagreements: BTreeSet<String>,
    pub differences: BTreeMap<String, (String, String)>,
}
pub fn grade(answer_key: &Answers, submitted: &Answers) -> Result<Grade> {
    ensure!(
        !answer_key.is_empty() && answer_key.keys().eq(submitted.keys()),
        "case inventory mismatch"
    );
    let mut g = Grade {
        total: answer_key.len(),
        ..Grade::default()
    };
    let vocabulary = [
        "pass",
        "fail",
        "fail+pass",
        "supported",
        "refuted",
        "contested",
        "unresolved",
        "unknown",
    ];
    for (id, want) in answer_key {
        let got = &submitted[id];
        ensure!(
            vocabulary.contains(&want.as_str()) && vocabulary.contains(&got.as_str()),
            "unknown outcome"
        );
        if got == want {
            g.correct += 1;
            continue;
        }
        match got.as_str() {
            "pass" | "supported" => g.incorrect_acceptance += 1,
            "fail" | "refuted" => g.incorrect_rejection += 1,
            "unknown" | "unresolved" => g.incorrect_abstention += 1,
            _ => {
                g.other_disagreements.insert(id.clone());
            }
        }
        g.differences
            .insert(id.clone(), (want.clone(), got.clone()));
    }
    Ok(g)
}

#[derive(Default, Serialize)]
pub(crate) struct FamilyScore {
    total: usize,
    correct: usize,
}

#[derive(Deserialize)]
pub(crate) struct Classification {
    family: Option<String>,
}

/// The suite owns the family classification. Submissions supply only their verdicts.
pub(crate) fn family_scores(
    cases: BTreeMap<String, Classification>,
    key: &Answers,
    grade: &Grade,
) -> Result<BTreeMap<String, FamilyScore>> {
    ensure!(key.keys().eq(cases.keys()), "case inventory mismatch");
    let mut scores = BTreeMap::<_, FamilyScore>::new();
    for (id, case) in cases {
        let family = case.family.unwrap_or_else(|| "unclassified".into());
        ensure!(!family.trim().is_empty(), "empty case family");
        let score = scores.entry(family).or_default();
        score.total += 1;
        score.correct += usize::from(!grade.differences.contains_key(&id));
    }
    Ok(scores)
}
