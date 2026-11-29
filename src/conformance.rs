use crate::{
    evaluation::{
        OpenTaskKey, Query, ReadInventory, Receipt, Standing, Status, WarrantBasis,
        assess_with_inventory,
    },
    store::{Archive, Bundle, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
pub(crate) const MEASUREMENT_CASES: [&str; 4] = ["score-above", "score-within", "above", "within"];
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
    let entries = MEASUREMENT_CASES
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
#[derive(Default)]
pub(crate) struct SuiteKey {
    pub(crate) answers: Answers,
    pub(crate) evidence: EvidenceKey,
}
pub(crate) struct AdjudicatedCase<'a> {
    pub name: &'a str,
    pub query: &'a Query,
    pub verdict: &'a str,
    pub checks: Vec<RequiredCheck>,
    pub tasks: Vec<OpenTaskKey>,
    pub arguments: Vec<ExpectedArgument>,
}

pub(crate) fn add_adjudicated_packet<'a>(
    dir: &Path,
    name: &str,
    archive: &Archive,
    view: &Snapshot,
    entries: impl IntoIterator<Item = AdjudicatedCase<'a>>,
    (cases, key): (&mut Cases, &mut SuiteKey),
) -> Result<()> {
    let head = view.id()?;
    let queries = entries.into_iter().map(|case| {
        key.evidence.insert(
            format!("{name}/{}", case.name),
            ExpectedEvidence {
                head,
                checks: case.checks,
                tasks: case.tasks.into_iter().collect(),
                arguments: case.arguments,
            },
        );
        (case.name, case.query, case.verdict)
    });
    add_packet(dir, name, archive, view, queries, (cases, &mut key.answers))
}

/// An independently specified observation in the checks for one submitted argument.
#[derive(Serialize, Deserialize)]
pub(crate) struct RequiredCheck {
    argument: Id,
    test: String,
    status: Status,
    inputs: Vec<Id>,
    /// Scientific values this check contributes to its argument's branch range.
    branches: Vec<Value>,
}

impl RequiredCheck {
    pub(crate) fn new(
        argument: Id,
        test: impl Into<String>,
        status: Status,
        inputs: Vec<Id>,
    ) -> Self {
        Self {
            argument,
            test: test.into(),
            status,
            inputs,
            branches: Vec::new(),
        }
    }

    pub(crate) fn with_branches(mut self, branches: Vec<Value>) -> Self {
        self.branches = branches;
        self
    }

    fn present(&self, receipt: &Receipt) -> bool {
        receipt
            .argument_evidence
            .iter()
            .find(|entry| entry.argument == self.argument)
            .and_then(|entry| receipt.checks.get(entry.checks.clone()))
            .is_some_and(|checks| {
                checks.iter().any(|check| {
                    check.test == self.test
                        && check.status == self.status
                        && self.inputs.iter().all(|id| check.inputs.contains(id))
                })
            })
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExpectedArgument {
    id: Id,
    method: String,
    basis: WarrantBasis,
    result: Option<Standing>,
    #[serde(default)]
    conditional_result: Option<Standing>,
}

impl ExpectedArgument {
    pub(crate) fn new(id: Id, method: &str, basis: WarrantBasis, result: Option<Standing>) -> Self {
        Self {
            id,
            method: method.into(),
            basis,
            result,
            conditional_result: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExpectedEvidence {
    pub(crate) head: Id,
    pub(crate) checks: Vec<RequiredCheck>,
    tasks: BTreeSet<OpenTaskKey>,
    arguments: Vec<ExpectedArgument>,
}

impl ExpectedEvidence {
    fn obligation_failure(&self, receipt: &Receipt) -> Option<String> {
        let Some(tasks) = &receipt.open_tasks else {
            return Some("receipt lacks structured open tasks".into());
        };
        if tasks.iter().any(|task| task.message.trim().is_empty()) {
            return Some("a structured open task has no display message".into());
        }
        let messages = tasks
            .iter()
            .map(|task| task.message.clone())
            .collect::<BTreeSet<_>>();
        if receipt.obligations != messages {
            let missing: Vec<_> = messages.difference(&receipt.obligations).collect();
            let extra: Vec<_> = receipt.obligations.difference(&messages).collect();
            return Some(format!(
                "open task display differs: missing {missing:?}, unexpected {extra:?}"
            ));
        }
        let keys = tasks
            .iter()
            .map(|task| task.key.clone())
            .collect::<BTreeSet<_>>();
        if keys.len() != tasks.len() {
            return Some("a structured open task key occurs with conflicting messages".into());
        }
        if keys == self.tasks {
            None
        } else {
            let missing: Vec<_> = self.tasks.difference(&keys).collect();
            let extra: Vec<_> = keys.difference(&self.tasks).collect();
            Some(format!(
                "open tasks differ: missing {missing:?}, unexpected {extra:?}"
            ))
        }
    }

    fn argument_failure(&self, receipt: &Receipt) -> Option<String> {
        for expected in &self.arguments {
            let matches = receipt.argument_evidence.iter().any(|arg| {
                arg.argument == expected.id
                    && arg.method.as_deref() == Some(&expected.method)
                    && arg.basis == Some(expected.basis)
                    && arg.result == expected.result
                    && arg.conditional_result == expected.conditional_result
            });
            if !matches {
                return Some(format!(
                    "wrong method, basis or standing for argument {}",
                    expected.id
                ));
            }
        }
        if receipt
            .result
            .is_some_and(|result| receipt.claim_standing(None).ok() != Some(result))
        {
            return Some("claim standing differs from its argument contributions".into());
        }
        None
    }

    fn branch_failure(&self, receipt: &Receipt) -> Option<String> {
        let mut expected = BTreeMap::<Id, Vec<&Value>>::new();
        for check in &self.checks {
            expected
                .entry(check.argument)
                .or_default()
                .extend(&check.branches);
        }
        if expected.values().map(Vec::len).sum::<usize>() != receipt.branches.len() {
            return Some("wrong number of scientific branches".into());
        }
        let mut claimed = vec![false; receipt.branches.len()];
        for entry in &receipt.argument_evidence {
            let mut remaining = expected.remove(&entry.argument).unwrap_or_default();
            let range = entry.branches.clone();
            let Some(branches) = receipt.branches.get(range.clone()) else {
                return Some("invalid argument branch range".into());
            };
            if remaining.len() != branches.len() {
                return Some(format!(
                    "wrong branch count for argument {}",
                    entry.argument
                ));
            }
            for (index, branch) in range.zip(branches) {
                if std::mem::replace(&mut claimed[index], true) {
                    return Some("overlapping argument branch ranges".into());
                }
                let Some(matched) = remaining.iter().position(|&wanted| wanted == branch) else {
                    return Some(format!(
                        "wrong scientific branch for argument {}",
                        entry.argument
                    ));
                };
                remaining.swap_remove(matched);
            }
        }
        None
    }
}
pub(crate) type EvidenceKey = BTreeMap<String, ExpectedEvidence>;

#[derive(Serialize, Deserialize)]
pub(crate) struct CaseReceipt {
    head: Id,
    target: Id,
    policy: Id,
    receipt: Receipt,
}
pub(crate) type Submissions = BTreeMap<String, CaseReceipt>;

pub fn run(dir: &Path, cases: &Cases) -> Result<Answers> {
    run_cases(dir, cases, |_, _, receipt| verdict(&receipt))
}
pub(crate) fn run_receipts(dir: &Path, cases: &Cases) -> Result<Submissions> {
    run_cases(dir, cases, |head, query, receipt| {
        Ok(CaseReceipt {
            head,
            target: query.target,
            policy: query.policy,
            receipt,
        })
    })
}
fn run_cases<T>(
    dir: &Path,
    cases: &Cases,
    project: impl Fn(Id, &Query, Receipt) -> Result<T>,
) -> Result<BTreeMap<String, T>> {
    let mut results = BTreeMap::new();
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
        let head = bundle.snapshot.id()?;
        for (key, query) in queries {
            let receipt =
                assess_with_inventory(&archive, &bundle.snapshot, query, &mut inventory)?.receipt;
            results.insert(key.clone(), project(head, query, receipt)?);
        }
    }
    Ok(results)
}
fn verdict(receipt: &Receipt) -> Result<String> {
    if !receipt.horizon_complete {
        return Ok("unknown".into());
    }
    if let Some(standing) = receipt.result {
        return Ok(serde_json::to_value(standing)?
            .as_str()
            .context("standing")?
            .to_owned());
    }
    let scores: BTreeSet<_> = receipt
        .branches
        .iter()
        .filter_map(|b| b["score"].as_str())
        .collect();
    if scores.is_empty() {
        Ok("unknown".into())
    } else {
        Ok(scores.into_iter().collect::<Vec<_>>().join("+"))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Submission {
    Receipts(Submissions),
    Verdicts(Answers),
}
impl Submission {
    pub(crate) fn verdicts(&self) -> Result<Answers> {
        match self {
            Self::Receipts(entries) => entries
                .iter()
                .map(|(id, entry)| Ok((id.clone(), verdict(&entry.receipt)?)))
                .collect(),
            Self::Verdicts(entries) => Ok(entries.clone()),
        }
    }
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
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence_failures: BTreeMap<String, String>,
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
    query: Query,
}

/// Compare the external receipt with the fixture author's expected evidence at this horizon.
pub(crate) fn grade_evidence(
    cases: &BTreeMap<String, Classification>,
    evidence: &EvidenceKey,
    submitted: &Submissions,
    grade: &mut Grade,
) -> Result<()> {
    ensure!(
        cases.keys().eq(evidence.keys()) && cases.keys().eq(submitted.keys()),
        "case inventory mismatch"
    );
    for (id, case) in cases {
        let expected = &evidence[id];
        ensure!(
            !expected.checks.is_empty(),
            "case {id} lacks adjudicated evidence"
        );
        let entry = &submitted[id];
        let receipt = &entry.receipt;
        let arguments: BTreeSet<_> = case.query.arguments.iter().copied().collect();
        ensure!(
            expected.arguments.len() == arguments.len()
                && expected
                    .arguments
                    .iter()
                    .map(|arg| arg.id)
                    .collect::<BTreeSet<_>>()
                    == arguments,
            "case {id} lacks adjudicated argument contributions"
        );
        let examined: BTreeSet<_> = receipt
            .argument_evidence
            .iter()
            .map(|arg| arg.argument)
            .collect();
        let failure = if !receipt.horizon_complete
            || !receipt.frontier.is_empty()
            || receipt.unscanned_records_from.is_some()
        {
            Some("incomplete evidence horizon".into())
        } else if entry.head != expected.head
            || entry.target != case.query.target
            || entry.policy != case.query.policy
            || ![case.query.target, case.query.policy]
                .iter()
                .all(|id| receipt.dependencies.contains(id))
        {
            Some("wrong snapshot, target or policy".into())
        } else if examined != arguments || examined.len() != receipt.argument_evidence.len() {
            Some("examined arguments differ from the query".into())
        } else {
            expected
                .checks
                .iter()
                .find(|check| !check.present(receipt))
                .map(|check| {
                    format!(
                        "missing {:?} check '{}' for argument {}",
                        check.status, check.test, check.argument
                    )
                })
                .or_else(|| expected.branch_failure(receipt))
                .or_else(|| expected.obligation_failure(receipt))
                .or_else(|| expected.argument_failure(receipt))
        };
        if let Some(reason) = failure {
            if !grade.differences.contains_key(id) {
                grade.correct -= 1;
            }
            grade.evidence_failures.insert(id.clone(), reason);
        }
    }
    Ok(())
}

/// Family membership comes from the suite that owns the answer key.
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
        score.correct += usize::from(
            !grade.differences.contains_key(&id) && !grade.evidence_failures.contains_key(&id),
        );
    }
    Ok(scores)
}
