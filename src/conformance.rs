mod witnesses;
use witnesses::{ExpectedNotice, ExpectedReview};

use crate::{
    evaluation::{
        Check, OpenTaskKey, Query, ReadInventory, Receipt, ReceiptBranch, SourceUse, Standing,
        Status, WarrantBasis, assess_with_inventory, validate_query,
    },
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::{BufWriter, Read, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
pub struct Case {
    pub family: String,
    pub archive: String,
    pub head: Id,
    pub query: Query,
}
/// A conformance document keyed by case name. Duplicate names make an input ambiguous.
#[derive(Serialize, Deserialize)]
#[serde(transparent, bound(deserialize = "T: Deserialize<'de>"))]
pub struct CaseMap<T>(
    #[serde(deserialize_with = "crate::profile::unique_json::named")] BTreeMap<String, T>,
);

impl<T> Default for CaseMap<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<T> CaseMap<T> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<T, const N: usize> TryFrom<[(String, T); N]> for CaseMap<T> {
    type Error = anyhow::Error;
    fn try_from(entries: [(String, T); N]) -> Result<Self> {
        let mut map = Self::new();
        for (name, value) in entries {
            ensure!(map.insert(name, value).is_none(), "duplicate case name");
        }
        Ok(map)
    }
}

impl<T> std::ops::Deref for CaseMap<T> {
    type Target = BTreeMap<String, T>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CaseMap<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> From<BTreeMap<String, T>> for CaseMap<T> {
    fn from(entries: BTreeMap<String, T>) -> Self {
        Self(entries)
    }
}

pub type Cases = CaseMap<Case>;
pub fn save_json(path: &Path, data: &impl Serialize) -> Result<()> {
    let file = File::create_new(path)?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer(&mut writer, data)?;
    writer.flush()?;
    Ok(())
}
pub(crate) const MEASUREMENT_CASES: [&str; 4] = ["score-above", "score-within", "above", "within"];
pub(crate) struct AdjudicatedCase<'a> {
    pub name: &'a str,
    pub query: &'a Query,
    pub verdict: &'a str,
    pub checks: Vec<RequiredCheck>,
    pub tasks: Vec<OpenTaskKey>,
    pub arguments: Vec<ExpectedArgument>,
}

impl<'a> AdjudicatedCase<'a> {
    /// A single argument supplies the entire expected verdict. Check-only
    /// cases have a score but no standing on the argument.
    pub(crate) fn single(
        name: &'a str,
        query: &'a Query,
        verdict: &'a str,
        method: &str,
        basis: WarrantBasis,
        checks: Vec<RequiredCheck>,
        tasks: Vec<OpenTaskKey>,
    ) -> Result<Self> {
        ensure!(
            query.arguments.len() == 1,
            "expected exactly one fixture argument"
        );
        let result = match verdict {
            "pass" | "fail" | "fail+pass" => None,
            _ => Some(Standing::deserialize(Value::from(verdict))?),
        };
        let expected = ExpectedArgument::new(query.arguments[0], method, basis, result);
        Ok(Self {
            name,
            query,
            verdict,
            checks,
            tasks,
            arguments: vec![expected],
        })
    }

    pub(crate) fn required_sources(
        mut self,
        record: Id,
        sources: impl IntoIterator<Item = Id>,
    ) -> Self {
        self.arguments[0].source_required = true;
        self.sources(record, sources)
    }

    pub(crate) fn sources(mut self, record: Id, sources: impl IntoIterator<Item = Id>) -> Self {
        self.arguments[0].add_sources(record, sources);
        self
    }
}

pub(crate) fn add_adjudicated_archive<'a>(
    dir: &Path,
    family: &str,
    name: &str,
    archive: &Archive,
    view: &Snapshot,
    entries: impl IntoIterator<Item = AdjudicatedCase<'a>>,
    (cases, key): (&mut Cases, &mut SuiteKey),
) -> Result<()> {
    let head = view.id()?;
    let file = format!("{name}.nao");
    archive.extract(
        head,
        dir.join(&file),
        &Default::default(),
        Default::default(),
    )?;
    let inventory = ReadInventory::load(archive, view, false)?;
    for case in entries {
        let id = format!("{name}/{}", case.name);
        ensure!(!cases.contains_key(&id), "duplicate case ID: {id}");
        cases.insert(
            id.clone(),
            Case {
                family: family.to_owned(),
                archive: file.clone(),
                head,
                query: case.query.clone(),
            },
        );
        let mut arguments = case.arguments;
        for argument in &mut arguments {
            argument.bind_witnesses(archive, view, &inventory, case.query.policy, &case.checks)?;
        }
        key.insert(
            id,
            ExpectedEvidence {
                verdict: case.verdict.to_owned(),
                head,
                visible_notices: inventory.notices.clone(),
                notice_classifications: inventory.adjudicated_classifications(
                    archive,
                    view,
                    case.query.policy,
                )?,
                checks: case.checks,
                tasks: case.tasks.into_iter().collect(),
                arguments,
                synthesis: None,
                judgment: None,
            },
        );
    }
    Ok(())
}

/// An independently specified observation in the checks for one submitted argument.
#[derive(Serialize, Deserialize)]
pub(crate) struct RequiredCheck {
    argument: Id,
    test: String,
    status: Status,
    inputs: Vec<Id>,
    /// Scientific values this check contributes to its argument's branch range.
    #[serde(serialize_with = "crate::profile::unique_json::sorted_fields")]
    branches: Vec<ReceiptBranch>,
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

    pub(crate) fn observation(
        argument: Id,
        rule: Id,
        value: bool,
        operations: usize,
        sources: impl Iterator<Item = (Id, Id)>,
        diagnostic: Value,
    ) -> Result<Self> {
        let sources = sources.collect::<BTreeSet<_>>();
        let calculation = serde_json::json!({"value":{"type":"truth","value":value},"definitions":[rule],"sources":sources,"operations":operations,"derivations":{}});
        Self::new(
            argument,
            crate::science::METHOD,
            Status::Pass,
            vec![argument, rule],
        )
        .with_branches(vec![
            diagnostic,
            serde_json::json!({"calculation":calculation}),
        ])
    }

    pub(crate) fn with_branches(mut self, branches: Vec<Value>) -> Result<Self> {
        self.branches = serde_json::from_value(Value::Array(branches))?;
        Ok(self)
    }

    fn concerns(&self, check: &Check) -> bool {
        check.test == self.test && self.inputs.iter().all(|id| check.inputs.contains(id))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedArgument {
    id: Id,
    method: String,
    basis: WarrantBasis,
    result: Option<Standing>,
    #[serde(default)]
    conditional_result: Option<Standing>,
    source_required: bool,
    /// Adjudicated citations. When citations are optional, a report may name any subset.
    sources: BTreeSet<SourceUse>,
    /// Required scientific tests that passed without a citation.
    uncited_required_tests: BTreeSet<String>,
    applicable_notices: Vec<ExpectedNotice>,
    reviews: Vec<ExpectedReview>,
}

impl ExpectedArgument {
    pub(crate) fn new(id: Id, method: &str, basis: WarrantBasis, result: Option<Standing>) -> Self {
        Self {
            id,
            method: method.into(),
            basis,
            result,
            conditional_result: None,
            source_required: false,
            sources: BTreeSet::new(),
            uncited_required_tests: BTreeSet::new(),
            applicable_notices: Vec::new(),
            reviews: Vec::new(),
        }
    }

    pub(crate) fn with_required_sources(
        mut self,
        record: Id,
        sources: impl IntoIterator<Item = Id>,
    ) -> Self {
        self.source_required = true;
        self.add_sources(record, sources);
        self
    }

    fn add_sources(&mut self, record: Id, sources: impl IntoIterator<Item = Id>) {
        self.sources.extend(
            sources
                .into_iter()
                .map(|source| SourceUse { record, source }),
        );
    }
}

/// The adjudicated expectations for one case in a suite key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedEvidence {
    verdict: String,
    pub(crate) head: Id,
    visible_notices: BTreeSet<Id>,
    notice_classifications: BTreeMap<Id, BTreeSet<Id>>,
    pub(crate) checks: Vec<RequiredCheck>,
    tasks: BTreeSet<OpenTaskKey>,
    arguments: Vec<ExpectedArgument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    synthesis: Option<crate::science::Synthesis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    judgment: Option<crate::science::Judgment>,
}

impl ExpectedEvidence {
    fn evidence_failure(
        &self,
        id: &str,
        case: &Case,
        entry: &CaseReceipt,
    ) -> Result<Option<String>> {
        ensure!(
            !self.checks.is_empty(),
            "case {id} lacks adjudicated evidence"
        );
        let receipt = &entry.receipt;
        let arguments: BTreeSet<_> = case.query.arguments.iter().copied().collect();
        ensure!(
            self.arguments.len() == arguments.len()
                && self
                    .arguments
                    .iter()
                    .map(|arg| arg.id)
                    .collect::<BTreeSet<_>>()
                    == arguments,
            "case {id} lacks adjudicated argument contributions"
        );
        let examined = receipt.argument_evidence.iter().map(|arg| &arg.argument);
        Ok(
            if !receipt.horizon_complete
                || !receipt.frontier.is_empty()
                || !receipt.notice_scan_complete()
            {
                Some("incomplete evidence horizon".into())
            } else if !examined.eq(case.query.arguments.iter()) {
                Some("examined arguments differ from the query".into())
            } else if entry.head != self.head
                || entry.query != case.query
                || ![case.query.target, case.query.policy]
                    .iter()
                    .all(|id| receipt.dependencies.contains(id))
            {
                Some("wrong snapshot or assessment query".into())
            } else if let Err(error) = receipt.validate_argument_ranges() {
                Some(error.to_string())
            } else if receipt.judgment != self.judgment {
                Some("primary scientific judgment differs from the key".into())
            } else if receipt.synthesis != self.synthesis {
                Some("scientific interpretation differs from the key".into())
            } else {
                self.check_failure(receipt)
                    .or_else(|| self.branch_failure(receipt))
                    .or_else(|| self.obligation_failure(receipt))
                    .or_else(|| self.argument_failure(receipt))
                    .or_else(|| self.witness_failure(receipt))
            },
        )
    }

    fn check_failure(&self, receipt: &Receipt) -> Option<String> {
        if receipt
            .checks
            .iter()
            .flat_map(|c| &c.inputs)
            .any(|id| !receipt.dependencies.contains(id))
            || receipt
                .argument_evidence
                .iter()
                .any(|arg| !receipt.dependencies.contains(&arg.argument))
        {
            return Some("missing check or argument dependency".into());
        }

        // Each obligation needs a distinct observation. An observation can meet
        // several input subsets, so its first possible assignment is provisional.
        let mut assigned = vec![None; self.checks.len()];
        for (index, check) in receipt.checks.iter().enumerate() {
            if !self.checks.iter().any(|required| required.concerns(check)) {
                continue;
            }
            let owner = receipt
                .argument_evidence
                .iter()
                .find(|arg| arg.checks.contains(&index));
            if !owner.is_some_and(|arg| {
                self.assign_check(arg.argument, &receipt.checks, index, &mut assigned)
            }) {
                return Some(format!(
                    "unexpected or contradictory '{}' check",
                    check.test
                ));
            }
        }
        assigned.iter().position(Option::is_none).map(|index| {
            let check = &self.checks[index];
            format!(
                "missing {:?} check '{}' for argument {}",
                check.status, check.test, check.argument
            )
        })
    }

    /// Find an augmenting path within one argument. Only update the matching
    /// after reaching a free slot, without recursing on caller-supplied data.
    fn assign_check(
        &self,
        argument: Id,
        checks: &[Check],
        index: usize,
        assigned: &mut [Option<usize>],
    ) -> bool {
        let mut queue = VecDeque::from([(index, None)]);
        let mut path = vec![None; assigned.len()];
        while let Some((candidate, previous)) = queue.pop_front() {
            let check = &checks[candidate];
            for (slot, required) in self.checks.iter().enumerate() {
                if path[slot].is_some()
                    || required.argument != argument
                    || required.status != check.status
                    || !required.concerns(check)
                {
                    continue;
                }
                path[slot] = Some((candidate, previous));
                if let Some(displaced) = assigned[slot] {
                    queue.push_back((displaced, Some(slot)));
                    continue;
                }
                let mut next = Some(slot);
                while let Some(current) = next {
                    let (observation, parent) = path[current].unwrap();
                    assigned[current] = Some(observation);
                    next = parent;
                }
                return true;
            }
        }
        false
    }

    fn obligation_failure(&self, receipt: &Receipt) -> Option<String> {
        let tasks = &receipt.open_tasks;
        if tasks.values().any(|message| message.trim().is_empty()) {
            return Some("a structured open task has no display message".into());
        }
        let keys: BTreeSet<_> = tasks.keys().cloned().collect();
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
            let Some(arg) = receipt.argument_evidence.iter().find(|arg| {
                arg.argument == expected.id
                    && arg.method.as_deref() == Some(&expected.method)
                    && arg.basis == Some(expected.basis)
                    && arg.result == expected.result
                    && arg.conditional_result == expected.conditional_result
            }) else {
                return Some(format!(
                    "wrong method, basis or standing for argument {}",
                    expected.id
                ));
            };
            let sources_match = if expected.source_required {
                arg.sources == expected.sources
            } else {
                arg.sources.is_subset(&expected.sources)
            };
            if arg.source_required != expected.source_required
                || !sources_match
                || arg.sources.iter().any(|s| {
                    !receipt.dependencies.contains(&s.record)
                        || !receipt.dependencies.contains(&s.source)
                })
                || arg.uncited_required_tests != expected.uncited_required_tests
            {
                return Some(format!(
                    "wrong source evidence for argument {}",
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
        let mut expected = BTreeMap::<Id, Vec<&ReceiptBranch>>::new();
        for check in &self.checks {
            expected
                .entry(check.argument)
                .or_default()
                .extend(&check.branches);
        }
        if expected.values().map(Vec::len).sum::<usize>() != receipt.branches.len() {
            return Some("wrong number of scientific branches".into());
        }
        for entry in &receipt.argument_evidence {
            let mut remaining = expected.remove(&entry.argument).unwrap_or_default();
            let branches = &receipt.branches[entry.branches.clone()];
            if remaining.len() != branches.len() {
                return Some(format!(
                    "wrong branch count for argument {}",
                    entry.argument
                ));
            }
            for branch in branches {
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
/// Per-case expectations deserialized from the suite's adjudicated evidence key.
pub type SuiteKey = CaseMap<ExpectedEvidence>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseReceipt {
    pub head: Id,
    pub query: Query,
    pub receipt: Receipt,
}
pub type Submissions = CaseMap<CaseReceipt>;

/// Receiver-owned ceilings on the sum of the work requested by all suite cases.
#[derive(clap::Args)]
pub struct SuiteWork {
    /// Maximum evaluation steps for scans, arguments and selected syntheses,
    /// plus one per previous receipt or required notice.
    #[arg(long, default_value_t = Self::default().max_total_steps)]
    max_total_steps: u64,
    /// Maximum sum of declared evaluation byte budgets for all cases.
    #[arg(long, default_value_t = Self::default().max_evaluation_bytes)]
    max_evaluation_bytes: u64,
}

impl Default for SuiteWork {
    fn default() -> Self {
        Self {
            max_total_steps: 100_000_000,
            max_evaluation_bytes: 256 << 30,
        }
    }
}
impl SuiteWork {
    fn admit(&self, cases: &Cases) -> Result<u64> {
        ensure!(!cases.is_empty(), "empty conformance suite");
        let mut steps = self.max_total_steps;
        let mut bytes = self.max_evaluation_bytes;
        for case in cases.values() {
            let q = &case.query;
            validate_query(q)?;
            let charge = (1 + q.arguments.len() as u64)
                .checked_mul(q.budget.max(1) as u64)
                .and_then(|steps| steps.checked_add(q.previous_receipts.len() as u64))
                .and_then(|steps| steps.checked_add(q.required_notices.len() as u64))
                .context("suite step charge overflow")?;
            steps = steps
                .checked_sub(charge)
                .context("suite exceeds --max-total-steps")?;
            bytes = bytes
                .checked_sub(q.byte_limit as u64)
                .context("suite exceeds --max-evaluation-bytes")?;
        }
        Ok(steps)
    }
}

pub(crate) const DEFAULT_ARCHIVE_BYTES: u64 = 1 << 30;

pub(crate) struct SuiteDirectory(cap_std::fs::Dir);

impl SuiteDirectory {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        Ok(Self(cap_std::fs::Dir::open_ambient_dir(
            path,
            cap_std::ambient_authority(),
        )?))
    }

    pub(crate) fn file(&self, name: &str) -> Result<File> {
        use cap_fs_ext::{FollowSymlinks, OpenOptions, OpenOptionsFollowExt, OpenOptionsSyncExt};
        ensure!(
            !name.is_empty()
                && !name.starts_with('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)),
            "invalid archive name"
        );
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = self
            .0
            .open_with(name, &options)
            .with_context(|| format!("opening suite file {name}"))?
            .into_std();
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "expected a regular suite file");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            ensure!(
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "unexpected reparse point in suite"
            );
        }
        Ok(file)
    }
}

fn with_archive<T>(
    dir: &SuiteDirectory,
    name: &str,
    remaining: &mut u64,
    read: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T> {
    ensure!(name.ends_with(".nao"), "expected a .nao suite archive");
    let limit = (*remaining).min(256 << 20);
    let mut reader = dir.file(name)?.take(limit + 1);
    let value = read(&mut reader);
    let consumed = limit + 1 - reader.limit();
    ensure!(
        consumed <= limit,
        "archive or aggregate archive byte limit exceeded"
    );
    *remaining -= consumed;
    value
}

pub(crate) fn suite_id(
    dir: &SuiteDirectory,
    cases: &Cases,
    cases_id: Id,
    evidence_id: Id,
    mut archive_budget: u64,
) -> Result<Id> {
    let names: BTreeSet<_> = cases.values().map(|c| c.archive.as_str()).collect();
    let mut archives = BTreeMap::new();
    for name in names {
        let digest = with_archive(dir, name, &mut archive_budget, |reader| {
            Id::read_blob_id(reader)
        })?;
        archives.insert(name, digest);
    }
    Ok(Id::blob(&serde_json::to_vec(&(
        "REP-conformance-suite",
        cases_id,
        evidence_id,
        archives,
    ))?))
}

pub fn run(dir: &Path, cases: &Cases) -> Result<Submissions> {
    let mut results = Submissions::default();
    visit_cases(
        &SuiteDirectory::open(dir)?,
        cases,
        &SuiteWork::default(),
        DEFAULT_ARCHIVE_BYTES,
        |key, receipt| {
            results.insert(key.to_owned(), receipt);
            Ok(())
        },
    )?;
    Ok(results)
}

pub(crate) fn report(
    dir: &SuiteDirectory,
    cases: &Cases,
    limit: usize,
    work: &SuiteWork,
    archive_budget: u64,
) -> Result<Vec<u8>> {
    // Stage the report until the full suite and its size check have succeeded.
    let mut buf = crate::wire::LimitedBuffer {
        bytes: Vec::new(),
        limit,
        message: "conformance report exceeds --max-bytes",
    };
    let mut serializer = serde_json::Serializer::pretty(&mut buf);
    let mut map = serializer.serialize_map(Some(cases.len()))?;
    visit_cases(dir, cases, work, archive_budget, |key, receipt| {
        Ok(map.serialize_entry(key, &receipt)?)
    })?;
    map.end()?;
    buf.write_all(b"\n")?;
    Ok(buf.bytes)
}

fn visit_cases(
    dir: &SuiteDirectory,
    cases: &Cases,
    work: &SuiteWork,
    mut archive_budget: u64,
    mut visit: impl FnMut(&str, CaseReceipt) -> Result<()>,
) -> Result<()> {
    let mut remaining = work.admit(cases)?;
    let mut groups = BTreeMap::<&str, (Id, Vec<_>)>::new();
    for (key, case) in cases.iter() {
        let (head, queries) = groups
            .entry(&case.archive)
            .or_insert((case.head, Vec::new()));
        ensure!(*head == case.head, "inconsistent suite archive pin");
        queries.push((key, &case.query));
    }
    for (name, (head, queries)) in groups {
        // Copy from the already opened non-symlink handle. SQLite must never
        // reopen the user-supplied path or consume a neighboring journal.
        let mut file = tempfile::NamedTempFile::new()?;
        with_archive(dir, name, &mut archive_budget, |reader| {
            Ok(std::io::copy(reader, &mut file)?)
        })?;
        let (archive, _) = Archive::open_verified(file.path(), head, Default::default())?;
        let view = archive.head(head)?;
        let mut inventory = ReadInventory::default();
        // Reserve any additional synthesis work before evaluating the case.
        let mut policies = BTreeMap::new();
        for (key, query) in queries {
            let synthesis = policies.entry(query.policy).or_insert_with(|| {
                archive
                    .read(&view, query.policy, "read")
                    .is_ok_and(|policy| {
                        policy
                            .roles(crate::science::SYNTHESIS_ROLE)
                            .next()
                            .is_some()
                            || policy.roles(crate::science::JUDGMENT_ROLE).next().is_some()
                    })
            });
            if *synthesis {
                remaining = remaining
                    .checked_sub(query.budget.max(1) as u64)
                    .context("suite exceeds --max-total-steps")?;
            }
            let receipt = assess_with_inventory(&archive, &view, query, &mut inventory)?.receipt;
            visit(
                key,
                CaseReceipt {
                    head,
                    query: query.clone(),
                    receipt,
                },
            )?;
        }
    }
    Ok(())
}
fn verdict(receipt: &Receipt) -> String {
    if !receipt.horizon_complete {
        return "unknown".into();
    }
    if let Some(judgment) = &receipt.judgment {
        return if judgment.issued().is_some() {
            "judgment"
        } else {
            "unknown"
        }
        .into();
    }
    if let Some(standing) = receipt.result {
        return standing.as_str().to_owned();
    }
    let scores: BTreeSet<_> = receipt
        .branches
        .iter()
        .filter_map(|branch| branch.score().map(|s| s.as_str()))
        .collect();
    if scores.is_empty() {
        "unknown".into()
    } else {
        scores.into_iter().collect::<Vec<_>>().join("+")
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
    pub by_family: BTreeMap<String, FamilyScore>,
}
#[derive(Default, Serialize)]
pub struct FamilyScore {
    pub total: usize,
    pub correct: usize,
}

/// Grade current-format receipts against the caller's case catalogue and trusted evidence key.
pub fn grade(cases: &Cases, evidence: &SuiteKey, submitted: &Submissions) -> Result<Grade> {
    ensure!(
        !cases.is_empty() && cases.keys().eq(evidence.keys()) && cases.keys().eq(submitted.keys()),
        "case inventory mismatch"
    );
    let mut grade = Grade {
        total: cases.len(),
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
    for (id, case) in cases.iter() {
        ensure!(!case.family.trim().is_empty(), "empty case family");
        let expected = &evidence[id];
        let entry = &submitted[id];
        let got = verdict(&entry.receipt);
        ensure!(
            vocabulary.contains(&expected.verdict.as_str()) && vocabulary.contains(&got.as_str()),
            "unknown outcome"
        );
        let verdict_matches = got == expected.verdict;
        let failure = expected.evidence_failure(id, case, entry)?;
        let correct = usize::from(verdict_matches && failure.is_none());
        grade.correct += correct;
        let family = grade.by_family.entry(case.family.clone()).or_default();
        family.total += 1;
        family.correct += correct;

        if let Some(reason) = failure {
            grade.evidence_failures.insert(id.clone(), reason);
        }
        if !verdict_matches {
            match got.as_str() {
                "pass" | "supported" => grade.incorrect_acceptance += 1,
                "fail" | "refuted" => grade.incorrect_rejection += 1,
                "unknown" | "unresolved" => grade.incorrect_abstention += 1,
                _ => {
                    grade.other_disagreements.insert(id.clone());
                }
            }
            grade
                .differences
                .insert(id.clone(), (expected.verdict.clone(), got));
        }
    }
    Ok(grade)
}
