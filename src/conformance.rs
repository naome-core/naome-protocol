mod witnesses;
use witnesses::{ExpectedNotice, ExpectedReview};

use crate::{
    evaluation::{
        Check, OpenTaskKey, Query, ReadInventory, Receipt, ReceiptBranch, SourceUse, Standing,
        Status, WarrantBasis, assess_with_inventory, validate_query,
    },
    store::Archive,
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::{Read, Write},
    path::Path,
};

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Case {
        pub family: String,
        pub archive: String,
        pub head: Id,
        pub query: Query,
    }
}

impl Case {
    fn validate(&self, id: &str, pin: Id) -> Result<()> {
        ensure!(
            !self.family.trim().is_empty(),
            SuiteFailure::EmptyCaseFamily {
                case: id.to_owned()
            }
        );
        ensure!(
            self.head == pin,
            SuiteFailure::ConflictingSuitePins {
                archive: self.archive.clone(),
                expected_head: pin,
                actual_head: self.head,
            }
        );
        validate_archive_name(&self.archive)?;
        validate_query(&self.query)
    }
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
crate::profile::unique_json::json_object! {
    /// An independently specified observation in the checks for one submitted argument.
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    struct RequiredCheck {
        argument: Id,
        test: String,
        status: Status,
        inputs: Vec<Id>,
        /// Scientific values this check contributes to its argument's branch range.
        #[serde(serialize_with = "crate::profile::unique_json::sorted_fields")]
        branches: Vec<ReceiptBranch>,
    }
}

impl RequiredCheck {
    fn concerns(&self, check: &Check) -> bool {
        check.test == self.test && self.inputs.iter().all(|id| check.inputs.contains(id))
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    struct ExpectedArgument {
        id: Id,
        method: String,
        basis: WarrantBasis,
        result: Option<Standing>,
        #[serde(default)]
        conditional_result: Option<Standing>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unconditional_delegated_conflict: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        case_attribution_missing: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        qualitative_only: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        report_cases_checked: bool,
        source_required: bool,
        /// Adjudicated citations. When citations are optional, a report may name any subset.
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        sources: BTreeSet<SourceUse>,
        /// Required scientific tests that passed without a citation.
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        uncited_required_tests: BTreeSet<String>,
        applicable_notices: Vec<ExpectedNotice>,
        reviews: Vec<ExpectedReview>,
    }
}

crate::profile::unique_json::json_object! {
    /// The adjudicated expectations for one case in a suite key.
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct ExpectedEvidence {
        verdict: String,
        head: Id,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        visible_notices: BTreeSet<Id>,
        #[serde(deserialize_with = "crate::profile::unique_json::sets")]
        notice_classifications: BTreeMap<Id, BTreeSet<Id>>,
        checks: Vec<RequiredCheck>,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        tasks: BTreeSet<OpenTaskKey>,
        arguments: Vec<ExpectedArgument>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        synthesis: Option<crate::science::Synthesis>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        judgment: Option<crate::science::Judgment>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        interpretations: BTreeMap<String, crate::science::Judgment>,
    }
}

/// First disagreement for one submitted case in the receiver's verification order.
/// Indices refer to the submitted check array. Task keys exclude display messages.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum EvidenceFailure {
    IncompleteHorizon,
    ExaminedArgumentsMismatch,
    QueryMismatch,
    InvalidArgumentRanges,
    InvalidInterpretation,
    JudgmentMismatch,
    InterpretationMismatch,
    MissingDependency,
    UnexpectedCheck {
        index: usize,
        test: String,
    },
    MissingCheck {
        argument: Id,
        test: String,
        status: Status,
    },
    EmptyTaskMessage,
    OpenTasksMismatch {
        missing: Vec<OpenTaskKey>,
        unexpected: Vec<OpenTaskKey>,
    },
    ArgumentMismatch {
        argument: Id,
    },
    SourceMismatch {
        argument: Id,
    },
    ClaimStandingMismatch,
    BranchCountMismatch {
        argument: Option<Id>,
    },
    BranchMismatch {
        argument: Id,
    },
    NoticeClassificationMismatch,
    NoticesMismatch,
    InvalidNoticeExclusion {
        argument: Id,
    },
    InvalidNoticeAuthority {
        notice: Id,
    },
    ReviewMismatch {
        argument: Id,
    },
    UnexpectedWitnessCheck,
}

impl ExpectedEvidence {
    fn evidence_failure(
        &self,
        id: &str,
        case: &Case,
        entry: &CaseReceipt,
    ) -> Result<Option<EvidenceFailure>> {
        ensure!(
            !self.checks.is_empty(),
            SuiteFailure::MissingExpectedChecks {
                case: id.to_owned()
            }
        );
        let receipt = &entry.receipt;
        // An answer key can list the contributions in any order. Resolve it
        // once against the unique query arguments before examining the report.
        let mut positions: BTreeMap<_, _> = case.query.arguments.iter().zip(0..).collect();
        let order = self
            .arguments
            .iter()
            .filter_map(|arg| positions.remove(&arg.id))
            .collect::<Vec<_>>();
        ensure!(
            order.len() == self.arguments.len() && positions.is_empty(),
            SuiteFailure::InvalidExpectedArguments {
                case: id.to_owned()
            }
        );
        let examined = receipt.argument_evidence.iter().map(|arg| &arg.argument);
        Ok(
            if !receipt.horizon_complete
                || !receipt.frontier.is_empty()
                || !receipt.notice_scan_complete()
            {
                Some(EvidenceFailure::IncompleteHorizon)
            } else if !examined.eq(case.query.arguments.iter()) {
                Some(EvidenceFailure::ExaminedArgumentsMismatch)
            } else if entry.head != case.head
                || entry.head != self.head
                || entry.query != case.query
                || ![case.query.target, case.query.policy]
                    .iter()
                    .all(|id| receipt.dependencies.contains(id))
            {
                Some(EvidenceFailure::QueryMismatch)
            } else if receipt.validate_argument_ranges().is_err() {
                Some(EvidenceFailure::InvalidArgumentRanges)
            } else if receipt.validate_interpretations().is_err() {
                Some(EvidenceFailure::InvalidInterpretation)
            } else if receipt.judgment != self.judgment {
                Some(EvidenceFailure::JudgmentMismatch)
            } else if receipt.synthesis != self.synthesis
                || receipt.interpretations != self.interpretations
            {
                Some(EvidenceFailure::InterpretationMismatch)
            } else {
                self.check_failure(receipt)
                    .or_else(|| self.branch_failure(receipt))
                    .or_else(|| self.obligation_failure(receipt))
                    .or_else(|| self.argument_failure(receipt, &order))
            },
        )
    }

    fn check_failure(&self, receipt: &Receipt) -> Option<EvidenceFailure> {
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
            return Some(EvidenceFailure::MissingDependency);
        }

        // Each obligation needs a distinct observation. An observation can meet
        // several input subsets, so its first possible assignment is provisional.
        let mut assigned = vec![None; self.checks.len()];
        for (index, check) in receipt.checks.iter().enumerate() {
            if !self.checks.iter().any(|required| required.concerns(check)) {
                continue;
            }
            // validate_argument_ranges established disjoint, ordered check ranges.
            let evidence = &receipt.argument_evidence;
            let position = evidence.partition_point(|arg| arg.checks.end <= index);
            if !evidence.get(position).is_some_and(|arg| {
                arg.checks.start <= index
                    && self.assign_check(arg.argument, &receipt.checks, index, &mut assigned)
            }) {
                return Some(EvidenceFailure::UnexpectedCheck {
                    index,
                    test: check.test.clone(),
                });
            }
        }
        assigned.iter().position(Option::is_none).map(|index| {
            let check = &self.checks[index];
            EvidenceFailure::MissingCheck {
                argument: check.argument,
                test: check.test.clone(),
                status: check.status,
            }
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

    fn obligation_failure(&self, receipt: &Receipt) -> Option<EvidenceFailure> {
        let tasks = &receipt.open_tasks;
        if tasks.values().any(|message| message.trim().is_empty()) {
            return Some(EvidenceFailure::EmptyTaskMessage);
        }
        if tasks.keys().eq(self.tasks.iter()) {
            return None;
        }
        let missing: Vec<_> = self
            .tasks
            .iter()
            .filter(|key| !tasks.contains_key(key))
            .cloned()
            .collect();
        let unexpected: Vec<_> = tasks
            .keys()
            .filter(|key| !self.tasks.contains(key))
            .cloned()
            .collect();
        Some(EvidenceFailure::OpenTasksMismatch {
            missing,
            unexpected,
        })
    }

    fn argument_failure(&self, receipt: &Receipt, order: &[usize]) -> Option<EvidenceFailure> {
        let pairs = self
            .arguments
            .iter()
            .zip(order.iter().map(|&i| &receipt.argument_evidence[i]));
        for (expected, arg) in pairs.clone() {
            if arg.method.as_deref() != Some(&expected.method)
                || arg.basis != Some(expected.basis)
                || arg.result != expected.result
                || arg.conditional_result != expected.conditional_result
                || arg.unconditional_delegated_conflict != expected.unconditional_delegated_conflict
                || arg.case_attribution_missing != expected.case_attribution_missing
                || arg.qualitative_only != expected.qualitative_only
                || arg.report_cases_checked != expected.report_cases_checked
            {
                return Some(EvidenceFailure::ArgumentMismatch {
                    argument: expected.id,
                });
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
                return Some(EvidenceFailure::SourceMismatch {
                    argument: expected.id,
                });
            }
        }
        if receipt
            .result
            .is_some_and(|result| receipt.claim_standing(None).ok() != Some(result))
        {
            return Some(EvidenceFailure::ClaimStandingMismatch);
        }
        self.witness_failure(receipt, pairs)
    }

    fn branch_failure(&self, receipt: &Receipt) -> Option<EvidenceFailure> {
        let mut expected = BTreeMap::<Id, Vec<&ReceiptBranch>>::new();
        for check in &self.checks {
            expected
                .entry(check.argument)
                .or_default()
                .extend(&check.branches);
        }
        if expected.values().map(Vec::len).sum::<usize>() != receipt.branches.len() {
            return Some(EvidenceFailure::BranchCountMismatch { argument: None });
        }
        for entry in &receipt.argument_evidence {
            let mut remaining = expected.remove(&entry.argument).unwrap_or_default();
            let branches = &receipt.branches[entry.branches.clone()];
            if remaining.len() != branches.len() {
                return Some(EvidenceFailure::BranchCountMismatch {
                    argument: Some(entry.argument),
                });
            }
            for branch in branches {
                let Some(matched) = remaining.iter().position(|&wanted| wanted == branch) else {
                    return Some(EvidenceFailure::BranchMismatch {
                        argument: entry.argument,
                    });
                };
                remaining.swap_remove(matched);
            }
        }
        None
    }
}
/// Per-case expectations deserialized from the suite's adjudicated evidence key.
pub type SuiteKey = CaseMap<ExpectedEvidence>;

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct CaseReceipt {
        pub head: Id,
        pub query: Query,
        pub receipt: Receipt,
    }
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

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteDocument {
    Evidence,
    Submissions,
}

/// Structural failures precede grading. A disagreement on a valid input
/// belongs to Grade, including the per-case evidence comparison.
#[derive(thiserror::Error, Debug, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SuiteFailure {
    #[error("empty conformance suite")]
    EmptySuite,
    #[error("case inventory mismatch")]
    SuiteInventoryMismatch {
        document: SuiteDocument,
        #[serde(skip_serializing_if = "Option::is_none")]
        missing_case: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        unexpected_case: Option<String>,
    },
    #[error("empty case family")]
    EmptyCaseFamily { case: String },
    #[error("unknown outcome")]
    UnknownVerdict { case: String },
    #[error("case {case} lacks adjudicated evidence")]
    MissingExpectedChecks { case: String },
    #[error("case {case} lacks adjudicated argument contributions")]
    InvalidExpectedArguments { case: String },
    #[error("expected a regular suite file")]
    InvalidSuiteFile { file: String },
    #[error("invalid archive name")]
    InvalidSuiteArchiveName { archive: String },
    #[error("inconsistent suite archive pin")]
    ConflictingSuitePins {
        archive: String,
        expected_head: Id,
        actual_head: Id,
    },
}

fn check_inventory<T>(cases: &Cases, values: &CaseMap<T>, document: SuiteDocument) -> Result<()> {
    // Report at most the first difference in each direction, in case order.
    ensure!(
        cases.keys().eq(values.keys()),
        SuiteFailure::SuiteInventoryMismatch {
            document,
            missing_case: cases
                .keys()
                .find(|name| !values.contains_key(*name))
                .cloned(),
            unexpected_case: values
                .keys()
                .find(|name| !cases.contains_key(*name))
                .cloned(),
        }
    );
    Ok(())
}

/// The exhausted work or byte allowance. Individual archives have a fixed ceiling.
#[derive(thiserror::Error, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteLimit {
    #[error("suite exceeds --max-total-steps")]
    TotalSteps,
    #[error("suite exceeds --max-evaluation-bytes")]
    EvaluationBytes,
    #[error("suite exceeds --max-archive-bytes")]
    ArchiveBytes,
    #[error("archive exceeds the per-file byte limit")]
    SingleArchiveBytes,
    #[error("conformance report exceeds --max-bytes")]
    ReportBytes,
}

pub(crate) const MAX_SINGLE_ARCHIVE_BYTES: u64 = 256 << 20;

impl SuiteWork {
    fn admit(&self, cases: &Cases) -> Result<u64> {
        ensure!(!cases.is_empty(), SuiteFailure::EmptySuite);
        let mut steps = self.max_total_steps;
        let mut bytes = self.max_evaluation_bytes;
        for case in cases.values() {
            let q = &case.query;
            let charge = (1 + q.arguments.len() as u64)
                .checked_mul(q.budget.max(1) as u64)
                .and_then(|steps| steps.checked_add(q.previous_receipts.len() as u64))
                .and_then(|steps| steps.checked_add(q.required_notices.len() as u64))
                .context("suite step charge overflow")?;
            steps = steps.checked_sub(charge).context(SuiteLimit::TotalSteps)?;
            bytes = bytes
                .checked_sub(q.byte_limit as u64)
                .context(SuiteLimit::EvaluationBytes)?;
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

    fn validate_name(name: &str) -> Result<()> {
        ensure!(
            !name.is_empty()
                && !name.starts_with('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)),
            SuiteFailure::InvalidSuiteArchiveName {
                archive: name.to_owned()
            }
        );
        Ok(())
    }

    pub(crate) fn file(&self, name: &str) -> Result<File> {
        use cap_fs_ext::{FollowSymlinks, OpenOptions, OpenOptionsFollowExt, OpenOptionsSyncExt};
        Self::validate_name(name)?;
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = self
            .0
            .open_with(name, &options)
            .with_context(|| format!("opening suite file {name}"))?
            .into_std();
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file(),
            SuiteFailure::InvalidSuiteFile {
                file: name.to_owned()
            }
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            ensure!(
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                SuiteFailure::InvalidSuiteFile {
                    file: name.to_owned()
                }
            );
        }
        Ok(file)
    }
}

fn validate_archive_name(name: &str) -> Result<()> {
    ensure!(
        name.ends_with(".nao"),
        SuiteFailure::InvalidSuiteArchiveName {
            archive: name.to_owned()
        }
    );
    SuiteDirectory::validate_name(name)
}

fn with_archive<T>(
    dir: &SuiteDirectory,
    name: &str,
    remaining: &mut u64,
    read: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T> {
    validate_archive_name(name)?;
    let limit = (*remaining).min(MAX_SINGLE_ARCHIVE_BYTES);
    let mut reader = dir.file(name)?.take(limit + 1);
    let value = read(&mut reader);
    let consumed = limit + 1 - reader.limit();
    ensure!(
        consumed <= limit,
        if limit == MAX_SINGLE_ARCHIVE_BYTES {
            SuiteLimit::SingleArchiveBytes
        } else {
            SuiteLimit::ArchiveBytes
        }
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

/// Stage only complete submissions. The byte limit includes the final newline.
struct ReportBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for ReportBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(std::io::Error::other(SuiteLimit::ReportBytes));
        }
        self.bytes.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.bytes.flush()
    }
}

pub(crate) fn report(
    dir: &SuiteDirectory,
    cases: &Cases,
    limit: usize,
    work: &SuiteWork,
    archive_budget: u64,
) -> Result<Vec<u8>> {
    let mut buf = ReportBuffer {
        bytes: Vec::new(),
        limit,
    };
    // Serialization into ReportBuffer has exactly one possible I/O error.
    // Keep input archive I/O failures separate from this output limit.
    let writing = |error: serde_json::Error| -> anyhow::Error {
        if error.is_io() {
            SuiteLimit::ReportBytes.into()
        } else {
            error.into()
        }
    };
    let mut serializer = serde_json::Serializer::pretty(&mut buf);
    let mut map = serializer
        .serialize_map(Some(cases.len()))
        .map_err(writing)?;
    visit_cases(dir, cases, work, archive_budget, |key, receipt| {
        map.serialize_entry(key, &receipt).map_err(writing)
    })?;
    map.end().map_err(writing)?;
    buf.write_all(b"\n").context(SuiteLimit::ReportBytes)?;
    Ok(buf.bytes)
}

fn visit_cases(
    dir: &SuiteDirectory,
    cases: &Cases,
    work: &SuiteWork,
    mut archive_budget: u64,
    mut visit: impl FnMut(&str, CaseReceipt) -> Result<()>,
) -> Result<()> {
    let mut groups = BTreeMap::<&str, (Id, Vec<_>)>::new();
    for (key, case) in cases.iter() {
        let (head, queries) = groups
            .entry(&case.archive)
            .or_insert((case.head, Vec::new()));
        case.validate(key, *head)?;
        queries.push((key, &case.query));
    }
    let mut remaining = work.admit(cases)?;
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
            let count = policies.entry(query.policy).or_insert_with(|| {
                archive
                    .read(&view, query.policy, "read")
                    .map_or(0, |policy| {
                        policy
                            .roles(crate::science::SYNTHESIS_ROLE)
                            .chain(policy.roles(crate::science::JUDGMENT_ROLE))
                            .count() as u64
                    })
            });
            let extra = count
                .checked_mul(query.budget.max(1) as u64)
                .context("suite step charge overflow")?;
            remaining = remaining
                .checked_sub(extra)
                .context(SuiteLimit::TotalSteps)?;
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
// Retain the submitted names in Grade::differences. Decode the key and the
// observed label here so both use the same schema and rejection boundary.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Pass,
    Fail,
    #[serde(rename = "fail+pass")]
    Mixed,
    #[serde(rename = "fail+unknown")]
    FailUnknown,
    #[serde(rename = "pass+unknown")]
    PassUnknown,
    #[serde(rename = "fail+pass+unknown")]
    MixedUnknown,
    Supported,
    Refuted,
    Contested,
    Unresolved,
    Unknown,
    Judgment,
}

impl Verdict {
    fn parse(case: &str, name: &str) -> Result<Self> {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
            .ok()
            .with_context(|| SuiteFailure::UnknownVerdict {
                case: case.to_owned(),
            })
    }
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
    pub evidence_failures: BTreeMap<String, EvidenceFailure>,
    pub by_family: BTreeMap<String, FamilyScore>,
}
#[derive(Default, Serialize)]
pub struct FamilyScore {
    pub total: usize,
    pub correct: usize,
}

/// Grade current-format receipts against the caller's case catalogue and trusted evidence key.
pub fn grade(cases: &Cases, evidence: &SuiteKey, submitted: &Submissions) -> Result<Grade> {
    ensure!(!cases.is_empty(), SuiteFailure::EmptySuite);
    check_inventory(cases, evidence, SuiteDocument::Evidence)?;
    check_inventory(cases, submitted, SuiteDocument::Submissions)?;
    let mut pins = BTreeMap::new();
    let mut grade = Grade {
        total: cases.len(),
        ..Grade::default()
    };
    for (id, case) in cases.iter() {
        case.validate(id, *pins.entry(&case.archive).or_insert(case.head))?;
        let expected = &evidence[id];
        let entry = &submitted[id];
        let got = verdict(&entry.receipt);
        Verdict::parse(id, &expected.verdict)?;
        let observed = Verdict::parse(id, &got)?;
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
            match observed {
                Verdict::Pass | Verdict::Supported => grade.incorrect_acceptance += 1,
                Verdict::Fail | Verdict::Refuted => grade.incorrect_rejection += 1,
                Verdict::Unknown | Verdict::Unresolved => grade.incorrect_abstention += 1,
                Verdict::Mixed
                | Verdict::FailUnknown
                | Verdict::PassUnknown
                | Verdict::MixedUnknown
                | Verdict::Contested
                | Verdict::Judgment => {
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
