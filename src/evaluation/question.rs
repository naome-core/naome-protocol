use super::{AssessmentScope, OpenTasks, Standing, default_byte_limit};
use crate::prelude::*;
use crate::store::BreadthFirst;
use crate::{
    execution::ReadbackAttestation,
    payload::CAPTURED_EVIDENCE_SCOPE,
    profile::PublicKey,
    science::{self, ProblemCode, RelationMatch, Relations},
    store::{Archive, BacklinkIndex, InventoryBudgetExceeded, InventoryReader, ReadBudget},
};

/// Causes that prevented a complete view at the selected snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionCoverageReason {
    /// More indexed incoming links were available than the candidate limit allowed.
    CandidateBudget,
    /// A record could not be examined within the record limit.
    RecordBudget,
    /// A distinct dependency exceeded the dependency limit.
    DependencyBudget,
    /// A required read exceeded the shared payload and access-check byte limit.
    ByteBudget,
    /// A candidate record could not be read or interpreted at this snapshot.
    UnavailableRecord,
    /// A linked input was unavailable at this snapshot.
    UnavailableInput,
    /// A selected relation could not be decided on one of its candidate edges.
    RelationUnknown,
}

use QuestionCoverageReason::*;

#[derive(Serialize)]
pub struct QuestionView {
    pub head: Id,
    pub question: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Id>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub relations: BTreeSet<RelationMatch>,
    /// Interpreter work charged across the whole view, including failed attempts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation_operations: Option<usize>,
    /// Distinct causes of relation_unknown. Never include a candidate or input ID.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub relation_problems: BTreeSet<ProblemCode>,
    pub records: Vec<QuestionRecord>,
    pub unavailable_inputs: IdSet,
    pub limited_coverage: bool,
    pub coverage_reasons: BTreeSet<QuestionCoverageReason>,
    pub unscanned_records_from: Option<Id>,
}

impl QuestionView {
    pub const BUDGET: std::ops::RangeInclusive<usize> = 1..=100_000;

    /// Reusing an already counted dependency is free even at the limit.
    fn dependency<'d>(
        &mut self,
        known: &'d mut BTreeMap<Id, Dependency>,
        budget: usize,
        id: Id,
    ) -> Option<&'d mut Dependency> {
        if known.len() < budget {
            return Some(known.entry(id).or_insert(Dependency::Counted));
        }
        let cached = known.get_mut(&id);
        if cached.is_none() {
            self.coverage_reasons.insert(DependencyBudget);
        }
        cached
    }

    fn report_relation(&mut self, result: Result<RelationMatch>) -> bool {
        match result {
            Ok(relation) => {
                self.relations.insert(relation);
                true
            }
            Err(error) => {
                self.coverage_reasons.insert(RelationUnknown);
                if error.is::<InventoryBudgetExceeded>() {
                    self.coverage_reasons.insert(ByteBudget);
                }
                if let Some(problem) = error.downcast_ref::<science::Problem>() {
                    self.relation_problems.insert(problem.kind());
                }
                false
            }
        }
    }

    /// Apply the recipient's readback signer policy to the signatures verified in this view.
    pub fn assess_readback_signers(&mut self, trusted: &BTreeSet<PublicKey>) {
        for signature in self
            .records
            .iter_mut()
            .flat_map(|record| &mut record.readback_attestations)
        {
            signature.signer_trusted = Some(trusted.contains(&signature.signer));
        }
    }
}

/// Interpretation of an assessment record in a question view, independent of scan coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentStatus {
    External,
    Native,
    InvalidNative,
}

#[derive(Serialize)]
pub struct QuestionRecord {
    pub id: Id,
    pub kind: Kind,
    pub subject: String,
    pub scope: String,
    pub text: Option<String>,
    /// The author's wording, kept separate from a structured proposition or rule label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authored_text: Option<String>,
    /// Links to visible records and verified evidence blobs checked within the budget.
    /// Descriptor chunks are summarised by `chunk_availability`.
    pub links: Vec<Link>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    /// Signatures over this occurrence that match its scope and the named public key.
    /// Trust in the signer is a separate decision for the recipient.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub readback_attestations: Vec<ReadbackAttestation>,
    /// Readability of the descriptor's referenced chunks at this horizon.
    /// Materialization separately checks their sequence, length and digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_availability: Option<ReadStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment_status: Option<AssessmentStatus>,
    pub reported_standing: Option<Standing>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judgment: Option<crate::science::Judgment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthesis: Option<crate::science::Synthesis>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub interpretations: BTreeMap<String, crate::science::Judgment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment_scope: Option<AssessmentScope>,
    /// Direct reassessments among the readable records reached at the enclosing horizon.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub visible_reassessments: Vec<Id>,
    pub open_checks: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_tasks: Option<OpenTasks>,
    /// Tasks attributed to the assessment's reported predecessor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carried_open_tasks: Option<OpenTasks>,
}

/// Structural navigation follows study links even before a recipient has
/// chosen whether to admit the method, checker or its inputs.
fn study_participant(document: &Document) -> bool {
    match document.kind {
        Kind::Occurrence => document
            .inputs
            .iter()
            .any(|e| matches!(e.role.as_str(), "unit" | "type" | "interpret")),
        Kind::Derivation | Kind::Mapping => document.has_role("method"),
        Kind::Argument => document.uses_program(),
        _ => false,
    }
}

fn anchors(document: &Document, role: &str) -> bool {
    match document.kind {
        Kind::Plan => role == "question",
        Kind::Claim => matches!(role, "question" | "plan"),
        Kind::Occurrence if role == "decision" => true,
        Kind::Occurrence | Kind::Derivation | Kind::Mapping => {
            matches!(role, "question" | "plan" | "context" | "occurrence")
        }
        Kind::Argument => {
            matches!(role, "claim" | "plan")
                || (science::STUDY_ROLES.contains(&role) && study_participant(document))
        }
        Kind::Assessment => matches!(role, "claim" | "argument"),
        Kind::Notice => crate::profile::notice_endpoint(role),
        Kind::Decision => matches!(role, "question" | "plan" | "claim" | "assessment"),
        Kind::Attestation => {
            role == "signed-original"
                && matches!(
                    attestation_role(document),
                    Some("readback" | "calibration" | "outcome")
                )
        }
        _ => false,
    }
}

fn is_support(document: &Document, link: &Link) -> bool {
    if link.role == "chunk" {
        return document.is_chunk_descriptor() && !link.target.is_record();
    }
    document.is_premise(&link.role)
        && !matches!(
            link.role.as_str(),
            "question"
                | "plan"
                | "context"
                | "policy"
                | "snapshot"
                | "profile"
                | "access"
                | "authority"
        )
}

/// A known missing input takes precedence over inputs that the budget did not reach.
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ReadStatus {
    Readable,
    Unexamined,
    Unavailable,
}

impl ReadStatus {
    fn of<T>(read: Result<T>) -> Self {
        match read {
            Ok(_) => Self::Readable,
            Err(error) if error.is::<InventoryBudgetExceeded>() => Self::Unexamined,
            Err(_) => Self::Unavailable,
        }
    }
}

fn attestation_role(document: &Document) -> Option<&str> {
    if document.kind != Kind::Attestation {
        return None;
    }
    document.text_field("role")
}

fn follows_signed_original(
    id: Id,
    signature: &Document,
    target: Id,
    original: &Document,
    readbacks: &mut BTreeMap<Id, ReadbackAttestation>,
) -> bool {
    let Some(role) = attestation_role(signature) else {
        return false;
    };
    let eligible = match (original.kind, role) {
        (Kind::Occurrence, "readback") => {
            let Ok(proof) =
                ReadbackAttestation::verify(id, signature, target, &original.scope, None)
            else {
                return false;
            };
            readbacks.insert(id, proof);
            return true;
        }
        (Kind::Occurrence, "outcome") => {
            original.one("type").is_ok() && original.fields.contains_key("values")
        }
        (Kind::Notice, "calibration") => {
            !super::DependencyCorrection::is_correction(original)
                && original.one("calibration").is_ok()
        }
        _ => false,
    };
    eligible
        && signature
            .attested_by(target, &original.scope, role, None)
            .is_ok()
}

#[derive(Default)]
struct RelatedRecords {
    readbacks: Vec<ReadbackAttestation>,
    reassessments: Vec<Id>,
    reported: bool,
}

enum Dependency {
    Counted,
    // A readable chunk may later be cited directly. Only the source read
    // verifies its bytes, and only that successful check exposes a link.
    Chunk,
    Checked(ReadStatus),
}

struct QuestionWalk<'a, 'db> {
    inventory: &'a InventoryReader<'db>,
    interpretation: Option<Relations<'a>>,
    view: QuestionView,
    index: Option<BacklinkIndex>,
    candidates_left: usize,
    backlinks: BTreeMap<Id, Vec<Id>>,
    documents: Documents,
    readbacks: BTreeMap<Id, ReadbackAttestation>,
    unavailable: IdSet,
    records_left: usize,
    dependency_limit: usize,
    dependencies: BTreeMap<Id, Dependency>,
    read_budget: ReadBudget,
}

impl QuestionWalk<'_, '_> {
    fn load(&mut self, id: Id, scanning: bool) -> Result<ReadStatus> {
        use ReadStatus::*;
        if self.documents.contains_key(&id) {
            return Ok(Readable);
        }
        if self.unavailable.contains(&id) {
            return Ok(Unavailable);
        }
        if !scanning && self.index.is_none() {
            let later = self
                .view
                .unscanned_records_from
                .is_some_and(|start| id >= start);
            return Ok(if later && self.inventory.contains(id)? {
                Unexamined
            } else {
                Unavailable
            });
        }
        if self.records_left == 0 {
            self.view.coverage_reasons.insert(RecordBudget);
            return Ok(Unexamined);
        }
        self.records_left -= 1;
        let result = self.inventory.read_bounded(id, &mut self.read_budget);
        let status = ReadStatus::of(result.map(|document| self.documents.insert(id, document)));
        if status == Unavailable {
            self.unavailable.insert(id);
        }
        Ok(self.track_limit(status))
    }

    // A scan can supersede an incomplete index pass. Reapply the byte limit
    // even on cached inputs if it still affects this view.
    fn track_limit(&mut self, status: ReadStatus) -> ReadStatus {
        if status == ReadStatus::Unexamined {
            self.view.coverage_reasons.insert(ByteBudget);
        }
        status
    }

    /// One dependency allowance covers both uses. A verified blob also
    /// satisfies a chunk, but a chunk grant does not establish a blob read.
    fn input(&mut self, id: Id, chunk: bool) -> Result<Option<ReadStatus>> {
        use Dependency::*;
        use ReadStatus::*;
        let Some(usage) = self
            .view
            .dependency(&mut self.dependencies, self.dependency_limit, id)
        else {
            return Ok(None);
        };
        let status = if id.is_record() {
            if chunk {
                Unavailable
            } else {
                self.load(id, false)?
            }
        } else {
            let status = match *usage {
                Checked(status) => status,
                Chunk if chunk => Readable,
                _ => {
                    let status = if chunk {
                        ReadStatus::of(self.inventory.readable_bounded(id, &mut self.read_budget))
                    } else {
                        ReadStatus::of(self.inventory.resolve_bounded(id, &mut self.read_budget))
                    };
                    *usage = if chunk && status == Readable {
                        Chunk
                    } else {
                        Checked(status)
                    };
                    status
                }
            };
            self.track_limit(status)
        };
        if status == Unavailable {
            self.view.unavailable_inputs.insert(id);
        }
        Ok(Some(status))
    }

    fn scan_remaining(&mut self) -> Result<()> {
        // The scan supersedes the partial index pass. Only limits still affecting
        // this scan and the subsequent walk should qualify the final report.
        self.view.coverage_reasons.clear();
        self.view.unavailable_inputs.clear();
        self.index = None;
        self.view.unscanned_records_from = self
            .inventory
            .scan_records(None, usize::MAX, |id| {
                Ok(self.load(id, true)? != ReadStatus::Unexamined)
            })?
            .map(|suffix| suffix.next);
        self.backlinks = BacklinkIndex::from_documents(&self.documents, |doc, edge| {
            anchors(doc, &edge.role)
                || self
                    .interpretation
                    .as_ref()
                    .is_some_and(|rules| rules.follows(&edge.role))
        });
        Ok(())
    }

    fn inbound(&mut self, target: Id, filter: impl Fn(&Document) -> bool) -> Result<Vec<Id>> {
        let candidates = if let Some(index) = &self.index {
            let mut ids =
                index.candidates(self.inventory, target, None, self.candidates_left + 1)?;
            if ids.len() > self.candidates_left {
                self.view.coverage_reasons.insert(CandidateBudget);
                ids.pop();
            }
            self.candidates_left -= ids.len();
            ids
        } else {
            self.backlinks.remove(&target).unwrap_or_default()
        };
        let mut related = Vec::new();
        for id in candidates.into_iter().filter(|id| id.is_record()) {
            if self.load(id, false)? != ReadStatus::Readable {
                continue;
            }
            let document = &self.documents[&id];
            let anchor = filter(document)
                && document
                    .inputs
                    .iter()
                    .any(|edge| edge.target == target && anchors(document, &edge.role))
                && (document.kind != Kind::Attestation
                    || self.documents.get(&target).is_some_and(|doc| {
                        follows_signed_original(id, document, target, doc, &mut self.readbacks)
                    }));
            let mut matched = false;
            if let Some(rules) = &mut self.interpretation
                && let Some(to) = self.documents.get(&target)
            {
                for edge in document.inputs.iter().filter(|e| e.target == target) {
                    rules.interpret(
                        id,
                        document,
                        edge,
                        to,
                        (self.inventory, &mut self.read_budget),
                        |result| matched |= self.view.report_relation(result),
                    );
                }
            }
            if anchor || matched {
                related.push(id);
            }
        }
        Ok(related)
    }

    fn related(&mut self) -> Result<IdSet> {
        let question = self.view.question;
        let mut anchors = BreadthFirst::new([question]);
        while let Some((id, _)) = anchors.pop() {
            if self.load(id, false)? == ReadStatus::Readable {
                if id == question || self.documents[&id].kind == Kind::Argument {
                    let claims = self.documents[&id]
                        .roles("claim")
                        .filter(|id| id.is_record());
                    anchors.extend(claims.map_while(|id| {
                        self.view
                            .dependency(&mut self.dependencies, self.dependency_limit, id)?;
                        Some(id)
                    }));
                }
                anchors.extend(self.inbound(id, |_| true)?);
            }
        }

        // All readable anchors have already been checked for incoming links.
        let mut evidence = BreadthFirst::new(
            anchors
                .seen
                .into_iter()
                .filter(|id| self.documents.contains_key(id)),
        );
        while let Some((id, depth)) = evidence.pop() {
            if depth > 0 {
                evidence.extend(self.inbound(id, is_evidence_followup)?);
            }
            // Blobs have no document to expand, but notices can cite their exact version.
            if !id.is_record() {
                continue;
            }
            // A typed input can carry its own study notes. Anchors already
            // reached in the first pass do not consume the evidence budget.
            let document = &self.documents[&id];
            let typed = study_participant(document);
            let inputs: Vec<_> = document
                .inputs
                .iter()
                .filter(|edge| {
                    is_support(document, edge)
                        || (typed
                            && edge.target.is_record()
                            && crate::science::STUDY_ROLES.contains(&edge.role.as_str())
                            && !evidence.seen.contains(&edge.target))
                })
                .map(|edge| (edge.target, edge.role == "chunk"))
                .collect();
            for (target, chunk) in inputs {
                let Some(status) = self.input(target, chunk)? else {
                    break;
                };
                // A citation remains a notice target after the blob is withdrawn.
                let follow = status == ReadStatus::Readable
                    || (!target.is_record() && status == ReadStatus::Unavailable);
                if follow {
                    evidence.extend([target]);
                }
            }
        }
        // Blob targets were visited for incoming notices, never as records.
        evidence.seen.retain(|id| id.is_record());
        Ok(evidence.seen)
    }

    fn report(mut self) -> Result<QuestionView> {
        if !self.index.as_ref().is_some_and(|index| index.complete) {
            if self.index.is_some() && self.interpretation.is_none() {
                self.related()?;
            }
            self.scan_remaining()?;
        }
        let related = self.related()?;
        let mut details = BTreeMap::<Id, RelatedRecords>::new();
        for &id in &related {
            let document = &self.documents[&id];
            if document.kind == Kind::Assessment
                && let Ok(previous) = document.one("reassessed-from")
            {
                details.entry(previous).or_default().reassessments.push(id);
            }
            if document.argument_method() == Some(super::Method::DefinedRule)
                && let Ok(target) = document.one("claim")
                && related.contains(&target)
                && let Some(claim) = self.documents.get(&target)
                && claim.kind == Kind::Claim
                && claim.same_context(document)
                && let Ok(validator) = claim.one(science::REPORT_ROLE)
                && document.one(science::RULE_ROLE).ok() == Some(validator)
            {
                for outcome in document.roles("outcome") {
                    if self
                        .documents
                        .get(&outcome)
                        .is_some_and(|doc| doc.same_context(claim))
                    {
                        details.entry(outcome).or_default().reported = true;
                    }
                }
            }
            if attestation_role(document) == Some("readback")
                && let Ok(target) = document.one("signed-original")
                && related.contains(&target)
                && let Some(occurrence) = self.documents.get(&target)
                && occurrence.kind == Kind::Occurrence
                // A proof can also be reached directly as a premise.
                && let Some(attestation) = self.readbacks.remove(&id).or_else(||
                    ReadbackAttestation::verify(id, document, target, &occurrence.scope, None).ok())
            {
                details
                    .entry(target)
                    .or_default()
                    .readbacks
                    .push(attestation);
            }
        }
        for &id in &related {
            let document = self
                .documents
                .remove(&id)
                .expect("related documents were read");
            let mut chunks = document
                .is_chunk_descriptor()
                .then_some(ReadStatus::Readable);
            if let Some(status) = &mut chunks {
                for id in document.roles("chunk") {
                    let current = self.input(id, true)?;
                    *status = (*status).max(current.unwrap_or(ReadStatus::Unexamined));
                }
            }
            self.view.records.push(question_record(
                id,
                document,
                &related,
                &self.dependencies,
                details.remove(&id).unwrap_or_default(),
                chunks,
            ));
        }
        if !self.unavailable.is_empty() {
            self.view.coverage_reasons.insert(UnavailableRecord);
        }
        if !self.view.unavailable_inputs.is_empty() {
            self.view.coverage_reasons.insert(UnavailableInput);
        }
        self.view.limited_coverage = !self.view.coverage_reasons.is_empty();
        self.view.relation_operations = self.interpretation.as_ref().map(Relations::operations);
        Ok(self.view)
    }
}

fn is_evidence_followup(document: &Document) -> bool {
    matches!(document.kind, Kind::Notice | Kind::Attestation)
        || (document.kind == Kind::Occurrence && document.scope == CAPTURED_EVIDENCE_SCOPE)
}

const CLAIM_WORDING: [&str; 3] = ["proposition", "statement", "title"];

/// Keep the author's gloss separate from the actual operands.
fn proposition(doc: &Document, reported: bool) -> Option<String> {
    if doc.kind == Kind::Claim && doc.report_rule()
        || (reported && doc.kind == Kind::Occurrence && doc.one("type").is_ok())
    {
        return match doc.fields.get("values") {
            Some(values) => Some(format!("Reported values {values}")),
            None if doc.kind == Kind::Claim => {
                Some("A source reports values under the declared rule.".into())
            }
            None => None,
        };
    }
    if doc.kind != Kind::Claim {
        return None;
    }
    let predicate = doc.text_field("predicate")?;
    if doc.builtin_predicate().is_none() || doc.has_role(science::GOAL_TYPE_ROLE) {
        return Some(match doc.formal_goal() {
            Ok(Some(goal)) => goal.value.to_string(),
            _ => predicate.into(),
        });
    }
    if doc.measures() && doc.fields.contains_key("compare") {
        return Some(super::IntervalTest::display_claim(doc));
    }
    let fields: BTreeMap<_, _> = doc
        .fields
        .iter()
        .filter(|(key, _)| !CLAIM_WORDING.contains(&key.as_str()))
        .collect();
    (fields.len() > 1).then(|| serde_json::to_string(&fields).expect("JSON fields"))
}

fn question_record(
    id: Id,
    mut document: Document,
    related: &IdSet,
    dependencies: &BTreeMap<Id, Dependency>,
    details: RelatedRecords,
    chunk_availability: Option<ReadStatus>,
) -> QuestionRecord {
    let (assessment_status, report) = if document.kind == Kind::Assessment {
        match super::replay::ReportedAssessment::read(&document) {
            Ok(Some(report)) => (Some(AssessmentStatus::Native), Some(report)),
            Ok(None) => (Some(AssessmentStatus::External), None),
            Err(_) => (Some(AssessmentStatus::InvalidNative), None),
        }
    } else {
        (None, None)
    };
    let (record, assessment_scope, carried_open_tasks) = report
        .map(|r| (r.receipt, Some(r.scope), r.carried))
        .unwrap_or_default();
    let proposition = proposition(&document, details.reported);
    let authored_text = proposition.as_ref().and_then(|_| {
        CLAIM_WORDING
            .iter()
            .find_map(|key| document.text_field(key))
            .map(str::to_owned)
    });
    let text = proposition.or_else(|| {
        (document.kind == Kind::Claim)
            .then_some("proposition")
            .into_iter()
            .chain(["title", "statement", "note", "predicate", "reason"])
            .chain(match document.kind {
                Kind::Question => Some("question"),
                Kind::Occurrence => Some("detail"),
                _ => None,
            })
            .find_map(|key| document.text_field(key))
            .map(str::to_owned)
    });
    let execution_status = document.execution_status();
    let mut links = std::mem::take(&mut document.inputs);
    links.retain(|link| {
        related.contains(&link.target)
            || (link.role != "chunk"
                && is_support(&document, link)
                && matches!(
                    dependencies.get(&link.target),
                    Some(Dependency::Checked(ReadStatus::Readable))
                ))
    });
    QuestionRecord {
        execution_status,
        readback_attestations: details.readbacks,
        chunk_availability,
        id,
        authored_text,
        kind: document.kind,
        subject: document.subject,
        scope: document.scope,
        text,
        links,
        assessment_status,
        reported_standing: record.result,
        open_checks: record.obligations(),
        judgment: record.judgment,
        synthesis: record.synthesis,
        interpretations: record.interpretations,
        visible_reassessments: details.reassessments,
        carried_open_tasks,
        open_tasks: assessment_scope.is_some().then_some(record.open_tasks),
        assessment_scope,
    }
}

impl Archive {
    /// Inspect a question at a pinned inventory. An optional recipient policy
    /// selects additional relations. This view makes no scientific assessment.
    pub fn question<'a>(
        &'a self,
        pin: impl Into<crate::store::Inventory<'a>>,
        question: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<QuestionView> {
        self.with_read_view(|| {
            self.inventory(pin)?
                .inspect_question(question, budget, default_byte_limit(), policy)
        })
    }
}

impl InventoryReader<'_> {
    fn inspect_question(
        &self,
        question: Id,
        budget: usize,
        bytes: usize,
        policy: Option<Id>,
    ) -> Result<QuestionView> {
        crate::store::InvalidScanBudget::check(budget, QuestionView::BUDGET)?;
        let head = self.id()?;
        let mut read_budget = ReadBudget::new(bytes);
        let root = self.read_bounded(question, &mut read_budget)?;
        ensure!(
            root.kind == Kind::Question,
            crate::store::ArchiveError::ExpectedQuestion
        );
        let definitions;
        let target;
        let interpretation = if let Some(id) = policy {
            let selected_policy = self.read_bounded(id, &mut read_budget)?;
            let roots = selected_policy
                .roles(science::RELATION_ROLE)
                .collect::<Vec<_>>();
            definitions = science::load_inputs(self, &roots, budget, &mut read_budget)?;
            target = root.clone();
            Some(Relations::new(
                &definitions,
                &selected_policy,
                &target,
                budget,
            )?)
        } else {
            None
        };
        QuestionWalk {
            inventory: self,
            interpretation,
            view: QuestionView {
                question,
                head,
                policy,
                relations: BTreeSet::new(),
                relation_operations: None,
                relation_problems: BTreeSet::new(),
                records: Vec::new(),
                unavailable_inputs: BTreeSet::new(),
                limited_coverage: false,
                coverage_reasons: BTreeSet::new(),
                unscanned_records_from: None,
            },
            index: self.backlink_index()?,
            candidates_left: budget,
            backlinks: BTreeMap::new(),
            documents: BTreeMap::from([(question, root)]),
            readbacks: BTreeMap::new(),
            unavailable: BTreeSet::new(),
            records_left: budget,
            dependency_limit: budget,
            dependencies: BTreeMap::new(),
            read_budget,
        }
        .report()
    }
}

#[cfg(test)]
mod tests;
