use super::{AssessmentScope, OpenTasks, Receipt, Standing, default_byte_limit};
use crate::{
    execution::ReadbackAttestation,
    payload::CAPTURED_EVIDENCE_SCOPE,
    profile::{Document, Kind, Link, PublicKey},
    science::{self, ProblemCode, RelationMatch, Relations},
    store::{
        Archive, BacklinkIndex, InventoryBudgetExceeded, InventoryReader, ReadBudget, Snapshot,
    },
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    pub unavailable_inputs: BTreeSet<Id>,
    pub limited_coverage: bool,
    pub coverage_reasons: BTreeSet<QuestionCoverageReason>,
    pub unscanned_records_from: Option<Id>,
}

impl QuestionView {
    pub const BUDGET: std::ops::RangeInclusive<usize> = 1..=100_000;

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
                || (document.text_field("method") == Some(crate::science::METHOD)
                    && crate::science::STUDY_ROLES.contains(&role))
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
    document.is_premise(link)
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

enum QuestionBacklinks {
    Indexed {
        index: BacklinkIndex,
        candidates_left: usize,
    },
    Scanned(BTreeMap<Id, BTreeSet<Id>>),
}

/// A known missing input takes precedence over inputs that the budget did not reach.
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ReadStatus {
    Readable,
    Unexamined,
    Unavailable,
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
    match original.kind {
        Kind::Occurrence if attestation_role(signature) == Some("outcome") => {
            original.one("type").is_ok()
                && original.fields.contains_key("values")
                && signature
                    .attested_by(target, &original.scope, "outcome", None)
                    .is_ok()
        }
        Kind::Occurrence if attestation_role(signature) == Some("readback") => {
            let Ok(proof) =
                ReadbackAttestation::verify(id, signature, target, &original.scope, None)
            else {
                return false;
            };
            readbacks.insert(id, proof);
            true
        }
        Kind::Notice
            if !super::DependencyCorrection::is_correction(original)
                && original.one("calibration").is_ok() =>
        {
            signature
                .attested_by(target, &original.scope, "calibration", None)
                .is_ok()
        }
        _ => false,
    }
}

#[derive(Default)]
struct RelatedRecords {
    readbacks: Vec<ReadbackAttestation>,
    reassessments: Vec<Id>,
    reported: bool,
}

#[derive(Default)]
enum Dependency {
    #[default]
    Counted,
    // A readable chunk may later be cited directly. Only the source read
    // verifies its bytes, and only that successful check exposes a link.
    Chunk,
    Checked(ReadStatus),
}

struct QuestionWalk<'a, 'db> {
    inventory: &'a InventoryReader<'db>,
    interpretation: Option<(Id, Relations<'a>)>,
    relations: BTreeSet<RelationMatch>,
    relation_problems: BTreeSet<ProblemCode>,
    backlinks: QuestionBacklinks,
    documents: BTreeMap<Id, Document>,
    readbacks: BTreeMap<Id, ReadbackAttestation>,
    unavailable: BTreeSet<Id>,
    records_left: usize,
    dependency_limit: usize,
    dependencies: BTreeMap<Id, Dependency>,
    read_budget: ReadBudget,
    reasons: BTreeSet<QuestionCoverageReason>,
    unscanned_from: Option<Id>,
}

impl QuestionWalk<'_, '_> {
    fn examine(&mut self, id: Id, chunk: bool) -> ReadStatus {
        use Dependency::*;
        use ReadStatus::*;
        let checked = |result: Result<()>| match result {
            Ok(()) => Readable,
            Err(error) if error.is::<InventoryBudgetExceeded>() => Unexamined,
            Err(_) => Unavailable,
        };
        let status = if id.is_record() {
            if self.records_left == 0 {
                self.reasons.insert(QuestionCoverageReason::RecordBudget);
                return Unexamined;
            }
            self.records_left -= 1;
            checked(
                self.inventory
                    .read_bounded(id, &mut self.read_budget)
                    .map(|doc| {
                        self.documents.insert(id, doc);
                    }),
            )
        } else {
            let usage = self
                .dependencies
                .get_mut(&id)
                .expect("dependency was counted");
            match *usage {
                Checked(status) => status,
                Chunk if chunk => Readable,
                _ => {
                    let read = if chunk {
                        self.inventory.readable_bounded(id, &mut self.read_budget)
                    } else {
                        self.inventory
                            .resolve_bounded(id, &mut self.read_budget)
                            .map(drop)
                    };
                    let status = checked(read);
                    *usage = if chunk && status == Readable {
                        Chunk
                    } else {
                        Checked(status)
                    };
                    status
                }
            }
        };
        // A scan can supersede an incomplete index pass. Reapply the limit
        // even on cached inputs if it still affects this view.
        if status == Unexamined {
            self.reasons.insert(QuestionCoverageReason::ByteBudget);
        } else if status == Unavailable && id.is_record() {
            self.unavailable.insert(id);
        }
        status
    }

    fn load(&mut self, id: Id) -> Result<ReadStatus> {
        if self.documents.contains_key(&id) {
            return Ok(ReadStatus::Readable);
        }
        if self.unavailable.contains(&id) {
            return Ok(ReadStatus::Unavailable);
        }
        match self.backlinks {
            QuestionBacklinks::Indexed { .. } => Ok(self.examine(id, false)),
            QuestionBacklinks::Scanned(_) => {
                if self.unscanned_from.is_some_and(|start| id >= start)
                    && self.inventory.contains(id)?
                {
                    Ok(ReadStatus::Unexamined)
                } else {
                    Ok(ReadStatus::Unavailable)
                }
            }
        }
    }

    fn scan_remaining(&mut self) -> Result<()> {
        // The scan supersedes the partial index pass. Only limits still affecting
        // this scan and the subsequent walk should qualify the final report.
        self.reasons.clear();
        self.unscanned_from = self
            .inventory
            .scan_records(None, usize::MAX, |id| {
                Ok(self.documents.contains_key(&id)
                    || self.unavailable.contains(&id)
                    || self.examine(id, false) != ReadStatus::Unexamined)
            })?
            .map(|suffix| suffix.next);
        let mut backlinks: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for (&id, document) in &self.documents {
            for edge in document.inputs.iter().filter(|edge| {
                anchors(document, &edge.role)
                    || self
                        .interpretation
                        .as_ref()
                        .is_some_and(|(_, rules)| rules.follows(&edge.role))
            }) {
                backlinks.entry(edge.target).or_default().insert(id);
            }
        }
        self.backlinks = QuestionBacklinks::Scanned(backlinks);
        Ok(())
    }

    fn inbound(&mut self, target: Id, filter: impl Fn(&Document) -> bool) -> Result<Vec<Id>> {
        let candidates = match &mut self.backlinks {
            QuestionBacklinks::Indexed {
                index,
                candidates_left,
            } => {
                let mut candidates =
                    index.candidates(self.inventory, target, None, *candidates_left + 1)?;
                if candidates.len() > *candidates_left {
                    self.reasons.insert(QuestionCoverageReason::CandidateBudget);
                    candidates.pop();
                }
                *candidates_left -= candidates.len();
                candidates
            }
            QuestionBacklinks::Scanned(backlinks) => backlinks
                .remove(&target)
                .unwrap_or_default()
                .into_iter()
                .collect(),
        };
        let mut related = Vec::new();
        for id in candidates.into_iter().filter(|id| id.is_record()) {
            if self.load(id)? != ReadStatus::Readable {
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
            if let Some((_, rules)) = &mut self.interpretation
                && let Some(to) = self.documents.get(&target)
            {
                for edge in document.inputs.iter().filter(|e| e.target == target) {
                    rules.interpret(
                        id,
                        document,
                        edge,
                        to,
                        |unit, budget| {
                            science::load_inputs(
                                self.inventory,
                                &[unit],
                                budget,
                                &mut self.read_budget,
                            )
                        },
                        |result| match result {
                            Ok(relation) => {
                                self.relations.insert(relation);
                                matched = true;
                            }
                            Err(error) => {
                                self.reasons.insert(QuestionCoverageReason::RelationUnknown);
                                if error.is::<InventoryBudgetExceeded>() {
                                    self.reasons.insert(QuestionCoverageReason::ByteBudget);
                                }
                                if let Some(problem) = error.downcast_ref::<science::Problem>() {
                                    self.relation_problems.insert(problem.kind());
                                }
                            }
                        },
                    );
                }
            }
            if anchor || matched {
                related.push(id);
            }
        }
        Ok(related)
    }

    fn consider_dependency(&mut self, target: Id) -> bool {
        if self.dependencies.len() < self.dependency_limit {
            self.dependencies.entry(target).or_default();
        } else if !self.dependencies.contains_key(&target) {
            self.reasons
                .insert(QuestionCoverageReason::DependencyBudget);
            return false;
        }
        true
    }

    fn claim_dependencies(&mut self, id: Id) -> impl Iterator<Item = Id> + '_ {
        let claims: Vec<_> = self.documents[&id]
            .roles("claim")
            .filter(|id| id.is_record())
            .collect();
        claims
            .into_iter()
            .take_while(|&id| self.consider_dependency(id))
    }

    fn related(&mut self, question: Id) -> Result<(BTreeSet<Id>, BTreeSet<Id>)> {
        let mut related = BTreeSet::new();
        let mut queue = VecDeque::from([question]);
        queue.extend(self.claim_dependencies(question));
        while let Some(id) = queue.pop_front() {
            if self.load(id)? == ReadStatus::Readable && related.insert(id) {
                if self.documents[&id].kind == Kind::Argument {
                    queue.extend(self.claim_dependencies(id));
                }
                queue.extend(self.inbound(id, |_| true)?);
            }
        }

        let mut unavailable_inputs = BTreeSet::new();
        // The first pass already inspected incoming links for every anchor.
        let mut evidence: VecDeque<_> = related.iter().map(|&id| (id, false)).collect();
        while let Some((id, inspect_followups)) = evidence.pop_front() {
            if inspect_followups {
                for child in self.inbound(id, is_evidence_followup)? {
                    if related.insert(child) {
                        evidence.push_back((child, true));
                    }
                }
            }
            // Blobs have no document to expand, but notices can cite their exact version.
            if !id.is_record() {
                continue;
            }
            // A typed input can carry its own study notes. Anchors already
            // reached in the first pass do not consume the evidence budget.
            let document = &self.documents[&id];
            let typed = match document.kind {
                Kind::Occurrence => document
                    .inputs
                    .iter()
                    .any(|e| matches!(e.role.as_str(), "unit" | "type" | "interpret")),
                Kind::Derivation | Kind::Mapping => document.has_role("method"),
                Kind::Argument => document.text_field("method") == Some(crate::science::METHOD),
                _ => false,
            };
            let inputs: Vec<_> = document
                .inputs
                .iter()
                .filter(|edge| {
                    is_support(document, edge)
                        || (typed
                            && edge.target.is_record()
                            && crate::science::STUDY_ROLES.contains(&edge.role.as_str())
                            && !related.contains(&edge.target))
                })
                .map(|edge| (edge.target, edge.role == "chunk"))
                .collect();
            for (target, chunk) in inputs {
                if !self.consider_dependency(target) {
                    break;
                }
                let record = target.is_record();
                let status = if record {
                    self.load(target)?
                } else {
                    self.examine(target, chunk)
                };
                if status == ReadStatus::Unavailable {
                    unavailable_inputs.insert(target);
                }
                // A readable record still identifies the source after its bytes are withdrawn.
                let follow = status == ReadStatus::Readable
                    || (!record && status == ReadStatus::Unavailable);
                if follow && related.insert(target) {
                    evidence.push_back((target, true));
                }
            }
        }
        // Blob targets were visited for incoming notices, never as records.
        related.retain(|id| id.is_record());
        Ok((related, unavailable_inputs))
    }

    fn chunk_availability(
        &mut self,
        targets: impl Iterator<Item = Id>,
        unavailable_inputs: &mut BTreeSet<Id>,
    ) -> ReadStatus {
        let mut status = ReadStatus::Readable;
        for target in targets {
            if !self.consider_dependency(target) {
                status = status.max(ReadStatus::Unexamined);
                continue;
            }
            let state = if target.is_record() {
                ReadStatus::Unavailable
            } else {
                self.examine(target, true)
            };
            if state == ReadStatus::Unavailable {
                unavailable_inputs.insert(target);
            }
            status = status.max(state);
        }
        status
    }

    fn report(mut self, head: Id, question: Id) -> Result<QuestionView> {
        match &self.backlinks {
            QuestionBacklinks::Indexed { index, .. } if index.complete => {}
            QuestionBacklinks::Indexed { .. } => {
                if self.interpretation.is_none() {
                    self.related(question)?;
                }
                self.scan_remaining()?;
            }
            QuestionBacklinks::Scanned(_) => self.scan_remaining()?,
        }
        let (related, mut unavailable_inputs) = self.related(question)?;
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
        let records = related
            .iter()
            .map(|id| {
                let document = self
                    .documents
                    .remove(id)
                    .expect("related documents were read");
                let chunk_availability = document.is_chunk_descriptor().then(|| {
                    self.chunk_availability(document.roles("chunk"), &mut unavailable_inputs)
                });
                question_record(
                    *id,
                    document,
                    &related,
                    &self.dependencies,
                    details.remove(id).unwrap_or_default(),
                    chunk_availability,
                )
            })
            .collect();
        if !self.unavailable.is_empty() {
            self.reasons
                .insert(QuestionCoverageReason::UnavailableRecord);
        }
        if !unavailable_inputs.is_empty() {
            self.reasons
                .insert(QuestionCoverageReason::UnavailableInput);
        }
        Ok(QuestionView {
            head,
            question,
            relation_operations: self.interpretation.as_ref().map(|(_, r)| r.operations()),
            relation_problems: self.relation_problems,
            policy: self.interpretation.map(|(policy, _)| policy),
            relations: self.relations,
            records,
            limited_coverage: !self.reasons.is_empty(),
            coverage_reasons: self.reasons,
            unavailable_inputs,
            unscanned_records_from: self.unscanned_from,
        })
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
    if doc.has_science_rule() || doc.has_role(science::GOAL_TYPE_ROLE) {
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
    related: &BTreeSet<Id>,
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
    let (mut record, assessment_scope, carried_open_tasks) = match report {
        Some(report) => (Some(report.receipt), Some(report.scope), report.carried),
        None => (None, None, None),
    };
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
        reported_standing: record.as_ref().and_then(|r| r.result),
        judgment: record.as_mut().and_then(|r| r.judgment.take()),
        synthesis: record.as_mut().and_then(|r| r.synthesis.take()),
        interpretations: record
            .as_mut()
            .map(|r| std::mem::take(&mut r.interpretations))
            .unwrap_or_default(),
        open_checks: record
            .as_ref()
            .map(Receipt::obligations)
            .unwrap_or_default(),
        visible_reassessments: details.reassessments,
        carried_open_tasks,
        open_tasks: record.map(|r| r.open_tasks),
        assessment_scope,
    }
}

impl Archive {
    /// Inspect a question in the selected snapshot or the default archive view.
    pub fn question_at(
        &self,
        head: Option<Id>,
        question: Id,
        budget: usize,
    ) -> Result<QuestionView> {
        self.question_with_policy(head, question, budget, None)
    }

    /// Follow additional incoming edges under exact relation definitions
    /// selected by the recipient. This view makes no scientific assessment.
    pub fn question_with_policy(
        &self,
        head: Option<Id>,
        question: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<QuestionView> {
        self.with_read_view(|| {
            let inventory = self.inventory_reader(self.question_head(head)?)?;
            self.inspect_question(inventory, question, budget, default_byte_limit(), policy)
        })
    }

    /// Find the declared research around a question within a readable, bounded snapshot.
    pub fn question_view(
        &self,
        snapshot: &Snapshot,
        question: Id,
        budget: usize,
    ) -> Result<QuestionView> {
        self.with_read_view(|| {
            self.inspect_question(
                InventoryReader::materialized(self, snapshot),
                question,
                budget,
                default_byte_limit(),
                None,
            )
        })
    }

    fn inspect_question(
        &self,
        inventory: InventoryReader<'_>,
        question: Id,
        budget: usize,
        bytes: usize,
        policy: Option<Id>,
    ) -> Result<QuestionView> {
        crate::store::InvalidScanBudget::check(budget, QuestionView::BUDGET)?;
        let head = inventory.id()?;
        let mut read_budget = ReadBudget::new(bytes);
        let root = inventory.read_bounded(question, &mut read_budget)?;
        ensure!(
            root.kind == Kind::Question,
            crate::store::ArchiveError::ExpectedQuestion
        );
        let definitions;
        let target;
        let selected_policy;
        let interpretation = if let Some(id) = policy {
            selected_policy = inventory.read_bounded(id, &mut read_budget)?;
            let roots = selected_policy
                .roles(science::RELATION_ROLE)
                .collect::<Vec<_>>();
            definitions = science::load_inputs(&inventory, &roots, budget, &mut read_budget)?;
            target = root.clone();
            Some((
                id,
                Relations::new(&definitions, &selected_policy, &target, budget)?,
            ))
        } else {
            None
        };
        let backlinks = match self.backlink_index(head)? {
            Some(index) => QuestionBacklinks::Indexed {
                index,
                candidates_left: budget,
            },
            None => QuestionBacklinks::Scanned(BTreeMap::new()),
        };
        QuestionWalk {
            inventory: &inventory,
            interpretation,
            relations: BTreeSet::new(),
            relation_problems: BTreeSet::new(),
            backlinks,
            documents: BTreeMap::from([(question, root)]),
            readbacks: BTreeMap::new(),
            unavailable: BTreeSet::new(),
            records_left: budget,
            dependency_limit: budget,
            dependencies: BTreeMap::new(),
            read_budget,
            reasons: BTreeSet::new(),
            unscanned_from: None,
        }
        .report(head, question)
    }
}

#[cfg(test)]
mod tests;
