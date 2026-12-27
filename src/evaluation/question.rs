use super::{AssessmentScope, OpenTasks, Receipt, Standing, default_byte_limit};
use crate::{
    execution::ReadbackAttestation,
    payload::CAPTURED_EVIDENCE_SCOPE,
    profile::{Document, Kind, Link, PublicKey},
    science::{self, RelationMatch, Relations},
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
    pub records: Vec<QuestionRecord>,
    pub unavailable_inputs: BTreeSet<Id>,
    pub limited_coverage: bool,
    pub coverage_reasons: BTreeSet<QuestionCoverageReason>,
    pub unscanned_records_from: Option<Id>,
}

impl QuestionView {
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
        Kind::Notice => matches!(role, "target" | "calibration" | "source-version"),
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

fn follows_signed_original(signature: &Document, target: Id, original: &Document) -> bool {
    match original.kind {
        Kind::Occurrence if attestation_role(signature) == Some("outcome") => {
            original.one("type").is_ok()
                && original.fields.contains_key("values")
                && super::correction::signer_for_role(signature, target, &original.scope, "outcome")
                    .is_some()
        }
        Kind::Occurrence => attestation_role(signature) == Some("readback"),
        Kind::Notice
            if !super::DependencyCorrection::is_correction(original)
                && original.one("calibration").is_ok() =>
        {
            super::correction::calibration_signer(signature, target, &original.scope).is_some()
        }
        _ => false,
    }
}

struct QuestionWalk<'a, 'db> {
    inventory: &'a InventoryReader<'db>,
    interpretation: Option<(Id, Relations<'a>)>,
    relations: BTreeSet<RelationMatch>,
    backlinks: QuestionBacklinks,
    documents: BTreeMap<Id, Document>,
    unavailable: BTreeSet<Id>,
    records_left: usize,
    dependency_limit: usize,
    dependencies: BTreeMap<Id, Option<ReadStatus>>,
    verified_sources: BTreeSet<Id>,
    read_budget: ReadBudget,
    reasons: BTreeSet<QuestionCoverageReason>,
    unscanned_from: Option<Id>,
}

impl QuestionWalk<'_, '_> {
    fn examine(&mut self, id: Id) -> Result<ReadStatus> {
        if self.records_left == 0 {
            self.reasons.insert(QuestionCoverageReason::RecordBudget);
            return Ok(ReadStatus::Unexamined);
        }
        self.records_left -= 1;
        match self.inventory.read_bounded(id, &mut self.read_budget) {
            Ok(document) => {
                self.documents.insert(id, document);
                Ok(ReadStatus::Readable)
            }
            Err(error) if error.is::<InventoryBudgetExceeded>() => {
                self.reasons.insert(QuestionCoverageReason::ByteBudget);
                Ok(ReadStatus::Unexamined)
            }
            Err(_) => {
                self.unavailable.insert(id);
                Ok(ReadStatus::Unavailable)
            }
        }
    }

    fn load(&mut self, id: Id) -> Result<ReadStatus> {
        if self.documents.contains_key(&id) {
            return Ok(ReadStatus::Readable);
        }
        if self.unavailable.contains(&id) {
            return Ok(ReadStatus::Unavailable);
        }
        match self.backlinks {
            QuestionBacklinks::Indexed { .. } => self.examine(id),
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
                    || self.examine(id)? != ReadStatus::Unexamined)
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
                    index.candidates(self.inventory, target, *candidates_left + 1)?;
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
            if self.load(id)? == ReadStatus::Readable {
                let document = &self.documents[&id];
                let anchor = filter(document)
                    && document
                        .inputs
                        .iter()
                        .any(|edge| edge.target == target && anchors(document, &edge.role))
                    && (document.kind != Kind::Attestation
                        || self
                            .documents
                            .get(&target)
                            .is_some_and(|doc| follows_signed_original(document, target, doc)));
                let mut matched = false;
                if let Some((_, rules)) = &mut self.interpretation
                    && let Some(to) = self.documents.get(&target)
                {
                    for edge in document.inputs.iter().filter(|e| e.target == target) {
                        let result = rules.interpret(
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
                            |relation| {
                                self.relations.insert(relation);
                                matched = true;
                            },
                        );
                        if result.is_err() {
                            self.reasons.insert(QuestionCoverageReason::RelationUnknown);
                        }
                    }
                }
                if anchor || matched {
                    related.push(id);
                }
            }
        }
        Ok(related)
    }

    fn consider_dependency(&mut self, target: Id) -> bool {
        if self.dependencies.contains_key(&target) {
            return true;
        }
        if self.dependencies.len() == self.dependency_limit {
            self.reasons
                .insert(QuestionCoverageReason::DependencyBudget);
            return false;
        }
        self.dependencies.insert(target, None);
        true
    }

    fn claim_dependencies(&mut self, id: Id) -> Vec<Id> {
        let claims: Vec<_> = self.documents[&id]
            .roles("claim")
            .filter(|id| id.is_record())
            .collect();
        claims
            .into_iter()
            .take_while(|&id| self.consider_dependency(id))
            .collect()
    }

    fn blob_dependency(&mut self, id: Id, chunk: bool) -> ReadStatus {
        let state = self
            .dependencies
            .get_mut(&id)
            .expect("dependency was counted");
        // A chunk grant alone cannot establish that the same ID is usable as a
        // directly cited source. Upgrade that check once, in the same read view.
        if !chunk && *state == Some(ReadStatus::Readable) && !self.verified_sources.contains(&id) {
            *state = None;
        }
        let state = *state.get_or_insert_with(|| {
            let checked = if chunk {
                self.inventory.readable_bounded(id, &mut self.read_budget)
            } else {
                self.inventory
                    .resolve_bounded(id, &mut self.read_budget)
                    .map(|_| {
                        self.verified_sources.insert(id);
                    })
            };
            match checked {
                Ok(()) => ReadStatus::Readable,
                Err(error) if error.is::<InventoryBudgetExceeded>() => ReadStatus::Unexamined,
                Err(_) => ReadStatus::Unavailable,
            }
        });
        if state == ReadStatus::Unexamined {
            self.reasons.insert(QuestionCoverageReason::ByteBudget);
        }
        state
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
        let mut blob_sources = BTreeSet::new();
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
                Kind::Derivation | Kind::Mapping => document.roles("method").next().is_some(),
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
                if !target.is_record() {
                    let status = self.blob_dependency(target, chunk);
                    if status == ReadStatus::Unavailable {
                        unavailable_inputs.insert(target);
                    }
                    // A readable record still identifies the source after its bytes are withdrawn.
                    if status != ReadStatus::Unexamined && blob_sources.insert(target) {
                        evidence.push_back((target, true));
                    }
                    continue;
                }
                match self.load(target)? {
                    ReadStatus::Readable if related.insert(target) => {
                        evidence.push_back((target, true));
                    }
                    ReadStatus::Unavailable => {
                        unavailable_inputs.insert(target);
                    }
                    _ => {}
                }
            }
        }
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
                self.blob_dependency(target, true)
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
        let mut signatures: BTreeMap<Id, Vec<ReadbackAttestation>> = BTreeMap::new();
        let mut successors: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for &id in &related {
            let document = &self.documents[&id];
            if document.kind == Kind::Assessment
                && let Ok(previous) = document.one("reassessed-from")
            {
                successors.entry(previous).or_default().push(id);
            }
            if attestation_role(document) == Some("readback")
                && let Ok(target) = document.one("signed-original")
                && related.contains(&target)
                && let Some(occurrence) = self.documents.get(&target)
                && occurrence.kind == Kind::Occurrence
                && let Ok(attestation) =
                    ReadbackAttestation::verify(id, document, target, &occurrence.scope, None)
            {
                signatures.entry(target).or_default().push(attestation);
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
                    &self.verified_sources,
                    signatures.remove(id).unwrap_or_default(),
                    successors.remove(id).unwrap_or_default(),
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

fn question_record(
    id: Id,
    mut document: Document,
    related: &BTreeSet<Id>,
    verified_sources: &BTreeSet<Id>,
    readback_attestations: Vec<ReadbackAttestation>,
    visible_reassessments: Vec<Id>,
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
    let proposition = match document.kind {
        Kind::Claim
            if document.has_science_rule()
                || document
                    .roles(crate::science::GOAL_TYPE_ROLE)
                    .next()
                    .is_some() =>
        {
            let name = document.text_field("predicate");
            match name {
                Some(crate::science::GOAL_PREDICATE)
                    if document.fields.get("goal").is_some_and(|v| v.is_array()) =>
                {
                    Some(document.fields["goal"].to_string())
                }
                _ => name.map(str::to_owned),
            }
        }
        Kind::Claim
            if document.text_field("predicate").is_some()
                && !document.report_rule()
                && !document.fields.contains_key("compare") =>
        {
            // Keep the author's gloss separate from the actual operands, regardless
            // of the vocabulary or discipline of the author.
            let fields: BTreeMap<_, _> = document
                .fields
                .iter()
                .filter(|(key, _)| !matches!(key.as_str(), "proposition" | "statement" | "title"))
                .collect();
            (fields.len() > 1).then(|| serde_json::to_string(&fields).expect("JSON fields"))
        }
        _ => None,
    };
    let authored_text = proposition.as_ref().and_then(|_| {
        ["proposition", "statement", "title"]
            .into_iter()
            .find_map(|key| document.field(key).ok())
    });
    let text = proposition
        .or_else(|| match document.kind {
            Kind::Claim if document.report_rule() => Some(document.report_statement()),
            Kind::Claim if document.fields.contains_key("compare") => {
                Some(super::IntervalTest::display_claim(&document))
            }
            Kind::Occurrence
                if document.one("type").is_ok() && document.fields.contains_key("values") =>
            {
                Some(document.report_statement())
            }
            _ => None,
        })
        .or_else(|| {
            (document.kind == Kind::Claim)
                .then(|| document.field("proposition").ok())
                .flatten()
        })
        .or_else(|| {
            ["title", "statement", "note", "predicate", "reason"]
                .into_iter()
                .find_map(|key| document.field(key).ok())
        })
        .or_else(|| match document.kind {
            Kind::Question => document.field("question").ok(),
            Kind::Occurrence => document.field("detail").ok(),
            _ => None,
        });
    let mut links = std::mem::take(&mut document.inputs);
    links.retain(|link| {
        related.contains(&link.target)
            || (link.role != "chunk"
                && is_support(&document, link)
                && verified_sources.contains(&link.target))
    });
    QuestionRecord {
        execution_status: if document.kind == Kind::Occurrence {
            document.field("execution").ok()
        } else {
            None
        },
        readback_attestations,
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
        open_checks: record
            .as_ref()
            .map(Receipt::obligations)
            .unwrap_or_default(),
        visible_reassessments,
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
        ensure!(
            (1..=100_000).contains(&budget),
            "question scan budget must be between 1 and 100000"
        );
        let head = inventory.id()?;
        let mut read_budget = ReadBudget::new(bytes);
        let root = inventory.read_bounded(question, &mut read_budget)?;
        ensure!(root.kind == Kind::Question, "expected a question record");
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
            backlinks,
            documents: BTreeMap::from([(question, root)]),
            unavailable: BTreeSet::new(),
            records_left: budget,
            dependency_limit: budget,
            dependencies: BTreeMap::new(),
            verified_sources: BTreeSet::new(),
            read_budget,
            reasons: BTreeSet::new(),
            unscanned_from: None,
        }
        .report(head, question)
    }
}

#[cfg(test)]
mod tests;
