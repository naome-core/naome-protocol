use super::{AssessmentScope, OpenTasks, Receipt, Standing, default_byte_limit};
use crate::{
    executor::ReadbackAttestation,
    payload::CAPTURED_EVIDENCE_SCOPE,
    profile::{DependencyRole, Document, Kind, Link, PublicKey},
    store::{
        Archive, BacklinkIndex, InventoryBudgetExceeded, InventoryReadBudget, InventoryReader,
        Snapshot,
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
}

#[derive(Serialize)]
pub struct QuestionView {
    pub head: Id,
    pub question: Id,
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
    /// The author's wording when the native sample count is rendered from its operands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authored_text: Option<String>,
    /// Links to visible records and readable evidence blobs checked within the budget.
    /// Descriptor chunks are summarised by `chunk_availability`.
    pub links: Vec<Link>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_status: Option<String>,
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
        Kind::Plan | Kind::Selection => role == "question",
        Kind::Claim => matches!(role, "question" | "plan"),
        Kind::Occurrence if role == "decision" => true,
        Kind::Occurrence | Kind::Derivation => {
            matches!(role, "question" | "plan" | "context" | "occurrence")
        }
        Kind::Argument => matches!(role, "claim" | "plan"),
        Kind::Assessment => matches!(role, "claim" | "argument"),
        Kind::Notice => matches!(role, "target" | "calibration" | "source-version"),
        Kind::Decision => matches!(role, "question" | "plan" | "claim" | "assessment"),
        Kind::Closure => matches!(role, "plan" | "decision" | "occurrence"),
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
    matches!(
        document.dependency_role(link),
        DependencyRole::Evidence | DependencyRole::Outcome
    ) && !matches!(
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
    document.fields.get("role")?.as_str()
}

fn follows_signed_original(signature: &Document, target: Id, original: &Document) -> bool {
    match original.kind {
        Kind::Occurrence if attestation_role(signature) == Some("outcome") => {
            original.one("target-profile").is_ok()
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

struct QuestionWalk<'a> {
    inventory: InventoryReader<'a>,
    backlinks: QuestionBacklinks,
    documents: BTreeMap<Id, Document>,
    unavailable: BTreeSet<Id>,
    records_left: usize,
    dependency_limit: usize,
    dependencies: BTreeMap<Id, Option<ReadStatus>>,
    read_budget: InventoryReadBudget,
    reasons: BTreeSet<QuestionCoverageReason>,
    unscanned_from: Option<Id>,
}

impl QuestionWalk<'_> {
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
        let mut after = None;
        'scan: loop {
            let page = self.inventory.records_after(after, 32)?;
            if page.is_empty() {
                break;
            }
            after = page.last().copied();
            for id in page {
                if self.documents.contains_key(&id) || self.unavailable.contains(&id) {
                    continue;
                }
                if self.examine(id)? == ReadStatus::Unexamined {
                    self.unscanned_from = Some(id);
                    break 'scan;
                }
            }
        }
        let mut backlinks: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for (&id, document) in &self.documents {
            for edge in document
                .inputs
                .iter()
                .filter(|edge| anchors(document, &edge.role))
            {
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
                    index.candidates(&self.inventory, target, *candidates_left + 1)?;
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
                if filter(document)
                    && document
                        .inputs
                        .iter()
                        .any(|edge| edge.target == target && anchors(document, &edge.role))
                    && (document.kind != Kind::Attestation
                        || self
                            .documents
                            .get(&target)
                            .is_some_and(|doc| follows_signed_original(document, target, doc)))
                {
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

    fn blob_dependency(&mut self, id: Id) -> ReadStatus {
        let state = self
            .dependencies
            .get_mut(&id)
            .expect("dependency was counted");
        let state = *state.get_or_insert_with(|| {
            match self.inventory.readable_bounded(id, &mut self.read_budget) {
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
            let inputs: Vec<_> = self.documents[&id]
                .inputs
                .iter()
                .filter(|edge| is_support(&self.documents[&id], edge))
                .map(|edge| edge.target)
                .collect();
            for target in inputs {
                if !self.consider_dependency(target) {
                    break;
                }
                if !target.is_record() {
                    let status = self.blob_dependency(target);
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
                self.blob_dependency(target)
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
                self.related(question)?;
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
                    &self.dependencies,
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
    dependencies: &BTreeMap<Id, Option<ReadStatus>>,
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
    let (record, assessment_scope, carried_open_tasks) = match report {
        Some(report) => (Some(report.receipt), Some(report.scope), report.carried),
        None => (None, None, None),
    };
    let sample_count = super::science::display_sample_count(&document);
    let authored_text = sample_count.as_ref().and_then(|_| {
        ["proposition", "statement", "title"]
            .into_iter()
            .find_map(|key| document.field(key).ok())
    });
    let text = sample_count
        .or_else(|| super::finite_sets::display_claim(&document))
        .or_else(|| super::measurement::Predicate::display_claim(&document))
        .or_else(|| super::science::RawChange::display_claim(&document))
        .or_else(|| super::typed_outcome::display(&document))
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
            Kind::Closure => document.field("result").ok(),
            _ => None,
        });
    let mut links = std::mem::take(&mut document.inputs);
    links.retain(|link| {
        related.contains(&link.target)
            || (link.role != "chunk"
                && is_support(&document, link)
                && dependencies.get(&link.target) == Some(&Some(ReadStatus::Readable)))
    });
    QuestionRecord {
        selection_status: if document.kind == Kind::Selection {
            document.field("status").ok()
        } else {
            None
        },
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
    /// Inspect a question in the explicitly selected or active search snapshot.
    pub fn question_at(
        &self,
        head: Option<Id>,
        question: Id,
        budget: usize,
    ) -> Result<QuestionView> {
        self.with_read_view(|| {
            let inventory = self.inventory_reader(self.selected_search_id(head)?)?;
            self.inspect_question(inventory, question, budget, default_byte_limit())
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
            snapshot.ensure_hydrated()?;
            self.inspect_question(
                InventoryReader::materialized(self, snapshot),
                question,
                budget,
                default_byte_limit(),
            )
        })
    }

    fn inspect_question(
        &self,
        inventory: InventoryReader<'_>,
        question: Id,
        budget: usize,
        bytes: usize,
    ) -> Result<QuestionView> {
        ensure!(
            (1..=100_000).contains(&budget),
            "question scan budget must be between 1 and 100000"
        );
        let head = inventory.id()?;
        let mut read_budget = InventoryReadBudget::new(bytes);
        let root = inventory.read_bounded(question, &mut read_budget)?;
        ensure!(root.kind == Kind::Question, "expected a question record");
        let backlinks = match self.backlink_index(head)? {
            Some(index) => QuestionBacklinks::Indexed {
                index,
                candidates_left: budget,
            },
            None => QuestionBacklinks::Scanned(BTreeMap::new()),
        };
        QuestionWalk {
            inventory,
            backlinks,
            documents: BTreeMap::from([(question, root)]),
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
mod tests {
    use super::*;
    use crate::profile::{PROFILE, PUBLIC, link};
    use serde_json::json;

    #[test]
    fn question_budget_bounds_forward_blob_probes() -> Result<()> {
        let archive = Archive::memory()?;
        let members: Vec<_> = (0_u8..64).map(|n| Id::blob(&[n])).collect();
        let document = Document::new(
            Kind::Question,
            "question with unavailable evidence",
            "test",
            json!({}),
            members.iter().map(|&id| link("evidence", id)).collect(),
        )?;
        let question = archive.document(&document, Id::blob(PUBLIC))?;
        let snapshot = archive.snapshot("dependency budget", Default::default())?;
        let report = archive.question_view(&snapshot, question, 1)?;
        assert_eq!(report.unavailable_inputs, [members[0]].into());
        assert!(report.limited_coverage);
        let report = archive.question_view(&snapshot, question, members.len())?;
        assert_eq!(report.unavailable_inputs, members.into_iter().collect());
        Ok(())
    }

    #[test]
    fn payload_budget_charges_the_root_profile_and_reused_acl() -> Result<()> {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let policy =
            serde_json::to_vec(&json!({"version": 1, "purposes": ["read", "x".repeat(4096)]}))?;
        let acl = archive.blob(&policy, public)?.id;
        let question = archive.document(
            &Document::new(Kind::Question, "test question", "test", json!({}), vec![])?,
            acl,
        )?;
        let mut candidates = 0;
        for name in ["first plan", "second plan"] {
            let id = archive.document(
                &Document::new(
                    Kind::Plan,
                    name,
                    "test",
                    json!({}),
                    vec![link("question", question)],
                )?,
                acl,
            )?;
            candidates += archive.size(id)?;
        }
        let snapshot = archive.snapshot("question scope", Default::default())?;
        let root_bytes = archive.size(question)? + policy.len() + PROFILE.len() + PUBLIC.len();
        let inspect = |bytes| {
            archive.with_read_view(|| {
                archive.inspect_question(
                    InventoryReader::materialized(&archive, &snapshot),
                    question,
                    8,
                    bytes,
                )
            })
        };
        assert!(
            matches!(inspect(root_bytes - 1), Err(error) if error.is::<InventoryBudgetExceeded>())
        );
        let limited = inspect(root_bytes + candidates - 1)?;
        assert_eq!(limited.records.len(), 2);
        assert_eq!(
            limited.coverage_reasons,
            [QuestionCoverageReason::ByteBudget].into()
        );
        assert!(limited.limited_coverage);
        let complete = inspect(root_bytes + candidates)?;
        assert_eq!(complete.records.len(), 3);
        assert!(!complete.limited_coverage);
        Ok(())
    }
}
