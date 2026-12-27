use super::{
    Assessment, AssessmentCoverage, OpenTaskKey, OpenTasks, Query, ReadInventory, Receipt,
    Standing, assess_with_inventory, receipt_document, validate_query,
};
use crate::{
    profile::{Document, Kind},
    store::{Archive, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use rusqlite::{Transaction, TransactionBehavior};
use serde::Serialize;
use std::collections::BTreeSet;

/// Evidence and argument selection for this judgement. Later snapshots require a new assessment.
#[derive(Serialize)]
pub struct AssessmentScope {
    pub evidence_head: Id,
    pub target: Id,
    pub policy: Id,
    pub selected_arguments: super::SelectedArguments,
    pub budget: usize,
    pub byte_limit: usize,
    pub freshness_at: Option<u64>,
    pub reassessed_from: Option<Id>,
}

impl AssessmentScope {
    pub(crate) fn new(head: Id, query: &Query, previous: Option<Id>) -> Self {
        Self {
            evidence_head: head,
            target: query.target,
            policy: query.policy,
            selected_arguments: query.arguments.clone(),
            budget: query.budget,
            byte_limit: query.byte_limit,
            freshness_at: query.current_at,
            reassessed_from: previous,
        }
    }
}

#[derive(Serialize)]
pub struct ReceiptReplay {
    pub id: Id,
    pub head: Id,
    pub evaluator: String,
    pub matches: bool,
    pub verification: &'static str,
    pub assessment_scope: AssessmentScope,
    pub recorded_standing: Option<Standing>,
    pub replayed: Receipt,
    /// Gaps encountered during this historical replay, even when the receipt differs.
    pub coverage_reasons: AssessmentCoverage,
    /// Outstanding tasks reported by the predecessor identified in the assessment scope.
    #[serde(skip_serializing_if = "OpenTasks::is_empty")]
    pub carried_open_tasks: OpenTasks,
}

/// Limits for a successor only. Omitted values retain the predecessor's budget.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReassessmentLimits {
    pub budget: Option<usize>,
    pub byte_limit: Option<usize>,
}

#[derive(Serialize)]
pub struct Reassessment {
    pub previous: Id,
    pub assessment_scope: AssessmentScope,
    pub previous_head: Id,
    pub previous_standing: Option<Standing>,
    pub head: Id,
    pub id: Id,
    pub receipt: Receipt,
    pub coverage_reasons: AssessmentCoverage,
    /// Outstanding tasks from the reported predecessor that this assessment could not revisit.
    pub carried_open_tasks: OpenTasks,
    /// Task-key differences against the reported predecessor.
    pub new_open_tasks: OpenTasks,
    pub cleared_open_tasks: OpenTasks,
}

pub(crate) struct RebuiltReceipt {
    pub(crate) receipt: Receipt,
    coverage_reasons: AssessmentCoverage,
    pub(crate) bytes_left: usize,
    pub(crate) identity: Id,
    carried_open_tasks: OpenTasks,
}

impl Assessment {
    /// Determine which reported tasks belong in the successor's comparison context.
    fn unchecked_tasks(&self, previous: &OpenTasks) -> OpenTasks {
        if previous.is_empty() {
            return OpenTasks::default();
        }
        let mut accounted: BTreeSet<_> = self.receipt.open_tasks.keys().cloned().collect();
        for proof in &self.receipt.argument_evidence {
            for review in &proof.reviews {
                accounted.insert(OpenTaskKey::review_criterion(
                    review.argument,
                    review.profile,
                    review.condition,
                    &review.criterion,
                ));
            }
        }
        let complete = self.receipt.horizon_complete && self.receipt.frontier.is_empty();
        let mut carried = OpenTasks::default();
        for (key, message) in previous.iter() {
            if accounted.contains(key) {
                continue;
            }
            let checked = match key.code.as_str() {
                // A warrant can skip a review alternative even after examining its argument.
                "review-criterion" => false,
                "notice-freshness" => key
                    .authority
                    .as_ref()
                    .is_some_and(|id| self.fresh_authorities.contains(id)),
                _ => key
                    .argument
                    .map_or(complete, |id| self.checked_arguments.contains(&id)),
            };
            if !checked {
                carried.0.insert(key.clone(), message.clone());
            }
        }
        carried
    }
}

fn carried_tasks(document: &Document, previous: Option<Id>) -> Result<Option<OpenTasks>> {
    previous
        .map(|_| document.field("carried_open_tasks"))
        .transpose()
}

fn reported_tasks(document: &Document, mut tasks: OpenTasks) -> Result<OpenTasks> {
    if let Some(carried) = carried_tasks(document, document.optional("reassessed-from")?)? {
        for (key, message) in carried.0 {
            tasks.0.entry(key).or_insert(message);
        }
    }
    Ok(tasks)
}

pub(crate) fn rebuild_receipt(
    store: &Archive,
    historical: &Snapshot,
    pinned_head: Id,
    query: &Query,
    recorded: &Document,
    inventory: &mut ReadInventory,
) -> Result<RebuiltReceipt> {
    ensure!(
        historical.id()? == pinned_head,
        "receipt horizon differs from the pinned head"
    );
    recorded.structured_field::<Receipt>("original_transcript")?;
    let assessment = assess_with_inventory(store, historical, query, inventory)?;
    let predecessor = recorded.optional("reassessed-from")?;
    let carried_open_tasks = if let Some(predecessor) = predecessor {
        let prior = store.read(historical, predecessor, "read")?;
        ensure!(
            native_assessment_query(&prior)?.target == query.target,
            "reassessment predecessor covers another target"
        );
        let original: Receipt = prior.structured_field("original_transcript")?;
        assessment.unchecked_tasks(&reported_tasks(&prior, original.open_tasks)?)
    } else {
        OpenTasks::default()
    };
    let Assessment {
        receipt,
        coverage_reasons,
        mut read_budget,
        ..
    } = assessment;
    let view = InventoryReader::materialized(store, historical);
    let document = receipt_document(
        &view,
        pinned_head,
        query,
        &receipt,
        predecessor.map(|id| (id, &carried_open_tasks)),
    )?;
    let grant = view.access_for_derivative(&document, &mut read_budget, None)?;
    let identity = Id::record(&document.encode(Id::blob(&grant))?.encode());
    Ok(RebuiltReceipt {
        receipt,
        coverage_reasons,
        bytes_left: read_budget.remaining(),
        identity,
        carried_open_tasks,
    })
}

pub(crate) fn native_assessment_query(document: &Document) -> Result<Query> {
    ensure!(
        document.kind == Kind::Assessment,
        "expected an assessment receipt"
    );
    ensure!(
        document.field::<&str>("evaluator")? == super::EVALUATOR_ID,
        "unsupported receipt evaluator"
    );
    let query = Query::try_from(document.field::<super::QueryInput>("original_query")?)?;
    validate_query(&query)?;
    Ok(query)
}

/// A signed external verdict can carry just its standing. A native receipt binds all
/// three native fields, including when a recipient uses its transcript by delegation.
fn native_transcript(document: &Document) -> Result<Option<(Query, Receipt)>> {
    if ["evaluator", "original_query", "original_transcript"]
        .iter()
        .all(|field| !document.fields.contains_key(*field))
    {
        return Ok(None);
    }
    let query = native_assessment_query(document)?;
    let binds = |role, expected: &[Id]| {
        document.roles(role).collect::<BTreeSet<_>>() == expected.iter().copied().collect()
    };
    ensure!(
        document.one("claim")? == query.target
            && document.one("policy")? == query.policy
            && binds("argument", &query.arguments)
            && binds("previous-receipt", &query.previous_receipts)
            && binds("required-notice", &query.required_notices),
        "native receipt query differs from its envelope; reassess"
    );
    let transcript: Receipt = document.structured_field("original_transcript")?;
    transcript.validate_argument_ranges()?;
    ensure!(
        !transcript.horizon_complete || transcript.notice_scan_complete(),
        "complete native horizon reports an incomplete notice scan"
    );
    let selected = transcript
        .argument_evidence
        .iter()
        .map(|proof| proof.argument);
    ensure!(
        (!transcript.horizon_complete && transcript.argument_evidence.is_empty())
            || selected.eq(query.arguments.iter().copied()),
        "native receipt argument evidence differs from its query; reassess"
    );
    document.field::<&str>("predicate")?;
    ensure!(
        document.fields.get("score_only").is_none_or(|v| v == true),
        "invalid receipt score request"
    );
    let expected = if let Some(judgment) = &transcript.judgment {
        ensure!(
            transcript.synthesis.is_none()
                && judgment
                    .issued()
                    .is_none_or(|value| transcript.horizon_complete
                        && transcript.frontier.is_empty()
                        && value.calculation.value.closed()
                        && transcript.dependencies.contains(&value.derivation)),
            "inconsistent primary judgment"
        );
        None
    } else if document.score_only() {
        None
    } else if transcript.horizon_complete {
        Some(transcript.claim_standing(None)?)
    } else {
        Some(Standing::Unresolved)
    };
    ensure!(
        transcript.result == expected && document.field::<Option<Standing>>("result")? == expected,
        "native receipt verdict differs from its argument evidence; reassess"
    );
    Ok(Some((query, transcript)))
}

impl Document {
    /// An assessment without a scientific result can forward checked scores.
    /// It never contributes to either side of an ordinary claim.
    pub(super) fn delegated_standing(&self) -> Result<Standing> {
        let result = self.field::<Option<Standing>>("result")?;
        ensure!(
            self.score_only() == result.is_none(),
            "invalid delegated result"
        );
        Ok(result.unwrap_or(Standing::Unresolved))
    }
}

pub(super) fn delegated_transcript(document: &Document) -> Result<Option<Receipt>> {
    let report = native_transcript(document)?.map(|(_, receipt)| receipt);
    ensure!(
        report.as_ref().is_none_or(|r| r.judgment.is_none()),
        "typed judgment has no delegated standing"
    );
    ensure!(
        !document.score_only()
            || report.as_ref().is_some_and(
                |r| r.horizon_complete && r.branches.iter().any(|b| b.score().is_some())
            ),
        "a forecast requires a complete native computation"
    );
    Ok(report)
}

pub(super) struct ReportedAssessment {
    pub receipt: Receipt,
    pub scope: AssessmentScope,
    pub carried: Option<OpenTasks>,
}

impl ReportedAssessment {
    /// Read the issuer's native report without evaluating its historical evidence.
    pub fn read(document: &Document) -> Result<Option<Self>> {
        let Some((query, receipt)) = native_transcript(document)? else {
            return Ok(None);
        };
        let previous = document.optional("reassessed-from")?;
        Ok(Some(Self {
            scope: AssessmentScope::new(document.one("snapshot")?, &query, previous),
            carried: carried_tasks(document, previous)?,
            receipt,
        }))
    }
}

impl Archive {
    /// Rebuild a source receipt in the selected custody view before issuing a derivative.
    pub(crate) fn verified_receipt(
        &self,
        view: &Snapshot,
        id: Id,
    ) -> Result<(Document, Snapshot, RebuiltReceipt)> {
        let recorded = self.read(view, id, "read")?;
        let query = native_assessment_query(&recorded)?;
        let head = recorded.one("snapshot")?;
        let historical = self.receipt_horizon(view, head)?;
        let rebuilt = rebuild_receipt(
            self,
            &historical,
            head,
            &query,
            &recorded,
            &mut ReadInventory::default(),
        )?;
        ensure!(
            rebuilt.identity == id,
            "receipt fields or dependencies do not replay; reassessment required"
        );
        Ok((recorded, historical, rebuilt))
    }

    /// Re-run the recorded evaluator with its saved limits on the original evidence horizon.
    pub fn replay_assessment(&self, view: &Snapshot, id: Id) -> Result<ReceiptReplay> {
        self.replay_receipt(Some(InventoryReader::materialized(self, view)), id)
    }

    #[cfg(feature = "cli")]
    pub(crate) fn replay_assessment_at(&self, head: Id, id: Id) -> Result<ReceiptReplay> {
        self.with_read_view(|| {
            let view = self.inventory_reader(head)?;
            self.replay_receipt(Some(view), id)
        })
    }

    /// Replay a local receipt against its independently admitted original horizon.
    pub fn replay_local_assessment(&self, id: Id) -> Result<ReceiptReplay> {
        self.replay_receipt(None, id)
    }

    fn replay_receipt(
        &self,
        mut view: Option<InventoryReader<'_>>,
        id: Id,
    ) -> Result<ReceiptReplay> {
        self.with_read_view(|| {
            let recorded = match view.as_mut() {
                Some(view) => view.read(id)?,
                None => self.read_with(id, |key| self.resolve_local(key))?,
            };
            let query = native_assessment_query(&recorded)?;
            let head = recorded.one("snapshot")?;
            let historical = match view.as_mut() {
                Some(view) => view.receipt_horizon(head)?,
                None => self.local_receipt_horizon(head)?,
            };
            let replay = rebuild_receipt(
                self,
                &historical,
                head,
                &query,
                &recorded,
                &mut ReadInventory::default(),
            )?;
            Ok(ReceiptReplay {
                id,
                head,
                evaluator: super::EVALUATOR_ID.into(),
                verification: "historical-replay-only",
                assessment_scope: AssessmentScope::new(
                    head,
                    &query,
                    recorded.optional("reassessed-from")?,
                ),
                matches: replay.identity == id,
                recorded_standing: recorded.field("result")?,
                replayed: replay.receipt,
                coverage_reasons: replay.coverage_reasons,
                carried_open_tasks: replay.carried_open_tasks,
            })
        })
    }

    /// Evaluate the saved query on an explicitly selected snapshot and retain the successor receipt.
    pub fn reassess(
        &self,
        head: Id,
        previous: Id,
        arguments: &[Id],
        current_at: Option<u64>,
    ) -> Result<Reassessment> {
        self.reassess_with_limits(
            head,
            previous,
            arguments,
            current_at,
            ReassessmentLimits::default(),
        )
    }

    /// Reassess with explicit resource limits, preserving the original query for replay.
    pub fn reassess_with_limits(
        &self,
        head: Id,
        previous: Id,
        arguments: &[Id],
        current_at: Option<u64>,
        limits: ReassessmentLimits,
    ) -> Result<Reassessment> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let view = self.inventory_reader(head)?;
        let recorded = view.read(previous)?;
        let mut query = native_assessment_query(&recorded)?;
        query.budget = limits.budget.unwrap_or(query.budget);
        query.byte_limit = limits.byte_limit.unwrap_or(query.byte_limit);
        super::validate_limits(query.budget, query.byte_limit)?;
        let original: Receipt = recorded.structured_field("original_transcript")?;
        query
            .arguments
            .include(super::SelectedArguments::try_from(arguments.to_vec())?);
        query.current_at = current_at.or(query.current_at);
        let original_tasks = reported_tasks(&recorded, original.open_tasks)?;
        let mut assessment = super::assess_in(&view, &query, &mut ReadInventory::default(), None)?;
        let carried_open_tasks = assessment.unchecked_tasks(&original_tasks);
        let id = super::deposit_receipt_in(
            &view,
            &query,
            &mut assessment,
            Some((previous, &carried_open_tasks)),
        )?;
        let receipt = assessment.receipt;
        let mut new_open_tasks = receipt.open_tasks.clone();
        new_open_tasks
            .0
            .retain(|key, _| !original_tasks.contains_key(key));
        let mut cleared_open_tasks = original_tasks;
        cleared_open_tasks.0.retain(|key, _| {
            !receipt.open_tasks.contains_key(key) && !carried_open_tasks.contains_key(key)
        });
        let result = Reassessment {
            assessment_scope: AssessmentScope::new(head, &query, Some(previous)),
            previous,
            previous_head: recorded.one("snapshot")?,
            previous_standing: original.result,
            head: view.id()?,
            id,
            new_open_tasks,
            cleared_open_tasks,
            receipt,
            coverage_reasons: assessment.coverage_reasons,
            carried_open_tasks,
        };
        tx.commit()?;
        Ok(result)
    }
}
