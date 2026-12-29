use super::{
    Assessment, AssessmentCoverage, OpenTaskKey, OpenTasks, Query, ReadInventory, Receipt,
    Standing, assess_in, receipt_document, validate_query,
};
#[cfg(feature = "cli")]
use crate::cli::{ArgumentRules, Quantity};
use crate::{
    profile::{Document, Kind},
    store::{Archive, ArchiveError, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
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

#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct ReassessmentLimits {
    /// Override the saved step budget for the successor only (maximum 100000).
    #[cfg_attr(feature = "cli", arg(long, add = Quantity::EVALUATION, implicit = "saved_query"))]
    pub budget: Option<usize>,
    /// Override the saved byte limit for the successor only (maximum 134217728 bytes, 128 MiB).
    #[cfg_attr(feature = "cli", arg(long, add = Quantity("bytes", Some(0), Some(super::MAX_EVALUATION_BYTE_LIMIT)), implicit = "saved_query"))]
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
    pub(crate) query: Query,
    head: Id,
    predecessor: Option<Id>,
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
        let mut accounted: BTreeSet<_> = self.trace.receipt.open_tasks.keys().cloned().collect();
        for proof in &self.trace.receipt.argument_evidence {
            for review in &proof.reviews {
                accounted.insert(OpenTaskKey::review_criterion(
                    review.argument,
                    review.profile,
                    review.condition,
                    &review.criterion,
                ));
            }
        }
        let complete =
            self.trace.receipt.horizon_complete && self.trace.receipt.frontier.is_empty();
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
    query: Query,
    recorded: &Document,
    inventory: &mut ReadInventory,
) -> Result<RebuiltReceipt> {
    ensure!(
        historical.id()? == pinned_head,
        "receipt horizon differs from the pinned head"
    );
    recorded.transcript()?;
    let view = InventoryReader::materialized(store, historical);
    let assessment = assess_in(&view, &query, inventory, None);
    let predecessor = recorded.optional("reassessed-from")?;
    let carried_open_tasks = if let Some(predecessor) = predecessor {
        let prior = store.read(historical, predecessor, "read")?;
        ensure!(
            native_assessment_query(&prior)?.target == query.target,
            "reassessment predecessor covers another target"
        );
        let original = prior.transcript()?;
        assessment.unchecked_tasks(&reported_tasks(&prior, original.open_tasks)?)
    } else {
        OpenTasks::default()
    };
    let mut read_budget = assessment.read_budget;
    let receipt = assessment.trace.receipt;
    let document = receipt_document(
        &view,
        pinned_head,
        &query,
        &receipt,
        predecessor.map(|id| (id, &carried_open_tasks)),
    )?;
    let grant = view.access_for_derivative(&document, &mut read_budget, None)?;
    let identity = Id::record(&document.encode(Id::blob(&grant))?.encode());
    Ok(RebuiltReceipt {
        query,
        head: pinned_head,
        predecessor,
        receipt,
        coverage_reasons: assessment.trace.coverage,
        bytes_left: read_budget.remaining(),
        identity,
        carried_open_tasks,
    })
}

/// Which part of a native receipt failed to decode. Preserve the underlying
/// display string because it can be recorded in a delegated assessment.
#[derive(Debug)]
pub struct InvalidReceipt {
    pub field: &'static str,
    detail: anyhow::Error,
}

impl std::fmt::Display for InvalidReceipt {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.detail, out)
    }
}

impl std::error::Error for InvalidReceipt {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.detail.source()
    }
}

pub(crate) fn native_assessment_query(document: &Document) -> Result<Query> {
    ensure!(
        document.kind == Kind::Assessment,
        ArchiveError::ExpectedReceipt
    );
    ensure!(
        document.receipt_field::<&str>("evaluator")? == super::EVALUATOR_ID,
        ArchiveError::UnsupportedReceiptEvaluator
    );
    let query = Query::try_from(document.receipt_field::<super::QueryInput>("original_query")?)?;
    validate_query(&query)?;
    Ok(query)
}

pub(super) struct ReportedAssessment {
    pub receipt: Receipt,
    pub scope: AssessmentScope,
    pub carried: Option<OpenTasks>,
}

impl ReportedAssessment {
    /// Read the issuer's native report without evaluating its historical evidence.
    pub fn read(document: &Document) -> Result<Option<Self>> {
        // A signed external verdict can carry just its standing. Any native
        // field commits the issuer to a complete, internally consistent report.
        if ["evaluator", "original_query", "original_transcript"]
            .iter()
            .all(|field| !document.fields.contains_key(*field))
        {
            return Ok(None);
        }
        let query = native_assessment_query(document)?;
        ensure!(
            document.raw_field("original_query")? == &serde_json::to_value(&query)?,
            "native receipt query differs from its envelope; reassess"
        );
        let transcript = document.transcript()?;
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
        transcript.validate_interpretations()?;
        let expected = if transcript.judgment.is_some() || document.score_only() {
            None
        } else if transcript.horizon_complete {
            Some(transcript.claim_standing(None)?)
        } else {
            Some(Standing::Unresolved)
        };
        ensure!(
            transcript.result == expected
                && document.field::<Option<Standing>>("result")? == expected,
            "native receipt verdict differs from its argument evidence; reassess"
        );
        let head = document.one("snapshot")?;
        let previous = document.optional("reassessed-from")?;
        // A signed report can have other premises. They remain subject to
        // access and correction checks, but cannot replace a receipt link.
        let mut actual = document.inputs.iter().filter(|edge| {
            matches!(
                edge.role.as_str(),
                "claim"
                    | "policy"
                    | "snapshot"
                    | "argument"
                    | "source-witness"
                    | "dependency"
                    | "visible-notice"
                    | "previous-receipt"
                    | "reassessed-from"
                    | "required-notice"
            )
        });
        ensure!(
            super::receipt_links(head, &query, &transcript, previous)
                .all(|link| actual.next() == Some(&link))
                && actual.next().is_none(),
            "native receipt links differ from the query or evidence; reassess"
        );
        ensure!(
            previous.is_some() == document.fields.contains_key("carried_open_tasks"),
            "invalid carried tasks"
        );
        Ok(Some(Self {
            scope: AssessmentScope::new(head, &query, previous),
            carried: carried_tasks(document, previous)?,
            receipt: transcript,
        }))
    }
}

impl Document {
    // The branch and value decoders already preserve exact numeric tokens.
    // Read the surrounding receipt directly from the archived field tree.
    fn transcript(&self) -> Result<Receipt> {
        self.receipt_field("original_transcript")
    }

    fn receipt_field<'a, T: serde::Deserialize<'a>>(&'a self, field: &'static str) -> Result<T> {
        self.field(field)
            .map_err(|detail| InvalidReceipt { field, detail }.into())
    }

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
    let report = ReportedAssessment::read(document)?.map(|report| report.receipt);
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

impl InventoryReader<'_> {
    pub(crate) fn replay(self, id: Id) -> Result<ReceiptReplay> {
        self.archive.replay_receipt(Some(self), id)
    }
}

impl Archive {
    // The local path uses the independently admitted horizon. An enclosing
    // view also constrains every read by that view's grants.
    fn rebuild_in_view(
        &self,
        mut view: Option<InventoryReader<'_>>,
        id: Id,
    ) -> Result<(Document, Snapshot, RebuiltReceipt)> {
        debug_assert!(!self.db.is_autocommit());
        let recorded = match view.as_mut() {
            Some(view) => view.read(id)?,
            None => Archive::read_with(id, |key| self.resolve_local(key))?,
        };
        let query = native_assessment_query(&recorded)?;
        let head = recorded.one("snapshot").map_err(|detail| InvalidReceipt {
            field: "snapshot",
            detail,
        })?;
        let historical = match view.as_mut() {
            Some(view) => view.receipt_horizon(head)?,
            None => self.local_receipt_horizon(head)?,
        };
        let replay = rebuild_receipt(
            self,
            &historical,
            head,
            query,
            &recorded,
            &mut ReadInventory::default(),
        )?;
        Ok((recorded, historical, replay))
    }

    /// Rebuild a source receipt in the selected custody view before issuing a derivative.
    pub(crate) fn verified_receipt(
        &self,
        view: &Snapshot,
        id: Id,
    ) -> Result<(Document, Snapshot, RebuiltReceipt)> {
        let checked = self.rebuild_in_view(Some(InventoryReader::materialized(self, view)), id)?;
        ensure!(
            checked.2.identity == id,
            "receipt fields or dependencies do not replay; reassessment required"
        );
        Ok(checked)
    }

    /// Re-run the recorded evaluator with its saved limits on the original evidence horizon.
    pub fn replay_assessment(&self, view: &Snapshot, id: Id) -> Result<ReceiptReplay> {
        InventoryReader::materialized(self, view).replay(id)
    }

    /// Replay a local receipt against its independently admitted original horizon.
    pub fn replay_local_assessment(&self, id: Id) -> Result<ReceiptReplay> {
        self.replay_receipt(None, id)
    }

    fn replay_receipt(&self, view: Option<InventoryReader<'_>>, id: Id) -> Result<ReceiptReplay> {
        self.with_read_view(|| {
            let (recorded, _, replay) = self.rebuild_in_view(view, id)?;
            let head = replay.head;
            Ok(ReceiptReplay {
                id,
                head,
                evaluator: super::EVALUATOR_ID.into(),
                verification: "historical-replay-only",
                assessment_scope: AssessmentScope::new(head, &replay.query, replay.predecessor),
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
        self.write_batch(|| {
            let view = self.inventory_reader(head)?;
            let recorded = view.read(previous)?;
            let mut query = native_assessment_query(&recorded)?;
            query.budget = limits.budget.unwrap_or(query.budget);
            query.byte_limit = limits.byte_limit.unwrap_or(query.byte_limit);
            super::validate_limits(query.budget, query.byte_limit)?;
            let original = recorded.transcript()?;
            query
                .arguments
                .include(super::SelectedArguments::try_from(arguments.to_vec())?);
            query.current_at = current_at.or(query.current_at);
            let original_tasks = reported_tasks(&recorded, original.open_tasks)?;
            let mut assessment =
                super::assess_in(&view, &query, &mut ReadInventory::default(), None);
            let carried_open_tasks = assessment.unchecked_tasks(&original_tasks);
            let id = super::deposit_receipt_in(
                &view,
                &query,
                &mut assessment,
                Some((previous, &carried_open_tasks)),
            )?;
            let receipt = assessment.trace.receipt;
            let mut new_open_tasks = receipt.open_tasks.clone();
            new_open_tasks
                .0
                .retain(|key, _| !original_tasks.contains_key(key));
            let mut cleared_open_tasks = original_tasks;
            cleared_open_tasks.0.retain(|key, _| {
                !receipt.open_tasks.contains_key(key) && !carried_open_tasks.contains_key(key)
            });
            Ok(Reassessment {
                assessment_scope: AssessmentScope::new(head, &query, Some(previous)),
                previous,
                previous_head: recorded.one("snapshot")?,
                previous_standing: original.result,
                head: view.id()?,
                id,
                new_open_tasks,
                cleared_open_tasks,
                receipt,
                coverage_reasons: assessment.trace.coverage,
                carried_open_tasks,
            })
        })
    }
}
