//! Report decisions without changing payload identities or evaluation budgets.
use super::{CommandFailure, Effect, error::NextAction};
use crate::{
    evaluation::{self, AssessmentCoverage, AssessmentScope, Receipt},
    store::{
        self,
        custody::{ReviewOpenReason, ReviewOutcome},
    },
};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Write;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Completion {
    Complete,
    Partial,
    Open,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Suggestion {
    Local(NextAction),
    // ArchiveReport owns the selection and spelling of its next action.
    Exchange(&'static str),
}

pub(super) struct Decision {
    status: Completion,
    action: Suggestion,
    after: Option<String>,
}

impl Decision {
    fn new(status: Completion, action: NextAction) -> Self {
        Self {
            status,
            action: Suggestion::Local(action),
            after: None,
        }
    }

    pub fn complete() -> Self {
        Self::new(Completion::Complete, NextAction::Done)
    }

    pub fn partial(action: NextAction) -> Self {
        Self::new(Completion::Partial, action)
    }

    pub fn open(action: NextAction) -> Self {
        Self::new(Completion::Open, action)
    }

    pub fn check_results(needed: bool) -> Self {
        if needed {
            Self::open(NextAction::CheckResults)
        } else {
            Self::complete()
        }
    }

    pub fn page(after: Option<impl ToString>) -> Self {
        match after {
            Some(cursor) => Self {
                after: Some(cursor.to_string()),
                ..Self::partial(NextAction::ContinueScan)
            },
            None => Self::complete(),
        }
    }

    pub fn inventory(page: &store::Page) -> Self {
        if page.after.is_none() && page.excluded > 0 {
            Self::partial(NextAction::ObtainReadableInput)
        } else {
            Self::page(page.after)
        }
    }

    pub fn exchange(reports: &[store::ArchiveReport]) -> Self {
        let Some(report) = reports
            .iter()
            .find(|r| !r.complete)
            .or_else(|| reports.first())
        else {
            return Self::complete();
        };
        Self {
            status: if report.complete {
                Completion::Complete
            } else {
                Completion::Partial
            },
            action: Suggestion::Exchange(report.next_action),
            after: None,
        }
    }

    pub fn question(view: &evaluation::QuestionView, budget: usize) -> Self {
        use evaluation::QuestionCoverageReason::*;
        if !view.limited_coverage {
            return Self::complete();
        }
        use crate::science::ProblemCode;
        let reasons = &view.coverage_reasons;
        let action = if reasons.contains(&ByteBudget) {
            NextAction::CheckLimits
        } else if reasons.contains(&UnavailableRecord) || reasons.contains(&UnavailableInput) {
            NextAction::ObtainReadableInput
        } else if let Some(&cause) = view
            .relation_problems
            .iter()
            .find(|&&c| c != ProblemCode::Budget)
        {
            NextAction::science(cause)
        } else if view.relation_problems.contains(&ProblemCode::Budget)
            || [CandidateBudget, RecordBudget, DependencyBudget]
                .iter()
                .any(|r| reasons.contains(r))
        {
            Self::scan_action(budget, *evaluation::QuestionView::BUDGET.end())
        } else {
            NextAction::InspectFailure
        };
        Self::partial(action)
    }

    pub fn graph(graph: &evaluation::ArgumentGraph) -> Self {
        if let Some(scan) = graph.unscanned {
            return Self::page(scan.after);
        }
        let gaps = &graph.dependencies.frontier;
        let has_gap = |reason| gaps.values().flatten().any(|g| *g == reason);
        if has_gap(store::DependencyGap::StepBudget) {
            Self::partial(NextAction::IncreaseBudget)
        } else if has_gap(store::DependencyGap::DepthLimit) {
            Self::partial(NextAction::IncreaseDepth)
        } else if !gaps.is_empty() || !graph.unsearched.is_empty() {
            Self::partial(NextAction::ObtainReadableInput)
        } else {
            Self::complete()
        }
    }

    pub fn impact(trace: &evaluation::Impact) -> Self {
        if trace.unscanned.is_some() {
            Self::partial(NextAction::IncreaseBudget)
        } else if !trace.frontier.is_empty() {
            Self::partial(NextAction::InspectFrontier)
        } else if !trace.needs_reassessment.is_empty() {
            Self::open(NextAction::Reassess)
        } else {
            Self::complete()
        }
    }

    pub fn assessment(report: &evaluation::AssessmentReport) -> Self {
        Self::receipt(
            &report.receipt,
            &report.coverage_reasons,
            &report.assessment_scope,
            false,
        )
    }

    pub fn replay(report: &evaluation::ReceiptReplay) -> Self {
        if !report.matches {
            return Self::open(NextAction::CheckResults);
        }
        Self::receipt(
            &report.replayed,
            &report.coverage_reasons,
            &report.assessment_scope,
            !report.carried_open_tasks.is_empty(),
        )
    }

    pub fn reassessment(report: &evaluation::Reassessment) -> Self {
        Self::receipt(
            &report.receipt,
            &report.coverage_reasons,
            &report.assessment_scope,
            !report.carried_open_tasks.is_empty(),
        )
    }

    fn receipt(
        receipt: &Receipt,
        gaps: &AssessmentCoverage,
        scope: &AssessmentScope,
        carried: bool,
    ) -> Self {
        use NextAction::*;
        if !gaps.step_budget.is_empty() {
            Self::partial(Self::scan_action(
                scope.budget,
                evaluation::MAX_EVALUATION_STEPS,
            ))
        } else if !gaps.byte_budget.is_empty() {
            Self::partial(
                if scope.byte_limit < evaluation::MAX_EVALUATION_BYTE_LIMIT {
                    IncreaseByteBudget
                } else {
                    CheckLimits
                },
            )
        } else if !gaps.depth_limit.is_empty() {
            Self::partial(CheckLimits)
        } else if !gaps.unavailable_input.is_empty() || !gaps.unavailable_record.is_empty() {
            Self::partial(ObtainReadableInput)
        } else if !receipt.horizon_complete
            || !receipt.notice_scan_complete()
            || !receipt.frontier.is_empty()
            || !receipt.synthesis_frontier.is_empty()
        {
            Self::partial(InspectFrontier)
        } else if carried || !receipt.open_tasks.is_empty() {
            Self::open(InspectOpenTasks)
        } else {
            Self::check_results(
                !gaps.unresolved_notice.is_empty()
                    || receipt.result == Some(evaluation::Standing::Unresolved)
                    || receipt
                        .judgment
                        .iter()
                        .chain(receipt.interpretations.values())
                        .any(|j| j.issued().is_none()),
            )
        }
    }

    fn scan_action(budget: usize, maximum: usize) -> NextAction {
        if budget < maximum {
            NextAction::IncreaseBudget
        } else {
            NextAction::CheckLimits
        }
    }

    pub fn routing(outcome: ReviewOutcome, budget: usize) -> Self {
        use ReviewOpenReason::*;
        match outcome {
            ReviewOutcome::Outside => Self::complete(),
            ReviewOutcome::Review => Self::open(NextAction::ReviewMatches),
            ReviewOutcome::Open { reason } => Self::partial(match reason {
                BudgetExhausted => {
                    Self::scan_action(budget, *store::custody::Federation::BUDGET.end())
                }
                MissingPinnedSource | InventoryUnavailable => NextAction::VerifySourceArchive,
                TargetOutsideView => NextAction::CheckArchiveSelection,
                WithdrawnMember => NextAction::ObtainIndependentAccess,
                IncompleteCoverage | UnresolvedDependency => NextAction::ObtainMissingEvidence,
            }),
        }
    }
}

#[derive(thiserror::Error, Debug)]
#[error("could not write command response")]
pub(super) struct ResponseWrite(pub Effect);

#[derive(thiserror::Error, Debug)]
#[error("strict check failed")]
pub(super) struct FailedCheck(pub Value);

impl Effect {
    pub fn print(self, data: impl Serialize) -> Result<()> {
        self.send(&data, Decision::complete())
    }

    pub fn send(self, data: &impl Serialize, decision: Decision) -> Result<()> {
        self.frame(&mut std::io::stdout().lock(), decision, |w| {
            Ok(serde_json::to_writer(w, data)?)
        })
    }

    // Only the specification and bounded submission encoders provide complete
    // JSON bytes. Never reconstruct their byte stream from a decoded value.
    pub fn encoded(self, bytes: &[u8], raw: bool) -> Result<()> {
        let mut out = std::io::stdout().lock();
        if raw {
            return out
                .write_all(bytes)
                .and_then(|_| out.flush())
                .context(ResponseWrite(self));
        }
        self.frame(&mut out, Decision::complete(), |w| Ok(w.write_all(bytes)?))
    }

    pub fn checked(
        self,
        data: &impl Serialize,
        decision: Decision,
        failure: Option<CommandFailure>,
    ) -> Result<()> {
        if let Some(failure) = failure {
            return Err(
                anyhow::Error::from(failure).context(FailedCheck(serde_json::to_value(data)?))
            );
        }
        self.send(data, decision)
    }

    pub fn frame<W: Write>(
        self,
        output: &mut W,
        decision: Decision,
        body: impl FnOnce(&mut W) -> Result<()>,
    ) -> Result<()> {
        write_line(output, self, |w| {
            write!(
                w,
                "{{\"status\":{},\"next_action\":{},\"effect\":{}",
                json!(decision.status),
                json!(decision.action),
                json!(self)
            )?;
            if let Some(after) = decision.after {
                write!(
                    w,
                    ",\"resume\":{}",
                    json!({"argument":"--after","value":after})
                )?;
            }
            w.write_all(b",\"data\":")?;
            body(w)?;
            w.write_all(b"}")?;
            Ok(())
        })
    }
}

pub(super) fn write_line<W: Write>(
    output: &mut W,
    effect: Effect,
    body: impl FnOnce(&mut W) -> Result<()>,
) -> Result<()> {
    body(output)
        .and_then(|()| Ok(output.write_all(b"\n")?))
        .and_then(|()| Ok(output.flush()?))
        .context(ResponseWrite(effect))
}
