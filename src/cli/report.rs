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
pub(super) enum Completion {
    Complete,
    Partial,
    Open,
}

pub(super) enum Decision {
    Complete,
    Partial(NextAction),
    Open(NextAction),
    Resume(String),
    Exchange(Completion, &'static str),
}

impl Decision {
    fn outcome(&self) -> (Completion, Value) {
        use Completion::*;
        match self {
            Self::Complete => (Complete, json!(NextAction::Done)),
            Self::Partial(action) => (Partial, json!(action)),
            Self::Open(action) => (Open, json!(action)),
            Self::Resume(_) => (Partial, json!(NextAction::ContinueScan)),
            Self::Exchange(status, action) => (*status, json!(action)),
        }
    }

    pub fn check_results(needed: bool) -> Self {
        if needed {
            Self::Open(NextAction::CheckResults)
        } else {
            Self::Complete
        }
    }

    pub fn page(after: Option<impl ToString>) -> Self {
        after.map_or(Self::Complete, |cursor| Self::Resume(cursor.to_string()))
    }

    pub fn coverage(limited: bool) -> Self {
        if limited {
            Self::Partial(NextAction::ObtainReadableInput)
        } else {
            Self::Complete
        }
    }

    pub fn exchange(reports: &[store::ArchiveReport]) -> Self {
        if let Some(report) = reports.iter().find(|r| !r.complete) {
            Self::Exchange(Completion::Partial, report.next_action)
        } else if let Some(report) = reports.first() {
            Self::Exchange(Completion::Complete, report.next_action)
        } else {
            Self::Complete
        }
    }

    pub fn question(view: &evaluation::QuestionView, budget: usize) -> Self {
        use evaluation::QuestionCoverageReason::*;
        if !view.limited_coverage {
            return Self::Complete;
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
            NextAction::IncreaseBudget.below(budget, *evaluation::QuestionView::BUDGET.end())
        } else {
            NextAction::InspectFailure
        };
        Self::Partial(action)
    }

    pub fn graph(graph: &evaluation::ArgumentGraph) -> Self {
        if let Some(scan) = graph.unscanned {
            return Self::page(scan.after);
        }
        let gaps = &graph.dependencies.frontier;
        let has_gap = |reason| gaps.values().flatten().any(|g| *g == reason);
        if has_gap(store::DependencyGap::StepBudget) {
            Self::Partial(NextAction::IncreaseBudget)
        } else if has_gap(store::DependencyGap::DepthLimit) {
            Self::Partial(NextAction::IncreaseDepth)
        } else {
            Self::coverage(!gaps.is_empty() || !graph.unsearched.is_empty())
        }
    }

    pub fn impact(trace: &evaluation::Impact) -> Self {
        if trace.unscanned.is_some() {
            Self::Partial(NextAction::IncreaseBudget)
        } else if !trace.frontier.is_empty() {
            Self::Partial(NextAction::InspectFrontier)
        } else if !trace.needs_reassessment.is_empty() {
            Self::Open(NextAction::Reassess)
        } else {
            Self::Complete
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
            return Self::Open(NextAction::CheckResults);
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
            Self::Partial(IncreaseBudget.below(scope.budget, evaluation::MAX_EVALUATION_STEPS))
        } else if !gaps.byte_budget.is_empty() {
            Self::Partial(
                IncreaseByteBudget.below(scope.byte_limit, evaluation::MAX_EVALUATION_BYTE_LIMIT),
            )
        } else if !gaps.depth_limit.is_empty() {
            Self::Partial(CheckLimits)
        } else if !gaps.unavailable_input.is_empty() || !gaps.unavailable_record.is_empty() {
            Self::Partial(ObtainReadableInput)
        } else if !receipt.horizon_complete
            || !receipt.notice_scan_complete()
            || !receipt.frontier.is_empty()
            || !receipt.synthesis_frontier.is_empty()
        {
            Self::Partial(InspectFrontier)
        } else if carried || !receipt.open_tasks.is_empty() {
            Self::Open(InspectOpenTasks)
        } else {
            Self::check_results(
                !gaps.unresolved_notice.is_empty()
                    || receipt.result == Some(evaluation::Standing::Unresolved)
                    || receipt.judgments().any(|j| j.issued().is_none()),
            )
        }
    }

    pub fn routing(outcome: ReviewOutcome, budget: usize) -> Self {
        use ReviewOpenReason::*;
        match outcome {
            ReviewOutcome::Outside => Self::Complete,
            ReviewOutcome::Review => Self::Open(NextAction::ReviewMatches),
            ReviewOutcome::Open { reason } => Self::Partial(match reason {
                BudgetExhausted => NextAction::IncreaseBudget
                    .below(budget, *store::custody::Federation::BUDGET.end()),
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
        self.send(&data, Decision::Complete)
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
        self.frame(&mut out, Decision::Complete, |w| Ok(w.write_all(bytes)?))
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
            let (status, action) = decision.outcome();
            write!(
                w,
                "{{\"status\":{},\"next_action\":{action},\"effect\":{}",
                json!(status),
                json!(self)
            )?;
            if let Decision::Resume(after) = decision {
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
