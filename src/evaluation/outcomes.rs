//! A condition can change which observations support an assertion, including
//! when a signed assessment is used as evidence in a later assessment.
use super::{ArgumentEvidence, Method, Receipt, ReceiptBranch, Standing, WarrantBasis};
use crate::{profile::Document, science::Report, wire::Id};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

type Values = BTreeSet<Report>;
// None means a positive source omitted its value. An empty set is a qualitative warrant.
type Contribution = Option<Values>;

/// Store only cases that differ from the aggregate. Branch attribution is scanned
/// once, including when many qualitative alternatives share one numeric outcome.
#[derive(Default)]
struct ReportProjection {
    aggregate: Contribution,
    cases: BTreeMap<Id, Contribution>,
}

fn admits_report(standing: Option<Standing>) -> bool {
    matches!(standing, Some(Standing::Supported | Standing::Contested))
}

impl Receipt {
    fn report_projection(&self, selected: Option<Id>) -> Result<ReportProjection> {
        if self.argument_evidence.is_empty() {
            return Ok(ReportProjection::default());
        }
        let empty = Some(Values::new());
        let mut alternatives = BTreeSet::new();
        let mut contributions = Vec::new();
        for arg in &self.argument_evidence {
            // Only an attributed review is known to contribute a judgement
            // without reporting a value. An opaque positive warrant can omit one.
            if arg.method.as_deref().map(Method::identify) == Some(Method::ReviewedWarrant) {
                continue;
            }
            let branches = arg.branches_in(self)?;
            let values: Values = branches
                .iter()
                .filter_map(|branch| match branch {
                    ReceiptBranch::Report { report, .. } => Some(report.clone()),
                    _ => None,
                })
                .collect();
            let declared = (!values.is_empty()
                || (arg.basis == Some(WarrantBasis::Delegated) && arg.qualitative_only))
                .then_some(values);
            let ordinary = if admits_report(arg.result) {
                &declared
            } else {
                &empty
            };
            let mut changes = BTreeMap::new();
            for branch in branches {
                let direct;
                let (id, case_targets) = match branch {
                    ReceiptBranch::Report {
                        report,
                        condition: Some(id),
                    } => {
                        direct = Some(BTreeSet::from([report.clone()]));
                        (*id, Some(&direct))
                    }
                    ReceiptBranch::Review { condition, .. } => (*condition, None),
                    ReceiptBranch::Delegated {
                        condition, reports, ..
                    } => (*condition, reports.as_ref()),
                    _ => continue,
                };
                if selected.is_some_and(|wanted| wanted != id) {
                    continue;
                }
                let warrant = arg.branch_warrant(branch)?;
                let scoped = match warrant {
                    case if !admits_report(Some(case.result)) => &empty,
                    _ if arg.basis == Some(WarrantBasis::Delegated)
                        && !arg.report_cases_checked =>
                    {
                        &None
                    }
                    _ => case_targets.unwrap_or(&declared),
                };
                if ordinary != scoped {
                    alternatives.insert(id);
                    changes.insert(id, scoped.clone());
                }
            }
            contributions.push((ordinary.clone(), changes));
        }
        // Keep one aggregate per argument even if every condition selects
        // a different witness. In particular, never replicate the union of
        // all signed reports once per alternative.
        let combine = |case: Option<Id>| -> Contribution {
            let mut union = Values::new();
            for (ordinary, changes) in &contributions {
                let contribution = case.and_then(|id| changes.get(&id)).unwrap_or(ordinary);
                union.extend(contribution.as_ref()?.iter().cloned());
            }
            Some(union)
        };
        let aggregate = combine(None);
        let cases = alternatives
            .into_iter()
            .filter_map(|id| {
                let value = combine(Some(id));
                (value != aggregate).then_some((id, value))
            })
            .collect();
        Ok(ReportProjection { aggregate, cases })
    }

    /// Retain the signed occurrences, normalized typed values and their source bindings.
    /// None means that a positive warrant lacks attribution. An empty set carries no value.
    /// Compare values and sources without the occurrence ID for scientific agreement.
    pub fn outcomes(&self, condition: Option<Id>) -> Result<Option<BTreeSet<Report>>> {
        if condition.is_some() {
            // Only a known case may inherit the aggregate when there is no override.
            self.claim_standing(condition)?;
        }
        let mut projection = self.report_projection(condition)?;
        let reports = condition
            .and_then(|id| projection.cases.remove(&id))
            .unwrap_or(projection.aggregate);
        Ok(reports)
    }
}

/// Use the same projection when forwarding and when verifying a nested
/// delegation. Two equally supported conditions can carry different data.
pub(super) struct DelegatedCases {
    branches: Vec<ReceiptBranch>,
    missing: bool,
    conflict: bool,
    qualitative: bool,
    checked: bool,
    unattributed: bool,
}

impl DelegatedCases {
    pub(super) fn project(
        claim: &Document,
        standing: Standing,
        transcript: Option<&Receipt>,
    ) -> Result<Self> {
        let complete = transcript.filter(|r| r.horizon_complete);
        let cases = match complete {
            Some(receipt) => receipt.case_warrants()?,
            None if standing == Standing::Contested => None,
            _ => Some(BTreeMap::new()),
        };
        let mut projection = Self {
            branches: Vec::new(),
            missing: cases.is_none(),
            conflict: standing == Standing::Contested
                && cases.as_ref().is_some_and(BTreeMap::is_empty)
                && complete.is_some_and(|r| !r.argument_evidence.is_empty()),
            qualitative: false,
            checked: claim.report_rule() && cases.as_ref().is_some_and(|c| !c.is_empty()),
            unattributed: false,
        };
        // Each score is attributed to the original computation, even after
        // repeated delegation. It contributes no extra vote for a proposition.
        if let Some(receipt) = complete {
            for proof in &receipt.argument_evidence {
                for branch in proof.branches_in(receipt)? {
                    let Some(score) = branch.score() else {
                        continue;
                    };
                    let argument = match branch {
                        ReceiptBranch::Score { argument, .. } => *argument,
                        ReceiptBranch::Measurement { .. } => proof.argument,
                        // A disclosure has its own signature and scope. Verify it directly.
                        _ => continue,
                    };
                    projection.branches.push(ReceiptBranch::Score {
                        argument,
                        condition: branch.condition(),
                        criterion: claim.field("predicate")?,
                        result: None,
                        score,
                    });
                }
            }
        }
        let mut targets = ReportProjection::default();
        if claim.report_rule() {
            ensure!(
                complete.is_some() || !admits_report(Some(standing)),
                "incomplete signed report"
            );
            if let Some(receipt) = complete {
                targets = receipt.report_projection(None)?;
            }
            if ["mode", "event", "values", "witnesses"]
                .iter()
                .any(|k| claim.fields.contains_key(*k))
                || claim.roles("source-input").next().is_some()
                || claim.roles("condition").next().is_some()
            {
                let bound = |reports: &Contribution| {
                    reports.as_ref().is_some_and(|reports| !reports.is_empty())
                };
                ensure!(
                    (!admits_report(Some(standing)) || bound(&targets.aggregate))
                        && cases.as_ref().is_none_or(|cases| cases
                            .iter()
                            .all(|(id, case)| !admits_report(Some(case.result))
                                || bound(targets.cases.get(id).unwrap_or(&targets.aggregate)))),
                    "reassess the value-specific claim with a signed observation"
                );
            }
            if let Some(values) = targets.aggregate {
                projection.qualitative = values.is_empty();
                projection.branches.extend(values.into_iter().map(|report| {
                    ReceiptBranch::Report {
                        report,
                        condition: None,
                    }
                }));
            } else {
                projection.unattributed = standing == Standing::Supported;
            }
        }
        for (condition, case) in cases.into_iter().flatten() {
            projection.branches.push(ReceiptBranch::Delegated {
                condition,
                conditional_result: case.conditional_result,
                result: case.result,
                reports: targets.cases.remove(&condition),
            });
        }
        Ok(projection)
    }

    pub(super) fn check(
        &self,
        evidence: &ArgumentEvidence,
        branches: &[ReceiptBranch],
    ) -> Result<()> {
        ensure!(
            self.missing == evidence.case_attribution_missing
                && self.conflict == evidence.unconditional_delegated_conflict
                && self.qualitative == evidence.qualitative_only
                && self.checked == evidence.report_cases_checked
                && self.branches == branches,
            "recorded delegated cases differ from the linked assessment; reassess"
        );
        Ok(())
    }

    pub(super) fn forward(
        self,
        original: Id,
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
    ) -> Result<()> {
        // The recipient reran each report rule. Also require the signed
        // receipt to carry every witness that yielded a reported value.
        let sources: BTreeSet<_> = proof.sources.iter().map(|s| s.source).collect();
        let witnessed = |report: &Report| {
            sources.contains(&report.occurrence)
                && report.sources.values().flatten().all(|&source| {
                    proof.sources.contains(&super::SourceUse {
                        record: report.occurrence,
                        source,
                    })
                })
        };
        for branch in &self.branches {
            let bound = match branch {
                ReceiptBranch::Report { report, .. } => witnessed(report),
                ReceiptBranch::Delegated {
                    reports: Some(Some(values)),
                    ..
                } => values.iter().all(witnessed),
                _ => true,
            };
            ensure!(bound, "missing signed report witness");
        }
        if self.unattributed {
            out.unknown(
                "delegated report",
                "reassess the signed receipt to recover its missing observation",
                &[original],
            );
        }
        proof.qualitative_only = self.qualitative;
        proof.unconditional_delegated_conflict = self.conflict;
        proof.case_attribution_missing = self.missing;
        proof.report_cases_checked = self.checked;
        out.branches.extend(self.branches);
        Ok(())
    }
}
