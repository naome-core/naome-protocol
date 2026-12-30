//! A condition can change which observations support an assertion, including
//! when a signed assessment is used as evidence in a later assessment.
use super::{
    ArgumentEvidence, ArgumentView, Receipt, ReceiptBranch, Standing, WarrantBasis,
    argument_evidence::CaseWarrant,
};
use crate::prelude::*;
use crate::science::Report;
use std::{cell::LazyCell, rc::Rc};

// None means a positive source omitted its value. An empty set is a qualitative warrant.
// Borrow the original reports until an owning API or a delegate needs a copy.
type Contribution<'a> = Option<BTreeSet<&'a Report>>;

fn owned(reports: Contribution<'_>) -> Option<BTreeSet<Report>> {
    reports.map(|set| set.into_iter().cloned().collect())
}

fn admits_report(standing: Option<Standing>) -> bool {
    matches!(standing, Some(Standing::Supported | Standing::Contested))
}

impl Receipt {
    /// A named condition replaces just the arguments it covers. Build all
    /// overrides only for delegation, keeping one aggregate per argument.
    fn report_projection<'a>(
        &'a self,
        selected: Option<Id>,
        overrides: Option<&mut BTreeMap<Id, Contribution<'a>>>,
    ) -> Result<Contribution<'a>> {
        if self.argument_evidence.is_empty() {
            return Ok(None);
        }
        // Defer deduplication to the final union. Several conditions can
        // inherit one argument's values without copying that list.
        type Values<'r> = Option<Rc<[&'r Report]>>;
        let empty: Values = Some([].into());
        let mut shared = Some(BTreeSet::new());
        let mut defaults = Vec::new();
        let mut changes = BTreeMap::<Id, Vec<_>>::new();
        for (index, view) in self.arguments().enumerate() {
            let view = view?;
            let arg = view.proof;
            // A review is a judgement without a reported value. Only a
            // checked delegation can preserve that distinction in a case.
            if arg.method.as_deref() == Some(super::reviewed_warrant::METHOD) {
                continue;
            }
            let delegated = arg.basis == Some(WarrantBasis::Delegated);
            let reports = LazyCell::new(|| {
                let values: Rc<[_]> = view
                    .branches
                    .iter()
                    .filter_map(|b| match b {
                        ReceiptBranch::Report { report, .. } => Some(report),
                        _ => None,
                    })
                    .collect();
                (!values.is_empty() || delegated && arg.qualitative_only).then_some(values)
            });
            let admitted = admits_report(arg.result);
            let mut value = if admitted {
                reports.clone()
            } else {
                empty.clone()
            };
            let mut variable = false;
            for (id, branch) in view.conditions() {
                if selected.is_some_and(|wanted| wanted != id)
                    || matches!(
                        branch,
                        ReceiptBranch::Measurement { .. } | ReceiptBranch::Score { .. }
                    )
                {
                    continue;
                }
                let warrant = arg.branch_warrant(branch)?;
                if selected.is_none() && overrides.is_none() {
                    continue;
                }
                let scoped = match branch {
                    _ if !admits_report(Some(warrant.result)) => empty.clone(),
                    _ if delegated && !arg.report_cases_checked => None,
                    ReceiptBranch::Report { report, .. } => Some([report].into()),
                    ReceiptBranch::Delegated {
                        reports: Some(case),
                        ..
                    } => case.as_ref().map(|set| set.iter().collect()),
                    _ if admitted => continue,
                    _ => reports.clone(),
                };
                if selected.is_some() {
                    value = scoped;
                } else if scoped != value {
                    variable = true;
                    changes.entry(id).or_default().push((index, scoped));
                }
            }
            // Combine evidence common to all cases once. An unknown
            // contribution remains unknown unless that argument is replaced.
            if !variable {
                shared = shared.and_then(|mut set| {
                    set.extend(value?.iter().copied());
                    Some(set)
                });
            } else if value.as_ref().is_none_or(|v| !v.is_empty()) {
                defaults.push((index, value));
            }
        }
        if shared.is_none() || changes.is_empty() {
            return Ok(shared);
        }
        // Each override list is already sorted by the contributing argument.
        let combine = |case: &[(usize, Values<'a>)]| {
            let mut edits = case.iter().peekable();
            let unchanged = defaults.iter().filter(|(index, _)| {
                while edits.next_if(|(at, _)| at < index).is_some() {}
                edits.next_if(|(at, _)| at == index).is_none()
            });
            unchanged
                .chain(case)
                .try_fold(shared.clone()?, |mut union, (_, value)| {
                    union.extend(value.as_ref()?.iter().copied());
                    Some(union)
                })
        };
        let aggregate = combine(&[]);
        if let Some(overrides) = overrides {
            for (id, case) in changes {
                let value = combine(&case);
                if value != aggregate {
                    overrides.insert(id, value);
                }
            }
        }
        Ok(aggregate)
    }

    /// Keep one slot per selected branch. Losing the position of a missing
    /// score could make distinct case assignments appear equivalent.
    pub(crate) fn branch_scores(
        &self,
        condition: Option<Id>,
    ) -> impl Iterator<Item = Option<super::Status>> {
        self.branches
            .iter()
            .filter(move |b| condition.is_none() || b.condition() == condition)
            .map(ReceiptBranch::score)
    }

    /// The caller has already checked the selected standing and attribution on both receipts.
    pub(crate) fn same_observations(&self, other: &Self, condition: Option<Id>) -> Result<bool> {
        Ok(
            self.report_projection(condition, None)? == other.report_projection(condition, None)?
                && self
                    .branch_scores(condition)
                    .eq(other.branch_scores(condition)),
        )
    }

    /// Retain the signed occurrences, normalized typed values and their source bindings.
    /// None means that a positive warrant lacks attribution. An empty set carries no value.
    /// Compare values and sources without the occurrence ID for scientific agreement.
    pub fn outcomes(&self, condition: Option<Id>) -> Result<Option<BTreeSet<Report>>> {
        if condition.is_some() {
            // Only a known case may inherit the aggregate when there is no override.
            self.claim_standing(condition)?;
        }
        Ok(owned(self.report_projection(condition, None)?))
    }
}

/// Use the same projection when forwarding and when verifying a nested
/// delegation. Two equally supported conditions can carry different data.
#[derive(Default)]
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
        document: &Document,
        report: Option<&super::replay::ReportedAssessment>,
    ) -> Result<(CaseWarrant, Self)> {
        let transcript = report.map(|r| &r.receipt);
        let standing = document.delegated_standing()?;
        let warrant = CaseWarrant {
            result: standing,
            conditional_result: transcript.and_then(Receipt::conditional_side),
        };
        let complete = transcript.filter(|r| r.horizon_complete);
        let cases = match complete {
            Some(receipt) => receipt.case_warrants()?,
            None if standing == Standing::Contested => None,
            _ => Some(BTreeMap::new()),
        };
        let mut projection = Self {
            missing: cases.is_none(),
            conflict: standing == Standing::Contested
                && cases.as_ref().is_some_and(BTreeMap::is_empty)
                && complete.is_some_and(|r| !r.argument_evidence.is_empty()),
            checked: claim.report_rule() && cases.as_ref().is_some_and(|c| !c.is_empty()),
            ..Self::default()
        };
        // Each score is attributed to the original computation, even after
        // repeated delegation. It contributes no extra vote for a proposition.
        for view in complete.into_iter().flat_map(Receipt::arguments) {
            let view = view?;
            for (branch, score) in view.scores() {
                let argument = match branch {
                    ReceiptBranch::Score { argument, .. } => *argument,
                    ReceiptBranch::Measurement { .. } => view.proof.argument,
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
        let mut overrides = BTreeMap::new();
        if claim.report_rule() {
            ensure!(
                complete.is_some() || !admits_report(Some(standing)),
                "incomplete signed report"
            );
            let aggregate = complete
                .map(|r| r.report_projection(None, projection.checked.then_some(&mut overrides)))
                .transpose()?
                .flatten();
            if ["mode", "event", "values", "witnesses"]
                .iter()
                .any(|k| claim.fields.contains_key(*k))
                || claim.has_role("source-input")
                || claim.has_role("condition")
            {
                let attributed = |standing, reports: &Contribution| {
                    !admits_report(Some(standing))
                        || reports.as_ref().is_some_and(|r| !r.is_empty())
                };
                ensure!(
                    attributed(standing, &aggregate)
                        && cases.iter().flatten().all(|(id, case)| {
                            attributed(case.result, overrides.get(id).unwrap_or(&aggregate))
                        }),
                    "reassess the value-specific claim with a signed observation"
                );
            }
            if let Some(values) = aggregate {
                projection.qualitative = values.is_empty();
                projection.branches.extend(values.into_iter().map(|report| {
                    ReceiptBranch::Report {
                        report: report.clone(),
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
                reports: overrides.remove(&condition).map(owned),
            });
        }
        Ok((warrant, projection))
    }

    pub(super) fn check(&self, view: ArgumentView<'_>) -> Result<()> {
        let evidence = view.proof;
        ensure!(
            self.missing == evidence.case_attribution_missing
                && self.conflict == evidence.unconditional_delegated_conflict
                && self.qualitative == evidence.qualitative_only
                && self.checked == evidence.report_cases_checked
                && self.branches == view.branches,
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

#[cfg(all(test, repository_tests))]
#[path = "../../tests/internal/report_cases.rs"]
mod report_cases;
