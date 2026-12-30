//! A condition can change which observations support an assertion, including
//! when a signed assessment is used as evidence in a later assessment.
use super::{
    ArgumentEvidence, ArgumentView, Receipt, ReceiptBranch, Standing, WarrantBasis,
    argument_evidence::CaseWarrant,
};
use crate::prelude::*;
use crate::science::Report;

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
        let mut defaults = Vec::new();
        let mut changes = BTreeMap::<Id, Vec<_>>::new();
        for view in self.arguments() {
            let view = view?;
            let arg = view.proof;
            // A review is a judgement without a reported value. Only a
            // checked delegation can preserve that distinction in a case.
            if arg.method.as_deref() == Some(super::reviewed_warrant::METHOD) {
                continue;
            }
            let delegated = arg.basis == Some(WarrantBasis::Delegated);
            let reports = std::cell::LazyCell::new(|| {
                let values: BTreeSet<_> = view
                    .branches
                    .iter()
                    .filter_map(|b| match b {
                        ReceiptBranch::Report { report, .. } => Some(report),
                        _ => None,
                    })
                    .collect();
                (!values.is_empty() || delegated && arg.qualitative_only).then_some(values)
            });
            let mut value = if admits_report(arg.result) {
                reports.clone()
            } else {
                Some(BTreeSet::new())
            };
            for (id, branch) in view.conditions() {
                // A measurement condition can select a score but not a reported value.
                if matches!(
                    branch,
                    ReceiptBranch::Measurement { .. } | ReceiptBranch::Score { .. }
                ) || selected.is_some_and(|wanted| wanted != id)
                {
                    continue;
                }
                let warrant = arg.branch_warrant(branch)?;
                if selected.is_none() && overrides.is_none() {
                    continue;
                }
                let scoped = match branch {
                    _ if !admits_report(Some(warrant.result)) => Some(BTreeSet::new()),
                    _ if delegated && !arg.report_cases_checked => None,
                    ReceiptBranch::Report { report, .. } => Some([report].into()),
                    ReceiptBranch::Delegated {
                        reports: Some(case),
                        ..
                    } => case.as_ref().map(|set| set.iter().collect()),
                    _ if admits_report(arg.result) => continue,
                    _ => reports.clone(),
                };
                if selected.is_some() {
                    value = scoped;
                } else if scoped != value {
                    changes
                        .entry(id)
                        .or_default()
                        .push((defaults.len(), scoped));
                }
            }
            defaults.push(value);
        }
        // The changes for each condition are already in argument order.
        let combine = |case: &[(usize, Contribution<'a>)]| {
            let mut case = case.iter().peekable();
            defaults
                .iter()
                .enumerate()
                .try_fold(BTreeSet::new(), |mut union, (i, default)| {
                    let value = case.next_if(|(at, _)| *at == i).map_or(default, |(_, v)| v);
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

    /// The caller has already checked the selected standing and attribution on both receipts.
    pub(crate) fn same_observations(&self, other: &Self, condition: Option<Id>) -> Result<bool> {
        fn scores(
            receipt: &Receipt,
            condition: Option<Id>,
        ) -> impl Iterator<Item = Option<super::Status>> {
            receipt
                .branches
                .iter()
                .filter(move |b| condition.is_none() || b.condition() == condition)
                .map(ReceiptBranch::score)
        }
        Ok(
            self.report_projection(condition, None)? == other.report_projection(condition, None)?
                && scores(self, condition).eq(scores(other, condition)),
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
            for view in receipt.arguments() {
                let view = view?;
                for branch in view.branches {
                    let argument = match branch {
                        ReceiptBranch::Score { argument, .. } => *argument,
                        ReceiptBranch::Measurement { .. } => view.proof.argument,
                        // A disclosure has its own signature and scope. Verify it directly.
                        _ => continue,
                    };
                    if let Some(score) = branch.score() {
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
