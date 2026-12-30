//! A study supplies observations and checks one registered choice. A chain
//! additionally enforces what the preceding choice permitted for the next run.
use super::*;
use crate::{
    comparison::{ComparisonRule, TrialRejection::*, TrialWork},
    execution::charge,
    store::Snapshot,
};

pub(super) fn links(trial: &ComparisonRequest, previous: Option<Id>) -> Vec<Link> {
    let mut links = vec![
        link("plan", trial.plan),
        link("sealed-head", trial.sealed_head),
        link("observation", trial.observation),
        link("signature", trial.signature),
    ];
    links.extend(previous.map(|id| link("previous-step", id)));
    links
}

pub(super) struct Trial {
    pub result: Document,
    pub calculation: Box<Calculation>,
    pub registered: Snapshot,
    pub protected: IdSet,
    pub reported: BTreeMap<String, (usize, Costs)>,
}

impl Work {
    pub(super) fn trial(
        &mut self,
        view: &InventoryReader<'_>,
        trial: &ComparisonRequest,
        (policy, issuer): (Id, &Document),
        budget: usize,
    ) -> Result<Trial> {
        let registered = self.horizon(view, trial.sealed_head)?;
        let policies = self.policies(policy, issuer);
        let mut controllers = policies
            .receiver
            .role_keys()?
            .remove("trial-controller")
            .context(UntrustedTrialController)?;
        if let Some(author) = policies.issuer {
            let accepted = author
                .role_keys()?
                .remove("trial-controller")
                .context(UntrustedTrialController)?;
            controllers.retain(|key| accepted.contains(key));
        }
        let allowance = budget.min(self.left);
        let mut work = TrialWork::bounded(allowance, &self.bytes);
        let (result, calculation) = view.comparison(
            trial,
            &registered,
            &controllers,
            (policy, Some(policies)),
            ComparisonRule::DefinedStudy,
            &mut work,
        )?;
        self.left -= allowance - work.left;
        Ok(Trial {
            result,
            calculation: Box::new(calculation),
            registered,
            protected: work.protected,
            reported: work.reported,
        })
    }

    pub(super) fn adapt(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        request: &ComparisonRequest,
        trial: Trial,
        history: &[ResearchEvent],
    ) -> Result<ResearchResult> {
        let plan = &docs[&request.plan];
        let strategy = plan.one("strategy").context(TrialProtocolMismatch)?;
        let rule = docs.get(&strategy).context(TrialProtocolMismatch)?;
        let question = rule
            .unqualified("question")?
            .context(TrialProtocolMismatch)?;
        let limits: Costs = rule.field("limits").context(TrialBudgetMismatch)?;
        ensure!(
            rule.kind == Kind::Plan
                && plan.same_context(rule)
                && rule.text_field("version").is_some_and(science::label)
                && rule.unqualified("method")? == Some(plan.one("comparison")?)
                && docs
                    .get(&question)
                    .is_some_and(|q| q.kind == Kind::Question && q.same_context(plan))
                && plan.optional("question")?.is_none_or(|id| id == question)
                && plan.optional("previous-step")? == history.last().map(|e| e.id)
                && !limits.is_empty()
                && limits.keys().all(|k| science::label(k)),
            TrialProtocolMismatch
        );
        let arms = arms(plan);
        let registered: BTreeMap<String, Costs> = plan.field("limits")?;
        ensure!(arms.keys().eq(trial.reported.keys()), IncompleteStudy);
        let mut remaining = limits.clone();
        let mut exploratory = false;
        if let Some(previous) = history.last() {
            let ResearchResult::Adapted {
                strategy: prior,
                retained,
                allocations,
                remaining: balance,
                exploratory: earlier,
                ..
            } = &previous.finding
            else {
                bail!(TrialProtocolMismatch)
            };
            let ResearchStep::Adapt { trial: first, .. } = &previous.request else {
                bail!(TrialProtocolMismatch)
            };
            let initial = docs.get(prior).context(TrialProtocolMismatch)?;
            ensure!(
                initial.one("question")? == question
                    && initial.fields["limits"] == rule.fields["limits"]
                    && arms.keys().eq(retained.keys())
                    && trial.registered.objects.contains(&previous.id),
                TrialPairingMismatch
            );
            let earlier_cut = self.horizon(view, previous.snapshot)?;
            ensure!(
                earlier_cut.objects.is_subset(&trial.registered.objects)
                    && earlier_cut.objects.is_disjoint(&trial.protected),
                ProtectedTaskExposure
            );
            remaining.clone_from(balance);
            let prior_plan = &docs[&first.plan];
            let roles =
                |p: &Document| -> Result<_> { p.field::<BTreeSet<String>>("independent_roles") };
            ensure!(
                roles(prior_plan)?.is_subset(&roles(plan)?),
                TrialProtocolMismatch
            );
            // Dropping arms as directed does not change the order of the
            // remaining arms. A new order after seeing outcomes does.
            let mut scheduled = prior_plan.optional_field::<Vec<String>>("schedule")?;
            if let Some(order) = &mut scheduled {
                order.retain(|name| retained.contains_key(name));
            }
            exploratory = *earlier
                || scheduled != plan.optional_field::<Vec<String>>("schedule")?
                || prior_plan.optional("study-check")? != plan.optional("study-check")?
                || prior_plan.triggers()? != plan.triggers()?
                || [
                    "design",
                    "independent_roles",
                    "use_range",
                    "reassess_when",
                    "comparison_budget",
                ]
                .iter()
                .any(|key| prior_plan.fields.get(*key) != plan.fields.get(*key));
            if strategy != *prior {
                ensure!(
                    revision(rule, *prior, initial)
                        && rule
                            .text_field("revision_reason")
                            .is_some_and(|s| !s.trim().is_empty()),
                    TrialProtocolMismatch
                );
                exploratory = true;
            }
            for (name, &id) in &arms {
                let before = retained[name];
                if id != before {
                    ensure!(
                        revision(&docs[&id], before, &docs[&before]),
                        TrialPairingMismatch
                    );
                    exploratory = true;
                }
                ensure!(
                    allocations[name].limits == registered[name]
                        && allocations[name].observations == trial.reported[name].0,
                    TrialBudgetMismatch
                );
            }
        } else {
            ensure!(!rule.has_role("previous-version"), TrialProtocolMismatch);
        }
        let mut reserved = remaining.clone();
        for cap in registered.values() {
            charge(&mut reserved, cap).context(TrialBudgetMismatch)?;
        }
        let before = remaining.clone();
        for (_, costs) in trial.reported.values() {
            charge(&mut remaining, costs).context(TrialBudgetMismatch)?;
        }
        let reported = before
            .into_iter()
            .map(|(key, n)| {
                let spent = n - remaining[&key];
                (key, spent)
            })
            .collect();
        let retained: BTreeMap<_, _> = trial
            .result
            .links("selected")
            .map(|l| (l.qualifier.clone(), l.target))
            .collect();
        let allocations: BTreeMap<String, Allocation> = trial
            .result
            .structured_field("result")
            .context(InvalidStudySelection)?;
        ensure!(
            retained.keys().eq(allocations.keys()),
            InvalidStudySelection
        );
        reserved.clone_from(&remaining);
        let mut count = 0usize;
        for allocation in allocations.values() {
            count = count
                .checked_add(allocation.observations)
                .context(TrialBudgetMismatch)?;
            ensure!(
                allocation.observations > 0 && count <= MAX_EVALUATION_STEPS,
                TrialBudgetMismatch
            );
            charge(&mut reserved, &allocation.limits).context(TrialBudgetMismatch)?;
        }
        Ok(ResearchResult::Adapted {
            strategy,
            retained,
            allocations,
            reported,
            remaining,
            exploratory,
            calculation: trial.calculation,
        })
    }
}

pub(super) fn revision(new: &Document, prior: Id, old: &Document) -> bool {
    new.unqualified("previous-version").ok().flatten() == Some(prior)
        && new
            .text_field("version")
            .is_some_and(|v| science::label(v) && Some(v) != old.text_field("version"))
}

fn arms(plan: &Document) -> BTreeMap<String, Id> {
    plan.links("arm")
        .map(|l| (l.qualifier.clone(), l.target))
        .collect()
}
