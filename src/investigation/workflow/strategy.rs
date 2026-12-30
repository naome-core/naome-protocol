//! A strategy selects an action under a named allowance. Changing the
//! question, seeking counterexamples and requesting replication are plan
//! contents, not built-in preferences of the evaluator.
use super::*;
use crate::{comparison::TrialRejection::TrialBudgetMismatch, execution::charge};

pub(super) fn action(plan: &Document, question: Id, target: &Document) -> Result<()> {
    ensure!(
        plan.kind == Kind::Plan
            && target.kind == Kind::Question
            && plan.one("question")? == question
            && plan.same_context(target)
            && target.agrees_on(plan, &["objective"]),
        Problem::Invalid
    );
    Ok(())
}

pub(super) fn account(
    event: &ResearchEvent,
    observation: Id,
    value: &Document,
) -> Result<ResearchResult> {
    match &event.finding {
        ResearchResult::Selected { .. } => Ok(ResearchResult::Reported { observation }),
        ResearchResult::Assigned {
            available, limits, ..
        } => {
            ensure!(
                value.unqualified("decision")? == Some(event.id),
                Problem::Invalid
            );
            let outcome = value
                .unqualified("source-input")?
                .filter(|id| id.is_record())
                .context(Problem::Invalid)?;
            let reported: Costs = value.field("spent").context(TrialBudgetMismatch)?;
            charge(&mut limits.clone(), &reported).context(TrialBudgetMismatch)?;
            let mut remaining = available.clone();
            charge(&mut remaining, &reported).context(TrialBudgetMismatch)?;
            Ok(ResearchResult::Accounted {
                observation,
                outcome,
                reported,
                remaining,
            })
        }
        _ => bail!(Problem::Invalid),
    }
}

impl Work {
    pub(super) fn strategize(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        step: &ResearchStep,
        (policy, issuer): (Id, &Document),
        history: &[ResearchEvent],
        budget: usize,
    ) -> Result<ResearchResult> {
        let ResearchStep::Strategize {
            strategy, inputs, ..
        } = step
        else {
            bail!(Problem::Invalid)
        };
        let get = |id: &Id| docs.get(id).context(Problem::Invalid);
        let plan = get(strategy)?;
        let mission = plan.unqualified("question")?.context(Problem::Invalid)?;
        let goal = get(&mission)?;
        let rule = plan.unqualified("method")?.context(Problem::Invalid)?;
        let stop = plan
            .fields
            .get("stop")
            .map(|v| v.as_str().context(Problem::Invalid))
            .transpose()?;
        let limits: Costs = plan.field("limits").context(TrialBudgetMismatch)?;
        plan.field::<bool>("frozen").context(Problem::Invalid)?;
        ensure!(
            plan.kind == Kind::Plan
                && goal.kind == Kind::Question
                && plan.same_context(goal)
                && plan.text_field("version").is_some_and(science::label)
                && stop.is_none_or(science::label)
                && !limits.is_empty()
                && limits.keys().all(|k| science::label(k)),
            Problem::Invalid
        );
        let (available, exploratory) = match history {
            [] => {
                ensure!(
                    !plan.has_role("previous-version") && !plan.has_role("revision-evidence"),
                    Problem::Invalid
                );
                (limits, false)
            }
            [.., choice, report] => {
                let (
                    ResearchStep::Strategize {
                        strategy: prior, ..
                    },
                    ResearchResult::Assigned { exploratory, .. },
                    ResearchResult::Accounted {
                        outcome, remaining, ..
                    },
                ) = (&choice.request, &choice.finding, &report.finding)
                else {
                    bail!(Problem::Invalid)
                };
                ensure!(inputs.values().any(|id| id == outcome), Problem::Invalid);
                if prior != strategy {
                    let before = get(prior)?;
                    ensure!(
                        !before.field::<bool>("frozen")?
                            && study::revision(plan, *prior, before)
                            && plan.same_context(before)
                            && before.one("question")? == mission
                            && before.fields["limits"] == plan.fields["limits"]
                            && plan.unqualified("revision-evidence")? == Some(report.id)
                            && plan
                                .text_field("revision_reason")
                                .is_some_and(|s| !s.trim().is_empty()),
                        Problem::Invalid
                    );
                }
                (remaining.clone(), *exploratory || strategy != prior)
            }
            _ => bail!(Problem::Invalid),
        };
        ensure!(available.values().any(|&v| v > 0), TrialBudgetMismatch);
        let mut choices = BTreeMap::new();
        let mut seen = IdSet::new();
        for edge in plan.links("alternative") {
            let name = edge.qualifier.as_str();
            let option = get(&edge.target)?;
            let question = option.unqualified("question")?.context(Problem::Invalid)?;
            action(option, question, get(&question)?)?;
            let cap: Costs = option.field("limits").context(TrialBudgetMismatch)?;
            ensure!(
                science::label(name)
                    && stop != Some(name)
                    && seen.insert(edge.target)
                    && choices.len() < science::MAX_ITEMS
                    && choices.insert(name, (edge.target, question, cap)).is_none(),
                Problem::Invalid
            );
        }
        ensure!(!choices.is_empty(), Problem::Invalid);
        let context = || {
            let alternatives = choices
                .iter()
                .map(|(name, (id, q, _))| {
                    (
                        *name,
                        json!({"question":docs[q].fields,"plan":docs[id].fields}),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            json!({"question":goal.fields,"alternatives":alternatives,"available":available,"exploratory":exploratory})
        };
        let mut bytes = self.bytes.shared_allowance();
        let calculation = RuleInputs::bind(inputs, |inputs| {
            inputs.reserve_document_context = true;
            self.reproduce(policy, issuer, budget, |grants, allowance| {
                science::decision_rule(
                    docs,
                    &mut (view, &mut bytes),
                    grants,
                    goal,
                    (rule, inputs),
                    context,
                    allowance,
                )
            })
        })?;
        let key = calculation.value.choice()?.context(Pending)?;
        if Some(key.as_str()) == stop {
            return Ok(ResearchResult::Halted {
                exploratory,
                remaining: available,
                calculation,
            });
        }
        let (plan, question, limits) = choices.remove(key.as_str()).context(Problem::Invalid)?;
        charge(&mut available.clone(), &limits).context(TrialBudgetMismatch)?;
        Ok(ResearchResult::Assigned {
            question,
            plan,
            available,
            limits,
            exploratory,
            calculation,
        })
    }
}
