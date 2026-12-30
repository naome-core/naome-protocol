//! A reproducible advantage, permission to use a result and actual
//! application are separate facts. No admission crosses a recipient boundary.
use super::*;
use crate::{comparison::TrialRejection::*, science::ADOPTION_ROLE};

fn allowed(policy: &Document, observation: Id) -> Result<bool> {
    Ok(policy.admissions(ADOPTION_ROLE)?.contains(&observation))
}

impl Work {
    fn method(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        grants: (Id, &Document),
        question: &Document,
        (method, inputs): (Id, &mut RuleInputs<'_>),
        budget: usize,
    ) -> Result<Box<Calculation>> {
        let mut bytes = self.bytes.shared_allowance();
        let value = self.reproduce(grants.0, grants.1, budget, |policy, limit| {
            science::decision_rule(
                docs,
                &mut (view, &mut bytes),
                policy,
                question,
                (method, inputs),
                || json!({"question":question.fields}),
                limit,
            )
        })?;
        ensure!(value.value.closed(), Pending);
        Ok(value)
    }

    pub(super) fn consider(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        step: &ResearchStep,
        grants: (Id, &Document),
        budget: usize,
    ) -> Result<ResearchResult> {
        let ResearchStep::Consider {
            proposal,
            proposed_at,
            trial,
        } = step
        else {
            bail!(Problem::Invalid)
        };
        let approved = self.trial(view, trial, grants, budget)?;
        let before = self.horizon(view, *proposed_at)?;
        ensure!(
            approved.registered.objects.contains(proposed_at)
                && before.objects.is_subset(&approved.registered.objects)
                && before.objects.is_disjoint(&approved.protected),
            ProtectedTaskExposure
        );
        let mut left = self.left;
        let prior = science::extend_inputs(
            &view.archive.inventory(&before)?,
            &[*proposal],
            &mut left,
            &mut self.bytes.shared_allowance(),
        )?;
        self.left = left;
        let get = |id: &Id| prior.get(id).context(TrialProtocolMismatch);
        let request = get(proposal)?;
        let registration = docs.get(&trial.plan).context(TrialProtocolMismatch)?;
        let question = request
            .unqualified("question")?
            .context(TrialProtocolMismatch)?;
        let target = get(&question)?;
        let issue = get(&request
            .unqualified("failure")?
            .context(TrialProtocolMismatch)?)?;
        let original = issue
            .unqualified("method")?
            .context(TrialProtocolMismatch)?;
        let candidate = request
            .unqualified("method")?
            .context(TrialProtocolMismatch)?;
        ensure!(
            request.kind == Kind::Plan
                && target.kind == Kind::Question
                && issue.kind == Kind::Occurrence
                && target.same_context(issue)
                && target.same_context(request)
                && target.same_context(registration)
                && issue.unqualified("question")? == Some(question)
                && issue.has_role("source-input")
                && issue
                    .text_field("reason")
                    .is_some_and(|s| !s.trim().is_empty())
                && request
                    .text_field("revision_reason")
                    .is_some_and(|s| !s.trim().is_empty())
                && study::revision(get(&candidate)?, original, get(&original)?),
            TrialProtocolMismatch
        );
        let arms: IdSet = registration.roles("arm").collect();
        ensure!(
            arms == [original, candidate].into()
                && registration.fields.contains_key("schedule")
                && registration.one("question")? == question
                && registration.roles("source-input").any(|id| id == *proposal)
                && registration
                    .roles("source-input")
                    .any(|id| id == *proposed_at)
                && !registration.has_role("strategy"),
            TrialPairingMismatch
        );
        // The comparison may interpret labels or positions. Equal method sets
        // alone would permit reversing the meaning of an attested result.
        ensure!(
            request.links("arm").count() == 2
                && request.role_bindings("arm") == registration.role_bindings("arm")
                && request.triggers()? == registration.triggers()?
                && registration.agrees_on(
                    request,
                    &["schedule", "design", "use_range", "reassess_when"]
                )
                && request.agrees_on(
                    registration,
                    &["independent_roles", "limits", "comparison_budget"]
                ),
            TrialProtocolMismatch
        );
        for role in ["comparison", "criterion", "study-check"] {
            ensure!(
                request.unqualified(role)? == registration.unqualified(role)?,
                TrialProtocolMismatch
            );
        }
        let inputs: BTreeMap<_, _> = issue
            .links("input")
            .map(|l| (l.qualifier.clone(), l.target))
            .collect();
        ensure!(
            inputs.len() == issue.links("input").count()
                && inputs.len() <= science::MAX_ITEMS
                && inputs.keys().all(|n| science::label(n)),
            TrialProtocolMismatch
        );
        let mut evaluate = |method| {
            RuleInputs::bind(&inputs, |bindings| {
                self.method(view, docs, grants, target, (method, bindings), budget)
            })
        };
        let baseline = evaluate(original)?;
        let revision = evaluate(candidate)?;
        let winner = if let Some(ok) = approved.result.fields.get("criterion_met") {
            ok.as_bool().filter(|b| *b).map(|_| candidate)
        } else {
            let picks: Vec<_> = approved.result.roles("selected").collect();
            match picks.as_slice() {
                [id] => Some(*id),
                _ => None,
            }
        };
        let decision = match winner {
            Some(id) if id == original => Adoption::Retain,
            Some(_) if allowed(grants.1, trial.observation)? => Adoption::Adopt,
            Some(_) => Adoption::Decline,
            None => Adoption::Inconclusive,
        };
        Ok(ResearchResult::Considered {
            question,
            original,
            candidate,
            decision,
            baseline,
            revision,
            comparison: approved.calculation,
        })
    }

    pub(super) fn use_adoption(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        (step, event): (&ResearchStep, &ResearchEvent),
        grants: (Id, &Document),
        budget: usize,
    ) -> Result<ResearchResult> {
        let (
            ResearchStep::Consider {
                trial, proposal, ..
            },
            ResearchResult::Considered {
                candidate,
                question,
                decision: Adoption::Adopt,
                ..
            },
        ) = (&event.request, &event.finding)
        else {
            bail!(Problem::Invalid)
        };
        let method = *candidate;
        match step {
            ResearchStep::Apply {
                question: q,
                inputs,
                ..
            } => {
                ensure!(q == question, Problem::OutsideScope);
                ensure!(
                    allowed(&self.recipient, trial.observation)?
                        && allowed(grants.1, trial.observation)?,
                    Problem::Unadmitted(method)
                );
                let plan = &docs[&trial.plan];
                RuleInputs::bind(inputs, |inputs| {
                    let mut conditions = BTreeMap::new();
                    for (key, rule) in plan.triggers()? {
                        let (holds, checked) =
                            self.condition(view, docs, grants, plan, (key, rule, inputs), budget)?;
                        ensure!(holds == (key == "use_range"), Problem::OutsideScope);
                        conditions.insert(key.into(), *checked);
                    }
                    let calculation = self.method(
                        view,
                        docs,
                        grants,
                        &docs[question],
                        (method, inputs),
                        budget,
                    )?;
                    Ok(ResearchResult::Applied {
                        conditions,
                        method,
                        calculation,
                    })
                })
            }
            ResearchStep::Reverse {
                notice, signature, ..
            } => {
                let challenge = docs.get(notice).context(Problem::Invalid)?;
                ensure!(
                    grants.0 == event.policy
                        && challenge.scope == docs[question].scope
                        && self.notices()?.contains(notice)
                        && !self.horizon(view, event.snapshot)?.objects.contains(notice),
                    Problem::Invalid
                );
                if DependencyCorrection::is_correction(challenge) {
                    let (source, _) = self.correction(docs, grants, *notice, *signature)?;
                    let manifest = docs[&trial.plan].one("protected")?;
                    ensure!(
                        trial.observation == source
                            || docs
                                .get(&manifest)
                                .is_some_and(|doc| doc.links_to("task", source)),
                        Problem::Invalid
                    );
                } else {
                    let target = challenge.unqualified("target")?.context(Problem::Invalid)?;
                    ensure!(
                        challenge.kind == Kind::Notice
                            && challenge.text_field("action") == Some("withdraw")
                            && [
                                method,
                                *proposal,
                                trial.plan,
                                trial.observation,
                                trial.signature
                            ]
                            .contains(&target),
                        Problem::Invalid
                    );
                    for policy in [&self.recipient, grants.1] {
                        let keys = policy.role_keys()?;
                        docs.get(signature)
                            .context(Problem::Invalid)?
                            .attested_by(
                                *notice,
                                &challenge.scope,
                                "notice",
                                Some(keys.get("notice").context(Problem::Invalid)?),
                            )
                            .context(Problem::Invalid)?;
                    }
                }
                Ok(ResearchResult::Reversed {
                    method,
                    notice: *notice,
                })
            }
            _ => bail!(Problem::Invalid),
        }
    }
}
