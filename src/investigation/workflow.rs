//! A decision is a reproducible selection, never an instruction to execute.
//! The archived decision ID is the stable key for an external worker.
mod adoption;
mod strategy;
mod study;

use crate::{
    comparison::Comparison as ComparisonRequest,
    evaluation::{
        EvidenceView, MAX_EVALUATION_STEPS, ReadInventory,
        dependency_correction::{DependencyCorrection, correction_keys},
    },
    execution::Costs,
    prelude::*,
    profile::{link, qualified_link},
    science::{self, Calculation, Problem, RuleInputs},
    store::{Archive, InventoryReader, ReadBudget},
};

const METHOD: &str = "investigation/1";

impl Document {
    fn investigation(&self) -> bool {
        self.kind == Kind::Decision
            && self.text_field("method") == Some(METHOD)
            && self.has_role("policy")
            && self.has_role("snapshot")
            && self
                .fields
                .get("request")
                .is_some_and(|v| v["step"].is_string())
            && self
                .fields
                .get("finding")
                .is_some_and(|v| v["result"].is_string())
    }

    /// Also protect a reissued pair of typed fields if its method or links
    /// were edited. An ordinary decision may itself cite a policy and a cut.
    pub(crate) fn investigation_derivative(&self) -> bool {
        self.investigation()
            || self.kind == Kind::Decision
                && (self.text_field("method") == Some(METHOD)
                    || self.has_role("snapshot") && self.has_role("policy"))
                && self.structured_field::<ResearchStep>("request").is_ok()
                && self.structured_field::<ResearchResult>("finding").is_ok()
    }
}

json_object! {
    /// An exact number of observations and maximum named costs for one arm.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Allocation {
        pub observations: usize,
        #[serde(deserialize_with = "unique_json::named")]
        pub limits: Costs,
    }
}

exact_enum! {
    /// An agent supplies both the alternatives and its means of choosing.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
    pub enum ResearchStep {
        Choose {
            question: Id,
            rule: Id,
            #[serde(deserialize_with = "unique_json::named")]
            inputs: BTreeMap<String, Id>,
            #[serde(deserialize_with = "unique_json::named")]
            alternatives: BTreeMap<String, Id>,
            reason: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            previous: Option<Id>,
        },
        /// Choose a question and an action under a versioned resource contract.
        Strategize {
            strategy: Id,
            #[serde(deserialize_with = "unique_json::named")]
            inputs: BTreeMap<String, Id>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            previous: Option<Id>,
        },
        Observe {
            decision: Id,
            observation: Id,
        },
        /// Evaluate one named validity, calibration or reassessment condition.
        Check {
            plan: Id,
            trigger: String,
            #[serde(deserialize_with = "unique_json::named")]
            inputs: BTreeMap<String, Id>,
        },
        /// Measure the effect of replacing an operand. This cannot clear a notice.
        Consequence { notice: Id, signature: Id, before: Id, after: Id, rule: Id },
        /// Compute a method application from its verified direct contributions.
        Compute {
            plan: Id,
            part: Id,
            #[serde(default, deserialize_with = "unique_json::set")]
            contributions: IdSet,
        },
        /// Apply the registered choice to one signed round of an adaptive study.
        Adapt {
            trial: ComparisonRequest,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            previous: Option<Id>,
        },
        /// Compare the proposed successor on independently controlled cases.
        Consider { proposal: Id, proposed_at: Id, trial: ComparisonRequest },
        /// Use only a locally accepted method for its exact question.
        Apply {
            adoption: Id, question: Id,
            #[serde(deserialize_with = "unique_json::named")]
            inputs: BTreeMap<String, Id>,
        },
        /// Withdraw a choice in response to a signed challenge to its basis.
        Reverse { adoption: Id, notice: Id, signature: Id, reason: String },
        /// A new Question explains the change and cites its basis. The
        /// earlier evidence may be reinterpreted without another observation.
        Revise { previous: Id, question: Id },
    }
}

exact_enum! {
    /// A reported observation alone is not independent proof of execution.
    #[derive(Debug, PartialEq, Eq)]
    #[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
    pub enum ResearchResult {
        Selected { plan: Id, calculation: Box<Calculation> },
        Reported { observation: Id },
        Assigned {
            question: Id, plan: Id, exploratory: bool,
            #[serde(deserialize_with = "unique_json::named")]
            available: Costs,
            #[serde(deserialize_with = "unique_json::named")]
            limits: Costs,
            calculation: Box<Calculation>
        },
        Halted {
            exploratory: bool,
            #[serde(deserialize_with = "unique_json::named")]
            remaining: Costs,
            calculation: Box<Calculation>
        },
        Accounted {
            observation: Id,
            outcome: Id,
            #[serde(deserialize_with = "unique_json::named")]
            reported: Costs,
            #[serde(deserialize_with = "unique_json::named")]
            remaining: Costs,
        },
        /// Operation and program counters include all constituent calculations.
        Computed { calculation: Box<Calculation>, read_bytes: usize, complete: bool },
        Effect { calculation: Box<Calculation> },
        Considered {
            question: Id, original: Id, candidate: Id, decision: Adoption,
            baseline: Box<Calculation>, revision: Box<Calculation>, comparison: Box<Calculation>,
        },
        Applied {
            method: Id, calculation: Box<Calculation>,
            #[serde(deserialize_with = "unique_json::named")]
            conditions: BTreeMap<String, Calculation>,
        },
        Reversed { method: Id, notice: Id },
        Adapted {
            strategy: Id,
            #[serde(deserialize_with = "unique_json::named")]
            retained: BTreeMap<String, Id>,
            #[serde(deserialize_with = "unique_json::named")]
            allocations: BTreeMap<String, Allocation>,
            #[serde(deserialize_with = "unique_json::named")]
            reported: Costs,
            #[serde(deserialize_with = "unique_json::named")]
            remaining: Costs,
            exploratory: bool,
            calculation: Box<Calculation>
        },
        Checked { rule: Id, explanation: String, calculation: Box<Calculation> },
        Revised {
            original: Id,
            question: Id,
            /// All explicitly cited evidence, independent of when it was observed.
            #[serde(deserialize_with = "unique_json::set")]
            evidence: IdSet,
            /// Direct citations in the earlier choice's input inventory.
            /// Absence from that cut proves neither novelty nor concealment.
            #[serde(default, skip_serializing_if = "IdSet::is_empty", deserialize_with = "unique_json::set")]
            at_basis: IdSet,
            reason: String,
        },
    }
}

vocabulary! {
    pub enum Adoption, pub as_str;
    "adopt" => Adopt, "retain" => Retain, "decline" => Decline, "inconclusive" => Inconclusive,
}

vocabulary! {
    pub enum ResearchState, pub as_str;
    "await_report" => AwaitReport, "continue" => Continue, "stopped" => Stopped,
    "need_evidence" => NeedEvidence, "reassess" => Reassess,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ResearchEvent {
    pub id: Id,
    pub snapshot: Id,
    pub policy: Id,
    pub budget: usize,
    pub request: ResearchStep,
    pub finding: ResearchResult,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ResearchTrace {
    pub state: ResearchState,
    /// Chronological order. Replayed events retain their original pins.
    pub events: Vec<ResearchEvent>,
    pub notices: IdSet,
}

#[derive(Debug, thiserror::Error)]
#[error("incomplete research evidence")]
pub(crate) struct Pending;

impl ResearchTrace {
    pub fn is_open(&self) -> bool {
        matches!(
            self.state,
            ResearchState::NeedEvidence | ResearchState::Reassess
        )
    }

    /// The requested event, including an idempotent redelivery. A blocked
    /// request may still carry earlier decisions for reassessment.
    pub fn recorded(&self, step: &ResearchStep) -> Option<&ResearchEvent> {
        self.events.last().filter(|event| &event.request == step)
    }

    fn checked(run: impl FnOnce() -> Result<Self>) -> Result<Self> {
        match run() {
            Err(error)
                if error.is::<Pending>()
                    || matches!(
                        error.downcast_ref::<Problem>(),
                        Some(Problem::Unavailable(_))
                    ) =>
            {
                Ok(Self {
                    state: ResearchState::NeedEvidence,
                    events: vec![],
                    notices: IdSet::new(),
                })
            }
            other => other,
        }
    }
}

impl ResearchStep {
    fn predecessors(&self) -> IdSet {
        let parent = match self {
            Self::Choose { previous, .. }
            | Self::Strategize { previous, .. }
            | Self::Adapt { previous, .. } => *previous,
            Self::Observe { decision, .. } => Some(*decision),
            Self::Revise { previous, .. } => Some(*previous),
            Self::Compute { contributions, .. } => return contributions.clone(),
            Self::Apply { adoption, .. } | Self::Reverse { adoption, .. } => Some(*adoption),
            Self::Check { .. } | Self::Consequence { .. } | Self::Consider { .. } => None,
        };
        parent.into_iter().collect()
    }

    fn links(&self) -> Result<Vec<Link>> {
        fn named(
            mut links: Vec<Link>,
            role: &str,
            values: &BTreeMap<String, Id>,
        ) -> Result<Vec<Link>> {
            ensure!(
                values.len() <= science::MAX_ITEMS && values.keys().all(|n| science::label(n)),
                Problem::Invalid
            );
            links.extend(
                values
                    .iter()
                    .map(|(name, &id)| qualified_link(role, name, id)),
            );
            Ok(links)
        }
        match self {
            Self::Choose {
                question,
                rule,
                alternatives,
                inputs,
                reason,
                previous,
            } => {
                ensure!(
                    !reason.trim().is_empty()
                        && !alternatives.is_empty()
                        && alternatives.len() <= science::MAX_ITEMS
                        && alternatives.values().collect::<BTreeSet<_>>().len()
                            == alternatives.len(),
                    Problem::Invalid
                );
                let mut links = vec![link("question", *question), link("rule", *rule)];
                links.extend(previous.map(|id| link("previous-step", id)));
                named(named(links, "input", inputs)?, "alternative", alternatives)
            }
            Self::Strategize {
                strategy,
                inputs,
                previous,
            } => {
                ensure!(!inputs.contains_key("context"), Problem::Invalid);
                let mut links = vec![link("strategy", *strategy)];
                links.extend(previous.map(|id| link("previous-step", id)));
                named(links, "input", inputs)
            }
            Self::Observe {
                decision,
                observation,
            } => Ok(vec![
                link("decision", *decision),
                link("observation", *observation),
            ]),
            Self::Check {
                plan,
                trigger,
                inputs,
            } => {
                ensure!(science::label(trigger), Problem::Invalid);
                named(vec![link("plan", *plan)], "input", inputs)
            }
            Self::Consequence {
                notice,
                signature,
                before,
                after,
                rule,
            } => Ok(vec![
                link("notice", *notice),
                link("signature", *signature),
                link("before", *before),
                link("after", *after),
                link("rule", *rule),
            ]),
            Self::Compute {
                plan,
                part,
                contributions,
            } => {
                ensure!(contributions.len() <= science::MAX_ITEMS, Problem::Limit);
                let mut links = vec![link("plan", *plan), link("part", *part)];
                links.extend(contributions.iter().map(|&id| link("contribution", id)));
                Ok(links)
            }
            Self::Adapt { trial, previous } => Ok(study::links(trial, *previous)),
            Self::Consider {
                proposal,
                proposed_at,
                trial,
            } => {
                let mut links = study::links(trial, None);
                links.extend([
                    link("proposal", *proposal),
                    link("proposed-at", *proposed_at),
                ]);
                Ok(links)
            }
            Self::Apply {
                adoption,
                question,
                inputs,
            } => named(
                vec![link("adoption", *adoption), link("question", *question)],
                "input",
                inputs,
            ),
            Self::Reverse {
                adoption,
                notice,
                signature,
                reason,
            } => {
                ensure!(!reason.trim().is_empty(), Problem::Invalid);
                Ok(vec![
                    link("adoption", *adoption),
                    link("notice", *notice),
                    link("signature", *signature),
                ])
            }
            Self::Revise { previous, question } => Ok(vec![
                link("previous-step", *previous),
                link("question", *question),
            ]),
        }
    }
}

fn read(view: &InventoryReader<'_>, id: Id, bytes: &mut ReadBudget) -> Result<Document> {
    view.read_bounded(id, bytes).context(Pending)
}

/// One shared allowance across the scan and the whole chain. Read caches are
/// local to one horizon, even when two snapshots contain identical IDs.
struct Work {
    left: usize,
    bytes: ReadBudget,
    recipient: Document,
    policy: Id,
    records: ReadInventory,
    premises: IdSet,
    corrections: BTreeMap<Id, Id>,
    checked: science::Checkpoints,
}

impl Work {
    fn charge(&mut self, n: usize) -> Result<()> {
        self.left = self.left.checked_sub(n).context(Problem::Budget)?;
        Ok(())
    }

    fn new(view: &InventoryReader<'_>, policy: Id, budget: usize) -> Result<Self> {
        ensure!(budget <= MAX_EVALUATION_STEPS, Problem::Limit);
        let mut bytes = ReadBudget::standard();
        let recipient = read(view, policy, &mut bytes)?;
        science::Grants::read(&recipient)?;
        let mut records = ReadInventory::default();
        let mut left = budget;
        let more = view.scan_records(None, budget, |id| {
            left -= 1;
            let record = view.read_bounded(id, &mut bytes);
            if let Err(error) = &record
                && error.is::<crate::store::InventoryBudgetExceeded>()
            {
                bail!(Problem::Limit);
            }
            // A hidden report cannot be treated as proof that no action was recorded.
            ensure!(records.record_read(view, id, record, None), Pending);
            Ok(true)
        })?;
        ensure!(more.is_none(), Problem::Budget);
        let keys = correction_keys(&recipient)?;
        let corrections = EvidenceView {
            horizon: view,
            inventory: &records,
        }
        .signed_corrections(&keys, None)
        .map(|(id, _, doc)| Ok((id, doc.one("source-version")?)))
        .collect::<Result<_>>()?;
        Ok(Self {
            corrections,
            checked: Default::default(),
            left,
            bytes,
            recipient,
            policy,
            records,
            premises: IdSet::new(),
        })
    }

    fn notices(&self) -> Result<IdSet> {
        let keys = self.recipient.role_keys().context(Problem::Invalid)?;
        Ok(self
            .records
            .matching_notices(&self.premises)
            .filter(|(id, _, _)| {
                self.records
                    .may_have_authority(*id, &keys, Default::default())
            })
            .map(|(id, _, _)| id)
            .chain(
                self.corrections
                    .iter()
                    .filter_map(|(&id, source)| self.premises.contains(source).then_some(id)),
            )
            .collect())
    }

    /// Discovery accepts any trusted witness. A recorded response must
    /// justify its exact witness and replacement under both policies.
    fn correction(
        &self,
        docs: &Documents,
        grants: (Id, &Document),
        notice: Id,
        signature: Id,
    ) -> Result<(Id, Id)> {
        let source = *self.corrections.get(&notice).context(Problem::Invalid)?;
        let change = docs.get(&notice).context(Problem::Invalid)?;
        let replacement = change
            .unqualified("replacement")?
            .context(Problem::Invalid)?;
        ensure!(
            change.unqualified("source-version")? == Some(source)
                && change.unqualified("evidence")?.is_some()
                && replacement != source,
            Problem::Invalid
        );
        let policies = self.policies(grants.0, grants.1);
        for author in [Some(policies.receiver), policies.issuer]
            .into_iter()
            .flatten()
        {
            let keys = correction_keys(author)?;
            let trust = keys
                .get(&change.scope)
                .and_then(|set| set.get(&source))
                .context(Problem::Invalid)?;
            docs.get(&signature)
                .context(Problem::Invalid)?
                .attested_by(notice, &change.scope, "input-correction", Some(&trust.0))
                .context(Problem::Invalid)?;
        }
        Ok((source, replacement))
    }

    fn report(&self, events: Vec<ResearchEvent>) -> Result<ResearchTrace> {
        let notices = self.notices()?;
        let state = match events.last().map(|e| &e.finding) {
            _ if !notices.is_empty() => ResearchState::Reassess,
            Some(ResearchResult::Effect { .. } | ResearchResult::Reversed { .. }) => {
                ResearchState::Reassess
            }
            Some(ResearchResult::Considered {
                decision: Adoption::Inconclusive,
                ..
            }) => ResearchState::NeedEvidence,
            Some(ResearchResult::Selected { .. } | ResearchResult::Assigned { .. }) => {
                ResearchState::AwaitReport
            }
            Some(ResearchResult::Halted { .. }) => ResearchState::Stopped,
            Some(ResearchResult::Accounted { remaining, .. })
                if remaining.values().all(|&n| n == 0) =>
            {
                ResearchState::Stopped
            }
            Some(ResearchResult::Adapted { retained, .. }) if retained.is_empty() => {
                ResearchState::Stopped
            }
            Some(
                ResearchResult::Reported { .. }
                | ResearchResult::Accounted { .. }
                | ResearchResult::Revised { .. }
                | ResearchResult::Applied { .. }
                | ResearchResult::Considered { .. }
                | ResearchResult::Adapted { .. }
                | ResearchResult::Computed { .. }
                | ResearchResult::Checked { .. },
            ) => ResearchState::Continue,
            None => ResearchState::NeedEvidence,
        };
        Ok(ResearchTrace {
            state,
            events,
            notices,
        })
    }

    fn policies<'a>(&'a self, policy: Id, issuer: &'a Document) -> science::Policies<'a> {
        science::Policies {
            receiver: &self.recipient,
            issuer: (self.policy != policy).then_some(issuer),
        }
    }

    fn reproduce(
        &mut self,
        policy: Id,
        issuer: &Document,
        budget: usize,
        run: impl FnOnce(science::Policies<'_>, usize) -> Result<Calculation>,
    ) -> Result<Box<Calculation>> {
        let calculation = run(self.policies(policy, issuer), budget.min(self.left))?;
        self.charge(calculation.operations)?;
        Ok(Box::new(calculation))
    }

    fn condition(
        &mut self,
        view: &InventoryReader<'_>,
        docs: &Documents,
        (policy, issuer): (Id, &Document),
        plan: &Document,
        (trigger, rule, inputs): (&str, Id, &mut RuleInputs<'_>),
        budget: usize,
    ) -> Result<(bool, Box<Calculation>)> {
        let mut bytes = self.bytes.shared_allowance();
        let calculation = self.reproduce(policy, issuer, budget, |grants, allowance| {
            science::decision_rule(
                docs,
                &mut (view, &mut bytes),
                grants,
                plan,
                (rule, inputs),
                || json!({"plan":plan.fields,"trigger":trigger}),
                allowance,
            )
        })?;
        match calculation.value {
            science::Value::Truth { value } => Ok((value, calculation)),
            science::Value::Unknown => bail!(Pending),
            _ => bail!(Problem::Incompatible),
        }
    }

    fn build(
        &mut self,
        view: &InventoryReader<'_>,
        policy: Id,
        step: &ResearchStep,
        budget: usize,
        history: &[ResearchEvent],
    ) -> Result<(Document, ResearchResult)> {
        ensure!(budget <= MAX_EVALUATION_STEPS, Problem::Limit);
        let mut links = step.links()?;
        links.push(link("policy", policy));
        let roots: Vec<_> = links.iter().map(|l| l.target).collect();
        let mut bytes = self.bytes.shared_allowance();
        let allowance = budget.min(self.left);
        let mut remaining = allowance;
        let docs = science::extend_inputs(view, &roots, &mut remaining, &mut bytes)?;
        self.charge(allowance - remaining)?;
        // The entire closure above must remain readable. An authority that
        // admits another method or trial does not use it as evidence here.
        // Verified ancestors have already contributed their own premises.
        let mut active: IdSet = history.iter().map(|event| event.id).collect();
        let mut pending: Vec<_> = links
            .iter()
            .filter(|l| l.role != "policy")
            .map(|l| l.target)
            .collect();
        while let Some(id) = pending.pop() {
            if active.insert(id)
                && let Some(doc) = docs.get(&id)
            {
                pending.extend(doc.inputs.iter().map(|edge| edge.target));
            }
        }
        self.premises.extend(active);
        self.premises.extend([policy, self.policy, view.id()]);
        let get = |id: &Id| docs.get(id).context(Problem::Invalid);
        let issuer = get(&policy)?;
        if self.policy != policy {
            science::Grants::read(issuer)?;
        }
        let (anchor, finding) = match step {
            ResearchStep::Strategize { strategy, .. } => {
                let result =
                    self.strategize(view, &docs, step, (policy, issuer), history, budget)?;
                let anchor = if let ResearchResult::Assigned { question, plan, .. } = &result {
                    links.extend([link("question", *question), link("plan", *plan)]);
                    get(question)?
                } else {
                    get(strategy)?
                };
                (anchor, result)
            }
            ResearchStep::Choose {
                question,
                rule,
                alternatives,
                inputs,
                ..
            } => {
                let target = get(question)?;
                ensure!(target.kind == Kind::Question, Problem::Invalid);
                let mut prior = history.iter().rev();
                let valid = match prior.next().map(|event| &event.finding) {
                    None => !target.has_role("revised-from"),
                    Some(ResearchResult::Revised { question: id, .. }) => id == question,
                    Some(ResearchResult::Reported { observation }) => {
                        matches!(prior.next().map(|event| &event.request), Some(ResearchStep::Choose { question: id, .. }) if id == question)
                            && inputs.values().any(|id| id == observation)
                    }
                    _ => false,
                };
                ensure!(valid, Problem::Invalid);
                for id in alternatives.values() {
                    let plan = get(id)?;
                    strategy::action(plan, *question, target)?;
                }
                let context = || {
                    json!({"question":target.fields,
                    "alternatives": alternatives.iter().map(|(k,id)|(k,&docs[id].fields)).collect::<BTreeMap<_,_>>()})
                };
                let reports = history
                    .iter()
                    .filter_map(|event| match event.finding {
                        ResearchResult::Reported { observation } => Some(observation),
                        _ => None,
                    })
                    .collect();
                let calculation = RuleInputs::bind(inputs, |inputs| {
                    inputs.reported = Some(&reports);
                    self.reproduce(policy, issuer, budget, |grants, allowance| {
                        science::decision_rule(
                            &docs,
                            &mut (view, &mut bytes),
                            grants,
                            target,
                            (*rule, inputs),
                            context,
                            allowance,
                        )
                    })
                })?;
                let key = calculation.value.choice()?.context(Pending)?;
                let plan = *alternatives.get(&key).context(Problem::Invalid)?;
                links.push(link("plan", plan));
                (target, ResearchResult::Selected { plan, calculation })
            }
            ResearchStep::Check {
                plan,
                trigger,
                inputs,
            } => {
                let plan = get(plan)?;
                let &rule = plan
                    .triggers()?
                    .get(trigger.as_str())
                    .context(Problem::Invalid)?;
                let explanation = plan
                    .text_field(trigger)
                    .context(Problem::Invalid)?
                    .to_owned();
                let (_, calculation) = RuleInputs::bind(inputs, |inputs| {
                    self.condition(
                        view,
                        &docs,
                        (policy, issuer),
                        plan,
                        (trigger, rule, inputs),
                        budget,
                    )
                })?;
                links.push(link("rule", rule));
                (
                    plan,
                    ResearchResult::Checked {
                        rule,
                        explanation,
                        calculation,
                    },
                )
            }
            ResearchStep::Observe {
                decision,
                observation,
            } => {
                let chosen = get(decision)?;
                let value = get(observation)?;
                ensure!(
                    chosen.kind == Kind::Decision
                        && chosen.has_role("plan")
                        && chosen.has_role("question")
                        && value.kind == Kind::Occurrence
                        && value.scope == chosen.scope
                        && value.subject == chosen.subject
                        && value.optional("decision")?.is_none_or(|id| id == *decision)
                        && !self
                            .horizon(view, chosen.one("snapshot")?)?
                            .objects
                            .contains(observation)
                        && value.has_role("source-input")
                        && value
                            .execution_status()
                            .is_none_or(|s| s == crate::execution::OBSERVED),
                    Problem::Invalid
                );
                let event = history.last().context(Problem::Invalid)?;
                (chosen, strategy::account(event, *observation, value)?)
            }
            ResearchStep::Consequence {
                notice,
                signature,
                before,
                after,
                rule,
            } => {
                let correction = get(notice)?;
                let prior = get(before)?;
                let change = self.correction(&docs, (policy, issuer), *notice, *signature)?;
                DependencyCorrection::substitution(correction, prior, get(after)?, change)?;
                let inputs = [("before".to_owned(), *before), ("after".to_owned(), *after)].into();
                let calculation = RuleInputs::bind(&inputs, |inputs| {
                    self.reproduce(policy, issuer, budget, |grants, allowance| {
                        science::decision_rule(
                            &docs,
                            &mut (view, &mut bytes),
                            grants,
                            prior,
                            (*rule, inputs),
                            || json!({"correction":correction.fields}),
                            allowance,
                        )
                    })
                })?;
                (prior, ResearchResult::Effect { calculation })
            }
            ResearchStep::Compute {
                plan,
                part,
                contributions,
            } => {
                let (finding, used) = self.checked.compute(
                    &docs,
                    (view, &mut bytes),
                    (&self.recipient, issuer),
                    (*plan, *part, contributions),
                    history,
                    budget.min(self.left),
                )?;
                self.charge(used)?;
                (get(part)?, finding)
            }
            ResearchStep::Adapt { trial, .. } => {
                let evaluated = self.trial(view, trial, (policy, issuer), budget)?;
                let finding = self.adapt(view, &docs, trial, evaluated, history)?;
                (get(&trial.plan)?, finding)
            }
            ResearchStep::Consider { proposal, .. } => {
                let result = self.consider(view, &docs, step, (policy, issuer), budget)?;
                (get(proposal)?, result)
            }
            ResearchStep::Apply { adoption, .. } | ResearchStep::Reverse { adoption, .. } => {
                let event = history.last().context(Problem::Invalid)?;
                let result =
                    self.use_adoption(view, &docs, (step, event), (policy, issuer), budget)?;
                (get(adoption)?, result)
            }
            ResearchStep::Revise { previous, question } => {
                let revision = get(question)?;
                let event = get(previous)?;
                let base = match event.optional("decision")? {
                    Some(choice) => get(&choice)?,
                    None => event,
                };
                let original = base.one("question").context(Problem::Invalid)?;
                let reason = revision
                    .text_field("revision_reason")
                    .filter(|text| text.chars().any(|c| !c.is_whitespace() && !c.is_control()))
                    .context(Problem::Invalid)?;
                let evidence: IdSet = revision.roles("revision-evidence").collect();
                ensure!(
                    revision.kind == Kind::Question
                        && revision
                            .unqualified("revised-from")
                            .context(Problem::Invalid)?
                            == Some(original)
                        && get(&original)?.kind == Kind::Question
                        && !evidence.is_empty()
                        && evidence.len() <= science::MAX_ITEMS
                        && revision
                            .links("revision-evidence")
                            .all(|l| l.qualifier.is_empty()),
                    Problem::Invalid
                );
                let prior = self.horizon(view, base.one("snapshot")?)?;
                ensure!(!prior.objects.contains(question), Problem::Invalid);
                // The verified history retains any report and its notices.
                // Only the author decides which evidence motivated the change.
                let at_basis = evidence.intersection(&prior.objects).copied().collect();
                links.push(link("original-question", original));
                (
                    revision,
                    ResearchResult::Revised {
                        original,
                        question: *question,
                        evidence,
                        at_basis,
                        reason: reason.into(),
                    },
                )
            }
        };
        links.push(link("snapshot", view.id()));
        Ok((
            Document::new(
                Kind::Decision,
                &anchor.subject,
                &anchor.scope,
                json!({"method":METHOD,"budget":budget,"request":step,"finding":finding}),
                links,
            )?,
            finding,
        ))
    }

    fn horizon(&mut self, view: &InventoryReader<'_>, pin: Id) -> Result<crate::store::Snapshot> {
        view.bounded_horizon(pin, &mut self.left, &mut self.bytes.shared_allowance())
            .map_err(|error| {
                if error.is::<Problem>() || error.is::<crate::store::InventoryBudgetExceeded>() {
                    error
                } else {
                    error.context(Pending)
                }
            })
    }

    /// Reconstruct contributions before their consumers. Each frame retains
    /// its own enclosing permissions. All retained snapshot members have been
    /// charged against the same finite request before loading them.
    fn verify(&mut self, view: &InventoryReader<'_>, roots: IdSet) -> Result<Vec<ResearchEvent>> {
        struct Frame {
            id: Id,
            record: Document,
            saved: crate::store::Snapshot,
            request: ResearchStep,
            start: usize,
            before_predecessors: usize,
        }
        let mut events = Vec::new();
        let mut stack: Vec<Frame> = Vec::new();
        let mut seen = IdSet::new();
        let mut pending = vec![roots.into_iter()];
        while let Some(ids) = pending.last_mut() {
            if let Some(id) = ids.next() {
                self.charge(1)?;
                ensure!(seen.insert(id), Problem::SelectionMismatch);
                let mut inspect = |at: &InventoryReader<'_>| -> Result<Frame> {
                    let record = read(at, id, &mut self.bytes.shared_allowance())?;
                    ensure!(record.investigation(), Problem::Invalid);
                    // A readable workflow deposit carries the canonical read
                    // grant. A different envelope is not the issued event.
                    ensure!(
                        at.read_access(id, false)? == *crate::profile::PUBLIC_ID,
                        Problem::ConclusionMismatch
                    );
                    let request: ResearchStep = record.structured_field("request")?;
                    let saved = self.horizon(at, record.one("snapshot")?)?;
                    Ok(Frame {
                        id,
                        record,
                        saved,
                        request,
                        start: events.len(),
                        before_predecessors: self.left,
                    })
                };
                let frame = match stack.last() {
                    Some(parent) => inspect(&view.archive.inventory(&parent.saved)?)?,
                    None => inspect(view)?,
                };
                pending.push(frame.request.predecessors().into_iter());
                stack.push(frame);
                continue;
            }
            pending.pop();
            let Some(Frame {
                id,
                record,
                saved,
                request,
                start,
                before_predecessors,
            }) = stack.pop()
            else {
                break;
            };
            let policy = record.one("policy")?;
            let budget = record.field("budget")?;
            let (expected, finding) = self.build(
                &view.archive.inventory(&saved)?,
                policy,
                &request,
                budget,
                &events[start..],
            )?;
            // The original request paid for its scan, all earlier frames
            // and this calculation. A larger replay budget cannot replace it.
            // Every saved member was charged when loading the bounded cut.
            let scan = saved.objects.iter().filter(|id| id.is_record()).count();
            ensure!(
                scan + (before_predecessors - self.left) <= budget,
                Problem::Budget
            );
            ensure!(expected == record, Problem::ConclusionMismatch);
            self.premises.insert(id);
            events.push(ResearchEvent {
                id,
                snapshot: record.one("snapshot")?,
                policy,
                budget,
                request,
                finding,
            });
        }
        Ok(events)
    }

    fn completion(&self, id: Id) -> Result<Option<Id>> {
        let mut reports = self
            .records
            .documents
            .iter()
            .filter(|(_, doc)| doc.investigation() && doc.links_to("decision", id));
        let result = reports.next().map(|(&id, _)| id);
        ensure!(reports.next().is_none(), Problem::SelectionMismatch);
        Ok(result)
    }
}

impl Archive {
    /// Deposit one verified transition atomically. Repeating the same request
    /// at the same pin returns the same record without executing an action.
    pub fn investigate(
        &self,
        head: Id,
        policy: Id,
        step: &ResearchStep,
        budget: usize,
    ) -> Result<ResearchTrace> {
        self.with_writer(|| {
            ResearchTrace::checked(|| {
                let view = self.inventory(head)?;
                let mut work = Work::new(&view, policy, budget)?;
                let mut events = work.verify(&view, step.predecessors())?;
                let (doc, finding) = work.build(&view, policy, step, budget, &events)?;
                let notices = work.notices()?;
                if !notices.is_empty()
                    && !matches!(step, ResearchStep::Reverse{..})
                    && !matches!(step, ResearchStep::Consequence {notice,..} if notices.len()==1 && notices.contains(notice))
                {
                    return work.report(events);
                }
                if let ResearchStep::Observe { decision, .. } = step
                    && let Some(id) = work.completion(*decision)?
                {
                    let recorded = work.verify(&view, [id].into())?;
                    ensure!(recorded.last().is_some_and(|e| &e.request == step), Problem::SelectionMismatch);
                    return work.report(recorded);
                }
                view.deposit_manifest()?;
                let id = view.deposit_derived(&doc, &mut work.bytes, None)?;
                events.push(ResearchEvent {
                        id,
                        snapshot: head,
                        policy,
                        budget,
                        request: step.clone(),
                        finding,
                    },
                );
                work.report(events)
            })
        })
    }

    /// Reproduce the pinned chain with separate recipient admission. A
    /// completed action returns its report even when resumed by decision ID.
    pub fn revisit(&self, head: Id, policy: Id, entry: Id, budget: usize) -> Result<ResearchTrace> {
        self.with_inventory(head, |view| {
            ResearchTrace::checked(|| {
                let mut work = Work::new(view, policy, budget)?;
                let id = work.completion(entry)?.unwrap_or(entry);
                let events = work.verify(view, [id].into())?;
                work.report(events)
            })
        })
    }
}
