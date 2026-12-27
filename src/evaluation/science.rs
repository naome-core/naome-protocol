use crate::{
    evaluation::{ArgumentEvidence, Receipt, Standing, Status},
    profile::Document,
    science::{self, Problem},
    store::ReadBudget,
    wire::Id,
};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

impl Document {
    pub(crate) fn score_only(&self) -> bool {
        self.fields.get("score_only").is_some_and(|v| v == true)
    }

    /// Predicate names only select a built-in interpretation without a rule binding.
    pub(crate) fn builtin_predicate(&self) -> Option<&str> {
        if self.has_science_rule() {
            return None;
        }
        self.text_field("predicate")
    }
}

impl super::EvaluationContext<'_, '_> {
    pub(super) fn imported_roots(&self, premises: &BTreeSet<Id>) -> BTreeMap<&str, Vec<Id>> {
        let docs = &self.evidence.inventory.documents;
        let mut roots = BTreeSet::new();
        for doc in premises.iter().filter_map(|id| docs.get(id)) {
            doc.study_imports(docs, &mut roots);
        }
        let mut by_scope = BTreeMap::<_, Vec<Id>>::new();
        for id in roots {
            if let Some(doc) = docs.get(&id)
                && premises.contains(&id)
            {
                by_scope.entry(doc.scope.as_str()).or_default().push(id);
            }
        }
        by_scope
    }

    pub(super) fn imported_premises(
        &self,
        premises: &BTreeSet<Id>,
        roots: &[Id],
        remaining: &mut usize,
    ) -> Result<BTreeSet<Id>> {
        let docs = &self.evidence.inventory.documents;
        let walk =
            crate::store::Archive::walk_inputs(roots, *remaining, self.argument_budget, |id| {
                Ok(docs
                    .get(&id)
                    .into_iter()
                    .flat_map(Document::active_links)
                    .map(|edge| edge.target)
                    .filter(|id| premises.contains(id))
                    .collect())
            })?;
        ensure!(walk.closure.frontier.is_empty(), Problem::Budget);
        *remaining -= walk.closure.visited.len();
        Ok(walk.closure.visited)
    }

    fn check_calculation_sources(
        &self,
        claim: Id,
        calculation: &science::Calculation,
    ) -> Result<()> {
        ensure!(
            calculation
                .sources
                .iter()
                .all(|&(_, source)| source != claim && source != self.policy_id),
            Problem::Invalid
        );
        Ok(())
    }

    pub(super) fn defined_rule(
        &self,
        (claim, argument): (&Document, &Document),
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
        (withdrawals, coverage): (&mut super::WithdrawalChecks, &mut super::AssessmentCoverage),
        bytes: &mut ReadBudget,
        forwarded: Option<&mut usize>,
    ) -> Result<Vec<Standing>> {
        // Equating two calibration events requires its own authority.
        ensure!(
            claim.builtin_predicate() != Some(crate::profile::CALIBRATION_EVENT_IDENTITY),
            Problem::Incompatible
        );
        if claim.report_rule() {
            ensure!(
                argument.roles("outcome").count() <= science::MAX_ITEMS,
                Problem::Limit
            );
            for id in argument.roles("outcome") {
                let report = self.doc(id, crate::profile::Kind::Occurrence)?;
                let coordinates = super::MeasurementUse::from_reading(report);
                ensure!(
                    coordinates.matches_declared_coordinates(claim),
                    Problem::OutsideScope
                );
                let signature = self.warrant_signature(
                    id,
                    &claim.scope,
                    "outcome",
                    coordinates,
                    out,
                    withdrawals,
                )?;
                out.check(
                    "report authority",
                    Status::Pass,
                    "verified the signed observation",
                    &[proof.argument, id, signature],
                );
            }
        }
        let corrections = self.calibration_cases(claim, argument, out, withdrawals, coverage)?;
        let (calculation, verdict) = science::evaluate(
            science::Inputs {
                docs: &self.evidence.inventory.documents,
                read_blob: Some(&mut |id| self.evidence.horizon.resolve_bounded(id, bytes)),
            },
            &self.policy,
            claim,
            (argument, proof.argument),
            &corrections,
            out,
            forwarded
                .as_deref()
                .copied()
                .unwrap_or(self.argument_budget),
        )?;
        self.check_calculation_sources(argument.one("claim")?, &calculation)?;
        for &(record, source) in &calculation.sources {
            proof.cite(record, source);
        }
        if let Some(remaining) = forwarded {
            *remaining -= calculation.operations;
        } else {
            out.check(
                science::METHOD,
                if verdict.contains(&Standing::Unresolved) {
                    Status::Unknown
                } else {
                    Status::Pass
                },
                "evaluated the admitted rule on reported inputs",
                &[proof.argument, argument.one(science::RULE_ROLE)?],
            );
        }
        out.branches.push(super::ReceiptBranch::Calculation {
            calculation: Box::new(calculation),
        });
        Ok(verdict)
    }

    /// Interpretations can introduce their own premises. Resolve their notices
    /// before deciding whether the query covers every required correction.
    pub(super) fn check_interpretation(
        &self,
        claim: &Document,
        assessment: &mut super::Assessment,
    ) -> Option<(&'static str, Id)> {
        let primary = assessment.receipt.judgment.is_some();
        let role = if primary {
            science::JUDGMENT_ROLE
        } else {
            science::SYNTHESIS_ROLE
        };
        let mut choices = self.policy.inputs.iter().filter(|e| e.role == role);
        let edge = choices.next()?;
        let id = edge.target;
        let out = &mut assessment.receipt;
        let run = (|| -> Result<_> {
            ensure!(
                id.is_record()
                    && edge.qualifier.is_empty()
                    && choices.next().is_none()
                    && (out.result.is_some()
                        || primary && self.policy.roles(science::SYNTHESIS_ROLE).next().is_none()),
                Problem::Invalid
            );
            if primary {
                ensure!(
                    out.notice_scan_complete()
                        && out.frontier.is_empty()
                        && assessment.checked_arguments.len() == out.argument_evidence.len(),
                    Problem::JudgmentIncomplete
                );
            }
            let (walk, _) = self.premise_walk(id, self.evidence.inventory.documents.get(&id))?;
            out.dependencies.extend(&walk.closure.visited);
            if let Some(&missing) = walk.closure.frontier.keys().next() {
                assessment.coverage_reasons.include_premises(&walk);
                out.frontier.extend(walk.closure.frontier.keys());
                bail!(Problem::Unavailable(missing));
            }
            let mut blocked = self.corrections_block(
                id,
                &walk.closure,
                &mut Vec::new(),
                out,
                &mut assessment.withdrawals,
            )?;
            blocked |= self.challenged(
                &claim.scope,
                &walk.closure.visited,
                |_| Default::default(),
                out,
                &mut assessment.withdrawals,
            )?;
            ensure!(!blocked, Problem::Challenged);
            Ok(())
        })();
        if let Err(error) = run {
            assessment.interpretation_error(role, id, error);
            return None;
        }
        Some((role, id))
    }

    pub(super) fn interpret_arguments(
        &self,
        (role, id): (&str, Id),
        target: Id,
        claim: &Document,
        assessment: &mut super::Assessment,
    ) {
        let out = &mut assessment.receipt;
        let primary = out.judgment.is_some();
        let run = (|| -> Result<_> {
            let interpretation = science::synthesize(
                science::Inputs {
                    docs: &self.evidence.inventory.documents,
                    read_blob: Some(&mut |id| {
                        self.evidence
                            .horizon
                            .resolve_bounded(id, &mut assessment.read_budget)
                    }),
                },
                &self.policy,
                claim,
                id,
                out,
                &assessment.checked_arguments,
                self.argument_budget,
            )?;
            self.check_calculation_sources(target, &interpretation.calculation)?;
            ensure!(
                !primary || interpretation.calculation.value.closed(),
                Problem::JudgmentIncomplete
            );
            Ok(interpretation)
        })();
        match run {
            Ok(value) => {
                out.check(
                    role,
                    Status::Pass,
                    "interpreted the selected arguments",
                    &[id],
                );
                if primary {
                    out.judgment = Some(science::Judgment::Issued(Box::new(value)));
                } else {
                    out.synthesis = Some(value);
                }
            }
            Err(error) => assessment.interpretation_error(role, id, error),
        }
    }
}

impl super::Assessment {
    fn interpretation_error(&mut self, role: &str, id: Id, error: anyhow::Error) {
        let reason = error
            .downcast_ref::<Problem>()
            .copied()
            .unwrap_or(Problem::Invalid);
        self.coverage_reasons.record_limit(id, reason);
        let mut inputs = vec![id];
        inputs.extend(reason.input().filter(|input| *input != id));
        self.receipt.open(
            super::OpenTaskKey::new(role, None, &inputs).criterion(None, reason.code()),
            reason.code(),
        );
        self.receipt
            .check(role, Status::Unknown, reason.code(), &inputs);
    }
}

impl super::AssessmentCoverage {
    fn record_limit(&mut self, input: Id, problem: Problem) {
        match problem {
            Problem::Budget => {
                self.step_budget.insert(input);
            }
            Problem::Depth => {
                self.depth_limit.insert(input);
            }
            Problem::ByteBudget(source) => {
                self.byte_budget.insert(source);
            }
            _ => {}
        }
    }
}

impl Receipt {
    pub(super) fn warrant_error(
        &mut self,
        argument: Id,
        error: &anyhow::Error,
        reasons: &mut super::AssessmentCoverage,
    ) {
        let Some(problem) = error.downcast_ref::<Problem>() else {
            return self.unknown("argument warrant", &error.to_string(), &[argument]);
        };
        reasons.record_limit(argument, *problem);
        self.open_named(problem.code(), problem.input().as_slice(), problem.code());
        self.check(
            "argument warrant",
            Status::Unknown,
            problem.code(),
            &[argument],
        );
    }
}

/// The predicate compares the signed endpoint difference to a strict threshold.
pub(super) struct RawChange<'a> {
    threshold: i64,
    unit: &'a str,
}

impl<'a> RawChange<'a> {
    pub(super) fn from_claim(claim: &'a Document) -> Result<Self> {
        Ok(Self {
            threshold: claim.field("threshold")?,
            unit: claim.field("unit")?,
        })
    }

    pub(super) fn display_claim(document: &'a Document) -> String {
        Self::from_claim(document).map_or_else(
            |_| "Unrecognized recorded change proposition".into(),
            |change| change.statement(),
        )
    }

    fn statement(&self) -> String {
        format!(
            "The final reading minus the initial reading exceeds {} {}.",
            self.threshold, self.unit
        )
    }

    /// A named rise can express the same comparison when the linked question names
    /// that quantity. A negative threshold would also permit a fall.
    pub(super) fn check_statement<'q>(
        &self,
        claim: &Document,
        read_question: impl FnOnce(Id) -> Result<&'q Document>,
    ) -> Result<()> {
        if !claim.fields.contains_key("statement") {
            return Ok(());
        }
        let statement: &str = claim.field("statement")?;
        if statement == self.statement() {
            return Ok(());
        }
        let question = read_question(claim.one("question")?)?;
        let quantity = question.text_field("title").and_then(|title| {
            title
                .strip_prefix("Did the ")?
                .strip_suffix(" rise or fall?")
        });
        ensure!(
            question.same_context(claim)
                && self.threshold >= 0
                && quantity.is_some_and(|name| {
                    !name.is_empty()
                        && name.chars().all(char::is_alphabetic)
                        && statement
                            == format!(
                                "The {name} rose by more than {} {}.",
                                self.threshold, self.unit
                            )
                }),
            "claim statement differs from the recorded change proposition"
        );
        Ok(())
    }
}
