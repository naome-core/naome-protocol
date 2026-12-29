use super::argument_evidence::CaseWarrant;
use crate::{
    evaluation::{ArgumentEvidence, Receipt, Status},
    profile::Document,
    science::{self, Interpretation, Judgment, Problem},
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
        ensure!(walk.frontier.is_empty(), Problem::Budget);
        *remaining -= walk.visited.len();
        Ok(walk.visited)
    }

    fn check_calculation(
        &self,
        claim: Id,
        calculation: &science::Calculation,
        enclosing: usize,
    ) -> Result<()> {
        calculation.value.check_json_depth(enclosing)?;
        for value in calculation.derivations.values() {
            value.check_json_depth(enclosing + 1)?;
        }
        ensure!(
            calculation
                .sources
                .iter()
                .all(|&(_, source)| source != claim && source != self.policy_id),
            Problem::Invalid
        );
        Ok(())
    }

    pub(super) fn bind_rule<'a>(
        &'a self,
        claim: &'a Document,
        argument: &'a Document,
        id: Id,
        budget: usize,
    ) -> Result<science::BoundRule<'a>> {
        science::bind_rule(
            &self.evidence.inventory.documents,
            self.policy_part(&self.grants, science::Grants::read)?
                .clone(),
            claim,
            (argument, id),
            budget,
        )
    }

    pub(super) fn defined_rule(
        &self,
        (claim, argument, binding): (&Document, &Document, Result<science::BoundRule<'_>>),
        proof: &mut ArgumentEvidence,
        out: &mut Receipt,
        (withdrawals, coverage): (&mut super::WithdrawalChecks, &mut super::AssessmentCoverage),
        bytes: &mut ReadBudget,
        forwarded: Option<&mut usize>,
    ) -> Result<(CaseWarrant, BTreeSet<Id>)> {
        // Equating two calibration events requires its own authority.
        ensure!(
            claim.builtin_predicate() != Some(crate::profile::CALIBRATION_EVENT_IDENTITY),
            Problem::Incompatible
        );
        if claim.report_rule() {
            ensure!(
                claim
                    .roles(crate::profile::MEASUREMENT_PROFILE)
                    .next()
                    .is_none()
                    || claim.measures(),
                Problem::Invalid
            );
            ensure!(
                argument.roles("outcome").count() <= science::MAX_ITEMS,
                Problem::Limit
            );
            for id in argument.roles("outcome") {
                let report = self.doc(id, crate::profile::Kind::Occurrence)?;
                let coordinates = super::MeasurementUse::from_reading(report);
                ensure!(
                    !claim.measures() || coordinates.matches_declared_coordinates(claim),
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
        let observations = binding
            .as_ref()
            .ok()
            .and_then(science::BoundRule::observations);
        let corrections =
            self.calibration_cases(claim, argument, observations, out, withdrawals, coverage)?;
        let (calculation, verdict, inspected_only) = science::evaluate(
            binding?,
            &mut (self.evidence.horizon, bytes),
            &corrections,
            out,
        )?;
        // Body, fields, transcript, branches, branch, calculation.
        self.check_calculation(argument.one("claim")?, &calculation, 6)?;
        for &(record, source) in &calculation.sources {
            proof.cite(record, source);
        }
        if let Some(remaining) = forwarded {
            *remaining -= calculation.operations;
            ensure!(
                !verdict.is_empty(),
                "typed judgments require their own evaluation"
            );
        } else {
            if verdict.is_empty() {
                proof.result = None;
            }
            out.check(
                science::METHOD,
                if verdict.has_open() {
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
        Ok((verdict.alternatives(), inspected_only))
    }

    /// Interpretations can introduce their own premises. Resolve their notices
    /// before deciding whether the query covers every required correction.
    pub(super) fn check_interpretation(
        &self,
        slot: &Interpretation,
        id: Id,
        claim: &Document,
        assessment: &mut super::Assessment,
    ) -> bool {
        let out = &mut assessment.receipt;
        let run = (|| -> Result<_> {
            if *slot == Interpretation::Judgment {
                ensure!(
                    out.notice_scan_complete()
                        && out.frontier.is_empty()
                        && assessment.checked_arguments.len() == out.argument_evidence.len(),
                    Problem::JudgmentIncomplete
                );
            }
            let (full, independent) = self.premise_walk(
                id,
                self.evidence.inventory.documents.get(&id),
                None,
                Some(&assessment.checked_arguments),
            )?;
            out.dependencies.extend(&full.visited);
            let walk = independent.as_ref().unwrap_or(&full);
            if let Some(&missing) = walk.frontier.keys().next() {
                assessment.coverage_reasons.include_premises(walk);
                if out.judgment.is_some() && *slot != Interpretation::Judgment {
                    out.synthesis_frontier
                        .insert(id, walk.frontier.keys().copied().collect());
                }
                out.frontier.extend(walk.frontier.keys());
                bail!(Problem::Unavailable(missing));
            }
            let mut blocked = self.corrections_block(
                id,
                walk,
                &mut Vec::new(),
                out,
                &mut assessment.withdrawals,
            )?;
            blocked |= self.challenged(
                &claim.scope,
                &walk.visited,
                |_| [Default::default()],
                out,
                &mut assessment.withdrawals,
            )?;
            ensure!(!blocked, Problem::Challenged);
            Ok(())
        })();
        if let Err(error) = run {
            assessment.interpretation_error(slot.role(), id, error);
            return false;
        }
        true
    }

    pub(super) fn interpret_arguments(
        &self,
        (slot, id): (Interpretation, Id),
        target: Id,
        claim: &Document,
        assessment: &mut super::Assessment,
        remaining: &mut usize,
    ) {
        let out = &mut assessment.receipt;
        let role = slot.role();
        let mut available = *remaining;
        let run = (|| -> Result<_> {
            let interpretation = science::synthesize(
                science::Inputs {
                    docs: &self.evidence.inventory.documents,
                    reader: Some(&mut (self.evidence.horizon, &mut assessment.read_budget)),
                },
                self.policy_part(&self.grants, science::Grants::read)?
                    .clone(),
                claim,
                id,
                out,
                &assessment.checked_arguments,
                (self.argument_budget, &mut available),
            )?;
            // Named judgments are nested one level deeper in the interpretations map.
            let enclosing = 5 + usize::from(matches!(slot, Interpretation::Named(_)));
            self.check_calculation(target, &interpretation.calculation, enclosing)?;
            ensure!(
                slot == Interpretation::Synthesis || interpretation.calculation.value.closed(),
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
                *remaining = available;
                match slot {
                    Interpretation::Judgment => {
                        out.judgment = Some(Judgment::Issued(Box::new(value)))
                    }
                    Interpretation::Synthesis => out.synthesis = Some(value),
                    Interpretation::Named(name) => {
                        out.interpretations
                            .insert(name, Judgment::Issued(Box::new(value)));
                    }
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
    /// Validate the shape of an issuer's report. Only historical replay verifies
    /// the selections, the actual frontier and every calculation against the archive.
    pub(crate) fn validate_interpretations(&self) -> Result<()> {
        let complete = |value: &science::Synthesis| {
            self.horizon_complete && self.dependencies.contains(&value.derivation)
        };
        ensure!(
            self.interpretations.len()
                + usize::from(self.judgment.is_some())
                + usize::from(self.synthesis.is_some())
                <= science::MAX_ITEMS
                && self.interpretations.keys().all(|name| science::label(name))
                && self.synthesis.as_ref().is_none_or(complete)
                && self
                    .interpretations
                    .values()
                    .chain(&self.judgment)
                    .filter_map(Judgment::issued)
                    .all(|value| complete(value) && value.calculation.value.closed()),
            "inconsistent scientific interpretation"
        );
        let mut secondary = BTreeSet::new();
        for (id, gaps) in &self.synthesis_frontier {
            ensure!(
                self.judgment.is_some()
                    && !gaps.is_empty()
                    && gaps.is_subset(&self.frontier)
                    && self
                        .checks
                        .iter()
                        .any(|check| check.test == science::SYNTHESIS_ROLE
                            && check.status == Status::Unknown
                            && check.inputs.first() == Some(id)),
                "inconsistent secondary frontier"
            );
            secondary.extend(gaps);
        }
        ensure!(
            self.judgment.as_ref().and_then(Judgment::issued).is_none()
                || self.frontier == secondary,
            "inconsistent primary judgment"
        );
        Ok(())
    }

    /// Compare only closed results of the exact same type. Differences invite
    /// inspection. Equality confers no additional standing or endorsement.
    pub(super) fn compare_interpretations(&mut self) {
        let mut groups = BTreeMap::new();
        let issued = self
            .judgment
            .iter()
            .chain(self.interpretations.values())
            .filter_map(Judgment::issued);
        for result in issued.chain(&self.synthesis) {
            let value = &result.calculation.value;
            if value.closed() {
                let (first, ids, different) =
                    groups
                        .entry(value.kind())
                        .or_insert((value, Vec::new(), false));
                ids.push(result.derivation);
                *different |= *first != value;
            }
        }
        let differences: Vec<_> = groups
            .into_values()
            .filter_map(|(_, ids, different)| different.then_some(ids))
            .collect();
        for ids in differences {
            self.open_named(
                "compare-interpretations",
                &ids,
                "different results for the same output type",
            );
        }
    }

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
